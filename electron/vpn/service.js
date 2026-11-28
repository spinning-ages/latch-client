'use strict';
const fs=require('fs'),path=require('path');
const run=require('util').promisify(require('child_process').execFile);
const {waitForPort}=require('./runtime');
const ID='LatchTunnel';
const root=path.join(process.env.ProgramData||'C:\\ProgramData','Latch','Service');
const wrapper=path.join(root,'LatchService.exe');
const exec=(file,args)=>run(file,args,{windowsHide:true,timeout:30000});
function xml(){return `<service>
<id>${ID}</id><name>Latch Tunnel</name><description>Optional Latch full TUN network service.</description>
<executable>%BASE%\\sing-box.exe</executable><arguments>run -c &quot;%BASE%\\config.json&quot;</arguments>
<workingdirectory>%BASE%</workingdirectory><startmode>Manual</startmode><stoptimeout>15sec</stoptimeout>
<depend>Tcpip</depend><depend>Dnscache</depend>
<log mode="roll-by-size"><sizeThreshold>2048</sizeThreshold><keepFiles>2</keepFiles></log>
</service>`;}
async function status(){
  try{const {stdout}=await exec('sc.exe',['query',ID]);const state=Number(stdout.match(/STATE\s*:\s*(\d+)/)?.[1]||stdout.match(/:\s*([1-7])\s+(?:STOPPED|START|STOP|RUNNING|CONTINUE|PAUSE)/)?.[1]);return {installed:true,running:state===4,state};}
  catch(e){if(/1060/.test(e.stdout||e.message))return {installed:false,running:false};throw e;}
}
async function install(){
  const current=await status();if(current.running)throw new Error('Stop the Latch service before reinstalling it.');
  const parent=path.dirname(root);
  fs.mkdirSync(parent,{recursive:true});
  if(fs.lstatSync(parent).isSymbolicLink())throw new Error('Service directory must not be a link.');
  fs.mkdirSync(root,{recursive:true});if(fs.lstatSync(root).isSymbolicLink())throw new Error('Service directory must not be a link.');
  // Only SYSTEM and Administrators may read or modify service binaries/configuration.
  await exec('icacls.exe',[root,'/reset']);
  await exec('icacls.exe',[root,'/inheritance:r','/grant:r','*S-1-5-18:(OI)(CI)F','*S-1-5-32-544:(OI)(CI)F']);
  const base=process.resourcesPath&&__dirname.includes('app.asar')?process.resourcesPath:path.join(__dirname,'../..');
  for(const name of ['sing-box.exe','wintun.dll','libcronet.dll'])fs.copyFileSync(path.join(base,'bin/sing-box',name),path.join(root,name));
  fs.copyFileSync(path.join(base,'bin/winsw/LatchService.exe'),wrapper);
  fs.writeFileSync(path.join(root,'LatchService.xml'),xml());
  if(!current.installed)await exec(wrapper,['install']);
  return status();
}
async function configure(settings){
  if(!(await status()).installed)throw new Error('Install the Windows service first.');
  if(settings.serviceAutoStart&&!fs.existsSync(path.join(root,'config.json')))throw new Error('Connect successfully in service mode once before enabling service autostart.');
  await exec('sc.exe',['config',ID,'start=',settings.serviceAutoStart?'delayed-auto':'demand']);
  await exec('sc.exe',['failure',ID,'reset=','3600','actions=',settings.autoReconnect?'restart/10000/restart/30000/restart/60000':'']);
}
async function start(config,meta,settings){
  const s=await status();if(!s.installed)throw new Error('Install the Windows service in Settings first.');if(s.running)throw new Error('Latch service is already running.');
  config.log={level:'warn',timestamp:true};
  fs.writeFileSync(path.join(root,'config.json'),JSON.stringify(config));
  await exec(path.join(root,'sing-box.exe'),['check','-c',path.join(root,'config.json')]);
  await configure({...settings,serviceAutoStart:false});
  fs.writeFileSync(path.join(root,'session.json'),JSON.stringify({...meta,connectedAt:Date.now(),mode:'tun',service:true}));
  await exec(wrapper,['start']);
  try{await waitForPort(settings.localPort||10808,()=>true,15000);const current=await status();if(!current.running)throw new Error('Windows service failed to start.');}
  catch(e){
    await stop();
    const detail=readStartupError();
    throw new Error(detail ? 'Windows service could not start: '+detail : e.message+' Check the service logs in '+root+'.');
  }
}
function readStartupError(){
  try{
    const files=fs.readdirSync(root).filter(name=>/\.(err|out)\.log$/.test(name));
    const errors=[];
    for(const name of files){
      const file=path.join(root,name),size=fs.statSync(file).size,fd=fs.openSync(file,'r');
      try{const buffer=Buffer.alloc(Math.min(size,16384));fs.readSync(fd,buffer,0,buffer.length,Math.max(0,size-buffer.length));errors.push(...buffer.toString().split(/\r?\n/).filter(line=>/FATAL|ERROR|panic/i.test(line)));}finally{fs.closeSync(fd);}
    }
    return errors.slice(-2).join(' ').replace(/\x1b\[[0-9;]*m/g,'').slice(-1200);
  }catch{return '';}
}
async function stop(){if((await status()).running)await exec(wrapper,['stop']);}
async function uninstall({removeFiles=false}={}){
  await stop();if((await status()).installed)await exec(wrapper,['uninstall']);
  for(const name of ['config.json','session.json'])fs.rmSync(path.join(root,name),{force:true});
  if(removeFiles&&fs.existsSync(root)){
    if(fs.lstatSync(root).isSymbolicLink())throw new Error('Service directory must not be a link.');
    for(const name of fs.readdirSync(root)){const file=path.join(root,name);if(fs.lstatSync(file).isFile())fs.rmSync(file,{force:true});}
    try{fs.rmdirSync(root);}catch{/* Leave unexpected subdirectories intact. */}
  }
  return status();
}
function session(){try{return JSON.parse(fs.readFileSync(path.join(root,'session.json'),'utf8'));}catch{return null;}}
module.exports={status,install,start,stop,uninstall,configure,session,xml};
