const {app,session}=require('electron');
const fs=require('fs'),os=require('os'),path=require('path'),net=require('net');
const {SingBoxBackend}=require('../../electron/vpn/singbox');
app.setPath('userData',fs.mkdtempSync(path.join(os.tmpdir(),'latch-chromium-')));
async function freePort(){const s=net.createServer();await new Promise(r=>s.listen(0,'127.0.0.1',r));const p=s.address().port;await new Promise(r=>s.close(r));return p;}
app.whenReady().then(async()=>{
 const root=path.join(process.env.APPDATA,'latch','latch'),state=JSON.parse(fs.readFileSync(path.join(root,'state.json'))),report=[];
 for(const protocol of ['vless','trojan']){
  const profile=state.profiles.find(p=>p.protocol===protocol);if(!profile)continue;
  const backend=new SingBoxBackend(),port=await freePort(),s=session.fromPartition('network-'+protocol);
  try{
   await backend.connect(fs.readFileSync(path.join(root,'profiles',profile.id+'.conf'),'utf8'),'Chromium diagnostic',{upstreamInterface:'Ethernet',settings:{connectionMode:'manual',localPort:port}});
   await s.setProxy({mode:'fixed_servers',proxyRules:'http=127.0.0.1:'+port+';https=127.0.0.1:'+port,proxyBypassRules:'<-loopback>'});
   for(const url of ['https://www.google.com/generate_204','https://api.openai.com/v1/models','https://speed.cloudflare.com/__down?bytes=262144']){
    const started=performance.now();
    try {const response=await s.fetch(url,{cache:'no-store',signal:AbortSignal.timeout(15000)}),body=await response.arrayBuffer();report.push({protocol,target:new URL(url).hostname,status:response.status,bytes:body.byteLength,milliseconds:Math.round(performance.now()-started)});}
    catch{report.push({protocol,target:new URL(url).hostname,failed:true});}
   }
  report.push({protocol,traffic:await backend.stats()});
  }catch{report.push({protocol,startupFailed:true});}finally{await s.closeAllConnections();await backend.disconnect();}
 }
 fs.writeFileSync('qa/chromium-network.json',JSON.stringify(report,null,2));console.log(JSON.stringify(report));app.quit();
}).catch(()=>app.exit(1));
