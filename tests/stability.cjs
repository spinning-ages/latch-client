// Read-only profile access; tests a separate loopback proxy without OS routing changes.
const fs=require('fs'),path=require('path'),net=require('net');
const {SingBoxBackend}=require('../electron/vpn/singbox');
const {probeProxy}=require('../electron/vpn/probe');
async function freePort(){const s=net.createServer();await new Promise(r=>s.listen(0,'127.0.0.1',r));const p=s.address().port;await new Promise(r=>s.close(r));return p;}
(async()=>{
 const dir=path.join(process.env.APPDATA,'latch','latch');
 const saved=JSON.parse(fs.readFileSync(path.join(dir,'state.json'),'utf8'));
 const proxyProfiles=saved.profiles.filter(p=>!['wireguard','openvpn'].includes(p.protocol));
 const profile=proxyProfiles.find(p=>p.id===saved.settings.lastProfileId)||proxyProfiles[0];
 if(!profile)throw new Error('No saved proxy profile available for isolated test.');
 const raw=fs.readFileSync(path.join(dir,'profiles',profile.id+'.conf'),'utf8');
 const backend=new SingBoxBackend(),report={protocol:profile.protocol,cycles:0,success:0,failed:0,latencies:[],requestLatencies:[],engineExits:0};
 const port=await freePort(),started=Date.now();
 try { for(let cycle=0;cycle<3;cycle++){
   await backend.connect(raw,'Stability check',{settings:{connectionMode:'manual',localPort:port,testUrl:saved.settings.testUrl},onState:()=>report.engineExits++});
   report.cycles++;
   for(let i=0;i<10;i++) {try{const timing=await probeProxy(port,saved.settings.testUrl);report.success++;report.latencies.push(timing.totalMs);report.requestLatencies.push(timing.requestMs);}catch{report.failed++;}await new Promise(r=>setTimeout(r,2000));}
   await backend.disconnect();
   if(backend.proc)throw new Error('Engine left running after disconnect.');
   console.log(JSON.stringify({cycle:report.cycles,success:report.success,failed:report.failed}));
 } } finally {await backend.disconnect();report.durationSeconds=Math.round((Date.now()-started)/1000);fs.mkdirSync('qa',{recursive:true});fs.writeFileSync('qa/stability.json',JSON.stringify(report,null,2));}
 console.log(JSON.stringify(report));
})().catch(()=>{console.error('Stability test could not complete; no credentials logged.');process.exitCode=1;});
