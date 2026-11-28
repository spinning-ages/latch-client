// Diagnostic requests through separate loopback listeners; no Windows settings change.
const fs=require('fs'),path=require('path'),net=require('net');
const {SingBoxBackend}=require('../../electron/vpn/singbox');
const {probeProxy}=require('../../electron/vpn/probe');
async function freePort(){const s=net.createServer();await new Promise(r=>s.listen(0,'127.0.0.1',r));const port=s.address().port;await new Promise(r=>s.close(r));return port;}
(async()=>{
 const root=path.join(process.env.APPDATA,'latch','latch'),saved=JSON.parse(fs.readFileSync(path.join(root,'state.json')));
 const targets=['https://cp.cloudflare.com/generate_204','https://chatgpt.com/','https://api.openai.com/v1/models','https://www.google.com/generate_204'];
 const results=[];
 const upstreamInterface=process.argv[2] || undefined;
 for(const protocol of ['vless','trojan']){
  const p=saved.profiles.find(p=>p.protocol===protocol);if(!p)continue;
  const backend=new SingBoxBackend(),port=await freePort();
  try{
   await backend.connect(fs.readFileSync(path.join(root,'profiles',p.id+'.conf'),'utf8'),'Connectivity diagnostic',{upstreamInterface,settings:{connectionMode:'manual',localPort:port,testUrl:saved.settings.testUrl}});
   for(const url of targets){const t=performance.now();try{const timing=await probeProxy(port,url);results.push({protocol,target:new URL(url).hostname,reachable:true,...timing});}catch(e){const status=Number(e.message.match(/returned HTTP (\d+)/)?.[1]);results.push({protocol,target:new URL(url).hostname,reachable:!!status,status:status||null,error:status?'HTTP response received':e.code||'TLS or connection failure',elapsed:Math.round(performance.now()-t)});}}
  }catch{results.push({protocol,startupFailed:true});}finally{await backend.disconnect();}
 }
 fs.writeFileSync('qa/connectivity.json',JSON.stringify(results,null,2));console.log(JSON.stringify(results));
})().catch(()=>{console.error('Diagnostic could not complete.');process.exitCode=1;});
