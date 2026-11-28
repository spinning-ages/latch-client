const fs=require('fs'),path=require('path'),net=require('net');
const {SingBoxBackend,toOutbound}=require('../../electron/vpn/singbox');
const {probeProxy}=require('../../electron/vpn/probe');
(async()=>{
 const nekoray=process.env.NEKORAY_DIR||process.argv[2];
 if(!nekoray){console.error('Usage: NEKORAY_DIR=<path> node compare-latency.cjs');process.exitCode=1;return;}
 const root=path.join(process.env.APPDATA,'latch','latch');
 const state=JSON.parse(fs.readFileSync(path.join(root,'state.json')));
 const profile=state.profiles.find(p=>p.id===state.settings.lastProfileId&&p.protocol==='trojan')||state.profiles.find(p=>p.protocol==='trojan');
 const raw=fs.readFileSync(path.join(root,'profiles',profile.id+'.conf'),'utf8'),out=toOutbound(raw);
 const n=JSON.parse(fs.readFileSync(path.join(nekoray,'config','groups','nekobox.json')));
 const bean=JSON.parse(fs.readFileSync(path.join(nekoray,'config','profiles','1.json'))).bean;
 if(bean.addr!==out.server||Number(bean.port)!==out.server_port||bean.pass!==out.password)throw new Error('Profiles differ');
 const server=net.createServer();await new Promise(r=>server.listen(0,'127.0.0.1',r));const port=server.address().port;await new Promise(r=>server.close(r));
 const backend=new SingBoxBackend(),report={sameServer:true,sameCredentials:true,target:state.settings.testUrl,samples:[],nekoPort:n.inbound_socks_port};
 try{await backend.connect(raw,'Comparison',{settings:{connectionMode:'manual',localPort:port,testUrl:state.settings.testUrl}});
 for(let i=0;i<10;i++){
  const pair={};for(const name of i%2?['neko','latch']:['latch','neko']){try{pair[name]=await probeProxy(name==='latch'?port:n.inbound_socks_port,state.settings.testUrl);}catch{pair[name]={failed:true};}}
  report.samples.push(pair);
 }
 }finally{await backend.disconnect();fs.writeFileSync('qa/latency-comparison.json',JSON.stringify(report,null,2));}
 console.log(JSON.stringify(report));
})().catch(()=>{console.error('Comparable-profile test unavailable; no credentials logged.');process.exitCode=1;});
