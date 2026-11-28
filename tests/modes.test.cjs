const {test}=require('node:test');const assert=require('node:assert/strict');const fs=require('fs'),os=require('os'),path=require('path'),http=require('http'),net=require('net');
const {execFileSync}=require('child_process');
const {buildConfig,toOutbound,SingBoxBackend,binPath}=require('../electron/vpn/singbox');
const {checkNetwork}=require('../electron/vpn/networkGuard');
const {VpnManager}=require('../electron/vpn/manager');
const Store=require('../electron/store');
const {BufferedLog}=require('../electron/logger');
const uuid='00000000-0000-0000-0000-000000000001';
test('Full TUN config captures IPv4/IPv6, DNS and prevents routing loops',()=>{
 const config=buildConfig(toOutbound('trojan://test@192.0.2.1:443?sni=example.com'),{mode:'tun',splitTunnel:{mode:'exclude',ips:['192.168.1.0/24']}});
 const tun=config.inbounds[0];assert.equal(tun.type,'tun');assert.equal(tun.auto_route,true);assert.equal(tun.strict_route,true);assert.equal(tun.address.length,2);
 assert.equal(config.route.auto_detect_interface,true);assert.equal(config.dns.servers[0].detour,'proxy');assert.ok(config.route.rules.some(r=>r.action==='hijack-dns'));
 assert.ok(config.route.rules.some(r=>r.outbound==='direct'&&r.ip_cidr));
});
test('Installed sing-box validates generated configs for all proxy protocols',()=>{
 const links=[`trojan://test@192.0.2.1:443?sni=example.com`,`vless://${uuid}@192.0.2.1:443?security=tls&sni=example.com&type=ws&path=%2Fvpn`,
 'vmess://'+Buffer.from(JSON.stringify({add:'192.0.2.1',port:443,id:uuid,net:'tcp',tls:'tls',sni:'example.com'})).toString('base64'),
 'ss://'+Buffer.from('aes-128-gcm:password').toString('base64')+'@192.0.2.1:8388',`tuic://${uuid}:password@192.0.2.1:443?sni=example.com`,`hy2://password@192.0.2.1:443?sni=example.com`,'socks5://user:pass@192.0.2.1:1080','https://user:pass@192.0.2.1:443'];
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'latch-schema-'));
 try{for(const uri of links){for(const mode of ['proxy','tun','manual']){const file=path.join(dir,'config.json');fs.writeFileSync(file,JSON.stringify(buildConfig(toOutbound(uri),{mode})));execFileSync(binPath(),['check','-c',file],{windowsHide:true,stdio:'pipe'});}}}
 finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('Network preflight rejects another VPN or proxy and missing administrator rights',()=>{
 assert.throws(()=>checkNetwork({elevated:true,tunnels:['neko-tun'],proxy:null},{mode:'tun'}),/Another VPN/);
 assert.throws(()=>checkNetwork({elevated:false,tunnels:[],proxy:null},{mode:'tun'}),/administrator/);
 assert.throws(()=>checkNetwork({elevated:true,tunnels:[],proxy:'127.0.0.1:2080'},{mode:'proxy'}),/Another system proxy/);
 assert.doesNotThrow(()=>checkNetwork({elevated:false,tunnels:[],proxy:null},{mode:'proxy'}));
});
test('Startup and service preferences reject incompatible combinations and persist',()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'latch-prefs-'));try{
 const store=new Store(dir);assert.equal(store.getSettings().connectionMode,'proxy');assert.equal(store.getSettings().autoStart,false);
 assert.throws(()=>store.updateSettings({serviceMode:true}));assert.throws(()=>store.updateSettings({autoConnect:true}));assert.throws(()=>store.updateSettings({localPort:80}));
 assert.throws(()=>store.updateSettings({testUrl:'http://example.com'}));
 const p=store.addProfile({name:'Fixture',protocol:'trojan',raw:'fixture'});store.updateSettings({startupProfileId:p.id,autoConnect:true,connectionMode:'tun',serviceMode:true,retryLimit:4});
 assert.equal(new Store(dir).getSettings().serviceMode,true);store.removeProfile(p.id);assert.equal(store.getSettings().autoConnect,false);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('Logging flood is bounded and nonblocking',async()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'latch-logs-'));const log=new BufferedLog(path.join(dir,'log.txt'));
 try{for(let i=0;i<100000;i++)log.write('fixture '+i);assert.equal(log.queue.length,200);await log.close();assert.ok(fs.statSync(log.file).size<100000);}
 finally{await log.close();fs.rmSync(dir,{recursive:true,force:true});}
});
async function freePort(){const server=net.createServer();await new Promise(r=>server.listen(0,'127.0.0.1',r));const port=server.address().port;await new Promise(r=>server.close(r));return port;}
test('A real engine rejects a failed upstream before changing Windows proxy',async()=>{
 const upstream=http.createServer();let attempts=0;
 upstream.on('connect',(_req,socket)=>{attempts++;socket.end('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n');});
 await new Promise(r=>upstream.listen(0,'127.0.0.1',r));
 const before=execFileSync('reg',['query','HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings','/v','ProxyServer'],{encoding:'utf8',windowsHide:true});
 const localPort=await freePort();const backend=new SingBoxBackend();const manager=new VpnManager({backends:{http:backend},getSettings:()=>({connectionMode:'proxy',localPort})});
 try{
 await assert.rejects(manager.connect({profileId:'fixture',name:'Local failure fixture',protocol:'http',configText:`http://127.0.0.1:${upstream.address().port}`,splitTunnel:{mode:'off'}}));
 assert.equal(manager.state,'error');assert.equal(backend.proc,null);assert.ok(attempts>0);
 const after=execFileSync('reg',['query','HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings','/v','ProxyServer'],{encoding:'utf8',windowsHide:true});assert.equal(after,before);
 }finally{await backend.disconnect();await new Promise(r=>upstream.close(r));}
});
test('A self-referential local proxy is rejected without spawning an engine',async()=>{
 const backend=new SingBoxBackend();await assert.rejects(backend.connect('socks5://127.0.0.1:10808','Loop',{settings:{localPort:10808}}),/traffic loop/);assert.equal(backend.proc,null);
});
test('Certificate pin parsing and exact-certificate authentication fail closed',()=>{
 const {parsePins,pinnedPem}=require('../electron/vpn/certificate');const crypto=require('crypto');
 const raw=Buffer.from('test certificate bytes'),pin=crypto.createHash('sha256').update(raw).digest('hex');
 assert.deepEqual(parsePins('trojan://test@example.com?pcs='+pin),[pin]);
 assert.throws(()=>parsePins('trojan://test@example.com?pcs=bad'),/64 hexadecimal/);
 assert.match(pinnedPem({raw},[pin]),/BEGIN CERTIFICATE/);
 assert.throws(()=>pinnedPem({raw},['a'.repeat(64)]),/does not match/);
});
test('Cancellation during a pending preflight never launches the backend',async()=>{
 let release,starts=0;const gate=new Promise(r=>release=r);
 const backend={isAvailable:()=>true,connect:async()=>{starts++},disconnect:async()=>{},stats:async()=>null};
 const manager=new VpnManager({backends:{http:backend},preflight:()=>gate});
 const attempt=manager.connect({profileId:'p',name:'Fixture',protocol:'http',configText:'http://192.0.2.1'});
 await manager.disconnect();release();await attempt;assert.equal(starts,0);assert.equal(manager.state,'disconnected');
});
test('Service wrapper uses a fixed executable, manual startup and bounded logs',()=>{
 const xml=require('../electron/vpn/service').xml();assert.match(xml,/<startmode>Manual/);assert.match(xml,/<executable>%BASE%\\sing-box.exe/);assert.match(xml,/<keepFiles>2/);assert.ok(!xml.includes('<interactive'));
});
test('Crash watchdog stops only its own matching engine process',async()=>{
 const {spawn}=require('child_process');const token='latch-watchdog-fixture-'+require('crypto').randomUUID();
 const child=spawn(process.execPath,['-e','setInterval(()=>{},1000)',token],{windowsHide:true,stdio:'ignore'});
 await new Promise((resolve,reject)=>{child.once('spawn',resolve);child.once('error',reject)});
 const watchdog=spawn(process.execPath,[path.join(__dirname,'..','electron/vpn/watchdog.cjs'),String(process.pid),String(child.pid),process.execPath,token],{windowsHide:true,stdio:['pipe','ignore','pipe']});
 try{
  const stopped=new Promise((resolve,reject)=>{const timeout=setTimeout(()=>reject(new Error('watchdog did not stop fixture')),10000);child.once('exit',()=>{clearTimeout(timeout);resolve()})});
  watchdog.stdin.end();await stopped;assert.notEqual(child.exitCode,null);
 }finally{child.kill();watchdog.kill();}
});

test('Proxy routing sends excluded networks directly and included networks upstream',async()=>{
 let directRequests=0,upstreamRequests=0;
 const target=http.createServer((_req,res)=>{directRequests++;res.end('direct-route-ok');});
 const upstream=http.createServer((_req,res)=>{upstreamRequests++;res.writeHead(502);res.end();});
 upstream.on('connect',(_req,s)=>{upstreamRequests++;s.end('HTTP/1.1 502 Bad Gateway\r\n\r\n');});
 await new Promise(r=>target.listen(0,'127.0.0.1',r));await new Promise(r=>upstream.listen(0,'127.0.0.1',r));
 const port=await freePort(),backend=new SingBoxBackend();
 try { for(const [mode,ips,expected] of [['exclude',['127.0.0.1'],200],['include',['192.0.2.0/24'],200],['include',['127.0.0.1'],502],['advanced',[],200]]) {
   const config=buildConfig(toOutbound('http://127.0.0.1:'+upstream.address().port),{mode:'manual',localPort:port,splitTunnel:{mode,ips,final:'block',rules:[{type:'ip_cidr',value:'127.0.0.1',action:'direct'},{type:'ip_cidr',value:'127.0.0.1',action:'block'}]}});
   assert.ok(config.route.rules.findIndex(r=>r.action==='resolve')<config.route.rules.findIndex(r=>r.ip_cidr));
   await backend._start(config,{},new AbortController().signal);
   const beforeDirect=directRequests,beforeUpstream=upstreamRequests;
   const status=await new Promise((resolve,reject)=>{const req=http.get({host:'127.0.0.1',port,agent:false,path:'http://127.0.0.1:'+target.address().port+'/'},res=>{res.resume();resolve(res.statusCode)});req.setTimeout(3000,()=>req.destroy(new Error('Timeout')));req.on('error',e=>expected===502 && e.code==='ECONNRESET'?resolve(502):reject(e));});
   assert.equal(status,expected);
   if(expected===200){assert.equal(directRequests,beforeDirect+1);assert.equal(upstreamRequests,beforeUpstream);}
   else {assert.equal(directRequests,beforeDirect);assert.ok(upstreamRequests>beforeUpstream);}
   await backend.disconnect();
 } } finally {await backend.disconnect();await new Promise(r=>target.close(r));await new Promise(r=>upstream.close(r));}
});
test('Latency checks coalesce and disconnect suppresses stale results',async t=>{
 const probe=require('../electron/vpn/probe');let release,calls=0;
 t.mock.method(probe,'probeProxy',()=>{calls++;return new Promise(r=>release=r)});
 const manager=new VpnManager();manager.state='connected';manager.active={mode:'proxy'};
 let emissions=0;manager.on('latency',()=>emissions++);
 const first=manager.measureLatency(),second=manager.measureLatency();assert.equal(calls,1);
 manager._stopStats();release();await Promise.all([first,second]);assert.equal(emissions,0);
 t.mock.method(probe,'probeProxy',async()=>{});
 const result=await manager.measureLatency();assert.ok(result.milliseconds>=1);assert.equal(emissions,1);
});

test('Advanced routing validates values, persists order and compiles supported engine rules',()=>{
 const {validateRouting,compileRouting}=require('../electron/vpn/routing');
 const rules=[
  {type:'domain_suffix',value:'Example.com',action:'direct'},
  {type:'domain',value:'blocked.example.com',action:'block'},
  {type:'domain_keyword',value:'video',action:'proxy'},
  {type:'ip_cidr',value:'2001:db8::/32,192.0.2.0/24',action:'proxy'},
  {type:'process_name',value:'firefox.exe',action:'direct'},
  {type:'process_path',value:'C:\\Apps\\client.exe',action:'proxy'},
  {type:'port',value:'443,8000-9000',network:'tcp',action:'direct'},
  {type:'network',value:'udp',action:'block'},
  {type:'private',value:'',action:'direct'},
  {type:'domain',value:'disabled.example.com',action:'block',enabled:false}];
 const routing=validateRouting({rules,final:'block'});assert.equal(routing.rules[0].value,'example.com');
 const compiled=compileRouting(routing);assert.deepEqual(compiled.rules[0].domain_suffix,['example.com']);assert.equal(compiled.rules.at(-1).action,'reject');assert.ok(!JSON.stringify(compiled).includes('disabled.example.com'));
 for(const bad of [{type:'port',value:'0'},{type:'port',value:'9000-8000'},{type:'ip_cidr',value:'::/129'},{type:'domain',value:'https://example.com'},{type:'process_path',value:'relative.exe'}])assert.throws(()=>validateRouting({rules:[{action:'direct',...bad}]}));
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'latch-routing-'));
 try {const store=new Store(dir);store.updateSplitTunnel({mode:'advanced',...routing});assert.deepEqual(new Store(dir).getSplitTunnel().rules,routing.rules);
 for(const mode of ['tun','proxy','manual']) {const config=buildConfig(toOutbound('trojan://test@192.0.2.1:443'),{mode,splitTunnel:{mode:'advanced',...routing}});const file=path.join(dir,'config.json');fs.writeFileSync(file,JSON.stringify(config));execFileSync(binPath(),['check','-c',file],{windowsHide:true,stdio:'pipe'});}
 } finally {fs.rmSync(dir,{recursive:true,force:true});}
});
test('Advanced application rules reject proxy-only mode before starting an engine',async()=>{
 let starts=0;const backend={isAvailable:()=>true,connect:async()=>starts++};
 const manager=new VpnManager({backends:{http:backend},getSettings:()=>({connectionMode:'proxy'})});
 await assert.rejects(manager.connect({protocol:'http',splitTunnel:{mode:'advanced',rules:[{type:'process_name',value:'app.exe',action:'direct'}]}}),/Full TUN/);assert.equal(starts,0);
});

test('Full TUN does not inspect game payloads when domain rules are absent',()=>{
 const outbound=toOutbound('trojan://test@192.0.2.1:443');
 for(const splitTunnel of [{mode:'off'},{mode:'exclude',ips:['192.168.0.0/16']},{mode:'advanced',rules:[{type:'port',value:'443',action:'direct'}]}]){
 const config=buildConfig(outbound,{mode:'tun',splitTunnel});assert.ok(!config.route.rules.some(r=>r.action==='sniff'));assert.ok(config.route.rules.some(r=>r.port===53&&r.action==='hijack-dns'));
 }
 const config=buildConfig(outbound,{mode:'tun',splitTunnel:{mode:'advanced',rules:[{type:'domain_suffix',value:'example.com',action:'direct'}]}});
 const sniff=config.route.rules.find(r=>r.action==='sniff');assert.deepEqual(sniff.sniffer,['http','tls','quic']);assert.equal(sniff.timeout,'100ms');
});

test('Full TUN retains the physical upstream chosen before installing routes',()=>{
 const config=buildConfig(toOutbound('trojan://test@192.0.2.1:443'),{mode:'tun',defaultInterface:'Ethernet'});
 assert.equal(config.route.default_interface,'Ethernet');assert.equal(config.route.auto_detect_interface,undefined);
 const file=path.join(os.tmpdir(),'latch-bound-'+process.pid+'.json');
 try {fs.writeFileSync(file,JSON.stringify(config));execFileSync(binPath(),['check','-c',file],{windowsHide:true,stdio:'pipe'});}finally{fs.rmSync(file,{force:true});}
});

test('TUN compatibility defaults reject IPv6 without letting it bypass the VPN',()=>{
 const out=toOutbound('trojan://test@192.0.2.1:443');const config=buildConfig(out,{mode:'tun'});
 assert.equal(config.inbounds[0].stack,'gvisor');assert.equal(config.inbounds[0].mtu,1400);assert.equal(config.dns.strategy,'ipv4_only');
 assert.ok(config.inbounds[0].address.some(a=>a.includes(':')));assert.ok(config.route.rules.some(r=>r.ip_version===6&&r.action==='reject'));
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'latch-compat-'));
 try {for(const stack of ['gvisor','mixed','system']) for(const tunIPv6 of [false,true]) {
 const cfg=buildConfig(out,{mode:'tun',tunStack:stack,tunMtu:1280,tunIPv6});if(tunIPv6)assert.ok(!cfg.route.rules.some(r=>r.ip_version===6&&r.action==='reject'));
 const file=path.join(dir,'config.json');fs.writeFileSync(file,JSON.stringify(cfg));execFileSync(binPath(),['check','-c',file],{windowsHide:true,stdio:'pipe'});
 }const store=new Store(dir);assert.throws(()=>store.updateSettings({tunMtu:1200}));assert.throws(()=>store.updateSettings({tunStack:'unknown'}));assert.throws(()=>store.updateSettings({tunIPv6:'true'}));store.updateSettings({tunStack:'system',tunIPv6:true,tunMtu:1500});assert.equal(new Store(dir).getSettings().tunStack,'system');
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
test('Repeated Windows routing failures stop Full TUN and restore a disconnected state',async t=>{
 const probe=require('../electron/vpn/probe');t.mock.method(probe,'probeDirect',async()=>{throw new Error('network down')});
 let stops=0;const backend={isAvailable:()=>true,connect:async()=>{},disconnect:async()=>{stops++},stats:async()=>null};
 const manager=new VpnManager({backends:{test:backend},getSettings:()=>({connectionMode:'tun'})});manager._startStats=()=>{};
 await manager.connect({protocol:'test',profileId:'fixture',splitTunnel:{mode:'off'}});
 await manager.measureLatency();assert.equal(manager.state,'connected');await manager.measureLatency();await new Promise(r=>setImmediate(r));
 assert.equal(manager.state,'error');assert.equal(manager.active,null);assert.ok(stops>0);
});

test('Real engine traffic counters include completed transfers and require authentication',async()=>{
 const payload=Buffer.alloc(128*1024,97),target=http.createServer((_req,res)=>res.end(payload));await new Promise(r=>target.listen(0,'127.0.0.1',r));
 const backend=new SingBoxBackend(),port=await freePort();
 try{await backend._start(buildConfig(toOutbound('http://127.0.0.1:1'),{mode:'manual',localPort:port,splitTunnel:{mode:'exclude',ips:['127.0.0.1']}}),{},new AbortController().signal);
 const endpoint=backend.telemetry;assert.ok(endpoint.secret.length>=64);
 const status=await new Promise((resolve,reject)=>http.get({host:'127.0.0.1',port:endpoint.port,path:'/connections',agent:false},res=>{res.resume();resolve(res.statusCode)}).on('error',reject));assert.equal(status,401);
 const before=await backend.stats();
 await new Promise((resolve,reject)=>http.get({host:'127.0.0.1',port,path:'http://127.0.0.1:'+target.address().port+'/',agent:false},res=>{let bytes=0;res.on('data',chunk=>bytes+=chunk.length);res.on('end',()=>{assert.equal(bytes,payload.length);resolve()});res.on('error',reject)}).on('error',reject));
 const after=await backend.stats();assert.ok(after.rx-before.rx>=payload.length);assert.ok(after.tx>before.tx);
 await backend.disconnect();assert.equal(backend.telemetry,null);
 }finally{await backend.disconnect();await new Promise(r=>target.close(r));}
});
test('Subscriptions decode Base64 and refresh without deleting the active server or losing old data on errors',async()=>{
 const {parseFeed,download}=require('../electron/subscriptions');
 const uri='trojan://secret@192.0.2.1:443#First',next='trojan://other@192.0.2.2:443#Second';
 const feed=parseFeed(Buffer.from(uri+'\n'+uri+'\nssr://unsupported').toString('base64'));assert.equal(feed.entries.length,1);assert.equal(feed.skipped,1);assert.throws(()=>parseFeed('<html>Error</html>'));
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'latch-subscriptions-'));
 try{const store=new Store(dir),id=store.addSubscription({name:'Fixture',url:'https://example.invalid/sub/private-token',intervalHours:4});
 store.syncSubscription(id,feed);const original=store.listProfiles()[0];store.syncSubscription(id,parseFeed(uri.replace('#First','#Renamed')));assert.equal(store.listProfiles()[0].id,original.id);assert.equal(store.listProfiles()[0].name,'Renamed');
 store.syncSubscription(id,parseFeed(next),original.id);assert.equal(store.listProfiles().length,2);assert.ok(store.listProfiles().find(p=>p.id===original.id).subscriptionOrphan);assert.throws(()=>store.removeSubscription(id,original.id));
 store.subscriptionFailed(id,'Server unavailable');assert.equal(store.listProfiles().length,2);assert.ok(!JSON.stringify(store.listSubscriptions()).includes('private-token'));
 store.syncSubscription(id,parseFeed(next));assert.equal(store.listProfiles().length,1);store.removeSubscription(id);assert.equal(store.listProfiles().length,0);
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
 const server=http.createServer((_req,res)=>{res.setHeader('subscription-userinfo','upload=10; download=20; total=100; expire=2000000000');res.end(Buffer.from(uri).toString('base64'))});await new Promise(r=>server.listen(0,'127.0.0.1',r));
 try{const result=await download('http://127.0.0.1:'+server.address().port+'/feed');assert.equal(result.entries.length,1);assert.equal(result.userInfo.total,100);}finally{await new Promise(r=>server.close(r));}
});
