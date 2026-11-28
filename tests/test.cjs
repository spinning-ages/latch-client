const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('fs'),os=require('os'),path=require('path');
const {VpnManager}=require('../electron/vpn/manager');
const parser=require('../electron/vpn/configParser');
const {buildOutbound}=require('../electron/vpn/xray');
const Store=require('../electron/store');
const {prefixToMask}=require('../electron/vpn/splitTunnel');
test('URI metadata handles VMess, IPv6 and custom names',()=>{
 const v=Buffer.from(JSON.stringify({add:'vpn.example',port:443,id:'id',ps:'Office'})).toString('base64');
 assert.equal(parser.parseUri('vmess://'+v).name,'Office');
 assert.equal(parser.parseUri('vless://id@[::1]:443#Home').name,'Home');
 assert.throws(()=>parser.parse('garbage'));
 assert.throws(()=>parser.parseUri('vless://id@host:99999'));
});
test('Trojan defaults to TLS and Shadowsocks preserves colons',()=>{
 assert.equal(buildOutbound('trojan://password@example.com:443').streamSettings.security,'tls');
 const auth=Buffer.from('aes-256-gcm:pass:word').toString('base64');
 const target=buildOutbound('ss://'+auth+'@[::1]:8388#Test').settings.servers[0];
 assert.equal(target.password,'pass:word'); assert.equal(target.address,'::1');
});
test('CIDR zero is valid; malformed rules rejected; config never copied into metadata',()=>{
 assert.equal(prefixToMask(0),'0.0.0.0'); assert.equal(prefixToMask(32),'255.255.255.255');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'latch-test-'));
 try {
  const store=new Store(dir); const p=store.addProfile({name:'Test',protocol:'wireguard',raw:'private-key'});
  store.getProfile(p.id); store.updateSettings({theme:'light'});
  assert.ok(!fs.readFileSync(store.file,'utf8').includes('private-key'));
  assert.throws(()=>store.updateSplitTunnel({ips:['1.2.3.999/24']}));
  assert.throws(()=>store.updateSplitTunnel({ips:['1.2.3.4/-1']}));
  assert.throws(()=>store.updateSettings({killSwitch:true}));
 } finally {fs.rmSync(dir,{recursive:true,force:true});}
});
test('cancel during backend startup cannot become connected',async()=>{
 let finish, stopped=0;
 const backend={isAvailable:()=>true,connect:()=>new Promise(r=>finish=r),disconnect:async()=>{stopped++;finish?.();},stats:async()=>null};
 const vpn=new VpnManager({backends:{test:backend}});
 const connecting=vpn.connect({profileId:'1',name:'Test',protocol:'test',configText:''});
 const stopping=vpn.disconnect(); await Promise.all([connecting,stopping]);
 assert.equal(vpn.state,'disconnected'); assert.equal(vpn.active,null); assert.ok(stopped>=1);
});
test('failed connection cleans up backend and exposes error',async()=>{
 let stopped=false;
 const backend={isAvailable:()=>true,connect:async()=>{throw new Error('failed')},disconnect:async()=>{stopped=true}};
 const vpn=new VpnManager({backends:{test:backend}});
 await assert.rejects(vpn.connect({profileId:'1',name:'Test',protocol:'test',configText:''}));
 assert.equal(vpn.state,'error');assert.equal(stopped,true);assert.equal(vpn.active,null);
});
test('unexpected engine exit cleans up then reconnects when enabled',async()=>{
 let callback, attempts=0,stops=0;
 const backend={isAvailable:()=>true,connect:async(_c,_n,{onState})=>{attempts++;callback=onState;},disconnect:async()=>{stops++},stats:async()=>null};
 const vpn=new VpnManager({backends:{test:backend},getSettings:()=>({autoReconnect:true})});
 try {
  await vpn.connect({profileId:'1',name:'Test',protocol:'test',configText:''});callback('disconnected');
  await new Promise(r=>setTimeout(r,3150));
  assert.equal(attempts,2);assert.equal(vpn.state,'connected');assert.ok(stops>0);
 }finally{await vpn.disconnect();}
});

test('Late exit from an old engine cannot disconnect a newer connection',async()=>{
 const callbacks=[];const backend={isAvailable:()=>true,connect:async(_c,_n,{onState})=>callbacks.push(onState),disconnect:async()=>{},stats:async()=>null};
 const vpn=new VpnManager({backends:{test:backend}});
 try {await vpn.connect({profileId:'a',name:'A',protocol:'test'});await vpn.connect({profileId:'b',name:'B',protocol:'test'});callbacks[0]('disconnected');await new Promise(r=>setImmediate(r));assert.equal(vpn.state,'connected');assert.equal(vpn.active.profileId,'b');} finally {await vpn.disconnect();}
});
test('Slow statistics requests never pile up and cannot publish after disconnect',async()=>{
 let resolve,calls=0,emissions=0;const backend={isAvailable:()=>true,connect:async()=>{},disconnect:async()=>{},stats:()=>{calls++;return new Promise(r=>resolve=r)}};
 const vpn=new VpnManager({backends:{test:backend}});vpn.on('stats',()=>emissions++);
 try {await vpn.connect({profileId:'a',name:'A',protocol:'test'});await new Promise(r=>setTimeout(r,2200));assert.equal(calls,1);await vpn.disconnect();resolve({rx:1,tx:1});await new Promise(r=>setImmediate(r));assert.equal(emissions,0);}finally {resolve?.(null);await vpn.disconnect();}
});

test('Profile edits validate before replacing data, preserve IDs and detach subscription copies',()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'latch-editor-'));
 try{
 const store=new Store(dir),raw='trojan://secret@192.0.2.1:443#Original';
 const p=store.addProfile({...parser.parseUri(raw),raw});store.updateSettings({startupProfileId:p.id});
 assert.throws(()=>store.updateProfile(p.id,{name:'Bad',raw:'not a config'}));assert.equal(store.getProfile(p.id).raw,raw);
 const edited=store.updateProfile(p.id,{name:'Renamed',raw:'trojan://new@192.0.2.2:8443#Changed'});
 assert.equal(edited.id,p.id);assert.equal(edited.name,'Renamed');assert.equal(edited.endpoint,'192.0.2.2:8443');assert.equal(store.getSettings().startupProfileId,p.id);
 const managed=store.addProfile({...parser.parseUri(raw),raw,subscriptionId:'feed',subscriptionKey:'key'});
 const copy=store.updateProfile(managed.id,{name:'Manual',raw:'trojan://different@192.0.2.3:443'});
 assert.notEqual(copy.id,managed.id);assert.equal(copy.subscriptionId,undefined);assert.equal(store.getProfile(managed.id).raw,raw);
 assert.ok(!fs.readFileSync(store.file,'utf8').includes('trojan://'));
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
});
