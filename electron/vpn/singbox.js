'use strict';
const fs=require('fs'),path=require('path'),os=require('os'),dns=require('dns').promises;
const {spawn,execFile}=require('child_process');
const run=require('util').promisify(execFile);
const {buildOutbound,setSystemProxy,clearSystemProxy}=require('./xray');
const {stopProcess}=require('./runtime');
const {probeProxy,probeDirect}=require('./probe');
const {parsePins,fetchPinnedCertificate}=require('./certificate');
function binPath(){return path.join(process.resourcesPath&&__dirname.includes('app.asar')?process.resourcesPath:path.join(__dirname,'../..'),'bin','sing-box','sing-box.exe');}
function toOutbound(uri){
  const u=new URL(uri),q=u.searchParams;
  if(/^(hy2|hysteria2|tuic):/.test(u.protocol)){
    const tuic=u.protocol==='tuic:';
    const out={type:tuic?'tuic':'hysteria2',tag:'proxy',server:u.hostname.replace(/^\[|\]$/g,''),server_port:Number(u.port)||443,tls:{enabled:true,server_name:q.get('sni')||u.hostname,insecure:q.get('insecure')==='1'}};
    if(tuic){out.uuid=decodeURIComponent(u.username);out.password=decodeURIComponent(u.password);out.congestion_control=q.get('congestion_control')||'bbr';out.tls.alpn=(q.get('alpn')||'h3').split(',');}
    else {out.password=decodeURIComponent(u.username+(u.password?':'+u.password:''));if(q.get('obfs'))out.obfs={type:q.get('obfs'),password:q.get('obfs-password')||''};}
    return out;
  }
  const x=buildOutbound(uri),s=(x.settings.vnext||x.settings.servers)[0],user=s.users?.[0];
  if (x.protocol === 'vless' && user.encryption && user.encryption !== 'none') throw new Error('This VLESS encryption variant is not supported by the current engine.');
  const out={type:x.protocol,tag:'proxy',server:s.address.replace(/^\[|\]$/g,''),server_port:s.port};
  if(['vless','vmess'].includes(x.protocol)){out.uuid=user.id;if(x.protocol==='vmess'){out.security=user.security;out.alter_id=user.alterId;}else if(user.flow)out.flow=user.flow;}
  if(s.password!==undefined)out.password=s.password;
  if(s.method)out.method=s.method;
  if(['socks','http'].includes(x.protocol)&&user){out.username=user.user;out.password=user.pass;}
  const stream=x.streamSettings;
  if(stream){
    if(stream.security==='tls'||stream.security==='reality'){
      const t=stream.tlsSettings||stream.realitySettings;
      out.tls={enabled:true,server_name:t.serverName||out.server,insecure:false};
      if(t.fingerprint)out.tls.utls={enabled:true,fingerprint:t.fingerprint};
      if(stream.security==='reality')out.tls.reality={enabled:true,public_key:t.publicKey,short_id:t.shortId};
      if(q.get('alpn'))out.tls.alpn=q.get('alpn').split(',');
    }
    const network=stream.network||'tcp';
    if(network==='ws')out.transport={type:'ws',path:stream.wsSettings.path,headers:stream.wsSettings.headers};
    else if(network==='grpc')out.transport={type:'grpc',service_name:stream.grpcSettings.serviceName};
    else if(['h2','http'].includes(network))out.transport={type:'http',path:stream.httpSettings.path,host:stream.httpSettings.host};
    else if(!['tcp','raw'].includes(network))throw new Error(`Transport ${network} is not supported by this engine. No network settings were changed.`);
  }
  return out;
}
function buildConfig(outbound,options={}){
  const mode=options.mode||'proxy',port=options.localPort||10808;
  const inbounds=[{type:'mixed',tag:'local',listen:'127.0.0.1',listen_port:port}];
  const rules=[];
  const split=options.splitTunnel;
  const ipv4Only = mode === 'tun' && options.tunIPv6 !== true;
  if(mode==='tun'){
    inbounds.unshift({type:'tun',tag:'tun',interface_name:'Latch-TUN',address:['172.29.255.1/30','fdfe:dcba:9876::1/126'],stack:options.tunStack||'gvisor',mtu:options.tunMtu||1400,auto_route:true,strict_route:true,dns_mode:'hijack'});
    // DNS can be recognised by destination port without buffering game traffic.
    rules.push({port:53,action:'hijack-dns'});
    // Keep IPv6 captured so it cannot bypass the VPN, but reject immediately
    // when the remote server cannot carry it. Applications can fall back to IPv4.
    if (ipv4Only) rules.push({ip_version:6,action:'reject'});
    const domainRules = split?.mode === 'advanced' && split.rules?.some(r => r.enabled !== false && r.type.startsWith('domain'));
    if (domainRules) rules.push({action:'sniff',sniffer:['http','tls','quic'],timeout:'100ms'});
  }
  const advanced = split?.mode === 'advanced' ? require('./routing').compileRouting(split) : null;
  if (advanced) rules.push(...advanced.rules);
  if (['include','exclude'].includes(split?.mode) && split.ips?.length) rules.push({action:'resolve'});
  if(split?.mode==='exclude'&&split.ips?.length)rules.push({ip_cidr:split.ips.map(ip=>ip.includes('/')?ip:ip+'/32'),action:'route',outbound:'direct'});
  if(split?.mode==='include'&&split.ips?.length)rules.push({ip_cidr:split.ips.map(ip=>ip.includes('/')?ip:ip+'/32'),action:'route',outbound:'proxy'});
  const servers=[{type:'https',tag:'remote',server:'1.1.1.1',tls:{enabled:true,server_name:'cloudflare-dns.com'},detour:'proxy'}];
  if(options.serviceMode)servers.push({type:'https',tag:'bootstrap',server:'1.1.1.1',tls:{enabled:true,server_name:'cloudflare-dns.com'},detour:'direct'});
  return {log:{level:'info',timestamp:false},dns:{servers,final:'remote',...(ipv4Only ? {strategy:'ipv4_only'} : {})},inbounds,outbounds:[outbound,{type:'direct',tag:'direct'}],route:{...(options.defaultInterface ? {default_interface:options.defaultInterface} : {auto_detect_interface:true}),default_domain_resolver:ipv4Only ? {server:'remote',strategy:'ipv4_only'} : 'remote',rules,final:advanced ? advanced.final : split?.mode==='include'?'direct':'proxy'}};
}
class SingBoxBackend{
  constructor(){this.exe=binPath();this.proc=null;this.controller=null;this.ownsProxy=false;}
  isAvailable(){return fs.existsSync(this.exe);}
  installHint(){return 'The bundled sing-box engine is missing.';}
  async _start(config,{onLog,onState},signal){
    signal.throwIfAborted();
    this.telemetry ||= await require('./telemetry').createEndpoint();
    config.experimental={...config.experimental,clash_api:require('./telemetry').apiConfig(this.telemetry)};
    this.configFile=path.join(os.tmpdir(),'latch-'+require('crypto').randomUUID()+'.json');
    fs.writeFileSync(this.configFile,JSON.stringify(config));
    await run(this.exe,['check','-c',this.configFile],{windowsHide:true,timeout:10000});
    signal.throwIfAborted();
    return new Promise((resolve,reject)=>{
      const proc=spawn(this.exe,['run','-c',this.configFile],{cwd:path.dirname(this.exe),windowsHide:true});this.proc=proc;
      let watchdog;
      proc.once('spawn',()=>{
        watchdog=spawn(process.execPath,[path.join(__dirname,'watchdog.cjs'),String(process.pid),String(proc.pid),this.exe,this.configFile],{env:{...process.env,ELECTRON_RUN_AS_NODE:'1'},stdio:['pipe','ignore','ignore'],windowsHide:true});
        watchdog.on('error',()=>onLog?.('Engine crash watchdog could not start.'));
        watchdog.stdin.on('error',()=>{});
      });
      let started=false,buffer='';
      const timer=setTimeout(()=>{reject(new Error('Connection engine startup timed out.'));proc.kill();},15000);
      const abort=()=>proc.kill();signal.addEventListener('abort',abort,{once:true});
      const data=chunk=>{buffer+=chunk.toString();const lines=buffer.split(/\r?\n/);buffer=lines.pop().slice(-8192);for(const line of lines){
        if(/sing-box started/.test(line)&&!started){started=true;clearTimeout(timer);resolve();}
        if(/FATAL|ERROR/.test(line)) { this.lastError=line.replace(/\x1b\[[0-9;]*m/g,'').slice(0,1000); onLog?.(this.lastError); }
      }};
      proc.stdout.on('data',data);proc.stderr.on('data',data);
      proc.once('error',e=>{clearTimeout(timer);reject(e);});
      proc.once('exit',code=>{watchdog?.stdin.end('cancel');clearTimeout(timer);signal.removeEventListener('abort',abort);if(this.proc===proc)this.proc=null;if(!started)reject(new Error(signal.aborted?'Connection cancelled.':`Engine exited before starting (${code}).`));else if(!signal.aborted&&!this.stopping)onState?.('disconnected');});
    });
  }
  async _stopChild(){this.stopping=true;await stopProcess(this.proc);this.proc=null;if(this.configFile)fs.rmSync(this.configFile,{force:true});this.stopping=false;}
  async connect(uri,name,{onLog,onState,settings={},splitTunnel,upstreamInterface}={}){
    this.onState = onState;
    this.controller=new AbortController();const signal=this.controller.signal;const opts={onLog,onState};
    this.lastError = null;
    const outbound=toOutbound(uri);
    const serverHost = outbound.server;
    // Resolve the server before TUN/DNS redirection, preserving its TLS name.
    if(!require('net').isIP(outbound.server))outbound.server=(await dns.lookup(outbound.server,{family:4})).address;
    signal.throwIfAborted();
    const pins = parsePins(uri);
    if (pins.length) {
      if (!outbound.tls?.enabled || outbound.tls.reality) throw new Error('Certificate pinning requires ordinary TLS.');
      const pem = await fetchPinnedCertificate(outbound, pins, signal);
      const crypto = require('crypto');
      const certificate = new crypto.X509Certificate(pem);
      const publicKey = certificate.publicKey.export({ type: 'spki', format: 'der' });
      outbound.tls.certificate_public_key_sha256 = [crypto.createHash('sha256').update(publicKey).digest('base64')];
      outbound.tls.insecure = false;
      onLog?.('Server certificate fingerprint verified.');
    }
    const mode=settings.connectionMode||'proxy',localPort=settings.localPort||10808;
    // Capture the real server route before TUN adds its own default routes.
    // Auto-detection alone may later switch to the newly created TUN adapter.
    const defaultInterface = upstreamInterface || (mode === 'tun' ? await require('./upstream').detectInterface(outbound.server) : null);
    signal.throwIfAborted();
    if (['127.0.0.1','::1'].includes(outbound.server) && outbound.server_port === localPort) throw new Error('The server points to Latch’s own local proxy port. Choose a different server or local port to avoid a traffic loop.');
    await this._start(buildConfig(outbound,{mode:'proxy',localPort,defaultInterface}),opts,signal);
    onLog?.('Checking an HTTPS request through the selected server…');
    try { await probeProxy(localPort,settings.testUrl,signal); }
    catch(e) { await new Promise(r=>setTimeout(r,50)); throw new Error(this.lastError || e.message); }
    onLog?.('HTTPS connection check passed.');
    if (mode !== 'tun' && splitTunnel?.mode && splitTunnel.mode !== 'off') {
      await this._stopChild();signal.throwIfAborted();
      await this._start(buildConfig(outbound,{mode,localPort,splitTunnel,defaultInterface}),opts,signal);
    }
    if(mode==='tun'){
      this.tunActive = true;
      await this._stopChild();signal.throwIfAborted();
      const tunnelOutbound = settings.serviceMode && !require('net').isIP(serverHost)
        ? {...outbound, server:serverHost, domain_resolver:'bootstrap'} : outbound;
      const config=buildConfig(tunnelOutbound,{mode,localPort,splitTunnel,serviceMode:settings.serviceMode,defaultInterface,tunStack:settings.tunStack,tunMtu:settings.tunMtu,tunIPv6:settings.tunIPv6});
      config.experimental={clash_api:require('./telemetry').apiConfig(this.telemetry)};
      if(settings.serviceMode){
        const service=require('./service');await service.start(config,{name,protocol:toOutbound(uri).type,profileId:settings.profileId,telemetry:this.telemetry},settings);this.serviceActive=true;
      }else await this._start(config,opts,signal);
      await require('./upstream').flushDns(onLog);
      // A custom allowlist may intentionally block the check URL. The server
      // already passed the isolated proxy check above; do not undo valid rules.
      if (splitTunnel?.mode !== 'advanced') await probeDirect(settings.testUrl,signal);
      else onLog?.('Advanced routing applied. HTTPS ping follows these rules and may be blocked by them.');
      if (this.serviceActive) await require('./service').configure(settings);
      onLog?.(`Full TUN enabled: ${config.inbounds[0].stack}, MTU ${config.inbounds[0].mtu}, ${settings.tunIPv6 ? 'IPv4/IPv6' : 'IPv4; IPv6 rejected'}, DNS protected.`);
    }else if(mode==='proxy'){
      signal.throwIfAborted();this.ownsProxy=true;await setSystemProxy('127.0.0.1:'+localPort,onLog);
    }else onLog?.(`Local HTTP/SOCKS proxy ready at 127.0.0.1:${localPort}. Windows proxy settings were not changed.`);
    signal.throwIfAborted();
  }
  async disconnect({onLog}={}){
    this.controller?.abort();
    if(this.serviceActive){await require('./service').stop();this.serviceActive=false;}
    if(this.ownsProxy){await clearSystemProxy(onLog);this.ownsProxy=false;}
    await this._stopChild();
    this.telemetry=null;
    if (this.tunActive) { this.tunActive = false; await require('./upstream').flushDns(onLog); }
  }
  async stats(){
    if (this.serviceActive && Date.now() - (this.lastServiceCheck || 0) > 5000) {
      this.lastServiceCheck = Date.now();
      const status = await require('./service').status();
      if (!status.running) this.onState?.('disconnected');
    }
    return require('./telemetry').readTotals(this.telemetry);
  }
}
module.exports={SingBoxBackend,toOutbound,buildConfig,binPath};
