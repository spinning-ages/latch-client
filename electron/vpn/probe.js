'use strict';
const http=require('http'),tls=require('tls');
// A real HTTPS request through the local proxy, before changing Windows routing.
function probeProxy(port, url='https://cp.cloudflare.com/generate_204', signal) {
  const target=new URL(url);
  if(target.protocol!=='https:'||target.username||target.password) throw new Error('Connection check URL must be HTTPS without credentials.');
  return new Promise((resolve,reject)=>{
    const started=performance.now();
    let socket,secure,done=false,requestStarted;
    const finish=(err)=>{if(done)return;done=true;const now=performance.now();clearTimeout(timer);signal?.removeEventListener('abort',abort);req.destroy();secure?.destroy();socket?.destroy();err?reject(err):resolve({requestMs:Math.max(1,Math.round(now-requestStarted)),totalMs:Math.max(1,Math.round(now-started))});};
    const abort=()=>finish(new Error('Connection cancelled.'));
    const timer=setTimeout(()=>finish(new Error('Server did not pass the HTTPS connection check within 12 seconds. Network settings were not changed.')),12000);
    const req=http.request({host:'127.0.0.1',port,agent:false,method:'CONNECT',path:target.host+(!target.port?':443':''),headers:{Host:target.host}});
    req.once('error',e=>finish(e));
    req.once('connect',(res,s,head)=>{
      socket=s;
      if(res.statusCode!==200)return finish(new Error('Proxy rejected the connection check.'));
      if(head.length)s.unshift(head);
      secure=tls.connect({socket:s,servername:target.hostname,rejectUnauthorized:true},()=>{requestStarted=performance.now();secure.write(`HEAD ${target.pathname+target.search} HTTP/1.1\r\nHost: ${target.host}\r\nConnection: close\r\n\r\n`);});
      let response='';
      secure.on('data',chunk=>{response+=chunk.toString();if(response.includes('\r\n')){const code=Number(response.match(/^HTTP\/1\.[01] (\d+)/)?.[1]);finish(code>=200&&code<400?null:new Error(`Connection check returned HTTP ${code||'invalid response'}.`));}});
      secure.once('error',e=>finish(new Error('TLS connection check failed: '+e.message)));
      secure.once('end',()=>{if(!done)finish(new Error('Connection check ended without a response.'));});
    });
    signal?.addEventListener('abort',abort,{once:true});
    if(signal?.aborted)return abort();
    req.end();
  });
}
function probeDirect(url='https://cp.cloudflare.com/generate_204', signal) {
  return new Promise((resolve,reject)=>{
    const started=performance.now();let requestStarted=started;
    let done=false,timer;
    const finish=(err,result)=>{if(done)return;done=true;clearTimeout(timer);err?reject(err):resolve(result);};
    const req=require('https').request(url,{method:'HEAD',agent:false,signal,timeout:12000},res=>{
      const now=performance.now();
      if(res.statusCode>=200&&res.statusCode<400)finish(null,{requestMs:Math.max(1,Math.round(now-requestStarted)),totalMs:Math.max(1,Math.round(now-started))});
      else finish(new Error(`TUN connection check returned HTTP ${res.statusCode}.`));
      res.destroy();
    });
    timer=setTimeout(()=>{const error=new Error('TUN routing check timed out.');finish(error);req.destroy(error);},12000);
    req.once('timeout',()=>req.destroy(new Error('TUN routing check timed out.')));
    req.once('error',error=>finish(error));
    req.once('socket',socket=>socket.once('secureConnect',()=>{requestStarted=performance.now();}));
    req.end();
  });
}
module.exports={probeProxy,probeDirect};
