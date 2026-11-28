'use strict';
const net=require('net'),http=require('http'),crypto=require('crypto');
async function createEndpoint(){
  const server=net.createServer();
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
  const port=server.address().port;
  await new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve()));
  return {port,secret:crypto.randomBytes(32).toString('hex')};
}
function apiConfig(endpoint){
  return {external_controller:'127.0.0.1:'+endpoint.port,secret:endpoint.secret,access_control_allow_origin:['http://latch.invalid'],access_control_allow_private_network:false};
}
function readTotals(endpoint){
  if(!endpoint)return Promise.resolve(null);
  return new Promise((resolve,reject)=>{
    let done=false,size=0,body='';
    const finish=(error,value)=>{if(done)return;done=true;clearTimeout(timer);req.destroy();error?reject(error):resolve(value);};
    const req=http.get({host:'127.0.0.1',port:endpoint.port,path:'/connections',agent:false,headers:{Authorization:'Bearer '+endpoint.secret}},res=>{
      if(res.statusCode!==200){res.destroy();return finish(new Error('Traffic statistics are unavailable.'));}
      res.setEncoding('utf8');
      res.on('data',chunk=>{size+=Buffer.byteLength(chunk);if(size>2*1024*1024){res.destroy();finish(new Error('Traffic statistics response exceeded its limit.'));}else body+=chunk;});
      res.once('error',error=>finish(error));
      res.once('end',()=>{
        try {const data=JSON.parse(body);if(!Number.isSafeInteger(data.downloadTotal)||data.downloadTotal<0||!Number.isSafeInteger(data.uploadTotal)||data.uploadTotal<0)throw new Error('Invalid traffic counters.');finish(null,{rx:data.downloadTotal,tx:data.uploadTotal});}
        catch(error){finish(error);}
      });
    });
    const timer=setTimeout(()=>finish(new Error('Traffic statistics timed out.')),800);
    req.once('error',error=>finish(error));
  });
}
module.exports={createEndpoint,apiConfig,readTotals};
