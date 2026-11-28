'use strict';
const tls=require('tls'),crypto=require('crypto');
function parsePins(uri){
 const q=new URL(uri).searchParams;const value=q.get('pcs')||q.get('pinnedPeerCertSha256')||q.get('pinSHA256');
 if(!value)return [];
 return value.split(',').map(pin=>{const hex=pin.replace(/:/g,'').trim().toLowerCase();if(!/^[a-f0-9]{64}$/.test(hex))throw new Error('Certificate fingerprint must contain exactly 64 hexadecimal characters.');return hex;});
}
function pinnedPem(cert,pins){
 const visited=new Set();let current=cert;
 while(current?.raw){
  const digest=crypto.createHash('sha256').update(current.raw).digest('hex');
  if(visited.has(digest))break;visited.add(digest);
  if(pins.includes(digest))return '-----BEGIN CERTIFICATE-----\n'+current.raw.toString('base64').match(/.{1,64}/g).join('\n')+'\n-----END CERTIFICATE-----\n';
  current=current.issuerCertificate;
 }
 throw new Error('The server certificate does not match the fingerprint in this profile. Connection stopped.');
}
// Retrieve the peer chain without sending application data, authenticate the exact
// certificate SHA-256 from the imported link. The caller pins the public key of
// this authenticated certificate in sing-box; it never trusts an unverified key.
function fetchPinnedCertificate({server,server_port,tls:options},pins,signal){
 return new Promise((resolve,reject)=>{
  let done=false;
  const servername = require('net').isIP(options.server_name) ? undefined : options.server_name;
  const socket=tls.connect({host:server,port:server_port,servername,rejectUnauthorized:false});
  const finish=(err,value)=>{if(done)return;done=true;clearTimeout(timer);signal?.removeEventListener('abort',abort);socket.destroy();err?reject(err):resolve(value);};
  const abort=()=>finish(new Error('Connection cancelled.'));
  const timer=setTimeout(()=>finish(new Error('Timed out while verifying the server certificate fingerprint.')),8000);
  socket.once('secureConnect',()=>{try{finish(null,pinnedPem(socket.getPeerCertificate(true),pins));}catch(e){finish(e);}});
  socket.once('error',e=>finish(e));signal?.addEventListener('abort',abort,{once:true});if(signal?.aborted)abort();
 });
}
module.exports={parsePins,pinnedPem,fetchPinnedCertificate};
