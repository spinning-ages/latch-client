'use strict';
const crypto=require('crypto');
const parser=require('./vpn/configParser');
function validateUrl(value){
  let url;try{url=new URL(String(value).trim());}catch{throw new Error('Enter a valid subscription URL.');}
  if(!['http:','https:'].includes(url.protocol)||url.username||url.password)throw new Error('Use an HTTP or HTTPS subscription link without a username or password.');
  if(url.href.length>8192)throw new Error('Subscription URL is too long.');
  return url.href;
}
function parseFeed(text){
  let content=String(text).replace(/^\uFEFF/,'').trim();
  if(!content.includes('://')&&/^[A-Za-z0-9+/_=\s-]+$/.test(content))content=Buffer.from(content.replace(/\s/g,''),'base64').toString('utf8');
  const entries=[],seen=new Set();let skipped=0;
  for(const line of content.split(/\r?\n/).map(x=>x.trim()).filter(x=>x&&!x.startsWith('#'))){
    if(entries.length>=500)throw new Error('A subscription can contain at most 500 servers.');
    try{
      const parsed=parser.parseUri(line);
      if(parsed.protocol==='unknown')throw new Error('Unsupported protocol');
      require('./vpn/singbox').toOutbound(line);
      const key=crypto.createHash('sha256').update(line.split('#')[0]).digest('hex');
      if(seen.has(key))continue;seen.add(key);
      entries.push({...parsed,raw:line,key,name:parsed.name||parsed.server||'Server'});
    }catch{skipped++;}
  }
  if(!entries.length)throw new Error('No supported servers found. Use a V2Ray/v2rayN subscription containing share links, as plain text or Base64. Clash YAML and sing-box JSON subscriptions are not supported.');
  return {entries,skipped};
}
async function download(url,fetcher){
  validateUrl(url);
  if(typeof fetcher!=='function')return downloadNode(url);
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),15000);
  try{
    const response=await fetcher(url,{signal:controller.signal,headers:{'User-Agent':'Latch/1.4','Accept':'text/plain, */*'},redirect:'follow'});
    if(!response.ok)throw new Error('Subscription server returned HTTP '+response.status+'.');
    const reader=response.body.getReader(),chunks=[];let bytes=0;
    while(true){const {done,value}=await reader.read();if(done)break;bytes+=value.byteLength;if(bytes>2*1024*1024){await reader.cancel();throw new Error('Subscription exceeds the 2 MB limit.');}chunks.push(Buffer.from(value));}
    const parsed=parseFeed(Buffer.concat(chunks).toString('utf8')),userInfo={};
    for(const item of (response.headers.get('subscription-userinfo')||'').split(';')){const [key,value]=item.trim().split('=');if(['upload','download','total','expire'].includes(key)&&/^\d+$/.test(value||'')){const n=Number(value);if(Number.isSafeInteger(n))userInfo[key]=n;}}
    return {...parsed,userInfo};
  }catch(e){
    if(e.message?.startsWith('Subscription ')||e.message?.startsWith('No supported ')||e.message?.startsWith('A subscription '))throw e;
    throw new Error('Could not download the subscription. Check the URL and your connection; existing servers were kept.');
  }finally{clearTimeout(timer);}
}
function downloadNode(url,redirects=0){
  return new Promise((resolve,reject)=>{
    if(redirects>5)return reject(new Error('Too many subscription redirects.'));
    const target=new URL(url),client=target.protocol==='https:'?require('https'):require('http');
    const req=client.get(target,{headers:{'User-Agent':'Latch/1.5','Accept':'text/plain, */*'},timeout:15000},res=>{
      if([301,302,303,307,308].includes(res.statusCode)&&res.headers.location){
        res.resume();return resolve(downloadNode(new URL(res.headers.location,target).href,redirects+1));
      }
      if(res.statusCode<200||res.statusCode>=300){res.resume();return reject(new Error('Subscription server returned HTTP '+res.statusCode+'.'));}
      const chunks=[];let bytes=0,failed=false;
      res.on('data',chunk=>{if(failed)return;bytes+=chunk.length;if(bytes>2*1024*1024){failed=true;req.destroy();return reject(new Error('Subscription exceeds the 2 MB limit.'));}chunks.push(chunk);});
      res.on('error',error=>{if(!failed){failed=true;reject(error);}});
      res.on('end',()=>{if(failed)return;try{
        const parsed=parseFeed(Buffer.concat(chunks).toString('utf8')),userInfo={};
        const header=Array.isArray(res.headers['subscription-userinfo'])?res.headers['subscription-userinfo'][0]:(res.headers['subscription-userinfo']||'');
        for(const item of header.split(';')){const [key,value]=item.trim().split('=');if(['upload','download','total','expire'].includes(key)&&/^\d+$/.test(value||'')){const n=Number(value);if(Number.isSafeInteger(n))userInfo[key]=n;}}
        resolve({...parsed,userInfo});
      }catch(error){reject(error);}});
    });
    req.on('timeout',()=>req.destroy(new Error('Subscription request timed out.')));
    req.on('error',()=>{if(redirects===0)reject(new Error('Could not download the subscription. Check the URL and your connection; existing servers were kept.'));else reject(new Error('Could not download the subscription.'));});
  });
}
module.exports={validateUrl,parseFeed,download};
