'use strict';
const fs=require('fs');
class BufferedLog{
 constructor(file){this.file=file;this.queue=[];this.busy=false;this.timer=setInterval(()=>this.flush(),500);this.timer.unref();}
 write(message){if(this.queue.length<200)this.queue.push(`[${new Date().toISOString()}] ${String(message).slice(0,2000)}\n`);}
 async flush(){if(this.busy||!this.queue.length)return;this.busy=true;const data=this.queue.splice(0).join('');try{const info=await fs.promises.stat(this.file).catch(()=>null);if(info?.size>2*1024*1024){await fs.promises.rm(this.file+'.1',{force:true});await fs.promises.rename(this.file,this.file+'.1');}await fs.promises.appendFile(this.file,data);}catch{}finally{this.busy=false;}}
 async close(){clearInterval(this.timer);while(this.busy)await new Promise(r=>setTimeout(r,20));await this.flush();}
}
module.exports={BufferedLog};
