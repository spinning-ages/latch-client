'use strict';
// This tiny helper waits on a pipe, with no polling. If the UI process dies,
// stop only the engine whose unique config path and executable still match.
const {execFile}=require('child_process');
const [parentText,pidText,exe,config]=process.argv.slice(2);
const parent=Number(parentText),pid=Number(pidText);
if(!Number.isInteger(parent)||!Number.isInteger(pid)||!exe||!config)process.exit(1);
let cancelled=false;
process.stdin.on('data',()=>{cancelled=true;});
process.stdin.on('end',async()=>{
 if(cancelled)return;
 if(process.platform==='win32'){
  const quote=s=>"'"+s.replace(/'/g,"''")+"'";
  const script=`$p=Get-CimInstance Win32_Process -Filter 'ProcessId=${pid}' -ErrorAction SilentlyContinue; if($p -and $p.ExecutablePath -eq ${quote(exe)} -and $p.CommandLine.Contains(${quote(config)})){Stop-Process -Id ${pid} -Force}`;
  await require('util').promisify(execFile)('powershell.exe',['-NoProfile','-NonInteractive','-Command',script],{windowsHide:true,timeout:10000}).catch(()=>{});
 }
 await require('./xray').clearSystemProxy(undefined,parent).catch(()=>{});
});
process.stdin.resume();
