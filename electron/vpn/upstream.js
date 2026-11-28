'use strict';
const net = require('net');
const run = require('util').promisify(require('child_process').execFile);
async function detectInterface(address) {
  if (!net.isIP(address)) throw new Error('Resolve the VPN server before choosing its network adapter.');
  if (process.platform !== 'win32') return null;
  // The input is a validated numeric IP; no profile text enters PowerShell.
  const script = `$ErrorActionPreference='Stop'; $route=Find-NetRoute -RemoteIPAddress '${address}' | Select-Object -First 1; if(!$route.InterfaceAlias){throw 'No upstream interface'}; $route.InterfaceAlias | ConvertTo-Json -Compress`;
  const {stdout} = await run('powershell.exe',['-NoProfile','-NonInteractive','-Command',script],{windowsHide:true,timeout:10000});
  const name = JSON.parse(stdout.replace(/^\uFEFF/,''));
  if (typeof name !== 'string' || !name || /Latch-TUN|neko-tun|sing-tun/i.test(name)) throw new Error('The server route points to another tunnel. Disconnect that VPN before using Full TUN.');
  return name;
}
async function flushDns(onLog) {
  if (process.platform !== 'win32') return;
  try { await run('ipconfig.exe',['/flushdns'],{windowsHide:true,timeout:5000}); }
  catch { onLog?.('Windows DNS cache could not be refreshed; some apps may need to reconnect.'); }
}
module.exports = {detectInterface,flushDns};
