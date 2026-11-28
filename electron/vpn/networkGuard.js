'use strict';
const {execFile} = require('child_process');
const run = require('util').promisify(execFile);
async function inspectNetwork() {
  if (process.platform !== 'win32') return { elevated: true, tunnels: [], proxy: null };
  const script = `$identity=[Security.Principal.WindowsIdentity]::GetCurrent(); $principal=New-Object Security.Principal.WindowsPrincipal($identity); $routes=Get-NetRoute -ErrorAction Stop | Where-Object { $_.DestinationPrefix -in @('0.0.0.0/0','0.0.0.0/1','128.0.0.0/1','::/0','::/1','8000::/1') }; $tunnels=@($routes | ForEach-Object {Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue} | Where-Object { $_.Status -eq 'Up' -and ($_.Name+' '+$_.InterfaceDescription) -match 'sing-tun|wintun|wireguard|amnezia|neko|clash|tun[0-9-]|openvpn|tap-windows' } | Select-Object -ExpandProperty Name -Unique); $p=Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'; @{ elevated=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator); tunnels=$tunnels; proxy= $(if($p.ProxyEnable -eq 1){$p.ProxyServer}else{$null}) } | ConvertTo-Json -Compress`;
  const {stdout} = await run('powershell.exe',['-NoProfile','-NonInteractive','-Command',script],{windowsHide:true,timeout:10000});
  return JSON.parse(stdout.replace(/^\uFEFF/,''));
}
function checkNetwork(state, {mode='proxy', native=false}={}) {
  if (state.tunnels?.length) throw new Error(`Another VPN is active (${state.tunnels.join(', ')}). Disconnect it before starting Latch to avoid conflicting routes.`);
  if ((mode === 'tun' || native) && !state.elevated) throw new Error('Full TUN requires administrator rights. Use Restart as administrator, then connect again.');
  if (state.proxy && !native) throw new Error(`Another system proxy is enabled (${state.proxy}). Turn it off in its client before starting Latch.`);
}
module.exports={inspectNetwork,checkNetwork};
