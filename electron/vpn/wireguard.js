'use strict';

const { spawn, execFile } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const util = require('util');

const execFileP = util.promisify(execFile);

// WireGuard backend for Windows. Uses the official wireguard.exe tunnel
// service mechanism:  wireguard.exe /installtunnelservice <conf>
// This installs the tunnel as a Windows service (requires elevation) and is
// the same path the official WireGuard UI uses, so it is genuinely functional.

function findWireGuardExe() {
  const candidates = [
    // Bundled with Latch — preferred if present.
    path.join(process.resourcesPath && __dirname.includes('app.asar') ? process.resourcesPath : path.join(__dirname, '..', '..'), 'bin', 'wireguard.exe'),
    path.join(process.env['ProgramFiles'] || 'C:/Program Files', 'WireGuard', 'wireguard.exe'),
    path.join(process.env['ProgramFiles(x86)'] || 'C:/Program Files (x86)', 'WireGuard', 'wireguard.exe'),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

function findWgExe() {
  const candidates = [
    path.join(process.resourcesPath && __dirname.includes('app.asar') ? process.resourcesPath : path.join(__dirname, '..', '..'), 'bin', 'wg.exe'),
    path.join(process.env['ProgramFiles'] || 'C:/Program Files', 'WireGuard', 'wg.exe'),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

class WireGuardBackend {
  constructor() {
    this.exe = findWireGuardExe();
    this.wg = findWgExe();
    this.tunnelName = null;
  }

  isAvailable() {
    this.exe = this.exe || findWireGuardExe();
    return !!this.exe;
  }

  installHint() {
    return 'WireGuard is not installed. Download it from https://www.wireguard.com/install/ (the official Windows installer provides wireguard.exe).';
  }

  // Tunnel name is derived from the config file's base name on Windows.
  _writeTempConfig(configText, name) {
    const safe = 'latch-' + require('crypto').randomUUID().slice(0, 8);
    const file = path.join(os.tmpdir(), `${safe}.conf`);
    fs.writeFileSync(file, configText, { encoding: 'utf8' });
    this.configFile = file;
    return { file, name: safe };
  }

  async connect(configText, name, { onLog, onState } = {}) {
    this.onState = onState;
    if (!this.isAvailable()) {
      throw new Error(this.installHint());
    }
    // Refuse to fake success: a second full-tunnel WireGuard cannot take over
    // routing while another VPN (e.g. AmneziaWG) already owns the default route.
    const conflict = await this._fullTunnelConflict();
    if (conflict) {
      throw new Error(`Another VPN holds the default route: "${conflict}". Disconnect it first — two full-tunnel WireGuard connections can't run at once.`);
    }

    const { file, name: tname } = this._writeTempConfig(configText, name);
    this.tunnelName = tname;
    onLog?.(`Installing WireGuard tunnel service "${tname}"…`);
    // Requires admin. We attempt directly; main.js elevates the whole app.
    try {
      await execFileP(this.exe, ['/installtunnelservice', file]);
    } catch (e) {
      this.tunnelName = null;
      if (/access is denied|elevation|administrator|5/i.test(e.message)) {
        throw new Error('Administrator rights required — click “Relaunch elevated” in the top banner, then connect again.');
      }
      throw e;
    }
    onLog?.('Service installed; waiting for handshake…');

    // Verify the tunnel actually completed a handshake — otherwise we'd be
    // reporting a fake "connected" while no traffic flows.
    const ok = await this._waitHandshake(tname, onLog);
    if (!ok) {
      try { await execFileP(this.exe, ['/uninstalltunnelservice', tname]); } catch { /* ignore */ }
      this.tunnelName = null;
      throw new Error('Tunnel installed but no handshake — server unreachable, wrong keys, or another VPN owns the route (e.g. AmneziaWG must be stopped first).');
    }
    onLog?.('Handshake OK — tunnel is up.');
    return { tunnelName: tname };
  }

  // Returns the alias of any non-Latch VPN adapter that currently owns a
  // default route, or null. Used to detect an active full-tunnel VPN.
  async _fullTunnelConflict() {
    try {
      const cmd = "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | ForEach-Object { (Get-NetAdapter -InterfaceIndex $_.ifIndex -ErrorAction SilentlyContinue).Name } | Sort-Object -Unique";
      const { stdout } = await execFileP('powershell', ['-NoProfile', '-NonInteractive', '-Command', cmd]);
      const aliases = stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
      return aliases.find((a) => /amnezia|wireguard|wintun|\bwg\b|\btun\b/i.test(a)) || null;
    } catch {
      return null;
    }
  }

  async _waitHandshake(tname, onLog) {
    this.wg = this.wg || findWgExe();
    if (!this.wg) throw new Error('wg.exe is required to verify the WireGuard connection.');
    let last = '';
    for (let i = 0; i < 12; i++) {
      await new Promise((r) => setTimeout(r, 700));
      try {
        if (i === 0) {
          const { stdout: ifs } = await execFileP(this.wg, ['show', 'interfaces']);
          onLog?.(`wg interfaces: [${ifs.trim()}]`);
        }
        const { stdout } = await execFileP(this.wg, ['show', tname]);
        last = stdout.replace(/\s+/g, ' ').trim();
        if (/latest handshake:/i.test(stdout)) {
          onLog?.(`wg up: ${last.slice(0, 220)}`);
          return true;
        }
      } catch (e) {
        onLog?.(`wg show error: ${e.message.split('\n')[0]}`);
      }
    }
    onLog?.(`wg no handshake. dump: ${last.slice(0, 280) || '(empty — interface not found)'}`);
    return false;
  }

  async disconnect({ onLog } = {}) {
    if (!this.tunnelName || !this.exe) return;
    onLog?.(`Removing WireGuard tunnel service "${this.tunnelName}"…`);
    try {
      await execFileP(this.exe, ['/uninstalltunnelservice', this.tunnelName]);
      onLog?.('Tunnel removed.');
    } catch (e) {
      onLog?.(`Disconnect warning: ${e.message}`);
    }
    this.tunnelName = null;
    if (this.configFile) fs.rmSync(this.configFile, { force: true });
  }

  // Live transfer stats via `wg show`. Returns null if unavailable.
  async stats() {
    this.wg = this.wg || findWgExe();
    if (!this.wg || !this.tunnelName) return null;
    try {
      const { stdout } = await execFileP(this.wg, ['show', this.tunnelName, 'transfer']);
      const line = stdout.trim().split(/\r?\n/)[0] || '';
      const parts = line.split(/\s+/);
      return { rx: Number(parts[1]) || 0, tx: Number(parts[2]) || 0 };
    } catch {
      this.onState?.('disconnected');
      return null;
    }
  }
}

module.exports = { WireGuardBackend, findWireGuardExe };
