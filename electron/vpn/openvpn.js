'use strict';

const { spawn } = require('child_process');
const {stopProcess} = require('./runtime');
const fs = require('fs');
const os = require('os');
const path = require('path');

// OpenVPN backend. Spawns the openvpn.exe process directly with --config.
// Connecting a TUN/TAP adapter requires elevation; main.js relaunches the
// app elevated so the spawned process inherits the rights it needs.

function findOpenVpnExe() {
  const candidates = [
    // Bundled with Latch — preinstalled, always preferred.
    path.join(process.resourcesPath && __dirname.includes('app.asar') ? process.resourcesPath : path.join(__dirname, '..', '..'), 'bin', 'openvpn', 'openvpn.exe'),
    path.join(process.env['ProgramFiles'] || 'C:/Program Files', 'OpenVPN', 'bin', 'openvpn.exe'),
    path.join(process.env['ProgramFiles(x86)'] || 'C:/Program Files (x86)', 'OpenVPN', 'bin', 'openvpn.exe'),
    path.join(process.env['ProgramFiles'] || 'C:/Program Files', 'OpenVPN Connect', 'core', 'openvpn.exe'),
  ];
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  return null;
}

class OpenVpnBackend {
  constructor() {
    this.exe = findOpenVpnExe();
    this.proc = null;
  }

  isAvailable() {
    this.exe = this.exe || findOpenVpnExe();
    return !!this.exe;
  }

  installHint() {
    return 'OpenVPN is not installed. Download the community edition from https://openvpn.net/community-downloads/ (provides openvpn.exe).';
  }

  _writeTempConfig(configText, name) {
    const safe = 'latch-' + require('crypto').randomUUID();
    const file = path.join(os.tmpdir(), `${safe}.ovpn`);
    this.configFile = file;
    fs.writeFileSync(file, configText, { encoding: 'utf8' });
    return file;
  }

  connect(configText, name, { onLog, onState } = {}) {
    return new Promise((resolve, reject) => {
      if (!this.isAvailable()) {
        return reject(new Error(this.installHint()));
      }
      const file = this._writeTempConfig(configText, name);
      onLog?.('Starting OpenVPN process…');
      // Force the bundled Wintun driver so no separate TAP adapter install is
      // needed (openvpn.exe loads wintun.dll from its own directory).
      const args = ['--config', file, '--verb', '3'];
      if (!/^\s*dev\s+tap/im.test(configText)) {
        args.push('--windows-driver', 'wintun');
      }
      const proc = spawn(this.exe, args, {
        cwd: path.dirname(this.exe),
        windowsHide: true,
      });
      this.proc = proc;
      let settled = false;
      const timeout = setTimeout(() => {
        if (!settled) { settled = true; proc.kill(); reject(new Error('OpenVPN connection timed out after 45 seconds.')); }
      }, 45000);
      const finish = () => clearTimeout(timeout);
      proc.once('exit', finish);
      proc.once('error', finish);

      const handle = (buf) => {
        const text = buf.toString();
        text.split(/\r?\n/).forEach((l) => l.trim() && onLog?.(l.trim()));
        if (/Initialization Sequence Completed/i.test(text)) {
          onState?.('connected');
          if (!settled) {
            settled = true;
            finish();
            resolve({ pid: proc.pid });
          }
        }
        if (/AUTH_FAILED|TLS Error|Cannot resolve host/i.test(text) && !settled) {
          settled = true;
          finish();
          proc.kill();
          reject(new Error('OpenVPN failed: ' + text.trim().split(/\r?\n/).pop()));
        }
      };

      proc.stdout.on('data', handle);
      proc.stderr.on('data', handle);
      proc.on('error', (e) => {
        if (!settled) {
          settled = true;
          reject(e);
        }
      });
      proc.on('exit', (code) => {
        onState?.('disconnected');
        onLog?.(`OpenVPN exited (code ${code}).`);
        this.proc = null;
        if (!settled) {
          settled = true;
          reject(new Error(`OpenVPN exited before connecting (code ${code}).`));
        }
      });
    });
  }

  async disconnect({ onLog } = {}) {
    if (!this.proc) return;
    onLog?.('Stopping OpenVPN…');
    await stopProcess(this.proc);
    this.proc = null;
    if (this.configFile) fs.rmSync(this.configFile, {force:true});
  }

  async stats() {
    return null; // OpenVPN management interface needed for byte counts; omitted.
  }
}

module.exports = { OpenVpnBackend, findOpenVpnExe };
