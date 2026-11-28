'use strict';

const { spawn } = require('child_process');
const {waitForPort, stopProcess} = require('./runtime');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { setSystemProxy, clearSystemProxy } = require('./xray');

// Hysteria2 & TUIC backends. Each runs the bundled engine, which exposes a
// local SOCKS/HTTP proxy; Latch points the Windows system proxy at it.

function findBin(name) {
  const p = path.join(process.resourcesPath && __dirname.includes('app.asar') ? process.resourcesPath : path.join(__dirname, '..', '..'), 'bin', name);
  return fs.existsSync(p) ? p : null;
}

function runCore(backend, baseArgs, cfgFile, proxyServer, { onLog, onState } = {}) {
  return new Promise((resolve, reject) => {
    if (!backend.isAvailable()) return reject(new Error(backend.installHint()));
    onLog?.(`Starting ${path.basename(backend.exe)}…`);
    const proc = spawn(backend.exe, [...baseArgs, cfgFile], { cwd: path.dirname(backend.exe), windowsHide: true });
    backend.proc = proc;
    backend.configFile = cfgFile;
    let settled = false;
    const onData = (b) => b.toString().split(/\r?\n/).forEach((l) => l.trim() && onLog?.(l.trim()));
    proc.stdout.on('data', onData);
    proc.stderr.on('data', onData);
    proc.on('error', (e) => { if (!settled) { settled = true; reject(e); } });
    proc.on('exit', (c) => {
      onState?.('disconnected');
      onLog?.(`Engine exited (code ${c}).`);
      backend.proc = null;
      if (!settled) { settled = true; reject(new Error(`Engine exited before starting (code ${c}).`)); }
    });
    (async () => {
      if (settled || !backend.proc) return;
      try {
        await waitForPort(proxyServer.includes('10809') ? 10809 : 10808, () => backend.proc === proc && !settled);
        if (settled || backend.proc !== proc) return;
        await setSystemProxy(proxyServer, onLog);
        if (backend.proc !== proc) { await clearSystemProxy(onLog); return; }
        settled = true;
        onState?.('connected');
        resolve({});
      } catch (e) { settled = true; reject(e); }
    })();
  });
}

async function stopCore(backend, { onLog } = {}) {
  try { await clearSystemProxy(onLog); } catch (e) { onLog?.(`Proxy cleanup warning: ${e.message}`); }
  await stopProcess(backend.proc);
  backend.proc = null;
  if (backend.configFile) fs.rmSync(backend.configFile, {force:true});
}

function tmpFile(prefix, name, ext) {
  const safe = 'latch-' + require('crypto').randomUUID();
  return path.join(os.tmpdir(), `latch-${prefix}-${safe}.${ext}`);
}

class HysteriaBackend {
  constructor() { this.exe = findBin('hysteria.exe'); this.proc = null; }
  isAvailable() { this.exe = this.exe || findBin('hysteria.exe'); return !!this.exe; }
  installHint() { return 'Hysteria engine missing (bin/hysteria.exe).'; }
  _cfg(uri, name) {
    const u = new URL(uri.replace(/^hy2:\/\//, 'hysteria2://'));
    const insecure = u.searchParams.get('insecure') === '1';
    const sni = u.searchParams.get('sni') || u.hostname;
    const auth = decodeURIComponent(u.username || u.searchParams.get('auth') || '');
    const yaml = [
      `server: ${JSON.stringify(`${u.hostname}:${u.port || 443}`)}`,
      `auth: ${JSON.stringify(auth)}`,
      `tls:`,
      `  sni: ${JSON.stringify(sni)}`,
      `  insecure: ${insecure}`,
      `socks5:`,
      `  listen: 127.0.0.1:10808`,
      `http:`,
      `  listen: 127.0.0.1:10809`,
      ``,
    ].join('\n');
    const file = tmpFile('hy', name, 'yaml');
    fs.writeFileSync(file, yaml);
    return file;
  }
  connect(uri, name, opts) { return runCore(this, ['client', '-c'], this._cfg(uri, name), '127.0.0.1:10809', opts); }
  async disconnect(opts) { return stopCore(this, opts); }
  async stats() { return null; }
}

class TuicBackend {
  constructor() { this.exe = findBin('tuic.exe'); this.proc = null; }
  isAvailable() { this.exe = this.exe || findBin('tuic.exe'); return !!this.exe; }
  installHint() { return 'TUIC engine missing (bin/tuic.exe).'; }
  _cfg(uri, name) {
    const u = new URL(uri);
    const cfg = {
      relay: {
        server: `${u.hostname}:${u.port || 443}`,
        uuid: decodeURIComponent(u.username),
        password: decodeURIComponent(u.password || ''),
        congestion_control: u.searchParams.get('congestion_control') || 'bbr',
        alpn: (u.searchParams.get('alpn') || 'h3').split(','),
      },
      local: { server: '127.0.0.1:10808' },
      log_level: 'warn',
    };
    const file = tmpFile('tuic', name, 'json');
    fs.writeFileSync(file, JSON.stringify(cfg, null, 2));
    return file;
  }
  connect(uri, name, opts) { return runCore(this, ['-c'], this._cfg(uri, name), 'socks=127.0.0.1:10808', opts); }
  async disconnect(opts) { return stopCore(this, opts); }
  async stats() { return null; }
}

module.exports = { HysteriaBackend, TuicBackend };
