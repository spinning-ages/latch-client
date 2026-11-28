'use strict';

const { spawn, execFile } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');
const util = require('util');
const {waitForPort, stopProcess} = require('./runtime');

const execFileP = util.promisify(execFile);

// Xray-core backend. Supports VLESS / VMess / Trojan / Shadowsocks share links.
// Xray runs a local SOCKS5 + HTTP proxy; Latch points the Windows system proxy
// at it, so proxy-aware traffic (browsers, most apps) is tunneled. On
// disconnect the proxy is cleared.

const SOCKS_PORT = 10808;
const HTTP_PORT = 10809;
const PROXY_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';
let proxySnapshot = null;
const recoveryFile = path.join(process.env.LOCALAPPDATA || os.tmpdir(), 'latch-proxy-recovery.json');

async function readProxyValue(name) {
  try {
    const { stdout } = await execFileP('reg', ['query', PROXY_KEY, '/v', name], { windowsHide: true });
    const match = stdout.match(/REG_(?:SZ|DWORD)\s+(.*)/);
    return match ? match[1].trim() : null;
  } catch { return null; }
}

function findXrayExe() {
  const p = path.join(process.resourcesPath && __dirname.includes('app.asar') ? process.resourcesPath : path.join(__dirname, '..', '..'), 'bin', 'xray', 'xray.exe');
  return fs.existsSync(p) ? p : null;
}

// --- Share-link → Xray outbound -----------------------------------------

function streamSettings(q) {
  const net = q.get('type') || q.get('net') || 'tcp';
  const security = q.get('security') || 'none';
  const ss = { network: net, security };
  if (security === 'tls' || security === 'reality') {
    ss.tlsSettings = { serverName: q.get('sni') || q.get('host') || '', allowInsecure: false };
    if (q.get('fp')) ss.tlsSettings.fingerprint = q.get('fp');
    if (security === 'reality') {
      ss.realitySettings = { serverName: q.get('sni') || '', publicKey: q.get('pbk') || '', shortId: q.get('sid') || '', fingerprint: q.get('fp') || 'chrome' };
      delete ss.tlsSettings;
    }
  }
  if (net === 'ws') ss.wsSettings = { path: q.get('path') || '/', headers: q.get('host') ? { Host: q.get('host') } : {} };
  if (net === 'grpc') ss.grpcSettings = { serviceName: q.get('serviceName') || q.get('path') || '' };
  if (net === 'h2' || net === 'http') ss.httpSettings = { path: q.get('path') || '/', host: q.get('host') ? [q.get('host')] : [] };
  return ss;
}

function parseVless(uri) {
  const u = new URL(uri);
  const q = u.searchParams;
  return {
    protocol: 'vless',
    settings: { vnext: [{ address: u.hostname, port: Number(u.port) || 443, users: [{ id: decodeURIComponent(u.username), encryption: q.get('encryption') || 'none', flow: q.get('flow') || '' }] }] },
    streamSettings: streamSettings(q),
  };
}

function parseTrojan(uri) {
  const u = new URL(uri);
  const q = u.searchParams;
  if (!q.has('security')) q.set('security', 'tls');
  return {
    protocol: 'trojan',
    settings: { servers: [{ address: u.hostname, port: Number(u.port) || 443, password: decodeURIComponent(u.username) }] },
    streamSettings: streamSettings(q),
  };
}

function parseVmess(uri) {
  const json = JSON.parse(Buffer.from(uri.replace(/^vmess:\/\//, ''), 'base64').toString('utf8'));
  const q = new Map(Object.entries({
    type: json.net, security: json.tls === 'tls' || json.tls === true ? 'tls' : 'none', sni: json.sni || json.host,
    host: json.host, path: json.path,
  }));
  // Map plain object to a URLSearchParams-like getter.
  const get = (k) => (q.get(k) != null ? String(q.get(k)) : null);
  return {
    protocol: 'vmess',
    settings: { vnext: [{ address: json.add, port: Number(json.port) || 443, users: [{ id: json.id, alterId: Number(json.aid) || 0, security: json.scy || 'auto' }] }] },
    streamSettings: streamSettings({ get }),
  };
}

function parseShadowsocks(uri) {
  // ss://base64(method:password)@host:port#tag  OR  ss://base64(method:password@host:port)#tag
  let body = uri.slice(5).split('#')[0].split('?')[0];
  if (!body.includes('@')) body = Buffer.from(body, 'base64').toString('utf8');
  const at = body.lastIndexOf('@');
  if (at < 1) throw new Error('Invalid Shadowsocks credentials');
  let credentials = body.slice(0, at);
  if (!credentials.includes(':')) credentials = Buffer.from(credentials, 'base64').toString('utf8');
  const colon = credentials.indexOf(':');
  if (colon < 1) throw new Error('Invalid Shadowsocks method');
  const method = credentials.slice(0, colon);
  const password = decodeURIComponent(credentials.slice(colon + 1));
  const target = new URL('socks://' + body.slice(at + 1));
  const host = target.hostname.replace(/^\[|\]$/g, '');
  const port = target.port;

  return {
    protocol: 'shadowsocks',
    settings: { servers: [{ address: host, port: Number(port) || 8388, method, password }] },
  };
}

function buildOutbound(uri) {
  const u = uri.trim();
  if (u.startsWith('vless://')) return parseVless(u);
  if (u.startsWith('trojan://')) return parseTrojan(u);
  if (u.startsWith('vmess://')) return parseVmess(u);
  if (u.startsWith('ss://')) return parseShadowsocks(u);
  if (/^(socks5?|https?):\/\//.test(u)) {
    const parsed = new URL(u);
    const tls = parsed.protocol === 'https:';
    const protocol = parsed.protocol.startsWith('socks') ? 'socks' : 'http';
    const server = { address: parsed.hostname, port: Number(parsed.port) || (protocol === 'socks' ? 1080 : tls ? 443 : 80) };
    if (parsed.username) server.users = [{ user: decodeURIComponent(parsed.username), pass: decodeURIComponent(parsed.password) }];
    return { protocol, settings: { servers: [server] }, ...(tls ? { streamSettings: { security: 'tls', tlsSettings: { serverName: parsed.hostname } } } : {}) };
  }
  throw new Error('Unsupported share link for Xray.');
}

// --- System proxy (WinINET) ---------------------------------------------

async function setSystemProxy(server, onLog) {
  if (!proxySnapshot) {
    proxySnapshot = { server: await readProxyValue('ProxyServer'), enabled: await readProxyValue('ProxyEnable'), appliedServer: server, ownerPid: process.pid };
    fs.writeFileSync(recoveryFile, JSON.stringify(proxySnapshot));
  }
  await execFileP('reg', ['add', PROXY_KEY, '/v', 'ProxyServer', '/t', 'REG_SZ', '/d', server, '/f']);
  await execFileP('reg', ['add', PROXY_KEY, '/v', 'ProxyEnable', '/t', 'REG_DWORD', '/d', '1', '/f']);
  await refreshProxy();
  onLog?.(`System proxy set to ${server}.`);
}

async function clearSystemProxy(onLog, expectedOwner) {
  if (!proxySnapshot && fs.existsSync(recoveryFile)) proxySnapshot = JSON.parse(fs.readFileSync(recoveryFile, 'utf8'));
  if (!proxySnapshot) return;
  if (expectedOwner && proxySnapshot.ownerPid !== expectedOwner) return;
  const current = await readProxyValue('ProxyServer');
  if (proxySnapshot.appliedServer && current !== proxySnapshot.appliedServer && current !== proxySnapshot.server) {
    fs.rmSync(recoveryFile, { force: true });
    proxySnapshot = null;
    onLog?.('Another application changed the system proxy; its settings were preserved.');
    return;
  }
  for (const [name, type, value] of [['ProxyServer', 'REG_SZ', proxySnapshot.server], ['ProxyEnable', 'REG_DWORD', proxySnapshot.enabled]]) {
    if (value == null) await execFileP('reg', ['delete', PROXY_KEY, '/v', name, '/f']).catch(() => {});
    else await execFileP('reg', ['add', PROXY_KEY, '/v', name, '/t', type, '/d', type === 'REG_DWORD' ? String(Number(value)) : value, '/f']);
  }
  await refreshProxy();
  fs.rmSync(recoveryFile, { force: true });
  proxySnapshot = null;
  onLog?.('Previous system proxy restored.');
}

// Broadcast the WinINET settings change so running apps pick it up immediately.
function refreshProxy() {
  const ps = `$s=Add-Type -MemberDefinition '[DllImport("wininet.dll",SetLastError=true)]public static extern bool InternetSetOption(IntPtr h,int o,IntPtr b,int l);' -Name W -Namespace I -PassThru; $s::InternetSetOption([IntPtr]::Zero,39,[IntPtr]::Zero,0); $s::InternetSetOption([IntPtr]::Zero,37,[IntPtr]::Zero,0)`;
  return execFileP('powershell', ['-NoProfile', '-NonInteractive', '-Command', ps]).catch(() => {});
}

class XrayBackend {
  constructor() {
    this.exe = findXrayExe();
    this.proc = null;
  }

  isAvailable() {
    this.exe = this.exe || findXrayExe();
    return !!this.exe;
  }

  supports(protocol) {
    return ['vless', 'vmess', 'trojan', 'shadowsocks'].includes(protocol);
  }

  installHint() {
    return 'Xray engine missing from bundle (bin/xray/xray.exe).';
  }

  _writeConfig(uri, name) {
    const outbound = buildOutbound(uri);
    const config = {
      log: { loglevel: 'warning' },
      inbounds: [
        { tag: 'socks', listen: '127.0.0.1', port: SOCKS_PORT, protocol: 'socks', settings: { udp: true, auth: 'noauth' } },
        { tag: 'http', listen: '127.0.0.1', port: HTTP_PORT, protocol: 'http' },
      ],
      outbounds: [outbound, { protocol: 'freedom', tag: 'direct' }],
    };
    const safe = 'latch-' + require('crypto').randomUUID();
    const file = path.join(os.tmpdir(), `latch-xray-${safe}.json`);
    this.configFile = file;
    fs.writeFileSync(file, JSON.stringify(config, null, 2));
    return file;
  }

  connect(uri, name, { onLog, onState } = {}) {
    return new Promise((resolve, reject) => {
      if (!this.isAvailable()) return reject(new Error(this.installHint()));
      let file;
      try {
        file = this._writeConfig(uri, name);
      } catch (e) {
        return reject(new Error(`Could not parse link: ${e.message}`));
      }
      onLog?.('Starting Xray-core…');
      const proc = spawn(this.exe, ['run', '-c', file], { cwd: path.dirname(this.exe), windowsHide: true });
      this.proc = proc;
      let settled = false;

      const onData = (buf) => {
        buf.toString().split(/\r?\n/).forEach((l) => l.trim() && onLog?.(l.trim()));
      };
      proc.stdout.on('data', onData);
      proc.stderr.on('data', onData);
      proc.on('error', (e) => { if (!settled) { settled = true; reject(e); } });
      proc.on('exit', (code) => {
        onState?.('disconnected');
        onLog?.(`Xray exited (code ${code}).`);
        this.proc = null;
        if (!settled) { settled = true; reject(new Error(`Xray exited before starting (code ${code}).`)); }
      });

      // Xray has no explicit "ready" line; give it a moment, then apply proxy.
      (async () => {
        if (settled || !this.proc) return;
        try {
          await waitForPort(HTTP_PORT, () => this.proc === proc && !settled);
          if (settled || this.proc !== proc) return;
          await setSystemProxy(`127.0.0.1:${HTTP_PORT}`, onLog);
          if (this.proc !== proc) { await clearSystemProxy(onLog); return; }
          settled = true;
          onState?.('connected');
          resolve({ socksPort: SOCKS_PORT, httpPort: HTTP_PORT });
        } catch (e) {
          settled = true;
          reject(e);
        }
      })();
    });
  }

  async disconnect({ onLog } = {}) {
    try {
      await clearSystemProxy(onLog);
    } catch (e) {
      onLog?.(`Proxy cleanup warning: ${e.message}`);
    }
    await stopProcess(this.proc);
    this.proc = null;
    if (this.configFile) fs.rmSync(this.configFile, { force: true });
  }

  async stats() {
    return null;
  }
}

module.exports = { XrayBackend, findXrayExe, setSystemProxy, clearSystemProxy, buildOutbound };
