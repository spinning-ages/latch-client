'use strict';

// Parses VPN configuration files and detects their protocol.
// Supported with full parsing: WireGuard (.conf), OpenVPN (.ovpn/.conf).
// Detected (metadata only): IKEv2/IPSec (.mobileconfig/.sswan), V2Ray/VLESS/VMess,
// Shadowsocks, Trojan, Hysteria, TUIC, SOCKS/HTTP proxy URIs.

const PROTOCOLS = {
  WIREGUARD: 'wireguard',
  OPENVPN: 'openvpn',
  IKEV2: 'ikev2',
  SHADOWSOCKS: 'shadowsocks',
  VMESS: 'vmess',
  VLESS: 'vless',
  TROJAN: 'trojan',
  HYSTERIA: 'hysteria',
  TUIC: 'tuic',
  SOCKS: 'socks',
  HTTP: 'http',
  UNKNOWN: 'unknown',
};

function detectFromText(text, fileName = '') {
  const t = text.trim();
  const lower = fileName.toLowerCase();

  if (/^\[Interface\]/im.test(t) && /PrivateKey\s*=/.test(t)) return PROTOCOLS.WIREGUARD;
  if (/^\s*(remote|client|dev\s+tun|dev\s+tap|<ca>|proto\s+(udp|tcp))/im.test(t) || lower.endsWith('.ovpn')) {
    return PROTOCOLS.OPENVPN;
  }
  if (lower.endsWith('.sswan') || lower.endsWith('.mobileconfig') || /ikev2|ipsec|strongswan/i.test(t)) {
    return PROTOCOLS.IKEV2;
  }
  return PROTOCOLS.UNKNOWN;
}

function detectFromUri(uri) {
  const u = uri.trim();
  if (u.startsWith('vmess://')) return PROTOCOLS.VMESS;
  if (u.startsWith('vless://')) return PROTOCOLS.VLESS;
  if (u.startsWith('trojan://')) return PROTOCOLS.TROJAN;
  if (u.startsWith('ss://')) return PROTOCOLS.SHADOWSOCKS;
  if (u.startsWith('hysteria://') || u.startsWith('hy2://') || u.startsWith('hysteria2://')) return PROTOCOLS.HYSTERIA;
  if (u.startsWith('tuic://')) return PROTOCOLS.TUIC;
  if (u.startsWith('socks://') || u.startsWith('socks5://')) return PROTOCOLS.SOCKS;
  if (u.startsWith('http://') || u.startsWith('https://')) return PROTOCOLS.HTTP;
  return PROTOCOLS.UNKNOWN;
}

// --- WireGuard ------------------------------------------------------------

function parseWireGuard(text) {
  const sections = [];
  let current = null;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;
    const sec = line.match(/^\[(\w+)\]$/);
    if (sec) {
      current = { type: sec[1].toLowerCase(), fields: {} };
      sections.push(current);
      continue;
    }
    const kv = line.match(/^([^=]+)=(.*)$/);
    if (kv && current) {
      current.fields[kv[1].trim()] = kv[2].trim();
    }
  }
  const iface = sections.find((s) => s.type === 'interface');
  const peers = sections.filter((s) => s.type === 'peer');
  const endpoint = peers[0]?.fields?.Endpoint || '';
  return {
    protocol: PROTOCOLS.WIREGUARD,
    address: iface?.fields?.Address || '',
    dns: iface?.fields?.DNS || '',
    endpoint,
    server: endpoint.split(':')[0] || '',
    allowedIPs: peers[0]?.fields?.AllowedIPs || '0.0.0.0/0, ::/0',
    peerCount: peers.length,
    raw: text,
  };
}

// --- OpenVPN --------------------------------------------------------------

function parseOpenVPN(text) {
  const remotes = [];
  let proto = 'udp';
  let dev = 'tun';
  let cipher = '';
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const m = line.split(/\s+/);
    if (m[0] === 'remote' && m[1]) remotes.push({ host: m[1], port: m[2] || '1194' });
    if (m[0] === 'proto' && m[1]) proto = m[1];
    if (m[0] === 'dev' && m[1]) dev = m[1];
    if ((m[0] === 'cipher' || m[0] === 'data-ciphers') && m[1]) cipher = m.slice(1).join(' ');
  }
  return {
    protocol: PROTOCOLS.OPENVPN,
    server: remotes[0]?.host || '',
    endpoint: remotes[0] ? `${remotes[0].host}:${remotes[0].port}` : '',
    remotes,
    transport: proto,
    device: dev,
    cipher,
    raw: text,
  };
}

function parse(text, fileName = '') {
  if (typeof text !== 'string' || !text.trim() || text.length > 2 * 1024 * 1024) throw new Error('Configuration is empty or too large.');
  if (/^[a-z0-9]+:\/\//i.test(text.trim())) return parseUri(text.trim());
  const protocol = detectFromText(text, fileName);
  switch (protocol) {
    case PROTOCOLS.WIREGUARD:
      if (!/^\s*PublicKey\s*=/im.test(text) || !/^\s*Endpoint\s*=/im.test(text)) throw new Error('WireGuard configuration needs a peer public key and endpoint.');
      return parseWireGuard(text);
    case PROTOCOLS.OPENVPN:
      if (!/^\s*remote\s+\S+/im.test(text)) throw new Error('OpenVPN configuration needs a remote server.');
      return parseOpenVPN(text);
    default:
      throw new Error('Unsupported configuration. Import WireGuard, OpenVPN, or a supported share link.');
  }
}

function parseUri(uri) {
  require('./certificate').parsePins(uri);
  if (uri.startsWith('hysteria://')) throw new Error('Hysteria 1 links are not supported. Use a Hysteria 2 link.');
  const protocol = detectFromUri(uri);
  if (protocol === PROTOCOLS.UNKNOWN) throw new Error('Unsupported share link.');
  let server, port, name;
  if (['vless', 'vmess', 'trojan', 'shadowsocks', 'socks', 'http'].includes(protocol)) {
    const outbound = require('./xray').buildOutbound(uri);
    const target = (outbound.settings.vnext || outbound.settings.servers)[0];
    server = target.address; port = target.port;
    if (protocol === 'vmess') name = JSON.parse(Buffer.from(uri.slice(8), 'base64').toString()).ps;
  } else {
    const u = new URL(uri); server = u.hostname; port = Number(u.port) || 443;
  }
  if (!server || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Share link has an invalid server or port.');
  const fragment = uri.split('#')[1];
  if (!name && fragment) name = decodeURIComponent(fragment);
  return { protocol, server, endpoint: `${server}:${port}`, name: name || server, raw: uri };
}

module.exports = { PROTOCOLS, parse, parseUri, parseWireGuard, parseOpenVPN, detectFromText, detectFromUri };
