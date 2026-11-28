'use strict';

const { EventEmitter } = require('events');
const { WireGuardBackend } = require('./wireguard');
const { OpenVpnBackend } = require('./openvpn');
const { SingBoxBackend } = require('./singbox');
const { HysteriaBackend, TuicBackend } = require('./proxyCore');
const { PROTOCOLS } = require('./configParser');
const split = require('./splitTunnel');
const { portAvailable } = require('./runtime');

// Orchestrates VPN connections across protocol backends and applies split
// tunneling. Emits: 'state', 'log', 'stats'.

const STATE = {
  DISCONNECTED: 'disconnected',
  CONNECTING: 'connecting',
  CONNECTED: 'connected',
  DISCONNECTING: 'disconnecting',
  ERROR: 'error',
};

class VpnManager extends EventEmitter {
  constructor({ getSettings = () => ({}), backends, preflight = async () => {} } = {}) {
    super();
    const xray = new SingBoxBackend();
    this.proxyBackend = xray;
    this.preflight = preflight;
    this.backends = {
      [PROTOCOLS.WIREGUARD]: new WireGuardBackend(),
      [PROTOCOLS.OPENVPN]: new OpenVpnBackend(),
      [PROTOCOLS.VLESS]: xray,
      [PROTOCOLS.VMESS]: xray,
      [PROTOCOLS.TROJAN]: xray,
      [PROTOCOLS.SHADOWSOCKS]: xray,
      [PROTOCOLS.SOCKS]: xray,
      [PROTOCOLS.HTTP]: xray,
      [PROTOCOLS.HYSTERIA]: xray,
      [PROTOCOLS.TUIC]: xray,
    };
    this.state = STATE.DISCONNECTED;
    this.active = null; // { profileId, protocol, backend, name }
    this.appliedRoutes = [];
    this.statsTimer = null;
    this.connectedAt = null;
    if (backends) this.backends = backends;
    this.getSettings = getSettings;
    this.generation = 0;
    this.retryTimer = null;
    this.pending = null;
  }

  _setState(s, detail) {
    this.state = s;
    this.emit('state', { state: s, detail: detail || null, active: this.activeInfo() });
  }

  _log(line) {
    const now = Date.now();
    if (!this.logWindow || now - this.logWindow > 1000) { this.logWindow = now; this.logCount = 0; }
    if (++this.logCount <= 20) this.emit('log', { time: now, line: String(line).slice(0, 1500) });
  }

  activeInfo() {
    if (!this.active) return null;
    return {
      profileId: this.active.profileId,
      protocol: this.active.protocol,
      name: this.active.name,
      connectedAt: this.connectedAt,
      mode: this.active.mode,
      service: this.active.service || false,
    };
  }

  backendStatus() {
    return Object.fromEntries(Object.entries(this.backends).map(([p, b]) => [p, b.isAvailable()]));
  }

  isSupported(protocol) {
    return !!this.backends[protocol];
  }

  async connect({ profileId, name, protocol, configText, splitTunnel }, retry = false) {
    clearTimeout(this.retryTimer);
    if (!retry) this.retryCount = 0;
    if (this.state === STATE.CONNECTING || this.state === STATE.DISCONNECTING) throw new Error('Please wait for the current operation to finish.');
    if (this.active) {
      await this.disconnect();
    }
    const generation = ++this.generation;
    const settings = { ...this.getSettings(), profileId };
    const native = ['wireguard', 'openvpn'].includes(protocol);
    const mode = native ? 'native' : settings.connectionMode || 'proxy';
    this.lastRequest = { profileId, name, protocol, configText, splitTunnel };
    const backend = this.backends[protocol];
    if (!backend) {
      this._setState(STATE.ERROR, `Protocol "${protocol}" has no runtime backend yet. Import works; live tunneling is available for WireGuard and OpenVPN.`);
      throw new Error(`Unsupported protocol: ${protocol}`);
    }
    if (!backend.isAvailable()) {
      const hint = backend.installHint();
      this._setState(STATE.ERROR, hint);
      throw new Error(hint);
    }

    if (splitTunnel?.mode !== 'off' && splitTunnel?.mode) {
      if (splitTunnel.mode === 'advanced') {
        if (native) throw new Error('Advanced routing requires a proxy profile (for example VLESS or Trojan). Native VPN profiles support basic network rules.');
        const routing = require('./routing').validateRouting(splitTunnel);
        if (mode !== 'tun' && routing.rules.some(r => r.enabled && r.type.startsWith('process_'))) throw new Error('Application routing requires Full TUN. Select Full TUN or disable the application rules.');
      }
      if (splitTunnel.mode === 'include' && native && protocol !== 'wireguard') throw new Error('Include mode requires WireGuard.');
      if (splitTunnel.mode !== 'advanced' && !splitTunnel.ips?.length) throw new Error('Add at least one network rule or turn split tunneling off.');
    }
    this.active = { profileId, protocol, backend, name, mode, service: !native && !!settings.serviceMode };
    this._setState(STATE.CONNECTING);
    this._log(`Connecting "${name}" via ${protocol}…`);

    let effectiveConfig = configText;
    if (protocol === PROTOCOLS.WIREGUARD) {
      effectiveConfig = split.applyToWireGuardConfig(configText, splitTunnel);
    }

    try {
      const onLog = (l) => this._log(l);
      const onState = (s) => {
        if (s === 'disconnected' && generation === this.generation && this.state === STATE.CONNECTED) {
          this._handleUnexpectedDrop().catch(e => this._log('Reconnect cleanup failed: ' + e.message));
        }
      };

      await this.preflight({ mode, native });
      if (generation !== this.generation) return null;
      if (mode !== 'native' && !(await portAvailable(settings.localPort))) {
        throw new Error(`Local proxy port ${settings.localPort} is already in use. Close the application using it or choose another port in Settings before connecting.`);
      }
      if (settings.serviceMode && (native || mode !== 'tun')) throw new Error('Windows service mode requires a proxy profile and Full TUN.');
      const gateway = native && splitTunnel?.mode === 'exclude' ? await split.getDefaultGateway() : null;
      if (generation !== this.generation) return null;
      if (native && splitTunnel?.mode === 'exclude' && !gateway) throw new Error('Cannot determine the physical gateway.');
      this.pending = backend.connect(effectiveConfig, name, { onLog, onState, settings, splitTunnel });
      await this.pending;
      if (generation !== this.generation) return null;

      // Apply IP exclude routes (works for any protocol once the tunnel is up).
      if (native && splitTunnel && splitTunnel.mode === 'exclude') {
        this.routePending = split.addExcludeRoutes(splitTunnel, { onLog, gateway });
        this.appliedRoutes = await this.routePending;
      }
      if (generation !== this.generation) return null;

      this.active = { profileId, protocol, backend, name, mode, service: !native && !!settings.serviceMode };
      this.connectedAt = Date.now();
      this._setState(STATE.CONNECTED);
      this._log(`Connected: ${name}.`);
      this._startStats();
      return this.activeInfo();
    } catch (err) {
      if (generation !== this.generation) return null;
      await backend.disconnect({ onLog: (l) => this._log(l) });
      await split.removeExcludeRoutes(this.appliedRoutes);
      this.appliedRoutes = [];
      this.active = null;
      this._setState(STATE.ERROR, err.message);
      this._log(`Error: ${err.message}`);
      throw err;
    }
  }

  async disconnect() {
    clearTimeout(this.retryTimer);
    ++this.generation;
    if (!this.active && this.state === STATE.DISCONNECTED) return;
    this._setState(STATE.DISCONNECTING);
    this._stopStats();
    const onLog = (l) => this._log(l);
    try {
      if (this.appliedRoutes.length) {
        await split.removeExcludeRoutes(this.appliedRoutes, { onLog });
        this.appliedRoutes = [];
      }
      if (this.active) {
        await this.active.backend.disconnect({ onLog });
        if (this.pending) await this.pending.catch(() => {});
        await this.active.backend.disconnect({ onLog });
      }
      if (this.routePending) {
        const routes = await this.routePending.catch(() => []);
        if (routes.length) this.appliedRoutes = routes;
        this.routePending = null;
      }
      if (this.appliedRoutes.length) {
        await split.removeExcludeRoutes(this.appliedRoutes, { onLog });
        this.appliedRoutes = [];
      }
    } catch (e) {
      this._setState(STATE.ERROR, `Could not finish disconnecting: ${e.message}`);
      throw e;
    }
    this.active = null;
    this.pending = null;
    this.connectedAt = null;
    this._setState(STATE.DISCONNECTED);
    this._log('Disconnected.');
  }

  async _handleUnexpectedDrop() {
    this._log('Tunnel dropped unexpectedly.');
    await this.disconnect();
    const generation = this.generation;
    this.retryCount = 0;
    this._scheduleRetry(generation);
  }

  _scheduleRetry(generation) {
    const settings = this.getSettings();
    if (!settings.autoReconnect || !this.lastRequest || (this.retryCount || 0) >= (settings.retryLimit || 5)) return;
    const delay = Math.min(60000, (settings.retryDelay || 3) * 1000 * 2 ** (this.retryCount || 0));
    this.retryCount = (this.retryCount || 0) + 1;
    this._log('Reconnect attempt ' + this.retryCount + ' in ' + Math.round(delay / 1000) + ' seconds.');
    this.retryTimer = setTimeout(async () => {
      if (generation !== this.generation || !this.getSettings().autoReconnect) return;
      try { await this.connect(this.lastRequest, true); }
      catch (e) { this._log(e.message); this._scheduleRetry(this.generation); }
    }, delay);
  }

  async restoreService() {
    const service = require('./service');
    const status = await service.status();
    if (!status.running) return false;
    const session = service.session() || { name: 'Latch Windows service', protocol: 'tun' };
    this.proxyBackend.serviceActive = true;
    this.proxyBackend.telemetry = session.telemetry || null;
    this.proxyBackend.onState = () => { if (this.state === STATE.CONNECTED) this._handleUnexpectedDrop().catch(e => this._log('Service cleanup failed: ' + e.message)); };
    this.active = { ...session, mode: 'tun', service: true, backend: this.proxyBackend };
    this.connectedAt = session.connectedAt || Date.now();
    this._setState(STATE.CONNECTED);
    this._startStats();
    return true;
  }

  _startStats() {
    this._stopStats();
    const session = {};
    this.statsSession = session;
    let pending = false;
    let previous = null;
    this.routingFailures = 0;
    this.measureLatency();
    this.latencyTimer = setInterval(() => this.measureLatency(), this.active?.mode === 'tun' ? 10000 : 30000);
    this.statsTimer = setInterval(async () => {
      if (!this.active || pending) return;
      const active = this.active;
      pending = true;
      let s;
      try { s = await active.backend.stats(); } catch { s = null; } finally { pending = false; }
      if (this.statsSession !== session || this.active !== active) return;
      if (s) {
        const now=performance.now(),elapsed=previous ? (now-previous.time)/1000 : 0;
        const rxRate=elapsed>0 ? Math.max(0,s.rx-previous.rx)/elapsed : 0;
        const txRate=elapsed>0 ? Math.max(0,s.tx-previous.tx)/elapsed : 0;
        previous={...s,time:now};
        this.emit('stats', { ...s, rxRate, txRate, uptime: Date.now() - (this.connectedAt || Date.now()) });
      } else {
        this.emit('stats', { rx: null, tx: null, uptime: Date.now() - (this.connectedAt || Date.now()) });
      }
    }, 1000);
  }

  _stopStats() {
    this.statsSession = null;
    clearInterval(this.latencyTimer);
    this.latencyController?.abort();
    if (this.statsTimer) clearInterval(this.statsTimer);
    this.statsTimer = null;
  }

  async measureLatency() {
    if (this.state !== STATE.CONNECTED || !this.active) return null;
    if (this.latencyPending) return this.latencyPending;
    const active = this.active, settings = this.getSettings();
    const controller = new AbortController();
    this.latencyController = controller;
    const started = performance.now();
    const { probeProxy, probeDirect } = require('./probe');
    this.latencyPending = (async () => {
      let result;
      try {
        const timing = ['native','tun'].includes(active.mode)
          ? await probeDirect(settings.testUrl, controller.signal)
          : await probeProxy(settings.localPort || 10808, settings.testUrl, controller.signal);
        result = { milliseconds: timing?.requestMs ?? Math.max(1, Math.round(performance.now() - started)), totalMilliseconds: timing?.totalMs ?? Math.max(1, Math.round(performance.now() - started)), checkedAt: Date.now() };
      } catch (e) { result = { milliseconds: null, error: controller.signal.aborted ? 'Cancelled' : 'HTTPS check failed', checkedAt: Date.now() }; }
      if (!controller.signal.aborted && this.active === active) {
        this.emit('latency', result);
        if (active.mode === 'tun' && this.lastRequest && this.lastRequest.splitTunnel?.mode !== 'advanced') {
          if (result.milliseconds != null) this.routingFailures = 0;
          else {
            // Distinguish a single unavailable check site from broken OS routing.
            try { await probeDirect('https://www.gstatic.com/generate_204',controller.signal); this.routingFailures = 0; }
            catch { if (!controller.signal.aborted) this.routingFailures = (this.routingFailures || 0) + 1; }
          }
          if (!controller.signal.aborted && this.active === active && this.routingFailures >= 2) {
            this._log('Full TUN lost HTTPS access through Windows routing. Stopping the tunnel to restore the normal connection.');
            // Schedule outside this check so abort/disconnect cannot wait on itself.
            setImmediate(async () => {
              if (this.active !== active || this.state !== STATE.CONNECTED) return;
              try { await this.disconnect(); this._setState(STATE.ERROR,'Full TUN could not carry HTTPS traffic. The tunnel was stopped to restore your normal connection. Try another network stack in Settings.'); }
              catch(e) { this._log('Routing recovery failed: '+e.message); }
            });
          }
        }
      }
      return result;
    })();
    try { return await this.latencyPending; }
    finally { this.latencyPending = null; }
  }
}

module.exports = { VpnManager, STATE };
