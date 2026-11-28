'use strict';

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const DEFAULTS = { theme: 'dark', opacity: 100, autoReconnect: true, killSwitch: false,
  connectionMode: 'proxy', localPort: 10808, testUrl: 'https://cp.cloudflare.com/generate_204',
  tunStack: 'gvisor', tunMtu: 1400, tunIPv6: false,
  autoStart: false, startMinimized: false, autoConnect: false, startupProfileId: '', lastProfileId: '',
  closeToTray: true, retryDelay: 3, retryLimit: 5, serviceMode: false, serviceAutoStart: false, keepServiceRunning: false };

// Minimal dependency-free persistent store. Holds VPN profiles, split-tunnel
// rules, and app settings as JSON under the Electron userData directory.

class Store {
  constructor(userDataPath) {
    this.dir = path.join(userDataPath, 'latch');
    this.profilesDir = path.join(this.dir, 'profiles');
    this.file = path.join(this.dir, 'state.json');
    fs.mkdirSync(this.profilesDir, { recursive: true });
    this.state = this._load();
    this.state.subscriptions ||= [];
    this.state.settings = { ...DEFAULTS, ...this.state.settings };
    if (this.state.settings.theme === 'mono') this.state.settings.theme = 'dark';
  }

  _load() {
    try {
      return JSON.parse(fs.readFileSync(this.file, 'utf8'));
    } catch {
      return {
        profiles: [],
        settings: {
          killSwitch: false,
          autoReconnect: true,
          transparency: 0.12,
          theme: 'mono',
        },
        splitTunnel: { mode: 'off', apps: [], ips: [] },
      };
    }
  }

  _save() {
    const clean = { ...this.state, profiles: this.state.profiles.map(({ raw, ...meta }) => meta) };
    fs.writeFileSync(this.file + '.tmp', JSON.stringify(clean, null, 2));
    fs.renameSync(this.file + '.tmp', this.file);
  }

  // --- Profiles -----------------------------------------------------------

  listProfiles() {
    return this.state.profiles.map((p) => ({ ...p, raw: undefined }));
  }

  getProfile(id) {
    const stored = this.state.profiles.find((x) => x.id === id);
    if (!stored) return null;
    const p = { ...stored };
    try {
      p.raw = fs.readFileSync(path.join(this.profilesDir, `${id}.conf`), 'utf8');
    } catch {
      /* raw missing */
    }
    return p;
  }

  addProfile(profile) {
    const id = crypto.randomUUID();
    const meta = {
      id,
      name: profile.name,
      protocol: profile.protocol,
      server: profile.server || '',
      endpoint: profile.endpoint || '',
      meta: profile.meta || {},
      ...(profile.subscriptionId ? {subscriptionId:profile.subscriptionId,subscriptionKey:profile.subscriptionKey} : {}),
      createdAt: Date.now(),
    };
    fs.writeFileSync(path.join(this.profilesDir, `${id}.conf`), profile.raw || '');
    this.state.profiles.push(meta);
    this._save();
    return meta;
  }

  removeProfile(id) {
    if (!this.state.profiles.some(p => p.id === id)) throw new Error('Profile not found');
    this.state.profiles = this.state.profiles.filter((p) => p.id !== id);
    if (this.state.settings.startupProfileId === id) { this.state.settings.startupProfileId = ''; this.state.settings.autoConnect = false; }
    if (this.state.settings.lastProfileId === id) this.state.settings.lastProfileId = '';
    try {
      fs.unlinkSync(path.join(this.profilesDir, `${id}.conf`));
    } catch {
      /* already gone */
    }
    this._save();
  }

  updateProfile(id,{name,raw}){
    const profile=this.state.profiles.find(p=>p.id===id);if(!profile)throw new Error('Profile not found.');
    if(typeof raw!=='string'||!raw.trim()||Buffer.byteLength(raw)>2*1024*1024)throw new Error('Enter a configuration smaller than 2 MB.');
    raw=raw.trim();
    const parsed=require('./vpn/configParser').parse(raw,profile.protocol==='openvpn'?'profile.ovpn':'profile.conf');
    if(!['wireguard','openvpn'].includes(parsed.protocol))require('./vpn/singbox').toOutbound(raw);
    const replacement={name:String(name||parsed.name||profile.name).trim().slice(0,160)||profile.name,protocol:parsed.protocol,server:parsed.server||'',endpoint:parsed.endpoint||parsed.server||'',meta:{address:parsed.address,dns:parsed.dns,transport:parsed.transport,cipher:parsed.cipher},raw};
    if(profile.subscriptionId)return this.addProfile(replacement);
    const file=this.profileConfigPath(id);fs.writeFileSync(file+'.tmp',raw);fs.renameSync(file+'.tmp',file);
    const {raw:_,...meta}=replacement;Object.assign(profile,meta,{updatedAt:Date.now()});this._save();return {...profile};
  }

  profileConfigPath(id) {
    return path.join(this.profilesDir, `${id}.conf`);
  }

  listSubscriptions(){return this.state.subscriptions.map(({url,...s})=>({...s,host:new URL(url).hostname,count:this.state.profiles.filter(p=>p.subscriptionId===s.id&&!p.subscriptionOrphan).length}));}
  addSubscription({name,url,intervalHours=12}){
    url=require('./subscriptions').validateUrl(url);
    if(![0,4,12,24].includes(intervalHours))throw new Error('Choose a supported update interval.');
    if(this.state.subscriptions.length>=30)throw new Error('Use at most 30 subscriptions.');
    if(this.state.subscriptions.some(s=>s.url===url))throw new Error('This subscription is already added.');
    const sub={id:crypto.randomUUID(),name:(String(name||'').trim()||new URL(url).hostname).slice(0,100),url,intervalHours,lastUpdated:null,lastAttempt:null,updateError:null};
    this.state.subscriptions.push(sub);this._save();return sub.id;
  }
  syncSubscription(id,{entries,skipped,userInfo},activeId){
    const sub=this.state.subscriptions.find(s=>s.id===id);if(!sub)throw new Error('Subscription no longer exists.');
    const old=this.state.profiles.filter(p=>p.subscriptionId===id),updated=[];
    for(const entry of entries){
      const existing=old.find(p=>p.subscriptionKey===entry.key),profileId=existing?.id||crypto.randomUUID();
      const meta={id:profileId,name:entry.name,protocol:entry.protocol,server:entry.server||'',endpoint:entry.endpoint||entry.server||'',meta:{},createdAt:existing?.createdAt||Date.now(),subscriptionId:id,subscriptionKey:entry.key};
      const file=this.profileConfigPath(profileId);fs.writeFileSync(file+'.tmp',entry.raw);fs.renameSync(file+'.tmp',file);updated.push(meta);
    }
    const retained=new Set(updated.map(p=>p.id)),removed=old.filter(p=>!retained.has(p.id)&&p.id!==activeId);
    const activeOrphan=old.find(p=>p.id===activeId&&!retained.has(p.id));
    this.state.profiles=[...this.state.profiles.filter(p=>p.subscriptionId!==id),...updated,...(activeOrphan?[{...activeOrphan,subscriptionOrphan:true}]:[])];
    for(const profile of removed){if(this.state.settings.startupProfileId===profile.id){this.state.settings.startupProfileId='';this.state.settings.autoConnect=false;}if(this.state.settings.lastProfileId===profile.id)this.state.settings.lastProfileId='';}
    Object.assign(sub,{lastUpdated:Date.now(),lastAttempt:Date.now(),updateError:null,skipped,userInfo});this._save();
    for(const profile of removed)fs.rmSync(this.profileConfigPath(profile.id),{force:true});
    return this.listSubscriptions().find(s=>s.id===id);
  }
  subscriptionFailed(id,message){const sub=this.state.subscriptions.find(s=>s.id===id);if(sub){sub.lastAttempt=Date.now();sub.updateError=message;this._save();}}
  removeSubscription(id,activeId){
    if(this.state.profiles.some(p=>p.subscriptionId===id&&p.id===activeId))throw new Error('Disconnect this subscription profile before removing its subscription.');
    if(!this.state.subscriptions.some(s=>s.id===id))throw new Error('Subscription not found.');
    for(const p of this.state.profiles.filter(p=>p.subscriptionId===id))this.removeProfile(p.id);
    this.state.subscriptions=this.state.subscriptions.filter(s=>s.id!==id);this._save();return this.listSubscriptions();
  }
  subscriptionInterval(id,intervalHours){
    if(![0,4,12,24].includes(intervalHours))throw new Error('Choose a supported update interval.');
    const sub=this.state.subscriptions.find(s=>s.id===id);if(!sub)throw new Error('Subscription not found.');sub.intervalHours=intervalHours;this._save();return this.listSubscriptions();
  }

  // --- Settings -----------------------------------------------------------

  getSettings() {
    return this.state.settings;
  }

  updateSettings(patch) {
    for (const key of Object.keys(patch)) if (!(key in DEFAULTS)) throw new Error('Unknown setting: ' + key);
    for (const key of ['autoStart','startMinimized','autoConnect','closeToTray','autoReconnect','serviceMode','serviceAutoStart','keepServiceRunning','tunIPv6']) {
      if (key in patch && typeof patch[key] !== 'boolean') throw new Error('Invalid setting: ' + key);
    }
    for (const [key, min, max] of [['localPort',1024,65535],['retryDelay',3,120],['retryLimit',1,20],['opacity',55,100],['tunMtu',1280,9000]]) {
      if (key in patch && (!Number.isInteger(patch[key]) || patch[key] < min || patch[key] > max)) throw new Error(`${key} must be between ${min} and ${max}.`);
    }
    if ('connectionMode' in patch && !['proxy','tun','manual'].includes(patch.connectionMode)) throw new Error('Invalid connection mode.');
    if ('tunStack' in patch && !['gvisor','mixed','system'].includes(patch.tunStack)) throw new Error('Choose a supported TUN network stack.');
    if ('testUrl' in patch) { const url = new URL(patch.testUrl); if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Connection check URL must be HTTPS without credentials.'); }
    for (const key of ['startupProfileId','lastProfileId']) if (patch[key] && !this.state.profiles.some(p => p.id === patch[key])) throw new Error('Selected profile no longer exists.');
    const next = { ...this.state.settings, ...patch };
    if (next.serviceMode && next.connectionMode !== 'tun') throw new Error('Choose Full TUN before enabling the Windows service.');
    if (next.autoConnect && !next.startupProfileId) throw new Error('Choose an automatic connection profile first.');
    if (patch.killSwitch) throw new Error('Kill switch is not available in this version.');
    if (patch.theme && !['dark', 'light', 'system'].includes(patch.theme)) throw new Error('Invalid theme');
    Object.assign(this.state.settings, patch);
    this._save();
    return this.state.settings;
  }

  // --- Split tunnel -------------------------------------------------------

  getSplitTunnel() {
    return this.state.splitTunnel;
  }

  updateSplitTunnel(patch) {
    if (patch.mode && !['off', 'include', 'exclude', 'advanced'].includes(patch.mode)) throw new Error('Invalid split mode');
    if ('rules' in patch || 'final' in patch || patch.mode === 'advanced') {
      Object.assign(patch, require('./vpn/routing').validateRouting({...this.state.splitTunnel, ...patch}));
    }
    if (patch.ips) {
      patch.ips = [...new Set(patch.ips.map(ip => String(ip).trim()))];
      for (const ip of patch.ips) {
        const [host, prefix, extra] = ip.split('/');
        if (require('net').isIP(host) !== 4 || extra !== undefined || (prefix !== undefined && (!/^\d+$/.test(prefix) || Number(prefix) > 32))) throw new Error('Enter a valid IPv4 address or network, for example 192.168.1.0/24.');
      }
    }
    Object.assign(this.state.splitTunnel, patch);
    this._save();
    return this.state.splitTunnel;
  }
}

module.exports = Store;
