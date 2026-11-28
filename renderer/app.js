'use strict';

// In Electron, window.latch is injected by preload.js. In a plain browser
// (design preview) fall back to an inert mock so the layout still populates.
const L = window.latch || createPreviewMock();

const state = {
  profiles: [],
  subscriptions: [],
  selectedId: null,
  activeId: null,
  vpnState: 'disconnected',
  split: { mode: 'off', apps: [], ips: [] },
  settings: {},
  connectedAt: null,
  activeMode: null,
};

const $ = (s) => document.querySelector(s);
const $$ = (s) => Array.from(document.querySelectorAll(s));
const protocolName = p => ({wireguard:'WireGuard', openvpn:'OpenVPN', vless:'VLESS', vmess:'VMess', shadowsocks:'Shadowsocks', trojan:'Trojan', hysteria:'Hysteria 2', tuic:'TUIC', socks:'SOCKS', http:'HTTP'}[p] || p);
let engines = {};

const PAGE_TITLES = {
  dashboard: 'Dashboard', profiles: 'Profiles', split: 'Routing',
  logs: 'Logs', settings: 'Settings', help: 'Help',
};

async function init() {
  wireWindowControls();
  wireNav();
  wireProfiles();
  wireConnection();
  wireSplitTunnel();
  wireSettings();
  wireModal();
  wireEvents();

  await refreshStatus();
  await loadProfiles();
  await loadSubscriptions();
  await loadSplit();
  await loadSettings();
  await refreshService();
  renderProtoGrid();
  const current = await L.vpn.current();
  if (current.active) { state.activeId = current.active.profileId; state.activeMode = current.active.mode; selectProfile(current.active.profileId); $('#acName').textContent = current.active.name; $('#acProto').textContent = protocolName(current.active.protocol); }
  setVpnState(current.state);
  state.connectedAt = current.active?.connectedAt || null;
  startUptimeTicker();
}

// ---- Window / nav --------------------------------------------------------

function wireWindowControls() {
  $('#winMin').onclick = () => L.win.minimize();
  $('#winMax').onclick = () => L.win.maximize();
  $('#winClose').onclick = () => L.win.close();
}

function wireNav() {
  $$('.nav__item').forEach((item) => {
    item.onclick = () => goto(item.dataset.nav);
  });
}

function goto(page) {
  $$('.nav__item').forEach((n) => n.classList.toggle('is-active', n.dataset.nav === page));
  $$('.page').forEach((p) => p.classList.toggle('is-active', p.dataset.page === page));
  $('#pageTitle').textContent = PAGE_TITLES[page] || '';
}

// ---- Status --------------------------------------------------------------

async function refreshStatus() {
  const s = await L.status();
  engines = s.backends || {};
  $('#versionLabel').textContent = 'Latch ' + (s.version || 'preview');
  if (!s.elevated && s.platform === 'win32') $('#elevateBanner').hidden = false;
  $('#elevateBtn').onclick = () => L.relaunchElevated();
  $('#elevateDismiss').onclick = () => ($('#elevateBanner').hidden = true);
}

function renderProtoGrid() {
  const all = [
    ['WireGuard', 'live'], ['OpenVPN', 'live'], ['VLESS', 'live'],
    ['VMess', 'live'], ['Trojan', 'live'], ['Shadowsocks', 'live'],
    ['IKEv2 / IPSec', 'managed'], ['Hysteria', 'managed'], ['TUIC', 'managed'],
    ['SOCKS5', 'managed'], ['HTTP', 'managed'],
  ];
  $('#protogrid').innerHTML = Object.entries({wireguard:'WireGuard',openvpn:'OpenVPN',vless:'VLESS',vmess:'VMess',trojan:'Trojan',shadowsocks:'Shadowsocks',hysteria:'Hysteria 2',tuic:'TUIC',socks:'SOCKS',http:'HTTP'}).map(([key, label]) => [label, engines[key] ? 'Available' : 'Missing'])
    .map(([label, kind]) => `<div class="proto-tag"><span class="pd"></span>${label}<small>${kind}</small></div>`)
    .join('');
}

// ---- Profiles ------------------------------------------------------------

function wireProfiles() {
  $('#openProfilesFolder').onclick=()=>L.profiles.folder();
  $('#addSubscription').onclick=()=>{ $('#subscriptionForm').hidden=false; $('#subscriptionError').textContent=''; $('#subscriptionName').focus(); };
  $('#subscriptionCancel').onclick=()=>{ $('#subscriptionForm').hidden=true; $('#subscriptionUrl').value=''; };
  $('#profileGroup').onchange=()=>renderProfiles($('#search').value.toLowerCase());
  $('#subscriptionForm').onsubmit=async event=>{
    event.preventDefault();$('#subscriptionSave').disabled=true;$('#subscriptionError').textContent='';
    try{
      await L.subscriptions.add({name:$('#subscriptionName').value.trim(),url:$('#subscriptionUrl').value.trim(),intervalHours:Number($('#subscriptionInterval').value)});
      $('#subscriptionForm').hidden=true;$('#subscriptionUrl').value='';$('#subscriptionName').value='';await loadSubscriptions();await loadProfiles();
    }catch(e){$('#subscriptionError').textContent=cleanError(e);}finally{$('#subscriptionSave').disabled=false;}
  };
  $('#importFile').onclick = async () => {
    const { imported } = await L.profiles.import();
    if (imported && imported.length) { await loadProfiles(); log(`Imported ${imported.length} profile(s).`); }
  };
  $('#addManual').onclick = openModal;
  $('#quickProfile').onchange = e => selectProfile(e.target.value);
  $('#connectionMode').onchange = async e => { try { state.settings = await L.settings.update({connectionMode:e.target.value}); } finally { renderMode(); } };
  $('#search').oninput = (e) => renderProfiles(e.target.value.toLowerCase());
}

async function loadSubscriptions(){
  state.subscriptions=L.subscriptions ? await L.subscriptions.list() : [];
  const group=$('#profileGroup').value;
  $('#profileGroup').innerHTML='<option value="all">All profiles</option><option value="manual">Imported manually</option>'+state.subscriptions.map(s=>`<option value="${s.id}">${escapeHtml(s.name)}</option>`).join('');
  $('#profileGroup').value=[...$('#profileGroup').options].some(o=>o.value===group)?group:'all';
  $('#profileGroupRow').hidden=!state.subscriptions.length;
  $('#subscriptionList').innerHTML=state.subscriptions.map(s=>{
    const updated=s.lastUpdated ? 'Updated '+new Date(s.lastUpdated).toLocaleString() : 'Not updated yet';
    const info=s.userInfo||{};
    const usage=info.total ? ' · '+fmtBytes((info.upload||0)+(info.download||0))+' / '+fmtBytes(info.total) : '';
    const expiry=info.expire ? ' · Expires '+new Date(info.expire*1000).toLocaleDateString() : '';
    return `<section class="subscription"><div class="subscription__heading"><div><h3>${escapeHtml(s.name)}</h3><p>${escapeHtml(s.host)} · ${s.count} servers${usage}${expiry}</p></div><div class="subscription__actions"><button class="btn btn--ghost" data-sub-update="${s.id}">Refresh</button><button class="btn btn--ghost" data-sub-remove="${s.id}">Remove</button></div></div><div class="subscription__footer"><span>${escapeHtml(updated)}${s.skipped?' · '+s.skipped+' unsupported entries skipped':''}</span><label>Refresh <select aria-label="Refresh interval for ${escapeHtml(s.name)}" data-sub-interval="${s.id}">${[[0,'Manually'],[4,'Every 4 hours'],[12,'Every 12 hours'],[24,'Every day']].map(([hours,label])=>`<option value="${hours}" ${s.intervalHours===hours?'selected':''}>${label}</option>`).join('')}</select></label></div>${s.updateError?`<p class="form-error">${escapeHtml(s.updateError)}</p>`:''}</section>`;
  }).join('');
  $$('[data-sub-update]').forEach(b=>b.onclick=async()=>{b.disabled=true;b.textContent='Refreshing…';try{await L.subscriptions.update(b.dataset.subUpdate);}finally{await loadSubscriptions();await loadProfiles();}});
  $$('[data-sub-remove]').forEach(b=>b.onclick=async()=>{b.disabled=true;try{await L.subscriptions.remove(b.dataset.subRemove);await loadSubscriptions();await loadProfiles();}catch(e){b.disabled=false;throw e;}});
  $$('[data-sub-interval]').forEach(s=>s.onchange=async()=>{try{await L.subscriptions.interval(s.dataset.subInterval,Number(s.value));}finally{await loadSubscriptions();}});
  renderProfiles($('#search').value.toLowerCase());
}

async function loadProfiles() {
  state.profiles = await L.profiles.list();
  renderProfileChoices();
  renderProfiles($('#search').value.toLowerCase());
  // Auto-select the first profile so the dashboard Connect button works
  // without a separate selection step.
  if (!state.profiles.some(p => p.id === state.selectedId)) state.selectedId = null;
  if (!state.selectedId && state.profiles.length) selectProfile(state.profiles[0].id);
  if (!state.profiles.length) { $('#acName').textContent = 'No profile selected'; $('#acProto').textContent = '—'; $('#acEndpoint').textContent = '—'; setVpnState(state.vpnState); }
}

function renderProfiles(filter = '') {
  const list = $('#profileList');
  const group=$('#profileGroup').value||'all';
  const filtered = state.profiles.filter(
    (p) => (group==='all'||(group==='manual'?!p.subscriptionId:p.subscriptionId===group)) && (!filter || p.name.toLowerCase().includes(filter) || (p.server || '').includes(filter) || p.protocol.includes(filter))
  );
  $('#profilesEmpty').style.display = state.profiles.length ? 'none' : 'block';
  list.innerHTML = filtered.map((p) => {
    const sel = p.id === state.selectedId ? 'is-selected' : '';
    const active = p.id === state.activeId ? 'is-active' : '';
    return `<div class="profile ${sel} ${active}" data-id="${p.id}">
      <div class="profile__name">${escapeHtml(p.name)}</div>
      <div class="profile__meta">${escapeHtml(p.endpoint || p.server || '—')}${p.subscriptionId?`<small>${escapeHtml(state.subscriptions.find(s=>s.id===p.subscriptionId)?.name||'Subscription')}${p.subscriptionOrphan?' · Removed from feed; currently connected':''}</small>`:''}</div>
      <div class="profile__foot">
        <span class="profile__proto">${escapeHtml(protocolName(p.protocol))}</span>
        <button class="btn btn--ghost btn--mini" data-edit="${p.id}" ${p.id===state.activeId&&!p.subscriptionId?'disabled title="Disconnect before editing"':''}>Edit</button>
        <details class="profile-actions"><summary aria-label="Actions for ${escapeHtml(p.name)}">•••</summary><div class="profile-menu"><button data-export="${p.id}">Export to file</button><button data-copy="${p.id}">Copy config</button><button data-duplicate="${p.id}">Duplicate</button><button data-del="${p.id}" ${p.id===state.activeId?'disabled':''}>Delete</button></div></details>
      </div>
    </div>`;
  }).join('');

  $$('.profile').forEach((el) => {
    el.onclick = (e) => { if (!e.target.closest('button,details')) selectProfile(el.dataset.id); };
  });
  $$('.profile-actions').forEach(menu=>menu.addEventListener('toggle',()=>{
    if(!menu.open)return;
    $$('.profile-actions').forEach(other=>{if(other!==menu)other.open=false;});
    menu.classList.remove('profile-actions--up');
    if(menu.querySelector('.profile-menu').getBoundingClientRect().bottom>innerHeight-16)menu.classList.add('profile-actions--up');
  }));
  $$('[data-edit]').forEach(b=>b.onclick=()=>openEditor(b.dataset.edit));
  $$('[data-export]').forEach(b=>b.onclick=async()=>{if(await L.profiles.export(b.dataset.export))log('Profile exported.');b.closest('details').open=false;});
  $$('[data-copy]').forEach(b=>b.onclick=async()=>{await L.profiles.copy(b.dataset.copy);b.closest('details').open=false;$('#notice').textContent='Configuration copied to clipboard.';$('#notice').hidden=false;clearTimeout(noticeTimer);noticeTimer=setTimeout(()=>$('#notice').hidden=true,3000);});
  $$('[data-duplicate]').forEach(b=>b.onclick=async()=>{const p=await L.profiles.duplicate(b.dataset.duplicate);$('#profileGroup').value='all';await loadProfiles();selectProfile(p.id);});
  $$('[data-del]').forEach((el) => {
    el.onclick = async (e) => {
      e.stopPropagation();
      await L.profiles.remove(el.dataset.del);
      if (state.selectedId === el.dataset.del) state.selectedId = null;
      await loadProfiles();
    };
  });
}

function selectProfile(id) {
  state.selectedId = id;
  $('#quickProfile').value = id;
  renderMode();
  renderProfiles($('#search').value.toLowerCase());
  const p = state.profiles.find((x) => x.id === id);
  if (p && state.vpnState !== 'connected') {
    $('#acName').textContent = p.name;
    $('#acProto').textContent = protocolName(p.protocol);
    $('#acEndpoint').textContent = p.endpoint || p.server || '—';
    setHero('Selected', 'Offline', `Ready to connect ${p.name}.`);
  }
}

// ---- Connection ----------------------------------------------------------

function wireConnection() {
  $('#pingRefresh').onclick = async () => {
    $('#pingRefresh').disabled = true;
    $('#meterPing').textContent = '…';
    try { const result = await L.vpn.latency(); if (result && state.vpnState === 'connected') renderLatency(result); }
    finally { $('#pingRefresh').disabled = state.vpnState !== 'connected'; }
  };
  $('#powerBtn').onclick = async () => {
    if (state.vpnState === 'connected' || state.vpnState === 'connecting') { await L.vpn.disconnect(); return; }
    if (!state.selectedId) {
      $('#heroSub').textContent = 'Select a profile first.';
      goto('profiles');
      return;
    }
    try { await L.vpn.connect(state.selectedId); }
    catch (e) { setVpnState('error', cleanError(e)); }
  };
}

function setHero(eyebrow, title, sub) {
  $('#heroEyebrow').textContent = eyebrow;
  $('#heroTitle').textContent = title;
  if (sub != null) $('#heroSub').textContent = sub;
}

function setVpnState(s, detail) {
  state.vpnState = s;
  $('#pingRefresh').disabled = s !== 'connected';
  const dot = $('#statusDot');
  dot.className = 'dot';
  $('#powerBtn').dataset.state = s;
  $('#powerBtn').disabled = s === 'disconnecting';
  renderMode();

  const map = {
    disconnected: ['Disconnected', '', 'Connect'],
    connecting: ['Connecting', 'is-connecting', 'Cancel'],
    connected: ['Connected', 'is-connected', 'Disconnect'],
    disconnecting: ['Disconnecting', 'is-connecting', 'Wait'],
    error: ['Connection failed', 'is-error', 'Connect'],
  };
  const [t, cls, lbl] = map[s] || map.disconnected;
  $('#statusText').textContent = t;
  if (cls) dot.classList.add(cls);
  $('#powerLabel').textContent = lbl;

  const proto = $('#acProto').textContent;
  const endpoint = $('#acEndpoint').textContent;
  if (s === 'connecting') setHero('Establishing', 'Connecting', 'Negotiating a secure tunnel…');
  else if (s === 'connected') { const full = state.activeMode === 'tun' || ['WireGuard','OpenVPN'].includes(proto); const local = state.activeMode === 'manual'; setHero(full ? 'Full tunnel' : local ? 'Local proxy' : 'System proxy', 'Connected', full ? `Tunnel active to ${endpoint}.` : local ? `HTTP / SOCKS: 127.0.0.1:${state.settings.localPort || 10808}. Configure your app to use it.` : `Server verified. Apps using the Windows proxy are connected.`); }
  else if (s === 'disconnecting') setHero('Closing', 'Disconnecting', 'Tearing down the tunnel…');
  else if (s === 'error') setHero('Error', 'Failed', detail || 'Connection failed — see Logs.');
  else {
    const sel = state.profiles.find((p) => p.id === state.selectedId);
    setHero('Not connected', 'Offline', sel ? `Ready to connect ${sel.name}.` : 'Choose a profile to secure your connection.');
  }

  if (s === 'connected') state.connectedAt = Date.now();
  if (s === 'disconnected' || s === 'error') {
    state.activeId = null; state.connectedAt = null; resetMeters();
    if (detail === 'dropped') log('Connection dropped.', true);
    if (s === 'error' && detail) log(detail, true);
  }
  renderProfiles($('#search').value.toLowerCase());
}

function resetMeters() {
  $('#meterRx').title='Connect to view traffic.';$('#meterTx').title='Connect to view traffic.';
  $('#meterPing').textContent = '—';
  $('#meterPing').title = 'Connect to measure HTTPS latency.';
  $('#meterRx').textContent = '—';
  $('#meterTx').textContent = '—';
  $('#acUptime').textContent = '00:00:00';
}

// ---- Split tunnel --------------------------------------------------------

function wireSplitTunnel() {
  $$('#splitMode button').forEach((b) => {
    b.onclick = async () => { state.split = await L.split.update({ mode: b.dataset.mode }); resetRouteEditor(); renderSplit(); };
  });
  $('#ipAdd').onclick = addIp;
  $('#ipInput').onkeydown = (e) => { if (e.key === 'Enter') addIp(); };
  $('#appPick').onclick = async () => {
    const app = await L.split.pickApp();
    if (!app) return;
    $('#routeType').value = 'process_path'; updateRouteEditor(); $('#routeValue').value = app.path;
  };
  $('#routeFinal').onchange = async e => { try { state.split = await L.split.update({final:e.target.value}); } finally { renderSplit(); } };
  $('#routeType').onchange = updateRouteEditor;
  $('#routeCancel').onclick = resetRouteEditor;
  $('#routeSave').onclick = saveRoute;
  $('#routeLan').onclick = async () => {
    const rules = [...(state.split.rules || [])];
    if (!rules.some(r => r.type === 'private' && r.action === 'direct' && r.enabled)) rules.unshift({type:'private',value:'',network:'any',action:'direct',enabled:true});
    state.split = await L.split.update({rules}); resetRouteEditor(); renderSplit();
  };
}

let editingRoute = -1;
const routeLabels = {domain:'Exact domain',domain_suffix:'Domain + subdomains',domain_keyword:'Domain contains',ip_cidr:'IP / network',process_name:'Process name',process_path:'Process path',port:'Port',network:'Transport',private:'Local networks'};
const actionLabels = {proxy:'Through VPN',direct:'Direct',block:'Block'};
function updateRouteEditor() {
  const type = $('#routeType').value;
  $('#routeValueField').hidden = type === 'private';
  $('#appPick').hidden = !type.startsWith('process_');
  $('#routeNetwork').disabled = type === 'network';
  if (type === 'network') $('#routeNetwork').value = 'any';
  $('#routeValue').placeholder = ({domain:'example.com',domain_suffix:'example.com',domain_keyword:'example',ip_cidr:'192.168.1.0/24\n2001:db8::/32',process_name:'firefox.exe',process_path:'C:\\Program Files\\Mozilla Firefox\\firefox.exe',port:'443\n8000-9000',network:'udp'})[type] || '';
}
function resetRouteEditor() {
  editingRoute = -1; $('#routeEditorTitle').textContent = 'Add a rule'; $('#routeSave').textContent = 'Add rule'; $('#routeCancel').hidden = true; $('#routeValue').value = ''; $('#routeError').textContent = ''; updateRouteEditor();
}
async function saveRoute() {
  const rule = {type:$('#routeType').value,value:$('#routeValue').value,action:$('#routeAction').value,network:$('#routeNetwork').value,enabled:editingRoute < 0 ? true : state.split.rules[editingRoute].enabled};
  const rules = [...(state.split.rules || [])];
  if (editingRoute < 0) rules.push(rule); else rules[editingRoute] = rule;
  $('#routeSave').disabled = true;
  try { state.split = await L.split.update({rules}); resetRouteEditor(); renderSplit(); }
  catch(e) { $('#routeError').textContent = cleanError(e); }
  finally { $('#routeSave').disabled = false; }
}
function renderRouteRules() {
  const rules = state.split.rules || [];
  $('#routeFinal').value = state.split.final || 'proxy';
  $('#routeRules').innerHTML = rules.length ? rules.map((r,i) => `<li class="route-rule ${r.enabled ? '' : 'is-disabled'}"><input type="checkbox" data-route-toggle="${i}" aria-label="Enable rule ${i+1}" ${r.enabled ? 'checked' : ''}><div class="route-rule__text"><strong>${i+1}. ${escapeHtml(routeLabels[r.type] || r.type)}</strong><span>${escapeHtml(r.value || 'Private and local addresses')}${r.network !== 'any' ? ' · '+escapeHtml(r.network.toUpperCase()) : ''}</span></div><span class="route-action">${actionLabels[r.action]}</span><div class="route-controls"><button data-route-edit="${i}">Edit</button><button data-route-move="${i}" data-delta="-1" aria-label="Move rule ${i+1} up" ${i===0?'disabled':''}>↑</button><button data-route-move="${i}" data-delta="1" aria-label="Move rule ${i+1} down" ${i===rules.length-1?'disabled':''}>↓</button><button data-route-remove="${i}" aria-label="Delete rule ${i+1}">×</button></div></li>`).join('') : '<li class="hint">No rules yet. All traffic follows the default action.</li>';
  const persist = async next => { state.split = await L.split.update({rules:next}); resetRouteEditor(); renderSplit(); };
  $$('[data-route-toggle]').forEach(b => b.onchange = () => persist(rules.map((r,i)=>i===Number(b.dataset.routeToggle)?{...r,enabled:b.checked}:r)));
  $$('[data-route-remove]').forEach(b => b.onclick = () => persist(rules.filter((_,i)=>i!==Number(b.dataset.routeRemove))));
  $$('[data-route-move]').forEach(b => b.onclick = () => { const next=[...rules],i=Number(b.dataset.routeMove),j=i+Number(b.dataset.delta); [next[i],next[j]]=[next[j],next[i]]; return persist(next); });
  $$('[data-route-edit]').forEach(b => b.onclick = () => { editingRoute=Number(b.dataset.routeEdit); const r=rules[editingRoute]; $('#routeType').value=r.type; $('#routeValue').value=r.value; $('#routeAction').value=r.action; $('#routeNetwork').value=r.network; $('#routeEditorTitle').textContent='Edit rule '+(editingRoute+1); $('#routeSave').textContent='Save rule'; $('#routeCancel').hidden=false; $('#routeError').textContent=''; updateRouteEditor(); $('#routeEditorTitle').scrollIntoView({block:'center'}); });
}

async function addIp() {
  const val = $('#ipInput').value.trim();
  if (!val) return;
  state.split = await L.split.update({ ips: [...(state.split.ips || []), val] });
  $('#ipInput').value = '';
  renderSplit();
}

async function loadSplit() { state.split = await L.split.get(); renderSplit(); }

function renderSplit() {
  const mode = state.split.mode || 'off';
  $('#basicNetworks').hidden = mode === 'advanced';
  $('#advancedRouting').hidden = mode !== 'advanced';
  $('#basicRoutingNote').hidden = mode === 'advanced';
  renderRouteRules();
  $$('#splitMode button').forEach((b) => b.classList.toggle('is-active', b.dataset.mode === mode));
  const hints = {
    off: 'Use the routing defined by the selected profile.',
    exclude: 'Listed networks use your normal connection.',
    include: 'Only listed networks use the tunnel or proxy. Other destinations connect directly.',
    advanced: 'Ordered rules for domains, networks, applications and ports. First match wins.',
  };
  $('#splitHint').textContent = hints[mode];

  $('#ipList').innerHTML = (state.split.ips || [])
    .map((ip, i) => `<li class="chip"><span>${escapeHtml(ip)}</span><button data-ip="${i}">✕</button></li>`).join('');
  $$('#ipList [data-ip]').forEach((b) => {
    b.onclick = async () => { state.split = await L.split.update({ ips: state.split.ips.filter((_, i) => i !== Number(b.dataset.ip)) }); renderSplit(); };
  });

}

// ---- Settings ------------------------------------------------------------

function wireSettings() {
  $('#opacity').oninput = (e) => applyOpacity(Number(e.target.value));
  $('#opacity').onchange = (e) => L.settings.update({ opacity: Number(e.target.value) });
  $('#theme').onchange = async e => { await L.settings.update({theme:e.target.value}); applyTheme(e.target.value); };
  window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => applyTheme($('#theme').value));
  for (const key of ['autoStart','startMinimized','closeToTray','autoConnect','autoReconnect','serviceMode','keepServiceRunning','serviceAutoStart','tunIPv6']) {
    $('#' + key).onclick = () => toggleSwitch('#' + key, key);
  }
  for (const key of ['localPort','retryDelay','retryLimit','startupProfileId','testUrl','tunStack','tunMtu']) {
    $('#' + key).onchange = async e => {
      const value = ['localPort','retryDelay','retryLimit','tunMtu'].includes(key) ? Number(e.target.value) : e.target.value;
      try { state.settings = await L.settings.update({[key]:value}); }
      finally { e.target.value = state.settings[key] ?? ''; }
    };
  }
  $('#serviceRefresh').onclick = refreshService;
  for (const [id, action] of [['serviceInstall','install'],['serviceStop','stop'],['serviceRemove','uninstall']]) {
    $('#' + id).onclick = async () => { $('#' + id).disabled = true; try { await L.service.action(action); await loadSettings(); } finally { await refreshService(); } };
  }
  $('#logClear').onclick = () => ($('#log').innerHTML = '');
}

function applyOpacity(v) {
  $('#opacityVal').textContent = v;
  L.win.setOpacity(v / 100);
}

async function toggleSwitch(sel, key) {
  const el = $(sel);
  const on = el.dataset.on !== 'true';
  state.settings = await L.settings.update({ [key]: on });
  renderMode();
  el.dataset.on = String(on);
  el.setAttribute('aria-checked', String(on));
}

async function loadSettings() {
  state.settings = await L.settings.get();
  const theme = ['dark','light','system'].includes(state.settings.theme) ? state.settings.theme : 'dark';
  $('#theme').value = theme; applyTheme(theme);
  const v = state.settings.opacity ?? 100;
  $('#opacity').value = v;
  applyOpacity(v);
  for (const key of ['autoStart','startMinimized','closeToTray','autoConnect','autoReconnect','serviceMode','keepServiceRunning','serviceAutoStart','tunIPv6']) {
    $('#' + key).dataset.on = String(!!state.settings[key]); $('#' + key).setAttribute('aria-checked', String(!!state.settings[key]));
  }
  for (const key of ['localPort','retryDelay','retryLimit','testUrl','tunStack','tunMtu']) $('#' + key).value = state.settings[key] ?? ({localPort:10808,retryDelay:3,retryLimit:5,testUrl:'https://cp.cloudflare.com/generate_204',tunStack:'gvisor',tunMtu:1400}[key]);
  renderProfileChoices();
  if (!state.activeId && state.settings.lastProfileId && state.profiles.some(p => p.id === state.settings.lastProfileId)) selectProfile(state.settings.lastProfileId);
  renderMode();
}

// ---- Modal ---------------------------------------------------------------
let editingProfileId=null;
async function openEditor(id){
  const p=await L.profiles.get(id);if(!p?.raw)throw new Error('Profile configuration is missing.');
  openModal();editingProfileId=id;$('#pasteTitle').textContent='Edit profile';$('#pasteSave').textContent=p.subscriptionId?'Save as manual copy':'Save changes';$('#pasteNote').hidden=!p.subscriptionId;$('#pasteName').value=p.name;$('#pasteText').value=p.raw;
}

function wireModal() {
  $('#pasteCancel').onclick = closeModal;
  $('#pasteSave').onclick = async () => {
    const name = $('#pasteName').value.trim();
    const text = $('#pasteText').value.trim();
    if (!text) { $('#pasteError').textContent = 'Paste a configuration or share link first.'; return; }
    $('#pasteSave').disabled = true;
    try {
    let saved;
    if (editingProfileId) saved=await L.profiles.update({id:editingProfileId,name,raw:text});
    else if (/^(vmess|vless|trojan|ss|hysteria2?|hy2|tuic|socks5?|https?):\/\//i.test(text)) await L.profiles.addUri(text, name);
    else await L.profiles.addText(name, text);
    closeModal();
    await loadProfiles();
    if(saved){$('#profileGroup').value='all';selectProfile(saved.id);}
    log('Profile saved.');
    } catch (e) { $('#pasteError').textContent = cleanError(e); }
    finally { $('#pasteSave').disabled = false; }
  };
}
function openModal() { editingProfileId=null;$('#pasteTitle').textContent='Add a connection';$('#pasteSave').textContent='Save profile';$('#pasteNote').hidden=true;$('#pasteName').value = ''; $('#pasteText').value = ''; $('#pasteError').textContent = ''; $('#pasteModal').hidden = false; $('#pasteName').focus(); }
function closeModal() { $('#pasteModal').hidden = true;$('#pasteText').value='';editingProfileId=null;$('#addManual').focus(); }

// ---- Events --------------------------------------------------------------

function wireEvents() {
  L.on('subscriptions:changed',async()=>{await loadSubscriptions();await loadProfiles();});
  L.on('vpn:state', (p) => {
    if (p.active) {
      state.activeId = p.active.profileId;
      state.activeMode = p.active.mode;
      $('#acName').textContent = p.active.name;
      $('#acProto').textContent = protocolName(p.active.protocol || '');
      const prof = state.profiles.find((x) => x.id === p.active.profileId);
      if (prof) $('#acEndpoint').textContent = prof.endpoint || prof.server || '—';
    }
    setVpnState(p.state, p.detail);
  });
  L.on('vpn:log', (p) => log(p.line, /error|fail|warn/i.test(p.line)));
  L.on('vpn:stats', (p) => {
    $('#meterRx').textContent = p.rx == null ? '—' : fmtBytes(p.rxRate || 0) + '/s';
    $('#meterTx').textContent = p.tx == null ? '—' : fmtBytes(p.txRate || 0) + '/s';
    $('#meterRx').title = p.rx == null ? 'Traffic counters are not available from this engine.' : 'Downloaded this session: '+fmtBytes(p.rx);
    $('#meterTx').title = p.tx == null ? 'Traffic counters are not available from this engine.' : 'Uploaded this session: '+fmtBytes(p.tx);
  });
  L.on('vpn:latency', p => { if (state.vpnState === 'connected') renderLatency(p); });
}

function renderLatency(p) {
  $('#meterPing').textContent = p.milliseconds == null ? 'Failed' : p.milliseconds + ' ms';
  $('#meterPing').title = (p.error || `HTTPS request: ${p.milliseconds} ms · Including connection setup: ${p.totalMilliseconds ?? p.milliseconds} ms`) + ' · ' + new Date(p.checkedAt).toLocaleTimeString();
}

function startUptimeTicker() {
  setInterval(() => {
    if (state.vpnState === 'connected' && state.connectedAt) $('#acUptime').textContent = fmtUptime(Date.now() - state.connectedAt);
  }, 1000);
}

// ---- Helpers -------------------------------------------------------------

const pendingLogs = [];
function log(line, isErr = false) {
  if (pendingLogs.length < 200) pendingLogs.push({line: String(line).slice(0,1500), isErr, time: new Date().toLocaleTimeString('en-GB')});
}
setInterval(() => {
  if (!pendingLogs.length) return;
  const el = $('#log'), fragment = document.createDocumentFragment();
  for (const item of pendingLogs.splice(0)) {
    const div = document.createElement('div'); div.className = 'log__line' + (item.isErr ? ' is-err' : '');
    const time = document.createElement('span'); time.className = 't'; time.textContent = item.time;
    div.append(time, document.createTextNode(item.line)); fragment.append(div);
  }
  el.append(fragment);
  while (el.children.length > 300) el.firstChild.remove();
  if ($('[data-page="logs"]').classList.contains('is-active')) el.scrollTop = el.scrollHeight;
}, 300);

function fmtBytes(n) {
  if (n == null) return '— B';
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0, v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(i ? 1 : 0)} ${u[i]}`;
}

function fmtUptime(ms) {
  const s = Math.floor(ms / 1000);
  const h = String(Math.floor(s / 3600)).padStart(2, '0');
  const m = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
  const ss = String(s % 60).padStart(2, '0');
  return `${h}:${m}:${ss}`;
}

function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// ---- Preview mock --------------------------------------------------------

function createPreviewMock() {
  const noop = async () => {};
  let previewSettings = {theme:'dark',opacity:100,connectionMode:'proxy',autoReconnect:true,closeToTray:true};
  let previewSplit = {mode:'off',apps:[],ips:[],rules:[],final:'proxy'};
  const sample = [
    { id: '1', name: 'frankfurt-wg', protocol: 'wireguard', server: 'de.example.net', endpoint: 'de.example.net:51820' },
    { id: '2', name: 'office-openvpn', protocol: 'openvpn', server: 'vpn.corp.com', endpoint: 'vpn.corp.com:1194' },
    { id: '3', name: 'tokyo-vless', protocol: 'vless', server: 'jp.example.io', endpoint: 'jp.example.io:443' },
  ];
  return {
    win: { minimize: noop, maximize: noop, close: noop, setOpacity: noop },
    status: async () => ({ elevated: true, platform: 'preview' }),
    relaunchElevated: noop,
    profiles: { list: async () => sample, import: async () => ({ imported: [] }), addText: noop, addUri: noop, remove: async () => sample, get: async () => sample[0] },
    vpn: { connect: noop, disconnect: noop, current: async () => ({ state: 'disconnected', active: null }) },
    settings: { get: async () => previewSettings, update: async patch => (previewSettings={...previewSettings,...patch}) },
    service: {status:async()=>({installed:false,running:false}),action:async()=>{throw new Error('Windows service management requires the desktop application.')}},
    split: { get: async () => previewSplit, update: async p => (previewSplit={...previewSplit,...p}), pickApp: async () => null },
    on: () => () => {},
  };
}

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme === 'system' ? (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark') : theme;
}
function cleanError(e) { return String(e?.message || e).replace(/^Error invoking remote method '[^']+': (?:Error: )?/, ''); }
let noticeTimer;
window.addEventListener('unhandledrejection', e => {
  e.preventDefault(); const message = cleanError(e.reason); log(message, true);
  $('#notice').textContent = message; $('#notice').hidden = false;
  clearTimeout(noticeTimer); noticeTimer = setTimeout(() => $('#notice').hidden = true, 7000);
});
document.addEventListener('keydown', e => {
  if(e.key==='Escape')$$('.profile-actions').forEach(menu=>menu.open=false);
  if ($('#pasteModal').hidden) return;
  if (e.key === 'Escape') closeModal();
  if (e.key === 'Tab') {
    const controls = [...$('#pasteModal').querySelectorAll('input,textarea,button')].filter(el => !el.disabled);
    const first = controls[0], last = controls.at(-1);
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }
});
document.addEventListener('click',event=>{if(!event.target.closest('.profile-actions'))$$('.profile-actions').forEach(menu=>menu.open=false);});
document.addEventListener('DOMContentLoaded', () => {
  $$('.nav__item').forEach(el => { el.tabIndex = 0; el.setAttribute('role','button'); el.onkeydown = e => { if (['Enter',' '].includes(e.key)) { e.preventDefault(); el.click(); } }; });
  init();
});

function renderProfileChoices() {
  const options = state.profiles.map(p => '<option value="'+escapeHtml(p.id)+'">'+escapeHtml(p.name)+'</option>').join('');
  $('#quickProfile').innerHTML = options || '<option value="">Add a connection first</option>';
  $('#quickProfile').value = state.selectedId || state.profiles[0]?.id || '';
  $('#startupProfileId').innerHTML = '<option value="">Choose a profile</option>' + options;
  $('#startupProfileId').value = state.settings.startupProfileId || '';
}
function renderMode() {
  const busy = ['connecting','connected','disconnecting'].includes(state.vpnState);
  const p = state.profiles.find(p => p.id === state.selectedId);
  const native = ['wireguard','openvpn'].includes(p?.protocol);
  const mode = state.settings.connectionMode || 'proxy';
  $('#connectionMode').value = native ? 'native' : mode;
  $('#connectionMode').disabled = busy || native;
  $('#quickProfile').disabled = busy;
  $('#modeHint').textContent = native ? 'This profile uses its native VPN tunnel and requires administrator rights.' : mode === 'tun' ? 'All traffic is captured. DNS uses IPv4 by default; IPv6 is rejected unless enabled in Settings. Administrator rights required.' : mode === 'manual' ? 'Local HTTP / SOCKS proxy only. Windows network settings stay unchanged.' : 'Apps that use the Windows system proxy. Full TUN also covers apps that ignore proxy settings.';
  for (const key of ['localPort','testUrl','serviceMode','tunStack','tunMtu','tunIPv6']) $('#' + key).disabled = busy;
}
async function refreshService() {
  if (!L.service) return;
  const status = await L.service.status();
  $('#serviceStatus').textContent = status.running ? 'Running' : status.installed ? 'Installed · stopped' : 'Not installed';
    $('#serviceInstall').textContent = status.installed ? 'Update service' : 'Install';
    $('#serviceInstall').disabled = status.running || ['connecting','connected','disconnecting'].includes(state.vpnState);
  $('#serviceRemove').disabled = !status.installed;
  $('#serviceStop').disabled = !status.running;
}
