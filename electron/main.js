'use strict';

const { app, BrowserWindow, ipcMain, dialog, Menu, Tray, nativeImage, clipboard, shell } = require('electron');
const path = require('path');
const fs = require('fs');
const { exec, execFile } = require('child_process');

const Store = require('./store');
const { VpnManager } = require('./vpn/manager');
const parser = require('./vpn/configParser');
const service = require('./vpn/service');
const {inspectNetwork, checkNetwork} = require('./vpn/networkGuard');
const {BufferedLog} = require('./logger');

let win = null;
let store = null;
let vpn = null;
let tray = null;
let handingOffService = false;
const subscriptionUpdates = new Map();
async function refreshSubscription(id){
  if(subscriptionUpdates.has(id))return subscriptionUpdates.get(id);
  const task=(async()=>{
    const sub=store.state.subscriptions.find(s=>s.id===id);if(!sub)throw new Error('Subscription not found.');
    try{
      const net=require('electron').net;
      const fetcher=typeof net?.fetch==='function'?net.fetch:undefined;
      const feed=await require('./subscriptions').download(sub.url,fetcher);
      const result=store.syncSubscription(id,feed,vpn.activeInfo()?.profileId);updateTrayMenu();return result;
    }catch(e){store.subscriptionFailed(id,e.message);throw e;}
    finally{broadcast('subscriptions:changed',{});}
  })();
  subscriptionUpdates.set(id,task);
  try{return await task;}finally{subscriptionUpdates.delete(id);}
}
async function refreshDueSubscriptions(){
  if(!store)return;
  const now=Date.now();
  for(const sub of [...store.state.subscriptions]){
    if(sub.intervalHours>0&&(!sub.lastUpdated||now-sub.lastUpdated>=sub.intervalHours*3600000)&&(!sub.lastAttempt||now-sub.lastAttempt>=15*60000))await refreshSubscription(sub.id).catch(()=>{});
  }
}

const isDev = process.argv.includes('--dev');

function createWindow() {
  win = new BrowserWindow({
    width: 1180,
    height: 760,
    minWidth: 900,
    minHeight: 600,
    icon: path.join(__dirname, '..', 'renderer', 'assets', 'app.ico'),
    frame: false,
    transparent: false,
    backgroundColor: '#17181b',
    show: !store.getSettings().startMinimized,
    hasShadow: true,
    titleBarStyle: 'hidden',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
    },
  });

  win.setOpacity((store.getSettings().opacity || 100) / 100);
  Menu.setApplicationMenu(null);
  win.loadFile(path.join(__dirname, '..', 'renderer', 'index.html'));
  if (isDev) win.webContents.openDevTools({ mode: 'detach' });

  // Closing via the X minimizes to the tray instead of quitting. A real quit
  // (tray "Quit" / before-quit) sets app.isQuitting so the window can close.
  win.on('close', (e) => {
    if (!app.isQuitting && store.getSettings().closeToTray) {
      e.preventDefault();
      win.hide();
    } else if (!app.isQuitting) { e.preventDefault(); app.quit(); }
  });
}

function isElevated() {
  // Best-effort elevation check on Windows.
  return new Promise((resolve) => {
    if (process.platform !== 'win32') return resolve(true);
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', '$p=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent()); $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)'], {windowsHide:true}, (err,stdout) => resolve(!err && stdout.trim() === 'True'));
  });
}

function broadcast(channel, payload) {
  if (win && !win.isDestroyed()) win.webContents.send(channel, payload);
}

// Debug log to a file so connection attempts can be inspected.
const DBG_FILE = path.join(app.getPath('userData'), 'latch-debug.log');
const debugLog = new BufferedLog(DBG_FILE);
function dbg(msg) { debugLog.write(msg); }

// ---- System tray ----------------------------------------------------------

function showWindow() {
  if (!win || win.isDestroyed()) createWindow();
  else { win.show(); win.focus(); }
}

function createTray() {
  const iconPath = path.join(__dirname, '..', 'renderer', 'assets', 'app.ico');
  let img = nativeImage.createFromPath(iconPath);
  if (!img.isEmpty()) img = img.resize({ width: 16, height: 16 });
  tray = new Tray(img.isEmpty() ? nativeImage.createEmpty() : img);
  tray.setToolTip('Latch — disconnected');
  tray.on('double-click', showWindow);
  updateTrayMenu();
}

function updateTrayMenu() {
  if (!tray) return;
  const busy = vpn.state === 'connected' || vpn.state === 'connecting';
  const active = vpn.activeInfo();
  const connectItems = store.listProfiles().slice(0, 12).map((p) => ({
    label: `${p.name}  ·  ${p.protocol}`,
    click: () => connectProfile(p.id).catch((e) => broadcast('vpn:log', { time: Date.now(), line: e.message })),
  }));
  const menu = Menu.buildFromTemplate([
    { label: busy ? `● ${active?.name || ''} — ${vpn.state}` : 'Disconnected', enabled: false },
    { type: 'separator' },
    { label: 'Quick connect', enabled: !busy, submenu: connectItems.length ? connectItems : [{ label: 'No profiles', enabled: false }] },
    { label: 'Disconnect', enabled: busy, click: () => vpn.disconnect() },
    { type: 'separator' },
    { label: 'Show Latch', click: showWindow },
    { label: 'Quit', click: () => { app.isQuitting = true; app.quit(); } },
  ]);
  tray.setContextMenu(menu);
  tray.setToolTip(`Latch — ${vpn.state}`);
}

async function connectProfile(id) {
  const profile = store.getProfile(id);
  if (!profile) throw new Error('Profile not found');
  dbg(`CONNECT requested: ${profile.name} [${profile.protocol}] elevated=${await isElevated()}`);
  const result = await vpn.connect({
    profileId: id,
    name: profile.name,
    protocol: profile.protocol,
    configText: profile.raw,
    splitTunnel: store.getSplitTunnel(),
  });
  if (result) store.updateSettings({ lastProfileId: id });
  return result;
}

const serviceRemovalMode=process.argv.includes('--uninstall-service');
const hasLock = serviceRemovalMode || app.requestSingleInstanceLock();
if (!hasLock) app.exit(0);
app.on('second-instance', showWindow);

app.whenReady().then(async () => {
  if(serviceRemovalMode){
    try{
      if(!await isElevated())throw new Error('Administrator rights are required to remove the Latch service.');
      await service.uninstall({removeFiles:true});app.exit(0);
    }catch(e){dialog.showErrorBox('Latch service removal',e.message);app.exit(1);}
    return;
  }
  store = new Store(app.getPath('userData'));
  vpn = new VpnManager({ getSettings: () => store.getSettings(), preflight: async options => checkNetwork(await inspectNetwork(), options) });

  vpn.on('state', (p) => {
    broadcast('vpn:state', p);
    updateTrayMenu();
    dbg(`STATE: ${p.state}${p.detail ? ' | ' + p.detail : ''}`);
  });
  vpn.on('log', (p) => { broadcast('vpn:log', p); dbg(`LOG: ${p.line}`); });
  vpn.on('stats', (p) => broadcast('vpn:stats', p));
  vpn.on('latency', (p) => broadcast('vpn:latency', p));

  dbg(`=== app start, elevated=${await isElevated()} ===`);

  await require('./vpn/xray').clearSystemProxy().catch(e => dbg(`Proxy recovery: ${e.message}`));
  createWindow();
  if(process.platform==='win32'&&store.getSettings().autoStart){
    try{app.setLoginItemSettings({openAtLogin:true,path:process.env.PORTABLE_EXECUTABLE_FILE||process.execPath,args:['--startup']});}
    catch(e){dbg('Startup registration could not be updated: '+e.message);}
  }
  const subscriptionTimer=setInterval(refreshDueSubscriptions,60000);subscriptionTimer.unref();
  setTimeout(refreshDueSubscriptions,5000).unref();
  createTray();
  const restored = await vpn.restoreService().catch(e => { dbg('Service status: '+e.message); return false; });
  if (!restored && store.getSettings().autoConnect) {
    const startupGeneration = vpn.generation;
    setTimeout(() => {
      const id = store.getSettings().startupProfileId;
      if (id && startupGeneration === vpn.generation && vpn.state === 'disconnected' && !app.isQuitting) connectProfile(id).catch(e => { vpn._setState('error', e.message); showWindow(); });
    }, 2000);
  }

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

let quitReady = false;
app.on('before-quit', async (event) => {
  if (quitReady) return;
  event.preventDefault();
  app.isQuitting = true;
  try {
    if (!(vpn?.activeInfo()?.service && (store.getSettings().keepServiceRunning || handingOffService))) await vpn?.disconnect();
    else vpn._stopStats();
    await debugLog.close();
  } catch (error) {
    app.isQuitting = false;
    showWindow();
    broadcast('vpn:state', {state:'error', detail:'Could not stop the connection: ' + error.message, active:vpn?.activeInfo()});
    return;
  }
  quitReady = true;
  app.quit();
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});

// ---- Window controls ------------------------------------------------------

ipcMain.handle('win:minimize', () => win?.minimize());
ipcMain.handle('win:maximize', () => {
  if (!win) return;
  win.isMaximized() ? win.unmaximize() : win.maximize();
});
ipcMain.handle('win:close', () => win?.close());
ipcMain.handle('win:setOpacity', (_e, value) => {
  // Used by the transparency slider to adjust the window's compositing alpha.
  if (win) win.setOpacity(Math.max(0.4, Math.min(1, value)));
});

// ---- System / status ------------------------------------------------------

ipcMain.handle('app:status', async () => ({
  elevated: await isElevated(),
  platform: process.platform,
  backends: vpn.backendStatus(),
  protocols: parser.PROTOCOLS,
  version: app.getVersion(),
  service: await service.status().catch(() => ({installed:false,running:false})),
}));

ipcMain.handle('app:relaunchElevated', async () => {
  if (process.platform !== 'win32') return { ok: false, reason: 'Only Windows supports auto-elevation here.' };
  const exe = process.env.PORTABLE_EXECUTABLE_FILE || process.execPath;
  const quote = value => "'" + value.replace(/'/g, "''") + "'";
  const args = app.isPackaged ? '' : ' -ArgumentList ' + quote('"' + app.getAppPath() + '"');
  const ps = 'Start-Process -FilePath ' + quote(exe) + args + ' -Verb RunAs -WindowStyle Hidden';
  if (vpn.active && !vpn.activeInfo()?.service) await vpn.disconnect();
  handingOffService = !!vpn.activeInfo()?.service;
  app.releaseSingleInstanceLock();
  try {
    await require('util').promisify(execFile)('powershell', ['-NoProfile', '-NonInteractive', '-Command', ps], { windowsHide: true });
    app.quit();
    return { ok: true };
  } catch (e) {
    handingOffService = false;
    app.requestSingleInstanceLock();
    throw new Error('Administrator restart was cancelled or failed.');
  }
});

// ---- Profiles -------------------------------------------------------------

ipcMain.handle('profiles:list', () => store.listProfiles());
ipcMain.handle('subscriptions:list',()=>store.listSubscriptions());
ipcMain.handle('subscriptions:add',async(_e,input)=>{const id=store.addSubscription(input);await refreshSubscription(id).catch(()=>{});return store.listSubscriptions();});
ipcMain.handle('subscriptions:update',(_e,id)=>refreshSubscription(id));
ipcMain.handle('subscriptions:remove',(_e,id)=>{const result=store.removeSubscription(id,vpn.activeInfo()?.profileId);updateTrayMenu();return result;});
ipcMain.handle('subscriptions:interval',(_e,{id,hours})=>store.subscriptionInterval(id,hours));

ipcMain.handle('profiles:import', async () => {
  const res = await dialog.showOpenDialog(win, {
    title: 'Import VPN configuration',
    properties: ['openFile', 'multiSelections'],
    filters: [
      { name: 'VPN configs', extensions: ['conf', 'ovpn', 'wg', 'sswan', 'mobileconfig'] },
      { name: 'All files', extensions: ['*'] },
    ],
  });
  if (res.canceled) return { imported: [] };
  const imported = [];
  for (const file of res.filePaths) {
    const text = fs.readFileSync(file, 'utf8');
    const parsed = parser.parse(text, path.basename(file));
    const meta = store.addProfile({
      name: path.basename(file).replace(/\.[^.]+$/, ''),
      protocol: parsed.protocol,
      server: parsed.server,
      endpoint: parsed.endpoint,
      meta: { address: parsed.address, dns: parsed.dns, transport: parsed.transport, cipher: parsed.cipher },
      raw: text,
    });
    imported.push(meta);
  }
  updateTrayMenu();
  return { imported };
});

ipcMain.handle('profiles:addText', (_e, { name, text }) => {
  const parsed = parser.parse(text, name || '');
  const meta = store.addProfile({
    name: name || `${parsed.protocol}-profile`,
    protocol: parsed.protocol,
    server: parsed.server,
    endpoint: parsed.endpoint,
    meta: { address: parsed.address, dns: parsed.dns, transport: parsed.transport, cipher: parsed.cipher },
    raw: text,
  });
  updateTrayMenu();
  return meta;
});

ipcMain.handle('profiles:addUri', (_e, { uri, name }) => {
  const parsed = parser.parseUri(uri.trim());
  const protocol = parser.detectFromUri(uri);
  let host = '';
  try {
    host = new URL(uri).host;
  } catch {
    /* some schemes (vmess base64) won't parse as URL */
  }
  const meta = store.addProfile({
    name: name || parsed.name,
    protocol: parsed.protocol,
    server: parsed.server,
    endpoint: parsed.endpoint,
    meta: {},
    raw: uri,
  });
  updateTrayMenu();
  return meta;
});

ipcMain.handle('profiles:remove', (_e, id) => {
  if (vpn.activeInfo()?.profileId === id) throw new Error('Disconnect this profile before deleting it.');
  store.removeProfile(id);
  updateTrayMenu();
  return store.listProfiles();
});

ipcMain.handle('profiles:get', (_e, id) => store.getProfile(id));
ipcMain.handle('profiles:update',(_e,{id,name,raw})=>{
  const profile=store.getProfile(id);if(!profile)throw new Error('Profile not found.');
  if(!profile.subscriptionId&&vpn.activeInfo()?.profileId===id)throw new Error('Disconnect this profile before editing it.');
  const result=store.updateProfile(id,{name,raw});updateTrayMenu();return result;
});
ipcMain.handle('profiles:copy',(_e,id)=>{const profile=store.getProfile(id);if(!profile?.raw)throw new Error('Profile configuration is missing.');clipboard.writeText(profile.raw);return true;});
ipcMain.handle('profiles:duplicate',(_e,id)=>{const p=store.getProfile(id);if(!p?.raw)throw new Error('Profile configuration is missing.');const result=store.addProfile({...p,name:p.name+' (copy)',subscriptionId:undefined,subscriptionKey:undefined});updateTrayMenu();return result;});
ipcMain.handle('profiles:export',async(_e,id)=>{
  const p=store.getProfile(id);if(!p?.raw)throw new Error('Profile configuration is missing.');
  const extension=p.protocol==='openvpn'?'ovpn':['wireguard'].includes(p.protocol)?'conf':'txt';
  const filename=(p.name.replace(/[<>:"/\\|?*\x00-\x1f]/g,'_').replace(/[. ]+$/,'')||'profile').slice(0,120);
  const result=await dialog.showSaveDialog(win,{title:'Export profile',defaultPath:filename+'.'+extension,filters:[{name:'Profile configuration',extensions:[extension]},{name:'All files',extensions:['*']}]});
  if(result.canceled||!result.filePath)return false;fs.writeFileSync(result.filePath,p.raw,'utf8');return true;
});
ipcMain.handle('profiles:folder',()=>shell.openPath(store.profilesDir));

// ---- Connection -----------------------------------------------------------

ipcMain.handle('vpn:connect', async (_e, id) => {
  try {
    return await connectProfile(id);
  } catch (e) {
    dbg(`CONNECT ERROR: ${e.message}`);
    throw e;
  }
});

ipcMain.handle('vpn:disconnect', () => vpn.disconnect());
ipcMain.handle('vpn:current', () => ({ state: vpn.state, active: vpn.activeInfo() }));
ipcMain.handle('vpn:latency', () => vpn.measureLatency());

// ---- Settings & split tunnel ---------------------------------------------

ipcMain.handle('settings:get', () => store.getSettings());
ipcMain.handle('settings:update', async (_e, patch) => {
    const routing = ['connectionMode','localPort','serviceMode','testUrl','tunStack','tunMtu','tunIPv6'];
  if (vpn.active && routing.some(key => key in patch)) throw new Error('Disconnect before changing the connection mode or proxy settings.');
  const previous = {...store.getSettings()};
  const result = store.updateSettings(patch);
  try {
    if ('autoStart' in patch) {
      const executable = process.env.PORTABLE_EXECUTABLE_FILE || process.execPath;
      if (!app.isPackaged) throw new Error('Windows autostart is available in the built executable.');
      app.setLoginItemSettings({ openAtLogin: result.autoStart, path: executable, args: ['--startup'] });
      if (app.getLoginItemSettings({path:executable,args:['--startup']}).openAtLogin !== result.autoStart) throw new Error('Windows did not save the startup entry.');
    }
    if ('serviceAutoStart' in patch || ('autoReconnect' in patch && vpn.activeInfo()?.service)) {
      if (!await isElevated()) throw new Error('Restart as administrator to change service startup.');
      await service.configure(result);
    }
    return result;
  } catch(e) { store.state.settings = previous; store._save(); throw e; }
});
ipcMain.handle('service:status', () => service.status());
ipcMain.handle('service:action', async (_e, action) => {
  if (!['install','uninstall','stop'].includes(action)) throw new Error('Unknown service action.');
  if (!await isElevated()) throw new Error('Restart as administrator to manage the Windows service.');
  if (action === 'install' && vpn.active) throw new Error('Disconnect before installing the service.');
  if (['stop','uninstall'].includes(action) && vpn.activeInfo()?.service) await vpn.disconnect();
  const result = await service[action]();
  if (action === 'uninstall') store.updateSettings({serviceMode:false, serviceAutoStart:false});
  return result || service.status();
});

ipcMain.handle('split:get', () => store.getSplitTunnel());
ipcMain.handle('split:update', (_e, patch) => store.updateSplitTunnel(patch));
ipcMain.handle('split:pickApp', async () => {
  const res = await dialog.showOpenDialog(win, {
    title: 'Select an application to exclude/include',
    properties: ['openFile'],
    filters: [{ name: 'Executables', extensions: ['exe'] }],
  });
  if (res.canceled || !res.filePaths[0]) return null;
  return { path: res.filePaths[0], name: path.basename(res.filePaths[0]) };
});
