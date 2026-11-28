'use strict';

const { contextBridge, ipcRenderer } = require('electron');

// Secure bridge between the renderer and the privileged main process.
contextBridge.exposeInMainWorld('latch', {
  // Window controls
  win: {
    minimize: () => ipcRenderer.invoke('win:minimize'),
    maximize: () => ipcRenderer.invoke('win:maximize'),
    close: () => ipcRenderer.invoke('win:close'),
    setOpacity: (v) => ipcRenderer.invoke('win:setOpacity', v),
  },

  // System status / elevation
  status: () => ipcRenderer.invoke('app:status'),
  relaunchElevated: () => ipcRenderer.invoke('app:relaunchElevated'),

  // Profiles
  profiles: {
    list: () => ipcRenderer.invoke('profiles:list'),
    import: () => ipcRenderer.invoke('profiles:import'),
    addText: (name, text) => ipcRenderer.invoke('profiles:addText', { name, text }),
    addUri: (uri, name) => ipcRenderer.invoke('profiles:addUri', { uri, name }),
    remove: (id) => ipcRenderer.invoke('profiles:remove', id),
    get: (id) => ipcRenderer.invoke('profiles:get', id),
    update: input => ipcRenderer.invoke('profiles:update',input),
    export: id => ipcRenderer.invoke('profiles:export',id),
    copy: id => ipcRenderer.invoke('profiles:copy',id),
    duplicate: id => ipcRenderer.invoke('profiles:duplicate',id),
    folder: () => ipcRenderer.invoke('profiles:folder'),
  },

  // Connection
  vpn: {
    connect: (id) => ipcRenderer.invoke('vpn:connect', id),
    disconnect: () => ipcRenderer.invoke('vpn:disconnect'),
    current: () => ipcRenderer.invoke('vpn:current'),
    latency: () => ipcRenderer.invoke('vpn:latency'),
  },

  service: { status: () => ipcRenderer.invoke('service:status'), action: (action) => ipcRenderer.invoke('service:action', action) },
  subscriptions: {
    list:()=>ipcRenderer.invoke('subscriptions:list'),
    add:input=>ipcRenderer.invoke('subscriptions:add',input),
    update:id=>ipcRenderer.invoke('subscriptions:update',id),
    remove:id=>ipcRenderer.invoke('subscriptions:remove',id),
    interval:(id,hours)=>ipcRenderer.invoke('subscriptions:interval',{id,hours}),
  },

  // Settings & split tunnel
  settings: {
    get: () => ipcRenderer.invoke('settings:get'),
    update: (patch) => ipcRenderer.invoke('settings:update', patch),
  },
  split: {
    get: () => ipcRenderer.invoke('split:get'),
    update: (patch) => ipcRenderer.invoke('split:update', patch),
    pickApp: () => ipcRenderer.invoke('split:pickApp'),
  },

  // Events
  on: (channel, cb) => {
    const valid = ['vpn:state', 'vpn:log', 'vpn:stats', 'vpn:latency', 'subscriptions:changed'];
    if (!valid.includes(channel)) return () => {};
    const listener = (_e, payload) => cb(payload);
    ipcRenderer.on(channel, listener);
    return () => ipcRenderer.removeListener(channel, listener);
  },
});
