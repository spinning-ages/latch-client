// Compatibility bridge for the Tauri shell. Electron injects window.latch from
// preload.js; this file only runs when the Tauri IPC globals are present.
(function () {
  if (window.latch || !window.__TAURI__) return;

  const invoke = window.__TAURI__.core.invoke;
  const listen = window.__TAURI__.event.listen;
  const call = (command, args) => invoke(command, args || {});

  const validEvents = [
    'vpn:state',
    'vpn:log',
    'vpn:stats',
    'vpn:latency',
    'subscriptions:changed',
  ];

  window.latch = {
    win: {
      minimize: () => call('win_minimize'),
      maximize: () => call('win_maximize'),
      close: () => call('win_close'),
      setOpacity: (value) => call('win_set_opacity', { value }),
    },

    status: () => call('app_status'),
    relaunchElevated: () => call('app_relaunch_elevated'),

    profiles: {
      list: () => call('profiles_list'),
      import: () => call('profiles_import'),
      addText: (name, text) => call('profiles_add_text', { name, text }),
      addUri: (uri, name) => call('profiles_add_uri', { uri, name }),
      remove: (id) => call('profiles_remove', { id }),
      get: (id) => call('profiles_get', { id }),
      update: (input) => call('profiles_update', input),
      export: (id) => call('profiles_export', { id }),
      copy: (id) => call('profiles_copy', { id }),
      duplicate: (id) => call('profiles_duplicate', { id }),
      folder: () => call('profiles_folder'),
    },

    vpn: {
      connect: (id) => call('vpn_connect', { id }),
      disconnect: () => call('vpn_disconnect'),
      current: () => call('vpn_current'),
      latency: () => call('vpn_latency'),
    },

    service: {
      status: () => call('service_status'),
      action: (action) => call('service_action', { action }),
    },

    subscriptions: {
      list: () => call('subscriptions_list'),
      add: (input) => call('subscriptions_add', {
        name: input.name,
        url: input.url,
        intervalHours: input.intervalHours,
      }),
      update: (id) => call('subscriptions_update', { id }),
      remove: (id) => call('subscriptions_remove', { id }),
      interval: (id, hours) => call('subscriptions_interval', { id, hours }),
    },

    settings: {
      get: () => call('settings_get'),
      update: (patch) => call('settings_update', { patch }),
    },

    split: {
      get: () => call('split_get'),
      update: (patch) => call('split_update', { patch }),
      pickApp: () => call('split_pick_app'),
    },

    on: (channel, callback) => {
      if (!validEvents.includes(channel)) return () => {};
      let dispose = null;
      const pending = listen(channel, (event) => callback(event.payload)).then((fn) => {
        dispose = fn;
        return fn;
      });
      return () => {
        if (dispose) dispose();
        else pending.then((fn) => fn());
      };
    },
  };

  for (const element of document.querySelectorAll('.topbar__drag, .rail__brand')) {
    element.setAttribute('data-tauri-drag-region', '');
  }
})();
