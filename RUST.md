# Rust / Tauri shell

This branch replaces the Electron main process with a Rust shell built on
Tauri 2. The existing `renderer/` interface is reused; only the privileged
backend and IPC bridge are new.

## Status

Implemented in Rust:

- window, custom title bar, tray menu, single instance and close-to-tray;
- persistent store, profiles, settings, subscriptions and split-tunnel rules;
- profile import/export, clipboard, duplicate and config folder;
- subscription download, validation and refresh;
- sing-box proxy, Full TUN and Local proxy modes;
- Windows system proxy with snapshot/restore and WinINet refresh;
- HTTPS connection checks, traffic counters and latency refresh;
- advanced routing rules;
- native WireGuard and OpenVPN backends;
- window opacity, launch at sign-in and automatic connection on startup.

Not ported yet:

- the optional Windows service;
- certificate pinning verification;
- native split tunneling.

Those paths return an explicit error instead of silently falling back to a
different mode.

## Development

```sh
npm install
npx tauri dev
```

Rust-only checks:

```sh
cargo test --manifest-path src-tauri/Cargo.toml
cargo check --manifest-path src-tauri/Cargo.toml
```

The backend resolves runtime engines from `bin/` during development and from
the bundled resources in a release build. `bin/` is not tracked in git; see
[BUILD.md](BUILD.md) for the expected layout.

## Build

```sh
npx tauri build
```

The Tauri bundle uses NSIS and the current `renderer/` directory.
