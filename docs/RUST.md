# Rust / Tauri shell

The 2.x line replaces the Electron main process with a Rust shell built on
Tauri 2. The existing `renderer/` interface is reused; only the privileged
backend and IPC bridge are new. See [VERSIONS.md](VERSIONS.md) for the legacy
1.x line.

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
- the optional Windows service, including startup and reconnect policy;
- certificate pinning with full-chain fingerprint verification and an SPKI pin;
- native split tunneling for WireGuard (include/exclude) and OpenVPN (exclude);
- window opacity, launch at sign-in and automatic connection on startup.

The Windows service and live VPN paths require administrator rights and real
servers. They compile and pass unit tests, but were not exercised against a
live tunnel in this environment.

## Development

```sh
npm install
npm run dev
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
npm run build
```

The Tauri bundle uses NSIS and the current `renderer/` directory.
