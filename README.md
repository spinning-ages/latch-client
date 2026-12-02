<p align="center">
  <img src="docs/brand/banner.png" alt="Latch" width="720">
</p>

<h1 align="center">Latch</h1>

<p align="center">
  <strong>A quiet Windows VPN and proxy client for the servers you already use.</strong><br>
  Rust backend · Tauri · sing-box · WireGuard · OpenVPN
</p>

<p align="center">
  <a href="https://spinning-ages.com"><img alt="Website" src="https://img.shields.io/badge/website-spinning--ages.com-2f7d5b?style=flat-square"></a>
  <img alt="Windows x64" src="https://img.shields.io/badge/platform-Windows%20x64-555?style=flat-square">
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-555?style=flat-square"></a>
</p>

---

Latch is a desktop control surface for VPN and proxy configurations you already own. Import a profile, choose how traffic should be routed, and connect. It does not sell subscriptions, create accounts, or require a Latch server.

This is the **modern Rust/Tauri line**: a native Rust backend with the shared web interface. A legacy Electron line is kept separately for compatibility; see [Version lines](docs/VERSIONS.md).

| Dark | Light |
|:---:|:---:|
| ![Latch dashboard in dark theme](docs/screenshots/dark.png) | ![Latch dashboard in light theme](docs/screenshots/light.png) |

## Downloads

Use the [latest release](https://github.com/spinning-ages/latch-client/releases/latest) or browse all [releases](https://github.com/spinning-ages/latch-client/releases).

- **Installer** for current Windows x64 systems.
- **Portable build** with bundled runtime engines.

Official builds are not code-signed. If Windows SmartScreen warns, verify the download first; the release page provides checksums.

## Features

- Tauri shell, custom title bar, tray, single instance and close-to-tray.
- Persistent store, profiles, settings, subscriptions and split-tunnel rules.
- Profile import/export, clipboard, duplicate and config folder.
- Subscription download, validation and refresh.
- sing-box System proxy, Full TUN and Local proxy modes.
- Windows system proxy with snapshot/restore and WinINet refresh.
- HTTPS connection checks, traffic counters and latency refresh.
- Advanced routing rules.
- Native WireGuard and OpenVPN backends.
- Optional Latch Tunnel Windows service.
- Certificate pinning with full-chain fingerprint verification.
- Split tunneling for native WireGuard/OpenVPN profiles.
- Window opacity, launch at sign-in and automatic connection on startup.

The engine paths are resolved from `bin/` during development and from bundled resources in a release build. `bin/` is not tracked in git; see [Build from source](docs/BUILD.md).

## Build from source

Requirements: current Windows x64, current stable Rust, current Node.js and WebView2.

```sh
npm install
npm run dev
npm test
npm run build
```

`npm test` runs the Rust test suite. `npm run build` creates an NSIS installer under `src-tauri/target/release/bundle/nsis/`.

## Version lines

| Line | Stack | Systems | Status |
|---|---|---|---|
| Legacy Electron | Electron | Older Windows and 32-bit systems | Legacy |
| Modern | Rust/Tauri | Current Windows x64 | Current |

Releases are tagged on their line. See [docs/VERSIONS.md](docs/VERSIONS.md).

## License

[MIT](LICENSE) © spinning-ages

---

<p align="center">
  <a href="https://spinning-ages.com">spinning-ages.com</a> ·
  <a href="docs/VERSIONS.md">Version lines</a> ·
  <a href="docs/BUILD.md">Build</a>
</p>
