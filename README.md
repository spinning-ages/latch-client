<p align="center">
  <img src="docs/brand/banner.png" alt="Latch" width="720">
</p>

<p align="center">
  <strong>A quiet Windows VPN and proxy client for the servers you already use.</strong><br>
  Rust backend · Tauri 2 · sing-box · WireGuard · OpenVPN
</p>

<p align="center">
  <a href="https://spinning-ages.com"><img alt="Website" src="https://img.shields.io/badge/website-spinning--ages.com-2f7d5b?style=flat-square"></a>
  <img alt="Version 2.0.0" src="https://img.shields.io/badge/version-2.0.0-1f6feb?style=flat-square">
  <img alt="Windows 10 and 11 x64" src="https://img.shields.io/badge/platform-Windows%2010%20%7C%2011%20x64-555?style=flat-square">
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-555?style=flat-square"></a>
</p>

---

Latch is a desktop control surface for VPN and proxy configurations you already own. Import a profile, choose how traffic should be routed, and connect. It does not sell subscriptions, create accounts, or require a Latch server.

This is the **2.x modern line**: a Rust/Tauri shell with the same interface and engines as the legacy Electron app. The 1.x line remains available for Windows 7/8/8.1 and 32-bit systems; see [Version lines](docs/VERSIONS.md).

> **Status: development preview.** 2.0.0 is not released. The current public release is `1.5.2 Legacy`. It includes the optional Windows service, certificate pinning and native split tunneling. Live VPN and service installation tests were not run in the build environment; verify with a test profile first.

| Dark | Light |
|:---:|:---:|
| ![Latch dashboard in dark theme](docs/screenshots/dark.png) | ![Latch dashboard in light theme](docs/screenshots/light.png) |

## What is already ported

- Tauri 2 window, custom title bar, tray, single instance and close-to-tray.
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

The engine paths are resolved from `bin/` during development and from bundled
resources in a release build. `bin/` is not tracked in git; see
[Build from source](docs/BUILD.md).

## Build from source

Requirements: Windows 10/11 x64, Rust 1.90+, Node.js 20+ and WebView2.

```sh
npm install
npm run dev
npm test
npm run build
```

`npm test` runs the Rust test suite. `npm run build` creates an NSIS installer
under `src-tauri/target/release/bundle/nsis/`.

## Version lines

| Line | Stack | Systems | Status |
|---|---|---|---|
| `1.x` | Electron | Windows 7/8/8.1/10/11, x86/x64 | legacy |
| `2.x` | Rust/Tauri | Windows 10/11, x64 | current |

Releases are tagged on their line: `v1.5.1` for the legacy release and
`v2.0.0` for the modern release. See [docs/VERSIONS.md](docs/VERSIONS.md).

## License

[MIT](LICENSE) © spinning-ages

---

<p align="center">
  <a href="https://spinning-ages.com">spinning-ages.com</a> ·
  <a href="docs/VERSIONS.md">Version lines</a> ·
  <a href="docs/BUILD.md">Build</a>
</p>
