<p align="center">
  <img src="docs/brand/banner.png" alt="Latch" width="720">
</p>

<h1 align="center">Latch</h1>

<p align="center">
  <strong>A quiet Windows VPN and proxy client for the servers you already use.</strong><br>
  Electron · sing-box · WireGuard · OpenVPN
</p>

<p align="center">
  <a href="https://spinning-ages.com"><img alt="Website" src="https://img.shields.io/badge/website-spinning--ages.com-2f7d5b?style=flat-square"></a>
  <img alt="Windows" src="https://img.shields.io/badge/platform-Windows-555?style=flat-square">
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-555?style=flat-square"></a>
</p>

---

Latch is a desktop control surface for VPN and proxy configurations you already own. Import a profile, choose how traffic should be routed, and connect. It does not sell subscriptions, create accounts, or require a Latch server.

This is the **legacy Electron line**. A modern Rust/Tauri line is kept separately for current systems; see [Version lines](docs/VERSIONS.md).

| Dark | Light |
|:---:|:---:|
| ![Latch dashboard in dark theme](docs/screenshots/dark.png) | ![Latch dashboard in light theme](docs/screenshots/light.png) |

## Downloads

Use the [latest release](https://github.com/spinning-ages/latch-client/releases/latest) or browse all [releases](https://github.com/spinning-ages/latch-client/releases).

- **Installer** with bundled runtime engines.
- **Portable build** with bundled runtime engines.
- **Compatibility builds** for older Windows systems and 32-bit installs.

The builds are not code-signed. If Windows SmartScreen shows a warning, verify the download first; the release page provides checksums.

## Features

- Persistent profiles, settings, subscriptions and split-tunnel rules.
- Profile import/export, clipboard, duplicate and config folder.
- Subscription download, validation and refresh.
- System proxy, Full TUN and local proxy modes.
- Windows system proxy snapshot/restore and WinINet refresh.
- HTTPS connection checks, traffic counters and latency refresh.
- Advanced routing rules.
- Native WireGuard and OpenVPN backends.
- Optional Latch Tunnel Windows service.
- Certificate pinning with full-chain fingerprint verification.
- Split tunneling for native WireGuard/OpenVPN profiles.
- Tray, single instance, launch at sign-in, automatic connection and window opacity.

## Building from source

Requirements: current Windows, current Node.js and npm.

```sh
npm install
npm test
npm start
npm run build
```

The repository contains source code only. Third-party runtime engines are not tracked in git; see [BUILD.md](docs/BUILD.md) for the expected `bin/` layout and build notes. Official release builds bundle all required engines. OpenVPN profiles should use embedded certificates/keys; interactive credentials and external relative file references are not managed by the import form.

## License

[MIT](LICENSE) © spinning-ages

---

<p align="center">
  <a href="https://spinning-ages.com">spinning-ages.com</a> ·
  <a href="https://github.com/spinning-ages/latch-client/releases">Releases</a> ·
  <a href="https://github.com/spinning-ages/latch-client/issues">Issues</a>
</p>
