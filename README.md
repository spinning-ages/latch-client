<p align="center">
  <img src="docs/brand/banner.png" alt="Latch" width="720">
</p>

<h1 align="center">Latch 1.5.1 Legacy</h1>

<p align="center">
  <strong>A quiet Windows VPN and proxy client for the servers you already use.</strong><br>
  System proxy · Full TUN · Local proxy · WireGuard · OpenVPN
</p>

<p align="center">
  <a href="https://spinning-ages.com"><img alt="Website" src="https://img.shields.io/badge/website-spinning--ages.com-2f7d5b?style=flat-square"></a>
  <img alt="Version 1.5.1" src="https://img.shields.io/badge/version-1.5.1--legacy-1f6feb?style=flat-square">
  <img alt="Windows 10 and 11" src="https://img.shields.io/badge/platform-Windows%207-11%20x86%2Fx64-555?style=flat-square">
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-555?style=flat-square"></a>
</p>

<p align="center">
  <a href="#installation">Installation</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#connection-modes">Connection modes</a> ·
  <a href="#supported-protocols">Protocols</a> ·
  <a href="https://github.com/spinning-ages/latch-client/releases">Releases</a> ·
  <a href="https://github.com/spinning-ages/latch-client/issues">Issues</a>
</p>

---

> **Version lines.** `1.5.1 Legacy` is the compatibility build for Windows 7/8/8.1 and 32-bit Windows. For Windows 10/11 x64 on the current Electron line use [`1.5.2 Legacy`](https://github.com/spinning-ages/latch-client/releases/tag/v1.5.2). The Rust/Tauri build is `2.0.0`.

Latch is a desktop control surface for VPN and proxy configurations you already own. Import a profile, choose how traffic should be routed, and connect. It does not sell subscriptions, create accounts, or require a Latch server.

| Dark | Light |
|:---:|:---:|
| ![Latch dashboard in dark theme](docs/screenshots/dark.png) | ![Latch dashboard in light theme](docs/screenshots/light.png) |

## Installation

### Installer (recommended)

1. Download the build for your system:
   - **[Latch-Setup-1.5.1-x64.exe](https://github.com/spinning-ages/latch-client/releases/latest/download/Latch-Setup-1.5.1-x64.exe)** for 64-bit Windows.
   - **[Latch-Setup-1.5.1-x86.exe](https://github.com/spinning-ages/latch-client/releases/latest/download/Latch-Setup-1.5.1-x86.exe)** for 32-bit Windows.
2. Run the installer and choose a destination folder.
3. Launch Latch from the Start menu or desktop shortcut.

The build is not code-signed. If Windows SmartScreen shows a warning, open **More info** and choose **Run anyway**.

### Portable

- **[Latch-1.5.1-Windows-x64-Portable.exe](https://github.com/spinning-ages/latch-client/releases/latest/download/Latch-1.5.1-Windows-x64-Portable.exe)** — 64-bit.
- **[Latch-1.5.1-Windows-x86-Portable.exe](https://github.com/spinning-ages/latch-client/releases/latest/download/Latch-1.5.1-Windows-x86-Portable.exe)** — 32-bit.

Run the file from a permanent folder. No installation is required. Keep it in the same location if you enable launch at sign-in.

### Requirements

- Windows 7, 8, 8.1, 10 or 11.
- x86 (32-bit) or x64 (64-bit).
- Administrator rights for **Full TUN**, native **WireGuard**, native **OpenVPN**, and the optional Windows service.
- The x86 build bundles sing-box for proxy and Full TUN modes. Native WireGuard is not available on 32-bit Windows.

Verify a download against **[SHA256SUMS.txt](https://github.com/spinning-ages/latch-client/releases/latest/download/SHA256SUMS.txt)** if you want to check integrity.

## Quick start

1. **Import a profile.** Open **Profiles** and use **Import file**, **Paste config** or **Add subscription**.
   Supported files include `.conf`, `.ovpn`, `.wg`, `.sswan` and `.mobileconfig`. Share links for VLESS, VMess, Trojan, Shadowsocks, SOCKS, HTTP, Hysteria2 and TUIC can be pasted directly.
2. **Choose a traffic mode** on the dashboard: **System proxy**, **Full TUN** or **Local proxy**.
3. **Connect.** For Full TUN or native VPN profiles, approve the elevation prompt or use **Relaunch elevated** in the banner.
4. **Check the result.** The dashboard shows the active profile, endpoint, uptime, transfer rates and an HTTPS latency check.

Profiles, subscriptions and settings stay local in `%APPDATA%\latch\latch\`. Configuration files contain credentials and are never uploaded by Latch.

## Connection modes

| Mode | What it does | Scope | Admin |
|---|---|---|---|
| **System proxy** | Starts a local proxy, verifies HTTPS through the selected server, then sets the Windows user proxy. | Proxy-aware applications only. | No |
| **Full TUN** | Creates a Wintun adapter through sing-box and captures IPv4, IPv6 and DNS. | All applications and services. | Yes |
| **Local proxy** | Exposes HTTP and SOCKS on `127.0.0.1`. | Applications configured to use the local proxy. | No |
| **Native VPN** | Hands the configuration to WireGuard or OpenVPN and uses the routes defined in it. | Depends on the profile. | Yes |

Full TUN captures IPv6 and rejects it unless **Carry IPv6** is enabled, so IPv6 cannot bypass the tunnel. UDP support depends on the remote protocol; an HTTP proxy cannot carry arbitrary UDP.

Before connecting, Latch checks for conflicting VPN routes and an existing system proxy. It never stops another client's tunnel automatically. Disconnect any other active VPN client before routing all traffic through Latch.

## Supported protocols

| Protocol | Engine | Available in |
|---|---|---|
| WireGuard | Native WireGuard | Native VPN |
| OpenVPN | Native OpenVPN | Native VPN |
| VLESS | sing-box | System proxy, Full TUN, Local proxy |
| VMess | sing-box | System proxy, Full TUN, Local proxy |
| Trojan | sing-box | System proxy, Full TUN, Local proxy |
| Shadowsocks | sing-box | System proxy, Full TUN, Local proxy |
| SOCKS5 | sing-box | System proxy, Full TUN, Local proxy |
| HTTP / HTTPS | sing-box | System proxy, Full TUN, Local proxy |
| Hysteria2 | sing-box | System proxy, Full TUN, Local proxy |
| TUIC | sing-box | System proxy, Full TUN, Local proxy |

Certificate pinning is supported for profiles that provide `pcs` / `pinnedPeerCertSha256` values. Latch verifies the full certificate fingerprint before connecting and derives an SPKI pin for sing-box.

## Routing and split tunneling

Basic include/exclude rules work with every proxy protocol in all three modes. Native WireGuard supports include and exclude rules; native OpenVPN supports exclusions. Advanced mode adds ordered rules for domains, IPv4/IPv6 networks, process name/path, ports and private networks, with proxy, direct or block actions and a default action.

- Process rules require **Full TUN**.
- Native VPN profiles support basic network rules only.
- A separate kill switch is not implemented. If an engine stops, traffic can return to the normal connection.

## Subscriptions

**Profiles → Add subscription** imports V2Ray/v2rayN link lists in plain text or Base64. Subscriptions refresh manually or every 4, 12 or 24 hours while Latch is running. Provider quota and expiry headers are shown when supplied. A failed refresh keeps the previous servers. Clash YAML and sing-box outbound JSON feeds are not supported.

Subscription URLs and raw credentials stay on the machine. Displayed metadata omits the URL token.

## Startup, tray and Windows service

Settings control launch at sign-in, starting in the tray, automatic connection to a chosen profile, close-to-tray behavior, retry delay and retry limit. Retry delays increase up to 60 seconds; manual **Disconnect** cancels pending retries.

The optional **Latch Tunnel** service provides a boot-time Full TUN connection without an interactive elevation prompt:

1. Restart Latch as administrator using the banner.
2. Install the service in **Settings**.
3. Select **Full TUN** and enable **Run TUN as a Windows service**.
4. Connect a proxy profile successfully once to create the protected service configuration.
5. Optionally enable **Start service with Windows** and **Keep service running after Quit**.

The service is managed by WinSW, runs as `LatchTunnel`, and stores its executable and configuration in `%ProgramData%\Latch\Service`, restricted to SYSTEM and Administrators. Disconnect stops the service connection. Closing the window keeps a service connection only when the corresponding setting is enabled.

## Security and performance

- No analytics, telemetry or per-request access logs.
- Error logs are bounded, written asynchronously in batches and rotated at 2 MB.
- The UI batches at most 300 displayed log records.
- Engines have a pipe-based crash watchdog: if the UI dies, only its matching engine process is stopped and its owned proxy settings are restored.
- Traffic counters come from an authenticated loopback-only engine API. Native OpenVPN does not report byte counters.
- Dashboard latency is an HTTPS HEAD request RTT, not ICMP ping. It is measured through the current routing every 30 seconds and on manual refresh.

Full TUN is a routing feature, not a hardened kill switch. Use it with profiles and servers you trust.

## Building from source

```sh
npm install
npm test
npm start
npm run build
```

The repository contains source code only. Third-party runtime engines are not tracked in git; see [BUILD.md](docs/BUILD.md) for the expected `bin/` layout and build notes. Official release builds bundle all required engines. OpenVPN profiles should use embedded certificates/keys; interactive credentials and external relative file references are not managed by the import form.

## Verification

Automated tests cover mode configuration, certificate pin validation, failed-server rollback, cancellation, logging pressure, retry behavior, self-proxy loops, crash cleanup and UI/IPC flows. Generated configurations are checked by the bundled sing-box executable for eight proxy protocols in three modes. Both light and dark interfaces are rendered in Electron.

Live system-wide TUN routing and Windows service installation require an isolated elevated environment and are not covered by the automated test suite. These are explicit verification limits, not a claim that every connection scenario was tested.

## License

[MIT](LICENSE) © spinning-ages

---

<p align="center">
  <a href="https://spinning-ages.com">spinning-ages.com</a> ·
  <a href="https://github.com/spinning-ages/latch-client/releases">Releases</a> ·
  <a href="https://github.com/spinning-ages/latch-client/issues">Issues</a>
</p>
