# Building from source

Latch is a Windows desktop application built with Electron and `electron-builder`.

## Requirements

- Windows 10 or 11, x64
- Node.js 20 or newer
- npm

## Setup

```sh
npm install
npm test
npm start
```

## Runtime engines

The repository contains source code only. The bundled runtime engines are
third-party binaries and are not tracked in git. To build the portable
executable or installer, place them under `bin/` with this layout:

```text
bin/
  sing-box/
    sing-box.exe
    wintun.dll
    libcronet.dll
    LICENSE
  openvpn/
    openvpn.exe
    ...supporting files and licenses...
  winsw/
    LatchService.exe
    LICENSE.txt
  wireguard.exe
  wg.exe
  wintun.dll
  tunnel.dll
```

`THIRD_PARTY.md` lists the pinned upstream versions and checksums that were
used for the official build. OpenVPN and WireGuard binaries are taken from
their official Windows distributions and keep their own licenses.

## Build

```sh
npm run build
```

Artifacts are written to `dist/`:

- `Latch-<version>-Windows-Portable.exe`
- `Latch-Setup-<version>.exe`

`dist/` is not tracked in git. Publish build artifacts through GitHub Releases.
