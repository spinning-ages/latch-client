# Building Latch 1.5.1 Legacy

Latch 1.x is a Windows desktop application built with Electron 22 and
`electron-builder`.

## Requirements

- Windows 10 or 11 on the build machine
- Node.js 20 or newer
- npm

## Setup

```sh
npm install
npm test
npm start
```

## Runtime engines

The repository contains source code only. Third-party runtime binaries are not
tracked in git. The legacy build uses two sing-box directories:

```text
bin/
  sing-box/                  current x64 build for 1.5.2
  sing-box-legacy-amd64/     sing-box legacy Windows 7, x64
  sing-box-legacy-386/       sing-box legacy Windows 7, x86
    sing-box.exe
    wintun.dll
    libcronet.dll            x64 only
    LICENSE
  openvpn/                   x64 OpenVPN
  winsw/                     x64 WinSW service wrapper
  wireguard.exe
  wg.exe
  wintun.dll
  tunnel.dll
```

The legacy archives are available from the sing-box 1.14.4 release:

- `sing-box-1.14.4-windows-amd64-legacy-windows-7.zip`
- `sing-box-1.14.4-windows-386-legacy-windows-7.zip`

The x86 build needs the 32-bit `wintun.dll` from the Wintun distribution.
Native WireGuard is not available on 32-bit Windows.

## Build

Use the legacy build script, which swaps `bin/sing-box` for the selected
architecture and hides x64 native engines for the x86 build:

```powershell
.\scripts\build-legacy.ps1 -Arch x64
.\scripts\build-legacy.ps1 -Arch x86
```

Artifacts are written to `dist/`:

- `Latch-1.5.1-Windows-x64-Portable.exe`
- `Latch-1.5.1-Windows-x86-Portable.exe`
- `Latch-Setup-1.5.1-x64.exe`
- `Latch-Setup-1.5.1-x86.exe`

`dist/` is not tracked in git. Publish build artifacts through GitHub Releases.
