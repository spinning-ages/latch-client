# Version lines

Latch keeps the legacy Electron application and the modern Rust/Tauri
application in separate branches.

## `main`

The stable line users are expected to download. Until `2.0.0` is ready it
tracks the legacy Electron application. After the Tauri application reaches
parity, `main` moves to the modern line.

## `1.x` — legacy, current Electron

- Windows 10 and Windows 11, x64;
- Electron 45;
- release: `v1.5.2` — **Latch 1.5.2 Legacy**;
- the current application code, kept for users who need the Electron build
  before 2.0.0 is ready.

## `1.x-win7` — legacy, old systems

- Windows 7, 8 and 8.1;
- 32-bit (x86) and 64-bit (x64) Windows;
- Electron 22, the last Electron release with Windows 7/8/8.1 support;
- sing-box legacy Windows 7 builds;
- release: `v1.5.1` — **Latch 1.5.1 Legacy**;
- compatibility work only.

## `2.x` — modern

- Windows 10 and Windows 11, x64;
- Rust/Tauri backend and WebView2 frontend;
- release: `v2.0.0` — **Latch 2.0.0**;
- new features and current engines;
- no 32-bit or Windows 7/8/8.1 builds.

## Releases and tags

Branches describe a line; tags describe a release.

```text
v1.5.1    Latch 1.5.1 Legacy   (1.x-win7)
v1.5.2    Latch 1.5.2 Legacy   (1.x)
v2.0.0    Latch 2.0.0          (2.x)
```

Do not create a branch per patch release. Patch releases are tags on the
corresponding line.

## Merge policy

1. `1.x-win7` and `1.x` receive legacy compatibility fixes only.
2. `2.x` receives current development.
3. When `2.0.0` is stable, merge `2.x` into `main`, make `main` the default
   branch, and keep both legacy lines for old systems.
