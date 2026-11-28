# Version lines

Latch keeps two code lines in one repository.

## `main`

The stable line users are expected to download. Until `2.0.0` is ready it
tracks the legacy Electron application. After the Tauri application reaches
parity, `main` moves to the modern line.

## `1.x` — legacy

The Electron application for older systems:

- Windows 7, 8 and 8.1;
- 32-bit (x86) and 64-bit (x64) Windows;
- Electron 22, the last Electron release with Windows 7/8/8.1 support;
- sing-box legacy Windows 7 builds;
- security fixes and compatibility work only, no new product features.

`1.x` is intentionally frozen once `2.x` is stable.

## `2.x` — modern

The Rust/Tauri application:

- Windows 10 and 11, x64;
- native Rust backend, WebView2 frontend;
- new features and current engines;
- no 32-bit or Windows 7/8/8.1 builds.

## Releases and tags

Branches describe a line; tags describe a release.

```text
v1.5.1    Latch 1.5.1 Legacy
v2.0.0    Latch 2.0.0
```

Do not create a branch per patch release. Patch releases are tags on the
corresponding line.

## Merge policy

1. `1.x` receives only legacy fixes.
2. `2.x` receives current development.
3. When `2.0.0` is stable, merge `2.x` into `main`, make `main` the default
   branch, and keep `1.x` for old systems.
