# Building Latch 2.x

Latch 2.x is a Tauri 2 application: a Rust backend in `src-tauri/` and the
shared web interface in `renderer/`.

## Requirements

- Windows 10 or Windows 11, x64.
- Rust 1.90 or newer.
- Node.js 20 or newer and npm.
- Microsoft Edge WebView2 Runtime (already present on current Windows builds).
- NSIS tooling is downloaded automatically by Tauri on the first bundle.

## Development

```sh
npm install
npm run dev
```

Rust checks and tests:

```sh
cargo test --manifest-path src-tauri/Cargo.toml
cargo check --manifest-path src-tauri/Cargo.toml
```

## Runtime engines

The repository contains source code only. Third-party runtime binaries are not
tracked in git. Put them under `bin/`:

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

`docs/THIRD_PARTY.md` lists the pinned upstream versions used for the official
build. The Tauri bundle maps `bin/` to the application's resource directory.

## Build

```sh
npm run build
```

Artifacts:

```text
src-tauri/target/release/latch.exe
src-tauri/target/release/bundle/nsis/Latch_<version>_x64-setup.exe
```

`target/` and `dist/` are not tracked in git. Publish build artifacts through
GitHub Releases on the corresponding version line.
