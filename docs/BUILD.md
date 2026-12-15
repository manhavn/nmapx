# Local build and release

No GitHub Actions or CI workflows are included, and none should be added. All builds run locally on your workstation and nothing uploads artifacts automatically.

## Prerequisites

Bootstrap can install [mise](https://mise.jdx.dev/getting-started.html) (via official installer on Unix or winget on Windows). Review downloaded installer scripts before execution. On Unix run `sh scripts/bootstrap.sh`; on Windows run `powershell -File scripts/bootstrap.ps1`.

`mise install` installs the configured managed tools (`rust`, `java`, `gradle`, `zig`, `cargo-ndk`, `cargo-zigbuild`, `cargo-xwin`). Platform SDKs (Android SDK/NDK, macOS SDK) require local installation:
- Android SDK/NDK: `xtask` uses `ANDROID_HOME` / `ANDROID_SDK_ROOT` / `ANDROID_NDK_HOME`, or auto-detects `~/Android/Sdk` (and its newest `ndk/*`).
- macOS cross-builds from Linux: `xtask` uses `SDKROOT` or auto-detects `~/.sdk/MacOSX*.sdk` together with `zig` + `cargo-zigbuild` (or `podman` fallback).
- Linux & Windows cross-builds from Linux: `xtask` uses `zig` + `cargo-zigbuild` and `cargo-xwin` via `mise` (with `podman` fallback if local cross tools are unavailable).

## Commands

```sh
mise exec -- cargo xtask doctor
mise exec -- cargo xtask build cli
mise exec -- cargo xtask build linux-amd64-musl
mise exec -- cargo xtask build all
mise exec -- cargo xtask package all
mise exec -- cargo xtask release verify
```

`build all` attempts all 10 CLI targets and the Android GUI APK, packages all artifacts into `release/v0.1.0/`, and fails without marking the release complete if any target fails.

Android GUI: install Android SDK API 35, NDK and command-line tools (e.g. under `~/Android/Sdk` or set `ANDROID_HOME`), then run `mise exec -- cargo xtask build android` (or `build all`). `gradle` is provisioned via `mise`. This runs `assembleRelease` with R8 minification/shrinking and outputs `release/v0.1.0/nmapx-v0.1.0-android-gui.apk`. Release signing reads `apps/android/keystore.properties` or `NMAPX_KEYSTORE_PATH` / `NMAPX_KEYSTORE_PASSWORD` / `NMAPX_KEYSTORE_ALIAS` / `NMAPX_KEY_PASSWORD`; if none are configured, `xtask` generates and reuses a local PKCS12 keystore at `~/.android/nmapx-release.keystore` (`0600`).

Termux CLI: `aarch64-linux-android`/`x86_64-linux-android` binaries use Android NDK linking via `cargo-ndk`; Linux musl executables are not Termux binaries.

## Manual release

1. Run `mise exec -- cargo xtask build all` (or build and test binaries on target systems).
2. Run `mise exec -- cargo xtask release verify`.
3. Review `release/v0.1.0/release-manifest.json`, ensure all desired targets exist (`"complete": true`). `complete` only counts artifacts; it does not attest runtime tests, signing or correctness.
4. Create GitHub Release `v0.1.0` manually and upload files from `release/v0.1.0/` (e.g. `gh release create v0.1.0 release/v0.1.0/*`).
5. Verify `mise use -g github:manhavn/nmapx` on each supported OS. Mise's GitHub backend uses asset naming heuristics: verify actual resolution before advertising this as universally working.

**Limitations:** No macOS signing/notarization, Windows signing, or reproducible-build attestation yet.
