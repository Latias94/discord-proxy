# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [Unreleased]

## [0.2.1] - 2026-07-12

### Added

- Added an updater-host `Starting`/`Ready` protocol with required patch-mask validation and bounded rollback.
- Added release checks for the hook DLL export table, architecture, dependencies, ZIP contents, and PowerShell installer.

### Changed

- Reconciled hook state transactionally across every launchable Discord `app-*` directory or portable root, with SHA-256 sidecars and a stable binary ownership marker.
- Made `--no-hook` remove hook state owned by this project instead of only skipping the next installation.
- Moved hook configuration, logs, and per-run status files next to the loaded DLL and removed command-line auto-activation.
- Propagated hook state through suspended `CreateProcessW` launches before the child primary thread resumes.
- Unified the executable and product-specific `discord_proxy_hook.dll` in one Cargo package and install location.

### Fixed

- Replaced hanging `tasklist` and `taskkill` process management with bounded Win32 process APIs.
- Made renderer, GPU, utility, and crashpad Discord processes bypass config-dependent hook startup, preventing sandbox access-denied exits and updater watchdog termination.
- Prevented partial multi-directory hook activation by rolling every preflighted target back to Disabled and aggregating cleanup failures.
- Prevented C-side update propagation from deleting an unrelated `proxy.ini`, while retaining explicit legacy cleanup retries.
- Prevented development launches from silently reusing a stale DLL after hook source changes.
- Preserved explicit Cargo target and target-directory layouts while refreshing development hook DLLs, with bounded process-tree cleanup.
- Scoped process detection and termination to the selected Discord installation instead of every process sharing the executable name.
- Rejected custom hook sources without the stable product marker before writing owner or configuration sidecars.
- Upgraded clearly owned current or legacy hook DLLs during suspended child propagation while preserving foreign DLLs and file errors.
- Removed owned hook state from partial `app-*` update directories that do not yet contain a Discord executable.
- Included `discord_proxy_hook.dll` in cargo-dist ZIPs and PowerShell installer payloads.
- Required tag release builds to pass formatting, lint, tests, and hook DLL contract verification before publishing.
- Supported portable Discord roots and conservatively blocked ambiguous Discord child launches when image lookup fails.
- Blocked proxied connections when proxy resolution fails instead of falling back to the real destination.
- Moved complex hook initialization out of `DllMain` and pinned the worker-owned DLL for the process lifetime.

## [0.2.0] - 2026-06-05

### Added

- Added a Windows x64 `version.dll` side-load hook crate for Discord's updater process.
- Added updater Winsock proxying for HTTP CONNECT and SOCKS5 tunnels, including `connect`, `send`, `WSASend`, `closesocket`, and `getaddrinfo` interception.
- Added `--no-hook` to disable the default hook path when only Discord's command-line proxy flag is desired.
- Added `--hook-dll` for custom hook DLL paths and automatic development-time hook DLL builds when the default DLL is missing.
- Added `--kill-existing` to cold-start Discord before installing the hook.
- Added `--direct` / `--skip-update` to launch the detected `Discord.exe` without going through `Update.exe`.

### Changed

- `launch` now installs the hook by default because current Discord updater builds can bypass `--proxy-server` and process-local proxy environment variables.

### Fixed

- Fixed Discord updater requests bypassing the configured proxy and failing with direct TCP timeout errors.
- Fixed proxied updater TLS handshakes by preserving the original hostname from `getaddrinfo`, so proxy-side DNS is used instead of locally resolved addresses.

### Documentation

- Updated usage, current scope, and limitations to document default hook behavior, `--no-hook`, hook DLL placement, and the updater Winsock proxying model.

## [0.1.0] - 2026-06-04

### Added

- Added a Windows-first Discord proxy launcher with `launch`, `doctor`, and standalone `bridge` commands.
- Added process-local proxy startup through Discord's `Update.exe --processStart` path, with direct `Discord.exe` fallback for portable layouts.
- Added robust Windows Discord discovery from explicit paths, uninstall registry keys, `%LOCALAPPDATA%`, and protocol-handler registry keys.
- Added local HTTP CONNECT bridge support for authenticated HTTP and SOCKS5 upstream proxies.
- Added release automation through cargo-dist for GitHub Releases and PowerShell installer generation.
- Added CI coverage for formatting, checking, Clippy, and nextest.

### Documentation

- Added usage, configuration, release scope, limitations, and reference implementation notes.

[Unreleased]: https://github.com/Latias94/discord-proxy/compare/v0.2.1...HEAD
[0.2.1]: https://github.com/Latias94/discord-proxy/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Latias94/discord-proxy/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Latias94/discord-proxy/releases/tag/v0.1.0
