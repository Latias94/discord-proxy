# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [Unreleased]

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

[Unreleased]: https://github.com/Latias94/discord-proxy/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Latias94/discord-proxy/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Latias94/discord-proxy/releases/tag/v0.1.0
