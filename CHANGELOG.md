# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic Versioning.

## [Unreleased]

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

[Unreleased]: https://github.com/Latias94/discord-proxy/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Latias94/discord-proxy/releases/tag/v0.1.0
