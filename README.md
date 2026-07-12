# Discord Proxy

Windows-first launcher for starting Discord with a process-local proxy. It uses a `version.dll` side-load hook by default so Discord's Rust updater also uses the proxy.

## References

This project references the Discord proxy approach from:

https://github.com/aiqinxuancai/discord-proxy/

## Usage

Inspect the detected Discord installation:

```powershell
cargo run -- doctor
```

Start Discord with a plain HTTP proxy:

```powershell
cargo run -- launch --proxy http://127.0.0.1:10809 --hook --kill-existing
```

Start Discord with a SOCKS5 or authenticated proxy:

```powershell
cargo run -- launch --proxy socks5://user:pass@127.0.0.1:1080
```

By default, `launch` reconciles the hook DLL across every launchable Discord `app-*` directory, or the selected portable root, before starting Discord. Discord must be cold-started; pass `--kill-existing` or fully quit Discord first. Process discovery and termination are scoped to the detected install root, so another Discord installation with the same executable name is left alone. The launcher waits for the updater-host process to report that all required networking and process-creation imports were patched before it reports success.

For SOCKS5 or authenticated upstream proxies, the tool starts a local HTTP CONNECT bridge on `127.0.0.1` and keeps running. Keep the terminal open while Discord uses the proxy.

Remove hook files owned by this project and use only Discord's command-line proxy flag:

```powershell
cargo run -- launch --proxy http://127.0.0.1:10809 --no-hook
```

Skip `Update.exe` and start the detected `Discord.exe` directly:

```powershell
cargo run -- launch --proxy http://127.0.0.1:10809 --direct
```

When the launcher is running directly from a Cargo profile directory, `launch` first refreshes `discord_proxy_hook.dll` with `cargo build --locked --lib`; the refresh preserves explicit Cargo target and target-directory settings, is time-bounded, and cannot fall back to a stale DLL. Release ZIPs and the PowerShell installer bundle that product-specific DLL next to `discord-proxy.exe`. The launcher copies it into Discord as `version.dll`; do not place a generic `version.dll` next to the launcher. Use `--hook-dll` only to supply an explicit custom build containing the stable discord-proxy ownership marker.

Preview the launch command without starting Discord:

```powershell
cargo run -- launch --proxy socks5://127.0.0.1:1080 --dry-run
```

## Config File

By default, the launcher reads `discord-proxy.toml` from the current directory when present.

```toml
proxy = "socks5://127.0.0.1:1080"
channel = "stable"
# discord_dir = "C:\\Users\\you\\AppData\\Local\\Discord"
```

Supported channels: `stable`, `canary`, `ptb`, `development`.

## Current Scope

- Supports Windows Discord discovery through explicit paths, uninstall registry keys, `%LOCALAPPDATA%\Discord*`, and protocol-handler registry keys.
- Normalizes candidates passed as install roots, `Update.exe`, `Discord.exe`, or `app-*` directories.
- Selects the newest launchable `app-*` directory and skips empty or partial update directories.
- Launches through `Update.exe --processStart ... --a=--proxy-server=...`.
- Falls back to direct `Discord.exe --proxy-server=...` launch when `Update.exe` is not available.
- Supports explicit direct `Discord.exe` launch with `--direct` / `--skip-update`.
- Sets process-local `HTTP_PROXY`, `HTTPS_PROXY`, and lowercase variants.
- Bridges authenticated HTTP and SOCKS5 upstream proxies to a local unauthenticated HTTP proxy.
- Installs a `version.dll` side-load hook into Discord by default from the bundled `discord_proxy_hook.dll`.
- Tracks hook ownership, applies configuration from the DLL directory, and transactionally reconciles every installed `app-*` version or a portable root; disabling also cleans owned state from partial `app-*` update directories.
- Propagates the hook to a newly launched Discord `app-*` before its primary thread enters the loader.
- Requires a per-launch `Starting`/`Ready` handshake from the updater host; Electron renderer, GPU, utility, and crashpad processes bypass config-dependent hook startup and are explicitly out of scope for the watchdog.
- Hooks updater Winsock calls for HTTP CONNECT/SOCKS5 tunneling, preserving the original hostname from `getaddrinfo` so proxy-side DNS is used.
- Blocks a proxied updater connection when the proxy cannot be resolved instead of falling back to the real destination.

## Limitations

- The bridge currently focuses on HTTP CONNECT. SOCKS5 upstream mode rejects non-CONNECT HTTP proxy requests.
- This does not guarantee Discord voice/WebRTC UDP proxying.
- The hook mode is Windows x64 oriented and targets the detected `updater.node` TCP imports, not every networking API in the process.
- Hook configuration is process-local. It does not modify Windows system proxy settings or provide an administrative network boundary.
- Side-loading plus runtime IAT patching cannot guarantee zero direct traffic before the target module is detected and patched. A strict process-lifetime network boundary requires a system policy such as WFP/Windows Firewall or a bootstrap that installs the gate before the primary thread resumes.
- Proxied `WSAConnect` calls with CallerData or QoS are rejected because forwarding those fields to the proxy endpoint would violate Winsock semantics.
