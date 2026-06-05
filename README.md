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
cargo run -- launch --proxy http://127.0.0.1:1080
```

Start Discord with a SOCKS5 or authenticated proxy:

```powershell
cargo run -- launch --proxy socks5://user:pass@127.0.0.1:1080
```

By default, `launch` installs the hook DLL into the selected Discord `app-*` directory before starting Discord. Discord must be cold-started so the DLL can be loaded; pass `--kill-existing` or fully quit Discord first.

For SOCKS5 or authenticated upstream proxies, the tool starts a local HTTP CONNECT bridge on `127.0.0.1` and keeps running. Keep the terminal open while Discord uses the proxy.

Disable the hook and use only Discord's command-line proxy flag:

```powershell
cargo run -- launch --proxy http://127.0.0.1:10809 --no-hook
```

Skip `Update.exe` and start the detected `Discord.exe` directly:

```powershell
cargo run -- launch --proxy http://127.0.0.1:10809 --direct
```

In development, if the hook DLL is missing, `launch` attempts to build it with `cargo build -p discord-proxy-hook`. For packaged installs, place `version.dll` next to the launcher binary or pass `--hook-dll`.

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
- Installs a `version.dll` side-load hook by default.
- Hooks updater Winsock calls for HTTP CONNECT/SOCKS5 tunneling, preserving the original hostname from `getaddrinfo` so proxy-side DNS is used.

## Limitations

- The bridge currently focuses on HTTP CONNECT. SOCKS5 upstream mode rejects non-CONNECT HTTP proxy requests.
- This does not guarantee Discord voice/WebRTC UDP proxying.
- The hook mode is Windows x64 oriented and targets Discord updater/client TCP traffic, not full WebRTC interception.
