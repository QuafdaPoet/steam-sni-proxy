# steam-sni-proxy

Ultra-lightweight **Steam-only** local HTTP `CONNECT` proxy in Rust for Windows with a **native Win32 system tray** (`Shell_NotifyIconW`).
Splits the initial `TLS ClientHello` into small TCP segments to bypass ISP SNI/DPI blocking without a VPN or kernel driver, and serves `/proxy.pac` so **only Steam domains** use the proxy while all other traffic goes `DIRECT`.

## Features

- **Single tiny binary** (~382 KB), single-process (in-process `tokio` `current_thread` + native Win32 message loop) — **no WebView, Tauri, Electron, or separate UI process**.
- **Low footprint for 24/24 operation**: ~2.5 MB private memory (~11.2 MB working set), ~0% idle CPU.
- **Native Windows System Tray**:
  - **Start** / **Stop** / **Restart** (controls the in-process proxy thread + Windows PAC)
  - **Status...** (live proxy, PAC, startup, active tunnels, total connections)
  - **Launch at Startup** (toggles `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`)
  - **Exit** (stops proxy, removes Windows PAC, removes tray icon)
- **Strict Steam-only policy**:
  - `GET /proxy.pac` routes only Steam domains (`*.steampowered.com`, `*.steamcommunity.com`, `*.steamstatic.com`, `*.steamcontent.com`, `*.steamgames.com`, `*.steam-chat.com`, `steamcdn-a.akamaihd.net`) to `127.0.0.1:18888`, and everything else `DIRECT`.
  - Any non-Steam `CONNECT` request sent directly to the proxy is rejected with `403 Forbidden (Steam Only)`.

## Usage

Double-click `steam-sni-proxy.exe` to launch the native system tray and start the proxy automatically, or use CLI subcommands:

```powershell
# Build release binary
cargo build --release

# Launch system tray & start proxy (default)
.\target\release\steam-sni-proxy.exe

# CLI controls
.\target\release\steam-sni-proxy.exe start
.\target\release\steam-sni-proxy.exe stop
.\target\release\steam-sni-proxy.exe status
.\target\release\steam-sni-proxy.exe startup-on
.\target\release\steam-sni-proxy.exe startup-off
```
