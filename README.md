# steam-sni-proxy

Ultra-lightweight **Steam-only** local HTTP `CONNECT` proxy in Rust for Windows with a **native Win32 system tray** (`Shell_NotifyIconW`) and **built-in Google DNS (`8.8.8.8` / `8.8.4.4`) resolver**.
Bypasses both ISP DNS poisoning and SNI/DPI blocking without a VPN, kernel driver, or Administrator privileges, and serves `/proxy.pac` so **only Steam domains** use the proxy while all other traffic goes `DIRECT`.

## Features

- **Single tiny binary** (~399 KB), single-process (in-process `tokio` `current_thread` + native Win32 message loop) — **no WebView, Tauri, Electron, or separate UI process**.
- **Low footprint for 24/24 operation**: ~2.33 MB private memory (~10.77 MB working set), ~0% idle CPU.
- **Built-in Google DNS resolver (Steam-only, no Admin required)**: resolves Steam hostnames directly against `8.8.8.8:53` / `8.8.4.4:53` with a bounded TTL cache and rejects poisoned loopback (`127.x`) answers.
- **Native Windows System Tray**:
  - **Start** / **Stop** / **Restart** (controls the in-process proxy thread + Windows PAC)
  - **Status...** (live proxy, PAC, startup, active tunnels, total connections)
  - **Launch at Startup** (toggles `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`)
  - **Apply Google DNS (Admin)...** (optional UAC-elevated helper to set system IPv4/IPv6 DNS to Google on active adapters)
  - **Exit** (stops proxy, removes Windows PAC, removes tray icon)
- **Strict Steam-only policy**:
  - `GET /proxy.pac` routes only Steam domains (`*.steampowered.com`, `*.steamcommunity.com`, `*.steamstatic.com`, `*.steamcontent.com`, `*.steamgames.com`, `*.steam-chat.com`, `steamcdn-a.akamaihd.net`) to `127.0.0.1:18888`, and everything else `DIRECT`.
  - Any non-Steam `CONNECT` request sent directly to the proxy is rejected with `403 Forbidden (Steam Only)`.

## Download

Download the latest `steam-sni-proxy.exe` (or `.zip`) from the [Releases](https://github.com/QuafdaPoet/steam-sni-proxy/releases/latest) page and double-click `steam-sni-proxy.exe` to run. No installation, VPN, or Administrator privileges required.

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
.\target\release\steam-sni-proxy.exe set-google-dns
```
