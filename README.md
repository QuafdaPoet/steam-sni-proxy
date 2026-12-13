# steam-sni-proxy

Ultra-lightweight local HTTP `CONNECT` proxy in Rust for Windows with a **native Win32 system tray** (`Shell_NotifyIconW`), **selective App & Website routing**, and **built-in Google DNS (`8.8.8.8` / `8.8.4.4`) resolver**.
Bypasses both ISP DNS poisoning and SNI/DPI blocking without a VPN, kernel driver, or Administrator privileges, and serves `/proxy.pac` so **only selected Apps & Websites** use the proxy while all other traffic goes `DIRECT`.

## Features

- **Single tiny binary**, single-process (in-process `tokio` `current_thread` + native Win32 message loop & native Win32 Settings window) — **no WebView, Tauri, Electron, or separate UI process**.
- **Low footprint for 24/24 operation**: ~2–4 MB RAM, ~0% idle CPU (`SetProcessWorkingSetSize` trims memory after UI dialogs/menus close).
- **Built-in Google DNS resolver (no Admin required)**: resolves allowed hostnames directly against `8.8.8.8:53` / `8.8.4.4:53` with a bounded TTL cache and rejects poisoned loopback (`127.x`) answers.
- **Selectable Apps & Websites**:
  - **App Presets**: Steam (enabled by default), Epic Games, Riot Games, Battle.net, Roblox.
  - **Website Presets**: Reddit, Medium, X (Twitter), Pixiv, BBC, Fanbox.
  - **Custom Websites / Domains**: add any domain or URL (e.g. `example.com`) via the native **Manage Apps & Websites...** window, CLI, or `%APPDATA%\steam-sni-proxy\rules.conf`.
- **Native Windows System Tray**:
  - **Start** / **Stop** / **Restart** (controls the in-process proxy thread + Windows PAC)
  - **Manage Apps & Websites...** (native Win32 checkboxes + custom domain manager)
  - **Quick Toggle** submenu (enable/disable any preset directly from tray)
  - **Status...** (live proxy, PAC, startup, active presets/domains, tunnels)
  - **Launch at Startup** (toggles `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`)
  - **Apply Google DNS (Admin)...** (optional UAC-elevated helper to set system IPv4/IPv6 DNS to Google on active adapters)
  - **Exit** (stops proxy, removes Windows PAC, removes tray icon)
- **Strict Allowlist Policy**:
  - `GET /proxy.pac` dynamically routes only enabled App/Website presets and custom domains to `127.0.0.1:18888`, and everything else `DIRECT`.
  - Any `CONNECT` request for a non-allowed host is rejected with `403 Forbidden (Not in Allowed List)`.

## Download

Download the latest `steam-sni-proxy.exe` (or `.zip`) from the [Releases](https://github.com/QuafdaPoet/steam-sni-proxy/releases/latest) page and double-click `steam-sni-proxy.exe` to run. No installation, VPN, or Administrator privileges required.

## Usage

Double-click `steam-sni-proxy.exe` to launch the native system tray and start the proxy automatically, or use CLI subcommands:

```powershell
# Build release binary
cargo build --release

# Launch system tray & start proxy (default)
.\target\release\steam-sni-proxy.exe

# Open Apps & Websites settings window
.\target\release\steam-sni-proxy.exe config

# Manage presets & custom domains via CLI
.\target\release\steam-sni-proxy.exe list
.\target\release\steam-sni-proxy.exe enable reddit
.\target\release\steam-sni-proxy.exe disable epic
.\target\release\steam-sni-proxy.exe add example.com
.\target\release\steam-sni-proxy.exe remove example.com

# CLI controls
.\target\release\steam-sni-proxy.exe start
.\target\release\steam-sni-proxy.exe stop
.\target\release\steam-sni-proxy.exe status
.\target\release\steam-sni-proxy.exe startup-on
.\target\release\steam-sni-proxy.exe startup-off
.\target\release\steam-sni-proxy.exe set-google-dns
```
