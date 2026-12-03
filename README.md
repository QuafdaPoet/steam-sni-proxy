# steam-sni-proxy

Ultra-lightweight **Steam-only** local HTTP `CONNECT` proxy in Rust for Windows.
Splits the initial `TLS ClientHello` into small TCP segments to bypass ISP SNI/DPI blocking without a VPN or kernel driver, and serves a `/proxy.pac` file so **only Steam domains** use the proxy while all other traffic goes `DIRECT`.

## Features

- **Single tiny binary** (~500 KB), single-threaded `tokio` (`current_thread` / IOCP) — near-zero idle CPU and ~2–4 MB RAM for 24/24 operation.
- **Strict Steam-only policy**:
  - `GET /proxy.pac` routes only Steam domains (`*.steampowered.com`, `*.steamcommunity.com`, `*.steamstatic.com`, `*.steamcontent.com`, `*.steamgames.com`, `*.steam-chat.com`, `steamcdn-a.akamaihd.net`) to `127.0.0.1:18888`, and everything else `DIRECT`.
  - Any non-Steam `CONNECT` request sent directly to the proxy is rejected with `403 Forbidden (Steam Only)`.
- **Built-in Windows PAC & background lifecycle**: no external scripts required.

## Usage

```powershell
# Build release binary
cargo build --release

# Start silently in background & enable Windows PAC
.\target\release\steam-sni-proxy.exe start

# Check status
.\target\release\steam-sni-proxy.exe status

# Stop background proxy & remove Windows PAC
.\target\release\steam-sni-proxy.exe stop

# Optional: auto-start on Windows login (24/24)
.\target\release\steam-sni-proxy.exe startup-on
.\target\release\steam-sni-proxy.exe startup-off
```
