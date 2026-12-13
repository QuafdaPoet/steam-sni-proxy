# AGENTS.md — `steam-sni-proxy` Handoff & Engineering Rules

## 1. Project Overview
`steam-sni-proxy` is an ultra-lightweight, single-binary, single-process Rust utility for Windows that bypasses ISP **DNS poisoning** and **TLS SNI/DPI blocking** for **Steam only**, without a VPN, kernel driver (`WinDivert`), or Administrator privileges.

- **Repository**: `https://github.com/QuafdaPoet/steam-sni-proxy` (`main` branch, Release `v0.1.0`)
- **Workspace Root**: `C:\Users\QuafdaPoet\Documents\Projects\steam-sni-proxy`
- **Target Binary**: `target/release/steam-sni-proxy.exe` (~399 KB, `#![windows_subsystem = "windows"]`)

---

## 2. Architecture & File Map

| File | Responsibility |
| :--- | :--- |
| [Cargo.toml](Cargo.toml) | Only external dependency is `tokio` (`rt`, `net`, `io-util`, `time`, `sync`, `signal`, `macros`). Release profile uses `opt-level = "s"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`, `strip = true`. |
| [src/main.rs](src/main.rs) | CLI entry (`tray`, `run`, `start`, `stop`, `status`, `startup-on`, `startup-off`, `set-google-dns`), `ProxyController` (manages in-process `tokio` `current_thread` runtime), HTTP `CONNECT` proxy on `127.0.0.1:18888`, `/proxy.pac` & `/health` endpoints, `TLS ClientHello` splitting (`0x16` -> 2B + 3B + rest with `5ms` sleep and `TCP_NODELAY`), Windows PAC registry + `InternetSetOptionW` refresh. |
| [src/dns.rs](src/dns.rs) | Zero-dependency RFC 1035 UDP DNS resolver (`resolve_via_google`) querying `8.8.8.8:53` (fallback `8.8.4.4:53`), filters out poisoned loopback/unspecified IPs (`127.0.0.1`, `0.0.0.0`), bounded TTL cache (max `128` entries, TTL clamped `60s`–`600s`). |
| [src/tray.rs](src/tray.rs) | Native Win32 system tray (`Shell_NotifyIconW`) + `GetMessageW` loop + single-instance mutex (`Local\SteamSNIProxyTrayMutex`). Menu: `Start`, `Stop`, `Restart`, `Status...`, `Launch at Startup`, `Apply Google DNS (Admin)...` (`ShellExecuteW` `runas`), `Exit`. Calls `SetProcessWorkingSetSize` (`trim_working_set`) after tray init and dialogs. |

---

## 3. Strict Design Constraints (Do Not Violate)

1. **Single Process & Native Win32 Only**: Never add WebView, Tauri, Electron, or a separate UI process.
2. **Ultra-Low Footprint (< 20 MB RAM, ~0% idle CPU)**: Keep `tokio` on `current_thread`, avoid heavy crates (no `reqwest`, `hickory-resolver`, `clap`, etc.), keep stack relay buffers small (`[0u8; 8192]`), and preserve `trim_working_set()`.
3. **Strict Steam-Only Policy**:
   - `/proxy.pac` must route **only** Steam domains (`*.steampowered.com`, `*.steamcommunity.com`, `*.steamstatic.com`, `*.steamcontent.com`, `*.steamgames.com`, `*.steam-chat.com`, `steamcdn-a.akamaihd.net`) to `PROXY 127.0.0.1:18888` and return `DIRECT` for everything else.
   - `handle_connection` must reject any non-Steam `CONNECT` host or non-`CONNECT` method (other than `/proxy.pac` and `/health`) with `403 Forbidden (Steam Only)`.
   - Never bind to `0.0.0.0`; always bind strictly to `127.0.0.1:18888`.
4. **No Admin Required by Default**: Normal operation (`tray`, `start`, `stop`, `status`, `startup-on/off`) must work without elevation. System-wide DNS changes are opt-in only via `set-google-dns` / `Apply Google DNS (Admin)...`.

---

## 4. Build, Test & Verification

```powershell
# Run unit tests (4 tests: 2 in dns.rs, 2 in main.rs)
cargo test

# Build optimized release binary
cargo build --release

# Note: Stop any running steam-sni-proxy.exe before rebuilding release,
# otherwise Windows locks target/release/steam-sni-proxy.exe.
```

### Runtime Smoke Test (when proxy is running)
```powershell
.\target\release\steam-sni-proxy.exe status
curl.exe -s -o NUL -w "PAC:%{http_code}`n" http://127.0.0.1:18888/proxy.pac
curl.exe -x http://127.0.0.1:18888 -I -s -m 8 -o NUL -w "Steam:%{http_code}`n" https://store.steampowered.com
curl.exe -x http://127.0.0.1:18888 -I -s -m 5 -o NUL -w "Blocked:%{http_code}`n" https://example.com
```
Expected: `PAC:200`, `Steam:200`, `Blocked:000` (CONNECT 403).
