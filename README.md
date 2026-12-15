# Steam SNI Proxy for Windows

This Rust utility runs a local HTTPS CONNECT proxy at `127.0.0.1:18888`. Its native Win32 tray and proxy share one process. No VPN, driver, certificate installation or administrator rights are needed for normal use. The proxy splits the beginning of a TLS handshake into separate writes. It cannot guarantee connectivity on every network.

Download the Windows x64 executable or ZIP from [GitHub Releases](https://github.com/QuafdaPoet/steam-sni-proxy/releases). See [the changelog](CHANGELOG.md) before upgrading.

## Getting started

1. Exit any older tray using its own menu. Check Windows **Settings → Network & internet → Proxy**. An older version may already have overwritten your previous configuration. Restore it manually before upgrading if necessary.
2. Extract the ZIP to a writable folder and launch `steam-sni-proxy.exe`. The tray starts the listener and installs a versioned Windows proxy auto-configuration (PAC) URL for the current user.
3. Right-click the tray icon and choose **Manage Apps & Websites**. Steam is the only default. Explicitly enable additional presets or add domains as needed. **Stop** restores owned proxy values and leaves the tray open. **Exit** closes the tray.

**While active, the PAC replaces your current Windows automatic script and disables the manual proxy.** Unselected traffic goes DIRECT, including traffic that previously used another proxy. Check your organization's network requirements before starting.

## Routing and privacy

Presets match domain names across any PAC-aware client. The proxy cannot identify individual application processes. A custom domain also includes its subdomains. An input such as `https://www.example.org/path` becomes `example.org`. Enter ASCII or punycode hostnames.

Only HTTPS URLs are routed by PAC. Plain HTTP goes DIRECT. The listener accepts CONNECT for selected DNS names with explicit ports, plus GET requests for `/proxy.pac` and `/health`. It does not support UDP, QUIC or applications that ignore Windows PAC. A browser may cache an old policy until it restarts. Website access does not establish game client, login or Riot authentication compatibility.

The resolver sends unencrypted A and AAAA requests to Google Public DNS at 8.8.8.8 or 8.8.4.4, using TCP on truncation. Replies are checked and cached for up to ten minutes. DNS can still be observed, altered or blocked. Resolution failures return 502 without consulting system DNS. The proxy does not decrypt TLS. Local programs can read the PAC domain list. The tray Status dialog holds up to 16 recent error categories in memory and displays connection counters. It records no request bodies, credentials or cookies.

## Recovery

Windows registry transactions save the previous AutoConfigURL and ProxyEnable values, including absent values, together with the new settings. Stop and Exit restore each value only if it still matches what the utility installed. External changes to identical bytes are indistinguishable. The recovery entry is stored under the current user's Internet Settings key as `SteamSNIProxy.Recovery.v1`.

If registry restoration or WinINet refresh fails, Stop still requests bounded worker shutdown and reports failure. Restart cancels startup and Exit keeps the tray available for recovery. A failed registry write can leave the local URL installed while the listener is stopped. Retry **Recover proxy settings** in the tray or run `steam-sni-proxy.exe recover`. After registry restoration commits, recovery retries the WinINet notification without rewriting your settings. The journal clears only after notification succeeds.

**Forced termination or a power loss can leave Windows pointing at an unavailable listener.** No external watchdog runs. Use `steam-sni-proxy.exe recover` as the same Windows user, or relaunch to recover before starting. If the previous owner detected an external edit, check the Windows proxy panel before restarting. When recovery fails, record your proxy settings and check for the local script URL before disabling it manually. Keep the recovery entry until restoration succeeds. Changes made before this version cannot be reconstructed.

## Commands

Run from the executable directory. In PowerShell use `Start-Process .\steam-sni-proxy.exe -ArgumentList status -Wait -PassThru` to inspect the GUI executable's exit code.

| Command | Effect |
| --- | --- |
| `tray` or no arguments | Start the tray or wake the existing instance |
| `start`, `stop`, `restart`, `exit` | Control the tray and proxy |
| `recover` | Stop the tray listener if present and restore owned proxy values |
| `status` | Report build, health, PAC ownership, startup, configuration and rules. Returns 2 if health or PAC ownership is missing |
| `run` | Foreground listener without installing PAC. Stop with Ctrl+C |
| `config`, `list` | Open Settings or list rules |
| `enable reddit`, `disable reddit` | Toggle a preset by ID |
| `add example.org`, `remove example.org` | Edit custom domains |
| `startup-on`, `startup-off` | Toggle startup at Windows login |

An existing `rules.conf` beside the executable takes precedence over `%APPDATA%\steam-sni-proxy\rules.conf`. Missing files select Steam. Empty files select nothing. Use one `preset=steam` or `domain=example.org` per line. Comment lines start with # or a semicolon. Invalid or unreadable files cause an error. Keep CLI and tray on the same installation. Restart after hand edits.

### Optional system DNS

The built-in resolver needs no adapter changes. The former all-adapter action has been retired. In an Administrator terminal, run `Get-NetAdapter` and select one interface index. For a DHCP adapter with automatic IPv4 DNS, `steam-sni-proxy.exe set-google-dns 12` selects Google IPv4 DNS on index 12. This affects other applications and persists after Exit. Use `restore-dns 12` to return that adapter to automatic DNS. Restoration requires the ownership marker and matching servers. Review adapter settings manually after any partial error. IPv6 settings are left alone.

## Build and verification

Use stable x64 MSVC Rust on Windows with Visual Studio C++ build tools.

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo test --locked sustained_tunnels -- --ignored
cargo build --release --locked
python scripts/windows-smoke.py
python scripts/package.py
```

The interactive smoke test requires Node.js and Python 3.11+. It builds a test copy under `target/lab` with a dedicated HKCU test key, window classes, port 28888 and isolated rules. It injects initialization failures and kills only test children. Set `LIVE=1` for optional website probes. The release branch also checks the packaged binary on a disposable hosted VM. Interactive tray and Explorer tests require a shell session. Never run `scripts/ci-tray.py` on a workstation.

For optional live comparisons, run `python scripts/steam-qualification.py` from a clean checkout with the v0.1.0 tag and both versions' crates cached. It builds instrumented foreground copies, compares independent DNS paths and repeats with a fixed Steam IP. The JSONL under `target/steam-comparison` records DNS, upstream TCP peer, CONNECT response, Schannel timings, HTTP status, stderr and exit code. Proxy TCP timing measures loopback. A non-200 result returns nonzero and 429 stops further probes. A website response does not verify Steam client sign-in.

Packaging requires a clean checkout. CI builds and verifies the GUI PE32+ x64 binary and ZIP, embeds the Git commit, and creates SHA256SUMS.txt under `target/dist/<commit>`. The archive uses fixed timestamps. Toolchain differences may change binary hashes. Compare downloads with `Get-FileHash -Algorithm SHA256`. Measure private bytes and working set separately with `Get-Process steam-sni-proxy | Select-Object Id,PrivateMemorySize64,WorkingSet64,CPU`. Working set can shrink after tray dialogs close.
