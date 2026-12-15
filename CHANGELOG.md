# Changelog

## v0.2.0 development candidate

### Changes

- Configure domain presets and custom domains from native Settings, quick toggles or the CLI. Steam remains the default. Versioned PAC URLs refresh after edits.
- Closing Settings releases window state safely. The tray listens for Explorer's TaskbarCreated notification.
- Start waits for listener and tray readiness. Stop, Restart and Exit use acknowledged tray commands. Port checks validate the application's health response.
- Proxy settings and recovery data commit together. Settings are restored conditionally on Stop, Exit and subsequent launch. Run `steam-sni-proxy.exe recover` after an abnormal exit.
- DNS now checks questions, answer ownership, address suitability, TTLs and CNAME chains, queries A and AAAA and retries truncated replies over TCP. System DNS fallback was removed.
- CONNECT preserves bytes after headers, enforces a five-second header deadline and closes tunnels after two minutes without progress. Plain HTTP goes DIRECT in PAC.
- Rules updates lock across processes and replace the file atomically. Invalid files produce errors.
- Status includes build identity and PAC ownership. Tray diagnostics separate established and failed connections from local requests.
- System DNS changes now require an explicit adapter index and support automatic IPv4 DNS restoration. See [recovery and usage](README.md).

### Release checks still open

Forced termination cannot immediately restore proxy settings. Earlier versions did not store recovery data. Exit the old tray and verify the Windows proxy panel before upgrading. Network behavior varies, including intermittent Steam TLS failures during testing. Client logins, sleep/resume, a real Explorer restart and the adapter helper require further verification.

## v0.1.0

Initial Windows release with Steam routing, a loopback CONNECT listener and a native tray.
