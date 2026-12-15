# Changelog

## v0.2.0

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

### Recovery and limitations

Forced termination cannot immediately restore proxy settings. Earlier versions did not store recovery data. Exit the old tray and verify the Windows proxy panel before upgrading. If cleanup fails, the listener still receives a shutdown request. Retry `recover` to finish restoration or repeat a pending WinINet refresh without replaying registry changes.

An earlier test saw intermittent Steam TLS failures. In a controlled follow-up, v0.1.0 and the candidate each reached the Steam store in all 12 normal-DNS rounds while direct system DNS failed. At the same fixed IP all three paths completed TLS but encountered HTTP 429 rate limiting. These observations cover one network. Native client sign-in, sleep/resume and changing a real adapter remain unverified.

## v0.1.0

Initial Windows release with Steam routing, a loopback CONNECT listener and a native tray.
