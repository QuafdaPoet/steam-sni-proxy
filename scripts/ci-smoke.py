"""Exercise the packaged executable in foreground mode on a fresh hosted runner."""

import os
import socket
import subprocess
import time
import winreg
from pathlib import Path

if os.environ.get("GITHUB_ACTIONS") != "true" or not __debug__:
    raise SystemExit("Use only on a disposable GitHub runner with assertions enabled")
key = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as settings:
    if any(
        winreg.EnumValue(settings, i)[0].startswith("SteamSNIProxy")
        for i in range(winreg.QueryInfoKey(settings)[1])
    ):
        raise SystemExit("Existing proxy state")
exe = (Path("target/dist") / os.environ["GITHUB_SHA"] / "steam-sni-proxy.exe").resolve()
os.environ["APPDATA"] = str(exe.parent)
addr = ("127.0.0.1", 18888)


def request(line):
    with socket.create_connection(addr, timeout=3) as stream:
        stream.sendall(line + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
        return stream.makefile("rb").read()


with subprocess.Popen([exe, "run"]) as proxy:
    try:
        for _ in range(50):
            assert proxy.poll() is None
            try:
                r = request(b"GET /health")
                assert r.endswith(b"\r\n\r\nsteam-sni-proxy/2\n")
                break
            except ConnectionRefusedError:
                time.sleep(0.1)
        else:
            raise TimeoutError("Listener unavailable")
        pac = request(b"GET /proxy.pac?v=23")
        assert b"steampowered.com" in pac and b"reddit.com" not in pac
        for line, code in [
            (b"GET /proxy.pac.bak", 403),
            (b"CONNECT example.org:443", 403),
            (b"CONNECT steampowered.com:foo", 400),
            (b"GET http://steampowered.com/", 403),
        ]:
            assert request(line).startswith(f"HTTP/1.1 {code} ".encode())
        with socket.create_connection(addr, timeout=10) as slow:
            slow.sendall(b"GET /health ")
            time.sleep(3)
            slow.sendall(b"HTTP/1.0")
            slow.settimeout(4)
            assert slow.recv(1) == b""
    finally:
        proxy.terminate()
