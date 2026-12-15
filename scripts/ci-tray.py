"""Interactive qualification only on disposable GitHub-hosted Windows VMs.
Never run on a workstation or a self-hosted runner.
"""

import ctypes as c
import http.client
import os
import subprocess as sp
import time
import winreg
from ctypes import wintypes as w
from pathlib import Path

if (
    not __debug__
    or os.environ.get("GITHUB_ACTIONS") != "true"
    or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
    or os.environ.get("RUNNER_OS") != "Windows"
):
    raise SystemExit("Disposable hosted Windows VM required")

user = c.windll.user32
shell = c.windll.shell32
user.FindWindowW.restype = w.HWND
user.GetWindowThreadProcessId.argtypes = [w.HWND, c.POINTER(w.DWORD)]


class Icon(c.Structure):
    _fields_ = [
        ("size", w.DWORD),
        ("hwnd", w.HWND),
        ("uid", w.UINT),
        ("guid", c.c_byte * 16),
    ]


def shell_pid():
    hwnd = user.FindWindowW("Shell_TrayWnd", None)
    pid = w.DWORD()
    if hwnd:
        user.GetWindowThreadProcessId(hwnd, c.byref(pid))
    return pid.value


def icon_visible():
    hwnd = user.FindWindowW("SteamSNIProxyTrayWindow", None)
    if not hwnd:
        return False
    icon = Icon(c.sizeof(Icon), hwnd, 1)
    return shell.Shell_NotifyIconGetRect(c.byref(icon), c.byref(w.RECT())) == 0


def wait_for(test, seconds=15):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if test():
            return True
        time.sleep(0.2)
    return False


explorer = Path(os.environ["SystemRoot"]) / "explorer.exe"
if not shell_pid():
    sp.Popen([explorer])
    if not wait_for(shell_pid):
        print(
            "::warning::No interactive shell on hosted VM. Explorer and tray qualification unavailable."
        )
        raise SystemExit(0)

exe = Path("target/dist").resolve() / os.environ["GITHUB_SHA"] / "steam-sni-proxy.exe"


def cli(cmd):
    sp.run([exe, cmd], check=True, timeout=15)


def healthy():
    h = http.client.HTTPConnection("127.0.0.1", 18888, timeout=2)
    h.request("GET", "/health")
    assert h.getresponse().read() == b"steam-sni-proxy/2\n"


key = winreg.OpenKey(
    winreg.HKEY_CURRENT_USER,
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
    0,
    winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE,
)


def read(name):
    try:
        return winreg.QueryValueEx(key, name)
    except FileNotFoundError:
        return None


def write(name, value):
    if value is not None:
        data, kind = value
        winreg.SetValueEx(key, name, 0, kind, data)
    elif read(name) is not None:
        winreg.DeleteValue(key, name)


journal = "SteamSNIProxy.Recovery.v1"
assert read(journal) is None
assert not user.FindWindowW("SteamSNIProxyTrayWindow", None)
old = {k: read(k) for k in ("ProxyEnable", "AutoConfigURL")}
fixture = {
    "ProxyEnable": (1, winreg.REG_DWORD),
    "AutoConfigURL": ("http://127.0.0.1:18888/proxy.pac?prior", winreg.REG_SZ),
}
tray = None
try:
    for k, v in fixture.items():
        write(k, v)
    tray = sp.Popen([exe, "tray"])
    assert wait_for(
        lambda: tray.poll() is not None or (icon_visible() and read(journal))
    )
    assert tray.poll() is None
    healthy()
    cli("stop")
    assert all(read(k) == v for k, v in fixture.items()) and read(journal) is None
    print("Unmodified package restored existing PAC and ProxyEnable")
    cli("start")
    healthy()
    before = shell_pid()
    assert before and icon_visible()
    # Only the taskbar process in this disposable VM's own session.
    sp.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-Command",
            f"$p=Get-Process -Id {before} -ErrorAction Stop; if ($p.ProcessName -ne 'explorer' -or $p.SessionId -ne (Get-Process -Id $PID).SessionId) {{exit 1}}; Stop-Process -InputObject $p -Force -ErrorAction Stop",
        ],
        check=True,
        timeout=10,
    )
    if not wait_for(lambda: shell_pid() not in (0, before), 5):
        sp.Popen([explorer])
    assert wait_for(lambda: shell_pid() not in (0, before) and icon_visible(), 30)
    healthy()
    print("Explorer restart and tray icon recovery verified", before, shell_pid())
    tray.kill()
    tray.wait(5)
    cli("recover")
    assert all(read(k) == v for k, v in fixture.items()) and read(journal) is None
    print("Unmodified package crash recovery passed")
finally:
    if tray is not None and tray.poll() is None:
        tray.kill()
        tray.wait(5)
    if read(journal):
        sp.run([exe, "recover"], check=False, timeout=15)
    for k, v in old.items():
        write(k, v)
    for option in (39, 37):
        c.windll.wininet.InternetSetOptionW(None, option, None, 0)
