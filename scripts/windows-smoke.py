"""Run from the repo root on an interactive Windows desktop with Rust, Node and Python.
Build an isolated copy. Never point destructive crash tests at an installed tray.
"""

import concurrent.futures as cf
import ctypes as c
import http.client
import os
import socket
import statistics
import subprocess as sp
import time
import winreg as w
from pathlib import Path

if not __debug__:
    raise RuntimeError("Assertions required")
lab = Path("target/lab")
(lab / "src").mkdir(parents=True, exist_ok=True)
for f in [
    Path("Cargo.toml"),
    Path("Cargo.lock"),
    *Path("src").glob("*"),
    *Path(".").glob("build.rs"),
]:
    s = (
        f.read_text()
        .replace("18888", "28888")
        .replace("SteamSNIProxy", "LabSteamSNIProxy")
        .replace(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            r"Software\LabSteamSNIProxy\Internet Settings",
        )
        .replace("Software\\steam-sni-proxy", "Software\\LabRecovery")
    )

    if f.name == "tray.rs":
        s = s.replace(
            "if taskbar == 0",
            'if std::env::var_os("LAB_ICON_FAIL").is_some() || taskbar == 0',
        ).replace(
            "let code = GetMessageW(&mut msg, 0, 0, 0);",
            'let code = if std::env::var_os("LAB_LOOP_FAIL").is_some(){-1}else{GetMessageW(&mut msg, 0, 0, 0)};',
        )
    if f.name == "pac.rs":
        assert r"Software\LabSteamSNIProxy\Internet Settings" in s
        s = s.replace(
            "fn notify() -> io::Result<()> {",
            'fn notify() -> io::Result<()> { if std::env::var_os("LAB_NOTIFY_FAIL").is_some() || std::path::Path::new("target/lab/fail-notify").exists(){return Err(io::Error::other("injected"))}',
        )
        s = s.replace(
            "tx.write(name, val)?",
            'tx.write(name,val)?;if std::env::var_os("LAB_WRITE_FAIL").is_some() || std::path::Path::new("target/lab/fail-write").exists(){return Err(io::Error::other("injected"))}',
        )
    (lab / f).write_text(s)
os.environ["CARGO_TARGET_DIR"] = str((lab / "target").resolve())
sp.run(
    ["cargo", "build", "--locked", "--release", "--manifest-path", lab / "Cargo.toml"],
    check=True,
)


exe = Path("target/lab/target/release/steam-sni-proxy.exe").resolve()
os.environ["APPDATA"] = str(exe.parent)
u = c.windll.user32
c.windll.kernel32.SetErrorMode(3)
k = w.CreateKey(w.HKEY_CURRENT_USER, r"Software\LabSteamSNIProxy\Internet Settings")


def get(path="/health"):
    h = http.client.HTTPConnection("127.0.0.1", 28888, timeout=1)
    h.request("GET", path)
    return h.getresponse().read()


def cmd(*a):
    return sp.run([exe, *a], check=False, timeout=12, capture_output=True).returncode


def window(name="Tray"):
    return u.FindWindowW("LabSteamSNIProxy" + name + "Window", None)


def send(hwnd, m, w=0, l=0):
    return u.SendMessageW(hwnd, m, w, l)


def launch():
    t = time.perf_counter()
    p = sp.Popen([exe, "tray"])
    for _ in range(500):
        try:
            if window() and get():
                break
        except OSError:
            pass
        time.sleep(0.005)
    print("startup ms", 1000 * (time.perf_counter() - t), p.poll(), window())
    return p


def bench(p):
    times = []
    for _ in range(100):
        t = time.perf_counter()
        get()
        times.append((time.perf_counter() - t) * 1000)
    print("health median ms", statistics.median(times))
    print(
        sp.check_output(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                f"Get-Process -Id {p.pid} | Select-Object CPU,PrivateMemorySize64,WorkingSet64; Start-Sleep 3; Get-Process -Id {p.pid} | Select-Object CPU,PrivateMemorySize64,WorkingSet64",
            ]
        ).decode()
    )


def value(name="AutoConfigURL"):
    try:
        return w.QueryValueEx(k, name)[0]
    except FileNotFoundError:
        return None


def ok(*a):
    r = sp.run([exe, *a], check=False, timeout=12, capture_output=True)
    assert r.returncode == 0, (a, r.stderr)


def live():
    for site in [
        "store.steampowered.com",
        "www.reddit.com",
        "store.epicgames.com",
        "www.riotgames.com",
        "example.com",
    ]:
        result = sp.run(
            [
                "curl.exe",
                "-q",
                "--proxy",
                "http://127.0.0.1:28888",
                "--noproxy",
                "",
                "-IsS",
                "--max-time",
                "15",
                "-o",
                "NUL",
                "-w",
                "%{http_connect} %{http_code} %{time_appconnect} %{time_total}",
                "https://" + site,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
        print(
            site,
            "exit",
            result.returncode,
            "CONNECT HTTP TLS_s total_s",
            result.stdout,
            "stderr",
            repr(result.stderr),
        )
        if site == "example.com":
            assert result.stdout.startswith("403 000 ") and result.returncode != 0
        elif result.returncode or not result.stdout.startswith("200 2"):
            print("Live website probe did not return 2xx:", site)


journal = "LabSteamSNIProxy.Recovery.v1"


def stopped():
    with socket.socket() as sock:
        sock.settimeout(1)
        assert sock.connect_ex(("127.0.0.1", 28888)) != 0


for marker in ("fail-notify", "fail-write"):
    (lab / marker).unlink(missing_ok=True)

assert not window()
ok("recover")
for field in ["ProxyEnable", "AutoConfigURL"]:
    try:
        w.DeleteValue(k, field)
    except FileNotFoundError:
        pass
for flag in ["LAB_ICON_FAIL", "LAB_LOOP_FAIL", "LAB_WRITE_FAIL", "LAB_NOTIFY_FAIL"]:
    r = sp.run(
        [exe, "tray"], check=False, env=dict(os.environ, **{flag: "1"}), timeout=8
    )
    assert (
        r.returncode != 0
        and value() is None
        and value("ProxyEnable") is None
        and (
            value(journal) is None
            if flag != "LAB_NOTIFY_FAIL"
            else value(journal).startswith(b"notify-v1:")
        )
    ), flag
assert cmd("recover") == 0 and value(journal) is None
print("Failure rollback OK")
rules = exe.parent / "steam-sni-proxy" / "rules.conf"
if rules.exists():
    rules.unlink()

w.SetValueEx(k, "ProxyEnable", 0, w.REG_DWORD, 1)
w.SetValueEx(k, "AutoConfigURL", 0, w.REG_SZ, "before")
p = launch()
try:
    assert p.poll() is None
    bench(p)
    print(value(), value("ProxyEnable"))
    ok("stop")
    assert value() == "before" and value("ProxyEnable") == 1
    ok("start")
    assert get() == b"steam-sni-proxy/2\n"
    print("stopped tray start OK")
    # A failed registry transaction leaves the installed record intact.
    (lab / "fail-write").touch()
    original = value(journal)
    assert cmd("stop") != 0 and value(journal) == original and "28888" in value()
    stopped()
    assert cmd("restart") != 0
    stopped()
    (lab / "fail-write").unlink()
    ok("recover")
    assert value() == "before" and value("ProxyEnable") == 1 and value(journal) is None
    ok("start")
    # WinINet failed after restoring. Repeated recover must retry only notification,
    # even after losing the original process and a subsequent external edit.
    (lab / "fail-notify").touch()
    assert cmd("exit") != 0 and p.poll() is None
    stopped()
    pending = value(journal)
    assert (
        value() == "before"
        and value("ProxyEnable") == 1
        and pending.startswith(b"notify-v1:")
    )
    w.SetValueEx(k, "ProxyEnable", 0, w.REG_DWORD, 0)
    w.SetValueEx(k, "AutoConfigURL", 0, w.REG_SZ, "external")
    assert cmd("recover") != 0 and value(journal) == pending
    p.kill()
    p.wait()
    assert cmd("recover") != 0 and value(journal) == pending
    (lab / "fail-notify").unlink()
    ok("recover")
    assert (
        value(journal) is None and value() == "external" and value("ProxyEnable") == 0
    )
    print("Stop/Restart/Exit errors, journal phase and notification retries OK")
    w.SetValueEx(k, "ProxyEnable", 0, w.REG_DWORD, 1)
    p = launch()
    assert b"reddit.com" not in get("/proxy.pac")
    ok("config")
    cb = u.GetDlgItem(window("Settings"), 2000)
    assert send(cb, 240) == 1
    rules.parent.mkdir(exist_ok=True)
    rules.write_text("malformed")
    send(cb, 245)
    assert send(cb, 240) == 1 and rules.read_text() == "malformed"
    rules.write_text("preset=steam\n")
    send(window("Settings"), 16)
    for i in range(30):
        ok("config")
        h = window("Settings")
        assert h
        if i % 3 == 0:
            send(u.GetDlgItem(h, 2103), 245)
        elif i % 3 == 1:
            u.PostMessageW(u.GetDlgItem(h, 2100), 256, 27, 0)
        else:
            send(h, 16)
        for _ in range(50):
            if not window("Settings"):
                break
            time.sleep(0.01)
        assert not window("Settings"), i
        assert get()
    print("30 settings cycles OK")
    for i in range(100):
        for op in [2, 1, 3]:
            assert send(window(), 0x8000 + 42, op) == 0x53535032, (i, op)
    print("100 cycles OK")
    old = value()
    with cf.ThreadPoolExecutor(12) as pool:
        list(pool.map(lambda v: ok("enable", v), ["reddit", "epic", "riot"]))
        assert all(pool.map(lambda _: get() == b"steam-sni-proxy/2\n", range(500)))
    assert value() != old
    pac = get("/proxy.pac?v=1")
    assert all(v in pac for v in [b"reddit.com", b"epicgames.com", b"riotgames.com"])

    sp.run(
        [
            "node",
            "-e",
            """const dnsDomainIs=(h,s)=>h.endsWith(s);
 """
            + pac.decode()
            + """
 for (const [h,ok] of [['STORE.STEAMPOWERED.COM.',true],['store.steampowered.com..',false],['a..reddit.com',false],['reddit.com.example.org',false],['www.reddit.com',true],['steamcdn-a.akamaihd.net',true],['sub.steamcdn-a.akamaihd.net',false]]){
 if(FindProxyForURL('https://'+h,h).startsWith('PROXY')!==ok||FindProxyForURL('http://'+h,h)!=='DIRECT') process.exit(1)
 }""",
        ],
        check=True,
    )
    print("refresh and concurrency OK")
    send(window(), u.RegisterWindowMessageW("TaskbarCreated"))
    if os.getenv("LIVE"):
        live()
    w.SetValueEx(k, "AutoConfigURL", 0, w.REG_SZ, "after")
    assert cmd("restart") != 0 and value() == "after"
    ok("start")
    p.kill()
    p.wait()
    assert "28888" in value()
    ok("recover")
    assert value() == "after" and value("ProxyEnable") == 1
    p = launch()
    p.kill()
    p.wait()
    p = launch()
    ok("config")
    ok("exit")
    assert p.wait(5) == 0
    assert value() == "after"
    print("crash, relaunch, exit OK")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 28888))
        s.listen()
        assert cmd("start") != 0 and value() == "after"
    print("collision OK")
    with cf.ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda _: ok("start"), range(4)))
    ok("exit")
    print("concurrent launch OK")
finally:
    if window():
        cmd("exit")
    if p.poll() is None:
        p.kill()
        p.wait()
