"""Compare fresh Schannel HEAD requests in matched rounds. Run from repo root.
Only lab copies use alternate ports and trace DNS/peer IPs. No tray/PAC install.
"""

import concurrent.futures as cf
import datetime
import http.client
import ipaddress
import json
import os
import socket
import subprocess as sp
import time
from contextlib import ExitStack
from pathlib import Path

HOST = "store.steampowered.com"
ROOT = Path("target/steam-comparison").resolve()
ROOT.mkdir(parents=True, exist_ok=True)
ROUNDS = 12
PORTS = {"legacy": 29881, "candidate": 29882}
report = ROOT / "results.jsonl"


def compile_copy(label, ref):
    dest = ROOT / label
    (dest / "src").mkdir(parents=True, exist_ok=True)
    files = (
        sp.check_output(["git", "ls-tree", "-r", "--name-only", ref])
        .decode()
        .splitlines()
    )
    for f in files:
        if not (f.startswith("src/") or f in ("Cargo.lock", "Cargo.toml", "build.rs")):
            continue
        src = sp.check_output(["git", "show", f"{ref}:{f}"]).decode()
        src = src.replace("18888", str(PORTS[label])).replace(
            "SteamSNIProxy", label + "LabProxy"
        )
        src = src.replace(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
            rf"Software\{label}LabProxy\Internet Settings",
        )
        if f == "src/main.rs":
            # Trace only the synthetic probe. In fixed mode both proxies use
            # the exact A record selected during a successful resolver lookup.
            if label == "legacy":
                old = "if let Some(ips) = dns::resolve_via_google(&host).await {"
                new = "if let Some(ips) = lab_dns(&host).await {"
                result = "Option<Vec<std::net::IpAddr>>"
                wrap = "Some"
            else:
                old = "let ips = dns::resolve_via_google(host).await?;"
                new = "let ips = lab_dns(host).await?;"
                result = "Result<Vec<std::net::IpAddr>, &'static str>"
                wrap = "Ok"
            assert old in src and "let _ = remote.set_nodelay(true);" in src
            src = src.replace(old, new).replace(
                "let _ = remote.set_nodelay(true);",
                """
            std::fs::write("peer",remote.peer_addr().unwrap().ip().to_string()).unwrap();
            let _ = remote.set_nodelay(true);""",
            )
            src += (
                """
async fn lab_dns(host:&str)->"""
                + result
                + """{
 let result=if let Ok(ip)=std::env::var("LAB_FIXED_IP"){
 """
                + wrap
                + """(vec![ip.parse().unwrap()])
 }else{dns::resolve_via_google(host).await};
 std::fs::write("dns",format!("{:?}",result)).unwrap();
 result
}
"""
            )
        if f == "src/pac.rs":
            assert r"Software\candidateLabProxy\Internet Settings" in src
        (dest / f).write_text(src, encoding="utf-8")
    env = dict(os.environ, CARGO_TARGET_DIR=str(dest / "target"))
    sp.run(
        ["cargo", "build", "--release", "--locked", "--offline"],
        cwd=dest,
        env=env,
        check=True,
    )


def start(stack, label, fixed):
    dest = ROOT / label
    env = dict(os.environ, APPDATA=str(dest))
    env.pop("LAB_FIXED_IP", None)
    if fixed:
        env["LAB_FIXED_IP"] = fixed
    proc = sp.Popen(
        [dest / "target/release/steam-sni-proxy.exe", "run"], cwd=dest, env=env
    )

    def stop():
        if proc.poll() is None:
            proc.terminate()
        proc.wait(5)

    stack.callback(stop)
    for _ in range(80):
        if proc.poll() is not None:
            raise RuntimeError(f"{label} startup failed")
        try:
            h = http.client.HTTPConnection("127.0.0.1", PORTS[label], timeout=0.3)
            h.request("GET", "/health")
            assert h.getresponse().read() == (
                b"ok\n" if label == "legacy" else b"steam-sni-proxy/2\n"
            )
            return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(label)


def probe(label, trial, fixed):
    stamp = datetime.datetime.now(datetime.UTC).isoformat()
    args = [
        "curl.exe",
        "-q",
        "-IsS",
        "--max-time",
        "12",
        "--connect-timeout",
        "10",
        "-o",
        "NUL",
        "--http1.1",
        "-w",
        "%{remote_ip}|%{http_connect}|%{http_code}|%{time_namelookup}|%{time_connect}|%{time_appconnect}|%{time_total}|%{ssl_verify_result}",
    ]
    row = {"time": stamp, "trial": trial, "arm": label, "fixed": fixed}
    if label == "direct":
        args += ["--noproxy", "*"]
        if fixed:
            args += ["--resolve", f"{HOST}:443:{fixed}"]
        try:
            row["dns"] = (
                [fixed]
                if fixed
                else sorted(
                    {
                        x[4][0]
                        for x in socket.getaddrinfo(HOST, 443, type=socket.SOCK_STREAM)
                    }
                )
            )
        except OSError as e:
            row["dns"] = str(e)
    else:
        args += ["--noproxy", "", "--proxy", f"http://127.0.0.1:{PORTS[label]}"]
        for name in ["peer", "dns"]:
            (ROOT / label / name).write_text("")
    r = sp.run(
        args + [f"https://{HOST}/"],
        check=False,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=18,
    )
    row.update(exit=r.returncode, stderr=r.stderr.strip())
    row.update(
        zip(
            [
                "remote",
                "connect",
                "http",
                "lookup_s",
                "tcp_s",
                "tls_s",
                "total_s",
                "verify",
            ],
            r.stdout.strip().split("|"),
            strict=True,
        )
    )
    if label != "direct":
        for name in ["peer", "dns"]:
            row[name] = (ROOT / label / name).read_text()
        row["upstream_tcp"] = bool(row["peer"])
        if row["connect"] == "200":
            assert row["peer"] and row["dns"]
    else:
        row["peer"] = row["remote"]
        row["upstream_tcp"] = float(row["tcp_s"]) > 0
    row["tls_ok"] = float(row["tls_s"]) > 0
    row["ok"] = r.returncode == 0 and row["http"] == "200"
    return row


if __name__ == "__main__":
    import winreg

    if not __debug__:
        raise RuntimeError("Assertions required")
    candidate = sp.check_output(["git", "rev-parse", "HEAD"]).decode().strip()
    for label, ref in [("legacy", "v0.1.0"), ("candidate", candidate)]:
        compile_copy(label, ref)
    winreg.CreateKey(
        winreg.HKEY_CURRENT_USER, r"Software\candidateLabProxy\Internet Settings"
    ).Close()
    rows = []
    with report.open("w", encoding="utf-8") as out:
        for mode in ("normal", "fixed"):
            fixed = None
            if mode == "fixed":
                fixed = next(
                    (
                        x["peer"]
                        for x in rows
                        if x["arm"] == "candidate"
                        and x["peer"]
                        and ipaddress.ip_address(x["peer"]).version == 4
                        and ipaddress.ip_address(x["peer"]).is_global
                    ),
                    None,
                )
                if not fixed:
                    raise RuntimeError("No candidate IPv4 peer for fixed comparison")
            with ExitStack() as stack, cf.ThreadPoolExecutor(3) as pool:
                for label in PORTS:
                    start(stack, label, fixed)
                for i in range(ROUNDS):
                    arms = ["legacy", "candidate", "direct"]
                    arms = arms[i % 3 :] + arms[: i % 3]
                    group = list(
                        pool.map(lambda a, i=i, fixed=fixed: probe(a, i, fixed), arms)
                    )
                    for x in group:
                        x["candidate_commit"] = candidate
                        out.write(json.dumps(x) + "\n")
                    out.flush()
                    rows.extend(group)
                    print(
                        mode,
                        i,
                        [
                            (x["arm"], x["peer"], x["exit"], x["http"], x["total_s"])
                            for x in group
                        ],
                        flush=True,
                    )
                    if any(row["http"] == "429" for row in group):
                        print("Rate limited. Stopping live probes.")
                        raise SystemExit(1)
                    time.sleep(5)
    print(report)
    raise SystemExit(int(any(not x["ok"] for x in rows)))
