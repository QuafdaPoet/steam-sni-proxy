use std::net::{SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream as TokioTcpStream};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

const LISTEN_ADDR: &str = "127.0.0.1:18888";
const MAX_CONCURRENT_TUNNELS: usize = 512;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SPLIT_DELAY: Duration = Duration::from_millis(5);

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DETACHED_PROCESS: u32 = 0x0000_0008;

const REG_INTERNET_SETTINGS: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const REG_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
const PAC_URL: &str = "http://127.0.0.1:18888/proxy.pac";

const ALLOWED_SUFFIXES: &[&str] = &[
    "steampowered.com",
    "steamcommunity.com",
    "steamstatic.com",
    "steamcontent.com",
    "steamgames.com",
    "steam-chat.com",
];
const ALLOWED_EXACT: &[&str] = &["steamcdn-a.akamaihd.net"];

const PAC_BODY: &str = concat!(
    "function FindProxyForURL(url, host) {\n",
    "  host = host.toLowerCase();\n",
    "  if (\n",
    "    dnsDomainIs(host, \".steampowered.com\") || host === \"steampowered.com\" ||\n",
    "    dnsDomainIs(host, \".steamcommunity.com\") || host === \"steamcommunity.com\" ||\n",
    "    dnsDomainIs(host, \".steamstatic.com\") || host === \"steamstatic.com\" ||\n",
    "    dnsDomainIs(host, \".steamcontent.com\") || host === \"steamcontent.com\" ||\n",
    "    dnsDomainIs(host, \".steamgames.com\") || host === \"steamgames.com\" ||\n",
    "    dnsDomainIs(host, \".steam-chat.com\") || host === \"steam-chat.com\" ||\n",
    "    host === \"steamcdn-a.akamaihd.net\"\n",
    "  ) {\n",
    "    return \"PROXY 127.0.0.1:18888\";\n",
    "  }\n",
    "  return \"DIRECT\";\n",
    "}\n"
);

#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(
        h_internet: *mut std::ffi::c_void,
        dw_option: u32,
        lp_buffer: *mut std::ffi::c_void,
        dw_buffer_length: u32,
    ) -> i32;
}

fn notify_wininet_proxy_change() {
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    const INTERNET_OPTION_REFRESH: u32 = 37;
    unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
    }
}

fn is_allowed_steam_host(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    if ALLOWED_EXACT.iter().any(|&exact| h == exact) {
        return true;
    }
    ALLOWED_SUFFIXES.iter().any(|&suffix| {
        h == suffix
            || (h.len() > suffix.len()
                && h.ends_with(suffix)
                && h.as_bytes()[h.len() - suffix.len() - 1] == b'.')
    })
}

fn parse_host_port(target: &str) -> Option<(String, u16)> {
    let target = target.trim();
    if target.is_empty() {
        return None;
    }
    if let Some(rest) = target.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(443);
        return Some((host.to_string(), port));
    }
    match target.rsplit_once(':') {
        Some((host, port_str)) if !host.is_empty() => {
            let port = port_str.parse::<u16>().ok().unwrap_or(443);
            Some((host.to_string(), port))
        }
        _ => Some((target.to_string(), 443)),
    }
}

async fn read_http_headers(stream: &mut TokioTcpStream) -> Option<String> {
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    loop {
        if total == buf.len() {
            return None;
        }
        let n = timeout(HEADER_READ_TIMEOUT, stream.read(&mut buf[total..]))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        total += n;
        if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
            return Some(String::from_utf8_lossy(&buf[..total]).into_owned());
        }
    }
}

async fn relay_with_optional_split<R, W>(
    mut reader: R,
    mut writer: W,
    split_client_hello: bool,
) where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16384];
    let mut first = split_client_hello;
    loop {
        let n = match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };

        if first && n > 5 && buf[0] == 0x16 {
            first = false;
            if writer.write_all(&buf[..2]).await.is_err() || writer.flush().await.is_err() {
                break;
            }
            sleep(SPLIT_DELAY).await;
            if writer.write_all(&buf[2..5]).await.is_err() || writer.flush().await.is_err() {
                break;
            }
            sleep(SPLIT_DELAY).await;
            if writer.write_all(&buf[5..n]).await.is_err() || writer.flush().await.is_err() {
                break;
            }
        } else {
            first = false;
            if writer.write_all(&buf[..n]).await.is_err() {
                break;
            }
        }
    }
    let _ = writer.shutdown().await;
}

async fn handle_connection(mut client: TokioTcpStream) {
    let Some(headers) = read_http_headers(&mut client).await else {
        return;
    };
    let first_line = headers.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("GET") && target.starts_with("/proxy.pac") {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {}\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n{}",
            PAC_BODY.len(),
            PAC_BODY
        );
        let _ = client.write_all(resp.as_bytes()).await;
        let _ = client.shutdown().await;
        return;
    }

    if method.eq_ignore_ascii_case("GET") && target == "/health" {
        let _ = client
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n")
            .await;
        let _ = client.shutdown().await;
        return;
    }

    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden (Steam Only)\r\nConnection: close\r\n\r\n")
            .await;
        let _ = client.shutdown().await;
        return;
    }

    let Some((host, port)) = parse_host_port(target) else {
        let _ = client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            .await;
        let _ = client.shutdown().await;
        return;
    };

    if !is_allowed_steam_host(&host) {
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden (Steam Only)\r\nConnection: close\r\n\r\n")
            .await;
        let _ = client.shutdown().await;
        return;
    }

    let Ok(Ok(remote)) = timeout(CONNECT_TIMEOUT, TokioTcpStream::connect((host.as_str(), port))).await
    else {
        let _ = client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
            .await;
        let _ = client.shutdown().await;
        return;
    };

    let _ = client.set_nodelay(true);
    let _ = remote.set_nodelay(true);

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }

    let (client_r, client_w) = client.into_split();
    let (remote_r, remote_w) = remote.into_split();

    tokio::join!(
        relay_with_optional_split(client_r, remote_w, true),
        relay_with_optional_split(remote_r, client_w, false),
    );
}

fn run_server() -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    rt.block_on(async {
        let listener = TcpListener::bind(LISTEN_ADDR).await?;
        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_TUNNELS));

        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    break;
                }
                accept_res = listener.accept() => {
                    let Ok((stream, _)) = accept_res else {
                        continue;
                    };
                    let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_connection(stream).await;
                    });
                }
            }
        }
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}

fn is_port_listening() -> bool {
    let addr: SocketAddr = LISTEN_ADDR.parse().unwrap();
    TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
}

fn run_reg(args: &[&str]) -> bool {
    Command::new("reg.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn cmd_start() {
    if !is_port_listening() {
        let exe = std::env::current_exe().expect("cannot locate current executable");
        Command::new(exe)
            .arg("run")
            .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
            .spawn()
            .expect("failed to start background proxy");

        for _ in 0..20 {
            if is_port_listening() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    run_reg(&[
        "add",
        REG_INTERNET_SETTINGS,
        "/v",
        "ProxyEnable",
        "/t",
        "REG_DWORD",
        "/d",
        "0",
        "/f",
    ]);
    run_reg(&[
        "add",
        REG_INTERNET_SETTINGS,
        "/v",
        "AutoConfigURL",
        "/t",
        "REG_SZ",
        "/d",
        PAC_URL,
        "/f",
    ]);
    notify_wininet_proxy_change();

    if is_port_listening() {
        println!("Steam SNI Proxy is running on {LISTEN_ADDR} with PAC enabled ({PAC_URL}).");
    } else {
        eprintln!("Warning: Proxy process was launched, but {LISTEN_ADDR} is not responding yet.");
    }
}

fn cmd_stop() {
    run_reg(&[
        "delete",
        REG_INTERNET_SETTINGS,
        "/v",
        "AutoConfigURL",
        "/f",
    ]);
    notify_wininet_proxy_change();

    let my_pid = std::process::id();
    let filter = format!("PID ne {my_pid}");
    let _ = Command::new("taskkill.exe")
        .args(["/F", "/IM", "steam-sni-proxy.exe", "/FI", &filter])
        .creation_flags(CREATE_NO_WINDOW)
        .status();

    println!("Steam SNI Proxy stopped and Windows PAC removed.");
}

fn cmd_status() {
    let running = is_port_listening();
    let pac_out = Command::new("reg.exe")
        .args(["query", REG_INTERNET_SETTINGS, "/v", "AutoConfigURL"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let pac_active = pac_out
        .map(|o| String::from_utf8_lossy(&o.stdout).contains(PAC_URL))
        .unwrap_or(false);

    println!("Proxy ({LISTEN_ADDR}): {}", if running { "RUNNING" } else { "STOPPED" });
    println!("Windows PAC: {}", if pac_active { "ENABLED" } else { "DISABLED" });
}

fn cmd_startup(enable: bool) {
    if enable {
        let exe = std::env::current_exe().expect("cannot locate current executable");
        let val = format!("\"{}\" start", exe.display());
        if run_reg(&[
            "add",
            REG_RUN_KEY,
            "/v",
            "SteamSNIProxy",
            "/t",
            "REG_SZ",
            "/d",
            &val,
            "/f",
        ]) {
            println!("Enabled auto-start on Windows login.");
        }
    } else {
        let _ = run_reg(&["delete", REG_RUN_KEY, "/v", "SteamSNIProxy", "/f"]);
        println!("Disabled auto-start on Windows login.");
    }
}

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_else(|| "run".to_string());
    match arg.as_str() {
        "run" => {
            if let Err(e) = run_server() {
                eprintln!("Proxy error: {e}");
                std::process::exit(1);
            }
        }
        "start" => cmd_start(),
        "stop" => cmd_stop(),
        "status" => cmd_status(),
        "startup-on" => cmd_startup(true),
        "startup-off" => cmd_startup(false),
        _ => {
            println!(
                "Usage: steam-sni-proxy [run|start|stop|status|startup-on|startup-off]\n  \
                 run         Run proxy in foreground (default)\n  \
                 start       Start proxy silently in background & enable Windows PAC\n  \
                 stop        Stop background proxy & remove Windows PAC\n  \
                 status      Show proxy and PAC status\n  \
                 startup-on  Auto-start on Windows login\n  \
                 startup-off Disable auto-start"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_steam_domains_only() {
        assert!(is_allowed_steam_host("store.steampowered.com"));
        assert!(is_allowed_steam_host("steamcommunity.com"));
        assert!(is_allowed_steam_host("shared.fastly.steamstatic.com"));
        assert!(is_allowed_steam_host("steamcdn-a.akamaihd.net"));
        assert!(is_allowed_steam_host("STORE.STEAMCOMMUNITY.COM."));

        assert!(!is_allowed_steam_host("example.com"));
        assert!(!is_allowed_steam_host("steampowered.com.evil.com"));
        assert!(!is_allowed_steam_host("notsteampowered.com"));
        assert!(!is_allowed_steam_host(""));
    }

    #[test]
    fn parses_host_and_port() {
        assert_eq!(
            parse_host_port("store.steampowered.com:443"),
            Some(("store.steampowered.com".to_string(), 443))
        );
        assert_eq!(
            parse_host_port("steamcommunity.com"),
            Some(("steamcommunity.com".to_string(), 443))
        );
        assert_eq!(
            parse_host_port("[::1]:8443"),
            Some(("::1".to_string(), 8443))
        );
        assert_eq!(parse_host_port(""), None);
    }
}
