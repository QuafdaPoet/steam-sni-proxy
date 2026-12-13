#![windows_subsystem = "windows"]

mod dns;
mod rules;
mod tray;
mod ui;

use std::net::{SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream as TokioTcpStream};
use tokio::sync::{Notify, Semaphore};
use tokio::time::{sleep, timeout};

pub const LISTEN_ADDR: &str = "127.0.0.1:18888";
const MAX_CONCURRENT_TUNNELS: usize = 512;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SPLIT_DELAY: Duration = Duration::from_millis(5);

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DETACHED_PROCESS: u32 = 0x0000_0008;

const REG_INTERNET_SETTINGS: &str =
    r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const REG_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
pub const PAC_URL: &str = "http://127.0.0.1:18888/proxy.pac";

#[link(name = "wininet")]
extern "system" {
    fn InternetSetOptionW(
        h_internet: *mut std::ffi::c_void,
        dw_option: u32,
        lp_buffer: *mut std::ffi::c_void,
        dw_buffer_length: u32,
    ) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn AttachConsole(dw_process_id: u32) -> i32;
}

fn attach_parent_console() {
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
    unsafe {
        AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

pub fn notify_wininet_proxy_change() {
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
    let mut buf = [0u8; 8192];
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

async fn handle_connection(mut client: TokioTcpStream, rules: rules::RulesStore) {
    let Some(headers) = read_http_headers(&mut client).await else {
        return;
    };
    let first_line = headers.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("GET") && target.starts_with("/proxy.pac") {
        let pac = rules.pac_body();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: {}\r\nCache-Control: no-cache, no-store, must-revalidate\r\nConnection: close\r\n\r\n{}",
            pac.len(),
            pac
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
            .write_all(b"HTTP/1.1 403 Forbidden (Allowed Hosts Only)\r\nConnection: close\r\n\r\n")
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

    if !rules.is_allowed_host(&host) {
        let _ = client
            .write_all(b"HTTP/1.1 403 Forbidden (Not in Allowed List)\r\nConnection: close\r\n\r\n")
            .await;
        let _ = client.shutdown().await;
        return;
    }

    let remote = if let Some(ips) = dns::resolve_via_google(&host).await {
        let addrs: Vec<SocketAddr> = ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
        match timeout(CONNECT_TIMEOUT, TokioTcpStream::connect(addrs.as_slice())).await {
            Ok(Ok(s)) => s,
            _ => {
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = client.shutdown().await;
                return;
            }
        }
    } else {
        match timeout(CONNECT_TIMEOUT, TokioTcpStream::connect((host.as_str(), port))).await {
            Ok(Ok(s)) => s,
            _ => {
                let _ = client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = client.shutdown().await;
                return;
            }
        }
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

struct ActiveDropCounter(Arc<AtomicU64>);
impl Drop for ActiveDropCounter {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub struct ProxyController {
    running: Arc<AtomicBool>,
    active_tunnels: Arc<AtomicU64>,
    total_connections: Arc<AtomicU64>,
    shutdown: Arc<Notify>,
    rules: rules::RulesStore,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl ProxyController {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            active_tunnels: Arc::new(AtomicU64::new(0)),
            total_connections: Arc::new(AtomicU64::new(0)),
            shutdown: Arc::new(Notify::new()),
            rules: rules::RulesStore::load(),
            worker: Mutex::new(None),
        }
    }

    pub fn rules(&self) -> &rules::RulesStore {
        &self.rules
    }

    pub fn reload_rules(&self) {
        self.rules.reload();
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn stats(&self) -> (u64, u64) {
        (
            self.active_tunnels.load(Ordering::Relaxed),
            self.total_connections.load(Ordering::Relaxed),
        )
    }

    pub fn start(&self) -> Result<(), String> {
        let mut guard = self.worker.lock().unwrap();
        if self.is_running() {
            enable_windows_pac();
            return Ok(());
        }
        if let Some(handle) = guard.take() {
            let _ = handle.join();
        }

        let running = self.running.clone();
        let active = self.active_tunnels.clone();
        let total = self.total_connections.clone();
        let shutdown = self.shutdown.clone();
        let rules = self.rules.clone();

        let (tx, rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);

        let handle = std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = tx.send(Err(e.to_string()));
                    return;
                }
            };

            rt.block_on(async move {
                let listener = match TcpListener::bind(LISTEN_ADDR).await {
                    Ok(l) => {
                        running.store(true, Ordering::Relaxed);
                        let _ = tx.send(Ok(()));
                        l
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e.to_string()));
                        return;
                    }
                };

                let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_TUNNELS));
                loop {
                    tokio::select! {
                        _ = shutdown.notified() => {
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
                            total.fetch_add(1, Ordering::Relaxed);
                            active.fetch_add(1, Ordering::Relaxed);
                            let active_clone = active.clone();
                            let rules_clone = rules.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let _guard = ActiveDropCounter(active_clone);
                                handle_connection(stream, rules_clone).await;
                            });
                        }
                    }
                }
                running.store(false, Ordering::Relaxed);
            });
        });

        match rx.recv() {
            Ok(Ok(())) => {
                *guard = Some(handle);
                enable_windows_pac();
                Ok(())
            }
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(e)
            }
            Err(e) => {
                let _ = handle.join();
                Err(e.to_string())
            }
        }
    }

    pub fn stop(&self) {
        let mut guard = self.worker.lock().unwrap();
        if self.is_running() {
            self.shutdown.notify_waiters();
        }
        if let Some(handle) = guard.take() {
            let _ = handle.join();
        }
        self.running.store(false, Ordering::Relaxed);
        disable_windows_pac();
    }

    pub fn restart(&self) -> Result<(), String> {
        self.stop();
        self.start()
    }
}

fn run_server_foreground() -> Result<(), Box<dyn std::error::Error>> {
    let rules = rules::RulesStore::load();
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
                    let rules_clone = rules.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_connection(stream, rules_clone).await;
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

static PAC_VERSION_SEQ: AtomicU64 = AtomicU64::new(0);

fn next_pac_url() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1);
    let prev = PAC_VERSION_SEQ.load(Ordering::Relaxed);
    let next = ms.max(prev.saturating_add(1));
    PAC_VERSION_SEQ.store(next, Ordering::Relaxed);
    format!("{PAC_URL}?v={next}")
}

pub fn enable_windows_pac() {
    let pac_url = next_pac_url();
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
        &pac_url,
        "/f",
    ]);
    notify_wininet_proxy_change();
}

pub fn disable_windows_pac() {
    run_reg(&[
        "delete",
        REG_INTERNET_SETTINGS,
        "/v",
        "AutoConfigURL",
        "/f",
    ]);
    notify_wininet_proxy_change();
}

pub fn is_pac_enabled() -> bool {
    Command::new("reg.exe")
        .args(["query", REG_INTERNET_SETTINGS, "/v", "AutoConfigURL"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).contains(PAC_URL))
        .unwrap_or(false)
}

pub fn is_startup_enabled() -> bool {
    Command::new("reg.exe")
        .args(["query", REG_RUN_KEY, "/v", "SteamSNIProxy"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn cmd_start() {
    if !is_port_listening() {
        let exe = std::env::current_exe().expect("cannot locate current executable");
        Command::new(exe)
            .arg("tray")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
            .spawn()
            .expect("failed to start tray proxy");

        for _ in 0..20 {
            if is_port_listening() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    } else {
        enable_windows_pac();
    }

    if is_port_listening() {
        println!("Steam SNI Proxy is running on {LISTEN_ADDR} with PAC enabled ({PAC_URL}).");
    } else {
        eprintln!("Warning: Proxy process was launched, but {LISTEN_ADDR} is not responding yet.");
    }
}

fn cmd_stop() {
    disable_windows_pac();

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
    let pac_active = is_pac_enabled();
    let startup = is_startup_enabled();
    let snap = rules::RulesStore::load().snapshot();
    let enabled_presets: Vec<&str> = rules::PRESETS
        .iter()
        .filter(|p| snap.config.is_preset_enabled(p.id))
        .map(|p| p.id)
        .collect();

    println!("Proxy ({LISTEN_ADDR}): {}", if running { "RUNNING" } else { "STOPPED" });
    println!("Windows PAC: {}", if pac_active { "ENABLED" } else { "DISABLED" });
    println!("Startup: {}", if startup { "ENABLED" } else { "DISABLED" });
    println!(
        "Enabled presets: {}",
        if enabled_presets.is_empty() {
            "none".to_string()
        } else {
            enabled_presets.join(", ")
        }
    );
    println!("Custom domains: {}", snap.config.custom_domains.len());
    println!("Rules file: {}", rules::config_path().display());
}

fn cmd_list() {
    let snap = rules::RulesStore::load().snapshot();
    println!("Rules file: {}", rules::config_path().display());
    println!("\nApps (presets):");
    for p in rules::PRESETS.iter().filter(|p| p.kind == rules::PresetKind::App) {
        let mark = if snap.config.is_preset_enabled(p.id) { "ON " } else { "OFF" };
        println!("  [{mark}] {:<10} ({})", p.id, p.label);
    }
    println!("\nWebsites (presets):");
    for p in rules::PRESETS.iter().filter(|p| p.kind == rules::PresetKind::Web) {
        let mark = if snap.config.is_preset_enabled(p.id) { "ON " } else { "OFF" };
        println!("  [{mark}] {:<10} ({})", p.id, p.label);
    }
    println!("\nCustom domains:");
    if snap.config.custom_domains.is_empty() {
        println!("  (none)");
    } else {
        for d in &snap.config.custom_domains {
            println!("  - {d}");
        }
    }
}

fn cmd_preset(id: &str, enable: bool) {
    let store = rules::RulesStore::load();
    match store.set_preset(id, enable) {
        Ok(_) => {
            tray::notify_tray_window(tray::WM_RELOAD_RULES);
            println!(
                "Preset '{id}' {}.",
                if enable { "enabled" } else { "disabled" }
            );
        }
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
    }
}

fn cmd_add(raw: &str) {
    let store = rules::RulesStore::load();
    match store.add_custom_domain(raw) {
        Ok(dom) => {
            tray::notify_tray_window(tray::WM_RELOAD_RULES);
            println!("Added custom domain: {dom}");
        }
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
    }
}

fn cmd_remove(raw: &str) {
    let store = rules::RulesStore::load();
    match store.remove_custom_domain(raw) {
        Ok(true) => {
            tray::notify_tray_window(tray::WM_RELOAD_RULES);
            println!("Removed custom domain: {raw}");
        }
        Ok(false) => {
            println!("Domain not found in custom list: {raw}");
        }
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
    }
}

fn cmd_config() {
    if !is_port_listening() {
        cmd_start();
    }
    for _ in 0..10 {
        if tray::notify_tray_window(tray::WM_OPEN_SETTINGS) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn cmd_startup(enable: bool) {
    if enable {
        let exe = std::env::current_exe().expect("cannot locate current executable");
        let val = format!("\"{}\"", exe.display());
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

pub fn cmd_set_google_dns() -> i32 {
    let ps = concat!(
        "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and ",
        "$_.InterfaceDescription -notlike '*Tailscale*' -and ",
        "$_.InterfaceDescription -notlike '*Loopback*' } | ForEach-Object { ",
        "Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex ",
        "-ServerAddresses ('8.8.8.8','8.8.4.4','2001:4860:4860::8888','2001:4860:4860::8844') }"
    );
    match Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
    {
        Ok(s) if s.success() => {
            println!("Set Google DNS (IPv4 + IPv6) on active network adapters.");
            0
        }
        _ => {
            eprintln!("Failed to set Google DNS (Administrator privileges required).");
            1
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let arg = args.next();
    match arg.as_deref() {
        None | Some("tray") => {
            if let Err(e) = tray::run_tray() {
                eprintln!("Tray error: {e}");
                std::process::exit(1);
            }
        }
        Some(cmd) => {
            attach_parent_console();
            match cmd {
                "run" => {
                    if let Err(e) = run_server_foreground() {
                        eprintln!("Proxy error: {e}");
                        std::process::exit(1);
                    }
                }
                "start" => cmd_start(),
                "stop" => cmd_stop(),
                "status" => cmd_status(),
                "list" => cmd_list(),
                "config" => cmd_config(),
                "enable" => {
                    let Some(id) = args.next() else {
                        eprintln!("Usage: steam-sni-proxy enable <preset_id>");
                        std::process::exit(1);
                    };
                    cmd_preset(&id, true);
                }
                "disable" => {
                    let Some(id) = args.next() else {
                        eprintln!("Usage: steam-sni-proxy disable <preset_id>");
                        std::process::exit(1);
                    };
                    cmd_preset(&id, false);
                }
                "add" => {
                    let Some(dom) = args.next() else {
                        eprintln!("Usage: steam-sni-proxy add <domain_or_url>");
                        std::process::exit(1);
                    };
                    cmd_add(&dom);
                }
                "remove" => {
                    let Some(dom) = args.next() else {
                        eprintln!("Usage: steam-sni-proxy remove <domain_or_url>");
                        std::process::exit(1);
                    };
                    cmd_remove(&dom);
                }
                "startup-on" => cmd_startup(true),
                "startup-off" => cmd_startup(false),
                "set-google-dns" => std::process::exit(cmd_set_google_dns()),
                _ => {
                    println!(
                        "Usage: steam-sni-proxy [command]\n  \
                         (no args)          Launch native Windows system tray and start proxy\n  \
                         tray               Same as default\n  \
                         run                Run proxy in foreground\n  \
                         start              Start tray proxy in background & enable Windows PAC\n  \
                         stop               Stop background proxy & remove Windows PAC\n  \
                         status             Show proxy, PAC, startup, and active rules status\n  \
                         config             Open native Apps & Websites settings window\n  \
                         list               List app/website presets and custom domains\n  \
                         enable <preset>    Enable a preset (steam, epic, riot, battlenet, roblox, reddit, medium, x, pixiv, bbc, fanbox)\n  \
                         disable <preset>   Disable a preset\n  \
                         add <domain>       Add a custom website/domain\n  \
                         remove <domain>    Remove a custom website/domain\n  \
                         startup-on         Auto-start on Windows login\n  \
                         startup-off        Disable auto-start\n  \
                         set-google-dns     Set system IPv4/IPv6 DNS to Google (requires Admin)"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_steam_domains_by_default() {
        let snap = rules::RulesSnapshot::from_config(rules::RulesConfig::default());
        assert!(snap.is_allowed_host("store.steampowered.com"));
        assert!(snap.is_allowed_host("steamcommunity.com"));
        assert!(snap.is_allowed_host("shared.fastly.steamstatic.com"));
        assert!(snap.is_allowed_host("steamcdn-a.akamaihd.net"));
        assert!(snap.is_allowed_host("STORE.STEAMCOMMUNITY.COM."));

        assert!(!snap.is_allowed_host("example.com"));
        assert!(!snap.is_allowed_host("steampowered.com.evil.com"));
        assert!(!snap.is_allowed_host("notsteampowered.com"));
        assert!(!snap.is_allowed_host(""));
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
