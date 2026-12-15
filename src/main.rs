#![windows_subsystem = "windows"]

mod dns;
mod pac;
mod rules;
mod tray;
mod ui;

use std::net::{SocketAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream as TokioTcpStream};
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

pub const LISTEN_ADDR: &str = "127.0.0.1:18888";
const MAX_CONCURRENT_TUNNELS: usize = 512;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SPLIT_DELAY: Duration = Duration::from_millis(5);

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const REG_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
pub const PAC_URL: &str = "http://127.0.0.1:18888/proxy.pac";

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

const HEALTH: &str = "steam-sni-proxy/2\n";
static ACTIVE: AtomicU64 = AtomicU64::new(0);
static SUCCESS: AtomicU64 = AtomicU64::new(0);
static FAIL: AtomicU64 = AtomicU64::new(0);
static ERRORS: Mutex<std::collections::VecDeque<&'static str>> =
    Mutex::new(std::collections::VecDeque::new());
fn log_error(e: &'static str) {
    let mut log = ERRORS.lock().unwrap();
    if log.len() == 16 {
        log.pop_front();
    }
    log.push_back(e);
}
fn parse_host_port(target: &str) -> Option<(String, u16)> {
    let (host, port) = target.rsplit_once(':')?;
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let port = port.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some((rules::hostname(host)?, port))
}

async fn read_http_headers<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
) -> Option<(String, Vec<u8>)> {
    let mut buf = [0; 8192];
    let mut total = 0usize;
    loop {
        if total == buf.len() {
            return None;
        }
        let n = stream.read(&mut buf[total..]).await.ok()?;
        if n == 0 {
            return None;
        }
        let start = total.saturating_sub(3);
        total += n;
        if let Some(i) = buf[start..total].windows(4).position(|b| b == b"\r\n\r\n") {
            let end = start + i + 4;
            return Some((
                std::str::from_utf8(&buf[..end]).ok()?.into(),
                buf[end..total].to_vec(),
            ));
        }
    }
}

async fn relay<R: tokio::io::AsyncRead + Unpin, W: tokio::io::AsyncWrite + Unpin>(
    mut reader: R,
    mut writer: W,
    mut first: bool,
    activity: &Mutex<tokio::time::Instant>,
) -> std::io::Result<()> {
    let mut buf = [0; 8192];
    loop {
        let mut n = reader.read(&mut buf).await?;
        if n == 0 {
            return writer.shutdown().await;
        }
        if first && buf[0] == 0x16 {
            while n < 6 {
                let more = reader.read(&mut buf[n..]).await?;
                if more == 0 {
                    break;
                }
                n += more;
            }
            if n > 5 {
                writer.write_all(&buf[..2]).await?;
                sleep(SPLIT_DELAY).await;
                writer.write_all(&buf[2..5]).await?;
                sleep(SPLIT_DELAY).await;
                writer.write_all(&buf[5..n]).await?;
            } else {
                writer.write_all(&buf[..n]).await?
            }
        } else {
            writer.write_all(&buf[..n]).await?
        }
        first = false;
        *activity.lock().unwrap() = tokio::time::Instant::now();
    }
}

async fn tunnel(
    client: TokioTcpStream,
    remote: TokioTcpStream,
    extra: Vec<u8>,
    idle: Duration,
) -> std::io::Result<()> {
    let (cr, cw) = client.into_split();
    let (rr, rw) = remote.into_split();
    let activity = Mutex::new(tokio::time::Instant::now());
    let pump = async {
        tokio::try_join!(
            relay(extra.as_slice().chain(cr), rw, true, &activity),
            relay(rr, cw, false, &activity)
        )
    };
    let expire = async {
        loop {
            let deadline = *activity.lock().unwrap() + idle;
            tokio::time::sleep_until(deadline).await;
            if activity.lock().unwrap().elapsed() >= idle {
                break;
            }
        }
    };
    tokio::select! {
        r = pump => r.map(|_| ()),
        _ = expire => Err(std::io::ErrorKind::TimedOut.into()),
    }
}
async fn respond(client: &mut TokioTcpStream, status: &str, kind: &str, body: &str) -> bool {
    let msg = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-cache, no-store, must-revalidate\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    matches!(
        timeout(HEADER_READ_TIMEOUT, client.write_all(msg.as_bytes())).await,
        Ok(Ok(()))
    )
}
async fn connect(host: &str, port: u16) -> Result<TokioTcpStream, &'static str> {
    let ips = dns::resolve_via_google(host).await?;
    for ip in ips {
        if let Ok(Ok(s)) = timeout(
            Duration::from_secs(3),
            TokioTcpStream::connect(SocketAddr::new(ip, port)),
        )
        .await
        {
            return Ok(s);
        }
    }
    Err("upstream connection failed")
}
struct Active;
impl Drop for Active {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::Relaxed);
    }
}
async fn handle_connection(mut client: TokioTcpStream, rules: rules::RulesStore) {
    let Ok(Some((headers, extra))) =
        timeout(HEADER_READ_TIMEOUT, read_http_headers(&mut client)).await
    else {
        return;
    };
    let mut lines = headers.split("\r\n");
    let mut line = lines.next().unwrap_or_default().split(' ');
    for field in lines.take_while(|line| !line.is_empty()) {
        let valid = field.split_once(':').is_some_and(|(name, value)| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(&b))
                && !value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
                && !name.eq_ignore_ascii_case("transfer-encoding")
                && (!name.eq_ignore_ascii_case("content-length") || value.trim() == "0")
        });
        if !valid {
            respond(&mut client, "400 Bad Request", "text/plain", "").await;
            return;
        }
    }
    let (method, target, version) = (line.next(), line.next(), line.next());
    if !matches!(version, Some("HTTP/1.0" | "HTTP/1.1")) || line.next().is_some() {
        respond(&mut client, "400 Bad Request", "text/plain", "").await;
        return;
    }
    let target = target.unwrap_or_default();
    if method == Some("GET") {
        if target.split('?').next() == Some("/proxy.pac") {
            respond(
                &mut client,
                "200 OK",
                "application/x-ns-proxy-autoconfig",
                rules.snapshot().pac_body(),
            )
            .await;
            return;
        }
        if target == "/health" {
            respond(&mut client, "200 OK", "text/plain", HEALTH).await;
            return;
        }
    }
    if method != Some("CONNECT") {
        respond(&mut client, "403 Forbidden", "text/plain", "").await;
        return;
    }
    let Some((host, port)) = parse_host_port(target) else {
        respond(&mut client, "400 Bad Request", "text/plain", "").await;
        return;
    };
    if !rules.snapshot().is_allowed_host(&host) {
        respond(&mut client, "403 Forbidden", "text/plain", "").await;
        return;
    }
    let remote = match timeout(CONNECT_TIMEOUT, connect(&host, port))
        .await
        .unwrap_or(Err("connect timeout"))
    {
        Ok(s) => s,
        Err(e) => {
            FAIL.fetch_add(1, Ordering::Relaxed);
            log_error(e);
            respond(&mut client, "502 Bad Gateway", "text/plain", e).await;
            return;
        }
    };
    let _ = client.set_nodelay(true);
    let _ = remote.set_nodelay(true);
    if !matches!(
        timeout(
            HEADER_READ_TIMEOUT,
            client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        )
        .await,
        Ok(Ok(()))
    ) {
        FAIL.fetch_add(1, Ordering::Relaxed);
        return;
    }
    SUCCESS.fetch_add(1, Ordering::Relaxed);
    ACTIVE.fetch_add(1, Ordering::Relaxed);
    let _guard = Active;
    if tunnel(client, remote, extra, Duration::from_secs(120))
        .await
        .is_err()
    {
        log_error("relay closed on error or inactivity")
    }
}

struct Worker {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: JoinHandle<()>,
}
pub struct ProxyController {
    running: Arc<AtomicBool>,
    rules: rules::RulesStore,
    worker: Mutex<Option<Worker>>,
}
impl ProxyController {
    fn new() -> Result<Self, String> {
        Ok(Self {
            running: Arc::default(),
            rules: rules::RulesStore::load()?,
            worker: Mutex::default(),
        })
    }
    fn rules(&self) -> &rules::RulesStore {
        &self.rules
    }
    fn is_running(&self) -> bool {
        self.running.load(Ordering::Acquire)
    }
    fn start(&self) -> Result<(), String> {
        if self.is_running() {
            return if pac::owned().map_err(|e| e.to_string())? {
                Ok(())
            } else {
                Err("PAC ownership lost".into())
            };
        }
        self.rules.reload()?;
        self.spawn(LISTEN_ADDR)?;
        if let Err(e) = pac::install(false) {
            self.shutdown()?;
            return Err(e);
        }
        Ok(())
    }
    fn spawn(&self, addr: &'static str) -> Result<(), String> {
        let mut guard = self.worker.lock().unwrap();
        if guard.is_some() {
            return Err("worker still stopping".into());
        }
        let (stop, mut cancel) = tokio::sync::oneshot::channel();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let running = self.running.clone();
        let rules = self.rules.clone();
        let thread = std::thread::Builder::new()
            .spawn(move || {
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
                rt.block_on(async {
                    let listener = match TcpListener::bind(addr).await {
                        Ok(l) => l,
                        Err(e) => {
                            let _ = tx.send(Err(e.to_string()));
                            return;
                        }
                    };
                    running.store(true, Ordering::Release);
                    let _ = tx.send(Ok(()));
                    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_TUNNELS));
                    loop {
                        let accepted = tokio::select! {
                            biased;
                            _ = &mut cancel => break,
                            stream = listener.accept() => stream,
                        };
                        let Ok((stream, _)) = accepted else {
                            sleep(Duration::from_millis(100)).await;
                            continue;
                        };
                        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                            continue;
                        };
                        let rules = rules.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            handle_connection(stream, rules).await
                        });
                    }
                });
                running.store(false, Ordering::Release);
            })
            .map_err(|e| e.to_string())?;
        *guard = Some(Worker {
            thread,
            stop: Some(stop),
        });
        drop(guard);
        if let Err(e) = rx
            .recv_timeout(Duration::from_secs(3))
            .map_err(|e| e.to_string())
            .and_then(|v| v)
        {
            self.shutdown()?;
            return Err(e);
        }
        Ok(())
    }
    fn shutdown(&self) -> Result<(), String> {
        let mut guard = self.worker.lock().unwrap();
        if let Some(worker) = guard.as_mut() {
            if let Some(stop) = worker.stop.take() {
                let _ = stop.send(());
            }
            let start = std::time::Instant::now();
            while !worker.thread.is_finished() {
                if start.elapsed() >= Duration::from_secs(2) {
                    return Err("worker shutdown timed out".into());
                }
                std::thread::sleep(Duration::from_millis(1))
            }
            guard
                .take()
                .unwrap()
                .thread
                .join()
                .map_err(|_| "worker panic")?;
        }
        Ok(())
    }
    fn stop(&self) -> Result<bool, String> {
        // Stop must release the listener even if registry access or refresh
        // fails. Leave the tray and durable journal available for recovery.
        match (pac::restore(), self.shutdown()) {
            (Ok(changed), Ok(())) => Ok(changed),
            (Err(e), Ok(())) => Err(format!(
                "Worker stopped. {e}. Check Windows proxy settings and retry recover."
            )),
            (Ok(_), Err(e)) => Err(e),
            (Err(pac), Err(worker)) => Err(format!("{pac}; {worker}")),
        }
    }
    fn restart(&self) -> Result<(), String> {
        if self.stop()? {
            return Err("External proxy edit preserved; restart cancelled".into());
        }
        self.start()
    }
}

fn run_server_foreground() -> Result<(), String> {
    let _instance = tray::foreground_instance()?;
    let ctrl = ProxyController::new()?;
    ctrl.spawn(LISTEN_ADDR)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?
        .block_on(tokio::signal::ctrl_c())
        .map_err(|e| e.to_string())?;
    ctrl.shutdown()
}

fn healthy() -> bool {
    use std::io::{Read, Write};
    let probe = || -> std::io::Result<bool> {
        let limit = Duration::from_millis(500);
        let mut stream = TcpStream::connect_timeout(&LISTEN_ADDR.parse().unwrap(), limit)?;
        stream.set_read_timeout(Some(limit))?;
        stream.set_write_timeout(Some(limit))?;
        stream.write_all(b"GET /health HTTP/1.0\r\n\r\n")?;
        let mut b = [0; 512];
        let mut n = 0;
        let start = std::time::Instant::now();
        while n < b.len() && start.elapsed() < limit {
            let count = stream.read(&mut b[n..])?;
            if count == 0 {
                break;
            }
            n += count;
            if b[..n].ends_with(HEALTH.as_bytes()) {
                return Ok(b.starts_with(b"HTTP/1.1 200 OK\r\n")
                    && b[..n].ends_with(format!("\r\n\r\n{HEALTH}").as_bytes()));
            }
        }
        Ok(false)
    };
    probe().unwrap_or(false)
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

pub fn is_startup_enabled() -> bool {
    Command::new("reg.exe")
        .args(["query", REG_RUN_KEY, "/v", "SteamSNIProxy"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn fail(e: impl std::fmt::Display) -> ! {
    eprintln!("{e}");
    std::process::exit(1)
}
fn required<T, E: std::fmt::Display>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| fail(e))
}

// The detached tray must not keep a caller's redirected stdout/stderr
// pipes open. Pass FALSE for bInheritHandles even with null stdio.
fn spawn_tray() -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{Foundation::CloseHandle, System::Threading::*};
    let path = std::env::current_exe()?;
    let name: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut args: Vec<_> = "steam-sni-proxy.exe tray\0".encode_utf16().collect();
    let si = STARTUPINFOW {
        cb: std::mem::size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    unsafe {
        if CreateProcessW(
            name.as_ptr(),
            args.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            DETACHED_PROCESS,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut info,
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        CloseHandle(info.hThread);
        CloseHandle(info.hProcess);
    }
    Ok(())
}
fn cmd_start() {
    if !tray::present() {
        required(spawn_tray());
        for _ in 0..100 {
            if tray::present() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    // A window can exist before its icon and controller finish initializing.
    let started = std::time::Instant::now();
    loop {
        match tray::request(tray::START) {
            Ok(()) => break,
            Err(e) if started.elapsed() >= Duration::from_secs(2) || !tray::present() => fail(e),
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    if !healthy() || !required(pac::owned()) {
        fail("proxy or PAC not ready")
    }
    println!("Proxy ready on {LISTEN_ADDR}")
}
fn cmd_stop(exit: bool) {
    if tray::present() {
        required(tray::request(if exit { tray::EXIT } else { tray::STOP }))
    } else {
        required(tray::recover_idle());
        if healthy() {
            fail("foreground proxy running; use Ctrl+C")
        }
    }
}
fn changed() {
    if tray::present() {
        required(tray::request(tray::RELOAD))
    }
}
fn cmd_status() {
    let running = healthy();
    let pac_active = required(pac::owned());
    let startup = is_startup_enabled();
    let snap = required(rules::RulesStore::load()).snapshot();
    let enabled_presets: Vec<&str> = rules::PRESETS
        .iter()
        .filter(|p| snap.config.is_preset_enabled(p.id))
        .map(|p| p.id)
        .collect();

    println!(
        "Version {} ({}) | Google DNS A/AAAA UDP/TCP",
        env!("CARGO_PKG_VERSION"),
        env!("BUILD_SHA")
    );
    println!(
        "Proxy ({LISTEN_ADDR}): {}",
        if running { "RUNNING" } else { "STOPPED" }
    );
    println!("Windows PAC: {}", required(pac::status()));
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
    if !running || !pac_active {
        std::process::exit(2)
    }
}

fn cmd_list() {
    let snap = required(rules::RulesStore::load()).snapshot();
    println!("Rules file: {}", rules::config_path().display());
    println!("\nApps (presets):");
    for p in rules::PRESETS
        .iter()
        .filter(|p| p.kind == rules::PresetKind::App)
    {
        let mark = if snap.config.is_preset_enabled(p.id) {
            "ON "
        } else {
            "OFF"
        };
        println!("  [{mark}] {:<10} ({})", p.id, p.label);
    }
    println!("\nWebsites (presets):");
    for p in rules::PRESETS
        .iter()
        .filter(|p| p.kind == rules::PresetKind::Web)
    {
        let mark = if snap.config.is_preset_enabled(p.id) {
            "ON "
        } else {
            "OFF"
        };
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
    let store = required(rules::RulesStore::load());
    match store.set_preset(id, enable) {
        Ok(_) => {
            changed();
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
    let store = required(rules::RulesStore::load());
    match store.add_custom_domain(raw) {
        Ok(dom) => {
            changed();
            println!("Added custom domain: {dom}");
        }
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
    }
}

fn cmd_remove(raw: &str) {
    let store = required(rules::RulesStore::load());
    match store.remove_custom_domain(raw) {
        Ok(true) => {
            changed();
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
    if !tray::present() {
        cmd_start()
    }
    required(tray::request(tray::OPEN))
}

pub fn cmd_startup(enable: bool) -> Result<(), String> {
    if enable {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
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
        } else {
            return Err("Startup registration failed".into());
        }
    } else {
        if is_startup_enabled() && !run_reg(&["delete", REG_RUN_KEY, "/v", "SteamSNIProxy", "/f"]) {
            return Err("Startup removal failed".into());
        }
        println!("Disabled auto-start on Windows login.");
    }
    Ok(())
}

fn adapter_command(index: Option<String>, restore: bool) {
    let Some(index) = index.and_then(|s| s.parse::<u32>().ok()).filter(|i| *i > 0) else {
        fail("Specify one interface index from Get-NetAdapter. Run set-google-dns or restore-dns as Administrator.")
    };
    let script = format!(
        "$index={index};$restore=${};\n{}",
        restore,
        include_str!("adapter.ps1")
    );
    let shell = std::path::PathBuf::from(required(std::env::var("SystemRoot")))
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let result = required(
        Command::new(shell)
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .creation_flags(CREATE_NO_WINDOW)
            .output(),
    );
    if !result.status.success() {
        fail(String::from_utf8_lossy(&result.stderr))
    }
    println!("{}", String::from_utf8_lossy(&result.stdout));
}

fn main() {
    let mut args = std::env::args().skip(1);
    let arg = args.next();
    match arg.as_deref() {
        None | Some("tray") => {
            if let Err(e) = tray::run_tray() {
                if arg.is_none() {
                    tray::error(0, &e.to_string())
                } else {
                    eprintln!("Tray error: {e}");
                }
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
                "stop" | "recover" => cmd_stop(false),
                "exit" => cmd_stop(true),
                "restart" => {
                    if tray::present() {
                        required(tray::request(tray::RESTART))
                    } else {
                        cmd_start()
                    }
                }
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
                "startup-on" => required(cmd_startup(true)),
                "startup-off" => required(cmd_startup(false)),
                "set-google-dns" | "restore-dns" => {
                    adapter_command(args.next(), cmd == "restore-dns")
                }
                _ => {
                    println!(
                        "Usage: steam-sni-proxy [command]\n  \
                         (no args)          Launch native Windows system tray and start proxy\n  \
                         tray               Same as default\n  \
                         run                Run proxy in foreground\n  \
                         start              Start tray proxy in background & enable Windows PAC\n  \
                         stop / recover     Stop and restore owned proxy values\n  \
                         exit / restart     Exit tray or restart proxy\n  \
                         status             Show proxy, PAC, startup, and active rules status\n  \
                         config             Open native Apps & Websites settings window\n  \
                         list               List app/website presets and custom domains\n  \
                         enable <preset>    Enable a preset (steam, epic, riot, battlenet, roblox, reddit, medium, x, pixiv, bbc, fanbox)\n  \
                         disable <preset>   Disable a preset\n  \
                         add <domain>       Add a custom website/domain\n  \
                         remove <domain>    Remove a custom website/domain\n  \
                         startup-on         Auto-start on Windows login\n  \
                         startup-off        Disable auto-start\n  \
                         set-google-dns / restore-dns <index>   Change one automatic IPv4 adapter (Admin)"
                    );
                    if !matches!(cmd, "help" | "-h" | "--help") {
                        std::process::exit(1)
                    }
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

        for bad in [
            "",
            "steamcommunity.com",
            "[::1]:8443",
            "a.org:0",
            "a.org:65536",
            "a.org:+443",
            "a.org:bad",
            "user@a.org:80",
            "a..org:443",
            "a.org..:443",
        ] {
            assert!(parse_host_port(bad).is_none())
        }
    }
    #[test]
    fn rapid_worker_cycles_and_collision() {
        let c = ProxyController {
            running: Arc::default(),
            worker: Mutex::default(),
            rules: rules::RulesStore::at(
                std::env::temp_dir().join(format!("worker-test-{}", std::process::id())),
            )
            .unwrap(),
        };
        for _ in 0..100 {
            c.spawn("127.0.0.1:0").unwrap();
            c.shutdown().unwrap();
            assert!(!c.is_running())
        }
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(c
            .spawn(Box::leak(
                occupied.local_addr().unwrap().to_string().into_boxed_str()
            ))
            .is_err());
    }
    #[tokio::test]
    async fn pipelined_and_oversize() {
        let mut data = &b"CONNECT a.org:443 HTTP/1.1\r\n\r\n\x16\xff\x00"[..];
        assert_eq!(read_http_headers(&mut data).await.unwrap().1, [22, 255, 0]);
        assert!(read_http_headers(&mut &[1; 8193][..]).await.is_none());
    }

    async fn pair() -> (TokioTcpStream, TokioTcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (a, b) = tokio::join!(
            TokioTcpStream::connect(listener.local_addr().unwrap()),
            listener.accept()
        );
        (a.unwrap(), b.unwrap().0)
    }
    #[tokio::test]
    async fn relay_half_close_and_idle() {
        let (mut a, b) = pair().await;
        let (c, mut d) = pair().await;
        let exchange = async {
            a.write_all(b"123456789").await.unwrap();
            a.shutdown().await.unwrap();
            let mut buf = vec![];
            d.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"\x16123456789");
            d.write_all(b"response").await.unwrap();
            d.shutdown().await.unwrap();
            buf.clear();
            a.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"response");
        };
        let (r, _) = tokio::join!(tunnel(b, c, vec![22], Duration::from_secs(2)), exchange);
        r.unwrap();
        let (_a, b) = pair().await;
        let (c, _d) = pair().await;
        assert_eq!(
            tunnel(b, c, vec![], Duration::from_millis(20))
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::TimedOut
        );
    }

    #[tokio::test]
    #[ignore = "30 second loopback load test for release qualification"]
    async fn sustained_tunnels() {
        let mut tasks = tokio::task::JoinSet::new();
        for id in 0..32u8 {
            tasks.spawn(async move {
                let (mut client, a) = pair().await;
                let (b, mut upstream) = pair().await;
                let exchange = async {
                    let mut received = [0u8; 4096];
                    for n in 0..300u16 {
                        let mut payload = [id; 4096];
                        payload[..2].copy_from_slice(&n.to_be_bytes());
                        client.write_all(&payload).await.unwrap();
                        upstream.read_exact(&mut received).await.unwrap();
                        assert_eq!(received, payload);
                        upstream.write_all(&received).await.unwrap();
                        client.read_exact(&mut received).await.unwrap();
                        assert_eq!(received, payload);
                        sleep(Duration::from_millis(100)).await;
                    }
                    client.shutdown().await.unwrap();
                    upstream.shutdown().await.unwrap();
                };
                let (result, _) =
                    tokio::join!(tunnel(a, b, vec![], Duration::from_secs(5)), exchange);
                result.unwrap();
            });
        }
        timeout(Duration::from_secs(75), async {
            while let Some(task) = tasks.join_next().await {
                task.unwrap()
            }
        })
        .await
        .unwrap();
    }
}
