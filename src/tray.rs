#![allow(clippy::upper_case_acronyms)]
use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

use crate::rules::{PresetKind, PRESETS};
use crate::{cmd_startup, is_startup_enabled, pac, ui, ProxyController, LISTEN_ADDR, PAC_URL};

const WM_NULL: u32 = 0x0000;
const WM_DESTROY: u32 = 0x0002;
const WM_COMMAND: u32 = 0x0111;
const WM_USER: u32 = 0x0400;
const WM_TRAYICON: u32 = WM_USER + 1;
const IPC: u32 = 0x8000 + 42;
pub const START: usize = 1;
pub const STOP: usize = 2;
pub const RESTART: usize = 3;
pub const EXIT: usize = 4;
pub const OPEN: usize = 5;
pub const RELOAD: usize = 6;
const ACK: isize = 0x53535032;
static TASKBAR: OnceLock<u32> = OnceLock::new();
const WM_LBUTTONDBLCLK: u32 = 0x0203;
const WM_RBUTTONUP: u32 = 0x0205;

const NIM_ADD: u32 = 0x0000_0000;
const NIM_MODIFY: u32 = 0x0000_0001;
const NIM_DELETE: u32 = 0x0000_0002;

const NIF_MESSAGE: u32 = 0x0000_0001;
const NIF_ICON: u32 = 0x0000_0002;
const NIF_TIP: u32 = 0x0000_0004;

const MF_STRING: u32 = 0x0000_0000;
const MF_GRAYED: u32 = 0x0000_0001;
const MF_CHECKED: u32 = 0x0000_0008;
const MF_POPUP: u32 = 0x0000_0010;
const MF_SEPARATOR: u32 = 0x0000_0800;

const TPM_LEFTALIGN: u32 = 0x0000;
const TPM_BOTTOMALIGN: u32 = 0x0020;
const TPM_RIGHTBUTTON: u32 = 0x0002;

const MB_OK: u32 = 0x0000_0000;
const MB_ICONINFORMATION: u32 = 0x0000_0040;
const MB_ICONERROR: u32 = 0x0000_0010;

const IDI_SHIELD: usize = 32518;
const ERROR_ALREADY_EXISTS: u32 = 183;

const ID_START: usize = 1001;
const ID_STOP: usize = 1002;
const ID_RESTART: usize = 1003;
const ID_STATUS: usize = 1004;
const ID_STARTUP: usize = 1005;
const ID_SET_DNS: usize = 1006;
const ID_EXIT: usize = 1007;
const ID_MANAGE: usize = 1008;
const ID_QUICK_PRESET_BASE: usize = 1100;

#[repr(C)]
struct POINT {
    x: i32,
    y: i32,
}

#[repr(C)]
struct MSG {
    hwnd: isize,
    message: u32,
    w_param: usize,
    l_param: isize,
    time: u32,
    pt: POINT,
}

#[repr(C)]
struct WNDCLASSEXW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: Option<unsafe extern "system" fn(isize, u32, usize, isize) -> isize>,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: isize,
    h_icon: isize,
    h_cursor: isize,
    hbr_background: isize,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: isize,
}

#[repr(C)]
struct NOTIFYICONDATAW {
    cb_size: u32,
    h_wnd: isize,
    u_id: u32,
    u_flags: u32,
    u_callback_message: u32,
    h_icon: isize,
    sz_tip: [u16; 128],
    dw_state: u32,
    dw_state_mask: u32,
    sz_info: [u16; 256],
    u_timeout_or_version: u32,
    sz_info_title: [u16; 64],
    dw_info_flags: u32,
    guid_item: [u8; 16],
    h_balloon_icon: isize,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> isize;
    fn GetCurrentProcess() -> isize;
    fn SetProcessWorkingSetSize(
        h_process: isize,
        dw_minimum_working_set_size: usize,
        dw_maximum_working_set_size: usize,
    ) -> i32;
    fn CreateMutexW(
        lp_mutex_attributes: *mut c_void,
        b_initial_owner: i32,
        lp_name: *const u16,
    ) -> isize;
    fn GetLastError() -> u32;
    fn CloseHandle(h_object: isize) -> i32;
}

#[link(name = "user32")]
extern "system" {
    fn RegisterClassExW(lpwcx: *const WNDCLASSEXW) -> u16;
    fn CreateWindowExW(
        dw_ex_style: u32,
        lp_class_name: *const u16,
        lp_window_name: *const u16,
        dw_style: u32,
        x: i32,
        y: i32,
        n_width: i32,
        n_height: i32,
        h_wnd_parent: isize,
        h_menu: isize,
        h_instance: isize,
        lp_param: *mut c_void,
    ) -> isize;
    fn DestroyWindow(h_wnd: isize) -> i32;
    fn DefWindowProcW(h_wnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
    fn GetMessageW(
        lp_msg: *mut MSG,
        h_wnd: isize,
        w_msg_filter_min: u32,
        w_msg_filter_max: u32,
    ) -> i32;
    fn TranslateMessage(lp_msg: *const MSG) -> i32;
    fn DispatchMessageW(lp_msg: *const MSG) -> isize;
    fn PostQuitMessage(n_exit_code: i32);
    fn PostMessageW(h_wnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
    fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> isize;
    fn IsDialogMessageW(h_dlg: isize, lp_msg: *const MSG) -> i32;
    fn LoadIconW(h_instance: isize, lp_icon_name: *const u16) -> isize;
    fn CreatePopupMenu() -> isize;
    fn AppendMenuW(
        h_menu: isize,
        u_flags: u32,
        u_id_new_item: usize,
        lp_new_item: *const u16,
    ) -> i32;
    fn TrackPopupMenu(
        h_menu: isize,
        u_flags: u32,
        x: i32,
        y: i32,
        n_reserved: i32,
        h_wnd: isize,
        prc_rect: *const c_void,
    ) -> i32;
    fn DestroyMenu(h_menu: isize) -> i32;
    fn GetCursorPos(lp_point: *mut POINT) -> i32;
    fn SetForegroundWindow(h_wnd: isize) -> i32;
    fn MessageBoxW(h_wnd: isize, lp_text: *const u16, lp_caption: *const u16, u_type: u32) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    fn Shell_NotifyIconW(dw_message: u32, lp_data: *const NOTIFYICONDATAW) -> i32;
}

// Synchronous shell and WinINet calls may dispatch nested window messages.
thread_local! {static BUSY:std::cell::Cell<bool>=const{std::cell::Cell::new(false)};}
static CONTROLLER: OnceLock<ProxyController> = OnceLock::new();

pub(crate) fn trim_working_set() {
    unsafe {
        SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
    }
}

fn window() -> isize {
    unsafe { FindWindowW(to_wide("SteamSNIProxyTrayWindow").as_ptr(), null()) }
}
pub fn present() -> bool {
    window() != 0
}
pub fn request(cmd: usize) -> Result<(), String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageTimeoutW, SMTO_ABORTIFHUNG, SMTO_BLOCK,
    };
    let hwnd = window();
    if hwnd == 0 {
        return Err("Tray not found".into());
    }
    let mut result = 0;
    if unsafe {
        SendMessageTimeoutW(
            hwnd as _,
            IPC,
            cmd,
            0,
            SMTO_ABORTIFHUNG | SMTO_BLOCK,
            10000,
            &mut result,
        )
    } == 0
        || result != ACK as usize
    {
        return Err("Tray command failed or timed out. Check status and Windows proxy settings. Retry recover if cleanup is pending.".into());
    }
    Ok(())
}
pub struct Instance(isize);
pub fn foreground_instance() -> Result<Instance, String> {
    let guard = acquire()?.ok_or("Tray or foreground instance already active")?;
    if pac::restore()? {
        return Err("External proxy edit preserved".into());
    }
    Ok(guard)
}
impl Drop for Instance {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
fn acquire() -> Result<Option<Instance>, String> {
    let name = to_wide("Local\\SteamSNIProxyTrayMutex");
    let mutex = unsafe { CreateMutexW(null_mut(), 0, name.as_ptr()) };
    if mutex == 0 {
        return Err("CreateMutexW failed".into());
    }
    let instance = Instance(mutex);
    Ok(if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        None
    } else {
        Some(instance)
    })
}
pub fn recover_idle() -> Result<(), String> {
    let _instance = acquire()?.ok_or("tray busy")?;
    pac::restore().map(|_| ())
}
pub fn error(hwnd: isize, e: &str) {
    unsafe {
        MessageBoxW(
            hwnd,
            to_wide(e).as_ptr(),
            to_wide("Steam SNI Proxy").as_ptr(),
            MB_ICONERROR,
        );
    }
}
fn refresh() -> Result<(), String> {
    if CONTROLLER.get().is_some_and(ProxyController::is_running) {
        pac::install(true)?
    }
    Ok(())
}
fn on_rules_changed() {
    if let Err(e) = refresh() {
        error(ui::current_settings_hwnd(), &e)
    }
}
fn dispatch(hwnd: isize, c: &ProxyController, cmd: usize) -> Result<(), String> {
    if BUSY.replace(true) {
        return Err("Tray busy".into());
    }
    let result = dispatch_inner(hwnd, c, cmd);
    BUSY.set(false);
    result
}
fn dispatch_inner(hwnd: isize, c: &ProxyController, cmd: usize) -> Result<(), String> {
    match cmd {
        START => c.start()?,
        STOP | EXIT => {
            c.stop()?;
            if cmd == EXIT {
                unsafe { PostQuitMessage(0) }
            }
        }
        RESTART => c.restart()?,
        OPEN => {
            ui::open_settings_window(c.rules().clone(), on_rules_changed);
            if ui::current_settings_hwnd() == 0 {
                return Err("Settings creation failed".into());
            }
        }
        RELOAD => {
            c.rules().reload()?;
            ui::refresh_settings_window();
            refresh()?
        }
        _ => return Err("Invalid command".into()),
    }
    update_tray_tip(hwnd, c);
    Ok(())
}
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn fill_tip(buf: &mut [u16; 128], text: &str) {
    buf.fill(0);
    for (dst, src) in buf.iter_mut().take(127).zip(text.encode_utf16()) {
        *dst = src;
    }
}

fn make_nid(hwnd: isize, tip: &str) -> NOTIFYICONDATAW {
    let icon = unsafe { LoadIconW(0, IDI_SHIELD as *const u16) };
    let mut sz_tip = [0u16; 128];
    fill_tip(&mut sz_tip, tip);
    NOTIFYICONDATAW {
        cb_size: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        h_wnd: hwnd,
        u_id: 1,
        u_flags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        u_callback_message: WM_TRAYICON,
        h_icon: icon,
        sz_tip,
        dw_state: 0,
        dw_state_mask: 0,
        sz_info: [0; 256],
        u_timeout_or_version: 0,
        sz_info_title: [0; 64],
        dw_info_flags: 0,
        guid_item: [0; 16],
        h_balloon_icon: 0,
    }
}

fn update_tray_tip(hwnd: isize, ctrl: &ProxyController) {
    let tip = if ctrl.is_running() {
        "Steam SNI Proxy - Running (127.0.0.1:18888)"
    } else {
        "Steam SNI Proxy - Stopped"
    };
    let nid = make_nid(hwnd, tip);
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &nid);
    }
}

fn show_context_menu(hwnd: isize, ctrl: &ProxyController) {
    let running = ctrl.is_running();
    let startup = is_startup_enabled();
    let snap = ctrl.rules().snapshot();

    unsafe {
        let hmenu = CreatePopupMenu();
        if hmenu == 0 {
            return;
        }

        let start_flags = MF_STRING | if running { MF_GRAYED } else { 0 };
        let stop_flags = MF_STRING;
        let startup_flags = MF_STRING | if startup { MF_CHECKED } else { 0 };

        let lbl_start = to_wide("Start");
        let lbl_stop = to_wide(if running {
            "Stop"
        } else {
            "Recover proxy settings"
        });
        let lbl_restart = to_wide("Restart");
        let lbl_manage = to_wide("Manage Apps && Websites...");
        let lbl_quick = to_wide("Quick Toggle");
        let lbl_status = to_wide("Status...");
        let lbl_startup = to_wide("Launch at Startup");
        let lbl_set_dns = to_wide("Google DNS instructions...");
        let lbl_exit = to_wide("Exit");

        AppendMenuW(hmenu, start_flags, ID_START, lbl_start.as_ptr());
        AppendMenuW(hmenu, stop_flags, ID_STOP, lbl_stop.as_ptr());
        AppendMenuW(hmenu, MF_STRING, ID_RESTART, lbl_restart.as_ptr());
        AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
        AppendMenuW(hmenu, MF_STRING, ID_MANAGE, lbl_manage.as_ptr());

        let hsub = CreatePopupMenu();
        if hsub != 0 {
            for (idx, preset) in PRESETS
                .iter()
                .enumerate()
                .filter(|(_, p)| p.kind == PresetKind::App)
            {
                let flags = MF_STRING
                    | if snap.config.is_preset_enabled(preset.id) {
                        MF_CHECKED
                    } else {
                        0
                    };
                let lbl = to_wide(preset.label);
                AppendMenuW(hsub, flags, ID_QUICK_PRESET_BASE + idx, lbl.as_ptr());
            }
            AppendMenuW(hsub, MF_SEPARATOR, 0, null());
            for (idx, preset) in PRESETS
                .iter()
                .enumerate()
                .filter(|(_, p)| p.kind == PresetKind::Web)
            {
                let flags = MF_STRING
                    | if snap.config.is_preset_enabled(preset.id) {
                        MF_CHECKED
                    } else {
                        0
                    };
                let lbl = to_wide(preset.label);
                AppendMenuW(hsub, flags, ID_QUICK_PRESET_BASE + idx, lbl.as_ptr());
            }
            AppendMenuW(
                hmenu,
                MF_STRING | MF_POPUP,
                hsub as usize,
                lbl_quick.as_ptr(),
            );
        }

        AppendMenuW(hmenu, MF_STRING, ID_STATUS, lbl_status.as_ptr());
        AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
        AppendMenuW(hmenu, startup_flags, ID_STARTUP, lbl_startup.as_ptr());
        AppendMenuW(hmenu, MF_STRING, ID_SET_DNS, lbl_set_dns.as_ptr());
        AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
        AppendMenuW(hmenu, MF_STRING, ID_EXIT, lbl_exit.as_ptr());

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        TrackPopupMenu(
            hmenu,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        );
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(hmenu);
    }
    trim_working_set();
}

fn show_status_dialog(hwnd: isize, ctrl: &ProxyController) {
    let running = ctrl.is_running();
    let pac_active = pac::owned().unwrap_or(false);
    let startup = is_startup_enabled();
    let active = crate::ACTIVE.load(std::sync::atomic::Ordering::Relaxed);
    let total = crate::SUCCESS.load(std::sync::atomic::Ordering::Relaxed);
    let failed = crate::FAIL.load(std::sync::atomic::Ordering::Relaxed);
    let errors = crate::ERRORS.lock().unwrap().clone();
    let snap = ctrl.rules().snapshot();

    let mut active_labels: Vec<&str> = PRESETS
        .iter()
        .filter(|p| snap.config.is_preset_enabled(p.id))
        .map(|p| p.label)
        .collect();
    let preset_summary = if active_labels.is_empty() {
        "None".to_string()
    } else {
        active_labels.sort_unstable();
        active_labels.join(", ")
    };

    let body = format!(
        "Proxy ({LISTEN_ADDR}): {}\nWindows PAC ({PAC_URL}): {}\nLaunch at Startup: {}\nEnabled Presets: {}\nCustom Domains: {}\nActive Tunnels: {active}\nEstablished: {total}   Failed: {failed}\nGoogle DNS A/AAAA (UDP/TCP)\nRecent errors: {errors:?}\n{}\nv{} {}",
        if running { "RUNNING" } else { "STOPPED" },
        if pac_active { "ENABLED" } else { "DISABLED" },
        if startup { "ENABLED" } else { "DISABLED" },
        preset_summary,
        snap.config.custom_domains.len(),crate::rules::config_path().display(),env!("CARGO_PKG_VERSION"),env!("BUILD_SHA"),
    );

    let title_w = to_wide("Steam SNI Proxy Status");
    let body_w = to_wide(&body);
    unsafe {
        MessageBoxW(
            hwnd,
            body_w.as_ptr(),
            title_w.as_ptr(),
            MB_OK | MB_ICONINFORMATION,
        );
    }
    trim_working_set();
}

unsafe extern "system" fn wnd_proc(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize {
    match msg {
        WM_TRAYICON => {
            let event = (l_param as u32) & 0xFFFF;
            if event == WM_RBUTTONUP {
                if let Some(ctrl) = CONTROLLER.get() {
                    show_context_menu(hwnd, ctrl);
                }
            } else if event == WM_LBUTTONDBLCLK {
                if let Some(ctrl) = CONTROLLER.get() {
                    show_status_dialog(hwnd, ctrl);
                }
            }
            0
        }

        IPC => {
            if let Some(ctrl) = CONTROLLER.get() {
                if dispatch(hwnd, ctrl, w_param).is_ok() {
                    return ACK;
                }
                crate::log_error("tray command failed");
                update_tray_tip(hwnd, ctrl)
            }
            0
        }
        m if TASKBAR.get() == Some(&m) => {
            if let Some(ctrl) = CONTROLLER.get() {
                if Shell_NotifyIconW(NIM_ADD, &make_nid(hwnd, "Steam SNI Proxy")) == 0 {
                    crate::log_error("tray icon recovery failed")
                }
                update_tray_tip(hwnd, ctrl)
            }
            0
        }
        WM_COMMAND => {
            let cmd = w_param & 0xFFFF;
            if let Some(ctrl) = CONTROLLER.get() {
                if cmd >= ID_QUICK_PRESET_BASE && cmd < ID_QUICK_PRESET_BASE + PRESETS.len() {
                    let preset = &PRESETS[cmd - ID_QUICK_PRESET_BASE];
                    if let Err(e) = ctrl.rules().toggle_preset(preset.id) {
                        error(hwnd, &e)
                    } else {
                        on_rules_changed();
                        ui::refresh_settings_window();
                    }
                    return 0;
                }
                match cmd {
                    ID_START | ID_STOP | ID_RESTART | ID_MANAGE | ID_EXIT => {
                        let action = match cmd {
                            ID_START => START,
                            ID_STOP => STOP,
                            ID_RESTART => RESTART,
                            ID_MANAGE => OPEN,
                            _ => EXIT,
                        };
                        if let Err(e) = dispatch(hwnd, ctrl, action) {
                            update_tray_tip(hwnd, ctrl);
                            error(hwnd, &e)
                        }
                    }
                    ID_STATUS => {
                        show_status_dialog(hwnd, ctrl);
                    }
                    ID_STARTUP => {
                        if let Err(e) = cmd_startup(!is_startup_enabled()) {
                            error(hwnd, &e)
                        }
                    }

                    ID_SET_DNS => {
                        let msg=to_wide("Optional system change. The proxy already uses Google DNS.\n\nIn an Administrator terminal, use Get-NetAdapter to find the interface index, then run\nsteam-sni-proxy.exe set-google-dns <index>\n\nOnly automatic IPv4 DNS on DHCP adapters is eligible. To undo, run\nsteam-sni-proxy.exe restore-dns <index>.");
                        MessageBoxW(
                            hwnd,
                            msg.as_ptr(),
                            to_wide("Google DNS").as_ptr(),
                            MB_ICONINFORMATION,
                        );
                    }
                    _ => {}
                }
            }
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, w_param, l_param),
    }
}

pub fn run_tray() -> Result<(), Box<dyn std::error::Error>> {
    let Some(_instance) = acquire()? else {
        for _ in 0..100 {
            if present() {
                return Ok(request(START)?);
            }
            std::thread::sleep(std::time::Duration::from_millis(50))
        }
        return Err("existing tray unresponsive".into());
    };
    if pac::restore()? {
        return Err(
            "Recovered after external proxy changes; review settings before starting".into(),
        );
    }
    let ctrl = ProxyController::new()?;
    let class_name = to_wide("SteamSNIProxyTrayWindow");
    let window_name = to_wide("Steam SNI Proxy");

    unsafe {
        let h_instance = GetModuleHandleW(null());
        let wc = WNDCLASSEXW {
            cb_size: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfn_wnd_proc: Some(wnd_proc),
            cb_cls_extra: 0,
            cb_wnd_extra: 0,
            h_instance,
            h_icon: 0,
            h_cursor: 0,
            hbr_background: 0,
            lpsz_menu_name: null(),
            lpsz_class_name: class_name.as_ptr(),
            h_icon_sm: 0,
        };
        if RegisterClassExW(&wc) == 0 {
            return Err("RegisterClassExW failed".into());
        }

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            window_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            h_instance,
            null_mut(),
        );
        if hwnd == 0 {
            return Err("CreateWindowExW failed".into());
        }

        let taskbar = windows_sys::Win32::UI::WindowsAndMessaging::RegisterWindowMessageW(
            to_wide("TaskbarCreated").as_ptr(),
        );
        if taskbar == 0 || Shell_NotifyIconW(NIM_ADD, &make_nid(hwnd, "Steam SNI Proxy")) == 0 {
            DestroyWindow(hwnd);
            return Err("Tray initialization failed".into());
        }
        let _ = TASKBAR.set(taskbar);
        if let Err(e) = ctrl.start() {
            Shell_NotifyIconW(NIM_DELETE, &make_nid(hwnd, ""));
            DestroyWindow(hwnd);
            return Err(e.into());
        }
        let ctrl = CONTROLLER.get_or_init(|| ctrl);
        update_tray_tip(hwnd, ctrl);
        trim_working_set();

        let mut msg = MSG {
            hwnd: 0,
            message: 0,
            w_param: 0,
            l_param: 0,
            time: 0,
            pt: POINT { x: 0, y: 0 },
        };
        let result = loop {
            let code = GetMessageW(&mut msg, 0, 0, 0);
            if code <= 0 {
                break code;
            }
            let settings_hwnd = ui::current_settings_hwnd();
            if settings_hwnd != 0 && IsDialogMessageW(settings_hwnd, &msg) != 0 {
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        };
        BUSY.set(true);
        let stopped = ctrl.stop();
        let settings = ui::current_settings_hwnd();
        if settings != 0 {
            DestroyWindow(settings);
        }
        Shell_NotifyIconW(NIM_DELETE, &make_nid(hwnd, ""));
        DestroyWindow(hwnd);
        stopped?;
        if result < 0 {
            return Err("GetMessageW failed".into());
        }
    }
    Ok(())
}
