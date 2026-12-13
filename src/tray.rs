use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::OnceLock;

use crate::rules::{PresetKind, PRESETS};
use crate::{
    cmd_startup, is_startup_enabled, notify_wininet_proxy_change, ui, ProxyController,
    LISTEN_ADDR, PAC_URL,
};

const WM_NULL: u32 = 0x0000;
const WM_DESTROY: u32 = 0x0002;
const WM_COMMAND: u32 = 0x0111;
const WM_USER: u32 = 0x0400;
const WM_TRAYICON: u32 = WM_USER + 1;
pub const WM_RELOAD_RULES: u32 = WM_USER + 2;
pub const WM_OPEN_SETTINGS: u32 = WM_USER + 3;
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
    fn GetMessageW(lp_msg: *mut MSG, h_wnd: isize, w_msg_filter_min: u32, w_msg_filter_max: u32) -> i32;
    fn TranslateMessage(lp_msg: *const MSG) -> i32;
    fn DispatchMessageW(lp_msg: *const MSG) -> isize;
    fn PostQuitMessage(n_exit_code: i32);
    fn PostMessageW(h_wnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
    fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> isize;
    fn IsDialogMessageW(h_dlg: isize, lp_msg: *const MSG) -> i32;
    fn LoadIconW(h_instance: isize, lp_icon_name: *const u16) -> isize;
    fn CreatePopupMenu() -> isize;
    fn AppendMenuW(h_menu: isize, u_flags: u32, u_id_new_item: usize, lp_new_item: *const u16) -> i32;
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
    fn ShellExecuteW(
        hwnd: isize,
        lp_operation: *const u16,
        lp_file: *const u16,
        lp_parameters: *const u16,
        lp_directory: *const u16,
        n_show_cmd: i32,
    ) -> isize;
}

static CONTROLLER: OnceLock<ProxyController> = OnceLock::new();

pub(crate) fn trim_working_set() {
    unsafe {
        SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
    }
}

pub fn notify_tray_window(msg: u32) -> bool {
    let class_name = to_wide("SteamSNIProxyTrayWindow");
    unsafe {
        let hwnd = FindWindowW(class_name.as_ptr(), null());
        if hwnd != 0 {
            PostMessageW(hwnd, msg, 0, 0);
            return true;
        }
    }
    false
}

fn on_rules_changed() {
    if let Some(ctrl) = CONTROLLER.get() {
        if ctrl.is_running() {
            notify_wininet_proxy_change();
        }
    }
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
        let stop_flags = MF_STRING | if running { 0 } else { MF_GRAYED };
        let startup_flags = MF_STRING | if startup { MF_CHECKED } else { 0 };

        let lbl_start = to_wide("Start");
        let lbl_stop = to_wide("Stop");
        let lbl_restart = to_wide("Restart");
        let lbl_manage = to_wide("Manage Apps && Websites...");
        let lbl_quick = to_wide("Quick Toggle");
        let lbl_status = to_wide("Status...");
        let lbl_startup = to_wide("Launch at Startup");
        let lbl_set_dns = to_wide("Apply Google DNS (Admin)...");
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
            AppendMenuW(hmenu, MF_STRING | MF_POPUP, hsub as usize, lbl_quick.as_ptr());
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
    let pac_active = crate::is_pac_enabled();
    let startup = is_startup_enabled();
    let (active, total) = ctrl.stats();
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
        "Proxy ({LISTEN_ADDR}): {}\nWindows PAC ({PAC_URL}): {}\nLaunch at Startup: {}\nEnabled Presets: {}\nCustom Domains: {}\nActive Tunnels: {active}\nTotal Connections: {total}",
        if running { "RUNNING" } else { "STOPPED" },
        if pac_active { "ENABLED" } else { "DISABLED" },
        if startup { "ENABLED" } else { "DISABLED" },
        preset_summary,
        snap.config.custom_domains.len(),
    );

    let title_w = to_wide("Steam SNI Proxy Status");
    let body_w = to_wide(&body);
    unsafe {
        MessageBoxW(hwnd, body_w.as_ptr(), title_w.as_ptr(), MB_OK | MB_ICONINFORMATION);
    }
    trim_working_set();
}

unsafe extern "system" fn wnd_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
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
        WM_RELOAD_RULES => {
            if let Some(ctrl) = CONTROLLER.get() {
                ctrl.reload_rules();
                if ctrl.is_running() {
                    notify_wininet_proxy_change();
                }
                ui::refresh_settings_window();
            }
            0
        }
        WM_OPEN_SETTINGS => {
            if let Some(ctrl) = CONTROLLER.get() {
                ui::open_settings_window(ctrl.rules().clone(), on_rules_changed);
            }
            0
        }
        WM_COMMAND => {
            let cmd = w_param & 0xFFFF;
            if let Some(ctrl) = CONTROLLER.get() {
                if cmd >= ID_QUICK_PRESET_BASE && cmd < ID_QUICK_PRESET_BASE + PRESETS.len() {
                    let preset = &PRESETS[cmd - ID_QUICK_PRESET_BASE];
                    if ctrl.rules().toggle_preset(preset.id).is_ok() {
                        on_rules_changed();
                        ui::refresh_settings_window();
                    }
                    return 0;
                }
                match cmd {
                    ID_START => {
                        if let Err(e) = ctrl.start() {
                            let title_w = to_wide("Steam SNI Proxy Error");
                            let msg_w = to_wide(&format!("Failed to start proxy: {e}"));
                            MessageBoxW(hwnd, msg_w.as_ptr(), title_w.as_ptr(), MB_OK | MB_ICONERROR);
                        }
                        update_tray_tip(hwnd, ctrl);
                    }
                    ID_STOP => {
                        ctrl.stop();
                        update_tray_tip(hwnd, ctrl);
                    }
                    ID_RESTART => {
                        if let Err(e) = ctrl.restart() {
                            let title_w = to_wide("Steam SNI Proxy Error");
                            let msg_w = to_wide(&format!("Failed to restart proxy: {e}"));
                            MessageBoxW(hwnd, msg_w.as_ptr(), title_w.as_ptr(), MB_OK | MB_ICONERROR);
                        }
                        update_tray_tip(hwnd, ctrl);
                    }
                    ID_MANAGE => {
                        ui::open_settings_window(ctrl.rules().clone(), on_rules_changed);
                    }
                    ID_STATUS => {
                        show_status_dialog(hwnd, ctrl);
                    }
                    ID_STARTUP => {
                        cmd_startup(!is_startup_enabled());
                    }
                    ID_SET_DNS => {
                        if let Ok(exe) = std::env::current_exe() {
                            let verb = to_wide("runas");
                            let file = to_wide(&exe.display().to_string());
                            let params = to_wide("set-google-dns");
                            ShellExecuteW(
                                hwnd,
                                verb.as_ptr(),
                                file.as_ptr(),
                                params.as_ptr(),
                                null(),
                                0,
                            );
                        }
                    }
                    ID_EXIT => {
                        let settings_hwnd = ui::current_settings_hwnd();
                        if settings_hwnd != 0 {
                            DestroyWindow(settings_hwnd);
                        }
                        ctrl.stop();
                        let nid = make_nid(hwnd, "");
                        Shell_NotifyIconW(NIM_DELETE, &nid);
                        DestroyWindow(hwnd);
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
    let mutex_name = to_wide("Local\\SteamSNIProxyTrayMutex");
    let mutex = unsafe { CreateMutexW(null_mut(), 0, mutex_name.as_ptr()) };
    if mutex == 0 {
        return Err("CreateMutexW failed".into());
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(mutex) };
        return Ok(());
    }

    let ctrl = ProxyController::new();
    let _ = ctrl.start();
    let _ = CONTROLLER.set(ctrl);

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
            CloseHandle(mutex);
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
            CloseHandle(mutex);
            return Err("CreateWindowExW failed".into());
        }

        if let Some(ctrl_ref) = CONTROLLER.get() {
            let tip = if ctrl_ref.is_running() {
                "Steam SNI Proxy - Running (127.0.0.1:18888)"
            } else {
                "Steam SNI Proxy - Stopped"
            };
            let nid = make_nid(hwnd, tip);
            Shell_NotifyIconW(NIM_ADD, &nid);
        }
        trim_working_set();

        let mut msg = MSG {
            hwnd: 0,
            message: 0,
            w_param: 0,
            l_param: 0,
            time: 0,
            pt: POINT { x: 0, y: 0 },
        };
        while GetMessageW(&mut msg, 0, 0, 0) > 0 {
            let settings_hwnd = ui::current_settings_hwnd();
            if settings_hwnd != 0 && IsDialogMessageW(settings_hwnd, &msg) != 0 {
                continue;
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        CloseHandle(mutex);
    }

    Ok(())
}
