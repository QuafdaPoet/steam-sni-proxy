use std::cell::RefCell;
use std::ffi::c_void;
use std::ptr::{null, null_mut};

use crate::rules::{PresetKind, RulesStore, PRESETS};

const WS_OVERLAPPED: u32 = 0x0000_0000;
const WS_CAPTION: u32 = 0x00C0_0000;
const WS_SYSMENU: u32 = 0x0008_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_TABSTOP: u32 = 0x0001_0000;
const WS_BORDER: u32 = 0x0080_0000;
const WS_VSCROLL: u32 = 0x0020_0000;

const BS_PUSHBUTTON: u32 = 0x0000_0000;
const BS_DEFPUSHBUTTON: u32 = 0x0000_0001;
const BS_AUTOCHECKBOX: u32 = 0x0000_0003;
const BS_GROUPBOX: u32 = 0x0000_0007;

const ES_AUTOHSCROLL: u32 = 0x0080;

const LBS_NOTIFY: u32 = 0x0001;
const LBS_NOINTEGRALHEIGHT: u32 = 0x0100;

const WM_DESTROY: u32 = 0x0002;
const WM_CLOSE: u32 = 0x0010;
const WM_SETFONT: u32 = 0x0030;
const WM_COMMAND: u32 = 0x0111;

const BM_GETCHECK: u32 = 0x00F0;
const BM_SETCHECK: u32 = 0x00F1;
const BST_UNCHECKED: isize = 0;
const BST_CHECKED: isize = 1;

const LB_ADDSTRING: u32 = 0x0180;
const LB_RESETCONTENT: u32 = 0x0184;
const LB_SETCURSEL: u32 = 0x0186;
const LB_GETCURSEL: u32 = 0x0188;
const LB_GETTEXT: u32 = 0x0189;
const LB_GETTEXTLEN: u32 = 0x018A;
const LBN_DBLCLK: usize = 2;

const BN_CLICKED: usize = 0;
const SW_SHOW: i32 = 5;
const SPI_GETWORKAREA: u32 = 0x0030;
const LOGPIXELSY: i32 = 90;
const COLOR_BTNFACE_PLUS_1: isize = 16;

const IDOK: usize = 1;
const IDCANCEL: usize = 2;
const ID_PRESET_BASE: usize = 2000;
const ID_EDIT_DOMAIN: usize = 2100;
const ID_LIST_DOMAINS: usize = 2101;
const ID_BTN_REMOVE: usize = 2102;
const ID_BTN_CLOSE: usize = 2103;
const ID_FEEDBACK_LABEL: usize = 2104;
const ID_STATUS_LABEL: usize = 2105;

#[repr(C)]
struct RECT {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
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

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(lp_module_name: *const u16) -> isize;
}

#[link(name = "gdi32")]
extern "system" {
    fn CreateFontW(
        c_height: i32,
        c_width: i32,
        c_escapement: i32,
        c_orientation: i32,
        c_weight: i32,
        b_italic: u32,
        b_underline: u32,
        b_strike_out: u32,
        i_char_set: u32,
        i_out_precision: u32,
        i_clip_precision: u32,
        i_quality: u32,
        i_pitch_and_family: u32,
        psz_face_name: *const u16,
    ) -> isize;
    fn GetDeviceCaps(hdc: isize, index: i32) -> i32;
    fn DeleteObject(ho: isize) -> i32;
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
    fn SendMessageW(h_wnd: isize, msg: u32, w_param: usize, l_param: isize) -> isize;
    fn SetForegroundWindow(h_wnd: isize) -> i32;
    fn ShowWindow(h_wnd: isize, n_cmd_show: i32) -> i32;
    fn SetFocus(h_wnd: isize) -> isize;
    fn GetWindowTextLengthW(h_wnd: isize) -> i32;
    fn GetWindowTextW(h_wnd: isize, lp_string: *mut u16, n_max_count: i32) -> i32;
    fn SetWindowTextW(h_wnd: isize, lp_string: *const u16) -> i32;
    fn AdjustWindowRectEx(
        lp_rect: *mut RECT,
        dw_style: u32,
        b_menu: i32,
        dw_ex_style: u32,
    ) -> i32;
    fn SystemParametersInfoW(
        ui_action: u32,
        ui_param: u32,
        pv_param: *mut c_void,
        f_win_ini: u32,
    ) -> i32;
    fn LoadCursorW(h_instance: isize, lp_cursor_name: *const u16) -> isize;
    fn GetDC(h_wnd: isize) -> isize;
    fn ReleaseDC(h_wnd: isize, h_dc: isize) -> i32;
}

struct SettingsUiState {
    hwnd: isize,
    hfont: isize,
    edit_hwnd: isize,
    list_hwnd: isize,
    feedback_hwnd: isize,
    status_hwnd: isize,
    preset_hwnds: Vec<isize>,
    rules: RulesStore,
    on_change: fn(),
}

thread_local! {
    static SETTINGS_UI: RefCell<Option<SettingsUiState>> = const { RefCell::new(None) };
    static CLASS_REGISTERED: RefCell<bool> = const { RefCell::new(false) };
}

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn current_settings_hwnd() -> isize {
    SETTINGS_UI.with(|cell| cell.borrow().as_ref().map(|s| s.hwnd).unwrap_or(0))
}

pub fn refresh_settings_window() {
    SETTINGS_UI.with(|cell| {
        let borrow = cell.borrow();
        let Some(state) = borrow.as_ref() else {
            return;
        };
        sync_controls_from_rules(state);
    });
}

fn sync_controls_from_rules(state: &SettingsUiState) {
    let snap = state.rules.snapshot();
    for (idx, preset) in PRESETS.iter().enumerate() {
        if let Some(&cb_hwnd) = state.preset_hwnds.get(idx) {
            let checked = if snap.config.is_preset_enabled(preset.id) {
                BST_CHECKED
            } else {
                BST_UNCHECKED
            };
            unsafe {
                SendMessageW(cb_hwnd, BM_SETCHECK, checked as usize, 0);
            }
        }
    }

    unsafe {
        SendMessageW(state.list_hwnd, LB_RESETCONTENT, 0, 0);
        for dom in &snap.config.custom_domains {
            let dom_w = to_wide(dom);
            SendMessageW(state.list_hwnd, LB_ADDSTRING, 0, dom_w.as_ptr() as isize);
        }
    }

    update_status_text(state);
}

fn update_status_text(state: &SettingsUiState) {
    let snap = state.rules.snapshot();
    let app_count = PRESETS
        .iter()
        .filter(|p| p.kind == PresetKind::App && snap.config.is_preset_enabled(p.id))
        .count();
    let web_count = PRESETS
        .iter()
        .filter(|p| p.kind == PresetKind::Web && snap.config.is_preset_enabled(p.id))
        .count();
    let custom_count = snap.config.custom_domains.len();
    let text = format!(
        "Active: {app_count} apps, {web_count} preset sites, {custom_count} custom domains"
    );
    let text_w = to_wide(&text);
    unsafe {
        SetWindowTextW(state.status_hwnd, text_w.as_ptr());
    }
}

fn set_feedback(state: &SettingsUiState, msg: &str) {
    let msg_w = to_wide(msg);
    unsafe {
        SetWindowTextW(state.feedback_hwnd, msg_w.as_ptr());
    }
}

fn read_window_text(hwnd: isize) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len as usize) + 1];
        let copied = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if copied <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..copied as usize])
    }
}

fn handle_add_domain(state: &SettingsUiState) {
    let raw = read_window_text(state.edit_hwnd);
    if raw.trim().is_empty() {
        set_feedback(state, "Enter a domain like example.com");
        unsafe { SetFocus(state.edit_hwnd) };
        return;
    }

    match state.rules.add_custom_domain(&raw) {
        Ok(dom) => {
            let empty_w = to_wide("");
            unsafe {
                SetWindowTextW(state.edit_hwnd, empty_w.as_ptr());
            }
            sync_controls_from_rules(state);
            let snap = state.rules.snapshot();
            if let Some(pos) = snap.config.custom_domains.iter().position(|d| d == &dom) {
                unsafe {
                    SendMessageW(state.list_hwnd, LB_SETCURSEL, pos, 0);
                }
            }
            set_feedback(state, &format!("Added: {dom}"));
            (state.on_change)();
        }
        Err(e) => {
            set_feedback(state, &e);
        }
    }
    unsafe { SetFocus(state.edit_hwnd) };
}

fn handle_remove_selected(state: &SettingsUiState) {
    let sel = unsafe { SendMessageW(state.list_hwnd, LB_GETCURSEL, 0, 0) };
    if sel < 0 {
        set_feedback(state, "Select a custom domain to remove");
        return;
    }
    let idx = sel as usize;
    let text_len = unsafe { SendMessageW(state.list_hwnd, LB_GETTEXTLEN, idx, 0) };
    if text_len <= 0 {
        return;
    }
    let mut buf = vec![0u16; (text_len as usize) + 1];
    let copied =
        unsafe { SendMessageW(state.list_hwnd, LB_GETTEXT, idx, buf.as_mut_ptr() as isize) };
    if copied <= 0 {
        return;
    }
    let dom = String::from_utf16_lossy(&buf[..copied as usize]);
    match state.rules.remove_custom_domain(&dom) {
        Ok(true) => {
            sync_controls_from_rules(state);
            set_feedback(state, &format!("Removed: {dom}"));
            (state.on_change)();
        }
        Ok(false) => {}
        Err(e) => {
            set_feedback(state, &e);
        }
    }
}

unsafe extern "system" fn settings_wnd_proc(
    hwnd: isize,
    msg: u32,
    w_param: usize,
    l_param: isize,
) -> isize {
    match msg {
        WM_COMMAND => {
            let cmd_id = w_param & 0xFFFF;
            let notify_code = (w_param >> 16) & 0xFFFF;

            SETTINGS_UI.with(|cell| {
                let borrow = cell.borrow();
                let Some(state) = borrow.as_ref() else {
                    return;
                };

                if cmd_id >= ID_PRESET_BASE && cmd_id < ID_PRESET_BASE + PRESETS.len() {
                    if notify_code == BN_CLICKED {
                        let idx = cmd_id - ID_PRESET_BASE;
                        let preset = &PRESETS[idx];
                        let checked = SendMessageW(l_param, BM_GETCHECK, 0, 0) == BST_CHECKED;
                        match state.rules.set_preset(preset.id, checked) {
                            Ok(_) => {
                                update_status_text(state);
                                set_feedback(
                                    state,
                                    &format!(
                                        "{}: {}",
                                        preset.label,
                                        if checked { "enabled" } else { "disabled" }
                                    ),
                                );
                                (state.on_change)();
                            }
                            Err(e) => set_feedback(state, &e),
                        }
                    }
                } else if cmd_id == IDOK && notify_code == BN_CLICKED {
                    handle_add_domain(state);
                } else if cmd_id == ID_BTN_REMOVE && notify_code == BN_CLICKED {
                    handle_remove_selected(state);
                } else if cmd_id == ID_LIST_DOMAINS && notify_code == LBN_DBLCLK {
                    handle_remove_selected(state);
                } else if (cmd_id == ID_BTN_CLOSE || cmd_id == IDCANCEL)
                    && notify_code == BN_CLICKED
                {
                    DestroyWindow(hwnd);
                }
            });
            0
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            SETTINGS_UI.with(|cell| {
                if let Some(state) = cell.borrow_mut().take() {
                    if state.hfont != 0 {
                        DeleteObject(state.hfont);
                    }
                }
            });
            crate::tray::trim_working_set();
            0
        }
        _ => DefWindowProcW(hwnd, msg, w_param, l_param),
    }
}

unsafe fn create_ui_font() -> isize {
    let hdc = GetDC(0);
    let dpi = if hdc != 0 {
        let d = GetDeviceCaps(hdc, LOGPIXELSY);
        ReleaseDC(0, hdc);
        if d > 0 { d } else { 96 }
    } else {
        96
    };
    let height = -((9 * dpi + 36) / 72);
    let face = to_wide("Segoe UI");
    CreateFontW(
        height,
        0,
        0,
        0,
        400,
        0,
        0,
        0,
        1,
        0,
        0,
        5,
        0,
        face.as_ptr(),
    )
}

unsafe fn create_child(
    class_name: &str,
    text: &str,
    style: u32,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    parent: isize,
    id: usize,
    h_instance: isize,
    hfont: isize,
) -> isize {
    let cls_w = to_wide(class_name);
    let txt_w = to_wide(text);
    let ctrl = CreateWindowExW(
        0,
        cls_w.as_ptr(),
        txt_w.as_ptr(),
        WS_CHILD | WS_VISIBLE | style,
        x,
        y,
        w,
        h,
        parent,
        id as isize,
        h_instance,
        null_mut(),
    );
    if ctrl != 0 && hfont != 0 {
        SendMessageW(ctrl, WM_SETFONT, hfont as usize, 1);
    }
    ctrl
}

pub fn open_settings_window(rules: RulesStore, on_change: fn()) {
    let existing = current_settings_hwnd();
    if existing != 0 {
        unsafe {
            ShowWindow(existing, SW_SHOW);
            SetForegroundWindow(existing);
        }
        return;
    }

    unsafe {
        let h_instance = GetModuleHandleW(null());
        let class_name = to_wide("SteamSNIProxySettingsWindow");

        CLASS_REGISTERED.with(|reg| {
            if !*reg.borrow() {
                const IDC_ARROW: usize = 32512;
                let wc = WNDCLASSEXW {
                    cb_size: std::mem::size_of::<WNDCLASSEXW>() as u32,
                    style: 0,
                    lpfn_wnd_proc: Some(settings_wnd_proc),
                    cb_cls_extra: 0,
                    cb_wnd_extra: 0,
                    h_instance,
                    h_icon: 0,
                    h_cursor: LoadCursorW(0, IDC_ARROW as *const u16),
                    hbr_background: COLOR_BTNFACE_PLUS_1,
                    lpsz_menu_name: null(),
                    lpsz_class_name: class_name.as_ptr(),
                    h_icon_sm: 0,
                };
                if RegisterClassExW(&wc) != 0 {
                    *reg.borrow_mut() = true;
                }
            }
        });

        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
        let client_w = 500;
        let client_h = 492;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: client_w,
            bottom: client_h,
        };
        AdjustWindowRectEx(&mut rect, style, 0, 0);
        let win_w = rect.right - rect.left;
        let win_h = rect.bottom - rect.top;

        let mut work = RECT {
            left: 0,
            top: 0,
            right: 1280,
            bottom: 720,
        };
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            &mut work as *mut RECT as *mut c_void,
            0,
        );
        let pos_x = work.left + ((work.right - work.left - win_w) / 2).max(0);
        let pos_y = work.top + ((work.bottom - work.top - win_h) / 2).max(0);

        let title = to_wide("Steam SNI Proxy - Apps & Websites");
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            style | WS_VISIBLE,
            pos_x,
            pos_y,
            win_w,
            win_h,
            0,
            0,
            h_instance,
            null_mut(),
        );
        if hwnd == 0 {
            return;
        }

        let hfont = create_ui_font();

        // Apps GroupBox
        create_child(
            "BUTTON",
            "Apps (Presets)",
            BS_GROUPBOX,
            12,
            10,
            476,
            96,
            hwnd,
            0,
            h_instance,
            hfont,
        );

        // Websites GroupBox
        create_child(
            "BUTTON",
            "Websites (Presets)",
            BS_GROUPBOX,
            12,
            114,
            476,
            96,
            hwnd,
            0,
            h_instance,
            hfont,
        );

        let mut preset_hwnds = Vec::with_capacity(PRESETS.len());
        let mut app_idx = 0i32;
        let mut web_idx = 0i32;

        for (idx, preset) in PRESETS.iter().enumerate() {
            let (x, y) = match preset.kind {
                PresetKind::App => {
                    let col = app_idx % 3;
                    let row = app_idx / 3;
                    app_idx += 1;
                    (26 + col * 150, 32 + row * 28)
                }
                PresetKind::Web => {
                    let col = web_idx % 3;
                    let row = web_idx / 3;
                    web_idx += 1;
                    (26 + col * 150, 136 + row * 28)
                }
            };

            let cb = create_child(
                "BUTTON",
                preset.label,
                BS_AUTOCHECKBOX | WS_TABSTOP,
                x,
                y,
                142,
                22,
                hwnd,
                ID_PRESET_BASE + idx,
                h_instance,
                hfont,
            );
            preset_hwnds.push(cb);
        }

        // Custom Domains GroupBox
        create_child(
            "BUTTON",
            "Custom Websites / Domains",
            BS_GROUPBOX,
            12,
            218,
            476,
            222,
            hwnd,
            0,
            h_instance,
            hfont,
        );

        create_child(
            "STATIC",
            "Enter domain or URL (e.g. example.com or https://sub.site.org):",
            0,
            24,
            240,
            452,
            18,
            hwnd,
            0,
            h_instance,
            hfont,
        );

        let edit_hwnd = create_child(
            "EDIT",
            "",
            WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
            24,
            262,
            364,
            24,
            hwnd,
            ID_EDIT_DOMAIN,
            h_instance,
            hfont,
        );

        create_child(
            "BUTTON",
            "Add",
            BS_DEFPUSHBUTTON | WS_TABSTOP,
            396,
            261,
            78,
            26,
            hwnd,
            IDOK,
            h_instance,
            hfont,
        );

        let list_hwnd = create_child(
            "LISTBOX",
            "",
            WS_BORDER | WS_VSCROLL | WS_TABSTOP | LBS_NOTIFY | LBS_NOINTEGRALHEIGHT,
            24,
            296,
            450,
            102,
            hwnd,
            ID_LIST_DOMAINS,
            h_instance,
            hfont,
        );

        create_child(
            "BUTTON",
            "Remove Selected",
            BS_PUSHBUTTON | WS_TABSTOP,
            24,
            406,
            130,
            26,
            hwnd,
            ID_BTN_REMOVE,
            h_instance,
            hfont,
        );

        let feedback_hwnd = create_child(
            "STATIC",
            "Changes apply immediately to PAC & proxy.",
            0,
            164,
            410,
            310,
            18,
            hwnd,
            ID_FEEDBACK_LABEL,
            h_instance,
            hfont,
        );

        let status_hwnd = create_child(
            "STATIC",
            "",
            0,
            14,
            456,
            386,
            20,
            hwnd,
            ID_STATUS_LABEL,
            h_instance,
            hfont,
        );

        create_child(
            "BUTTON",
            "Close",
            BS_PUSHBUTTON | WS_TABSTOP,
            408,
            451,
            80,
            28,
            hwnd,
            ID_BTN_CLOSE,
            h_instance,
            hfont,
        );

        let state = SettingsUiState {
            hwnd,
            hfont,
            edit_hwnd,
            list_hwnd,
            feedback_hwnd,
            status_hwnd,
            preset_hwnds,
            rules,
            on_change,
        };
        sync_controls_from_rules(&state);

        SETTINGS_UI.with(|cell| {
            *cell.borrow_mut() = Some(state);
        });

        SetForegroundWindow(hwnd);
        SetFocus(edit_hwnd);
    }
}
