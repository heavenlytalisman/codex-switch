#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui::{self, Color32, CornerRadius, Pos2, Rect, Vec2};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{compiler_fence, AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const APP_TITLE: &str = "Codex Switch";
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
#[cfg_attr(not(windows), allow(dead_code))]
const CRED_PREFIX: &str = "codex-switch:";
#[cfg_attr(not(windows), allow(dead_code))]
const CHUNK_MAGIC: &[u8; 4] = b"CSW1";
#[cfg_attr(not(windows), allow(dead_code))]
const CHUNK_HEADER_LEN: usize = 8;
#[cfg_attr(not(windows), allow(dead_code))]
const CHUNK_DATA_LIMIT: usize = 2400; // safely below CRED_MAX_CREDENTIAL_BLOB_SIZE (2560)
#[cfg_attr(not(windows), allow(dead_code))]
const MAX_CHUNKS: u16 = 64;
const ICON_ICO: &[u8] = include_bytes!("../assets/icon.ico");
const AUTO_RESET_WINDOW_SECS: u64 = 10 * 60; // consume expiring reset credits within 10m of expiry

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

// ---------------------------------------------------------------------------
// Zeroizing buffer for sensitive auth bytes
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct ZeroizingBuf(Vec<u8>);

impl ZeroizingBuf {
    fn new(data: Vec<u8>) -> Self {
        Self(data)
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Drop for ZeroizingBuf {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: `byte` is a valid mutable reference to an element inside `self.0`.
            unsafe {
                ptr::write_volatile(byte, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------------------
// Minimal Zero-Crate Recursive-Descent JSON Parser
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Number(n) if n.is_finite() => Some(*n),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        self.as_f64().map(|n| n as i64)
    }

    fn as_u64(&self) -> Option<u64> {
        self.as_f64().filter(|&n| n >= 0.0).map(|n| n as u64)
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(src: &'a str) -> Option<JsonValue> {
        let mut p = Self {
            bytes: src.as_bytes(),
            pos: 0,
        };
        let val = p.parse_value(0)?;
        p.skip_ws();
        if p.pos == p.bytes.len() {
            Some(val)
        } else {
            None
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Option<JsonValue> {
        if depth > 64 {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.consume(b"true").then_some(JsonValue::Bool(true)),
            b'f' => self.consume(b"false").then_some(JsonValue::Bool(false)),
            b'n' => self.consume(b"null").then_some(JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number().map(JsonValue::Number),
            _ => None,
        }
    }

    fn consume(&mut self, kw: &[u8]) -> bool {
        if self.bytes[self.pos..].starts_with(kw) {
            self.pos += kw.len();
            true
        } else {
            false
        }
    }

    fn parse_object(&mut self, depth: usize) -> Option<JsonValue> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Some(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return None;
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(JsonValue::Object(entries));
                }
                _ => return None,
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Option<JsonValue> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Some(JsonValue::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    return Some(JsonValue::Array(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Some(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex = std::str::from_utf8(self.bytes.get(self.pos..self.pos + 4)?).ok()?;
                        let code = u16::from_str_radix(hex, 16).ok()?;
                        self.pos += 4;
                        if (0xD800..=0xDBFF).contains(&code)
                            && self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u")
                        {
                            let hex2 =
                                std::str::from_utf8(self.bytes.get(self.pos + 2..self.pos + 6)?)
                                    .ok()?;
                            let low = u16::from_str_radix(hex2, 16).ok()?;
                            if (0xDC00..=0xDFFF).contains(&low) {
                                self.pos += 6;
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                if let Some(ch) = char::from_u32(cp) {
                                    out.push(ch);
                                }
                            }
                        } else if let Some(ch) = char::from_u32(code as u32) {
                            out.push(ch);
                        }
                    }
                    _ => return None,
                }
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..]).ok()?;
                let ch = s.chars().next()?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        None
    }

    fn parse_number(&mut self) -> Option<f64> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E' | b'+' | b'-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        s.parse::<f64>().ok()
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// Win32 FFI (CredMan, Process/Window, WinHTTP, System Tray)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win32 {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    pub const CRED_TYPE_GENERIC: u32 = 1;
    pub const CRED_PERSIST_LOCAL_MACHINE: u32 = 2;
    pub const CRED_MAX_CREDENTIAL_BLOB_SIZE: usize = 2560;
    pub const ERROR_ALREADY_EXISTS: u32 = 183;
    pub const ERROR_NOT_FOUND: u32 = 1168;
    pub const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    pub const PROCESS_TERMINATE: u32 = 0x0001;
    pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    pub const WM_CLOSE: u32 = 0x0010;
    pub const WM_DESTROY: u32 = 0x0002;
    pub const WM_APP: u32 = 0x8000;
    pub const WM_TRAY: u32 = WM_APP + 1;
    pub const WM_LBUTTONUP: usize = 0x0202;
    pub const WM_LBUTTONDBLCLK: usize = 0x0203;
    pub const WM_RBUTTONUP: usize = 0x0205;
    pub const SW_SHOW: i32 = 5;
    pub const SW_RESTORE: i32 = 9;
    pub const SW_SHOWNORMAL: i32 = 1;
    pub const SWP_NOZORDER: u32 = 0x0004;
    pub const SWP_NOACTIVATE: u32 = 0x0010;
    pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    pub const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
    pub const INVALID_HANDLE_VALUE: isize = -1;
    pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    // WinHTTP constants
    const WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY: u32 = 4;
    const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
    const WINHTTP_OPTION_REDIRECT_POLICY: u32 = 88;
    const WINHTTP_OPTION_REDIRECT_POLICY_NEVER: u32 = 0;
    const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
    const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
    const WINHTTP_ADDREQ_FLAG_ADD: u32 = 0x2000_0000;
    const WINHTTP_ADDREQ_FLAG_REPLACE: u32 = 0x8000_0000;

    // Tray constants
    const NIM_ADD: u32 = 0x0000_0000;
    const NIM_MODIFY: u32 = 0x0000_0001;
    const NIM_DELETE: u32 = 0x0000_0002;
    const NIF_MESSAGE: u32 = 0x0000_0001;
    const NIF_ICON: u32 = 0x0000_0002;
    const NIF_TIP: u32 = 0x0000_0004;
    const NIF_INFO: u32 = 0x0000_0010;
    const NIIF_INFO: u32 = 0x0000_0001;
    const IMAGE_ICON: u32 = 1;
    const LR_DEFAULTSIZE: u32 = 0x0000_0040;
    const HWND_MESSAGE: isize = -3;

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    pub struct FILETIME {
        pub dw_low_date_time: u32,
        pub dw_high_date_time: u32,
    }

    #[repr(C)]
    pub struct CREDENTIALW {
        pub flags: u32,
        pub cred_type: u32,
        pub target_name: *mut u16,
        pub comment: *mut u16,
        pub last_written: FILETIME,
        pub credential_blob_size: u32,
        pub credential_blob: *mut u8,
        pub persist: u32,
        pub attribute_count: u32,
        pub attributes: *mut core::ffi::c_void,
        pub target_alias: *mut u16,
        pub user_name: *mut u16,
    }

    #[repr(C)]
    pub struct PROCESSENTRY32W {
        pub dw_size: u32,
        pub cnt_usage: u32,
        pub th32_process_id: u32,
        pub th32_default_heap_id: usize,
        pub th32_module_id: u32,
        pub cnt_threads: u32,
        pub th32_parent_process_id: u32,
        pub pc_pri_class_base: i32,
        pub dw_flags: u32,
        pub sz_exe_file: [u16; 260],
    }

    #[repr(C)]
    #[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
    pub struct RECT {
        pub left: i32,
        pub top: i32,
        pub right: i32,
        pub bottom: i32,
    }

    impl RECT {
        pub fn width(&self) -> i32 {
            self.right - self.left
        }
        pub fn height(&self) -> i32 {
            self.bottom - self.top
        }
        pub fn is_valid(&self) -> bool {
            self.width() >= 200 && self.height() >= 150
        }
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct POINT {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct MSG {
        hwnd: isize,
        message: u32,
        wparam: usize,
        lparam: isize,
        time: u32,
        pt: POINT,
    }

    #[repr(C)]
    struct WNDCLASSW {
        style: u32,
        lpfn_wnd_proc: WndProc,
        cb_cls_extra: i32,
        cb_wnd_extra: i32,
        h_instance: isize,
        h_icon: isize,
        h_cursor: isize,
        hbr_background: isize,
        lpsz_menu_name: *const u16,
        lpsz_class_name: *const u16,
    }

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct GUID {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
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
        guid_item: GUID,
        h_balloon_icon: isize,
    }

    type EnumWindowsProc = unsafe extern "system" fn(hwnd: isize, lparam: isize) -> i32;
    type WndProc =
        unsafe extern "system" fn(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;

    #[link(name = "advapi32")]
    extern "system" {
        fn CredReadW(
            target_name: *const u16,
            cred_type: u32,
            flags: u32,
            credential: *mut *mut CREDENTIALW,
        ) -> i32;
        fn CredWriteW(credential: *const CREDENTIALW, flags: u32) -> i32;
        fn CredDeleteW(target_name: *const u16, cred_type: u32, flags: u32) -> i32;
        fn CredEnumerateW(
            filter: *const u16,
            flags: u32,
            count: *mut u32,
            credentials: *mut *mut *mut CREDENTIALW,
        ) -> i32;
        fn CredFree(buffer: *mut core::ffi::c_void);
        fn RegGetValueW(
            hkey: isize,
            sub_key: *const u16,
            value: *const u16,
            flags: u32,
            pdw_type: *mut u32,
            pv_data: *mut core::ffi::c_void,
            pcb_data: *mut u32,
        ) -> i32;
    }

    pub fn system_prefers_light_theme() -> bool {
        const HKEY_CURRENT_USER: isize = -0x7FFF_FFFF_isize; // 0x80000001
        const RRF_RT_REG_DWORD: u32 = 0x0000_0010;
        let sub = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
        let val = to_wide("AppsUseLightTheme");
        let mut data: u32 = 0;
        let mut size: u32 = 4;
        let res = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                sub.as_ptr(),
                val.as_ptr(),
                RRF_RT_REG_DWORD,
                ptr::null_mut(),
                (&mut data as *mut u32) as *mut core::ffi::c_void,
                &mut size,
            )
        };
        res == 0 && data != 0
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(
            attrs: *const core::ffi::c_void,
            initial_owner: i32,
            name: *const u16,
        ) -> isize;
        fn GetLastError() -> u32;
        fn CloseHandle(handle: isize) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, th32_process_id: u32) -> isize;
        fn Process32FirstW(snapshot: isize, entry: *mut PROCESSENTRY32W) -> i32;
        fn Process32NextW(snapshot: isize, entry: *mut PROCESSENTRY32W) -> i32;
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> isize;
        fn TerminateProcess(process: isize, exit_code: u32) -> i32;
        fn QueryFullProcessImageNameW(
            process: isize,
            flags: u32,
            exe_name: *mut u16,
            size: *mut u32,
        ) -> i32;
        fn GetFileAttributesW(file_name: *const u16) -> u32;
        fn GetModuleHandleW(module_name: *const u16) -> isize;
        fn AttachConsole(process_id: u32) -> i32;
    }

    pub fn attach_parent_console() {
        const ATTACH_PARENT_PROCESS: u32 = u32::MAX;
        unsafe {
            let _ = AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }

    #[link(name = "user32")]
    extern "system" {
        fn FindWindowW(class_name: *const u16, window_name: *const u16) -> isize;
        fn ShowWindow(hwnd: isize, cmd_show: i32) -> i32;
        fn SetForegroundWindow(hwnd: isize) -> i32;
        fn EnumWindows(enum_func: EnumWindowsProc, lparam: isize) -> i32;
        fn GetWindowThreadProcessId(hwnd: isize, process_id: *mut u32) -> u32;
        fn IsWindowVisible(hwnd: isize) -> i32;
        fn IsZoomed(hwnd: isize) -> i32;
        fn GetWindowTextLengthW(hwnd: isize) -> i32;
        fn GetWindowRect(hwnd: isize, rect: *mut RECT) -> i32;
        fn PostMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
        fn RegisterHotKey(hwnd: isize, id: i32, modifiers: u32, vk: u32) -> i32;
        fn UnregisterHotKey(hwnd: isize, id: i32) -> i32;
        fn SetWindowPos(
            hwnd: isize,
            hwnd_insert_after: isize,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
        fn RegisterClassW(wnd_class: *const WNDCLASSW) -> u16;
        fn CreateWindowExW(
            ex_style: u32,
            class_name: *const u16,
            window_name: *const u16,
            style: u32,
            x: i32,
            y: i32,
            width: i32,
            height: i32,
            parent: isize,
            menu: isize,
            instance: isize,
            param: *const core::ffi::c_void,
        ) -> isize;
        fn DestroyWindow(hwnd: isize) -> i32;
        fn DefWindowProcW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> isize;
        fn GetMessageW(msg: *mut MSG, hwnd: isize, min: u32, max: u32) -> i32;
        fn TranslateMessage(msg: *const MSG) -> i32;
        fn DispatchMessageW(msg: *const MSG) -> isize;
        fn PostQuitMessage(exit_code: i32);
        fn GetCursorPos(pt: *mut POINT) -> i32;
        fn LoadImageW(
            inst: isize,
            name: *const u16,
            img_type: u32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> isize;
        fn SystemParametersInfoW(
            action: u32,
            param: u32,
            pv_param: *mut core::ffi::c_void,
            win_ini: u32,
        ) -> i32;
    }

    pub fn animations_enabled() -> bool {
        const SPI_GETCLIENTAREAANIMATION: u32 = 0x1042;
        let mut enabled: i32 = 1;
        let ok = unsafe {
            SystemParametersInfoW(
                SPI_GETCLIENTAREAANIMATION,
                0,
                (&mut enabled as *mut i32) as *mut core::ffi::c_void,
                0,
            )
        };
        ok == 0 || enabled != 0
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: isize,
            operation: *const u16,
            file: *const u16,
            parameters: *const u16,
            directory: *const u16,
            show_cmd: i32,
        ) -> isize;
        fn Shell_NotifyIconW(message: u32, data: *const NOTIFYICONDATAW) -> i32;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(reserved: *mut core::ffi::c_void, coinit: u32) -> i32;
        fn CoUninitialize();
        fn CoCreateInstance(
            rclsid: *const [u8; 16],
            outer: *mut core::ffi::c_void,
            clsctx: u32,
            riid: *const [u8; 16],
            out: *mut *mut core::ffi::c_void,
        ) -> i32;
    }

    #[repr(C)]
    struct OpenFileNameW {
        l_struct_size: u32,
        hwnd_owner: isize,
        h_instance: isize,
        lpstr_filter: *const u16,
        lpstr_custom_filter: *mut u16,
        n_max_cust_filter: u32,
        n_filter_index: u32,
        lpstr_file: *mut u16,
        n_max_file: u32,
        lpstr_file_title: *mut u16,
        n_max_file_title: u32,
        lpstr_initial_dir: *const u16,
        lpstr_title: *const u16,
        flags: u32,
        n_file_offset: u16,
        n_file_extension: u16,
        lpstr_def_ext: *const u16,
        l_cust_data: isize,
        lpfn_hook: usize,
        lp_template_name: *const u16,
        pv_reserved: *mut core::ffi::c_void,
        dw_reserved: u32,
        flags_ex: u32,
    }

    #[link(name = "comdlg32")]
    extern "system" {
        fn GetSaveFileNameW(ofn: *mut OpenFileNameW) -> i32;
        fn GetOpenFileNameW(ofn: *mut OpenFileNameW) -> i32;
    }

    pub fn pick_metadata_file(save: bool) -> Option<PathBuf> {
        let mut buf = [0u16; 1024];
        if save {
            let def = to_wide("codex-switch-metadata.txt");
            let n = def.len().min(buf.len());
            buf[..n].copy_from_slice(&def[..n]);
        }
        // Double-NUL-terminated filter: "Text files (*.txt)\0*.txt\0All files (*.*)\0*.*\0\0"
        let filter: Vec<u16> = "Text files (*.txt)\0*.txt\0All files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect();
        let title = to_wide(if save {
            "Export profile metadata"
        } else {
            "Import profile metadata"
        });
        let def_ext = to_wide("txt");
        const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
        const OFN_NOCHANGEDIR: u32 = 0x0000_0008;
        const OFN_FILEMUSTEXIST: u32 = 0x0000_1000;
        const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
        let mut ofn = OpenFileNameW {
            l_struct_size: std::mem::size_of::<OpenFileNameW>() as u32,
            hwnd_owner: 0,
            h_instance: 0,
            lpstr_filter: filter.as_ptr(),
            lpstr_custom_filter: ptr::null_mut(),
            n_max_cust_filter: 0,
            n_filter_index: 1,
            lpstr_file: buf.as_mut_ptr(),
            n_max_file: buf.len() as u32,
            lpstr_file_title: ptr::null_mut(),
            n_max_file_title: 0,
            lpstr_initial_dir: ptr::null(),
            lpstr_title: title.as_ptr(),
            flags: OFN_NOCHANGEDIR
                | OFN_PATHMUSTEXIST
                | if save {
                    OFN_OVERWRITEPROMPT
                } else {
                    OFN_FILEMUSTEXIST
                },
            n_file_offset: 0,
            n_file_extension: 0,
            lpstr_def_ext: def_ext.as_ptr(),
            l_cust_data: 0,
            lpfn_hook: 0,
            lp_template_name: ptr::null(),
            pv_reserved: ptr::null_mut(),
            dw_reserved: 0,
            flags_ex: 0,
        };
        let ok = unsafe {
            if save {
                GetSaveFileNameW(&mut ofn)
            } else {
                GetOpenFileNameW(&mut ofn)
            }
        };
        if ok == 0 {
            return None;
        }
        let nul = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let path_str = String::from_utf16_lossy(&buf[..nul]);
        if path_str.is_empty() {
            None
        } else {
            Some(PathBuf::from(path_str))
        }
    }

    #[link(name = "dwmapi")]
    extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: isize,
            attr: u32,
            pv_attr: *const core::ffi::c_void,
            cb_attr: u32,
        ) -> i32;
    }

    pub fn style_and_place_tray_popup(
        title: &str,
        x_px: i32,
        y_px: i32,
        w_px: i32,
        h_px: i32,
        border_bgr: u32,
    ) -> bool {
        let wide = to_wide(title);
        let hwnd = unsafe { FindWindowW(ptr::null(), wide.as_ptr()) };
        if hwnd == 0 {
            return false;
        }
        const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
        const DWMWA_BORDER_COLOR: u32 = 34;
        const DWMWCP_ROUND: u32 = 2;
        const HWND_TOPMOST: isize = -1;
        const SWP_SHOWWINDOW: u32 = 0x0040;
        unsafe {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&DWMWCP_ROUND as *const u32) as *const core::ffi::c_void,
                4,
            );
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_BORDER_COLOR,
                (&border_bgr as *const u32) as *const core::ffi::c_void,
                4,
            );
            SetWindowPos(hwnd, HWND_TOPMOST, x_px, y_px, w_px, h_px, SWP_SHOWWINDOW);
            SetForegroundWindow(hwnd);
        }
        true
    }

    #[link(name = "winhttp")]
    extern "system" {
        fn WinHttpOpen(
            agent: *const u16,
            access_type: u32,
            proxy: *const u16,
            proxy_bypass: *const u16,
            flags: u32,
        ) -> isize;
        fn WinHttpSetTimeouts(
            handle: isize,
            resolve: i32,
            connect: i32,
            send: i32,
            receive: i32,
        ) -> i32;
        fn WinHttpConnect(session: isize, server: *const u16, port: u16, reserved: u32) -> isize;
        fn WinHttpOpenRequest(
            connect: isize,
            verb: *const u16,
            object_name: *const u16,
            version: *const u16,
            referrer: *const u16,
            accept_types: *const *const u16,
            flags: u32,
        ) -> isize;
        fn WinHttpSetOption(
            handle: isize,
            option: u32,
            buffer: *const core::ffi::c_void,
            buffer_len: u32,
        ) -> i32;
        fn WinHttpAddRequestHeaders(
            request: isize,
            headers: *const u16,
            headers_len: u32,
            modifiers: u32,
        ) -> i32;
        fn WinHttpSendRequest(
            request: isize,
            headers: *const u16,
            headers_len: u32,
            optional: *const core::ffi::c_void,
            optional_len: u32,
            total_len: u32,
            context: usize,
        ) -> i32;
        fn WinHttpReceiveResponse(request: isize, reserved: *mut core::ffi::c_void) -> i32;
        fn WinHttpQueryHeaders(
            request: isize,
            info_level: u32,
            name: *const u16,
            buffer: *mut core::ffi::c_void,
            buffer_len: *mut u32,
            index: *mut u32,
        ) -> i32;
        fn WinHttpReadData(
            request: isize,
            buffer: *mut core::ffi::c_void,
            bytes_to_read: u32,
            bytes_read: *mut u32,
        ) -> i32;
        fn WinHttpCloseHandle(handle: isize) -> i32;
    }

    pub fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn copy_wide_fixed<const N: usize>(src: &str, dst: &mut [u16; N]) {
        dst.fill(0);
        for (slot, ch) in dst.iter_mut().take(N - 1).zip(OsStr::new(src).encode_wide()) {
            *slot = ch;
        }
    }

    fn from_wide_ptr(p: *const u16) -> Option<String> {
        if p.is_null() {
            return None;
        }
        let mut len = 0usize;
        unsafe {
            while *p.add(len) != 0 {
                len += 1;
                if len > 4096 {
                    break;
                }
            }
            let slice = std::slice::from_raw_parts(p, len);
            Some(String::from_utf16_lossy(slice))
        }
    }

    pub fn focus_main_window() {
        let wide_title = to_wide(APP_TITLE);
        unsafe {
            let hwnd = FindWindowW(ptr::null(), wide_title.as_ptr());
            if hwnd != 0 {
                ShowWindow(hwnd, SW_SHOW);
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
        }
    }

    pub struct SingleInstanceGuard(isize);

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub fn acquire_single_instance(
        mutex_name: &str,
        window_title: &str,
    ) -> Option<SingleInstanceGuard> {
        let wide_mutex = to_wide(mutex_name);
        let handle = unsafe { CreateMutexW(ptr::null(), 0, wide_mutex.as_ptr()) };
        if handle == 0 {
            return Some(SingleInstanceGuard(0));
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_ALREADY_EXISTS {
            let wide_title = to_wide(window_title);
            unsafe {
                let hwnd = FindWindowW(ptr::null(), wide_title.as_ptr());
                if hwnd != 0 {
                    ShowWindow(hwnd, SW_SHOW);
                    ShowWindow(hwnd, SW_RESTORE);
                    SetForegroundWindow(hwnd);
                }
                CloseHandle(handle);
            }
            return None;
        }
        Some(SingleInstanceGuard(handle))
    }

    pub fn is_reparse_point(path: &Path) -> bool {
        let wide = to_wide(&path.to_string_lossy());
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }

    pub fn cred_read_with_user(target: &str) -> Result<Option<(String, ZeroizingBuf)>, String> {
        let wide = to_wide(target);
        let mut pcred: *mut CREDENTIALW = ptr::null_mut();
        let ok = unsafe { CredReadW(wide.as_ptr(), CRED_TYPE_GENERIC, 0, &mut pcred) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(None);
            }
            return Err(format!("CredReadW failed (code {err})"));
        }
        if pcred.is_null() {
            return Ok(None);
        }
        unsafe {
            let cred = &*pcred;
            let user = if cred.user_name.is_null() {
                String::new()
            } else {
                let mut len = 0usize;
                while *cred.user_name.add(len) != 0 {
                    len += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(cred.user_name, len))
            };
            let buf = if cred.credential_blob.is_null() || cred.credential_blob_size == 0 {
                ZeroizingBuf::new(Vec::new())
            } else {
                let len = cred.credential_blob_size as usize;
                let bytes = std::slice::from_raw_parts(cred.credential_blob, len).to_vec();
                ZeroizingBuf::new(bytes)
            };
            CredFree(pcred as *mut core::ffi::c_void);
            Ok(Some((user, buf)))
        }
    }

    pub fn cred_read_raw(target: &str) -> Result<Option<ZeroizingBuf>, String> {
        Ok(cred_read_with_user(target)?.map(|(_, b)| b))
    }

    pub fn cred_write_with_user(target: &str, user_name: &str, data: &[u8]) -> Result<(), String> {
        if data.len() > CRED_MAX_CREDENTIAL_BLOB_SIZE {
            return Err(format!(
                "credential blob too large ({} > {})",
                data.len(),
                CRED_MAX_CREDENTIAL_BLOB_SIZE
            ));
        }
        let blob_size = u32::try_from(data.len()).map_err(|_| "blob size overflow".to_string())?;
        let mut wide_target = to_wide(target);
        let mut wide_user = to_wide(user_name);
        let mut buf = ZeroizingBuf::new(data.to_vec());
        let blob_ptr = if buf.0.is_empty() {
            ptr::null_mut()
        } else {
            buf.0.as_mut_ptr()
        };
        let cred = CREDENTIALW {
            flags: 0,
            cred_type: CRED_TYPE_GENERIC,
            target_name: wide_target.as_mut_ptr(),
            comment: ptr::null_mut(),
            last_written: FILETIME::default(),
            credential_blob_size: blob_size,
            credential_blob: blob_ptr,
            persist: CRED_PERSIST_LOCAL_MACHINE,
            attribute_count: 0,
            attributes: ptr::null_mut(),
            target_alias: ptr::null_mut(),
            user_name: wide_user.as_mut_ptr(),
        };
        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("CredWriteW failed (code {err})"));
        }
        Ok(())
    }

    pub fn cred_write_raw(target: &str, data: &[u8]) -> Result<(), String> {
        cred_write_with_user(target, "codex-switch", data)
    }

    pub fn cred_delete_raw(target: &str) -> Result<bool, String> {
        let wide = to_wide(target);
        let ok = unsafe { CredDeleteW(wide.as_ptr(), CRED_TYPE_GENERIC, 0) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(false);
            }
            return Err(format!("CredDeleteW failed (code {err})"));
        }
        Ok(true)
    }

    pub fn cred_enumerate_targets(filter: &str) -> Result<Vec<String>, String> {
        let wide = to_wide(filter);
        let mut count: u32 = 0;
        let mut pcreds: *mut *mut CREDENTIALW = ptr::null_mut();
        let ok = unsafe { CredEnumerateW(wide.as_ptr(), 0, &mut count, &mut pcreds) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_NOT_FOUND {
                return Ok(Vec::new());
            }
            return Err(format!("CredEnumerateW failed (code {err})"));
        }
        if pcreds.is_null() || count == 0 {
            if !pcreds.is_null() {
                unsafe {
                    CredFree(pcreds as *mut core::ffi::c_void);
                }
            }
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(count as usize);
        unsafe {
            let slice = std::slice::from_raw_parts(pcreds, count as usize);
            for &pcred in slice {
                if !pcred.is_null() {
                    if let Some(name) = from_wide_ptr((*pcred).target_name) {
                        out.push(name);
                    }
                }
            }
            CredFree(pcreds as *mut core::ffi::c_void);
        }
        Ok(out)
    }

    fn query_process_image_path(pid: u32) -> Option<String> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle == 0 {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
        unsafe {
            CloseHandle(handle);
        }
        if ok == 0 || len == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    }

    #[derive(Clone, Debug)]
    pub struct RunningCodex {
        pub pids: Vec<u32>,
        pub has_desktop: bool,
    }

    pub fn detect_codex_processes() -> RunningCodex {
        let self_pid = std::process::id();
        let mut pids = Vec::new();
        let mut has_desktop = false;
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return RunningCodex { pids, has_desktop };
        }
        let mut entry = PROCESSENTRY32W {
            dw_size: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0; 260],
        };
        let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
        while ok != 0 {
            let pid = entry.th32_process_id;
            if pid == self_pid || entry.th32_parent_process_id == self_pid {
                ok = unsafe { Process32NextW(snap, &mut entry) };
                continue;
            }
            let nul = entry
                .sz_exe_file
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.sz_exe_file.len());
            let name = String::from_utf16_lossy(&entry.sz_exe_file[..nul]).to_ascii_lowercase();
            if name == "codex.exe" || name == "codex-code-mode-host.exe" {
                if let Some(path) = query_process_image_path(pid) {
                    let lower = path.to_ascii_lowercase();
                    if lower.contains("openai") || lower.contains("codex") {
                        pids.push(pid);
                    }
                } else {
                    pids.push(pid);
                }
            } else if name == "chatgpt.exe" {
                if let Some(path) = query_process_image_path(pid) {
                    if path.to_ascii_lowercase().contains("openai.codex") {
                        pids.push(pid);
                        has_desktop = true;
                    }
                }
            }
            ok = unsafe { Process32NextW(snap, &mut entry) };
        }
        unsafe {
            CloseHandle(snap);
        }
        RunningCodex { pids, has_desktop }
    }

    pub fn detect_antigravity_pids(sync_ide: bool) -> Vec<u32> {
        let mut pids = Vec::new();
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return pids;
        }
        let mut entry = PROCESSENTRY32W {
            dw_size: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0; 260],
        };
        let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
        while ok != 0 {
            let nul = entry
                .sz_exe_file
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.sz_exe_file.len());
            let name = String::from_utf16_lossy(&entry.sz_exe_file[..nul]);
            if name.eq_ignore_ascii_case("Antigravity.exe")
                || (sync_ide && name.eq_ignore_ascii_case("Antigravity IDE.exe"))
            {
                pids.push(entry.th32_process_id);
            }
            ok = unsafe { Process32NextW(snap, &mut entry) };
        }
        unsafe {
            CloseHandle(snap);
        }
        pids
    }

    #[derive(Clone, Copy, Debug)]
    pub struct CapturedWindow {
        pub rect: RECT,
        pub maximized: bool,
        pub desktop_num: Option<usize>,
    }

    #[repr(C)]
    struct VirtualDesktopManagerVtbl {
        _query_interface: usize,
        _add_ref: usize,
        release: unsafe extern "system" fn(*mut core::ffi::c_void) -> u32,
        _is_window_on_current: usize,
        get_window_desktop_id:
            unsafe extern "system" fn(*mut core::ffi::c_void, isize, *mut [u8; 16]) -> i32,
    }

    #[repr(C)]
    struct VirtualDesktopManager {
        vtbl: *const VirtualDesktopManagerVtbl,
    }

    fn window_desktop_id(hwnd: isize) -> Option<[u8; 16]> {
        const CLSID_VDM: [u8; 16] = [
            0x86, 0x90, 0x50, 0xAA, 0xA9, 0x5C, 0x25, 0x4C, 0x8F, 0x95, 0x58, 0x9D, 0x3C, 0x07,
            0xB4, 0x8A,
        ];
        const IID_VDM: [u8; 16] = [
            0xFF, 0x92, 0xCD, 0xA5, 0xBE, 0x29, 0x4C, 0x45, 0x8D, 0x04, 0xD8, 0x28, 0x79, 0xFB,
            0x3F, 0x1B,
        ];
        unsafe {
            let hr = CoInitializeEx(ptr::null_mut(), 0x2);
            let mut raw: *mut core::ffi::c_void = ptr::null_mut();
            let created = CoCreateInstance(&CLSID_VDM, ptr::null_mut(), 0x1, &IID_VDM, &mut raw);
            let mut out = None;
            if created == 0 && !raw.is_null() {
                let vdm = raw as *mut VirtualDesktopManager;
                let mut guid = [0u8; 16];
                if ((*(*vdm).vtbl).get_window_desktop_id)(raw, hwnd, &mut guid) == 0
                    && guid != [0u8; 16]
                {
                    out = Some(guid);
                }
                ((*(*vdm).vtbl).release)(raw);
            }
            if hr == 0 || hr == 1 {
                CoUninitialize();
            }
            out
        }
    }

    fn virtual_desktop_number(id: &[u8; 16]) -> Option<usize> {
        const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
        const RRF_RT_REG_BINARY: u32 = 0x0000_0008;
        let subkey = to_wide("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\VirtualDesktops");
        let value = to_wide("VirtualDesktopIDs");
        let mut buf = [0u8; 16 * 32];
        let mut len = buf.len() as u32;
        let ok = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_BINARY,
                ptr::null_mut(),
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut len,
            )
        };
        if ok != 0 {
            return None;
        }
        buf[..len as usize]
            .chunks_exact(16)
            .position(|c| c == id)
            .map(|i| i + 1)
    }

    pub fn capture_windows_for_pids(pids: &[u32]) -> Vec<(isize, CapturedWindow)> {
        find_codex_windows(pids)
            .into_iter()
            .filter(|(hwnd, r)| r.is_valid() && unsafe { GetWindowTextLengthW(*hwnd) > 0 })
            .map(|(hwnd, rect)| {
                let maximized = unsafe { IsZoomed(hwnd) != 0 };
                let desktop_num = window_desktop_id(hwnd).and_then(|g| virtual_desktop_number(&g));
                (
                    hwnd,
                    CapturedWindow {
                        rect,
                        maximized,
                        desktop_num,
                    },
                )
            })
            .collect()
    }

    pub fn apply_captured_window(hwnd: isize, win: &CapturedWindow) {
        if hwnd == 0 || !win.rect.is_valid() {
            return;
        }
        restore_window_rect(hwnd, win.rect);
        if win.maximized {
            const SW_MAXIMIZE: i32 = 3;
            unsafe {
                ShowWindow(hwnd, SW_MAXIMIZE);
            }
        }
    }

    struct EnumState<'a> {
        pids: &'a [u32],
        windows: Vec<(isize, RECT)>,
    }

    unsafe extern "system" fn enum_windows_cb(hwnd: isize, lparam: isize) -> i32 {
        let state = &mut *(lparam as *mut EnumState<'_>);
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if state.pids.contains(&pid) {
            let mut rect = RECT::default();
            if GetWindowRect(hwnd, &mut rect) != 0 && rect.is_valid() {
                state.windows.push((hwnd, rect));
            } else {
                state.windows.push((hwnd, RECT::default()));
            }
        }
        1
    }

    pub fn find_codex_windows(pids: &[u32]) -> Vec<(isize, RECT)> {
        if pids.is_empty() {
            return Vec::new();
        }
        let mut state = EnumState {
            pids,
            windows: Vec::new(),
        };
        unsafe {
            EnumWindows(enum_windows_cb, (&mut state as *mut EnumState<'_>) as isize);
        }
        state.windows
    }

    pub fn close_codex_windows(pids: &[u32]) -> Option<RECT> {
        let windows = find_codex_windows(pids);
        let saved = windows
            .iter()
            .find(|(_, r)| r.is_valid())
            .map(|(_, r)| *r);
        for (hwnd, _) in windows {
            unsafe {
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
        saved
    }

    pub fn force_kill_codex_processes(pids: &[u32]) {
        for &pid in pids {
            unsafe {
                let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if handle != 0 {
                    TerminateProcess(handle, 0);
                    CloseHandle(handle);
                }
            }
        }
    }

    pub fn restore_window_rect(hwnd: isize, rect: RECT) {
        if hwnd == 0 || !rect.is_valid() {
            return;
        }
        unsafe {
            SetWindowPos(
                hwnd,
                0,
                rect.left,
                rect.top,
                rect.width(),
                rect.height(),
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
    }

    pub fn shell_execute_open(target: &str) -> Result<(), String> {
        let wide_op = to_wide("open");
        let wide_target = to_wide(target);
        let res = unsafe {
            ShellExecuteW(
                0,
                wide_op.as_ptr(),
                wide_target.as_ptr(),
                ptr::null(),
                ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if res <= 32 {
            return Err(format!("ShellExecuteW failed (code {res})"));
        }
        Ok(())
    }

    // --- WinHTTP HTTPS GET (zero crates, uses OS TLS, redirects disabled) ---

    pub fn winhttp_get_subscription(
        access_token: &str,
        account_id: &str,
    ) -> Result<(u32, String), String> {
        if !account_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || account_id.is_empty()
        {
            return Err("invalid account_id".to_string());
        }
        if access_token.is_empty() || !access_token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("invalid access_token".to_string());
        }
        let agent = to_wide(&format!("codex-switch/{APP_VERSION}"));
        let host = to_wide("chatgpt.com");
        let verb = to_wide("GET");
        let path = to_wide(&format!("/backend-api/subscriptions?account_id={account_id}"));

        unsafe {
            let session = WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                ptr::null(),
                ptr::null(),
                0,
            );
            if session == 0 {
                return Err("WinHttpOpen failed".to_string());
            }
            let _ = WinHttpSetTimeouts(session, 5000, 8000, 8000, 12000);

            let connect = WinHttpConnect(session, host.as_ptr(), 443, 0);
            if connect == 0 {
                WinHttpCloseHandle(session);
                return Err("WinHttpConnect failed".to_string());
            }

            let request = WinHttpOpenRequest(
                connect,
                verb.as_ptr(),
                path.as_ptr(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                WINHTTP_FLAG_SECURE,
            );
            if request == 0 {
                WinHttpCloseHandle(connect);
                WinHttpCloseHandle(session);
                return Err("WinHttpOpenRequest failed".to_string());
            }

            let policy: u32 = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
            let _ = WinHttpSetOption(
                request,
                WINHTTP_OPTION_REDIRECT_POLICY,
                (&policy as *const u32) as *const core::ffi::c_void,
                4,
            );

            let mut headers = {
                let raw = ZeroizingBuf::new(
                    format!(
                        "Authorization: Bearer {access_token}\r\nAccept: application/json\r\nChatGPT-Account-ID: {account_id}\r\nOpenAI-Beta: codex-1\r\nOriginator: codex-switch\r\n"
                    )
                    .into_bytes(),
                );
                to_wide(std::str::from_utf8(raw.as_slice()).unwrap_or(""))
            };
            let _ = WinHttpAddRequestHeaders(
                request,
                headers.as_ptr(),
                u32::MAX,
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
            );
            for unit in &mut headers {
                ptr::write_volatile(unit, 0);
            }
            compiler_fence(Ordering::SeqCst);

            let sent = WinHttpSendRequest(request, ptr::null(), 0, ptr::null(), 0, 0, 0);
            if sent == 0 || WinHttpReceiveResponse(request, ptr::null_mut()) == 0 {
                WinHttpCloseHandle(request);
                WinHttpCloseHandle(connect);
                WinHttpCloseHandle(session);
                return Err("subscription request failed".to_string());
            }

            let mut status_code: u32 = 0;
            let mut status_len: u32 = 4;
            let _ = WinHttpQueryHeaders(
                request,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                ptr::null(),
                (&mut status_code as *mut u32) as *mut core::ffi::c_void,
                &mut status_len,
                ptr::null_mut(),
            );

            let mut body = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let mut read: u32 = 0;
                if WinHttpReadData(
                    request,
                    chunk.as_mut_ptr() as *mut core::ffi::c_void,
                    chunk.len() as u32,
                    &mut read,
                ) == 0
                    || read == 0
                {
                    break;
                }
                if body.len() + read as usize > 512 * 1024 {
                    break;
                }
                body.extend_from_slice(&chunk[..read as usize]);
            }

            WinHttpCloseHandle(request);
            WinHttpCloseHandle(connect);
            WinHttpCloseHandle(session);

            let text = String::from_utf8_lossy(&body).into_owned();
            Ok((status_code, text))
        }
    }

    // --- System Tray Icon + Quick-Switch Menu + Global Hotkey + Balloon Alerts ---

    #[derive(Clone, Debug)]
    pub enum TrayEvent {
        OpenWindow,
        OpenMenu {
            x: i32,
            y: i32,
            work_right: i32,
            work_bottom: i32,
        },
    }

    const WM_HOTKEY: u32 = 0x0312;
    const WM_APP_SET_HOTKEY: u32 = 0x8002;
    const HOTKEY_ID: i32 = 1;
    const MOD_ALT: u32 = 0x0001;
    const MOD_CONTROL: u32 = 0x0002;
    const VK_S: u32 = 0x53;

    static TRAY_TX: std::sync::Mutex<Option<mpsc::Sender<TrayEvent>>> =
        std::sync::Mutex::new(None);
    static TRAY_CTX: std::sync::Mutex<Option<egui::Context>> = std::sync::Mutex::new(None);

    pub fn set_tray_egui_ctx(ctx: egui::Context) {
        if let Ok(mut guard) = TRAY_CTX.lock() {
            *guard = Some(ctx);
        }
    }

    fn emit_tray_event(ev: TrayEvent) {
        if let Ok(guard) = TRAY_TX.lock() {
            if let Some(tx) = guard.as_ref() {
                let _ = tx.send(ev);
            }
        }
        if let Ok(guard) = TRAY_CTX.lock() {
            if let Some(ctx) = guard.as_ref() {
                ctx.request_repaint();
            }
        }
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: isize,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        match msg {
            WM_HOTKEY => {
                if wparam == HOTKEY_ID as usize {
                    focus_main_window();
                    emit_tray_event(TrayEvent::OpenWindow);
                }
                0
            }
            WM_APP_SET_HOTKEY => {
                let _ = UnregisterHotKey(hwnd, HOTKEY_ID);
                if wparam != 0 {
                    let _ = RegisterHotKey(hwnd, HOTKEY_ID, MOD_CONTROL | MOD_ALT, VK_S);
                }
                0
            }
            WM_TRAY => {
                let event = (lparam as usize) & 0xFFFF;
                if event == WM_LBUTTONUP || event == WM_LBUTTONDBLCLK {
                    focus_main_window();
                    emit_tray_event(TrayEvent::OpenWindow);
                } else if event == WM_RBUTTONUP {
                    let mut pt = POINT::default();
                    GetCursorPos(&mut pt);
                    let mut work = RECT::default();
                    const SPI_GETWORKAREA: u32 = 0x0030;
                    let _ = SystemParametersInfoW(
                        SPI_GETWORKAREA,
                        0,
                        (&mut work as *mut RECT) as *mut core::ffi::c_void,
                        0,
                    );
                    emit_tray_event(TrayEvent::OpenMenu {
                        x: pt.x,
                        y: pt.y,
                        work_right: work.right,
                        work_bottom: work.bottom,
                    });
                }
                0
            }
            WM_DESTROY => {
                let _ = UnregisterHotKey(hwnd, HOTKEY_ID);
                PostQuitMessage(0);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub struct TrayController {
        hwnd: isize,
        icon: isize,
    }

    impl TrayController {
        pub fn start(tx: mpsc::Sender<TrayEvent>, hotkey_enabled: bool) -> Option<Self> {
            if let Ok(mut guard) = TRAY_TX.lock() {
                *guard = Some(tx);
            }
            let (ready_tx, ready_rx) = mpsc::channel::<Option<(isize, isize)>>();
            thread::spawn(move || unsafe {
                let hinst = GetModuleHandleW(ptr::null());
                let class_name = to_wide("CodexSwitchTrayClass");
                let wc = WNDCLASSW {
                    style: 0,
                    lpfn_wnd_proc: tray_wnd_proc,
                    cb_cls_extra: 0,
                    cb_wnd_extra: 0,
                    h_instance: hinst,
                    h_icon: 0,
                    h_cursor: 0,
                    hbr_background: 0,
                    lpsz_menu_name: ptr::null(),
                    lpsz_class_name: class_name.as_ptr(),
                };
                RegisterClassW(&wc);
                let hwnd = CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    class_name.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    0,
                    hinst,
                    ptr::null(),
                );
                if hwnd == 0 {
                    let _ = ready_tx.send(None);
                    return;
                }
                if hotkey_enabled {
                    let _ = RegisterHotKey(hwnd, HOTKEY_ID, MOD_CONTROL | MOD_ALT, VK_S);
                }
                // Load embedded icon resource #1 from assets/app.rc
                let icon = LoadImageW(hinst, 1usize as *const u16, IMAGE_ICON, 16, 16, LR_DEFAULTSIZE);
                let mut nid = Self::make_nid(hwnd, icon);
                nid.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                nid.u_callback_message = WM_TRAY;
                copy_wide_fixed("Codex Switch", &mut nid.sz_tip);
                Shell_NotifyIconW(NIM_ADD, &nid);
                let _ = ready_tx.send(Some((hwnd, icon)));

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                let _ = UnregisterHotKey(hwnd, HOTKEY_ID);
                Shell_NotifyIconW(NIM_DELETE, &nid);
            });
            let (hwnd, icon) = ready_rx.recv_timeout(Duration::from_secs(2)).ok()??;
            Some(Self { hwnd, icon })
        }

        pub fn set_hotkey(&self, enabled: bool) {
            unsafe {
                PostMessageW(self.hwnd, WM_APP_SET_HOTKEY, if enabled { 1 } else { 0 }, 0);
            }
        }

        fn make_nid(hwnd: isize, icon: isize) -> NOTIFYICONDATAW {
            NOTIFYICONDATAW {
                cb_size: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                h_wnd: hwnd,
                u_id: 1,
                u_flags: 0,
                u_callback_message: WM_TRAY,
                h_icon: icon,
                sz_tip: [0; 128],
                dw_state: 0,
                dw_state_mask: 0,
                sz_info: [0; 256],
                u_timeout_or_version: 0,
                sz_info_title: [0; 64],
                dw_info_flags: 0,
                guid_item: GUID {
                    data1: 0,
                    data2: 0,
                    data3: 0,
                    data4: [0; 8],
                },
                h_balloon_icon: 0,
            }
        }

        pub fn set_tooltip(&self, tip: &str) {
            let mut nid = Self::make_nid(self.hwnd, self.icon);
            nid.u_flags = NIF_TIP;
            copy_wide_fixed(tip, &mut nid.sz_tip);
            unsafe {
                Shell_NotifyIconW(NIM_MODIFY, &nid);
            }
        }

        pub fn show_balloon(&self, title: &str, body: &str) {
            let mut nid = Self::make_nid(self.hwnd, self.icon);
            nid.u_flags = NIF_INFO;
            nid.dw_info_flags = NIIF_INFO;
            copy_wide_fixed(title, &mut nid.sz_info_title);
            copy_wide_fixed(body, &mut nid.sz_info);
            unsafe {
                Shell_NotifyIconW(NIM_MODIFY, &nid);
            }
        }
    }

    impl Drop for TrayController {
        fn drop(&mut self) {
            unsafe {
                let nid = Self::make_nid(self.hwnd, self.icon);
                Shell_NotifyIconW(NIM_DELETE, &nid);
                DestroyWindow(self.hwnd);
            }
        }
    }
}

#[cfg(unix)]
mod unix_sys {
    use super::*;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use std::os::unix::io::AsRawFd;
    use std::sync::OnceLock;

    const LOCK_EX: i32 = 2;
    const LOCK_NB: i32 = 4;
    const SIGTERM: i32 = 15;
    const SIGKILL: i32 = 9;

    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
        fn geteuid() -> u32;
    }

    pub struct SingleInstanceGuard(#[allow(dead_code)] fs::File);

    pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
        let dir = env::var("XDG_RUNTIME_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && p.is_dir())
            .unwrap_or_else(env::temp_dir);
        let uid = unsafe { geteuid() };
        let lock_path = dir.join(format!("codex-switch-{uid}.lock"));
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&lock_path)
            .ok()?;
        let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
        if rc != 0 {
            return None;
        }
        Some(SingleInstanceGuard(file))
    }

    pub struct RunningCodex {
        pub pids: Vec<u32>,
        pub has_desktop: bool,
    }

    pub fn detect_codex_processes() -> RunningCodex {
        let self_pid = std::process::id();
        let mut pids = Vec::new();
        let Ok(entries) = fs::read_dir("/proc") else {
            return RunningCodex {
                pids,
                has_desktop: false,
            };
        };
        for entry in entries.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if pid == self_pid {
                continue;
            }
            let proc_dir = entry.path();
            let comm = fs::read_to_string(proc_dir.join("comm"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            let is_codex = comm == "codex" || comm == "codex-code-mode";
            if !is_codex {
                continue;
            }
            // Skip our own isolated child `codex app-server` processes
            if let Ok(cmdline_bytes) = fs::read(proc_dir.join("cmdline")) {
                let cmdline = String::from_utf8_lossy(&cmdline_bytes);
                if cmdline.contains("app-server") && cmdline.contains("cli_auth_credentials_store") {
                    continue;
                }
            }
            pids.push(pid);
        }
        RunningCodex {
            pids,
            has_desktop: false,
        }
    }

    pub fn close_codex_processes(pids: &[u32]) {
        for &pid in pids {
            if let Ok(p) = i32::try_from(pid) {
                if p > 1 {
                    unsafe {
                        kill(p, SIGTERM);
                    }
                }
            }
        }
    }

    pub fn force_kill_codex_processes(pids: &[u32]) {
        for &pid in pids {
            if let Ok(p) = i32::try_from(pid) {
                if p > 1 {
                    unsafe {
                        kill(p, SIGKILL);
                    }
                }
            }
        }
    }

    pub fn open_url(url: &str) -> Result<(), String> {
        if !url.starts_with("https://") {
            return Err("Refusing to open non-HTTPS URL".to_string());
        }
        Command::new("xdg-open")
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to launch browser via xdg-open: {e}"))
    }

    pub fn launch_app(cmd: &str) -> Result<(), String> {
        Command::new(cmd)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to launch {cmd}: {e}"))
    }

    pub fn https_get_subscription(
        access_token: &str,
        account_id: &str,
    ) -> Result<(u32, String), String> {
        if !account_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            || account_id.is_empty()
        {
            return Err("invalid account_id".to_string());
        }
        if access_token.is_empty()
            || !access_token.bytes().all(|b| b.is_ascii_graphic())
            || access_token.contains('"')
            || access_token.contains('\\')
        {
            return Err("invalid access_token".to_string());
        }
        let mut child = Command::new("curl")
            .args([
                "-sS",
                "--proto",
                "=https",
                "--tlsv1.2",
                "--max-redirs",
                "0",
                "--connect-timeout",
                "8",
                "--max-time",
                "12",
                "--max-filesize",
                "524288",
                "-w",
                "\n%{http_code}",
                "-K",
                "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("curl unavailable: {e}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            let cfg = ZeroizingBuf::new(
                format!(
                    "url = \"https://chatgpt.com/backend-api/subscriptions?account_id={account_id}\"\n\
                     user-agent = \"codex-switch/{APP_VERSION}\"\n\
                     header = \"Authorization: Bearer {access_token}\"\n\
                     header = \"Accept: application/json\"\n\
                     header = \"ChatGPT-Account-ID: {account_id}\"\n\
                     header = \"OpenAI-Beta: codex-1\"\n\
                     header = \"Originator: codex-switch\"\n"
                )
                .into_bytes(),
            );
            let _ = stdin.write_all(cfg.as_slice());
        }

        let output = child
            .wait_with_output()
            .map_err(|e| format!("curl failed: {e}"))?;
        if !output.status.success() {
            return Err("subscription request failed".to_string());
        }
        let raw = String::from_utf8_lossy(&output.stdout);
        let (body, code_str) = raw
            .rsplit_once('\n')
            .ok_or_else(|| "malformed curl response".to_string())?;
        let code = code_str
            .trim()
            .parse::<u32>()
            .map_err(|_| "invalid HTTP status".to_string())?;
        Ok((code, body.to_string()))
    }

    pub fn show_notification(title: &str, body: &str) {
        let _ = Command::new("notify-send")
            .args(["--app-name=Codex Switch", title, body])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }

    pub fn system_prefers_light_theme() -> bool {
        if let Ok(out) = Command::new("gsettings")
            .args(["get", "org.gnome.desktop.interface", "color-scheme"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if out.status.success() {
                let s = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
                if s.contains("prefer-dark") {
                    return false;
                }
                if s.contains("prefer-light") {
                    return true;
                }
            }
        }
        if let Ok(theme) = env::var("GTK_THEME") {
            let lower = theme.to_ascii_lowercase();
            if lower.contains("dark") {
                return false;
            }
            if lower.contains("light") {
                return true;
            }
        }
        false
    }

    pub fn animations_enabled() -> bool {
        static CACHED: OnceLock<bool> = OnceLock::new();
        *CACHED.get_or_init(|| {
            if let Ok(out) = Command::new("gsettings")
                .args(["get", "org.gnome.desktop.interface", "enable-animations"])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
            {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout);
                    if s.trim() == "false" {
                        return false;
                    }
                }
            }
            true
        })
    }

    fn vault_dir() -> Result<PathBuf, String> {
        let paths = AppPaths::resolve()?;
        Ok(paths.local_app_data.join("codex-switch").join("vault"))
    }

    fn vault_file(profile: &str) -> Result<PathBuf, String> {
        validate_profile_name(profile).map_err(str::to_string)?;
        Ok(vault_dir()?.join(format!("{profile}.auth")))
    }

    fn has_secret_service() -> bool {
        env::var("DBUS_SESSION_BUS_ADDRESS")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
    }

    fn secret_tool_store(profile: &str, data: &[u8]) -> bool {
        if !has_secret_service() {
            return false;
        }
        let Ok(mut child) = Command::new("secret-tool")
            .args([
                "store",
                &format!("--label=Codex Switch: {profile}"),
                "application",
                "codex-switch",
                "profile",
                profile,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return false;
        };
        if let Some(mut stdin) = child.stdin.take() {
            if stdin.write_all(data).is_err() {
                let _ = child.kill();
                return false;
            }
        }
        child.wait().is_ok_and(|s| s.success())
    }

    fn secret_tool_lookup(profile: &str) -> Option<ZeroizingBuf> {
        if !has_secret_service() {
            return None;
        }
        let out = Command::new("secret-tool")
            .args(["lookup", "application", "codex-switch", "profile", profile])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if out.status.success() && !out.stdout.is_empty() {
            Some(ZeroizingBuf::new(out.stdout))
        } else {
            None
        }
    }

    fn secret_tool_clear(profile: &str) {
        if !has_secret_service() {
            return;
        }
        let _ = Command::new("secret-tool")
            .args(["clear", "application", "codex-switch", "profile", profile])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    fn secret_tool_list() -> Vec<String> {
        if !has_secret_service() {
            return Vec::new();
        }
        let Ok(out) = Command::new("secret-tool")
            .args(["search", "--all", "application", "codex-switch"])
            .stdin(Stdio::null())
            .output()
        else {
            return Vec::new();
        };
        let mut names = Vec::new();
        // secret-tool writes search metadata to stderr (and sometimes stdout)
        for buf in [&out.stderr, &out.stdout] {
            let text = String::from_utf8_lossy(buf);
            for line in text.lines() {
                if let Some(val) = line.trim().strip_prefix("attribute.profile = ") {
                    let name = val.trim();
                    if validate_profile_name(name).is_ok() {
                        names.push(name.to_string());
                    }
                }
            }
        }
        names
    }

    fn secure_remove_file(path: &Path) -> Result<(), String> {
        if !path.exists() && fs::symlink_metadata(path).is_err() {
            return Ok(());
        }
        if is_symlink_or_reparse(path) {
            return Err(format!("Refusing to delete symlink: {}", path.display()));
        }
        if let Ok(meta) = fs::metadata(path) {
            let zeros = vec![0u8; meta.len().min(64 * 1024) as usize];
            let _ = fs::write(path, zeros);
        }
        fs::remove_file(path).map_err(|e| e.to_string())
    }

    pub fn cred_save_profile(profile: &str, data: &[u8]) -> Result<(), String> {
        validate_profile_name(profile).map_err(str::to_string)?;
        let path = vault_file(profile)?;
        if secret_tool_store(profile, data) {
            let _ = secure_remove_file(&path);
            return Ok(());
        }
        // Fallback: mode-0700 dir + mode-0600 file (matches ~/.codex/auth.json permissions)
        let dir = vault_dir()?;
        fs::create_dir_all(&dir).map_err(|e| format!("Failed to create vault dir: {e}"))?;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        if is_symlink_or_reparse(&path) {
            return Err("Refusing to overwrite vault symlink".to_string());
        }
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| format!("Failed to open vault file: {e}"))?;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        f.write_all(data)
            .map_err(|e| format!("Failed to write vault file: {e}"))
    }

    pub fn cred_load_profile(profile: &str) -> Result<Option<ZeroizingBuf>, String> {
        validate_profile_name(profile).map_err(str::to_string)?;
        if let Some(buf) = secret_tool_lookup(profile) {
            return Ok(Some(buf));
        }
        let path = vault_file(profile)?;
        if !path.exists() {
            return Ok(None);
        }
        if is_symlink_or_reparse(&path) {
            return Err("Refusing to read vault symlink".to_string());
        }
        let bytes = fs::read(&path).map_err(|e| format!("Failed to read vault file: {e}"))?;
        Ok(Some(ZeroizingBuf::new(bytes)))
    }

    pub fn cred_delete_profile(profile: &str) -> Result<(), String> {
        validate_profile_name(profile).map_err(str::to_string)?;
        secret_tool_clear(profile);
        let path = vault_file(profile)?;
        secure_remove_file(&path)
    }

    pub fn cred_list_profiles() -> Result<Vec<String>, String> {
        let mut names = secret_tool_list();
        if let Ok(dir) = vault_dir() {
            if let Ok(entries) = fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let fname = entry.file_name().to_string_lossy().to_string();
                    if let Some(stem) = fname.strip_suffix(".auth") {
                        if validate_profile_name(stem).is_ok() {
                            names.push(stem.to_string());
                        }
                    }
                }
            }
        }
        names.sort();
        names.dedup();
        Ok(names)
    }
}

// ---------------------------------------------------------------------------
// Antigravity Profile Backend (merged from heavenlytalisman/agy-switch)
// ---------------------------------------------------------------------------

mod agy {
    use super::*;

    #[cfg_attr(not(windows), allow(dead_code))]
    const LIVE_CRED_TARGETS: [&str; 2] = ["gemini:antigravity-unified", "gemini:antigravity"];
    #[cfg_attr(not(windows), allow(dead_code))]
    const SNAPSHOT_PREFIX: &str = "antigravity-launcher:";

    #[derive(Clone, Debug)]
    pub struct AgyProfile {
        pub name: String,
        #[cfg_attr(not(windows), allow(dead_code))]
        pub dir: PathBuf,
        pub account: String,
        pub login: Option<String>,
        pub label: String,
        pub note: String,
        pub last_used: Option<SystemTime>,
    }

    impl AgyProfile {
        pub fn email_display(&self) -> &str {
            self.login
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(self.account.as_str())
        }
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub struct AgySnapshot {
        pub user: String,
        pub email: String,
        pub blob: ZeroizingBuf,
    }

    pub fn strip_antigravity_prefix(name: &str) -> Option<&str> {
        const PREFIX: &str = "Antigravity";
        name.get(..PREFIX.len())
            .filter(|p| p.eq_ignore_ascii_case(PREFIX))
            .map(|_| &name[PREFIX.len()..])
    }

    pub fn is_launchable(name: &str) -> bool {
        strip_antigravity_prefix(name)
            .map(|rest| rest.is_empty() || rest.chars().all(|c| c.is_ascii_digit()))
            .unwrap_or(false)
    }

    pub fn profile_order(name: &str) -> (u8, u32) {
        match strip_antigravity_prefix(name) {
            Some("") => (0, 0),
            Some(rest) => (1, rest.parse::<u32>().unwrap_or(u32::MAX)),
            None => (1, u32::MAX),
        }
    }

    pub fn next_profile_name(profiles: &[AgyProfile]) -> String {
        let max = profiles
            .iter()
            .filter_map(|p| {
                strip_antigravity_prefix(&p.name)
                    .filter(|r| !r.is_empty())
                    .and_then(|r| r.parse::<u32>().ok())
            })
            .max()
            .unwrap_or(1);
        format!("Antigravity{}", max + 1)
    }

    pub fn format_relative_time(when: SystemTime, now: SystemTime) -> String {
        let secs = now.duration_since(when).unwrap_or_default().as_secs();
        if secs < 60 {
            "just now".to_string()
        } else if secs < 3600 {
            format!("{}m ago", secs / 60)
        } else if secs < 86400 {
            format!("{}h ago", secs / 3600)
        } else {
            format!("{}d ago", secs / 86400)
        }
    }

    pub fn json_string_value(raw: &str, quoted_key: &str) -> Option<String> {
        let after_key = &raw[raw.find(quoted_key)? + quoted_key.len()..];
        let after_colon = after_key[after_key.find(':')? + 1..].trim_start();
        let value = after_colon.strip_prefix('"')?;
        let end = value.find('"')?;
        Some(value[..end].to_string())
    }

    pub fn account_from_storage(raw: &str) -> Option<String> {
        json_string_value(raw, "\"agy.onboarding.lastLoginUsername\"")
    }

    pub fn cred_email(blob: &[u8]) -> Option<String> {
        let text = String::from_utf8_lossy(blob);
        json_string_value(&text, "\"id_token_email\"")
    }

    pub fn state_dir() -> Option<PathBuf> {
        #[cfg(windows)]
        {
            let local = env::var("LOCALAPPDATA").ok().filter(|v| !v.trim().is_empty())?;
            let p = PathBuf::from(local);
            p.is_absolute().then(|| p.join("AntigravityLauncher"))
        }
        #[cfg(not(windows))]
        {
            let home = env::var("HOME").ok().filter(|v| !v.trim().is_empty())?;
            let p = PathBuf::from(home);
            p.is_absolute().then(|| p.join(".local").join("share").join("AntigravityLauncher"))
        }
    }

    pub fn labels_file() -> Option<PathBuf> {
        Some(state_dir()?.join("labels.txt"))
    }

    pub fn notes_file() -> Option<PathBuf> {
        Some(state_dir()?.join("notes.txt"))
    }

    pub fn order_file() -> Option<PathBuf> {
        Some(state_dir()?.join("order.txt"))
    }

    pub fn active_file() -> Option<PathBuf> {
        Some(state_dir()?.join("active.txt"))
    }

    pub fn peek_active() -> Option<String> {
        let name = fs::read_to_string(active_file()?).ok()?.trim().to_string();
        is_launchable(&name).then_some(name)
    }

    pub fn set_active(profile: &str) {
        if let Some(dir) = state_dir() {
            let _ = fs::create_dir_all(&dir).and_then(|_| fs::write(dir.join("active.txt"), profile));
        }
    }

    pub fn clear_active() {
        if let Some(path) = active_file() {
            let _ = fs::remove_file(path);
        }
    }

    pub fn read_labels() -> BTreeMap<String, String> {
        labels_file().map(|p| load_kv_map(&p)).unwrap_or_default()
    }

    pub fn write_label(profile: &str, raw_label: &str) -> Result<(), String> {
        let path = labels_file().ok_or_else(|| "AntigravityLauncher state dir unavailable".to_string())?;
        let mut labels = read_labels();
        let label = sanitize_label(raw_label);
        if label.is_empty() || label == profile {
            labels.remove(profile);
        } else {
            labels.insert(profile.to_string(), label);
        }
        save_kv_map(&path, &labels)
    }

    pub fn read_notes() -> BTreeMap<String, String> {
        notes_file().map(|p| load_kv_map(&p)).unwrap_or_default()
    }

    pub fn write_note(profile: &str, raw_note: &str) -> Result<(), String> {
        let path = notes_file().ok_or_else(|| "AntigravityLauncher state dir unavailable".to_string())?;
        let mut notes = read_notes();
        let note = sanitize_label(raw_note);
        if note.is_empty() {
            notes.remove(profile);
        } else {
            notes.insert(profile.to_string(), note);
        }
        save_kv_map(&path, &notes)
    }

    pub fn read_order() -> Vec<String> {
        order_file().map(|p| load_order(&p)).unwrap_or_default()
    }

    pub fn write_order(order: &[String]) {
        if let Some(path) = order_file() {
            save_order(&path, order);
        }
    }

    #[cfg(windows)]
    fn snapshot_target(profile: &str) -> String {
        format!("{SNAPSHOT_PREFIX}{profile}")
    }

    #[cfg(windows)]
    pub fn cred_read_live() -> Option<AgySnapshot> {
        LIVE_CRED_TARGETS.iter().find_map(|target| {
            let (user, blob) = win32::cred_read_with_user(target).ok()??;
            if blob.is_empty() {
                return None;
            }
            let email = cred_email(blob.as_slice()).unwrap_or_default();
            Some(AgySnapshot { user, email, blob })
        })
    }

    #[cfg(not(windows))]
    pub fn cred_read_live() -> Option<AgySnapshot> {
        None
    }

    #[cfg(windows)]
    pub fn cred_write_live(snap: &AgySnapshot) -> bool {
        let primary = win32::cred_write_with_user(LIVE_CRED_TARGETS[0], &snap.user, snap.blob.as_slice()).is_ok();
        let legacy = win32::cred_write_with_user(LIVE_CRED_TARGETS[1], &snap.user, snap.blob.as_slice()).is_ok();
        primary || legacy
    }

    #[cfg(windows)]
    pub fn clear_live_credential() {
        for target in LIVE_CRED_TARGETS {
            let _ = win32::cred_delete_raw(target);
        }
    }

    #[cfg(not(windows))]
    pub fn clear_live_credential() {}

    #[cfg(windows)]
    pub fn read_snapshot(profile: &str) -> Option<AgySnapshot> {
        let target = snapshot_target(profile);
        let (user, blob) = win32::cred_read_with_user(&target).ok()??;
        if blob.is_empty() {
            return None;
        }
        let email = cred_email(blob.as_slice()).unwrap_or_default();
        Some(AgySnapshot { user, email, blob })
    }

    #[cfg(not(windows))]
    pub fn read_snapshot(_profile: &str) -> Option<AgySnapshot> {
        None
    }

    #[cfg(windows)]
    pub fn snapshot_live_credential(profile: &str) -> Result<(), String> {
        if !is_launchable(profile) {
            return Err("Invalid Antigravity profile name".to_string());
        }
        let snap = cred_read_live().ok_or_else(|| "No live Antigravity login found".to_string())?;
        win32::cred_write_with_user(&snapshot_target(profile), &snap.user, snap.blob.as_slice())
    }

    #[cfg(not(windows))]
    pub fn snapshot_live_credential(_profile: &str) -> Result<(), String> {
        Err("Antigravity switching is currently Windows-only".to_string())
    }

    #[cfg(windows)]
    pub fn restore_snapshot(profile: &str) -> bool {
        read_snapshot(profile).is_some_and(|snap| cred_write_live(&snap))
    }

    #[cfg(not(windows))]
    pub fn restore_snapshot(_profile: &str) -> bool {
        false
    }

    #[cfg(windows)]
    pub fn delete_snapshot(profile: &str) {
        let _ = win32::cred_delete_raw(&snapshot_target(profile));
    }

    #[cfg(not(windows))]
    pub fn delete_snapshot(_profile: &str) {}

    pub fn should_clear_live_for_unsaved(profile_account: &str, live: Option<&AgySnapshot>) -> bool {
        let Some(snap) = live else {
            return false;
        };
        snap.email.is_empty() || !snap.email.eq_ignore_ascii_case(profile_account)
    }

    fn is_real_profile_dir(dir: &Path) -> bool {
        dir.join("app_storage.json").exists()
            || dir.join("Preferences").exists()
            || dir.join("Local State").exists()
    }

    fn read_account(dir: &Path) -> Option<String> {
        let raw = fs::read_to_string(dir.join("app_storage.json")).ok()?;
        account_from_storage(&raw)
    }

    fn read_last_used(dir: &Path) -> Option<SystemTime> {
        const MARKERS: [&str; 4] = [
            "app_storage.json",
            "Preferences",
            "window_state.json",
            "logs/main.log",
        ];
        MARKERS
            .iter()
            .filter_map(|rel| fs::metadata(dir.join(rel)).ok()?.modified().ok())
            .max()
    }

    fn filter_phantom_default(profiles: &mut Vec<AgyProfile>, labels: &BTreeMap<String, String>) {
        let has_numbered = profiles
            .iter()
            .any(|p| strip_antigravity_prefix(&p.name).is_some_and(|r| !r.is_empty()));
        if !has_numbered {
            return;
        }
        let numbered_accounts: Vec<String> = profiles
            .iter()
            .filter(|p| strip_antigravity_prefix(&p.name).is_some_and(|r| !r.is_empty()))
            .map(|p| p.account.to_ascii_lowercase())
            .collect();
        profiles.retain(|p| {
            let is_bare_default = strip_antigravity_prefix(&p.name) == Some("");
            if !is_bare_default || p.login.is_some() || labels.contains_key(&p.name) {
                return true;
            }
            let acc = p.account.to_ascii_lowercase();
            acc != "(not signed in)" && !numbered_accounts.contains(&acc)
        });
    }

    pub fn apply_auto_labels(profiles: &mut [AgyProfile], custom_labels: &BTreeMap<String, String>) {
        let mut used: HashSet<String> = HashSet::new();
        for p in profiles.iter() {
            if custom_labels
                .get(&p.name)
                .is_some_and(|l| !l.trim().is_empty())
            {
                used.insert(p.label.to_ascii_lowercase());
            }
        }
        for p in profiles.iter_mut() {
            if custom_labels
                .get(&p.name)
                .is_some_and(|l| !l.trim().is_empty())
            {
                continue;
            }
            let email = p.email_display();
            let Some((local, domain)) = email.split_once('@') else {
                continue;
            };
            let base: String = local
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
                .take(28)
                .collect();
            if base.is_empty() {
                continue;
            }
            let candidate = if !used.contains(&base.to_ascii_lowercase()) {
                base
            } else {
                let dom_root: String = domain
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
                    .take(12)
                    .collect();
                let with_dom = if !dom_root.is_empty() {
                    format!("{base}-{dom_root}")
                } else {
                    String::new()
                };
                if !with_dom.is_empty() && !used.contains(&with_dom.to_ascii_lowercase()) {
                    with_dom
                } else {
                    let mut n = 2u32;
                    loop {
                        let numbered = format!("{base}-{n}");
                        if !used.contains(&numbered.to_ascii_lowercase()) {
                            break numbered;
                        }
                        n += 1;
                    }
                }
            };
            used.insert(candidate.to_ascii_lowercase());
            p.label = candidate;
        }
    }

    #[cfg(windows)]
    pub fn discover_profiles() -> Vec<AgyProfile> {
        let Ok(appdata) = env::var("APPDATA") else {
            return Vec::new();
        };
        let appdata_path = PathBuf::from(&appdata);
        if !appdata_path.is_absolute() {
            return Vec::new();
        }
        let labels = read_labels();
        let notes = read_notes();
        let order = read_order();
        let mut profiles = Vec::new();
        if let Ok(entries) = fs::read_dir(&appdata_path) {
            for entry in entries.flatten() {
                if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                if !is_launchable(&name) {
                    continue;
                }
                let dir = entry.path();
                let login = read_snapshot(&name)
                    .map(|s| s.email)
                    .filter(|e| !e.is_empty());
                if !is_real_profile_dir(&dir) && login.is_none() {
                    continue;
                }
                let account = read_account(&dir).unwrap_or_else(|| "(not signed in)".to_string());
                let label = labels
                    .get(&name)
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| name.clone());
                let note = notes.get(&name).cloned().unwrap_or_default();
                let last_used = read_last_used(&dir);
                profiles.push(AgyProfile {
                    name,
                    dir,
                    account,
                    login,
                    label,
                    note,
                    last_used,
                });
            }
        }
        profiles.sort_by_key(|p| profile_order(&p.name));
        filter_phantom_default(&mut profiles, &labels);
        apply_auto_labels(&mut profiles, &labels);
        if !order.is_empty() {
            profiles.sort_by_key(|p| {
                order
                    .iter()
                    .position(|n| n == &p.name)
                    .unwrap_or(usize::MAX)
            });
        }
        profiles
    }

    #[cfg(not(windows))]
    pub fn discover_profiles() -> Vec<AgyProfile> {
        let Some(cfg_root) = linux_config_root() else {
            return Vec::new();
        };
        let labels = read_labels();
        let notes = read_notes();
        let order = read_order();
        let mut profiles = Vec::new();
        if let Ok(entries) = fs::read_dir(&cfg_root) {
            for entry in entries.flatten() {
                if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_string();
                if !is_launchable(&name) {
                    continue;
                }
                let dir = entry.path();
                let login = read_snapshot(&name)
                    .map(|s| s.email)
                    .filter(|e| !e.is_empty());
                if !is_real_profile_dir(&dir) && login.is_none() {
                    continue;
                }
                let account = read_account(&dir).unwrap_or_else(|| "(not signed in)".to_string());
                let label = labels
                    .get(&name)
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| name.clone());
                let note = notes.get(&name).cloned().unwrap_or_default();
                let last_used = read_last_used(&dir);
                profiles.push(AgyProfile {
                    name,
                    dir,
                    account,
                    login,
                    label,
                    note,
                    last_used,
                });
            }
        }
        profiles.sort_by_key(|p| profile_order(&p.name));
        filter_phantom_default(&mut profiles, &labels);
        apply_auto_labels(&mut profiles, &labels);
        if !order.is_empty() {
            profiles.sort_by_key(|p| {
                order
                    .iter()
                    .position(|n| n == &p.name)
                    .unwrap_or(usize::MAX)
            });
        }
        profiles
    }

    #[cfg(not(windows))]
    fn linux_config_root() -> Option<PathBuf> {
        if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
            let p = PathBuf::from(xdg.trim());
            if p.is_absolute() {
                return Some(p);
            }
        }
        let home = env::var("HOME").ok().filter(|v| !v.trim().is_empty())?;
        let p = PathBuf::from(home);
        p.is_absolute().then(|| p.join(".config"))
    }

    #[cfg(windows)]
    pub fn profile_dir(name: &str) -> Option<PathBuf> {
        if !is_launchable(name) {
            return None;
        }
        let appdata = env::var("APPDATA").ok().filter(|v| !v.trim().is_empty())?;
        let p = PathBuf::from(appdata);
        p.is_absolute().then(|| p.join(name))
    }

    #[cfg(not(windows))]
    pub fn profile_dir(name: &str) -> Option<PathBuf> {
        if !is_launchable(name) {
            return None;
        }
        Some(linux_config_root()?.join(name))
    }

    pub fn remove_profile_data(name: &str) -> Result<(), String> {
        let dir = profile_dir(name).ok_or_else(|| "Invalid Antigravity profile name".to_string())?;
        safe_remove_path(&dir)?;
        delete_snapshot(name);
        let _ = write_label(name, "");
        let _ = write_note(name, "");
        Ok(())
    }

    #[cfg(windows)]
    pub fn require_exe() -> Result<PathBuf, String> {
        let local = env::var("LOCALAPPDATA")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| "LOCALAPPDATA not set".to_string())?;
        let exe = PathBuf::from(local)
            .join("Programs")
            .join("Antigravity")
            .join("Antigravity.exe");
        if exe.is_file() {
            Ok(exe)
        } else {
            Err(format!("Antigravity.exe not found at {}", exe.display()))
        }
    }

    #[cfg(windows)]
    pub fn launch_dir(dir: &Path) -> Result<(), String> {
        let exe = require_exe()?;
        Command::new(&exe)
            .arg(format!("--user-data-dir={}", dir.display()))
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to launch Antigravity: {e}"))
    }

    #[cfg(not(windows))]
    pub fn launch_dir(dir: &Path) -> Result<(), String> {
        let cmd = env::var("ANTIGRAVITY_CMD")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "antigravity".to_string());
        Command::new(&cmd)
            .arg(format!("--user-data-dir={}", dir.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("Failed to launch Antigravity ({cmd}): {e}"))
    }

    #[cfg(unix)]
    pub fn detect_pids(sync_ide: bool) -> Vec<u32> {
        let self_pid = std::process::id();
        let mut pids = Vec::new();
        let Ok(entries) = fs::read_dir("/proc") else {
            return pids;
        };
        for entry in entries.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
                continue;
            };
            if pid == self_pid {
                continue;
            }
            let comm = fs::read_to_string(entry.path().join("comm"))
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            if comm == "antigravity" || (sync_ide && comm == "antigravity-ide") {
                pids.push(pid);
            }
        }
        pids
    }

    #[cfg(windows)]
    pub fn is_running(sync_ide: bool) -> bool {
        !win32::detect_antigravity_pids(sync_ide).is_empty()
    }

    #[cfg(unix)]
    pub fn is_running(sync_ide: bool) -> bool {
        !detect_pids(sync_ide).is_empty()
    }

    #[cfg(windows)]
    pub fn has_existing_install_or_data() -> bool {
        state_dir().is_some_and(|d| d.exists()) || require_exe().is_ok()
    }

    #[cfg(not(windows))]
    pub fn has_existing_install_or_data() -> bool {
        state_dir().is_some_and(|d| d.exists())
            || linux_config_root().is_some_and(|r| r.join("Antigravity").exists())
    }

    pub fn count_local_sessions() -> usize {
        let home = env::var("USERPROFILE")
            .or_else(|_| env::var("HOME"))
            .ok()
            .map(PathBuf::from);
        let Some(conv_dir) = home.map(|h| h.join(".gemini").join("antigravity").join("conversations"))
        else {
            return 0;
        };
        fs::read_dir(conv_dir)
            .map(|rd| rd.flatten().count())
            .unwrap_or(0)
    }
}

fn count_codex_sessions(codex_home: &Path) -> usize {
    fn walk(dir: &Path, depth: u8) -> usize {
        if depth > 4 {
            return 0;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return 0;
        };
        let mut total = 0usize;
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                total += walk(&p, depth + 1);
            } else if p.extension().and_then(|e| e.to_str()) == Some("jsonl") {
                total += 1;
            }
        }
        total
    }
    walk(&codex_home.join("sessions"), 0)
}

fn encode_metadata_bundle(
    codex_labels: &BTreeMap<String, String>,
    codex_notes: &BTreeMap<String, String>,
    codex_order: &[String],
    agy_labels: &BTreeMap<String, String>,
    agy_notes: &BTreeMap<String, String>,
    agy_order: &[String],
) -> String {
    let mut out = String::from("# Codex Switch metadata backup (no credentials or tokens)\n");
    for (k, v) in codex_labels {
        out.push_str(&format!("codex.label.{k}={}\n", sanitize_label(v)));
    }
    for (k, v) in codex_notes {
        out.push_str(&format!("codex.note.{k}={}\n", sanitize_label(v)));
    }
    if !codex_order.is_empty() {
        out.push_str(&format!("codex.order={}\n", codex_order.join(",")));
    }
    for (k, v) in agy_labels {
        out.push_str(&format!("agy.label.{k}={}\n", sanitize_label(v)));
    }
    for (k, v) in agy_notes {
        out.push_str(&format!("agy.note.{k}={}\n", sanitize_label(v)));
    }
    if !agy_order.is_empty() {
        out.push_str(&format!("agy.order={}\n", agy_order.join(",")));
    }
    out
}

fn apply_metadata_bundle(
    content: &str,
    codex_labels: &mut BTreeMap<String, String>,
    codex_notes: &mut BTreeMap<String, String>,
    codex_order: &mut Vec<String>,
    agy_labels: &mut BTreeMap<String, String>,
    agy_notes: &mut BTreeMap<String, String>,
    agy_order: &mut Vec<String>,
) -> usize {
    let mut imported = 0usize;
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = sanitize_label(v);
        if let Some(id) = k.strip_prefix("codex.label.") {
            if validate_profile_name(id).is_ok() && !v.is_empty() {
                codex_labels.insert(id.to_string(), v);
                imported += 1;
            }
        } else if let Some(id) = k.strip_prefix("codex.note.") {
            if validate_profile_name(id).is_ok() && !v.is_empty() {
                codex_notes.insert(id.to_string(), v);
                imported += 1;
            }
        } else if k == "codex.order" {
            let list: Vec<String> = v
                .split(',')
                .map(str::trim)
                .filter(|s| validate_profile_name(s).is_ok())
                .map(str::to_string)
                .collect();
            if !list.is_empty() {
                *codex_order = list;
                imported += 1;
            }
        } else if let Some(id) = k.strip_prefix("agy.label.") {
            if agy::is_launchable(id) && !v.is_empty() {
                agy_labels.insert(id.to_string(), v);
                imported += 1;
            }
        } else if let Some(id) = k.strip_prefix("agy.note.") {
            if agy::is_launchable(id) && !v.is_empty() {
                agy_notes.insert(id.to_string(), v);
                imported += 1;
            }
        } else if k == "agy.order" {
            let list: Vec<String> = v
                .split(',')
                .map(str::trim)
                .filter(|s| agy::is_launchable(s))
                .map(str::to_string)
                .collect();
            if !list.is_empty() {
                *agy_order = list;
                imported += 1;
            }
        }
    }
    imported
}

// ---------------------------------------------------------------------------
// Chunked Credential Store (DPAPI via Windows Credential Manager)
// ---------------------------------------------------------------------------

#[cfg_attr(not(windows), allow(dead_code))]
fn encode_cred_chunks(data: &[u8]) -> Result<Vec<ZeroizingBuf>, String> {
    if data.is_empty() {
        let mut buf = Vec::with_capacity(CHUNK_HEADER_LEN);
        buf.extend_from_slice(CHUNK_MAGIC);
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        return Ok(vec![ZeroizingBuf::new(buf)]);
    }
    let total = data.len().div_ceil(CHUNK_DATA_LIMIT);
    let total_u16 = u16::try_from(total).map_err(|_| "auth snapshot too large".to_string())?;
    if total_u16 > MAX_CHUNKS {
        return Err("auth snapshot exceeds chunk limit".to_string());
    }
    let mut chunks = Vec::with_capacity(total);
    for (idx, slice) in data.chunks(CHUNK_DATA_LIMIT).enumerate() {
        let mut buf = Vec::with_capacity(CHUNK_HEADER_LEN + slice.len());
        buf.extend_from_slice(CHUNK_MAGIC);
        buf.extend_from_slice(&total_u16.to_le_bytes());
        buf.extend_from_slice(&(idx as u16).to_le_bytes());
        buf.extend_from_slice(slice);
        chunks.push(ZeroizingBuf::new(buf));
    }
    Ok(chunks)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn parse_chunk_header(blob: &[u8]) -> Option<(u16, u16, &[u8])> {
    if blob.len() < CHUNK_HEADER_LEN || &blob[..4] != CHUNK_MAGIC {
        return None;
    }
    let total = u16::from_le_bytes([blob[4], blob[5]]);
    let idx = u16::from_le_bytes([blob[6], blob[7]]);
    if total == 0 || total > MAX_CHUNKS || idx >= total {
        return None;
    }
    Some((total, idx, &blob[CHUNK_HEADER_LEN..]))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn decode_cred_chunks(chunks: &[ZeroizingBuf]) -> Result<ZeroizingBuf, String> {
    if chunks.is_empty() {
        return Err("no credential chunks".to_string());
    }
    let first = chunks[0].as_slice();
    let Some((total, idx, payload)) = parse_chunk_header(first) else {
        return Ok(ZeroizingBuf::new(first.to_vec()));
    };
    if idx != 0 || chunks.len() != total as usize {
        return Err("incomplete or corrupted credential chunks".to_string());
    }
    let mut out = Vec::with_capacity(total as usize * CHUNK_DATA_LIMIT);
    out.extend_from_slice(payload);
    for (expected_idx, chunk) in chunks.iter().enumerate().skip(1) {
        let Some((t, i, data)) = parse_chunk_header(chunk.as_slice()) else {
            return Err("corrupted continuation chunk".to_string());
        };
        if t != total || i as usize != expected_idx {
            return Err("mismatched chunk sequence".to_string());
        }
        out.extend_from_slice(data);
    }
    Ok(ZeroizingBuf::new(out))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn cred_target_base(profile: &str) -> String {
    format!("{CRED_PREFIX}{profile}")
}

#[cfg_attr(not(windows), allow(dead_code))]
fn cred_target_chunk(profile: &str, idx: u16) -> String {
    if idx == 0 {
        cred_target_base(profile)
    } else {
        format!("{CRED_PREFIX}{profile}:{idx}")
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn parse_profile_from_target(target: &str) -> Option<&str> {
    let rest = target.strip_prefix(CRED_PREFIX)?;
    if rest.contains(':') {
        return None;
    }
    validate_profile_name(rest).ok()?;
    Some(rest)
}

#[cfg(windows)]
fn cred_save_profile(profile: &str, data: &[u8]) -> Result<(), String> {
    validate_profile_name(profile).map_err(str::to_string)?;
    let chunks = encode_cred_chunks(data)?;
    let old_total = match win32::cred_read_raw(&cred_target_base(profile))? {
        Some(existing) => parse_chunk_header(existing.as_slice())
            .map(|(t, _, _)| t)
            .unwrap_or(1),
        None => 0,
    };
    for (idx, chunk) in chunks.iter().enumerate() {
        let target = cred_target_chunk(profile, idx as u16);
        win32::cred_write_raw(&target, chunk.as_slice())?;
    }
    let new_total = chunks.len() as u16;
    for idx in new_total..old_total {
        let _ = win32::cred_delete_raw(&cred_target_chunk(profile, idx));
    }
    Ok(())
}

#[cfg(windows)]
fn cred_load_profile(profile: &str) -> Result<Option<ZeroizingBuf>, String> {
    validate_profile_name(profile).map_err(str::to_string)?;
    let Some(first) = win32::cred_read_raw(&cred_target_base(profile))? else {
        return Ok(None);
    };
    let Some((total, idx, _)) = parse_chunk_header(first.as_slice()) else {
        return Ok(Some(first));
    };
    if idx != 0 {
        return Err("corrupted base credential chunk".to_string());
    }
    let mut chunks = Vec::with_capacity(total as usize);
    chunks.push(first);
    for i in 1..total {
        let Some(c) = win32::cred_read_raw(&cred_target_chunk(profile, i))? else {
            return Err(format!("missing credential chunk {i}/{total}"));
        };
        chunks.push(c);
    }
    decode_cred_chunks(&chunks).map(Some)
}

#[cfg(windows)]
fn cred_delete_profile(profile: &str) -> Result<(), String> {
    validate_profile_name(profile).map_err(str::to_string)?;
    let base = cred_target_base(profile);
    if let Ok(Some(first)) = win32::cred_read_raw(&base) {
        if let Some((total, _, _)) = parse_chunk_header(first.as_slice()) {
            for i in 1..total {
                let _ = win32::cred_delete_raw(&cred_target_chunk(profile, i));
            }
        }
    }
    let _ = win32::cred_delete_raw(&base)?;
    let prefix = format!("{base}:");
    if let Ok(targets) = win32::cred_enumerate_targets(&format!("{prefix}*")) {
        for t in targets {
            if t.starts_with(&prefix) {
                let _ = win32::cred_delete_raw(&t);
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn cred_list_profiles() -> Result<Vec<String>, String> {
    let targets = win32::cred_enumerate_targets(&format!("{CRED_PREFIX}*"))?;
    let mut names: Vec<String> = targets
        .iter()
        .filter_map(|t| parse_profile_from_target(t).map(str::to_string))
        .collect();
    names.sort();
    names.dedup();
    Ok(names)
}

#[cfg(unix)]
fn cred_save_profile(profile: &str, data: &[u8]) -> Result<(), String> {
    unix_sys::cred_save_profile(profile, data)
}

#[cfg(unix)]
fn cred_load_profile(profile: &str) -> Result<Option<ZeroizingBuf>, String> {
    unix_sys::cred_load_profile(profile)
}

#[cfg(unix)]
fn cred_delete_profile(profile: &str) -> Result<(), String> {
    unix_sys::cred_delete_profile(profile)
}

#[cfg(unix)]
fn cred_list_profiles() -> Result<Vec<String>, String> {
    unix_sys::cred_list_profiles()
}

// ---------------------------------------------------------------------------
// Path safety, validation, settings, and flat metadata files
// ---------------------------------------------------------------------------

fn validate_profile_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("Profile name cannot be empty");
    }
    if name.len() > 64 {
        return Err("Profile name must be 64 characters or fewer");
    }
    if name.starts_with('.') || name.ends_with('.') || name.starts_with('-') || name.ends_with('-')
    {
        return Err("Profile name cannot start or end with '.' or '-'");
    }
    if name.contains("..") {
        return Err("Profile name cannot contain '..'");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err("Profile name may only contain letters, digits, '.', '-', '_'");
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    const RESERVED: [&str; 22] = [
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
        "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    if RESERVED.contains(&stem.as_str()) {
        return Err("Profile name is a reserved Windows device name");
    }
    Ok(())
}

fn sanitize_label(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\t')
        .collect();
    cleaned.trim().chars().take(80).collect()
}

fn slugify_profile_name(input: &str) -> String {
    let mut out = String::new();
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch.to_ascii_lowercase());
        } else if ch == '@' || ch.is_whitespace() {
            if !out.ends_with('-') && !out.is_empty() {
                out.push('-');
            }
        }
    }
    while out.contains("..") {
        out = out.replace("..", ".");
    }
    let trimmed = out.trim_matches(|c| c == '.' || c == '-').to_string();
    let capped: String = trimmed.chars().take(48).collect();
    let capped = capped.trim_matches(|c| c == '.' || c == '-').to_string();
    if validate_profile_name(&capped).is_ok() {
        capped
    } else {
        "account".to_string()
    }
}

fn resolve_auto_profile_name(info: &AuthInfo, existing: &[ProfileEntry]) -> String {
    // Re-logging into the exact same workspace updates the existing profile instead of duplicating.
    if let Some(acc_id) = info.account_id.as_deref() {
        if let Some(found) = existing
            .iter()
            .find(|p| p.info.account_id.as_deref() == Some(acc_id))
        {
            return found.name.clone();
        }
    }

    let base = if let Some(email) = &info.email {
        slugify_profile_name(email.split('@').next().unwrap_or(email))
    } else {
        format!("account-{}", existing.len() + 1)
    };

    let taken = |cand: &str| existing.iter().any(|p| p.name.eq_ignore_ascii_case(cand));
    if !taken(&base) {
        return base;
    }

    // Same email, different workspace/account_id: disambiguate with plan name first, then numeric suffix.
    if let Some(plan) = &info.plan {
        let plan_slug = slugify_profile_name(plan);
        let with_plan = slugify_profile_name(&format!("{base}-{plan_slug}"));
        if !taken(&with_plan) {
            return with_plan;
        }
        for n in 2..=99 {
            let cand = slugify_profile_name(&format!("{with_plan}-{n}"));
            if !taken(&cand) {
                return cand;
            }
        }
    }

    for n in 2..=99 {
        let cand = slugify_profile_name(&format!("{base}-{n}"));
        if !taken(&cand) {
            return cand;
        }
    }
    format!("account-{}", now_unix_secs())
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ThemeMode {
    System,
    Dark,
    Light,
}

impl ThemeMode {
    fn as_str(self) -> &'static str {
        match self {
            ThemeMode::System => "system",
            ThemeMode::Dark => "dark",
            ThemeMode::Light => "light",
        }
    }

    fn from_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "system" => ThemeMode::System,
            "light" => ThemeMode::Light,
            _ => ThemeMode::Dark,
        }
    }

    fn is_light(self) -> bool {
        match self {
            ThemeMode::Dark => false,
            ThemeMode::Light => true,
            ThemeMode::System => {
                #[cfg(windows)]
                {
                    win32::system_prefers_light_theme()
                }
                #[cfg(unix)]
                {
                    unix_sys::system_prefers_light_theme()
                }
                #[cfg(not(any(windows, unix)))]
                {
                    false
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
struct AppSettings {
    auto_poll: bool,
    auto_reset: bool,
    low_alert_pct: u8, // 0 = off, else 10 / 20 / 30
    tray_enabled: bool,
    close_to_tray: bool,
    start_minimized: bool,
    ui_scale_pct: u8, // 80 / 85 / 90 / 100
    theme_mode: ThemeMode,
    show_antigravity: bool,
    sync_agy_ide: bool,
    global_hotkey: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            auto_poll: true,
            auto_reset: false,
            low_alert_pct: 20,
            tray_enabled: true,
            close_to_tray: true,
            start_minimized: false,
            ui_scale_pct: 100,
            theme_mode: ThemeMode::Dark,
            show_antigravity: false,
            sync_agy_ide: true,
            global_hotkey: false,
        }
    }
}

impl AppSettings {
    fn load(path: &Path) -> Self {
        let mut s = Self::default();
        let mut has_agy_key = false;
        if let Ok(content) = fs::read_to_string(path) {
            for line in content.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    match k.trim() {
                        "auto_poll" => s.auto_poll = v.trim() == "1",
                        "auto_reset" => s.auto_reset = v.trim() == "1",
                        "low_alert_pct" => {
                            if let Ok(n) = v.trim().parse::<u8>() {
                                if n <= 50 {
                                    s.low_alert_pct = n;
                                }
                            }
                        }
                        "tray_enabled" => s.tray_enabled = v.trim() == "1",
                        "close_to_tray" => s.close_to_tray = v.trim() == "1",
                        "start_minimized" => s.start_minimized = v.trim() == "1",
                        "ui_scale_pct" => {
                            if let Ok(n) = v.trim().parse::<u8>() {
                                if (75..=125).contains(&n) {
                                    s.ui_scale_pct = n;
                                }
                            }
                        }
                        "theme" => s.theme_mode = ThemeMode::from_str(v),
                        "show_antigravity" => {
                            s.show_antigravity = v.trim() == "1";
                            has_agy_key = true;
                        }
                        "sync_agy_ide" => s.sync_agy_ide = v.trim() == "1",
                        "global_hotkey" => s.global_hotkey = v.trim() == "1",
                        _ => {}
                    }
                }
            }
        }
        if !has_agy_key && agy::has_existing_install_or_data() {
            s.show_antigravity = true;
        }
        s
    }

    fn save(&self, path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let body = format!(
            "auto_poll={}\nauto_reset={}\nlow_alert_pct={}\ntray_enabled={}\nclose_to_tray={}\nstart_minimized={}\nui_scale_pct={}\ntheme={}\nshow_antigravity={}\nsync_agy_ide={}\nglobal_hotkey={}\n",
            if self.auto_poll { 1 } else { 0 },
            if self.auto_reset { 1 } else { 0 },
            self.low_alert_pct,
            if self.tray_enabled { 1 } else { 0 },
            if self.close_to_tray { 1 } else { 0 },
            if self.start_minimized { 1 } else { 0 },
            self.ui_scale_pct,
            self.theme_mode.as_str(),
            if self.show_antigravity { 1 } else { 0 },
            if self.sync_agy_ide { 1 } else { 0 },
            if self.global_hotkey { 1 } else { 0 },
        );
        let _ = fs::write(path, body);
    }
}

#[derive(Clone, Debug)]
struct AppPaths {
    codex_home: PathBuf,
    local_app_data: PathBuf,
    profiles_dir: PathBuf,
    labels_file: PathBuf,
    notes_file: PathBuf,
    order_file: PathBuf,
    active_file: PathBuf,
    settings_file: PathBuf,
}

impl AppPaths {
    fn resolve() -> Result<Self, String> {
        #[cfg(windows)]
        let (local_app_data, home_dir) = {
            let local_app_data = env::var("LOCALAPPDATA")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .ok_or_else(|| {
                    "LOCALAPPDATA environment variable is missing or relative".to_string()
                })?;

            let user_profile = env::var("USERPROFILE")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .ok_or_else(|| {
                    "USERPROFILE environment variable is missing or relative".to_string()
                })?;

            (local_app_data, user_profile)
        };

        #[cfg(not(windows))]
        let (local_app_data, home_dir) = {
            let home = env::var("HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .ok_or_else(|| "HOME environment variable is missing or relative".to_string())?;

            let xdg_data = env::var("XDG_DATA_HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .unwrap_or_else(|| home.join(".local").join("share"));

            (xdg_data, home)
        };

        let codex_home = env::var("CODEX_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home_dir.join(".codex"));

        Ok(Self::from_roots(local_app_data, codex_home))
    }

    fn from_roots(local_app_data: PathBuf, codex_home: PathBuf) -> Self {
        let data_dir = local_app_data.join("codex-switch");
        Self {
            codex_home,
            local_app_data,
            profiles_dir: data_dir.join("profiles"),
            labels_file: data_dir.join("labels.txt"),
            notes_file: data_dir.join("notes.txt"),
            order_file: data_dir.join("order.txt"),
            active_file: data_dir.join("active.txt"),
            settings_file: data_dir.join("settings.txt"),
        }
    }

    fn auth_json(&self) -> PathBuf {
        self.codex_home.join("auth.json")
    }

    fn profile_dir(&self, profile: &str) -> Result<PathBuf, String> {
        validate_profile_name(profile).map_err(str::to_string)?;
        Ok(self.profiles_dir.join(profile))
    }

    fn ensure_dirs(&self) -> Result<(), String> {
        fs::create_dir_all(&self.profiles_dir)
            .map_err(|e| format!("Failed to create data directory: {e}"))
    }
}

fn is_symlink_or_reparse(path: &Path) -> bool {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return true;
        }
    }
    #[cfg(windows)]
    {
        if win32::is_reparse_point(path) {
            return true;
        }
    }
    false
}

fn safe_remove_path(path: &Path) -> Result<(), String> {
    if !path.exists() && fs::symlink_metadata(path).is_err() {
        return Ok(());
    }
    if is_symlink_or_reparse(path) {
        return Err(format!(
            "Refusing to delete symlink or reparse point: {}",
            path.display()
        ));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.is_dir() {
        for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            safe_remove_path(&entry.path())?;
        }
        fs::remove_dir(path).map_err(|e| e.to_string())
    } else {
        fs::remove_file(path).map_err(|e| e.to_string())
    }
}

fn load_kv_map(path: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(content) = fs::read_to_string(path) else {
        return map;
    };
    for line in content.lines() {
        if let Some((k, v)) = line.split_once('\t') {
            if validate_profile_name(k).is_ok() {
                map.insert(k.to_string(), sanitize_label(v));
            }
        }
    }
    map
}

fn save_kv_map(path: &Path, map: &BTreeMap<String, String>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut out = String::new();
    for (k, v) in map {
        if validate_profile_name(k).is_ok() {
            let val = sanitize_label(v);
            if !val.is_empty() {
                out.push_str(k);
                out.push('\t');
                out.push_str(&val);
                out.push('\n');
            }
        }
    }
    fs::write(path, out).map_err(|e| e.to_string())
}

fn load_order(path: &Path) -> Vec<String> {
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if validate_profile_name(trimmed).is_ok() && !out.iter().any(|x| x == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn save_order(path: &Path, order: &[String]) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut out = String::new();
    for name in order {
        if validate_profile_name(name).is_ok() {
            out.push_str(name);
            out.push('\n');
        }
    }
    let _ = fs::write(path, out);
}

fn load_active_profile(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    validate_profile_name(trimmed).ok()?;
    Some(trimmed.to_string())
}

fn save_active_profile(path: &Path, profile: Option<&str>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    match profile {
        Some(p) => {
            validate_profile_name(p).map_err(str::to_string)?;
            fs::write(path, format!("{p}\n")).map_err(|e| e.to_string())
        }
        None => {
            if path.exists() {
                fs::remove_file(path).map_err(|e| e.to_string())?;
            }
            Ok(())
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_reset_countdown(now: u64, resets_at: u64) -> String {
    if resets_at <= now {
        return "resetting".to_string();
    }
    let rem = resets_at - now;
    let days = rem / 86_400;
    let hours = (rem % 86_400) / 3600;
    let mins = (rem % 3600) / 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 && mins > 0 {
        format!("{hours}h {mins}m")
    } else if hours > 0 {
        format!("{hours}h")
    } else if mins > 0 {
        format!("{mins}m")
    } else {
        "<1m".to_string()
    }
}

fn format_iso_short_date(iso: &str) -> Option<String> {
    // Parse YYYY-MM-DD prefix -> "Jan 15"
    let date_part = iso.split('T').next()?;
    let mut parts = date_part.split('-');
    let _year: u32 = parts.next()?.parse().ok()?;
    let month: usize = parts.next()?.parse().ok()?;
    let day: u32 = parts.next()?.parse().ok()?;
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let m = MONTHS.get(month.checked_sub(1)?)?;
    Some(format!("{m} {day}"))
}

// ---------------------------------------------------------------------------
// Auth, Usage & Subscription Parsing
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AuthInfo {
    email: Option<String>,
    plan: Option<String>,
    auth_mode: Option<String>,
    account_id: Option<String>,
    has_credentials: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BankedCredit {
    id: String,
    status: String,
    reset_type: String,
    expires_at: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct UsageSnapshot {
    weekly_remaining_pct: Option<u8>,
    weekly_resets_at: Option<u64>,
    five_hour_remaining_pct: Option<u8>,
    five_hour_resets_at: Option<u64>,
    reset_credits_available: Option<u32>,
    banked_credits: Vec<BankedCredit>,
    credit_balance: Option<String>,
    fetched_at: u64,
    error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SubscriptionInfo {
    plan_type: String,
    is_active: bool,
    will_renew: Option<bool>,
    is_delinquent: Option<bool>,
    active_until_label: Option<String>,
}

impl SubscriptionInfo {
    fn summary_badge(&self) -> Option<(String, bool)> {
        if self.is_delinquent == Some(true) {
            return Some(("Past due".to_string(), true));
        }
        let date = self.active_until_label.as_deref()?;
        if !self.is_active {
            return Some((format!("Ended {date}"), true));
        }
        match self.will_renew {
            Some(true) => Some((format!("Renews {date}"), false)),
            Some(false) => Some((format!("Ends {date}"), false)),
            None => Some((format!("Until {date}"), false)),
        }
    }
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'-' | b'+' => Some(62),
            b'_' | b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input
        .bytes()
        .filter(|&b| b != b'=' && !b.is_ascii_whitespace())
        .collect();
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut i = 0;
    while i < clean.len() {
        let rem = clean.len() - i;
        if rem == 1 {
            return None;
        }
        let a = val(clean[i])? as u32;
        let b = val(clean[i + 1])? as u32;
        if rem == 2 {
            out.push(((a << 2) | (b >> 4)) as u8);
            break;
        }
        let c = val(clean[i + 2])? as u32;
        if rem == 3 {
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0x0F) << 4) | (c >> 2)) as u8);
            break;
        }
        let d = val(clean[i + 3])? as u32;
        out.push(((a << 2) | (b >> 4)) as u8);
        out.push((((b & 0x0F) << 4) | (c >> 2)) as u8);
        out.push((((c & 0x03) << 6) | d) as u8);
        i += 4;
    }
    Some(out)
}

fn format_plan_name(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "plus" => "Plus".to_string(),
        "pro" => "Pro".to_string(),
        "team" => "Team".to_string(),
        "enterprise" => "Enterprise".to_string(),
        "edu" => "Edu".to_string(),
        "free" => "Free".to_string(),
        other if !other.is_empty() => {
            let mut chars = other.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        }
        _ => String::new(),
    }
}

fn parse_auth_snapshot(bytes: &[u8]) -> AuthInfo {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return AuthInfo::default();
    };
    let Some(root) = JsonParser::parse(text) else {
        return AuthInfo::default();
    };
    let auth_mode = root.get("auth_mode").and_then(JsonValue::as_str).map(str::to_string);
    let api_key = root
        .get("OPENAI_API_KEY")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty());
    let tokens = root.get("tokens");
    let id_token = tokens
        .and_then(|t| t.get("id_token"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty());
    let refresh_token = tokens
        .and_then(|t| t.get("refresh_token"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty());
    let mut account_id = tokens
        .and_then(|t| t.get("account_id"))
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut email = None;
    let mut plan = None;

    if let Some(jwt) = id_token {
        if let Some(payload_b64) = jwt.split('.').nth(1) {
            if let Some(decoded) = decode_base64url(payload_b64) {
                let payload_buf = ZeroizingBuf::new(decoded);
                if let Ok(payload_str) = std::str::from_utf8(payload_buf.as_slice()) {
                    if let Some(claims) = JsonParser::parse(payload_str) {
                        email = claims
                            .get("email")
                            .and_then(JsonValue::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        if let Some(auth_obj) = claims.get("https://api.openai.com/auth") {
                            plan = auth_obj
                                .get("chatgpt_plan_type")
                                .and_then(JsonValue::as_str)
                                .map(format_plan_name)
                                .filter(|s| !s.is_empty());
                            if account_id.is_none() {
                                account_id = auth_obj
                                    .get("chatgpt_account_id")
                                    .and_then(JsonValue::as_str)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_string);
                            }
                        }
                    }
                }
            }
        }
    }

    if plan.is_none() && api_key.is_some() {
        plan = Some("API Key".to_string());
    }

    AuthInfo {
        email,
        plan,
        auth_mode,
        account_id,
        has_credentials: id_token.is_some() || refresh_token.is_some() || api_key.is_some(),
    }
}

fn extract_access_token_and_account(bytes: &[u8]) -> Option<(String, String)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let root = JsonParser::parse(text)?;
    let tokens = root.get("tokens")?;
    let access = tokens
        .get("access_token")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())?
        .to_string();
    let info = parse_auth_snapshot(bytes);
    let account_id = info.account_id?;
    Some((access, account_id))
}

fn parse_rate_limits_result(result: &JsonValue, now: u64) -> Result<UsageSnapshot, String> {
    let bucket = result
        .get("rateLimitsByLimitId")
        .and_then(|m| m.get("codex"))
        .or_else(|| result.get("rateLimits"))
        .ok_or_else(|| "missing rateLimits in response".to_string())?;

    let mut snap = UsageSnapshot {
        fetched_at: now,
        ..Default::default()
    };

    let mut windows = Vec::new();
    for key in ["primary", "secondary"] {
        if let Some(w) = bucket.get(key) {
            let used = w.get("usedPercent").and_then(JsonValue::as_f64);
            let mins = w.get("windowDurationMins").and_then(JsonValue::as_i64);
            let resets = w.get("resetsAt").and_then(JsonValue::as_u64);
            if let (Some(used), Some(mins), Some(resets)) = (used, mins, resets) {
                let remaining = (100.0 - used).round().clamp(0.0, 100.0) as u8;
                windows.push((mins, remaining, resets));
            }
        }
    }

    // Weekly window: 6..=8 days (8640..=11520 mins); 5h window: 300 mins
    if let Some((_, rem, res)) = windows
        .iter()
        .filter(|(m, _, _)| (6 * 24 * 60..=8 * 24 * 60).contains(m))
        .max_by_key(|(m, _, _)| *m)
    {
        snap.weekly_remaining_pct = Some(*rem);
        snap.weekly_resets_at = Some(*res);
    }
    if let Some((_, rem, res)) = windows.iter().find(|(m, _, _)| *m == 5 * 60) {
        snap.five_hour_remaining_pct = Some(*rem);
        snap.five_hour_resets_at = Some(*res);
    }

    // Credits balance
    if let Some(credits) = bucket.get("credits") {
        let has_credits = credits.get("hasCredits").and_then(JsonValue::as_bool).unwrap_or(false);
        let unlimited = credits.get("unlimited").and_then(JsonValue::as_bool).unwrap_or(false);
        if unlimited {
            snap.credit_balance = Some("Unlimited".to_string());
        } else if has_credits {
            if let Some(bal) = credits.get("balance").and_then(JsonValue::as_str) {
                if !bal.trim().is_empty() {
                    snap.credit_balance = Some(bal.trim().to_string());
                }
            } else if let Some(bal) = credits.get("balance").and_then(JsonValue::as_f64) {
                snap.credit_balance = Some(format!("${bal:.2}"));
            }
        }
    }

    // Banked reset credits
    if let Some(rc) = result.get("rateLimitResetCredits") {
        snap.reset_credits_available = rc
            .get("availableCount")
            .and_then(JsonValue::as_u64)
            .map(|v| v as u32);
        if let Some(arr) = rc.get("credits").and_then(JsonValue::as_array) {
            for row in arr {
                if let (Some(id), Some(status), Some(reset_type)) = (
                    row.get("id").and_then(JsonValue::as_str),
                    row.get("status").and_then(JsonValue::as_str),
                    row.get("resetType").and_then(JsonValue::as_str),
                ) {
                    if !id.is_empty() {
                        snap.banked_credits.push(BankedCredit {
                            id: id.to_string(),
                            status: status.to_string(),
                            reset_type: reset_type.to_string(),
                            expires_at: row.get("expiresAt").and_then(JsonValue::as_u64),
                        });
                    }
                }
            }
        }
    }

    if snap.weekly_remaining_pct.is_none() && snap.five_hour_remaining_pct.is_none() {
        return Err("no usage windows reported".to_string());
    }
    Ok(snap)
}

fn parse_subscription_response(body: &str) -> Option<SubscriptionInfo> {
    let root = JsonParser::parse(body)?;
    let plan_type = root.get("plan_type").and_then(JsonValue::as_str)?.trim();
    if plan_type.is_empty() {
        return None;
    }
    let is_active = root.get("is_active").and_then(JsonValue::as_bool)?;
    let will_renew = root.get("will_renew").and_then(JsonValue::as_bool);
    let is_delinquent = root.get("is_delinquent").and_then(JsonValue::as_bool);
    let active_until_label = root
        .get("active_until")
        .and_then(JsonValue::as_str)
        .and_then(format_iso_short_date);
    Some(SubscriptionInfo {
        plan_type: format_plan_name(plan_type),
        is_active,
        will_renew,
        is_delinquent,
        active_until_label,
    })
}

// ---------------------------------------------------------------------------
// Isolated `codex.exe app-server` JSON-RPC Client
// ---------------------------------------------------------------------------

mod codex_rpc {
    use super::*;
    #[cfg(windows)]
    use std::os::windows::process::CommandExt;

    pub fn find_codex_cli(local_app_data: &Path) -> Option<PathBuf> {
        // 1. CODEX_CLI_PATH override
        if let Ok(p) = env::var("CODEX_CLI_PATH") {
            let pb = PathBuf::from(p.trim());
            if pb.is_file() {
                return Some(pb);
            }
        }
        #[cfg(windows)]
        {
            // 2. Bundled CLI inside newest OpenAI.Codex MSIX package (matches Desktop auth & resetCredits schema)
            if let Ok(pf) = env::var("ProgramFiles") {
                let win_apps = PathBuf::from(pf).join("WindowsApps");
                if let Ok(entries) = fs::read_dir(&win_apps) {
                    let mut candidates: Vec<PathBuf> = entries
                        .flatten()
                        .filter(|e| {
                            e.file_name()
                                .to_string_lossy()
                                .starts_with("OpenAI.Codex_")
                        })
                        .map(|e| e.path().join("app").join("resources").join("codex.exe"))
                        .filter(|p| p.is_file())
                        .collect();
                    candidates.sort();
                    candidates.reverse();
                    if let Some(best) = candidates.into_iter().next() {
                        return Some(best);
                    }
                }
            }
            // 3. LocalAppData\OpenAI\Codex\bin\*\codex.exe
            let bin_root = local_app_data.join("OpenAI").join("Codex").join("bin");
            if let Ok(entries) = fs::read_dir(&bin_root) {
                for entry in entries.flatten() {
                    let c = entry.path().join("codex.exe");
                    if c.is_file() {
                        return Some(c);
                    }
                }
            }
            // 4. Fallback to PATH
            Some(PathBuf::from("codex.exe"))
        }
        #[cfg(not(windows))]
        {
            let _ = local_app_data;
            if let Ok(home) = env::var("HOME") {
                let home = PathBuf::from(home);
                for candidate in [
                    home.join(".npm-global/bin/codex"),
                    home.join(".local/bin/codex"),
                    PathBuf::from("/usr/local/bin/codex"),
                    PathBuf::from("/usr/bin/codex"),
                ] {
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                }
            }
            Some(PathBuf::from("codex"))
        }
    }

    struct TempCodexHome(PathBuf);

    impl TempCodexHome {
        fn new(auth_bytes: Option<&[u8]>) -> Result<Self, String> {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = env::temp_dir().join(format!(
                "codex-switch-rpc-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).map_err(|e| format!("temp dir failed: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            }
            if let Some(bytes) = auth_bytes {
                let auth_path = dir.join("auth.json");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                    let mut f = fs::OpenOptions::new()
                        .create(true)
                        .truncate(true)
                        .write(true)
                        .mode(0o600)
                        .open(&auth_path)
                        .map_err(|e| format!("temp auth write failed: {e}"))?;
                    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
                    f.write_all(bytes)
                        .map_err(|e| format!("temp auth write failed: {e}"))?;
                }
                #[cfg(not(unix))]
                fs::write(&auth_path, bytes)
                    .map_err(|e| format!("temp auth write failed: {e}"))?;
            }
            Ok(Self(dir))
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn read_auth(&self) -> Option<ZeroizingBuf> {
            fs::read(self.0.join("auth.json")).ok().map(ZeroizingBuf::new)
        }
    }

    impl Drop for TempCodexHome {
        fn drop(&mut self) {
            // Overwrite auth.json with zeros before removing temp dir
            let auth = self.0.join("auth.json");
            if let Ok(meta) = fs::metadata(&auth) {
                let zeros = vec![0u8; meta.len().min(64 * 1024) as usize];
                let _ = fs::write(&auth, zeros);
            }
            let _ = safe_remove_path(&self.0);
        }
    }

    fn spawn_app_server(cli: &Path, codex_home: &Path) -> Result<std::process::Child, String> {
        let mut cmd = Command::new(cli);
        cmd.args([
            "app-server",
            "-c",
            "cli_auth_credentials_store=\"file\"",
            "-c",
            "features.plugins=false",
            "-c",
            "features.remote_plugin=false",
            "-c",
            "features.apps=false",
            "-c",
            "features.shell_snapshot=false",
        ])
        .env("CODEX_HOME", codex_home)
        .env_remove("OPENAI_API_KEY")
        .env_remove("OPENAI_BASE_URL")
        .env_remove("CODEX_API_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        #[cfg(windows)]
        cmd.creation_flags(win32::CREATE_NO_WINDOW);

        cmd.spawn()
            .map_err(|e| format!("Failed to start codex app-server: {e}"))
    }

    fn send_line(stdin: &mut std::process::ChildStdin, msg: &str) -> Result<(), String> {
        stdin
            .write_all(msg.as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
            .and_then(|_| stdin.flush())
            .map_err(|e| format!("RPC write failed: {e}"))
    }

    fn read_response_id(
        rx: &mpsc::Receiver<String>,
        expected_id: i64,
        timeout: Duration,
    ) -> Result<JsonValue, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err("codex app-server timed out".to_string());
            }
            let line = rx
                .recv_timeout(rem)
                .map_err(|_| "codex app-server closed or timed out".to_string())?;
            let Some(env) = JsonParser::parse(&line) else {
                continue;
            };
            if env.get("id").and_then(JsonValue::as_i64) == Some(expected_id) {
                if let Some(err) = env.get("error") {
                    let msg = err
                        .get("message")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("RPC error");
                    return Err(msg.to_string());
                }
                return env
                    .get("result")
                    .cloned()
                    .ok_or_else(|| "missing RPC result".to_string());
            }
        }
    }

    fn start_line_reader(stdout: std::process::ChildStdout) -> mpsc::Receiver<String> {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if !trimmed.is_empty() && tx.send(trimmed.to_string()).is_err() {
                    break;
                }
            }
        });
        rx
    }

    fn handshake(
        stdin: &mut std::process::ChildStdin,
        rx: &mpsc::Receiver<String>,
    ) -> Result<(), String> {
        let init = format!(
            r#"{{"method":"initialize","id":0,"params":{{"clientInfo":{{"name":"codex_switch","title":"Codex Switch","version":{}}}}}}}"#,
            json_escape(APP_VERSION)
        );
        send_line(stdin, &init)?;
        let _ = read_response_id(rx, 0, Duration::from_secs(15))?;
        send_line(stdin, r#"{"method":"initialized","params":{}}"#)?;
        Ok(())
    }

    pub fn fetch_usage(
        cli: &Path,
        auth_bytes: &[u8],
    ) -> Result<(UsageSnapshot, Option<ZeroizingBuf>), String> {
        let temp = TempCodexHome::new(Some(auth_bytes))?;
        let mut child = spawn_app_server(cli, temp.path())?;
        let mut stdin = child.stdin.take().ok_or("missing stdin")?;
        let stdout = child.stdout.take().ok_or("missing stdout")?;
        let rx = start_line_reader(stdout);

        let res = (|| {
            handshake(&mut stdin, &rx)?;
            send_line(
                &mut stdin,
                r#"{"method":"account/rateLimits/read","id":1,"params":{}}"#,
            )?;
            let result = read_response_id(&rx, 1, Duration::from_secs(20))?;
            parse_rate_limits_result(&result, now_unix_secs())
        })();

        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();

        let refreshed = temp
            .read_auth()
            .filter(|b| !b.is_empty() && b.as_slice() != auth_bytes);
        res.map(|snap| (snap, refreshed))
    }

    pub fn consume_reset_credit(
        cli: &Path,
        auth_bytes: &[u8],
        credit_id: &str,
    ) -> Result<String, String> {
        let temp = TempCodexHome::new(Some(auth_bytes))?;
        let mut child = spawn_app_server(cli, temp.path())?;
        let mut stdin = child.stdin.take().ok_or("missing stdin")?;
        let stdout = child.stdout.take().ok_or("missing stdout")?;
        let rx = start_line_reader(stdout);

        let res = (|| {
            handshake(&mut stdin, &rx)?;
            let key = format!("csw-{}-{}", credit_id, now_unix_secs());
            let req = format!(
                r#"{{"method":"account/rateLimitResetCredit/consume","id":1,"params":{{"creditId":{},"idempotencyKey":{}}}}}"#,
                json_escape(credit_id),
                json_escape(&key)
            );
            send_line(&mut stdin, &req)?;
            let result = read_response_id(&rx, 1, Duration::from_secs(20))?;
            Ok(result
                .get("outcome")
                .and_then(JsonValue::as_str)
                .unwrap_or("ok")
                .to_string())
        })();

        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        res
    }

    pub fn isolated_browser_login(
        cli: &Path,
        cancel: Arc<AtomicBool>,
    ) -> Result<ZeroizingBuf, String> {
        let temp = TempCodexHome::new(None)?;
        let mut child = spawn_app_server(cli, temp.path())?;
        let mut stdin = child.stdin.take().ok_or("missing stdin")?;
        let stdout = child.stdout.take().ok_or("missing stdout")?;
        let rx = start_line_reader(stdout);

        let res = (|| {
            handshake(&mut stdin, &rx)?;
            send_line(
                &mut stdin,
                r#"{"method":"account/login/start","id":1,"params":{"type":"chatgpt","useHostedLoginSuccessPage":true,"appBrand":"codex"}}"#,
            )?;
            let start = read_response_id(&rx, 1, Duration::from_secs(20))?;
            let auth_url = start
                .get("authUrl")
                .and_then(JsonValue::as_str)
                .filter(|u| u.starts_with("https://"))
                .ok_or_else(|| "invalid authUrl from codex".to_string())?;
            #[cfg(windows)]
            win32::shell_execute_open(auth_url)?;
            #[cfg(unix)]
            unix_sys::open_url(auth_url)?;

            let deadline = Instant::now() + Duration::from_secs(300);
            while Instant::now() < deadline {
                if cancel.load(Ordering::Relaxed) {
                    return Err("Login cancelled".to_string());
                }
                match rx.recv_timeout(Duration::from_millis(250)) {
                    Ok(line) => {
                        let Some(env) = JsonParser::parse(&line) else {
                            continue;
                        };
                        if env.get("method").and_then(JsonValue::as_str)
                            == Some("account/login/completed")
                        {
                            let params = env.get("params");
                            let ok = params
                                .and_then(|p| p.get("success"))
                                .and_then(JsonValue::as_bool)
                                .unwrap_or(false);
                            if ok {
                                return temp
                                    .read_auth()
                                    .filter(|b| !b.is_empty())
                                    .ok_or_else(|| {
                                        "Login succeeded but auth.json was not written".to_string()
                                    });
                            } else {
                                let err = params
                                    .and_then(|p| p.get("error"))
                                    .and_then(JsonValue::as_str)
                                    .unwrap_or("Sign-in did not complete");
                                return Err(err.to_string());
                            }
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        return Err("codex app-server exited before login completed".to_string());
                    }
                }
            }
            Err("Login timed out (5m)".to_string())
        })();

        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        res
    }
}

// ---------------------------------------------------------------------------
// Embedded ICO -> egui::IconData loader
// ---------------------------------------------------------------------------

fn load_window_icon_from_ico(ico: &[u8]) -> Option<egui::IconData> {
    if ico.len() < 6 {
        return None;
    }
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    if ico.len() < 6 + count * 16 {
        return None;
    }
    let mut chosen: Option<(usize, usize, usize)> = None;
    for i in 0..count {
        let off = 6 + i * 16;
        let w = if ico[off] == 0 { 256 } else { ico[off] as usize };
        let h = if ico[off + 1] == 0 {
            256
        } else {
            ico[off + 1] as usize
        };
        let size = u32::from_le_bytes([ico[off + 8], ico[off + 9], ico[off + 10], ico[off + 11]])
            as usize;
        let data_off =
            u32::from_le_bytes([ico[off + 12], ico[off + 13], ico[off + 14], ico[off + 15]])
                as usize;
        if data_off + size <= ico.len() && size >= 40 {
            if w == 32 && h == 32 {
                chosen = Some((w, h, data_off));
                break;
            }
            if chosen.is_none() {
                chosen = Some((w, h, data_off));
            }
        }
    }
    let (w, h, data_off) = chosen?;
    let header_size = u32::from_le_bytes([
        ico[data_off],
        ico[data_off + 1],
        ico[data_off + 2],
        ico[data_off + 3],
    ]) as usize;
    let bpp = u16::from_le_bytes([ico[data_off + 14], ico[data_off + 15]]);
    if header_size < 40 || bpp != 32 {
        return None;
    }
    let pixels_off = data_off + header_size;
    let pixel_bytes = w * h * 4;
    if pixels_off + pixel_bytes > ico.len() {
        return None;
    }
    let mut rgba = vec![0u8; pixel_bytes];
    for y in 0..h {
        let src_row = pixels_off + (h - 1 - y) * w * 4;
        let dst_row = y * w * 4;
        for x in 0..w {
            let s = src_row + x * 4;
            let d = dst_row + x * 4;
            rgba[d] = ico[s + 2];
            rgba[d + 1] = ico[s + 1];
            rgba[d + 2] = ico[s];
            rgba[d + 3] = ico[s + 3];
        }
    }
    Some(egui::IconData {
        rgba,
        width: w as u32,
        height: h as u32,
    })
}

fn resolve_codex_launch_target(paths: &AppPaths) -> Option<String> {
    #[cfg(windows)]
    {
        let packages_dir = paths.local_app_data.join("Packages");
        if let Ok(entries) = fs::read_dir(&packages_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("OpenAI.Codex_")
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
                {
                    return Some(format!("shell:AppsFolder\\{name}!App"));
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        let _ = paths;
        env::var("CODEX_APP_CMD")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

fn auth_matches_profile(saved: &AuthInfo, live: &AuthInfo) -> bool {
    if !live.has_credentials {
        return false;
    }
    if let (Some(s_acc), Some(l_acc)) = (&saved.account_id, &live.account_id) {
        return s_acc == l_acc;
    }
    if let (Some(s_email), Some(l_email)) = (&saved.email, &live.email) {
        return s_email.eq_ignore_ascii_case(l_email);
    }
    !saved.has_credentials
}

fn write_auth_json_safe(auth_path: &Path, data: &[u8]) -> Result<(), String> {
    if is_symlink_or_reparse(auth_path) {
        return Err("Refusing to overwrite auth.json symlink".to_string());
    }
    if let Some(parent) = auth_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(auth_path)
            .and_then(|mut f| {
                let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
                f.write_all(data)
            })
            .map_err(|e| format!("Failed to write auth.json: {e}"))
    }
    #[cfg(not(unix))]
    {
        fs::write(auth_path, data).map_err(|e| format!("Failed to write auth.json: {e}"))
    }
}

// ---------------------------------------------------------------------------
// Background Worker Messages
// ---------------------------------------------------------------------------

enum WorkerEvent {
    UsageUpdated {
        profile: String,
        usage: UsageSnapshot,
        subscription: Option<SubscriptionInfo>,
    },
    RefreshComplete,
    AutoResetDone {
        profile: String,
        outcome: Result<String, String>,
    },
    BrowserLoginFinished {
        result: Result<ZeroizingBuf, String>,
    },
}

// ---------------------------------------------------------------------------
// Application State & Logic
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ProfileEntry {
    name: String,
    label: String,
    note: String,
    info: AuthInfo,
}

enum PendingAction {
    Switching {
        target: String,
        outgoing_profile: Option<String>,
        outgoing_auth: Option<ZeroizingBuf>,
        #[cfg(windows)]
        saved_rect: Option<win32::RECT>,
        was_running: bool,
        close_sent_at: Instant,
        last_force_kill: Option<Instant>,
    },
    #[cfg(windows)]
    RestoringWindow {
        rect: win32::RECT,
        deadline: Instant,
    },
    SwitchingAgy {
        target: String,
        outgoing_profile: Option<String>,
        #[cfg(windows)]
        captured: Vec<win32::CapturedWindow>,
        window_count: usize,
        desktop_num: Option<usize>,
        close_sent_at: Instant,
        last_force_kill: Option<Instant>,
    },
    #[cfg(windows)]
    RestoringAgyWindow {
        windows: Vec<win32::CapturedWindow>,
        applied_hwnds: Vec<isize>,
        deadline: Instant,
    },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum AppTab {
    Codex,
    Antigravity,
}

#[derive(Clone, Debug)]
enum FooterBanner {
    Success(String),
    Info(String),
    Error(String),
    RelaunchFailed { title: String, detail: String },
}

enum UiMode {
    Normal,
    Manage,
    Settings,
    AddAccount {
        name_input: String,
        label_input: String,
        note_input: String,
        browser_login_active: bool,
        login_error: Option<String>,
    },
    ConfirmClearAgy {
        return_to_add: bool,
        name_input: String,
        label_input: String,
        note_input: String,
        focus_cancel_once: bool,
    },
}

#[cfg(windows)]
#[derive(Clone)]
struct TrayMenuPopup {
    cursor_x: i32,
    cursor_y: i32,
    work_right: i32,
    work_bottom: i32,
    opened_at: Instant,
    focus_requested: bool,
}

struct CodexSwitchApp {
    paths: AppPaths,
    settings: AppSettings,
    active_tab: AppTab,
    profiles: Vec<ProfileEntry>,
    active_profile: Option<String>,
    labels: BTreeMap<String, String>,
    notes: BTreeMap<String, String>,
    order: Vec<String>,
    agy_profiles: Vec<agy::AgyProfile>,
    agy_active: Option<String>,
    agy_live_email: Option<String>,
    agy_running: bool,
    agy_saw_running: bool,
    codex_sessions: usize,
    agy_sessions: usize,
    usage_map: HashMap<String, UsageSnapshot>,
    sub_map: HashMap<String, SubscriptionInfo>,
    refreshing: bool,
    last_usage_poll: Instant,
    live_info: AuthInfo,
    codex_running: bool,
    codex_desktop_running: bool,
    last_poll: Instant,
    mode: UiMode,
    renaming: Option<(String, String)>,
    editing_note: Option<(String, String)>,
    confirm_delete: Option<String>,
    footer_banner: Option<FooterBanner>,
    pending_focus_id: Option<egui::Id>,
    tooltip_dismissed: Option<egui::Id>,
    quitting: bool,
    applied_light_theme: Option<bool>,
    preview_mode: bool,
    preview_switching_target: Option<String>,
    preview_focus_switch: Option<String>,
    capture_path: Option<PathBuf>,
    capture_frames: u32,
    worker_tx: mpsc::Sender<WorkerEvent>,
    worker_rx: mpsc::Receiver<WorkerEvent>,
    login_cancel: Option<Arc<AtomicBool>>,
    alerted_windows: HashSet<String>,
    attempted_credits: HashSet<String>,
    pending: Option<PendingAction>,
    #[cfg(windows)]
    tray: Option<win32::TrayController>,
    #[cfg(windows)]
    tray_rx: Option<mpsc::Receiver<win32::TrayEvent>>,
    #[cfg(windows)]
    tray_menu_popup: Option<TrayMenuPopup>,
}

impl CodexSwitchApp {
    fn new(paths: AppPaths) -> Self {
        let _ = paths.ensure_dirs();
        let settings = AppSettings::load(&paths.settings_file);
        let labels = load_kv_map(&paths.labels_file);
        let notes = load_kv_map(&paths.notes_file);
        let order = load_order(&paths.order_file);
        let active_profile = load_active_profile(&paths.active_file);
        let (worker_tx, worker_rx) = mpsc::channel();

        #[cfg(windows)]
        let (tray, tray_rx) = if settings.tray_enabled {
            let (tx, rx) = mpsc::channel();
            (
                win32::TrayController::start(tx, settings.global_hotkey),
                Some(rx),
            )
        } else {
            (None, None)
        };

        let agy_running = agy::is_running(settings.sync_agy_ide);
        let codex_sessions = count_codex_sessions(&paths.codex_home);
        let agy_sessions = agy::count_local_sessions();
        let mut agy_active = None;
        let mut agy_saw_running = false;
        if let Some(name) = agy::peek_active() {
            if agy_running {
                agy_active = Some(name);
                agy_saw_running = true;
            } else {
                agy::clear_active();
                let _ = agy::snapshot_live_credential(&name);
            }
        }

        let mut app = Self {
            paths,
            settings,
            active_tab: AppTab::Codex,
            profiles: Vec::new(),
            active_profile,
            labels,
            notes,
            order,
            agy_profiles: Vec::new(),
            agy_active,
            agy_live_email: None,
            agy_running,
            agy_saw_running,
            codex_sessions,
            agy_sessions,
            usage_map: HashMap::new(),
            sub_map: HashMap::new(),
            refreshing: false,
            last_usage_poll: Instant::now() - Duration::from_secs(600),
            live_info: AuthInfo::default(),
            codex_running: false,
            codex_desktop_running: false,
            last_poll: Instant::now() - Duration::from_secs(10),
            mode: UiMode::Normal,
            renaming: None,
            editing_note: None,
            confirm_delete: None,
            footer_banner: None,
            pending_focus_id: None,
            tooltip_dismissed: None,
            quitting: false,
            applied_light_theme: None,
            preview_mode: false,
            preview_switching_target: None,
            preview_focus_switch: None,
            capture_path: None,
            capture_frames: 0,
            worker_tx,
            worker_rx,
            login_cancel: None,
            alerted_windows: HashSet::new(),
            attempted_credits: HashSet::new(),
            pending: None,
            #[cfg(windows)]
            tray,
            #[cfg(windows)]
            tray_rx,
            #[cfg(windows)]
            tray_menu_popup: None,
        };
        app.snapshot_live_to_active();
        app.reload_profiles();
        app.reload_agy_profiles();
        app.poll_processes();
        if !app.profiles.is_empty() {
            app.trigger_usage_refresh();
        }
        app
    }

    fn export_metadata(&mut self) {
        #[cfg(windows)]
        let path_opt = win32::pick_metadata_file(true);
        #[cfg(not(windows))]
        let path_opt = env::var("HOME")
            .ok()
            .map(|h| PathBuf::from(h).join("codex-switch-metadata.txt"));
        let Some(path) = path_opt else {
            return;
        };
        let agy_labels = agy::read_labels();
        let agy_notes = agy::read_notes();
        let agy_order = agy::read_order();
        let body = encode_metadata_bundle(
            &self.labels,
            &self.notes,
            &self.order,
            &agy_labels,
            &agy_notes,
            &agy_order,
        );
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("codex-switch-metadata.txt");
        match fs::write(&path, body) {
            Ok(()) => self.set_status(format!("Exported metadata to {fname}"), false),
            Err(e) => self.set_status(format!("Export failed: {e}"), true),
        }
    }

    fn import_metadata(&mut self) {
        #[cfg(windows)]
        let path_opt = win32::pick_metadata_file(false);
        #[cfg(not(windows))]
        let path_opt = env::var("HOME")
            .ok()
            .map(|h| PathBuf::from(h).join("codex-switch-metadata.txt"));
        let Some(path) = path_opt else {
            return;
        };
        let content = match fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                self.set_status(format!("Import failed: {e}"), true);
                return;
            }
        };
        let mut agy_labels = agy::read_labels();
        let mut agy_notes = agy::read_notes();
        let mut agy_order = agy::read_order();
        let count = apply_metadata_bundle(
            &content,
            &mut self.labels,
            &mut self.notes,
            &mut self.order,
            &mut agy_labels,
            &mut agy_notes,
            &mut agy_order,
        );
        if count == 0 {
            self.set_status("No valid metadata entries found in file", true);
            return;
        }
        let _ = save_kv_map(&self.paths.labels_file, &self.labels);
        let _ = save_kv_map(&self.paths.notes_file, &self.notes);
        save_order(&self.paths.order_file, &self.order);
        if let Some(p) = agy::labels_file() {
            let _ = save_kv_map(&p, &agy_labels);
        }
        if let Some(p) = agy::notes_file() {
            let _ = save_kv_map(&p, &agy_notes);
        }
        if !agy_order.is_empty() {
            agy::write_order(&agy_order);
        }
        self.reload_profiles();
        self.reload_agy_profiles();
        self.set_status(format!("Imported {count} metadata entries"), false);
    }

    fn reload_agy_profiles(&mut self) {
        self.agy_profiles = agy::discover_profiles();
        self.agy_live_email = agy::cred_read_live()
            .map(|s| s.email)
            .filter(|e| !e.is_empty());
        if self.agy_active.is_none() {
            if let Some(live) = &self.agy_live_email {
                if let Some(found) = self
                    .agy_profiles
                    .iter()
                    .find(|p| p.email_display().eq_ignore_ascii_case(live))
                {
                    self.agy_active = Some(found.name.clone());
                }
            }
        }
    }

    fn agy_display_label(&self, name: &str) -> String {
        self.agy_profiles
            .iter()
            .find(|p| p.name == name)
            .map(|p| p.label.clone())
            .unwrap_or_else(|| name.to_string())
    }

    fn move_agy_profile(&mut self, name: &str, delta: isize) {
        let mut order: Vec<String> = self.agy_profiles.iter().map(|p| p.name.clone()).collect();
        let Some(idx) = order.iter().position(|n| n == name) else {
            return;
        };
        let target = idx as isize + delta;
        if target < 0 || target as usize >= order.len() {
            return;
        }
        let other = order[target as usize].clone();
        let moved_label = self.agy_display_label(name);
        let other_label = self.agy_display_label(&other);
        order.swap(idx, target as usize);
        if !self.preview_mode {
            agy::write_order(&order);
            self.reload_agy_profiles();
        } else {
            self.agy_profiles.swap(idx, target as usize);
        }
        let dir = if delta < 0 { "above" } else { "below" };
        self.footer_banner = Some(FooterBanner::Success(format!(
            "Moved {moved_label} {dir} {other_label}"
        )));
    }

    fn save_current_agy_login(
        &mut self,
        raw_name: &str,
        raw_label: &str,
        raw_note: &str,
    ) -> Result<(), String> {
        let live = agy::cred_read_live().ok_or_else(|| "No live Antigravity login found".to_string())?;
        let name = if raw_name.trim().is_empty() {
            self.agy_active
                .clone()
                .filter(|n| agy::is_launchable(n))
                .or_else(|| {
                    self.agy_profiles
                        .iter()
                        .find(|p| p.email_display().eq_ignore_ascii_case(&live.email))
                        .map(|p| p.name.clone())
                })
                .unwrap_or_else(|| agy::next_profile_name(&self.agy_profiles))
        } else {
            raw_name.trim().to_string()
        };
        if !agy::is_launchable(&name) {
            return Err("Antigravity profile ID must be 'Antigravity' or 'Antigravity<number>'".to_string());
        }
        agy::snapshot_live_credential(&name)?;
        if !raw_label.trim().is_empty() {
            let _ = agy::write_label(&name, raw_label);
        }
        if !raw_note.trim().is_empty() {
            let _ = agy::write_note(&name, raw_note);
        }
        self.agy_active = Some(name.clone());
        agy::set_active(&name);
        self.mode = UiMode::Normal;
        self.reload_agy_profiles();
        let saved_label = self.agy_display_label(&name);
        self.footer_banner = Some(FooterBanner::Success(format!("Saved {saved_label}")));
        Ok(())
    }

    fn clear_live_agy_and_add_new(&mut self, raw_name: &str, raw_label: &str, raw_note: &str) {
        if agy::is_running(self.settings.sync_agy_ide) {
            self.set_status("Close Antigravity before signing into another account", true);
            return;
        }
        let name = if !raw_name.trim().is_empty() && agy::is_launchable(raw_name.trim()) {
            raw_name.trim().to_string()
        } else {
            agy::next_profile_name(&self.agy_profiles)
        };
        let Some(dir) = agy::profile_dir(&name) else {
            self.set_status("Could not resolve Antigravity profile directory", true);
            return;
        };
        agy::clear_live_credential();
        if !raw_label.trim().is_empty() {
            let _ = agy::write_label(&name, raw_label);
        }
        if !raw_note.trim().is_empty() {
            let _ = agy::write_note(&name, raw_note);
        }
        match agy::launch_dir(&dir) {
            Ok(()) => {
                self.agy_running = true;
                self.agy_saw_running = false;
                self.agy_active = Some(name.clone());
                agy::set_active(&name);
                self.mode = UiMode::Normal;
                self.reload_agy_profiles();
                self.footer_banner = Some(FooterBanner::Info(
                    "Sign in through Antigravity, then close it to save.".to_string(),
                ));
            }
            Err(e) => {
                self.set_status(e, true);
            }
        }
    }

    fn begin_agy_switch(&mut self, target: String) {
        if matches!(
            self.pending,
            Some(PendingAction::Switching { .. } | PendingAction::SwitchingAgy { .. })
        ) {
            return;
        }
        if !agy::is_launchable(&target) {
            self.set_status("Invalid Antigravity profile name", true);
            return;
        }
        if !self.agy_profiles.iter().any(|p| p.name == target) {
            self.set_status(format!("Antigravity profile '{target}' not found"), true);
            return;
        }
        let outgoing_profile = self.agy_active.clone();
        #[cfg(windows)]
        let pids = win32::detect_antigravity_pids(self.settings.sync_agy_ide);
        #[cfg(unix)]
        let pids = agy::detect_pids(self.settings.sync_agy_ide);

        if !pids.is_empty() {
            #[cfg(windows)]
            let (captured, window_count, desktop_num) = {
                let list = win32::capture_windows_for_pids(&pids);
                let wins: Vec<win32::CapturedWindow> = list.iter().map(|(_, w)| *w).collect();
                let wc = wins.len();
                let dn = wins.first().and_then(|w| w.desktop_num);
                let _ = win32::close_codex_windows(&pids);
                (wins, wc, dn)
            };
            #[cfg(unix)]
            let (window_count, desktop_num) = {
                unix_sys::close_codex_processes(&pids);
                (0usize, None::<usize>)
            };
            self.set_status("Closing Antigravity…", false);
            self.pending = Some(PendingAction::SwitchingAgy {
                target,
                outgoing_profile,
                #[cfg(windows)]
                captured,
                window_count,
                desktop_num,
                close_sent_at: Instant::now(),
                last_force_kill: None,
            });
        } else {
            self.complete_agy_switch(
                target,
                outgoing_profile,
                #[cfg(windows)]
                Vec::new(),
            );
        }
    }

    fn complete_agy_switch(
        &mut self,
        target: String,
        outgoing_profile: Option<String>,
        #[cfg(windows)] captured: Vec<win32::CapturedWindow>,
    ) {
        if let Some(out_name) = &outgoing_profile {
            let _ = agy::snapshot_live_credential(out_name);
        }
        agy::clear_active();
        let Some(profile) = self.agy_profiles.iter().find(|p| p.name == target).cloned() else {
            self.set_status(format!("Antigravity profile '{target}' not found"), true);
            return;
        };
        let restored = agy::restore_snapshot(&target);
        if !restored && agy::should_clear_live_for_unsaved(&profile.account, agy::cred_read_live().as_ref()) {
            agy::clear_live_credential();
        }
        match agy::launch_dir(&profile.dir) {
            Ok(()) => {
                self.agy_running = true;
                self.agy_saw_running = false;
                self.agy_active = Some(target.clone());
                agy::set_active(&target);
                #[cfg(windows)]
                if !captured.is_empty() {
                    self.pending = Some(PendingAction::RestoringAgyWindow {
                        windows: captured,
                        applied_hwnds: Vec::new(),
                        deadline: Instant::now() + Duration::from_secs(15),
                    });
                }
                self.reload_agy_profiles();
                let display = self.agy_display_label(&target);
                let msg = if restored {
                    format!("Switched to {display}")
                } else {
                    format!("Opened {display} — sign in, then close Antigravity to save")
                };
                self.set_status(msg, false);
            }
            Err(_) => {
                if let Some(out_name) = &outgoing_profile {
                    let _ = agy::restore_snapshot(out_name);
                    agy::set_active(out_name);
                }
                self.footer_banner = Some(FooterBanner::RelaunchFailed {
                    title: "Antigravity couldn\u{2019}t reopen".to_string(),
                    detail: "Open Antigravity and check the login before retrying.".to_string(),
                });
            }
        }
    }

    fn delete_agy_profile(&mut self, name: &str) {
        if agy::is_running(self.settings.sync_agy_ide) {
            self.set_status("Close Antigravity before deleting a profile", true);
            return;
        }
        if let Err(e) = agy::remove_profile_data(name) {
            self.set_status(format!("Failed to delete Antigravity profile: {e}"), true);
            return;
        }
        if self.agy_active.as_deref() == Some(name) {
            self.agy_active = None;
            agy::clear_active();
        }
        self.confirm_delete = None;
        self.reload_agy_profiles();
        self.set_status(format!("Deleted account '{name}'"), false);
    }

    fn has_tray(&self) -> bool {
        #[cfg(windows)]
        {
            self.tray.is_some()
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    fn set_status(&mut self, msg: impl Into<String>, is_error: bool) {
        let text = msg.into();
        self.footer_banner = Some(if is_error {
            FooterBanner::Error(text)
        } else {
            FooterBanner::Success(text)
        });
    }

    fn display_label(&self, name: &str) -> String {
        self.labels
            .get(name)
            .cloned()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| name.to_string())
    }

    fn read_live_auth(&self) -> Result<Option<ZeroizingBuf>, String> {
        let p = self.paths.auth_json();
        if !p.exists() {
            return Ok(None);
        }
        if is_symlink_or_reparse(&p) {
            return Err("Refusing to read auth.json symlink".to_string());
        }
        let bytes = fs::read(&p).map_err(|e| format!("Failed to read auth.json: {e}"))?;
        Ok(Some(ZeroizingBuf::new(bytes)))
    }

    fn snapshot_buf_if_matches(&self, profile: &str, live_buf: &ZeroizingBuf) -> Result<(), String> {
        if live_buf.is_empty() {
            return Ok(());
        }
        let live_info = parse_auth_snapshot(live_buf.as_slice());
        let saved_info = cred_load_profile(profile)
            .ok()
            .flatten()
            .map(|b| parse_auth_snapshot(b.as_slice()))
            .unwrap_or_default();
        if auth_matches_profile(&saved_info, &live_info) {
            cred_save_profile(profile, live_buf.as_slice())?;
        }
        Ok(())
    }

    fn snapshot_live_to_active(&mut self) {
        let Some(active) = self.active_profile.clone() else {
            return;
        };
        if let Ok(Some(buf)) = self.read_live_auth() {
            let _ = self.snapshot_buf_if_matches(&active, &buf);
        }
    }

    fn reload_profiles(&mut self) {
        self.live_info = self
            .read_live_auth()
            .ok()
            .flatten()
            .map(|b| parse_auth_snapshot(b.as_slice()))
            .unwrap_or_default();

        let names = match cred_list_profiles() {
            Ok(n) => n,
            Err(e) => {
                self.set_status(format!("Credential read error: {e}"), true);
                Vec::new()
            }
        };

        // Keep saved order for existing profiles, append new ones alphabetically
        self.order.retain(|n| names.contains(n));
        for n in &names {
            if !self.order.contains(n) {
                self.order.push(n.clone());
            }
        }

        let mut list = Vec::with_capacity(self.order.len());
        for name in &self.order {
            let info = cred_load_profile(name)
                .ok()
                .flatten()
                .map(|b| parse_auth_snapshot(b.as_slice()))
                .unwrap_or_default();

            let label = self
                .labels
                .get(name)
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| name.clone());
            let note = self.notes.get(name).cloned().unwrap_or_default();
            list.push(ProfileEntry {
                name: name.clone(),
                label,
                note,
                info,
            });
        }
        self.profiles = list;
        #[cfg(windows)]
        self.update_tray_tooltip();
    }

    fn move_profile(&mut self, name: &str, delta: isize) {
        let Some(idx) = self.order.iter().position(|n| n == name) else {
            return;
        };
        let target = idx as isize + delta;
        if target < 0 || target as usize >= self.order.len() {
            return;
        }
        let other = self.order[target as usize].clone();
        let moved_label = self.display_label(name);
        let other_label = self.display_label(&other);
        self.order.swap(idx, target as usize);
        if !self.preview_mode {
            save_order(&self.paths.order_file, &self.order);
            self.reload_profiles();
        } else {
            self.profiles.swap(idx, target as usize);
        }
        let dir = if delta < 0 { "above" } else { "below" };
        self.footer_banner = Some(FooterBanner::Success(format!(
            "Moved {moved_label} {dir} {other_label}"
        )));
    }

    fn poll_processes(&mut self) {
        #[cfg(windows)]
        {
            let running = win32::detect_codex_processes();
            self.codex_running = !running.pids.is_empty();
            self.codex_desktop_running = running.has_desktop;
        }
        #[cfg(unix)]
        {
            let running = unix_sys::detect_codex_processes();
            self.codex_running = !running.pids.is_empty();
            self.codex_desktop_running = running.has_desktop;
        }
        if self.settings.show_antigravity {
            let now_agy = agy::is_running(self.settings.sync_agy_ide);
            self.agy_running = now_agy;
            if now_agy && !self.agy_saw_running {
                self.agy_saw_running = true;
                if let Some(name) = &self.agy_active {
                    agy::set_active(name);
                }
            }
            if !now_agy && self.agy_saw_running && !matches!(self.pending, Some(PendingAction::SwitchingAgy { .. })) {
                self.agy_saw_running = false;
                if let Some(name) = self.agy_active.clone() {
                    let _ = agy::snapshot_live_credential(&name);
                }
                agy::clear_active();
                self.reload_agy_profiles();
            }
        }
        self.last_poll = Instant::now();
    }

    #[cfg(windows)]
    fn update_tray_tooltip(&self) {
        let Some(tray) = &self.tray else {
            return;
        };
        let tip = if let Some(active) = &self.active_profile {
            let label = self
                .labels
                .get(active)
                .map(String::as_str)
                .unwrap_or(active.as_str());
            if let Some(u) = self.usage_map.get(active) {
                match (u.five_hour_remaining_pct, u.weekly_remaining_pct) {
                    (Some(h5), Some(w7)) => format!("Codex Switch \u{00B7} {label} ({h5}% 5h / {w7}% 7d)"),
                    (None, Some(w7)) => format!("Codex Switch \u{00B7} {label} ({w7}% 7d)"),
                    (Some(h5), None) => format!("Codex Switch \u{00B7} {label} ({h5}% 5h)"),
                    (None, None) => format!("Codex Switch \u{00B7} {label}"),
                }
            } else {
                format!("Codex Switch \u{00B7} {label}")
            }
        } else {
            "Codex Switch".to_string()
        };
        tray.set_tooltip(&tip);
    }

    fn trigger_usage_refresh(&mut self) {
        if self.refreshing || self.profiles.is_empty() {
            return;
        }
        let Some(cli) = codex_rpc::find_codex_cli(&self.paths.local_app_data) else {
            self.set_status("codex CLI not found", true);
            return;
        };
        self.refreshing = true;
        self.last_usage_poll = Instant::now();
        let names: Vec<String> = self.profiles.iter().map(|p| p.name.clone()).collect();
        let tx = self.worker_tx.clone();
        let active_name = self.active_profile.clone();

        thread::spawn(move || {
            for name in names {
                let Ok(Some(auth_buf)) = cred_load_profile(&name) else {
                    continue;
                };
                if auth_buf.is_empty() {
                    continue;
                }
                let mut current_auth = auth_buf;
                let usage = match codex_rpc::fetch_usage(&cli, current_auth.as_slice()) {
                    Ok((snap, refreshed)) => {
                        if let Some(new_buf) = refreshed {
                            // Never overwrite active profile's live Desktop token in the background
                            if active_name.as_deref() != Some(name.as_str()) {
                                let _ = cred_save_profile(&name, new_buf.as_slice());
                            }
                            current_auth = new_buf;
                        }
                        snap
                    }
                    Err(e) => UsageSnapshot {
                        fetched_at: now_unix_secs(),
                        error: Some(e),
                        ..Default::default()
                    },
                };

                let subscription = extract_access_token_and_account(current_auth.as_slice())
                    .and_then(|(token, acc_id)| {
                        let token = ZeroizingBuf::new(token.into_bytes());
                        let token_str = std::str::from_utf8(token.as_slice()).ok()?;
                        #[cfg(windows)]
                        let res = win32::winhttp_get_subscription(token_str, &acc_id);
                        #[cfg(unix)]
                        let res = unix_sys::https_get_subscription(token_str, &acc_id);
                        res.ok()
                            .filter(|(code, _)| *code == 200)
                            .and_then(|(_, body)| parse_subscription_response(&body))
                    });

                if tx
                    .send(WorkerEvent::UsageUpdated {
                        profile: name,
                        usage,
                        subscription,
                    })
                    .is_err()
                {
                    return;
                }
            }
            let _ = tx.send(WorkerEvent::RefreshComplete);
        });
    }

    fn maybe_check_low_usage_and_auto_reset(&mut self, profile: &str, usage: &UsageSnapshot) {
        // Low-usage alert for active profile
        if self.settings.low_alert_pct > 0 && self.active_profile.as_deref() == Some(profile) {
            let threshold = self.settings.low_alert_pct;
            let checks = [
                ("5h", usage.five_hour_remaining_pct, usage.five_hour_resets_at),
                ("7d", usage.weekly_remaining_pct, usage.weekly_resets_at),
            ];
            for (kind, pct_opt, reset_opt) in checks {
                if let Some(pct) = pct_opt {
                    if pct <= threshold {
                        let key = format!("{profile}:{kind}:{}", reset_opt.unwrap_or(0));
                        if self.alerted_windows.insert(key) {
                            let label = self
                                .labels
                                .get(profile)
                                .map(String::as_str)
                                .unwrap_or(profile);
                            let body = format!("{label} has {pct}% {kind} quota left");
                            #[cfg(windows)]
                            if let Some(tray) = &self.tray {
                                tray.show_balloon("Low Codex quota", &body);
                            }
                            #[cfg(unix)]
                            unix_sys::show_notification("Low Codex quota", &body);
                        }
                    }
                }
            }
        }

        // Auto-consume expiring banked reset credits (opt-in)
        if !self.settings.auto_reset {
            return;
        }
        let now = now_unix_secs();
        for credit in &usage.banked_credits {
            if credit.status.eq_ignore_ascii_case("available") {
                if let Some(exp) = credit.expires_at {
                    if exp > now && exp - now <= AUTO_RESET_WINDOW_SECS {
                        let key = format!("{profile}:{}", credit.id);
                        if self.attempted_credits.insert(key) {
                            let Some(cli) = codex_rpc::find_codex_cli(&self.paths.local_app_data)
                            else {
                                return;
                            };
                            let prof = profile.to_string();
                            let cid = credit.id.clone();
                            let tx = self.worker_tx.clone();
                            thread::spawn(move || {
                                let outcome = match cred_load_profile(&prof) {
                                    Ok(Some(buf)) if !buf.is_empty() => {
                                        codex_rpc::consume_reset_credit(&cli, buf.as_slice(), &cid)
                                    }
                                    _ => Err("missing credentials".to_string()),
                                };
                                let _ = tx.send(WorkerEvent::AutoResetDone {
                                    profile: prof,
                                    outcome,
                                });
                            });
                        }
                    }
                }
            }
        }
    }

    fn start_isolated_browser_login(&mut self) {
        let Some(cli) = codex_rpc::find_codex_cli(&self.paths.local_app_data) else {
            self.set_status("codex CLI not found", true);
            return;
        };
        if let Some(prev) = self.login_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        self.login_cancel = Some(cancel.clone());
        let tx = self.worker_tx.clone();
        self.set_status("Complete sign-in in your browser…", false);
        thread::spawn(move || {
            let result = codex_rpc::isolated_browser_login(&cli, cancel);
            let _ = tx.send(WorkerEvent::BrowserLoginFinished { result });
        });
    }

    fn save_auth_buf(
        &mut self,
        buf: ZeroizingBuf,
        raw_name: &str,
        raw_label: &str,
        raw_note: &str,
        make_active: bool,
    ) -> Result<(), String> {
        let info = parse_auth_snapshot(buf.as_slice());
        if !info.has_credentials {
            return Err("Auth snapshot has no valid tokens".to_string());
        }
        let name = if raw_name.trim().is_empty() {
            resolve_auto_profile_name(&info, &self.profiles)
        } else {
            raw_name.trim().to_string()
        };
        if let Err(e) = validate_profile_name(&name) {
            return Err(e.to_string());
        }
        if let Err(e) = cred_save_profile(&name, buf.as_slice()) {
            return Err(format!("Failed to save credential: {e}"));
        }
        let label = sanitize_label(raw_label);
        if !label.is_empty() {
            self.labels.insert(name.clone(), label);
            let _ = save_kv_map(&self.paths.labels_file, &self.labels);
        }
        let note = sanitize_label(raw_note);
        if !note.is_empty() {
            self.notes.insert(name.clone(), note);
            let _ = save_kv_map(&self.paths.notes_file, &self.notes);
        }
        if !self.order.contains(&name) {
            self.order.push(name.clone());
            save_order(&self.paths.order_file, &self.order);
        }
        let prev_active = self.active_profile.clone();
        if make_active {
            self.active_profile = Some(name.clone());
            let _ = save_active_profile(&self.paths.active_file, Some(&name));
        }
        self.mode = UiMode::Normal;
        self.reload_profiles();
        self.trigger_usage_refresh();
        let saved_label = self.display_label(&name);
        if !make_active {
            if let Some(act) = prev_active {
                let act_label = self.display_label(&act);
                self.footer_banner = Some(FooterBanner::Success(format!(
                    "Saved {saved_label}. {act_label} is still active."
                )));
                return Ok(());
            }
        }
        self.footer_banner = Some(FooterBanner::Success(format!("Saved {saved_label}")));
        Ok(())
    }

    fn save_current_login(
        &mut self,
        raw_name: &str,
        raw_label: &str,
        raw_note: &str,
    ) -> Result<(), String> {
        let buf = match self.read_live_auth() {
            Ok(Some(b)) if !b.is_empty() => b,
            Ok(_) => return Err("No live Codex auth.json found".to_string()),
            Err(e) => return Err(e),
        };
        self.save_auth_buf(buf, raw_name, raw_label, raw_note, true)
    }

    fn begin_switch(&mut self, target: String) {
        if matches!(self.pending, Some(PendingAction::Switching { .. })) {
            return;
        }
        if validate_profile_name(&target).is_err() {
            self.set_status("Invalid target profile name", true);
            return;
        }
        let outgoing_profile = self.active_profile.clone();
        let outgoing_auth = self.read_live_auth().ok().flatten();
        if let (Some(out_name), Some(out_buf)) = (&outgoing_profile, &outgoing_auth) {
            if let Err(e) = self.snapshot_buf_if_matches(out_name, out_buf) {
                self.set_status(format!("Failed to snapshot active profile: {e}"), true);
                return;
            }
        }

        #[cfg(windows)]
        let running = win32::detect_codex_processes();
        #[cfg(unix)]
        let running = unix_sys::detect_codex_processes();

        let was_running = !running.pids.is_empty();
        if was_running {
            #[cfg(windows)]
            let saved_rect = win32::close_codex_windows(&running.pids);
            #[cfg(unix)]
            unix_sys::close_codex_processes(&running.pids);

            self.set_status("Closing Codex…", false);
            self.pending = Some(PendingAction::Switching {
                target,
                outgoing_profile,
                outgoing_auth,
                #[cfg(windows)]
                saved_rect,
                was_running,
                close_sent_at: Instant::now(),
                last_force_kill: None,
            });
        } else {
            self.complete_switch(
                target,
                outgoing_profile,
                outgoing_auth,
                #[cfg(windows)]
                None,
                false,
            );
        }
    }

    fn complete_switch(
        &mut self,
        target: String,
        outgoing_profile: Option<String>,
        outgoing_auth: Option<ZeroizingBuf>,
        #[cfg(windows)] saved_rect: Option<win32::RECT>,
        was_running: bool,
    ) {
        let latest_outgoing = self.read_live_auth().ok().flatten().or(outgoing_auth);
        if let (Some(out_name), Some(out_buf)) = (&outgoing_profile, &latest_outgoing) {
            let _ = self.snapshot_buf_if_matches(out_name, out_buf);
        }

        let target_auth = match cred_load_profile(&target) {
            Ok(Some(buf)) if !buf.is_empty() => buf,
            Ok(_) => {
                self.set_status(format!("Profile '{target}' has no saved credentials"), true);
                return;
            }
            Err(e) => {
                self.set_status(format!("Failed to read credentials for '{target}': {e}"), true);
                return;
            }
        };

        let auth_path = self.paths.auth_json();
        if let Err(e) = write_auth_json_safe(&auth_path, target_auth.as_slice()) {
            self.set_status(e, true);
            return;
        }

        let launch_target = resolve_codex_launch_target(&self.paths);
        if was_running || launch_target.is_some() {
            if let Some(cmd) = launch_target {
                #[cfg(windows)]
                let launch_res = win32::shell_execute_open(&cmd);
                #[cfg(unix)]
                let launch_res = unix_sys::launch_app(&cmd);

                if launch_res.is_err() {
                    if let Some(out_buf) = &latest_outgoing {
                        let _ = write_auth_json_safe(&auth_path, out_buf.as_slice());
                    }
                    self.footer_banner = Some(FooterBanner::RelaunchFailed {
                        title: "Codex couldn\u{2019}t reopen".to_string(),
                        detail: "Open Codex and check the login before retrying.".to_string(),
                    });
                    return;
                }
                #[cfg(windows)]
                if let Some(rect) = saved_rect {
                    self.pending = Some(PendingAction::RestoringWindow {
                        rect,
                        deadline: Instant::now() + Duration::from_secs(15),
                    });
                }
            }
        }

        self.active_profile = Some(target.clone());
        let _ = save_active_profile(&self.paths.active_file, Some(&target));
        self.reload_profiles();
        let display = self
            .labels
            .get(&target)
            .cloned()
            .unwrap_or_else(|| target.clone());
        self.set_status(format!("Switched to {display}"), false);
    }

    fn delete_profile(&mut self, name: &str) {
        if let Err(e) = cred_delete_profile(name) {
            self.set_status(format!("Failed to delete credential: {e}"), true);
            return;
        }
        if let Ok(dir) = self.paths.profile_dir(name) {
            let _ = safe_remove_path(&dir);
        }
        self.labels.remove(name);
        let _ = save_kv_map(&self.paths.labels_file, &self.labels);
        self.notes.remove(name);
        let _ = save_kv_map(&self.paths.notes_file, &self.notes);
        self.order.retain(|n| n != name);
        save_order(&self.paths.order_file, &self.order);
        self.usage_map.remove(name);
        self.sub_map.remove(name);
        if self.active_profile.as_deref() == Some(name) {
            self.active_profile = None;
            let _ = save_active_profile(&self.paths.active_file, None);
        }
        self.confirm_delete = None;
        self.reload_profiles();
        self.set_status(format!("Deleted account '{name}'"), false);
    }

    fn drain_worker_events(&mut self) {
        while let Ok(ev) = self.worker_rx.try_recv() {
            match ev {
                WorkerEvent::UsageUpdated {
                    profile,
                    usage,
                    subscription,
                } => {
                    self.maybe_check_low_usage_and_auto_reset(&profile, &usage);
                    self.usage_map.insert(profile.clone(), usage);
                    if let Some(sub) = subscription {
                        self.sub_map.insert(profile, sub);
                    }
                    #[cfg(windows)]
                    self.update_tray_tooltip();
                }
                WorkerEvent::RefreshComplete => {
                    self.refreshing = false;
                }
                WorkerEvent::AutoResetDone { profile, outcome } => {
                    let label = self.display_label(&profile);
                    match outcome {
                        Ok(_) => {
                            self.footer_banner = Some(FooterBanner::Success(format!(
                                "Used a reset credit for {label}"
                            )));
                            self.trigger_usage_refresh();
                        }
                        Err(_) => {
                            self.footer_banner = Some(FooterBanner::Error(format!(
                                "{label} couldn\u{2019}t use a reset credit"
                            )));
                        }
                    }
                }
                WorkerEvent::BrowserLoginFinished { result } => {
                    self.login_cancel = None;
                    let (name_in, label_in, note_in) = match &self.mode {
                        UiMode::AddAccount {
                            name_input,
                            label_input,
                            note_input,
                            ..
                        } => (name_input.clone(), label_input.clone(), note_input.clone()),
                        _ => (String::new(), String::new(), String::new()),
                    };
                    match result {
                        Ok(buf) => {
                            let live_empty = !self.live_info.has_credentials;
                            let make_active = self.active_profile.is_none() && live_empty;
                            let write_live = make_active;
                            let live_copy = if write_live { Some(buf.clone()) } else { None };
                            match self.save_auth_buf(buf, &name_in, &label_in, &note_in, make_active)
                            {
                                Ok(()) => {
                                    if let Some(b) = live_copy {
                                        let _ = write_auth_json_safe(&self.paths.auth_json(), b.as_slice());
                                        self.reload_profiles();
                                    }
                                }
                                Err(err) => {
                                    if let UiMode::AddAccount {
                                        ref mut browser_login_active,
                                        ref mut login_error,
                                        ..
                                    } = self.mode
                                    {
                                        *browser_login_active = false;
                                        *login_error = Some(err);
                                    } else {
                                        self.footer_banner = Some(FooterBanner::Error(err));
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            let friendly = if e.contains("timed out") {
                                "Browser sign-in timed out after five minutes. Your entries are still here.".to_string()
                            } else {
                                e
                            };
                            if let UiMode::AddAccount {
                                ref mut browser_login_active,
                                ref mut login_error,
                                ..
                            } = self.mode
                            {
                                *browser_login_active = false;
                                *login_error = Some(friendly);
                            } else {
                                self.footer_banner = Some(FooterBanner::Error(friendly));
                            }
                        }
                    }
                }
            }
        }
    }

    fn tick_pending(&mut self) {
        let Some(action) = self.pending.take() else {
            return;
        };
        match action {
            PendingAction::Switching {
                target,
                outgoing_profile,
                outgoing_auth,
                #[cfg(windows)]
                saved_rect,
                was_running,
                close_sent_at,
                mut last_force_kill,
            } => {
                #[cfg(windows)]
                let running = win32::detect_codex_processes();
                #[cfg(unix)]
                let running = unix_sys::detect_codex_processes();

                if running.pids.is_empty() {
                    self.complete_switch(
                        target,
                        outgoing_profile,
                        outgoing_auth,
                        #[cfg(windows)]
                        saved_rect,
                        was_running,
                    );
                } else if close_sent_at.elapsed() >= Duration::from_secs(10) {
                    self.set_status(
                        "Codex did not close in time. Close it manually and retry.",
                        true,
                    );
                } else {
                    if close_sent_at.elapsed() >= Duration::from_secs(3)
                        && last_force_kill
                            .is_none_or(|t| t.elapsed() >= Duration::from_millis(500))
                    {
                        #[cfg(windows)]
                        win32::force_kill_codex_processes(&running.pids);
                        #[cfg(unix)]
                        unix_sys::force_kill_codex_processes(&running.pids);
                        last_force_kill = Some(Instant::now());
                        self.set_status("Force closing Codex…", false);
                    }
                    self.pending = Some(PendingAction::Switching {
                        target,
                        outgoing_profile,
                        outgoing_auth,
                        #[cfg(windows)]
                        saved_rect,
                        was_running,
                        close_sent_at,
                        last_force_kill,
                    });
                }
            }
            #[cfg(windows)]
            PendingAction::RestoringWindow { rect, deadline } => {
                if Instant::now() < deadline {
                    let running = win32::detect_codex_processes();
                    let windows = win32::find_codex_windows(&running.pids);
                    if let Some((hwnd, _)) = windows.into_iter().find(|(_, r)| r.is_valid()) {
                        win32::restore_window_rect(hwnd, rect);
                    } else {
                        self.pending = Some(PendingAction::RestoringWindow { rect, deadline });
                    }
                }
            }
            PendingAction::SwitchingAgy {
                target,
                outgoing_profile,
                #[cfg(windows)]
                captured,
                window_count,
                desktop_num,
                close_sent_at,
                mut last_force_kill,
            } => {
                #[cfg(windows)]
                let pids = win32::detect_antigravity_pids(self.settings.sync_agy_ide);
                #[cfg(unix)]
                let pids = agy::detect_pids(self.settings.sync_agy_ide);

                if pids.is_empty() {
                    self.complete_agy_switch(
                        target,
                        outgoing_profile,
                        #[cfg(windows)]
                        captured,
                    );
                } else if close_sent_at.elapsed() >= Duration::from_secs(12) {
                    self.set_status(
                        "Antigravity did not close in time. Close it manually and retry.",
                        true,
                    );
                } else {
                    if close_sent_at.elapsed() >= Duration::from_secs(4)
                        && last_force_kill
                            .is_none_or(|t| t.elapsed() >= Duration::from_millis(500))
                    {
                        #[cfg(windows)]
                        win32::force_kill_codex_processes(&pids);
                        #[cfg(unix)]
                        unix_sys::force_kill_codex_processes(&pids);
                        last_force_kill = Some(Instant::now());
                        self.set_status("Force closing Antigravity…", false);
                    }
                    self.pending = Some(PendingAction::SwitchingAgy {
                        target,
                        outgoing_profile,
                        #[cfg(windows)]
                        captured,
                        window_count,
                        desktop_num,
                        close_sent_at,
                        last_force_kill,
                    });
                }
            }
            #[cfg(windows)]
            PendingAction::RestoringAgyWindow {
                windows,
                mut applied_hwnds,
                deadline,
            } => {
                if Instant::now() < deadline {
                    let pids = win32::detect_antigravity_pids(self.settings.sync_agy_ide);
                    for (hwnd, _) in win32::find_codex_windows(&pids) {
                        if !applied_hwnds.contains(&hwnd) && applied_hwnds.len() < windows.len() {
                            win32::apply_captured_window(hwnd, &windows[applied_hwnds.len()]);
                            applied_hwnds.push(hwnd);
                        }
                    }
                    if applied_hwnds.len() < windows.len() {
                        self.pending = Some(PendingAction::RestoringAgyWindow {
                            windows,
                            applied_hwnds,
                            deadline,
                        });
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// V2 Design System (Palette, Typography, SVG Glyphs, Pixel Portraits, Widgets)
// ---------------------------------------------------------------------------

mod v2 {
    use eframe::egui::{self, Color32, CornerRadius, FontFamily, FontId, Pos2, Rect, RichText, Stroke, Vec2};
    use std::cell::Cell;

    #[derive(Copy, Clone)]
    pub struct Palette {
        pub shell: Color32,
        pub sheet: Color32,
        pub line: Color32,
        pub edge: Color32,
        pub ink: Color32,
        pub body: Color32,
        pub meta: Color32,
        pub accent: Color32,
        pub accent_hover: Color32,
        pub accent_ink: Color32,
        pub button: Color32,
        pub button_edge: Color32,
        pub hover: Color32,
        pub field: Color32,
        pub field_edge: Color32,
        pub track: Color32,
        pub low: Color32,
        pub warn: Color32,
        pub critical: Color32,
        pub critical_hover: Color32,
        pub disabled: Color32,
        pub knob: Color32,
    }

    pub const DARK: Palette = Palette {
        shell: Color32::from_rgb(0x24, 0x25, 0x27),
        sheet: Color32::from_rgb(0x30, 0x31, 0x34),
        line: Color32::from_rgb(0x45, 0x46, 0x49),
        edge: Color32::from_rgb(0x51, 0x52, 0x55),
        ink: Color32::from_rgb(0xF5, 0xF5, 0xF6),
        body: Color32::from_rgb(0xC7, 0xC9, 0xCE),
        meta: Color32::from_rgb(0xAA, 0xAD, 0xB5),
        accent: Color32::from_rgb(0x63, 0xE0, 0xB4),
        accent_hover: Color32::from_rgb(0x74, 0xE8, 0xBE),
        accent_ink: Color32::from_rgb(0x0B, 0x32, 0x27),
        button: Color32::from_rgb(0x44, 0x45, 0x48),
        button_edge: Color32::from_rgb(0x56, 0x57, 0x5A),
        hover: Color32::from_rgb(0x55, 0x57, 0x5D),
        field: Color32::from_rgb(0x23, 0x24, 0x27),
        field_edge: Color32::from_rgb(0x78, 0x7B, 0x82),
        track: Color32::from_rgb(0x52, 0x54, 0x59),
        low: Color32::from_rgb(0xFF, 0x91, 0x8A),
        warn: Color32::from_rgb(0xFF, 0xC2, 0x76),
        critical: Color32::from_rgb(0x56, 0x2E, 0x30),
        critical_hover: Color32::from_rgb(0x68, 0x35, 0x38),
        disabled: Color32::from_rgb(0x35, 0x36, 0x38),
        knob: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    };

    pub const LIGHT: Palette = Palette {
        shell: Color32::from_rgb(0xF2, 0xF2, 0xF4),
        sheet: Color32::from_rgb(0xFF, 0xFF, 0xFF),
        line: Color32::from_rgb(0xE0, 0xE1, 0xE4),
        edge: Color32::from_rgb(0xD3, 0xD4, 0xD8),
        ink: Color32::from_rgb(0x1D, 0x1E, 0x20),
        body: Color32::from_rgb(0x49, 0x4C, 0x52),
        meta: Color32::from_rgb(0x62, 0x65, 0x6F),
        accent: Color32::from_rgb(0x00, 0x6E, 0x52),
        accent_hover: Color32::from_rgb(0x00, 0x5C, 0x44),
        accent_ink: Color32::from_rgb(0xFF, 0xFF, 0xFF),
        button: Color32::from_rgb(0xF3, 0xF3, 0xF5),
        button_edge: Color32::from_rgb(0xD9, 0xDA, 0xDF),
        hover: Color32::from_rgb(0xE1, 0xE3, 0xE6),
        field: Color32::from_rgb(0xF8, 0xF8, 0xF9),
        field_edge: Color32::from_rgb(0x8C, 0x8E, 0x95),
        track: Color32::from_rgb(0xE8, 0xEA, 0xED),
        low: Color32::from_rgb(0xBA, 0x30, 0x2D),
        warn: Color32::from_rgb(0x97, 0x54, 0x00),
        critical: Color32::from_rgb(0xFC, 0xE9, 0xEA),
        critical_hover: Color32::from_rgb(0xF7, 0xD7, 0xD9),
        disabled: Color32::from_rgb(0xF0, 0xF1, 0xF2),
        knob: Color32::from_rgb(0xFF, 0xFF, 0xFF),
    };

    thread_local! {
        static ACTIVE_PALETTE: Cell<&'static Palette> = const { Cell::new(&DARK) };
    }

    pub fn set_light_mode(is_light: bool) {
        ACTIVE_PALETTE.with(|p| p.set(if is_light { &LIGHT } else { &DARK }));
    }

    #[inline]
    pub fn pal() -> &'static Palette {
        ACTIVE_PALETTE.with(|p| p.get())
    }

    pub fn semibold_family() -> FontFamily {
        FontFamily::Name("semibold".into())
    }

    pub fn font_regular(size: f32) -> FontId {
        FontId::new(size, FontFamily::Proportional)
    }

    pub fn font_semibold(size: f32) -> FontId {
        FontId::new(size, semibold_family())
    }

    pub fn rt_reg(s: impl Into<String>, size: f32, color: Color32) -> RichText {
        RichText::new(s).font(font_regular(size)).color(color)
    }

    pub fn rt_semi(s: impl Into<String>, size: f32, color: Color32) -> RichText {
        RichText::new(s).font(font_semibold(size)).color(color)
    }

    pub fn install_fonts(ctx: &egui::Context) {
        let mut fonts = egui::FontDefinitions::default();
        #[cfg(windows)]
        let (regular_loaded, semibold_loaded) = (
            std::fs::read(r"C:\Windows\Fonts\segoeui.ttf")
                .or_else(|_| std::fs::read(r"C:\Windows\Fonts\SegUIVar.ttf"))
                .ok(),
            std::fs::read(r"C:\Windows\Fonts\seguisb.ttf")
                .or_else(|_| std::fs::read(r"C:\Windows\Fonts\segoeuib.ttf"))
                .ok(),
        );
        #[cfg(not(windows))]
        let (regular_loaded, semibold_loaded) = {
            let read_first = |candidates: &[&str]| {
                candidates.iter().find_map(|p| std::fs::read(p).ok())
            };
            (
                read_first(&[
                    "/usr/share/fonts/truetype/inter/Inter-Regular.ttf",
                    "/usr/share/fonts/inter/Inter-Regular.ttf",
                    "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf",
                    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
                    "/usr/share/fonts/noto/NotoSans-Regular.ttf",
                    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                    "/usr/share/fonts/TTF/DejaVuSans.ttf",
                    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
                ]),
                read_first(&[
                    "/usr/share/fonts/truetype/inter/Inter-SemiBold.ttf",
                    "/usr/share/fonts/inter/Inter-SemiBold.ttf",
                    "/usr/share/fonts/truetype/ubuntu/Ubuntu-M.ttf",
                    "/usr/share/fonts/truetype/noto/NotoSans-SemiBold.ttf",
                    "/usr/share/fonts/noto/NotoSans-SemiBold.ttf",
                    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
                    "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
                    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
                ]),
            )
        };

        if let Some(bytes) = regular_loaded {
            fonts
                .font_data
                .insert("segoe_reg".to_owned(), egui::FontData::from_owned(bytes).into());
            if let Some(fam) = fonts.families.get_mut(&FontFamily::Proportional) {
                fam.insert(0, "segoe_reg".to_owned());
            }
        }
        let mut semi_list = Vec::new();
        if let Some(bytes) = semibold_loaded {
            fonts
                .font_data
                .insert("segoe_semi".to_owned(), egui::FontData::from_owned(bytes).into());
            semi_list.push("segoe_semi".to_owned());
        }
        if let Some(prop) = fonts.families.get(&FontFamily::Proportional) {
            semi_list.extend(prop.iter().cloned());
        }
        fonts.families.insert(semibold_family(), semi_list);
        ctx.set_fonts(fonts);
    }

    pub fn apply_visuals(ctx: &egui::Context, is_light: bool) {
        set_light_mode(is_light);
        let c = pal();
        let mut style = (*ctx.style()).clone();
        style.spacing.item_spacing = egui::vec2(8.0, 8.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.scroll = egui::style::ScrollStyle::floating();

        let mut visuals = if is_light {
            egui::Visuals::light()
        } else {
            egui::Visuals::dark()
        };
        visuals.panel_fill = c.shell;
        visuals.window_fill = c.shell;
        visuals.extreme_bg_color = c.field;
        visuals.faint_bg_color = c.sheet;
        visuals.override_text_color = Some(c.ink);
        visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(c.accent.r(), c.accent.g(), c.accent.b(), 60);
        visuals.selection.stroke = Stroke::new(1.5_f32, c.accent);
        visuals.text_cursor.stroke = Stroke::new(1.5_f32, c.accent);
        visuals.widgets.noninteractive.bg_fill = c.sheet;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, c.line);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, c.body);
        visuals.widgets.inactive.bg_fill = c.field;
        visuals.widgets.inactive.weak_bg_fill = c.field;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, c.field_edge);
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, c.ink);
        visuals.widgets.inactive.corner_radius = CornerRadius::same(9);
        visuals.widgets.hovered.bg_fill = c.field;
        visuals.widgets.hovered.weak_bg_fill = c.field;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, c.body);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, c.ink);
        visuals.widgets.hovered.corner_radius = CornerRadius::same(9);
        visuals.widgets.hovered.expansion = 0.0_f32;
        visuals.widgets.active.bg_fill = c.field;
        visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, c.accent);
        visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, c.ink);
        visuals.widgets.active.corner_radius = CornerRadius::same(9);
        visuals.widgets.active.expansion = 0.0_f32;

        style.visuals = visuals;
        ctx.set_style(style);
    }

    pub fn anim_duration(secs: f32) -> f32 {
        #[cfg(windows)]
        {
            if super::win32::animations_enabled() {
                secs
            } else {
                0.0
            }
        }
        #[cfg(unix)]
        {
            if super::unix_sys::animations_enabled() {
                secs
            } else {
                0.0
            }
        }
        #[cfg(not(any(windows, unix)))]
        {
            secs
        }
    }

    pub fn fade_duration() -> f32 {
        anim_duration(0.12)
    }

    pub fn ease_out_cubic(t: f32) -> f32 {
        let t = t.clamp(0.0, 1.0);
        1.0 - (1.0 - t).powi(3)
    }

    pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
        let t = t.clamp(0.0, 1.0);
        let mix = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
        Color32::from_rgba_unmultiplied(
            mix(a.r(), b.r()),
            mix(a.g(), b.g()),
            mix(a.b(), b.b()),
            mix(a.a(), b.a()),
        )
    }

    pub fn quota_color(pct: u8) -> Color32 {
        if pct <= 15 {
            pal().low
        } else if pct <= 35 {
            pal().warn
        } else {
            pal().accent
        }
    }

    pub fn quota_text_color(pct: u8) -> Color32 {
        if pct <= 15 {
            pal().low
        } else if pct <= 35 {
            pal().warn
        } else {
            pal().ink
        }
    }

    // --- Pixel Portraits (7x7 on 32x32 grid with 2pt inset, 4x4 integer pixels) ---

    const PORTRAIT_STUDIO: [&str; 7] = [
        "0110110",
        "1101011",
        "1000001",
        "0111110",
        "0011100",
        "1101011",
        "0110110",
    ];
    const PORTRAIT_PERSONAL: [&str; 7] = [
        "0011100",
        "0100010",
        "1011101",
        "1010101",
        "0111110",
        "0011100",
        "0100010",
    ];
    const PORTRAIT_RESEARCH: [&str; 7] = [
        "0010100",
        "1111111",
        "1011101",
        "1100011",
        "0101010",
        "1110111",
        "1000001",
    ];
    const PORTRAIT_SANDBOX: [&str; 7] = [
        "1100011",
        "0111110",
        "1001001",
        "1011101",
        "1001001",
        "0111110",
        "1100011",
    ];

    pub fn portrait_for_id(id: &str) -> &'static [&'static str; 7] {
        match id.to_ascii_lowercase().as_str() {
            "studio" => &PORTRAIT_STUDIO,
            "personal" => &PORTRAIT_PERSONAL,
            "research" | "lab" => &PORTRAIT_RESEARCH,
            "sandbox" => &PORTRAIT_SANDBOX,
            other => {
                // Deterministic FNV-1a hash so portrait stays stable across rename/move/switch
                let mut h: u32 = 2166136261;
                for b in other.bytes() {
                    h ^= b as u32;
                    h = h.wrapping_mul(16777619);
                }
                match h % 4 {
                    0 => &PORTRAIT_STUDIO,
                    1 => &PORTRAIT_PERSONAL,
                    2 => &PORTRAIT_RESEARCH,
                    _ => &PORTRAIT_SANDBOX,
                }
            }
        }
    }

    pub fn paint_avatar(painter: &egui::Painter, rect: Rect, profile_id: &str, color: Color32) {
        let pattern = portrait_for_id(profile_id);
        let ox = rect.min.x.round() + 2.0;
        let oy = rect.min.y.round() + 2.0;
        for (row, line) in pattern.iter().enumerate() {
            for (col, ch) in line.bytes().enumerate() {
                if ch == b'1' {
                    let cell = Rect::from_min_size(
                        Pos2::new(ox + col as f32 * 4.0, oy + row as f32 * 4.0),
                        Vec2::new(4.0, 4.0),
                    );
                    painter.rect_filled(cell, CornerRadius::ZERO, color);
                }
            }
        }
    }

    // --- SVG Vector Path Renderer (exact paths from design/v2/reference.json) ---

    #[derive(Copy, Clone)]
    pub enum Icon {
        Monogram,
        Plus,
        Settings,
        Tick,
        Desktop,
        Refresh,
        Restart,
        Browser,
        Lock,
        Back,
        Time,
        Up,
        Down,
        Pencil,
        Note,
        Trash,
        Alert,
        Terminal,
    }

    impl Icon {
        fn spec(self) -> (f32, f32, &'static str) {
            match self {
                Icon::Monogram => (24.0, 0.0, "M7.5 1.5L22.5 1.5L18 6L7.5 6C6.67 6 6 6.67 6 7.5L6 8.25C6 9.08 6.67 9.75 7.5 9.75L12 9.75L7.5 14.25C4.19 14.25 1.5 11.56 1.5 8.25L1.5 7.5C1.5 4.19 4.19 1.5 7.5 1.5ZM16.5 22.5L1.5 22.5L6 18L16.5 18C17.33 18 18 17.33 18 16.5L18 15.75C18 14.92 17.33 14.25 16.5 14.25L12 14.25L16.5 9.75C19.81 9.75 22.5 12.44 22.5 15.75L22.5 16.5C22.5 19.81 19.81 22.5 16.5 22.5Z"),
                Icon::Plus => (16.0, 1.55, "M2.67 8L13.33 8M8 2.67L8 13.33"),
                Icon::Settings => (20.0, 1.55, "M7.78 3.33L8.33 1.67L11.67 1.67L12.22 3.33L14 4.22L15.78 3.78L17.67 6.78L16.44 8.22L16.44 11.78L17.67 13.22L15.78 16.22L14 15.78L12.22 16.67L11.67 18.33L8.33 18.33L7.78 16.67L6 15.78L4.22 16.22L2.33 13.22L3.56 11.78L3.56 8.22L2.33 6.78L4.22 3.78L6 4.22L7.78 3.33ZM13.33 10C13.33 11.84 11.84 13.33 10 13.33C8.16 13.33 6.67 11.84 6.67 10C6.67 8.16 8.16 6.67 10 6.67C11.84 6.67 13.33 8.16 13.33 10Z"),
                Icon::Tick => (16.0, 1.55, "M2.4 8L6.13 11.73L13.33 4.53"),
                Icon::Desktop => (16.0, 1.55, "M2.67 2.22L13.33 2.22C14.22 2.22 14.67 2.67 14.67 3.56L14.67 9.78C14.67 10.67 14.22 11.11 13.33 11.11L2.67 11.11C1.78 11.11 1.33 10.67 1.33 9.78L1.33 3.56C1.33 2.67 1.78 2.22 2.67 2.22ZM8 11.11L8 13.78M5.33 13.78L10.67 13.78"),
                Icon::Refresh => (16.0, 1.55, "M12.98 4.89C11.55 2.56 8.69 1.55 6.11 2.46C3.54 3.38 1.96 5.97 2.32 8.68C2.69 11.38 4.9 13.47 7.62 13.67C10.35 13.87 12.84 12.14 13.6 9.51M13.16 1.6L13.16 5.16L9.6 5.16"),
                Icon::Restart => (16.0, 1.55, "M3.56 3.56C5.31 1.66 8.11 1.15 10.41 2.31C12.72 3.48 13.97 6.04 13.48 8.57C12.99 11.11 10.87 13.01 8.29 13.23C5.72 13.45 3.31 11.93 2.4 9.51M2.67 1.33L2.67 4.89L6.22 4.89"),
                Icon::Browser => (16.0, 1.55, "M14.22 8C14.22 10.22 13.04 12.28 11.11 13.39C9.19 14.5 6.81 14.5 4.89 13.39C2.96 12.28 1.78 10.22 1.78 8C1.78 5.78 2.96 3.72 4.89 2.61C6.81 1.5 9.19 1.5 11.11 2.61C13.04 3.72 14.22 5.78 14.22 8ZM1.78 8L14.22 8M8 1.78C4.27 5.33 4.27 10.67 8 14.22C11.73 10.67 11.73 5.33 8 1.78"),
                Icon::Lock => (16.0, 1.55, "M3.56 7.11L12.44 7.11C13.04 7.11 13.33 7.41 13.33 8L13.33 13.33C13.33 13.93 13.04 14.22 12.44 14.22L3.56 14.22C2.96 14.22 2.67 13.93 2.67 13.33L2.67 8C2.67 7.41 2.96 7.11 3.56 7.11ZM4.44 7.11L4.44 5.33C4.44 3.37 6.04 1.78 8 1.78C9.96 1.78 11.56 3.37 11.56 5.33L11.56 7.11M8 9.78L8 11.56"),
                Icon::Back => (16.0, 1.55, "M10.22 2.67L4.89 8L10.22 13.33"),
                Icon::Time => (16.0, 1.55, "M14.22 8C14.22 10.22 13.04 12.28 11.11 13.39C9.19 14.5 6.81 14.5 4.89 13.39C2.96 12.28 1.78 10.22 1.78 8C1.78 5.78 2.96 3.72 4.89 2.61C6.81 1.5 9.19 1.5 11.11 2.61C13.04 3.72 14.22 5.78 14.22 8ZM8 4.44L8 8L10.67 9.78"),
                Icon::Up => (15.0, 1.55, "M2.92 9.58L7.5 5L12.08 9.58"),
                Icon::Down => (15.0, 1.55, "M2.92 5.42L7.5 10L12.08 5.42"),
                Icon::Pencil => (16.0, 1.55, "M1.78 14.22L2.67 10.67L11.56 1.78C12 1.33 12.44 1.33 12.89 1.78L14.22 3.11C14.67 3.56 14.67 4 14.22 4.44L5.33 13.33L1.78 14.22ZM9.78 3.56L12.44 6.22"),
                Icon::Note => (16.0, 1.55, "M3.11 1.78L12.89 1.78C13.78 1.78 14.22 2.22 14.22 3.11L14.22 9.78L9.78 14.22L3.11 14.22C2.22 14.22 1.78 13.78 1.78 12.89L1.78 3.11C1.78 2.22 2.22 1.78 3.11 1.78ZM9.78 14.22L9.78 9.78L14.22 9.78M4.44 5.33L11.56 5.33M4.44 8L8 8"),
                Icon::Trash => (16.0, 1.55, "M1.78 4.44L14.22 4.44M6.22 4.44L6.22 1.78L9.78 1.78L9.78 4.44M3.56 4.44L4.44 14.22L11.56 14.22L12.44 4.44M6.67 7.56L6.67 11.56M9.33 7.56L9.33 11.56"),
                Icon::Alert => (16.0, 1.55, "M14.22 8C14.22 10.22 13.04 12.28 11.11 13.39C9.19 14.5 6.81 14.5 4.89 13.39C2.96 12.28 1.78 10.22 1.78 8C1.78 5.78 2.96 3.72 4.89 2.61C6.81 1.5 9.19 1.5 11.11 2.61C13.04 3.72 14.22 5.78 14.22 8ZM8 4.89L8 8.44M8 11.11L8 11.2"),
                Icon::Terminal => (16.0, 1.55, "M2.22 2.67L7.11 7.56L2.22 12.44M8.44 12.44L13.78 12.44"),
            }
        }
    }

    fn parse_svg_subpaths(d: &str) -> Vec<(Vec<Pos2>, bool)> {
        let mut subpaths: Vec<(Vec<Pos2>, bool)> = Vec::new();
        let mut cur: Vec<Pos2> = Vec::new();
        let mut last = Pos2::ZERO;
        let bytes = d.as_bytes();
        let mut i = 0usize;
        let mut cmd = b' ';

        let skip_sep = |i: &mut usize| {
            while *i < bytes.len() && (bytes[*i].is_ascii_whitespace() || bytes[*i] == b',') {
                *i += 1;
            }
        };
        let read_f32 = |i: &mut usize| -> Option<f32> {
            skip_sep(i);
            let start = *i;
            if *i < bytes.len() && (bytes[*i] == b'-' || bytes[*i] == b'+') {
                *i += 1;
            }
            while *i < bytes.len() && (bytes[*i].is_ascii_digit() || bytes[*i] == b'.') {
                *i += 1;
            }
            if *i == start {
                return None;
            }
            std::str::from_utf8(&bytes[start..*i]).ok()?.parse().ok()
        };

        while i < bytes.len() {
            skip_sep(&mut i);
            if i >= bytes.len() {
                break;
            }
            let b = bytes[i];
            if b.is_ascii_alphabetic() {
                cmd = b;
                i += 1;
            }
            match cmd {
                b'M' => {
                    if !cur.is_empty() {
                        subpaths.push((std::mem::take(&mut cur), false));
                    }
                    if let (Some(x), Some(y)) = (read_f32(&mut i), read_f32(&mut i)) {
                        last = Pos2::new(x, y);
                        cur.push(last);
                        cmd = b'L';
                    }
                }
                b'L' => {
                    if let (Some(x), Some(y)) = (read_f32(&mut i), read_f32(&mut i)) {
                        last = Pos2::new(x, y);
                        cur.push(last);
                    }
                }
                b'C' => {
                    if let (Some(x1), Some(y1), Some(x2), Some(y2), Some(x3), Some(y3)) = (
                        read_f32(&mut i),
                        read_f32(&mut i),
                        read_f32(&mut i),
                        read_f32(&mut i),
                        read_f32(&mut i),
                        read_f32(&mut i),
                    ) {
                        let p0 = last;
                        let p1 = Pos2::new(x1, y1);
                        let p2 = Pos2::new(x2, y2);
                        let p3 = Pos2::new(x3, y3);
                        let steps = 10;
                        for s in 1..=steps {
                            let t = s as f32 / steps as f32;
                            let mt = 1.0 - t;
                            let x = mt * mt * mt * p0.x
                                + 3.0 * mt * mt * t * p1.x
                                + 3.0 * mt * t * t * p2.x
                                + t * t * t * p3.x;
                            let y = mt * mt * mt * p0.y
                                + 3.0 * mt * mt * t * p1.y
                                + 3.0 * mt * t * t * p2.y
                                + t * t * t * p3.y;
                            cur.push(Pos2::new(x, y));
                        }
                        last = p3;
                    }
                }
                b'Z' | b'z' => {
                    if !cur.is_empty() {
                        subpaths.push((std::mem::take(&mut cur), true));
                    }
                    cmd = b' ';
                }
                _ => {
                    i += 1;
                }
            }
        }
        if !cur.is_empty() {
            subpaths.push((cur, false));
        }
        subpaths
    }

    fn triangulate_ear_clip(poly: &[Pos2], color: Color32) -> egui::Mesh {
        let mut pts: Vec<Pos2> = Vec::with_capacity(poly.len());
        for &p in poly {
            if pts.last().map(|l| l.distance(p) > 0.05).unwrap_or(true) {
                pts.push(p);
            }
        }
        if pts.len() >= 2 && pts.first().unwrap().distance(*pts.last().unwrap()) <= 0.05 {
            pts.pop();
        }
        let mut mesh = egui::Mesh::default();
        if pts.len() < 3 {
            return mesh;
        }
        // Signed area in screen space (Y down): positive => clockwise
        let mut area = 0.0_f32;
        for i in 0..pts.len() {
            let a = pts[i];
            let b = pts[(i + 1) % pts.len()];
            area += a.x * b.y - b.x * a.y;
        }
        if area < 0.0 {
            pts.reverse();
        }
        for &p in &pts {
            mesh.colored_vertex(p, color);
        }
        let mut idx: Vec<usize> = (0..pts.len()).collect();
        let cross = |a: Pos2, b: Pos2, c: Pos2| (b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x);
        let point_in_tri = |p: Pos2, a: Pos2, b: Pos2, c: Pos2| {
            let d1 = cross(a, b, p);
            let d2 = cross(b, c, p);
            let d3 = cross(c, a, p);
            d1 >= -1e-4 && d2 >= -1e-4 && d3 >= -1e-4
        };

        let mut guard = 0usize;
        while idx.len() > 3 && guard < 2000 {
            guard += 1;
            let mut clipped = false;
            for i in 0..idx.len() {
                let prev = idx[(i + idx.len() - 1) % idx.len()];
                let curr = idx[i];
                let next = idx[(i + 1) % idx.len()];
                let (a, b, c) = (pts[prev], pts[curr], pts[next]);
                if cross(a, b, c) <= 1e-4 {
                    continue;
                }
                let contains_other = idx
                    .iter()
                    .any(|&k| k != prev && k != curr && k != next && point_in_tri(pts[k], a, b, c));
                if !contains_other {
                    mesh.add_triangle(prev as u32, curr as u32, next as u32);
                    idx.remove(i);
                    clipped = true;
                    break;
                }
            }
            if !clipped {
                break;
            }
        }
        if idx.len() == 3 {
            mesh.add_triangle(idx[0] as u32, idx[1] as u32, idx[2] as u32);
        }
        mesh
    }

    pub fn paint_icon(painter: &egui::Painter, rect: Rect, icon: Icon, color: Color32) {
        paint_icon_rotated(painter, rect, icon, color, 0.0);
    }

    pub fn paint_icon_rotated(
        painter: &egui::Painter,
        rect: Rect,
        icon: Icon,
        color: Color32,
        angle_rad: f32,
    ) {
        let (grid, sw, d) = icon.spec();
        let sx = rect.width() / grid;
        let sy = rect.height() / grid;
        let center = rect.center();
        let (sin_a, cos_a) = if angle_rad.abs() > 1e-4 {
            angle_rad.sin_cos()
        } else {
            (0.0, 1.0)
        };
        let subpaths = parse_svg_subpaths(d);
        for (pts, closed) in subpaths {
            let mapped: Vec<Pos2> = pts
                .into_iter()
                .map(|p| {
                    let x = rect.min.x + p.x * sx;
                    let y = rect.min.y + p.y * sy;
                    if angle_rad.abs() > 1e-4 {
                        let dx = x - center.x;
                        let dy = y - center.y;
                        Pos2::new(
                            center.x + dx * cos_a - dy * sin_a,
                            center.y + dx * sin_a + dy * cos_a,
                        )
                    } else {
                        Pos2::new(x, y)
                    }
                })
                .collect();
            if sw <= 0.0 {
                let mesh = triangulate_ear_clip(&mapped, color);
                painter.add(egui::Shape::mesh(mesh));
            } else {
                let stroke = Stroke::new(sw * sx.min(sy), color);
                if closed {
                    painter.add(egui::Shape::closed_line(mapped, stroke));
                } else {
                    painter.add(egui::Shape::line(mapped, stroke));
                }
            }
        }
    }

    pub fn paint_shimmer_usage_rows(
        ui: &egui::Ui,
        instant: bool,
        x_start: f32,
        y: f32,
        content_right: f32,
        compact: bool,
    ) {
        let painter = ui.painter();
        let time = if instant || anim_duration(1.0) == 0.0 {
            0.0_f32
        } else {
            ui.ctx().input(|i| i.time as f32)
        };
        let reset_w = if compact { 114.0 } else { 120.0 };
        let pct_right = content_right - reset_w - 8.0;
        let track_x = x_start + 30.0;
        let track_w = (pct_right - 64.0 - 8.0 - track_x).max(60.0);

        for (row_idx, lbl) in ["5h", "7d"].iter().enumerate() {
            let ry = y + row_idx as f32 * 22.0;
            painter.text(
                Pos2::new(x_start, ry + 1.0),
                egui::Align2::LEFT_TOP,
                *lbl,
                font_semibold(13.0),
                pal().meta,
            );
            let track_rect = Rect::from_min_size(Pos2::new(track_x, ry + 7.0), Vec2::new(track_w, 6.0));
            painter.rect_filled(track_rect, CornerRadius::same(3), pal().track);

            if !instant && anim_duration(1.0) > 0.0 {
                // Smooth sweeping highlight wave (1.3s cycle, staggered per row)
                let phase = ((time * 0.78 - row_idx as f32 * 0.16).rem_euclid(1.0)) * 1.6 - 0.3;
                let wave_w = (track_w * 0.38).max(28.0);
                let wave_x0 = (track_rect.min.x + phase * track_w).max(track_rect.min.x);
                let wave_x1 = (track_rect.min.x + phase * track_w + wave_w).min(track_rect.max.x);
                if wave_x1 > wave_x0 + 1.0 {
                    let wave_rect = Rect::from_min_max(
                        Pos2::new(wave_x0, track_rect.min.y),
                        Pos2::new(wave_x1, track_rect.max.y),
                    );
                    let glow = lerp_color(pal().track, pal().field_edge, 0.75);
                    painter.rect_filled(wave_rect, CornerRadius::same(3), glow);
                }
            }

            // Subtle placeholder pills on right side
            let pill_col = if !instant && anim_duration(1.0) > 0.0 {
                let pulse = ((time * 3.2 + row_idx as f32 * 0.8).sin() * 0.5 + 0.5) * 0.45;
                lerp_color(pal().track, pal().hover, pulse)
            } else {
                pal().track
            };
            painter.rect_filled(
                Rect::from_min_size(Pos2::new(pct_right - 46.0, ry + 5.0), Vec2::new(46.0, 8.0)),
                CornerRadius::same(4),
                pill_col,
            );
            painter.rect_filled(
                Rect::from_min_size(Pos2::new(content_right - 78.0, ry + 5.0), Vec2::new(78.0, 8.0)),
                CornerRadius::same(4),
                pill_col,
            );
        }
    }

    // --- Reusable V2 Controls ---

    pub fn paint_focus_ring(painter: &egui::Painter, rect: Rect, radius: u8) {
        painter.rect_stroke(
            rect.expand(4.0),
            CornerRadius::same(radius + 3),
            Stroke::new(2.0_f32, pal().accent),
            egui::StrokeKind::Inside,
        );
    }

    #[derive(Copy, Clone, PartialEq, Eq)]
    pub enum BtnStyle {
        Primary,   // accent fill, accentInk text
        Secondary, // button fill, buttonEdge border, ink text
        Ghost,     // transparent, body text (hover fill)
        GhostAccent,
        Critical,  // critical fill, low text
    }

    pub fn button_at(
        ui: &mut egui::Ui,
        rect: Rect,
        id_salt: impl std::hash::Hash,
        label: &str,
        icon: Option<(Icon, f32)>,
        style: BtnStyle,
        enabled: bool,
        radius: u8,
        force_focus: bool,
    ) -> egui::Response {
        let id = ui.make_persistent_id(id_salt);
        let sense = if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        };
        let resp = ui.interact(rect, id, sense);
        if enabled && resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }

        let (fill, stroke, fg) = if !enabled {
            match style {
                BtnStyle::Ghost | BtnStyle::GhostAccent => (Color32::TRANSPARENT, Stroke::NONE, pal().meta),
                _ => (pal().disabled, Stroke::NONE, pal().meta),
            }
        } else {
            let hov_t = ease_out_cubic(ui.ctx().animate_bool_with_time(
                id.with("hov"),
                resp.hovered(),
                fade_duration(),
            ));
            match style {
                BtnStyle::Primary => (
                    lerp_color(pal().accent, pal().accent_hover, hov_t),
                    Stroke::NONE,
                    pal().accent_ink,
                ),
                BtnStyle::Secondary => (
                    lerp_color(pal().button, pal().hover, hov_t),
                    Stroke::new(1.0_f32, pal().button_edge),
                    pal().ink,
                ),
                BtnStyle::Ghost => (
                    lerp_color(Color32::from_rgba_unmultiplied(pal().hover.r(), pal().hover.g(), pal().hover.b(), 0), pal().hover, hov_t),
                    Stroke::NONE,
                    lerp_color(pal().body, pal().ink, hov_t),
                ),
                BtnStyle::GhostAccent => (
                    lerp_color(Color32::from_rgba_unmultiplied(pal().hover.r(), pal().hover.g(), pal().hover.b(), 0), pal().hover, hov_t),
                    Stroke::NONE,
                    pal().accent,
                ),
                BtnStyle::Critical => (
                    lerp_color(pal().critical, pal().critical_hover, hov_t),
                    Stroke::NONE,
                    pal().low,
                ),
            }
        };

        let painter = ui.painter();
        if fill != Color32::TRANSPARENT {
            painter.rect_filled(rect, CornerRadius::same(radius), fill);
        }
        if stroke != Stroke::NONE {
            painter.rect_stroke(
                rect,
                CornerRadius::same(radius),
                stroke,
                egui::StrokeKind::Inside,
            );
        }
        if force_focus || (enabled && resp.has_focus()) {
            paint_focus_ring(painter, rect, radius);
        }

        let font_size = if rect.width() < 165.0 && label.len() > 14 {
            12.5
        } else {
            14.0
        };
        let font = font_semibold(font_size);
        let galley = if !label.is_empty() {
            Some(painter.layout_no_wrap(label.to_string(), font, fg))
        } else {
            None
        };
        let icon_w = icon.map(|(_, s)| s).unwrap_or(0.0);
        let gap = if icon.is_some() && galley.is_some() {
            5.0
        } else {
            0.0
        };
        let text_w = galley.as_ref().map(|g| g.size().x).unwrap_or(0.0);
        let total_w = icon_w + gap + text_w;
        let start_x = rect.center().x - total_w / 2.0;

        if let Some((ic, sz)) = icon {
            let ic_rect = Rect::from_min_size(
                Pos2::new(start_x, rect.center().y - sz / 2.0),
                Vec2::new(sz, sz),
            );
            paint_icon(painter, ic_rect, ic, fg);
        }
        if let Some(g) = galley {
            let tx = start_x + icon_w + gap;
            let ty = rect.center().y - g.size().y / 2.0 - 0.5;
            painter.galley(Pos2::new(tx, ty), g, fg);
        }
        resp
    }

    pub fn icon_button_at(
        ui: &mut egui::Ui,
        rect: Rect,
        id_salt: impl std::hash::Hash,
        icon: Icon,
        icon_size: f32,
        enabled: bool,
        filled: bool,
        radius: u8,
        tooltip: &str,
    ) -> egui::Response {
        let id = ui.make_persistent_id(id_salt);
        let sense = if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        };
        let resp = ui.interact(rect, id, sense);
        if enabled && resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let painter = ui.painter();
        let hov_t = if enabled {
            ease_out_cubic(ui.ctx().animate_bool_with_time(
                id.with("ihov"),
                resp.hovered(),
                fade_duration(),
            ))
        } else {
            0.0
        };
        let bg = if !enabled {
            if filled {
                pal().disabled
            } else {
                Color32::TRANSPARENT
            }
        } else if filled {
            lerp_color(pal().button, pal().hover, hov_t)
        } else {
            lerp_color(Color32::from_rgba_unmultiplied(pal().hover.r(), pal().hover.g(), pal().hover.b(), 0), pal().hover, hov_t)
        };
        let fg = if !enabled {
            Color32::from_rgb(0x6C, 0x6E, 0x74)
        } else {
            lerp_color(pal().body, pal().ink, hov_t)
        };
        if bg != Color32::TRANSPARENT {
            painter.rect_filled(rect, CornerRadius::same(radius), bg);
        }
        if enabled && resp.has_focus() {
            paint_focus_ring(painter, rect, radius);
        }
        let ic_rect = Rect::from_center_size(rect.center(), Vec2::splat(icon_size));
        paint_icon(painter, ic_rect, icon, fg);
        resp.on_hover_text(tooltip)
    }

    pub fn toggle_switch(
        ui: &mut egui::Ui,
        rect: Rect,
        id_salt: impl std::hash::Hash,
        on: &mut bool,
    ) -> bool {
        toggle_switch_enabled(ui, rect, id_salt, on, true)
    }

    pub fn toggle_switch_enabled(
        ui: &mut egui::Ui,
        rect: Rect,
        id_salt: impl std::hash::Hash,
        on: &mut bool,
        enabled: bool,
    ) -> bool {
        let id = ui.make_persistent_id(id_salt);
        let resp = ui.interact(
            rect,
            id,
            if enabled {
                egui::Sense::click()
            } else {
                egui::Sense::hover()
            },
        );
        if enabled && resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        let mut changed = false;
        if enabled && resp.clicked() {
            *on = !*on;
            changed = true;
        }
        let t = ease_out_cubic(ui.ctx().animate_bool_with_time(
            id.with("tgl"),
            *on,
            anim_duration(0.14),
        ));
        let painter = ui.painter();
        let kx = (rect.min.x + 13.0) + ((rect.max.x - 13.0) - (rect.min.x + 13.0)) * t;
        let (bg, knob_col) = if !enabled {
            (pal().disabled, pal().meta)
        } else {
            (
                lerp_color(pal().field_edge, pal().accent, t),
                lerp_color(pal().knob, pal().accent_ink, t),
            )
        };
        painter.rect_filled(rect, CornerRadius::same(13), bg);
        painter.circle_filled(Pos2::new(kx, rect.center().y), 10.0, knob_col);
        if enabled && resp.has_focus() {
            paint_focus_ring(painter, rect, 13);
        }
        changed
    }

    pub fn paint_truncated_text(
        ui: &mut egui::Ui,
        pos: Pos2,
        max_w: f32,
        text: &str,
        font: FontId,
        color: Color32,
        sheet_bounds: Rect,
        dismissed: &mut Option<egui::Id>,
    ) -> f32 {
        let painter = ui.painter();
        let full = painter.layout_no_wrap(text.to_string(), font.clone(), color);
        if full.size().x <= max_w {
            let w = full.size().x;
            painter.galley(pos, full, color);
            return w;
        }
        // Truncate with ellipsis
        let mut clipped = String::new();
        for ch in text.chars() {
            clipped.push(ch);
            let test = format!("{clipped}\u{2026}");
            let g = painter.layout_no_wrap(test, font.clone(), color);
            if g.size().x > max_w {
                clipped.pop();
                break;
            }
        }
        let final_str = format!("{clipped}\u{2026}");
        let g = painter.layout_no_wrap(final_str, font, color);
        let size = g.size();
        painter.galley(pos, g, color);
        let hit_rect = Rect::from_min_size(pos, size);
        let id = ui.make_persistent_id(("trunc", text, pos.x as i32, pos.y as i32));
        let resp = ui.interact(hit_rect, id, egui::Sense::focusable_noninteractive());
        if resp.has_focus() {
            ui.painter().rect_stroke(
                hit_rect.expand(2.0),
                CornerRadius::same(5),
                Stroke::new(2.0_f32, pal().accent),
                egui::StrokeKind::Inside,
            );
            if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                *dismissed = Some(id);
            }
        } else if *dismissed == Some(id) && !resp.hovered() {
            *dismissed = None;
        }
        let show_tip = (resp.hovered() || resp.has_focus()) && *dismissed != Some(id);
        if show_tip {
            // Paint V2 tooltip surface on foreground layer: shell fill, 1pt edge border, r=8, 10x8 pad
            let fg = ui.ctx().layer_painter(egui::LayerId::new(
                egui::Order::Tooltip,
                egui::Id::new("v2_tooltip_layer"),
            ));
            let max_tip_w = (sheet_bounds.width() - 32.0).max(160.0);
            let tip_galley = fg.layout(text.to_string(), font_regular(13.0), pal().ink, max_tip_w - 20.0);
            let tip_w = tip_galley.size().x + 20.0;
            let tip_h = tip_galley.size().y + 16.0;
            let tip_x = pos.x.min(sheet_bounds.max.x - 16.0 - tip_w).max(sheet_bounds.min.x + 16.0);
            let above_y = pos.y - tip_h - 8.0;
            let tip_y = if above_y >= sheet_bounds.min.y + 6.0 {
                above_y
            } else {
                hit_rect.max.y + 8.0
            };
            let tip_rect = Rect::from_min_size(Pos2::new(tip_x, tip_y), Vec2::new(tip_w, tip_h));
            fg.rect_filled(tip_rect, CornerRadius::same(8), pal().shell);
            fg.rect_stroke(
                tip_rect,
                CornerRadius::same(8),
                Stroke::new(1.0_f32, pal().edge),
                egui::StrokeKind::Inside,
            );
            fg.galley(Pos2::new(tip_rect.min.x + 10.0, tip_rect.min.y + 8.0), tip_galley, pal().ink);
        }
        size.x
    }

    pub fn paint_usage_bar_row(
        ui: &egui::Ui,
        anim_id: egui::Id,
        instant: bool,
        x_start: f32,
        y: f32,
        content_right: f32,
        compact: bool,
        label: &str,
        pct: Option<u8>,
        resets_at: Option<u64>,
        now: u64,
        missing_copy: &str,
    ) {
        let painter = ui.painter();
        // Label at x_start (22pt wide)
        painter.text(
            Pos2::new(x_start, y + 1.0),
            egui::Align2::LEFT_TOP,
            label,
            font_semibold(13.0),
            pal().body,
        );
        let Some(p) = pct else {
            painter.text(
                Pos2::new(x_start + 30.0, y + 1.0),
                egui::Align2::LEFT_TOP,
                missing_copy,
                font_regular(13.0),
                pal().meta,
            );
            return;
        };

        let reset_w = if compact { 114.0 } else { 120.0 };
        let pct_w = 64.0;
        let reset_right = content_right;
        let pct_right = reset_right - reset_w - 8.0;
        let track_x = x_start + 30.0;
        let track_w = (pct_right - pct_w - 8.0 - track_x).max(60.0);
        let track_rect = Rect::from_min_size(Pos2::new(track_x, y + 7.0), Vec2::new(track_w, 6.0));
        painter.rect_filled(track_rect, CornerRadius::same(3), pal().track);
        let anim_frac = ui.ctx().animate_value_with_time(
            anim_id,
            p as f32 / 100.0,
            if instant { 0.0 } else { anim_duration(0.22) },
        );
        if p > 0 || anim_frac > 0.005 {
            let fill_w = (track_w * anim_frac).clamp(0.0, track_w);
            if fill_w > 0.5 {
                let fill_rect = Rect::from_min_size(track_rect.min, Vec2::new(fill_w, 6.0));
                painter.rect_filled(fill_rect, CornerRadius::same(3), quota_color(p));
            }
        }

        painter.text(
            Pos2::new(pct_right, y + 1.0),
            egui::Align2::RIGHT_TOP,
            format!("{p}% left"),
            font_semibold(13.0),
            quota_text_color(p),
        );

        let reset_text = match resets_at {
            Some(ts) if ts <= now => "Resetting".to_string(),
            Some(ts) => format!("Resets in {}", super::format_reset_countdown(now, ts)),
            None => String::new(),
        };
        if !reset_text.is_empty() {
            painter.text(
                Pos2::new(reset_right, y + 1.0),
                egui::Align2::RIGHT_TOP,
                reset_text,
                font_regular(13.0),
                pal().body,
            );
        }
    }

    pub fn write_bmp_rgba(path: &std::path::Path, image: &egui::ColorImage) -> Result<(), String> {
        let w = image.width() as u32;
        let h = image.height() as u32;
        let pixel_bytes = w * h * 4;
        let file_size = 54 + pixel_bytes;
        let mut out = Vec::with_capacity(file_size as usize);
        // BITMAPFILEHEADER (14 bytes)
        out.extend_from_slice(b"BM");
        out.extend_from_slice(&file_size.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&54u32.to_le_bytes());
        // BITMAPINFOHEADER (40 bytes)
        out.extend_from_slice(&40u32.to_le_bytes());
        out.extend_from_slice(&(w as i32).to_le_bytes());
        out.extend_from_slice(&(-(h as i32)).to_le_bytes()); // top-down
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&pixel_bytes.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        for px in &image.pixels {
            out.push(px.b());
            out.push(px.g());
            out.push(px.r());
            out.push(px.a());
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(path, out).map_err(|e| e.to_string())
    }
}

// ---------------------------------------------------------------------------
// Fictional Preview Fixtures (for visual parity verification; zero live side effects)
// ---------------------------------------------------------------------------

impl CodexSwitchApp {
    fn new_preview(paths: AppPaths, screen: &str, capture: Option<PathBuf>) -> Self {
        let (worker_tx, worker_rx) = mpsc::channel();
        let now = now_unix_secs();

        let studio = ProfileEntry {
            name: "studio".to_string(),
            label: "Studio".to_string(),
            note: String::new(),
            info: AuthInfo {
                email: Some("mira@studio.example".to_string()),
                plan: Some("Team".to_string()),
                auth_mode: Some("chatgpt".to_string()),
                account_id: Some("acc-studio".to_string()),
                has_credentials: true,
            },
        };
        let personal = ProfileEntry {
            name: "personal".to_string(),
            label: if screen == "08-recovery-3" {
                "Personal projects".to_string()
            } else if screen == "05-notes-delete-3" {
                "Home".to_string()
            } else {
                "Personal".to_string()
            },
            note: "Side projects".to_string(),
            info: AuthInfo {
                email: Some(if screen == "08-recovery-3" {
                    "mira.thompson@example.com".to_string()
                } else {
                    "mira@example.com".to_string()
                }),
                plan: Some("Plus".to_string()),
                auth_mode: Some("chatgpt".to_string()),
                account_id: Some("acc-personal".to_string()),
                has_credentials: true,
            },
        };
        let research = ProfileEntry {
            name: "research".to_string(),
            label: "Research".to_string(),
            note: "Model experiments".to_string(),
            info: AuthInfo {
                email: Some("lab@example.org".to_string()),
                plan: Some("Pro".to_string()),
                auth_mode: Some("chatgpt".to_string()),
                account_id: Some("acc-research".to_string()),
                has_credentials: true,
            },
        };

        let mut usage_map = HashMap::new();
        usage_map.insert(
            "studio".to_string(),
            UsageSnapshot {
                five_hour_remaining_pct: Some(14),
                five_hour_resets_at: Some(now + 36 * 60 + 20),
                weekly_remaining_pct: Some(62),
                weekly_resets_at: Some(now + 3 * 86_400 + 8 * 3600 + 20),
                reset_credits_available: Some(2),
                banked_credits: Vec::new(),
                credit_balance: Some("$12.50".to_string()),
                fetched_at: now,
                error: None,
            },
        );
        usage_map.insert(
            "personal".to_string(),
            UsageSnapshot {
                five_hour_remaining_pct: Some(86),
                five_hour_resets_at: Some(now + 4 * 3600 + 12 * 60 + 20),
                weekly_remaining_pct: if screen == "08-recovery-2" {
                    None
                } else {
                    Some(73)
                },
                weekly_resets_at: if screen == "08-recovery-2" {
                    None
                } else {
                    Some(now + 5 * 86_400 + 2 * 3600 + 20)
                },
                reset_credits_available: None,
                banked_credits: Vec::new(),
                credit_balance: None,
                fetched_at: now,
                error: None,
            },
        );
        usage_map.insert(
            "research".to_string(),
            if screen == "08-recovery-2" {
                UsageSnapshot {
                    fetched_at: now,
                    error: Some("network error".to_string()),
                    ..Default::default()
                }
            } else if screen == "09-credits-3" {
                UsageSnapshot {
                    five_hour_remaining_pct: Some(0),
                    five_hour_resets_at: Some(now),
                    weekly_remaining_pct: Some(44),
                    weekly_resets_at: Some(now + 86_400 + 6 * 3600 + 20),
                    reset_credits_available: Some(0),
                    banked_credits: Vec::new(),
                    credit_balance: None,
                    fetched_at: now,
                    error: None,
                }
            } else {
                UsageSnapshot {
                    five_hour_remaining_pct: Some(64),
                    five_hour_resets_at: Some(now + 2 * 3600 + 45 * 60 + 20),
                    weekly_remaining_pct: Some(28),
                    weekly_resets_at: Some(now + 86_400 + 6 * 3600 + 20),
                    reset_credits_available: Some(1),
                    banked_credits: Vec::new(),
                    credit_balance: Some("$4.00".to_string()),
                    fetched_at: now,
                    error: None,
                }
            },
        );

        let mut sub_map = HashMap::new();
        sub_map.insert(
            "studio".to_string(),
            SubscriptionInfo {
                plan_type: "Team".to_string(),
                is_active: true,
                will_renew: Some(true),
                is_delinquent: Some(screen == "08-recovery-2"),
                active_until_label: Some("Jan 14".to_string()),
            },
        );
        sub_map.insert(
            "personal".to_string(),
            SubscriptionInfo {
                plan_type: "Plus".to_string(),
                is_active: true,
                will_renew: Some(true),
                is_delinquent: Some(false),
                active_until_label: Some("Jan 28".to_string()),
            },
        );
        sub_map.insert(
            "research".to_string(),
            SubscriptionInfo {
                plan_type: "Pro".to_string(),
                is_active: screen != "09-credits-3",
                will_renew: Some(false),
                is_delinquent: Some(false),
                active_until_label: Some(if screen == "09-credits-3" {
                    "Dec 20".to_string()
                } else {
                    "Feb 6".to_string()
                }),
            },
        );

        let mut profiles = match screen {
            "02-add-1" | "03-sign-in-1" => Vec::new(),
            "04-manage-2"
            | "04-manage-3"
            | "05-notes-delete-1"
            | "05-notes-delete-2"
            | "05-notes-delete-3" => vec![personal.clone(), studio.clone(), research.clone()],
            _ => vec![studio.clone(), personal.clone(), research.clone()],
        };
        if matches!(screen, "05-notes-delete-1" | "05-notes-delete-2") {
            if let Some(p) = profiles.iter_mut().find(|p| p.name == "personal") {
                p.label = "Home".to_string();
                if screen == "05-notes-delete-2" {
                    p.note = "Weekend projects".to_string();
                }
            }
        }
        let mut labels = BTreeMap::new();
        let mut notes = BTreeMap::new();
        let mut order = Vec::new();
        for p in &profiles {
            labels.insert(p.name.clone(), p.label.clone());
            if !p.note.is_empty() {
                notes.insert(p.name.clone(), p.note.clone());
            }
            order.push(p.name.clone());
        }

        let mut settings = AppSettings::default();
        if screen == "accounts-light" || screen.starts_with("16-light-parity") {
            settings.theme_mode = ThemeMode::Light;
        }
        let mut active_profile = if matches!(screen, "02-add-1" | "03-sign-in-1") {
            None
        } else {
            Some("studio".to_string())
        };
        let mut mode = UiMode::Normal;
        let mut renaming = None;
        let mut editing_note = None;
        let mut confirm_delete = None;
        let mut footer_banner = None;
        let mut preview_switching_target = None;
        let mut preview_focus_switch = None;
        let mut codex_desktop_running = true;
        let mut codex_running = true;
        let mut refreshing = false;
        let mut live_info = studio.info.clone();

        match screen {
            "01-switch-2" => {
                preview_switching_target = Some("personal".to_string());
            }
            "01-switch-3" => {
                active_profile = Some("personal".to_string());
                footer_banner = Some(FooterBanner::Success("Switched to Personal".to_string()));
            }
            "02-add-1" => {
                live_info = studio.info.clone();
            }
            "02-add-2" => {
                mode = UiMode::AddAccount {
                    name_input: "lab".to_string(),
                    label_input: "Research".to_string(),
                    note_input: "Model experiments".to_string(),
                    browser_login_active: false,
                    login_error: None,
                };
            }
            "02-add-3" => {
                mode = UiMode::AddAccount {
                    name_input: "lab".to_string(),
                    label_input: "Research".to_string(),
                    note_input: "Model experiments".to_string(),
                    browser_login_active: true,
                    login_error: None,
                };
            }
            "03-sign-in-1" => {
                live_info = AuthInfo::default();
            }
            "03-sign-in-2" => {
                mode = UiMode::AddAccount {
                    name_input: "lab".to_string(),
                    label_input: "Research".to_string(),
                    note_input: "Model experiments".to_string(),
                    browser_login_active: false,
                    login_error: Some(
                        "Browser sign-in timed out after five minutes. Your entries are still here."
                            .to_string(),
                    ),
                };
            }
            "03-sign-in-3" => {
                footer_banner = Some(FooterBanner::Success(
                    "Saved Research. Studio is still active.".to_string(),
                ));
            }
            "04-manage-1" => {
                mode = UiMode::Manage;
            }
            "04-manage-2" => {
                mode = UiMode::Manage;
                footer_banner = Some(FooterBanner::Success(
                    "Moved Personal above Studio".to_string(),
                ));
            }
            "04-manage-3" => {
                mode = UiMode::Manage;
                renaming = Some(("personal".to_string(), "Home".to_string()));
            }
            "05-notes-delete-1" => {
                mode = UiMode::Manage;
                editing_note = Some(("personal".to_string(), "Weekend projects".to_string()));
            }
            "05-notes-delete-2" => {
                mode = UiMode::Manage;
                footer_banner = Some(FooterBanner::Success("Note updated".to_string()));
            }
            "05-notes-delete-3" => {
                mode = UiMode::Manage;
                confirm_delete = Some("personal".to_string());
            }
            "06-settings-1" => {
                mode = UiMode::Settings;
            }
            "06-settings-2" => {
                mode = UiMode::Settings;
                settings.auto_reset = true;
                settings.low_alert_pct = 10;
            }
            "06-settings-3" => {
                mode = UiMode::Settings;
                settings.auto_poll = false;
                settings.auto_reset = false;
                settings.tray_enabled = false;
                settings.low_alert_pct = 20;
            }
            "08-recovery-1" => {
                usage_map.remove("research");
                refreshing = true;
            }
            "08-recovery-3" => {
                profiles.truncate(2);
                preview_focus_switch = Some("personal".to_string());
                footer_banner = Some(FooterBanner::RelaunchFailed {
                    title: "Codex couldn\u{2019}t reopen".to_string(),
                    detail: "Open Codex and check the login before retrying.".to_string(),
                });
            }
            "09-credits-1" => {
                if let Some(u) = usage_map.get_mut("studio") {
                    u.five_hour_remaining_pct = Some(100);
                    u.five_hour_resets_at = Some(now + 5 * 3600 + 20);
                    u.reset_credits_available = Some(1);
                }
                footer_banner = Some(FooterBanner::Success(
                    "Used a reset credit for Studio".to_string(),
                ));
            }
            "09-credits-2" => {
                footer_banner = Some(FooterBanner::Error(
                    "Studio couldn\u{2019}t use a reset credit".to_string(),
                ));
            }
            "09-credits-3" => {
                codex_desktop_running = false;
                codex_running = true;
            }
            "11-workspaces-1" | "11-workspaces-2" => {
                let mut p_team = studio.clone();
                p_team.name = "mira-team".to_string();
                p_team.label = "Personal".to_string();
                p_team.info.email = Some("mira@example.com".to_string());
                let mut p_plus = personal.clone();
                p_plus.name = "mira".to_string();
                p_plus.label = "Personal".to_string();
                p_plus.info.email = Some("mira@example.com".to_string());
                profiles = vec![p_team, p_plus, research.clone()];
                if let Some(u) = usage_map.get("studio").cloned() {
                    usage_map.insert("mira-team".to_string(), u);
                }
                if let Some(u) = usage_map.get("personal").cloned() {
                    usage_map.insert("mira".to_string(), u);
                }
                if let Some(s) = sub_map.get("studio").cloned() {
                    sub_map.insert("mira-team".to_string(), s);
                }
                if let Some(s) = sub_map.get("personal").cloned() {
                    sub_map.insert("mira".to_string(), s);
                }
                active_profile = Some("mira".to_string());
                if screen == "11-workspaces-2" {
                    mode = UiMode::Manage;
                    confirm_delete = Some("mira-team".to_string());
                }
            }
            "11-workspaces-3" => {
                codex_desktop_running = false;
                codex_running = false;
                if let Some(u) = usage_map.get_mut("studio") {
                    u.five_hour_remaining_pct = None;
                    u.five_hour_resets_at = None;
                    u.credit_balance = Some("Unlimited".to_string());
                }
            }
            "14-add-feedback-1" => {
                let mut p_team = studio.clone();
                p_team.name = "mira-team".to_string();
                p_team.label = "Personal".to_string();
                profiles.insert(0, p_team);
                mode = UiMode::AddAccount {
                    name_input: "mira-team".to_string(),
                    label_input: "Research".to_string(),
                    note_input: "Model experiments".to_string(),
                    browser_login_active: false,
                    login_error: None,
                };
            }
            "14-add-feedback-2" => {
                mode = UiMode::AddAccount {
                    name_input: "lab/work".to_string(),
                    label_input: "Research".to_string(),
                    note_input: "Model experiments".to_string(),
                    browser_login_active: false,
                    login_error: None,
                };
            }
            "15-overflow-1" => {
                let mut long_p = research.clone();
                long_p.name = "intl-design".to_string();
                long_p.label = "International design systems research".to_string();
                long_p.info.email = Some("mira.thompson+research@northwind.example".to_string());
                profiles.insert(1, long_p);
                let mut extra = personal.clone();
                extra.name = "sandbox".to_string();
                extra.label = "Sandbox".to_string();
                profiles.push(extra);
                if let Some(u) = usage_map.get("research").cloned() {
                    usage_map.insert("intl-design".to_string(), u);
                }
                if let Some(u) = usage_map.get("personal").cloned() {
                    usage_map.insert("sandbox".to_string(), u);
                }
            }
            _ => {}
        }

        Self {
            paths,
            settings,
            active_tab: AppTab::Codex,
            profiles,
            active_profile,
            labels,
            notes,
            order,
            agy_profiles: Vec::new(),
            agy_active: None,
            agy_live_email: None,
            agy_running: false,
            agy_saw_running: false,
            codex_sessions: 14,
            agy_sessions: 8,
            usage_map,
            sub_map,
            refreshing,
            last_usage_poll: Instant::now(),
            live_info,
            codex_running,
            codex_desktop_running,
            last_poll: Instant::now(),
            mode,
            renaming,
            editing_note,
            confirm_delete,
            footer_banner,
            pending_focus_id: None,
            tooltip_dismissed: None,
            quitting: false,
            applied_light_theme: None,
            preview_mode: true,
            preview_switching_target,
            preview_focus_switch,
            capture_path: capture,
            capture_frames: 0,
            worker_tx,
            worker_rx,
            login_cancel: None,
            alerted_windows: HashSet::new(),
            attempted_credits: HashSet::new(),
            pending: None,
            #[cfg(windows)]
            tray: None,
            #[cfg(windows)]
            tray_rx: None,
            #[cfg(windows)]
            tray_menu_popup: None,
        }
    }

    #[cfg(windows)]
    fn render_tray_menu_popup(&mut self, ctx: &egui::Context) {
        let Some(mut popup) = self.tray_menu_popup.clone() else {
            return;
        };

        let codex_items: Vec<(String, String, bool)> = self
            .profiles
            .iter()
            .take(16)
            .map(|p| {
                let active = self.active_profile.as_deref() == Some(p.name.as_str());
                let text = if let Some(u) = self.usage_map.get(&p.name) {
                    match (u.five_hour_remaining_pct, u.weekly_remaining_pct) {
                        (Some(h5), Some(w7)) => format!("{} \u{00B7} {h5}% / {w7}%", p.label),
                        (Some(h5), None) => format!("{} \u{00B7} {h5}%", p.label),
                        (None, Some(w7)) => format!("{} \u{00B7} {w7}%", p.label),
                        (None, None) => p.label.clone(),
                    }
                } else {
                    p.label.clone()
                };
                (p.name.clone(), text, active)
            })
            .collect();

        let agy_items: Vec<(String, String, bool)> = if self.settings.show_antigravity {
            self.agy_profiles
                .iter()
                .take(16)
                .map(|p| {
                    let active = self.agy_active.as_deref() == Some(p.name.as_str());
                    (p.name.clone(), p.label.clone(), active)
                })
                .collect()
        } else {
            Vec::new()
        };

        let w = 256.0_f32;
        let mut h = 18.0_f32; // top + bottom padding
        if !codex_items.is_empty() {
            h += 24.0 + codex_items.len() as f32 * 32.0 + 13.0;
        }
        if !agy_items.is_empty() {
            h += 24.0 + agy_items.len() as f32 * 32.0 + 13.0;
        }
        h += 3.0 * 32.0; // Refresh Codex usage, Open Codex Switch, Quit

        // egui-winit multiplies with_position and with_inner_size by ctx.pixels_per_point().
        let ppp = ctx.pixels_per_point().max(0.5);
        let w_px = (w * ppp).round() as i32;
        let h_px = (h * ppp).round() as i32;
        let pad_px = (8.0 * ppp).round() as i32;
        let max_x_px = (popup.work_right - w_px - pad_px).max(pad_px);
        let max_y_px = (popup.work_bottom - h_px - pad_px).max(pad_px);
        let x_px = (popup.cursor_x - w_px / 2).clamp(pad_px, max_x_px);
        let y_px = (popup.cursor_y - h_px - pad_px).clamp(pad_px, max_y_px);

        let pos_x = x_px as f32 / ppp;
        let pos_y = y_px as f32 / ppp;

        let vp_id = egui::ViewportId::from_hash_of("v2_tray_menu");
        let builder = egui::ViewportBuilder::default()
            .with_title("Codex Switch Tray Menu")
            .with_decorations(false)
            .with_resizable(false)
            .with_taskbar(false)
            .with_always_on_top()
            .with_inner_size([w, h])
            .with_position([pos_x, pos_y]);

        let mut action: Option<u8> = None; // 1=open, 2=refresh, 3=quit
        let mut switch_codex: Option<String> = None;
        let mut switch_agy: Option<String> = None;
        let mut close_popup = false;

        ctx.show_viewport_immediate(vp_id, builder, |vctx, _class| {
            let pal = v2::pal();
            if !popup.focus_requested {
                let bgr = (pal.edge.r() as u32)
                    | ((pal.edge.g() as u32) << 8)
                    | ((pal.edge.b() as u32) << 16);
                if win32::style_and_place_tray_popup(
                    "Codex Switch Tray Menu",
                    x_px,
                    y_px,
                    w_px,
                    h_px,
                    bgr,
                ) {
                    popup.focus_requested = true;
                }
                vctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            let focused = vctx.input(|i| i.focused);
            let esc = vctx.input(|i| i.key_pressed(egui::Key::Escape));
            if esc || (!focused && popup.opened_at.elapsed() >= Duration::from_millis(350)) {
                close_popup = true;
            }

            egui::CentralPanel::default()
                .frame(
                    egui::Frame::new()
                        .fill(pal.sheet)
                        .inner_margin(egui::Margin::symmetric(8, 9)),
                )
                .show(vctx, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    let row_w = ui.available_width();

                    let draw_header = |ui: &mut egui::Ui, title: &str| {
                        let (r, _) = ui.allocate_exact_size(Vec2::new(row_w, 24.0), egui::Sense::hover());
                        ui.painter().text(
                            Pos2::new(r.min.x + 28.0, r.center().y),
                            egui::Align2::LEFT_CENTER,
                            title,
                            v2::font_regular(12.0),
                            pal.meta,
                        );
                    };

                    let draw_divider = |ui: &mut egui::Ui| {
                        let (r, _) = ui.allocate_exact_size(Vec2::new(row_w, 13.0), egui::Sense::hover());
                        ui.painter().rect_filled(
                            Rect::from_min_size(
                                Pos2::new(r.min.x + 6.0, r.center().y),
                                Vec2::new((row_w - 12.0).max(10.0), 1.0),
                            ),
                            CornerRadius::ZERO,
                            pal.line,
                        );
                    };

                    let draw_item = |ui: &mut egui::Ui,
                                     id: egui::Id,
                                     label: &str,
                                     active: bool|
                     -> bool {
                        let (r, resp) = ui.allocate_exact_size(Vec2::new(row_w, 32.0), egui::Sense::click());
                        let _ = id;
                        if resp.hovered() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                            ui.painter().rect_filled(r, CornerRadius::same(7), pal.hover);
                        }
                        if active {
                            v2::paint_icon(
                                ui.painter(),
                                Rect::from_min_size(
                                    Pos2::new(r.min.x + 8.0, r.center().y - 7.0),
                                    Vec2::splat(14.0),
                                ),
                                v2::Icon::Tick,
                                pal.accent,
                            );
                        }
                        let font = if active {
                            v2::font_semibold(13.0)
                        } else {
                            v2::font_regular(13.0)
                        };
                        let max_lbl_w = (row_w - 36.0).max(80.0);
                        let full = ui.painter().layout_no_wrap(label.to_string(), font.clone(), pal.ink);
                        let galley = if full.size().x <= max_lbl_w {
                            full
                        } else {
                            let mut clipped = String::new();
                            for ch in label.chars() {
                                clipped.push(ch);
                                let test = format!("{clipped}\u{2026}");
                                if ui.painter().layout_no_wrap(test, font.clone(), pal.ink).size().x > max_lbl_w {
                                    clipped.pop();
                                    break;
                                }
                            }
                            ui.painter().layout_no_wrap(format!("{clipped}\u{2026}"), font, pal.ink)
                        };
                        ui.painter().galley(
                            Pos2::new(r.min.x + 28.0, r.center().y - galley.size().y / 2.0),
                            galley,
                            pal.ink,
                        );
                        resp.clicked()
                    };

                    if !codex_items.is_empty() {
                        draw_header(ui, "Codex");
                        for (id, text, active) in &codex_items {
                            if draw_item(ui, ui.make_persistent_id(("tm_c", id)), text, *active) {
                                if !*active {
                                    switch_codex = Some(id.clone());
                                }
                                close_popup = true;
                            }
                        }
                        draw_divider(ui);
                    }

                    if !agy_items.is_empty() {
                        draw_header(ui, "Antigravity");
                        for (id, text, active) in &agy_items {
                            if draw_item(ui, ui.make_persistent_id(("tm_a", id)), text, *active) {
                                if !*active {
                                    switch_agy = Some(id.clone());
                                }
                                close_popup = true;
                            }
                        }
                        draw_divider(ui);
                    }

                    if draw_item(ui, ui.make_persistent_id("tm_ref"), "Refresh Codex usage", false) {
                        action = Some(2);
                        close_popup = true;
                    }
                    if draw_item(ui, ui.make_persistent_id("tm_open"), "Open Codex Switch", false) {
                        action = Some(1);
                        close_popup = true;
                    }
                    if draw_item(ui, ui.make_persistent_id("tm_quit"), "Quit", false) {
                        action = Some(3);
                        close_popup = true;
                    }
                });
        });

        if close_popup {
            ctx.send_viewport_cmd_to(vp_id, egui::ViewportCommand::Close);
            self.tray_menu_popup = None;
        } else {
            self.tray_menu_popup = Some(popup);
        }

        if let Some(name) = switch_codex {
            self.active_tab = AppTab::Codex;
            self.begin_switch(name);
        } else if let Some(name) = switch_agy {
            self.active_tab = AppTab::Antigravity;
            self.begin_agy_switch(name);
        } else if let Some(act) = action {
            match act {
                1 => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                2 => self.trigger_usage_refresh(),
                3 => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                _ => {}
            }
        }
    }

    fn has_label_email_collision(&self, profile: &ProfileEntry) -> bool {
        self.profiles.iter().any(|other| {
            other.name != profile.name
                && other.label.eq_ignore_ascii_case(&profile.label)
                && other.info.email.as_deref() == profile.info.email.as_deref()
        })
    }
}

// ---------------------------------------------------------------------------
// V2 UI Rendering
// ---------------------------------------------------------------------------

impl eframe::App for CodexSwitchApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Sync active light/dark theme palette
        let want_light = self.settings.theme_mode.is_light();
        if self.applied_light_theme != Some(want_light) {
            v2::apply_visuals(ctx, want_light);
            self.applied_light_theme = Some(want_light);
        }

        // Apply deferred keyboard focus restoration (Board 18)
        if let Some(fid) = self.pending_focus_id.take() {
            ctx.memory_mut(|m| m.request_focus(fid));
        }

        // Apply user UI scale (with Ctrl - / = / 0 shortcuts) outside preview mode
        if !self.preview_mode {
            let mut scale_changed = false;
            const STEPS: [u8; 4] = [80, 85, 90, 100];
            ctx.input(|i| {
                if i.modifiers.ctrl {
                    if i.key_pressed(egui::Key::Minus) {
                        if let Some(&prev) = STEPS.iter().rev().find(|&&s| s < self.settings.ui_scale_pct) {
                            self.settings.ui_scale_pct = prev;
                            scale_changed = true;
                        }
                    } else if i.key_pressed(egui::Key::Equals) || i.key_pressed(egui::Key::Plus) {
                        if let Some(&next) = STEPS.iter().find(|&&s| s > self.settings.ui_scale_pct) {
                            self.settings.ui_scale_pct = next;
                            scale_changed = true;
                        }
                    } else if i.key_pressed(egui::Key::Num0) && self.settings.ui_scale_pct != 100 {
                        self.settings.ui_scale_pct = 100;
                        scale_changed = true;
                    }
                }
            });
            if scale_changed {
                self.settings.save(&self.paths.settings_file);
            }
            let target_zoom = self.settings.ui_scale_pct as f32 / 100.0;
            if (ctx.zoom_factor() - target_zoom).abs() > 0.001 {
                ctx.set_zoom_factor(target_zoom);
            }
        }

        // Handle automated screenshot capture for visual parity verification
        if let Some(out_path) = self.capture_path.clone() {
            let mut captured = false;
            ctx.input(|i| {
                for ev in &i.events {
                    if let egui::Event::Screenshot { image, .. } = ev {
                        let _ = v2::write_bmp_rgba(&out_path, image);
                        captured = true;
                    }
                }
            });
            if captured {
                self.capture_path = None;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
            self.capture_frames += 1;
            if self.capture_frames == 3 {
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(
                    egui::UserData::default(),
                ));
            }
            ctx.request_repaint();
        }

        if !self.preview_mode {
            self.drain_worker_events();
            #[cfg(windows)]
            {
                let mut tray_events = Vec::new();
                if let Some(rx) = &self.tray_rx {
                    while let Ok(ev) = rx.try_recv() {
                        tray_events.push(ev);
                    }
                }
                for ev in tray_events {
                    match ev {
                        win32::TrayEvent::OpenWindow => {
                            if self.tray_menu_popup.take().is_some() {
                                ctx.send_viewport_cmd_to(
                                    egui::ViewportId::from_hash_of("v2_tray_menu"),
                                    egui::ViewportCommand::Close,
                                );
                            }
                            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                        }
                        win32::TrayEvent::OpenMenu {
                            x,
                            y,
                            work_right,
                            work_bottom,
                        } => {
                            self.tray_menu_popup = Some(TrayMenuPopup {
                                cursor_x: x,
                                cursor_y: y,
                                work_right,
                                work_bottom,
                                opened_at: Instant::now(),
                                focus_requested: false,
                            });
                            ctx.request_repaint();
                        }
                    }
                }
                self.render_tray_menu_popup(ctx);
            }
            // Intercept window X button to minimize to system tray when a tray icon is active
            if ctx.input(|i| i.viewport().close_requested())
                && !self.quitting
                && self.has_tray()
                && self.settings.tray_enabled
                && self.settings.close_to_tray
            {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
        }

        let has_pending = self.pending.is_some();
        let is_switching_agy = matches!(self.pending, Some(PendingAction::SwitchingAgy { .. }));
        let switching_target: Option<String> = match &self.pending {
            Some(PendingAction::Switching { target, .. })
            | Some(PendingAction::SwitchingAgy { target, .. }) => Some(target.clone()),
            _ => self.preview_switching_target.clone(),
        };

        let is_switching = switching_target.is_some();

        if !self.preview_mode {
            if has_pending || is_switching || self.refreshing || self.login_cancel.is_some() {
                self.tick_pending();
                if v2::anim_duration(1.0) > 0.0 {
                    ctx.request_repaint(); // smooth 60fps for spinners & shimmer waves
                } else {
                    ctx.request_repaint_after(Duration::from_millis(200));
                }
            } else {
                if self.last_poll.elapsed() >= Duration::from_secs(2) {
                    self.poll_processes();
                }
                if self.settings.auto_poll
                    && !self.profiles.is_empty()
                    && self.last_usage_poll.elapsed() >= Duration::from_secs(5 * 60)
                {
                    self.trigger_usage_refresh();
                }
                #[cfg(windows)]
                let tray_open = self.tray_menu_popup.is_some();
                #[cfg(not(windows))]
                let tray_open = false;
                if tray_open {
                    ctx.request_repaint_after(Duration::from_millis(100));
                } else {
                    ctx.request_repaint_after(Duration::from_secs(2));
                }
            }
        }

        let screen_rect = ctx.screen_rect();
        let compact = screen_rect.width() <= 400.0 || screen_rect.height() <= 400.0;
        let toolbar_h: f32 = if compact { 52.0 } else { 64.0 };
        let is_relaunch_err = matches!(self.footer_banner, Some(FooterBanner::RelaunchFailed { .. }));
        let footer_h: f32 = if is_relaunch_err { 72.0 } else { 52.0 };

        let in_add = matches!(self.mode, UiMode::AddAccount { .. });
        let in_confirm_clear = matches!(self.mode, UiMode::ConfirmClearAgy { .. });
        let in_settings = matches!(self.mode, UiMode::Settings);
        let in_manage = matches!(self.mode, UiMode::Manage);
        let in_agy = self.settings.show_antigravity && self.active_tab == AppTab::Antigravity;
        let has_profiles = if in_agy {
            !self.agy_profiles.is_empty()
        } else {
            !self.profiles.is_empty()
        };

        // --- Fixed Toolbar ---
        let mut clicked_manage = false;
        let mut clicked_add = false;
        let mut clicked_settings = false;
        let mut clicked_back = false;

        egui::TopBottomPanel::top("v2_toolbar")
            .exact_height(toolbar_h)
            .show_separator_line(false)
            .frame(egui::Frame::new().fill(v2::pal().shell))
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                let cy = rect.center().y;
                // Mark at (20, cy - 12), size 24
                let mark_rect = Rect::from_min_size(Pos2::new(rect.min.x + 20.0, cy - 12.0), Vec2::splat(24.0));
                v2::paint_icon(ui.painter(), mark_rect, v2::Icon::Monogram, v2::pal().accent);

                let heading = if in_add || in_confirm_clear {
                    "Add account"
                } else if in_settings {
                    "Settings"
                } else if in_manage {
                    "Manage"
                } else {
                    "Accounts"
                };
                let heading_size = if compact { 19.0 } else { 22.0 };
                ui.painter().text(
                    Pos2::new(rect.min.x + 53.0, cy - heading_size * 0.58),
                    egui::Align2::LEFT_TOP,
                    heading,
                    v2::font_semibold(heading_size),
                    v2::pal().ink,
                );

                // Right-aligned controls (inset 20)
                let right = rect.max.x - 20.0;
                let btn_y = cy - 16.0;
                if in_add || in_confirm_clear || in_settings {
                    let back_rect = Rect::from_min_size(Pos2::new(right - 64.0, btn_y), Vec2::new(64.0, 32.0));
                    if v2::button_at(
                        ui,
                        back_rect,
                        "tb_back",
                        "Back",
                        Some((v2::Icon::Back, 16.0)),
                        v2::BtnStyle::Ghost,
                        true,
                        10,
                        false,
                    )
                    .clicked()
                    {
                        clicked_back = true;
                    }
                } else {
                    let gear_rect = Rect::from_min_size(Pos2::new(right - 32.0, btn_y), Vec2::splat(32.0));
                    if v2::icon_button_at(
                        ui,
                        gear_rect,
                        "tb_settings",
                        v2::Icon::Settings,
                        20.0,
                        true,
                        false,
                        10,
                        "Settings",
                    )
                    .clicked()
                    {
                        clicked_settings = true;
                    }
                    if has_profiles {
                        let add_rect = Rect::from_min_size(Pos2::new(right - 32.0 - 8.0 - 70.0, btn_y), Vec2::new(70.0, 32.0));
                        if v2::button_at(
                            ui,
                            add_rect,
                            "tb_add",
                            "Add",
                            Some((v2::Icon::Plus, 16.0)),
                            v2::BtnStyle::Secondary,
                            !is_switching,
                            10,
                            false,
                        )
                        .clicked()
                        {
                            clicked_add = true;
                        }
                        let manage_rect = Rect::from_min_size(Pos2::new(add_rect.min.x - 8.0 - 68.0, btn_y), Vec2::new(68.0, 32.0));
                        if v2::button_at(
                            ui,
                            manage_rect,
                            "tb_manage",
                            if in_manage { "Done" } else { "Manage" },
                            None,
                            if in_manage {
                                v2::BtnStyle::GhostAccent
                            } else {
                                v2::BtnStyle::Ghost
                            },
                            !is_switching,
                            10,
                            false,
                        )
                        .clicked()
                        {
                            clicked_manage = true;
                        }
                    }
                }
            });

        if clicked_back {
            if let Some(c) = self.login_cancel.take() {
                c.store(true, Ordering::Relaxed);
            }
            if let UiMode::ConfirmClearAgy {
                return_to_add,
                name_input,
                label_input,
                note_input,
                ..
            } = std::mem::replace(&mut self.mode, UiMode::Normal)
            {
                if return_to_add {
                    self.mode = UiMode::AddAccount {
                        name_input,
                        label_input,
                        note_input,
                        browser_login_active: false,
                        login_error: None,
                    };
                }
            } else {
                self.mode = UiMode::Normal;
                self.footer_banner = None;
            }
        } else if clicked_settings {
            self.renaming = None;
            self.editing_note = None;
            self.confirm_delete = None;
            self.footer_banner = None;
            self.mode = UiMode::Settings;
        } else if clicked_manage {
            self.renaming = None;
            self.editing_note = None;
            self.confirm_delete = None;
            self.footer_banner = None;
            self.mode = if in_manage {
                UiMode::Normal
            } else {
                UiMode::Manage
            };
        } else if clicked_add {
            self.renaming = None;
            self.editing_note = None;
            self.confirm_delete = None;
            self.footer_banner = None;
            if !self.preview_mode {
                if in_agy {
                    self.reload_agy_profiles();
                } else {
                    self.live_info = self
                        .read_live_auth()
                        .ok()
                        .flatten()
                        .map(|b| parse_auth_snapshot(b.as_slice()))
                        .unwrap_or_default();
                }
            }
            self.mode = UiMode::AddAccount {
                name_input: String::new(),
                label_input: String::new(),
                note_input: String::new(),
                browser_login_active: false,
                login_error: None,
            };
        }

        // --- Board 22: Optional 36pt App Selector Sub-bar (Codex | Antigravity) ---
        if self.settings.show_antigravity && matches!(self.mode, UiMode::Normal | UiMode::Manage) {
            egui::TopBottomPanel::top("v2_app_tabs")
                .exact_height(48.0)
                .show_separator_line(false)
                .frame(egui::Frame::new().fill(v2::pal().shell))
                .show(ctx, |ui| {
                    let rect = ui.max_rect();
                    let seg_outer = Rect::from_min_size(
                        Pos2::new(rect.min.x + 16.0, rect.min.y),
                        Vec2::new((rect.width() - 32.0).max(160.0), 36.0),
                    );
                    ui.painter()
                        .rect_filled(seg_outer, CornerRadius::same(10), v2::pal().field);
                    let seg_w = (seg_outer.width() - 10.0) / 2.0;
                    let sel_idx = if self.active_tab == AppTab::Antigravity { 1.0 } else { 0.0 };
                    let anim_idx = ctx.animate_value_with_time(
                        egui::Id::new("seg_app_tab_pill"),
                        sel_idx,
                        if self.preview_mode { 0.0 } else { v2::anim_duration(0.14) },
                    );
                    let pill = Rect::from_min_size(
                        Pos2::new(
                            seg_outer.min.x + 3.0 + anim_idx * (seg_w + 4.0),
                            seg_outer.min.y + 3.0,
                        ),
                        Vec2::new(seg_w, 30.0),
                    );
                    ui.painter()
                        .rect_filled(pill, CornerRadius::same(8), v2::pal().hover);

                    for (i, (tab, lbl)) in [
                        (AppTab::Codex, "Codex"),
                        (AppTab::Antigravity, "Antigravity"),
                    ]
                    .iter()
                    .enumerate()
                    {
                        let sr = Rect::from_min_size(
                            Pos2::new(
                                seg_outer.min.x + 3.0 + i as f32 * (seg_w + 4.0),
                                seg_outer.min.y + 3.0,
                            ),
                            Vec2::new(seg_w, 30.0),
                        );
                        let sel = self.active_tab == *tab;
                        let resp = ui.interact(
                            sr,
                            ui.make_persistent_id(("app_tab", i)),
                            egui::Sense::click(),
                        );
                        if resp.hovered() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                        }
                        if resp.clicked() && !sel {
                            self.active_tab = *tab;
                            self.renaming = None;
                            self.editing_note = None;
                            self.confirm_delete = None;
                            self.footer_banner = None;
                            if *tab == AppTab::Antigravity && !self.preview_mode {
                                self.reload_agy_profiles();
                            }
                        }
                        if resp.has_focus() {
                            v2::paint_focus_ring(ui.painter(), sr, 8);
                        }
                        let tc = if sel { v2::pal().ink } else { v2::pal().body };
                        let f = if sel {
                            v2::font_semibold(14.0)
                        } else {
                            v2::font_regular(14.0)
                        };
                        let g = ui.painter().layout_no_wrap((*lbl).to_string(), f, tc);
                        ui.painter().galley(
                            Pos2::new(
                                sr.center().x - g.size().x / 2.0,
                                sr.center().y - g.size().y / 2.0 - 0.5,
                            ),
                            g,
                            tc,
                        );
                    }
                });
        }

        let spin_angle = if !self.preview_mode && v2::anim_duration(1.0) > 0.0 {
            (ctx.input(|i| i.time) as f32) * std::f32::consts::TAU * 1.15
        } else {
            0.0
        };

        // --- Fixed Footer ---
        let mut clicked_refresh = false;
        let mut clicked_cancel_switch = false;
        let failed_usage_count = self
            .profiles
            .iter()
            .filter(|p| self.usage_map.get(&p.name).and_then(|u| u.error.as_ref()).is_some())
            .count();

        egui::TopBottomPanel::bottom("v2_footer")
            .exact_height(footer_h)
            .show_separator_line(false)
            .frame(egui::Frame::new().fill(v2::pal().shell))
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                let cy = rect.center().y;
                let left = rect.min.x + 22.0;
                let right = rect.max.x - 20.0;
                let p = ui.painter();

                // 1. Two-line relaunch failure (08-recovery-3)
                if let Some(FooterBanner::RelaunchFailed { title, detail }) = &self.footer_banner {
                    let y1 = rect.min.y + 15.5;
                    v2::paint_icon(
                        p,
                        Rect::from_min_size(Pos2::new(left, y1 + 2.0), Vec2::splat(16.0)),
                        v2::Icon::Alert,
                        v2::pal().low,
                    );
                    p.text(
                        Pos2::new(left + 24.0, y1),
                        egui::Align2::LEFT_TOP,
                        title,
                        v2::font_semibold(14.0),
                        v2::pal().low,
                    );
                    p.text(
                        Pos2::new(left, y1 + 23.0),
                        egui::Align2::LEFT_TOP,
                        detail,
                        v2::font_regular(13.0),
                        v2::pal().body,
                    );
                    return;
                }

                // 2. Active switching busy state (01-switch-2 / Board 22 / Board 23b)
                if let Some(target_id) = &switching_target {
                    let msg = if let Some(PendingAction::SwitchingAgy {
                        window_count,
                        desktop_num,
                        ..
                    }) = &self.pending
                    {
                        match (*window_count > 1, desktop_num) {
                            (true, Some(d)) => {
                                format!("Closing Antigravity ({window_count} windows \u{00B7} Desktop {d})\u{2026}")
                            }
                            (false, Some(d)) => {
                                format!("Closing Antigravity (Desktop {d})\u{2026}")
                            }
                            (true, None) => {
                                format!("Closing Antigravity ({window_count} windows)\u{2026}")
                            }
                            (false, None) => "Closing Antigravity\u{2026}".to_string(),
                        }
                    } else if is_switching_agy {
                        "Closing Antigravity\u{2026}".to_string()
                    } else {
                        let target_lbl = self.display_label(target_id);
                        format!("Closing Codex for {target_lbl}\u{2026}")
                    };
                    v2::paint_icon_rotated(
                        p,
                        Rect::from_min_size(Pos2::new(left, cy - 8.0), Vec2::splat(16.0)),
                        v2::Icon::Restart,
                        v2::pal().ink,
                        -spin_angle,
                    );
                    p.text(
                        Pos2::new(left + 23.0, cy - 9.0),
                        egui::Align2::LEFT_TOP,
                        msg,
                        v2::font_regular(13.0),
                        v2::pal().ink,
                    );
                    let cancel_rect = Rect::from_min_size(Pos2::new(right - 76.0, cy - 16.0), Vec2::new(76.0, 32.0));
                    if v2::button_at(
                        ui,
                        cancel_rect,
                        "ft_cancel",
                        "Cancel",
                        None,
                        v2::BtnStyle::Secondary,
                        true,
                        10,
                        false,
                    )
                    .clicked()
                    {
                        clicked_cancel_switch = true;
                    }
                    return;
                }

                // 3. Settings footer (Board 25: show Export/Import feedback when present)
                if in_settings {
                    let (ic, msg, col) = match &self.footer_banner {
                        Some(FooterBanner::Success(m)) => (v2::Icon::Tick, m.as_str(), v2::pal().accent),
                        Some(FooterBanner::Error(m)) => (v2::Icon::Alert, m.as_str(), v2::pal().low),
                        Some(FooterBanner::Info(m)) => (v2::Icon::Desktop, m.as_str(), v2::pal().body),
                        _ => (v2::Icon::Tick, "Changes save automatically", v2::pal().meta),
                    };
                    v2::paint_icon(
                        p,
                        Rect::from_min_size(Pos2::new(left, cy - 8.0), Vec2::splat(16.0)),
                        ic,
                        col,
                    );
                    p.text(
                        Pos2::new(left + 23.0, cy - 9.0),
                        egui::Align2::LEFT_TOP,
                        msg,
                        v2::font_regular(13.0),
                        col,
                    );
                    return;
                }

                // 3b. Confirm clear Antigravity login footer (Board 22b)
                if in_confirm_clear {
                    v2::paint_icon(
                        p,
                        Rect::from_min_size(Pos2::new(left, cy - 8.0), Vec2::splat(16.0)),
                        v2::Icon::Desktop,
                        v2::pal().meta,
                    );
                    p.text(
                        Pos2::new(left + 23.0, cy - 9.0),
                        egui::Align2::LEFT_TOP,
                        "Next, sign in through Antigravity.",
                        v2::font_regular(13.0),
                        v2::pal().meta,
                    );
                    return;
                }

                // 4. Add account footer
                if let UiMode::AddAccount {
                    browser_login_active,
                    ..
                } = &self.mode
                {
                    if in_agy {
                        let (ic, text) = if let Some(email) = &self.agy_live_email {
                            (v2::Icon::Desktop, format!("Antigravity \u{00B7} {email}"))
                        } else {
                            (v2::Icon::Lock, "No Antigravity login detected".to_string())
                        };
                        v2::paint_icon(
                            p,
                            Rect::from_min_size(Pos2::new(left, cy - 8.0), Vec2::splat(16.0)),
                            ic,
                            v2::pal().meta,
                        );
                        p.text(
                            Pos2::new(left + 23.0, cy - 9.0),
                            egui::Align2::LEFT_TOP,
                            text,
                            v2::font_regular(13.0),
                            v2::pal().meta,
                        );
                        return;
                    }
                    if *browser_login_active {
                        v2::paint_icon(
                            p,
                            Rect::from_min_size(Pos2::new(left, cy - 8.0), Vec2::splat(16.0)),
                            v2::Icon::Time,
                            v2::pal().meta,
                        );
                        p.text(
                            Pos2::new(left + 23.0, cy - 9.0),
                            egui::Align2::LEFT_TOP,
                            "Waiting for sign-in",
                            v2::font_regular(13.0),
                            v2::pal().meta,
                        );
                    } else if let Some(email) = &self.live_info.email {
                        v2::paint_icon(
                            p,
                            Rect::from_min_size(Pos2::new(left, cy - 8.0), Vec2::splat(16.0)),
                            v2::Icon::Desktop,
                            v2::pal().meta,
                        );
                        p.text(
                            Pos2::new(left + 23.0, cy - 9.0),
                            egui::Align2::LEFT_TOP,
                            format!("Current login     {email}"),
                            v2::font_regular(13.0),
                            v2::pal().meta,
                        );
                    } else {
                        v2::paint_icon(
                            p,
                            Rect::from_min_size(Pos2::new(left, cy - 8.0), Vec2::splat(16.0)),
                            v2::Icon::Lock,
                            v2::pal().meta,
                        );
                        p.text(
                            Pos2::new(left + 23.0, cy - 9.0),
                            egui::Align2::LEFT_TOP,
                            "Logins are saved in Windows Credential Manager",
                            v2::font_regular(13.0),
                            v2::pal().meta,
                        );
                    }
                    return;
                }

                // 5. Empty state footer
                if !has_profiles {
                    let (ic, text) = if in_agy && self.agy_live_email.is_some() {
                        (v2::Icon::Desktop, "Antigravity login detected")
                    } else {
                        (v2::Icon::Lock, "Logins are saved in Windows Credential Manager")
                    };
                    v2::paint_icon(
                        p,
                        Rect::from_min_size(Pos2::new(left, cy - 8.0), Vec2::splat(16.0)),
                        ic,
                        v2::pal().meta,
                    );
                    p.text(
                        Pos2::new(left + 23.0, cy - 9.0),
                        egui::Align2::LEFT_TOP,
                        text,
                        v2::font_regular(13.0),
                        v2::pal().meta,
                    );
                    return;
                }

                // 6. Manage mode footer
                if in_manage {
                    let (ic, text, col) = if self.renaming.is_some() {
                        (v2::Icon::Pencil, "Enter saves the name. Esc cancels.".to_string(), v2::pal().body)
                    } else if self.editing_note.is_some() {
                        (v2::Icon::Pencil, "Enter saves the note. Esc cancels.".to_string(), v2::pal().body)
                    } else if self.confirm_delete.is_some() {
                        let del_msg = if in_agy {
                            "Deletes this profile folder and saved login"
                        } else {
                            "Your OpenAI account stays open"
                        };
                        (v2::Icon::Trash, del_msg.to_string(), v2::pal().body)
                    } else if let Some(FooterBanner::Success(msg)) = &self.footer_banner {
                        (v2::Icon::Tick, msg.clone(), v2::pal().accent)
                    } else {
                        (v2::Icon::Up, "Use the arrows to set the order".to_string(), v2::pal().body)
                    };
                    v2::paint_icon(
                        p,
                        Rect::from_min_size(Pos2::new(left, cy - 8.0), Vec2::splat(16.0)),
                        ic,
                        col,
                    );
                    p.text(
                        Pos2::new(left + 23.0, cy - 9.0),
                        egui::Align2::LEFT_TOP,
                        text,
                        v2::font_regular(13.0),
                        col,
                    );
                    if !in_agy {
                        let ref_rect = Rect::from_min_size(Pos2::new(right - 32.0, cy - 16.0), Vec2::splat(32.0));
                        if v2::icon_button_at(
                            ui,
                            ref_rect,
                            "ft_refresh_icon",
                            v2::Icon::Refresh,
                            18.0,
                            !self.refreshing,
                            false,
                            8,
                            "Refresh usage",
                        )
                        .clicked()
                        {
                            clicked_refresh = true;
                        }
                    }
                    return;
                }

                // 6b. Antigravity Accounts footer (Board 22: no Refresh button)
                if in_agy {
                    if let Some(banner) = &self.footer_banner {
                        let (ic, msg, col) = match banner {
                            FooterBanner::Success(m) => (v2::Icon::Tick, m.as_str(), v2::pal().accent),
                            FooterBanner::Info(m) => (v2::Icon::Desktop, m.as_str(), v2::pal().body),
                            FooterBanner::Error(m) => (v2::Icon::Alert, m.as_str(), v2::pal().low),
                            FooterBanner::RelaunchFailed { .. } => unreachable!(),
                        };
                        v2::paint_icon(
                            p,
                            Rect::from_min_size(Pos2::new(left, cy - 8.0), Vec2::splat(16.0)),
                            ic,
                            col,
                        );
                        p.text(
                            Pos2::new(left + 23.0, cy - 9.0),
                            egui::Align2::LEFT_TOP,
                            msg,
                            v2::font_regular(13.0),
                            col,
                        );
                        return;
                    }
                    let x0 = rect.min.x + 20.0;
                    v2::paint_icon(
                        p,
                        Rect::from_min_size(Pos2::new(x0, cy - 8.0), Vec2::splat(16.0)),
                        v2::Icon::Desktop,
                        v2::pal().meta,
                    );
                    let g_proc = p.layout_no_wrap(
                        "Antigravity".to_string(),
                        v2::font_semibold(13.0),
                        v2::pal().body,
                    );
                    let pw = g_proc.size().x;
                    p.galley(Pos2::new(x0 + 24.0, cy - 9.0), g_proc, v2::pal().body);
                    let dot_x = x0 + 24.0 + pw + 8.0;
                    p.text(
                        Pos2::new(dot_x, cy - 8.0),
                        egui::Align2::LEFT_TOP,
                        "\u{00B7}",
                        v2::font_regular(12.0),
                        v2::pal().meta,
                    );
                    p.text(
                        Pos2::new(dot_x + 11.0, cy - 9.0),
                        egui::Align2::LEFT_TOP,
                        "Switching restarts Antigravity",
                        v2::font_regular(13.0),
                        v2::pal().body,
                    );
                    return;
                }

                // 7. Normal Accounts footer (banner / error / failed-refresh / process+refresh)
                if let Some(banner) = &self.footer_banner {
                    let (ic, msg, col, show_btn) = match banner {
                        FooterBanner::Success(m) => (v2::Icon::Tick, m.as_str(), v2::pal().accent, false),
                        FooterBanner::Info(m) => (v2::Icon::Desktop, m.as_str(), v2::pal().body, false),
                        FooterBanner::Error(m) => (v2::Icon::Alert, m.as_str(), v2::pal().low, true),
                        FooterBanner::RelaunchFailed { .. } => unreachable!(),
                    };
                    v2::paint_icon(
                        p,
                        Rect::from_min_size(Pos2::new(left, cy - 8.0), Vec2::splat(16.0)),
                        ic,
                        col,
                    );
                    p.text(
                        Pos2::new(left + 23.0, cy - 9.0),
                        egui::Align2::LEFT_TOP,
                        msg,
                        v2::font_regular(13.0),
                        col,
                    );
                    if show_btn {
                        let ref_btn = Rect::from_min_size(Pos2::new(right - 76.0, cy - 16.0), Vec2::new(76.0, 32.0));
                        if v2::button_at(
                            ui,
                            ref_btn,
                            "ft_refresh_btn",
                            "Refresh",
                            None,
                            v2::BtnStyle::Secondary,
                            !self.refreshing,
                            10,
                            false,
                        )
                        .clicked()
                        {
                            clicked_refresh = true;
                        }
                    } else {
                        let ref_rect = Rect::from_min_size(Pos2::new(right - 32.0, cy - 16.0), Vec2::splat(32.0));
                        if v2::icon_button_at(
                            ui,
                            ref_rect,
                            "ft_refresh_done",
                            v2::Icon::Refresh,
                            18.0,
                            !self.refreshing,
                            false,
                            8,
                            "Refresh usage",
                        )
                        .clicked()
                        {
                            clicked_refresh = true;
                        }
                    }
                    return;
                }

                if failed_usage_count > 0 && !self.refreshing {
                    let msg = if failed_usage_count == 1 {
                        "One account needs a refresh".to_string()
                    } else {
                        format!("{failed_usage_count} accounts need a refresh")
                    };
                    v2::paint_icon(
                        p,
                        Rect::from_min_size(Pos2::new(left, cy - 8.0), Vec2::splat(16.0)),
                        v2::Icon::Alert,
                        v2::pal().warn,
                    );
                    p.text(
                        Pos2::new(left + 23.0, cy - 9.0),
                        egui::Align2::LEFT_TOP,
                        msg,
                        v2::font_regular(13.0),
                        v2::pal().warn,
                    );
                    let ref_btn = Rect::from_min_size(Pos2::new(right - 76.0, cy - 16.0), Vec2::new(76.0, 32.0));
                    if v2::button_at(
                        ui,
                        ref_btn,
                        "ft_refresh_warn",
                        "Refresh",
                        None,
                        v2::BtnStyle::Secondary,
                        true,
                        10,
                        false,
                    )
                    .clicked()
                    {
                        clicked_refresh = true;
                    }
                    return;
                }

                // Default process + refresh footer (accounts-dark, 09-credits-3)
                let (proc_ic, proc_name) = if self.codex_desktop_running {
                    (v2::Icon::Desktop, "Desktop")
                } else if self.codex_running {
                    (v2::Icon::Terminal, "CLI")
                } else {
                    (v2::Icon::Desktop, "Idle")
                };
                let x0 = rect.min.x + 20.0;
                v2::paint_icon(
                    p,
                    Rect::from_min_size(Pos2::new(x0, cy - 8.0), Vec2::splat(16.0)),
                    proc_ic,
                    v2::pal().meta,
                );
                let g_proc = p.layout_no_wrap(proc_name.to_string(), v2::font_semibold(13.0), v2::pal().body);
                let pw = g_proc.size().x;
                p.galley(Pos2::new(x0 + 24.0, cy - 9.0), g_proc, v2::pal().body);
                if self.codex_desktop_running || self.codex_running {
                    let dot_x = x0 + 24.0 + pw + 8.0;
                    p.text(
                        Pos2::new(dot_x, cy - 8.0),
                        egui::Align2::LEFT_TOP,
                        "\u{00B7}",
                        v2::font_regular(12.0),
                        v2::pal().meta,
                    );
                    let hint = if self.codex_desktop_running || self.codex_running {
                        "Switching restarts Codex"
                    } else {
                        ""
                    };
                    p.text(
                        Pos2::new(dot_x + 11.0, cy - 9.0),
                        egui::Align2::LEFT_TOP,
                        hint,
                        v2::font_regular(13.0),
                        v2::pal().body,
                    );
                }

                let ref_label = if self.refreshing { "Refreshing\u{2026}" } else { "Refresh" };
                let g_ref = p.layout_no_wrap(ref_label.to_string(), v2::font_semibold(13.0), v2::pal().body);
                let hit = Rect::from_min_size(
                    Pos2::new(right - 32.0 - g_ref.size().x - 6.0, cy - 16.0),
                    Vec2::new(g_ref.size().x + 38.0, 32.0),
                );
                let resp = ui.interact(
                    hit,
                    ui.make_persistent_id("ft_refresh_combo"),
                    if self.refreshing {
                        egui::Sense::hover()
                    } else {
                        egui::Sense::click()
                    },
                );
                if !self.refreshing && resp.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                let rcol = if self.refreshing {
                    v2::pal().accent
                } else if resp.hovered() {
                    v2::pal().ink
                } else {
                    v2::pal().body
                };
                p.text(
                    Pos2::new(right - 32.0 - 4.0, cy - 9.0),
                    egui::Align2::RIGHT_TOP,
                    ref_label,
                    v2::font_semibold(13.0),
                    rcol,
                );
                v2::paint_icon_rotated(
                    p,
                    Rect::from_min_size(Pos2::new(right - 25.0, cy - 9.0), Vec2::splat(18.0)),
                    v2::Icon::Refresh,
                    rcol,
                    if self.refreshing { spin_angle } else { 0.0 },
                );
                if resp.clicked() {
                    clicked_refresh = true;
                }
            });

        if clicked_refresh && !self.preview_mode {
            self.footer_banner = None;
            self.trigger_usage_refresh();
        }
        if clicked_cancel_switch {
            self.pending = None;
            self.preview_switching_target = None;
            self.footer_banner = Some(FooterBanner::Info("Switch cancelled".to_string()));
        }

        // --- Central Body ---
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(v2::pal().shell)
                    .inner_margin(egui::Margin::symmetric(16, 0)),
            )
            .show(ctx, |ui| {
                // 1. Settings Screen (06-settings.png)
                if in_settings {
                    let mut changed = false;
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            let w = ui.available_width();
                            // Card 1: Usage (height 183)
                            let (c1, _) = ui.allocate_exact_size(Vec2::new(w, 183.0), egui::Sense::hover());
                            let p = ui.painter();
                            p.rect_filled(c1, CornerRadius::same(15), v2::pal().sheet);

                            // Row 1: Refresh usage automatically
                            p.text(
                                Pos2::new(c1.min.x + 16.0, c1.min.y + 18.0),
                                egui::Align2::LEFT_TOP,
                                "Refresh usage automatically",
                                v2::font_semibold(15.0),
                                v2::pal().ink,
                            );
                            p.text(
                                Pos2::new(c1.min.x + 16.0, c1.min.y + 42.0),
                                egui::Align2::LEFT_TOP,
                                "Check all saved accounts every five minutes.",
                                v2::font_regular(13.0),
                                v2::pal().body,
                            );
                            let t1 = Rect::from_min_size(Pos2::new(c1.max.x - 60.0, c1.min.y + 26.0), Vec2::new(44.0, 26.0));
                            if v2::toggle_switch(ui, t1, "set_auto_poll", &mut self.settings.auto_poll) {
                                changed = true;
                            }

                            // Divider
                            let p = ui.painter();
                            p.rect_filled(
                                Rect::from_min_size(Pos2::new(c1.min.x + 16.0, c1.min.y + 78.0), Vec2::new(w - 32.0, 1.0)),
                                CornerRadius::ZERO,
                                v2::pal().line,
                            );

                            // Row 2: Use expiring reset credits
                            p.text(
                                Pos2::new(c1.min.x + 16.0, c1.min.y + 101.0),
                                egui::Align2::LEFT_TOP,
                                "Use expiring reset credits",
                                v2::font_semibold(15.0),
                                v2::pal().ink,
                            );
                            let desc2 = p.layout(
                                "On refresh, use available reset credits that expire within 10 minutes on any saved account.".to_string(),
                                v2::font_regular(13.0),
                                v2::pal().body,
                                (w - 92.0).max(160.0),
                            );
                            p.galley(Pos2::new(c1.min.x + 16.0, c1.min.y + 125.0), desc2, v2::pal().body);
                            let t2 = Rect::from_min_size(Pos2::new(c1.max.x - 60.0, c1.min.y + 118.0), Vec2::new(44.0, 26.0));
                            if v2::toggle_switch(ui, t2, "set_auto_reset", &mut self.settings.auto_reset) {
                                changed = true;
                            }

                            ui.add_space(16.0);

                            // Card 2: Tray and notifications (Windows) OR Notifications-only (Linux, Board 24)
                            #[cfg(windows)]
                            {
                            let tray_on = self.settings.tray_enabled;
                            let (c2, _) = ui.allocate_exact_size(Vec2::new(w, 435.0), egui::Sense::hover());
                            let p = ui.painter();
                            p.rect_filled(c2, CornerRadius::same(15), v2::pal().sheet);

                            p.text(
                                Pos2::new(c2.min.x + 16.0, c2.min.y + 19.0),
                                egui::Align2::LEFT_TOP,
                                "Show system tray icon",
                                v2::font_semibold(15.0),
                                v2::pal().ink,
                            );
                            let desc3 = p.layout(
                                "Open the switcher or refresh usage from the Windows system tray.".to_string(),
                                v2::font_regular(13.0),
                                v2::pal().body,
                                (w - 92.0).max(160.0),
                            );
                            p.galley(Pos2::new(c2.min.x + 16.0, c2.min.y + 43.0), desc3, v2::pal().body);
                            let t3 = Rect::from_min_size(Pos2::new(c2.max.x - 60.0, c2.min.y + 36.0), Vec2::new(44.0, 26.0));
                            if v2::toggle_switch(ui, t3, "set_tray", &mut self.settings.tray_enabled) {
                                changed = true;
                                if !self.preview_mode {
                                    if self.settings.tray_enabled && self.tray.is_none() {
                                        let (tx, rx) = mpsc::channel();
                                        self.tray = win32::TrayController::start(tx, self.settings.global_hotkey);
                                        self.tray_rx = Some(rx);
                                        self.update_tray_tooltip();
                                    } else if !self.settings.tray_enabled {
                                        self.tray = None;
                                        self.tray_rx = None;
                                    }
                                }
                            }

                            // Divider
                            let p = ui.painter();
                            p.rect_filled(
                                Rect::from_min_size(Pos2::new(c2.min.x + 16.0, c2.min.y + 98.0), Vec2::new(w - 32.0, 1.0)),
                                CornerRadius::ZERO,
                                v2::pal().line,
                            );

                            // Close button minimizes to tray
                            let sub_title_col = if tray_on { v2::pal().ink } else { v2::pal().meta };
                            let sub_body_col = if tray_on { v2::pal().body } else { v2::pal().meta };
                            p.text(
                                Pos2::new(c2.min.x + 16.0, c2.min.y + 115.0),
                                egui::Align2::LEFT_TOP,
                                "Close button minimizes to tray",
                                v2::font_semibold(15.0),
                                sub_title_col,
                            );
                            let desc_close = p.layout(
                                "Keep Codex Switch running in the tray when you close the window.".to_string(),
                                v2::font_regular(13.0),
                                sub_body_col,
                                (w - 92.0).max(160.0),
                            );
                            p.galley(Pos2::new(c2.min.x + 16.0, c2.min.y + 139.0), desc_close, sub_body_col);
                            let t_close = Rect::from_min_size(Pos2::new(c2.max.x - 60.0, c2.min.y + 128.0), Vec2::new(44.0, 26.0));
                            if v2::toggle_switch_enabled(ui, t_close, "set_close_tray", &mut self.settings.close_to_tray, tray_on) {
                                changed = true;
                            }

                            // Divider
                            let p = ui.painter();
                            p.rect_filled(
                                Rect::from_min_size(Pos2::new(c2.min.x + 16.0, c2.min.y + 190.0), Vec2::new(w - 32.0, 1.0)),
                                CornerRadius::ZERO,
                                v2::pal().line,
                            );

                            // Start minimized to tray
                            p.text(
                                Pos2::new(c2.min.x + 16.0, c2.min.y + 207.0),
                                egui::Align2::LEFT_TOP,
                                "Start minimized to tray",
                                v2::font_semibold(15.0),
                                sub_title_col,
                            );
                            let desc_min = p.layout(
                                "Launch quietly into the system tray without opening the window.".to_string(),
                                v2::font_regular(13.0),
                                sub_body_col,
                                (w - 92.0).max(160.0),
                            );
                            p.galley(Pos2::new(c2.min.x + 16.0, c2.min.y + 231.0), desc_min, sub_body_col);
                            let t_min = Rect::from_min_size(Pos2::new(c2.max.x - 60.0, c2.min.y + 224.0), Vec2::new(44.0, 26.0));
                            if v2::toggle_switch_enabled(ui, t_min, "set_start_min", &mut self.settings.start_minimized, tray_on) {
                                changed = true;
                            }

                            // Divider
                            let p = ui.painter();
                            p.rect_filled(
                                Rect::from_min_size(Pos2::new(c2.min.x + 16.0, c2.min.y + 286.0), Vec2::new(w - 32.0, 1.0)),
                                CornerRadius::ZERO,
                                v2::pal().line,
                            );

                            // Low-quota alert segmented control
                            p.text(
                                Pos2::new(c2.min.x + 16.0, c2.min.y + 303.0),
                                egui::Align2::LEFT_TOP,
                                "Low-quota alert",
                                v2::font_semibold(15.0),
                                sub_title_col,
                            );
                            let seg_outer = Rect::from_min_size(
                                Pos2::new(c2.min.x + 16.0, c2.min.y + 334.0),
                                Vec2::new(w - 32.0, 36.0),
                            );
                            p.rect_filled(seg_outer, CornerRadius::same(10), v2::pal().field);
                            let seg_w = (seg_outer.width() - 18.0) / 4.0;
                            let alert_vals = [(0u8, "Off"), (10, "10%"), (20, "20%"), (30, "30%")];
                            let alert_sel_idx = alert_vals
                                .iter()
                                .position(|(v, _)| *v == self.settings.low_alert_pct)
                                .unwrap_or(2) as f32;
                            let anim_alert_idx = ctx.animate_value_with_time(
                                egui::Id::new("seg_alert_pill"),
                                alert_sel_idx,
                                if self.preview_mode { 0.0 } else { v2::anim_duration(0.14) },
                            );
                            let pill_r = Rect::from_min_size(
                                Pos2::new(
                                    seg_outer.min.x + 3.0 + anim_alert_idx * (seg_w + 4.0),
                                    seg_outer.min.y + 3.0,
                                ),
                                Vec2::new(seg_w, 30.0),
                            );
                            ui.painter().rect_filled(
                                pill_r,
                                CornerRadius::same(8),
                                if tray_on { v2::pal().hover } else { v2::pal().disabled },
                            );
                            for (i, (val, lbl)) in alert_vals.iter().enumerate() {
                                let sr = Rect::from_min_size(
                                    Pos2::new(seg_outer.min.x + 3.0 + i as f32 * (seg_w + 4.0), seg_outer.min.y + 3.0),
                                    Vec2::new(seg_w, 30.0),
                                );
                                let sel = self.settings.low_alert_pct == *val;
                                let resp = ui.interact(
                                    sr,
                                    ui.make_persistent_id(("seg_alert", val)),
                                    if tray_on { egui::Sense::click() } else { egui::Sense::hover() },
                                );
                                if tray_on && resp.hovered() {
                                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                }
                                if resp.clicked() {
                                    self.settings.low_alert_pct = *val;
                                    changed = true;
                                }
                                if tray_on && resp.has_focus() {
                                    v2::paint_focus_ring(ui.painter(), sr, 8);
                                }
                                let tc = if !tray_on {
                                    v2::pal().meta
                                } else if sel {
                                    v2::pal().ink
                                } else {
                                    v2::pal().body
                                };
                                let f = if sel { v2::font_semibold(14.0) } else { v2::font_regular(14.0) };
                                let g = ui.painter().layout_no_wrap(lbl.to_string(), f, tc);
                                ui.painter().galley(
                                    Pos2::new(sr.center().x - g.size().x / 2.0, sr.center().y - g.size().y / 2.0 - 0.5),
                                    g,
                                    tc,
                                );
                            }

                            let alert_help = if tray_on {
                                "Notify me when either limit on the active account reaches this percentage or less."
                            } else {
                                "Turn the tray icon on to receive alerts. Your chosen threshold is saved."
                            };
                            let desc4 = ui.painter().layout(
                                alert_help.to_string(),
                                v2::font_regular(13.0),
                                sub_body_col,
                                w - 32.0,
                            );
                            ui.painter().galley(Pos2::new(c2.min.x + 16.0, c2.min.y + 381.0), desc4, sub_body_col);
                            }

                            #[cfg(not(windows))]
                            {
                                let (c2, _) = ui.allocate_exact_size(Vec2::new(w, 152.0), egui::Sense::hover());
                                let p = ui.painter();
                                p.rect_filled(c2, CornerRadius::same(15), v2::pal().sheet);
                                p.text(
                                    Pos2::new(c2.min.x + 16.0, c2.min.y + 16.0),
                                    egui::Align2::LEFT_TOP,
                                    "Notifications",
                                    v2::font_semibold(15.0),
                                    v2::pal().ink,
                                );
                                p.text(
                                    Pos2::new(c2.min.x + 16.0, c2.min.y + 40.0),
                                    egui::Align2::LEFT_TOP,
                                    "Low-quota alert",
                                    v2::font_regular(13.0),
                                    v2::pal().body,
                                );
                                let seg_outer = Rect::from_min_size(
                                    Pos2::new(c2.min.x + 16.0, c2.min.y + 62.0),
                                    Vec2::new(w - 32.0, 36.0),
                                );
                                p.rect_filled(seg_outer, CornerRadius::same(10), v2::pal().field);
                                let seg_w = (seg_outer.width() - 18.0) / 4.0;
                                let alert_vals = [(0u8, "Off"), (10, "10%"), (20, "20%"), (30, "30%")];
                                let alert_sel_idx = alert_vals
                                    .iter()
                                    .position(|(v, _)| *v == self.settings.low_alert_pct)
                                    .unwrap_or(2) as f32;
                                let anim_alert_idx = ctx.animate_value_with_time(
                                    egui::Id::new("seg_alert_pill_linux"),
                                    alert_sel_idx,
                                    if self.preview_mode { 0.0 } else { v2::anim_duration(0.14) },
                                );
                                let pill_r = Rect::from_min_size(
                                    Pos2::new(
                                        seg_outer.min.x + 3.0 + anim_alert_idx * (seg_w + 4.0),
                                        seg_outer.min.y + 3.0,
                                    ),
                                    Vec2::new(seg_w, 30.0),
                                );
                                ui.painter().rect_filled(pill_r, CornerRadius::same(8), v2::pal().hover);
                                for (i, (val, lbl)) in alert_vals.iter().enumerate() {
                                    let sr = Rect::from_min_size(
                                        Pos2::new(seg_outer.min.x + 3.0 + i as f32 * (seg_w + 4.0), seg_outer.min.y + 3.0),
                                        Vec2::new(seg_w, 30.0),
                                    );
                                    let sel = self.settings.low_alert_pct == *val;
                                    let resp = ui.interact(sr, ui.make_persistent_id(("seg_alert_l", val)), egui::Sense::click());
                                    if resp.hovered() {
                                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                    }
                                    if resp.clicked() {
                                        self.settings.low_alert_pct = *val;
                                        changed = true;
                                    }
                                    if resp.has_focus() {
                                        v2::paint_focus_ring(ui.painter(), sr, 8);
                                    }
                                    let tc = if sel { v2::pal().ink } else { v2::pal().body };
                                    let f = if sel { v2::font_semibold(14.0) } else { v2::font_regular(14.0) };
                                    let g = ui.painter().layout_no_wrap(lbl.to_string(), f, tc);
                                    ui.painter().galley(
                                        Pos2::new(sr.center().x - g.size().x / 2.0, sr.center().y - g.size().y / 2.0 - 0.5),
                                        g,
                                        tc,
                                    );
                                }
                                let desc_l = ui.painter().layout(
                                    "Send a desktop notification when either Codex limit reaches this threshold.".to_string(),
                                    v2::font_regular(13.0),
                                    v2::pal().body,
                                    w - 32.0,
                                );
                                ui.painter().galley(Pos2::new(c2.min.x + 16.0, c2.min.y + 108.0), desc_l, v2::pal().body);
                            }

                            ui.add_space(16.0);

                            // Card 3: Appearance (Theme + Interface scale, height 286 for 2-line wrap at 380w)
                            let (c3, _) = ui.allocate_exact_size(Vec2::new(w, 286.0), egui::Sense::hover());
                            let p = ui.painter();
                            p.rect_filled(c3, CornerRadius::same(15), v2::pal().sheet);

                            // Theme segmented control
                            p.text(
                                Pos2::new(c3.min.x + 16.0, c3.min.y + 16.0),
                                egui::Align2::LEFT_TOP,
                                "Theme",
                                v2::font_semibold(15.0),
                                v2::pal().ink,
                            );
                            let th_outer = Rect::from_min_size(
                                Pos2::new(c3.min.x + 16.0, c3.min.y + 47.0),
                                Vec2::new(w - 32.0, 36.0),
                            );
                            p.rect_filled(th_outer, CornerRadius::same(10), v2::pal().field);
                            let th_w = (th_outer.width() - 14.0) / 3.0;
                            let theme_vals = [
                                (ThemeMode::System, "System"),
                                (ThemeMode::Dark, "Dark"),
                                (ThemeMode::Light, "Light"),
                            ];
                            let th_sel_idx = theme_vals
                                .iter()
                                .position(|(v, _)| *v == self.settings.theme_mode)
                                .unwrap_or(1) as f32;
                            let anim_th_idx = ctx.animate_value_with_time(
                                egui::Id::new("seg_theme_pill"),
                                th_sel_idx,
                                if self.preview_mode { 0.0 } else { v2::anim_duration(0.14) },
                            );
                            let th_pill = Rect::from_min_size(
                                Pos2::new(
                                    th_outer.min.x + 3.0 + anim_th_idx * (th_w + 4.0),
                                    th_outer.min.y + 3.0,
                                ),
                                Vec2::new(th_w, 30.0),
                            );
                            ui.painter().rect_filled(th_pill, CornerRadius::same(8), v2::pal().hover);
                            for (i, (val, lbl)) in theme_vals.iter().enumerate() {
                                let sr = Rect::from_min_size(
                                    Pos2::new(th_outer.min.x + 3.0 + i as f32 * (th_w + 4.0), th_outer.min.y + 3.0),
                                    Vec2::new(th_w, 30.0),
                                );
                                let sel = self.settings.theme_mode == *val;
                                let resp = ui.interact(
                                    sr,
                                    ui.make_persistent_id(("seg_theme", i)),
                                    egui::Sense::click(),
                                );
                                if resp.hovered() {
                                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                }
                                if resp.clicked() {
                                    self.settings.theme_mode = *val;
                                    changed = true;
                                }
                                if resp.has_focus() {
                                    v2::paint_focus_ring(ui.painter(), sr, 8);
                                }
                                let tc = if sel { v2::pal().ink } else { v2::pal().body };
                                let f = if sel { v2::font_semibold(14.0) } else { v2::font_regular(14.0) };
                                let g = ui.painter().layout_no_wrap(lbl.to_string(), f, tc);
                                ui.painter().galley(
                                    Pos2::new(sr.center().x - g.size().x / 2.0, sr.center().y - g.size().y / 2.0 - 0.5),
                                    g,
                                    tc,
                                );
                            }
                            let theme_help = if cfg!(windows) {
                                "Follow Windows appearance or lock Dark or Light mode."
                            } else {
                                "Follow system appearance or lock Dark or Light mode."
                            };
                            let desc_th = ui.painter().layout(
                                theme_help.to_string(),
                                v2::font_regular(13.0),
                                v2::pal().body,
                                w - 32.0,
                            );
                            ui.painter().galley(Pos2::new(c3.min.x + 16.0, c3.min.y + 94.0), desc_th, v2::pal().body);

                            // Divider
                            ui.painter().rect_filled(
                                Rect::from_min_size(Pos2::new(c3.min.x + 16.0, c3.min.y + 138.0), Vec2::new(w - 32.0, 1.0)),
                                CornerRadius::ZERO,
                                v2::pal().line,
                            );

                            // Interface scale segmented control
                            ui.painter().text(
                                Pos2::new(c3.min.x + 16.0, c3.min.y + 154.0),
                                egui::Align2::LEFT_TOP,
                                "Interface scale",
                                v2::font_semibold(15.0),
                                v2::pal().ink,
                            );
                            let sc_outer = Rect::from_min_size(
                                Pos2::new(c3.min.x + 16.0, c3.min.y + 185.0),
                                Vec2::new(w - 32.0, 36.0),
                            );
                            ui.painter().rect_filled(sc_outer, CornerRadius::same(10), v2::pal().field);
                            let sc_w = (sc_outer.width() - 18.0) / 4.0;
                            let scale_vals = [(80u8, "80%"), (85, "85%"), (90, "90%"), (100, "100%")];
                            let sc_sel_idx = scale_vals
                                .iter()
                                .position(|(v, _)| *v == self.settings.ui_scale_pct)
                                .unwrap_or(3) as f32;
                            let anim_sc_idx = ctx.animate_value_with_time(
                                egui::Id::new("seg_scale_pill"),
                                sc_sel_idx,
                                if self.preview_mode { 0.0 } else { v2::anim_duration(0.14) },
                            );
                            let sc_pill = Rect::from_min_size(
                                Pos2::new(
                                    sc_outer.min.x + 3.0 + anim_sc_idx * (sc_w + 4.0),
                                    sc_outer.min.y + 3.0,
                                ),
                                Vec2::new(sc_w, 30.0),
                            );
                            ui.painter().rect_filled(sc_pill, CornerRadius::same(8), v2::pal().hover);
                            for (i, (val, lbl)) in scale_vals.iter().enumerate() {
                                let sr = Rect::from_min_size(
                                    Pos2::new(sc_outer.min.x + 3.0 + i as f32 * (sc_w + 4.0), sc_outer.min.y + 3.0),
                                    Vec2::new(sc_w, 30.0),
                                );
                                let sel = self.settings.ui_scale_pct == *val;
                                let resp = ui.interact(
                                    sr,
                                    ui.make_persistent_id(("seg_scale", val)),
                                    egui::Sense::click(),
                                );
                                if resp.hovered() {
                                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                }
                                if resp.clicked() {
                                    self.settings.ui_scale_pct = *val;
                                    changed = true;
                                }
                                if resp.has_focus() {
                                    v2::paint_focus_ring(ui.painter(), sr, 8);
                                }
                                let tc = if sel { v2::pal().ink } else { v2::pal().body };
                                let f = if sel { v2::font_semibold(14.0) } else { v2::font_regular(14.0) };
                                let g = ui.painter().layout_no_wrap(lbl.to_string(), f, tc);
                                ui.painter().galley(
                                    Pos2::new(sr.center().x - g.size().x / 2.0, sr.center().y - g.size().y / 2.0 - 0.5),
                                    g,
                                    tc,
                                );
                            }
                            let desc5 = ui.painter().layout(
                                "Reduce interface size for smaller screens. You can also press Ctrl - / Ctrl + / Ctrl 0.".to_string(),
                                v2::font_regular(13.0),
                                v2::pal().body,
                                w - 32.0,
                            );
                            ui.painter().galley(Pos2::new(c3.min.x + 16.0, c3.min.y + 232.0), desc5, v2::pal().body);

                            ui.add_space(16.0);

                            // Card 4: Antigravity integration + IDE sync (Board 24)
                            let agy_on = self.settings.show_antigravity;
                            let (c4, _) = ui.allocate_exact_size(Vec2::new(w, 190.0), egui::Sense::hover());
                            let p = ui.painter();
                            p.rect_filled(c4, CornerRadius::same(15), v2::pal().sheet);
                            p.text(
                                Pos2::new(c4.min.x + 16.0, c4.min.y + 16.0),
                                egui::Align2::LEFT_TOP,
                                "Show Antigravity tab",
                                v2::font_semibold(15.0),
                                v2::pal().ink,
                            );
                            let desc_agy = p.layout(
                                "Show both apps in Accounts and Manage. Turning this off keeps your saved profiles.".to_string(),
                                v2::font_regular(13.0),
                                v2::pal().body,
                                (w - 92.0).max(160.0),
                            );
                            p.galley(Pos2::new(c4.min.x + 16.0, c4.min.y + 40.0), desc_agy, v2::pal().body);
                            let t_agy = Rect::from_min_size(Pos2::new(c4.max.x - 60.0, c4.min.y + 34.0), Vec2::new(44.0, 26.0));
                            if v2::toggle_switch(ui, t_agy, "set_show_agy", &mut self.settings.show_antigravity) {
                                changed = true;
                                if !self.settings.show_antigravity {
                                    self.active_tab = AppTab::Codex;
                                } else if !self.preview_mode {
                                    self.reload_agy_profiles();
                                }
                            }

                            // Divider
                            ui.painter().rect_filled(
                                Rect::from_min_size(Pos2::new(c4.min.x + 16.0, c4.min.y + 92.0), Vec2::new(w - 32.0, 1.0)),
                                CornerRadius::ZERO,
                                v2::pal().line,
                            );

                            let ide_title_col = if agy_on { v2::pal().ink } else { v2::pal().meta };
                            let ide_body_col = if agy_on { v2::pal().body } else { v2::pal().meta };
                            ui.painter().text(
                                Pos2::new(c4.min.x + 28.0, c4.min.y + 108.0),
                                egui::Align2::LEFT_TOP,
                                "Sync Antigravity IDE windows",
                                v2::font_semibold(14.5),
                                ide_title_col,
                            );
                            let desc_ide = ui.painter().layout(
                                "Close and reopen Antigravity IDE 2.6+ when switching.".to_string(),
                                v2::font_regular(13.0),
                                ide_body_col,
                                (w - 104.0).max(150.0),
                            );
                            ui.painter().galley(Pos2::new(c4.min.x + 28.0, c4.min.y + 132.0), desc_ide, ide_body_col);
                            let t_ide = Rect::from_min_size(Pos2::new(c4.max.x - 60.0, c4.min.y + 124.0), Vec2::new(44.0, 26.0));
                            if v2::toggle_switch_enabled(ui, t_ide, "set_sync_ide", &mut self.settings.sync_agy_ide, agy_on) {
                                changed = true;
                            }

                            ui.add_space(16.0);

                            // Card 5: Shortcuts & Backup (Board 24)
                            let mut do_export = false;
                            let mut do_import = false;
                            let c5_h = if cfg!(windows) { 212.0 } else { 128.0 };
                            let (c5, _) = ui.allocate_exact_size(Vec2::new(w, c5_h), egui::Sense::hover());
                            ui.painter().rect_filled(c5, CornerRadius::same(15), v2::pal().sheet);

                            let meta_y0 = if cfg!(windows) {
                                let hk_on = self.settings.tray_enabled;
                                let hk_title_col = if hk_on { v2::pal().ink } else { v2::pal().meta };
                                let hk_body_col = if hk_on { v2::pal().body } else { v2::pal().meta };
                                ui.painter().text(
                                    Pos2::new(c5.min.x + 16.0, c5.min.y + 18.0),
                                    egui::Align2::LEFT_TOP,
                                    "Global shortcut",
                                    v2::font_semibold(15.0),
                                    hk_title_col,
                                );
                                // Keycap badge: Ctrl + Alt + S
                                let cap_r = Rect::from_min_size(
                                    Pos2::new(c5.min.x + 132.0, c5.min.y + 15.0),
                                    Vec2::new(98.0, 24.0),
                                );
                                ui.painter().rect_filled(cap_r, CornerRadius::same(6), v2::pal().field);
                                ui.painter().rect_stroke(
                                    cap_r,
                                    CornerRadius::same(6),
                                    egui::Stroke::new(1.0_f32, if hk_on { v2::pal().edge } else { v2::pal().line }),
                                    egui::StrokeKind::Inside,
                                );
                                let cap_g = ui.painter().layout_no_wrap(
                                    "Ctrl + Alt + S".to_string(),
                                    v2::font_regular(12.0),
                                    hk_body_col,
                                );
                                ui.painter().galley(
                                    Pos2::new(
                                        cap_r.center().x - cap_g.size().x / 2.0,
                                        cap_r.center().y - cap_g.size().y / 2.0,
                                    ),
                                    cap_g,
                                    hk_body_col,
                                );
                                let hk_help = if hk_on {
                                    "Open Codex Switch from any window."
                                } else {
                                    "Turn the tray icon on to use the global shortcut."
                                };
                                ui.painter().text(
                                    Pos2::new(c5.min.x + 16.0, c5.min.y + 44.0),
                                    egui::Align2::LEFT_TOP,
                                    hk_help,
                                    v2::font_regular(13.0),
                                    hk_body_col,
                                );
                                let t_hk = Rect::from_min_size(Pos2::new(c5.max.x - 60.0, c5.min.y + 26.0), Vec2::new(44.0, 26.0));
                                if v2::toggle_switch_enabled(ui, t_hk, "set_hotkey", &mut self.settings.global_hotkey, hk_on) {
                                    changed = true;
                                    #[cfg(windows)]
                                    if let Some(tray) = &self.tray {
                                        tray.set_hotkey(self.settings.global_hotkey);
                                    }
                                }
                                ui.painter().rect_filled(
                                    Rect::from_min_size(Pos2::new(c5.min.x + 16.0, c5.min.y + 80.0), Vec2::new(w - 32.0, 1.0)),
                                    CornerRadius::ZERO,
                                    v2::pal().line,
                                );
                                c5.min.y + 96.0
                            } else {
                                c5.min.y + 16.0
                            };

                            ui.painter().text(
                                Pos2::new(c5.min.x + 16.0, meta_y0),
                                egui::Align2::LEFT_TOP,
                                "Profile metadata",
                                v2::font_semibold(15.0),
                                v2::pal().ink,
                            );
                            let desc_meta = ui.painter().layout(
                                "Export or import display names, notes and order. Tokens are never exported.".to_string(),
                                v2::font_regular(13.0),
                                v2::pal().body,
                                w - 32.0,
                            );
                            ui.painter().galley(Pos2::new(c5.min.x + 16.0, meta_y0 + 24.0), desc_meta, v2::pal().body);
                            let exp_r = Rect::from_min_size(Pos2::new(c5.min.x + 16.0, meta_y0 + 68.0), Vec2::new(86.0, 32.0));
                            if v2::button_at(ui, exp_r, "set_export_meta", "Export\u{2026}", None, v2::BtnStyle::Secondary, true, 8, false).clicked() {
                                do_export = true;
                                self.pending_focus_id = Some(ui.make_persistent_id("set_export_meta"));
                            }
                            let imp_r = Rect::from_min_size(Pos2::new(exp_r.max.x + 8.0, meta_y0 + 68.0), Vec2::new(86.0, 32.0));
                            if v2::button_at(ui, imp_r, "set_import_meta", "Import\u{2026}", None, v2::BtnStyle::Secondary, true, 8, false).clicked() {
                                do_import = true;
                                self.pending_focus_id = Some(ui.make_persistent_id("set_import_meta"));
                            }
                            if do_export && !self.preview_mode {
                                self.export_metadata();
                            }
                            if do_import && !self.preview_mode {
                                self.import_metadata();
                            }
                        });
                    if changed && !self.preview_mode {
                        self.settings.save(&self.paths.settings_file);
                    }
                    return;
                }

                // 1b. Board 22b: Confirm before clearing live Antigravity login
                if matches!(self.mode, UiMode::ConfirmClearAgy { .. }) {
                    if let UiMode::ConfirmClearAgy {
                        return_to_add,
                        name_input,
                        label_input,
                        note_input,
                        mut focus_cancel_once,
                    } = std::mem::replace(&mut self.mode, UiMode::Normal)
                    {
                        let mut cancelled = ctx.input(|i| i.key_pressed(egui::Key::Escape));
                        let mut confirmed = false;

                        egui::Frame::new()
                            .fill(v2::pal().sheet)
                            .corner_radius(CornerRadius::same(15))
                            .inner_margin(egui::Margin::symmetric(20, if compact { 14 } else { 20 }))
                            .show(ui, |ui| {
                                ui.set_min_size(ui.available_size());
                                ui.spacing_mut().item_spacing.y = 0.0;
                                let w = ui.available_width();
                                let live_email = self
                                    .agy_live_email
                                    .clone()
                                    .unwrap_or_else(|| "Current Antigravity login".to_string());
                                let live_name = self
                                    .agy_active
                                    .as_deref()
                                    .map(|n| self.agy_display_label(n))
                                    .unwrap_or_else(|| "Antigravity".to_string());
                                let avatar_seed = live_email
                                    .split('@')
                                    .next()
                                    .unwrap_or("studio");

                                let (hdr, _) = ui.allocate_exact_size(Vec2::new(w, 28.0), egui::Sense::hover());
                                ui.painter().text(
                                    hdr.min,
                                    egui::Align2::LEFT_TOP,
                                    "Clear live login?",
                                    v2::font_semibold(18.0),
                                    v2::pal().ink,
                                );
                                ui.add_space(12.0);

                                let (id_row, _) = ui.allocate_exact_size(Vec2::new(w, 42.0), egui::Sense::hover());
                                v2::paint_avatar(
                                    ui.painter(),
                                    Rect::from_min_size(Pos2::new(id_row.min.x, id_row.min.y + 4.0), Vec2::splat(32.0)),
                                    avatar_seed,
                                    v2::pal().ink,
                                );
                                ui.painter().text(
                                    Pos2::new(id_row.min.x + 44.0, id_row.min.y + 2.0),
                                    egui::Align2::LEFT_TOP,
                                    &live_name,
                                    v2::font_semibold(15.0),
                                    v2::pal().ink,
                                );
                                ui.painter().text(
                                    Pos2::new(id_row.min.x + 44.0, id_row.min.y + 22.0),
                                    egui::Align2::LEFT_TOP,
                                    &live_email,
                                    v2::font_regular(13.0),
                                    v2::pal().body,
                                );
                                ui.add_space(14.0);

                                let body = ui.painter().layout(
                                    "This signs you out of Antigravity on this PC. Your saved profiles will stay available.".to_string(),
                                    v2::font_regular(13.5),
                                    v2::pal().body,
                                    w,
                                );
                                let bh = body.size().y;
                                let (br, _) = ui.allocate_exact_size(Vec2::new(w, bh), egui::Sense::hover());
                                ui.painter().galley(br.min, body, v2::pal().body);

                                let rem = (ui.available_height() - 44.0).max(16.0);
                                ui.add_space(rem);

                                let (act_row, _) = ui.allocate_exact_size(Vec2::new(w, 40.0), egui::Sense::hover());
                                let bw = ((w - 8.0) / 2.0).max(110.0);
                                let c_rect = Rect::from_min_size(act_row.min, Vec2::new(bw, 38.0));
                                let c_resp = v2::button_at(
                                    ui,
                                    c_rect,
                                    "agy_clear_cancel",
                                    "Cancel",
                                    None,
                                    v2::BtnStyle::Secondary,
                                    true,
                                    10,
                                    false,
                                );
                                if focus_cancel_once {
                                    c_resp.request_focus();
                                    focus_cancel_once = false;
                                }
                                if c_resp.clicked() {
                                    cancelled = true;
                                }
                                let ok_rect = Rect::from_min_size(
                                    Pos2::new(c_rect.max.x + 8.0, act_row.min.y),
                                    Vec2::new(bw, 38.0),
                                );
                                if v2::button_at(
                                    ui,
                                    ok_rect,
                                    "agy_clear_confirm",
                                    "Clear login",
                                    None,
                                    v2::BtnStyle::Critical,
                                    true,
                                    10,
                                    false,
                                )
                                .clicked()
                                {
                                    confirmed = true;
                                }
                            });

                        if confirmed && !self.preview_mode {
                            self.clear_live_agy_and_add_new(&name_input, &label_input, &note_input);
                        } else if cancelled {
                            if return_to_add {
                                self.mode = UiMode::AddAccount {
                                    name_input,
                                    label_input,
                                    note_input,
                                    browser_login_active: false,
                                    login_error: None,
                                };
                            } else {
                                self.mode = UiMode::Normal;
                            }
                        } else {
                            self.mode = UiMode::ConfirmClearAgy {
                                return_to_add,
                                name_input,
                                label_input,
                                note_input,
                                focus_cancel_once,
                            };
                        }
                    }
                    return;
                }

                // 2. Add Account Form (Codex: 02-add-2/3, 03-sign-in-2; Antigravity: Board 22 & 22b)
                if matches!(self.mode, UiMode::AddAccount { .. }) && in_agy {
                    if let UiMode::AddAccount {
                        mut name_input,
                        mut label_input,
                        mut note_input,
                        mut login_error,
                        ..
                    } = std::mem::replace(&mut self.mode, UiMode::Normal)
                    {
                        let mut stay_in_add = true;
                        let mut save_live = false;
                        let mut ask_clear = false;

                        egui::Frame::new()
                            .fill(v2::pal().sheet)
                            .corner_radius(CornerRadius::same(15))
                            .inner_margin(egui::Margin::symmetric(20, if compact { 12 } else { 18 }))
                            .show(ui, |ui| {
                                ui.set_min_size(ui.available_size());
                                ui.spacing_mut().item_spacing.y = 0.0;
                                let field_w = ui.available_width();
                                let actions_h = if compact { 44.0 } else { 88.0 };
                                let scroll_h = (ui.available_height() - actions_h - 10.0).max(60.0);

                                egui::ScrollArea::vertical()
                                    .max_height(scroll_h)
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        ui.spacing_mut().item_spacing.y = 0.0;
                                        let inner_w = ui.available_width();
                                        let draw_field = |ui: &mut egui::Ui,
                                                          lbl: &str,
                                                          val: &mut String,
                                                          hint: &str| {
                                            ui.label(v2::rt_semi(lbl, 14.0, v2::pal().body));
                                            ui.add_space(if compact { 4.0 } else { 6.0 });
                                            ui.add(
                                                egui::TextEdit::singleline(val)
                                                    .hint_text(hint)
                                                    .font(v2::font_regular(14.0))
                                                    .margin(egui::Margin::symmetric(
                                                        12,
                                                        if compact { 6 } else { 9 },
                                                    ))
                                                    .desired_width(inner_w),
                                            );
                                            ui.add_space(if compact { 8.0 } else { 12.0 });
                                        };
                                        let next_hint = agy::next_profile_name(&self.agy_profiles);
                                        let id_invalid = !name_input.trim().is_empty()
                                            && !agy::is_launchable(name_input.trim());
                                        ui.label(v2::rt_semi("Profile ID", 14.0, v2::pal().body));
                                        ui.add_space(if compact { 4.0 } else { 6.0 });
                                        ui.scope(|ui| {
                                            if id_invalid {
                                                let col = v2::pal().low;
                                                ui.visuals_mut().widgets.inactive.bg_stroke = egui::Stroke::new(1.0_f32, col);
                                                ui.visuals_mut().widgets.hovered.bg_stroke = egui::Stroke::new(1.0_f32, col);
                                                ui.visuals_mut().widgets.active.bg_stroke = egui::Stroke::new(1.0_f32, col);
                                            }
                                            ui.add(
                                                egui::TextEdit::singleline(&mut name_input)
                                                    .hint_text(&format!("Optional (e.g. {next_hint})"))
                                                    .font(v2::font_regular(14.0))
                                                    .margin(egui::Margin::symmetric(12, if compact { 6 } else { 9 }))
                                                    .desired_width(inner_w),
                                            );
                                        });
                                        if id_invalid {
                                            ui.add_space(4.0);
                                            let g = ui.painter().layout(
                                                "Antigravity profile ID must be 'Antigravity' or 'Antigravity<number>'".to_string(),
                                                v2::font_regular(12.5),
                                                v2::pal().low,
                                                inner_w,
                                            );
                                            let h = g.size().y;
                                            let (r, _) = ui.allocate_exact_size(Vec2::new(inner_w, h), egui::Sense::hover());
                                            ui.painter().galley(r.min, g, v2::pal().low);
                                        }
                                        ui.add_space(if compact { 8.0 } else { 12.0 });
                                        draw_field(ui, "Display name", &mut label_input, "Sandbox");
                                        draw_field(ui, "Note", &mut note_input, "Optional");
                                        if let Some(err) = &login_error {
                                            ui.add_space(6.0);
                                            let g = ui.painter().layout(
                                                err.clone(),
                                                v2::font_regular(13.0),
                                                v2::pal().low,
                                                field_w,
                                            );
                                            let h = g.size().y;
                                            let (r, _) = ui.allocate_exact_size(Vec2::new(field_w, h), egui::Sense::hover());
                                            ui.painter().galley(r.min, g, v2::pal().low);
                                        } else if !compact {
                                            ui.add_space(8.0);
                                            let hint_copy = if self.agy_live_email.is_none() {
                                                "Sign in through Antigravity first. Return here to save your login."
                                            } else {
                                                "To add another account, confirm sign-out first. Then sign in through Antigravity."
                                            };
                                            let g = ui.painter().layout(
                                                hint_copy.to_string(),
                                                v2::font_regular(13.0),
                                                v2::pal().body,
                                                field_w,
                                            );
                                            let h = g.size().y;
                                            let (r, _) = ui.allocate_exact_size(Vec2::new(field_w, h), egui::Sense::hover());
                                            ui.painter().galley(r.min, g, v2::pal().body);
                                        }
                                    });

                                ui.add_space(10.0);
                                let has_live = self.agy_live_email.is_some();
                                let id_ok = name_input.trim().is_empty()
                                    || agy::is_launchable(name_input.trim());
                                if compact {
                                    let (row, _) = ui.allocate_exact_size(Vec2::new(field_w, 38.0), egui::Sense::hover());
                                    let bw = ((field_w - 8.0) / 2.0).max(110.0);
                                    let b1 = Rect::from_min_size(row.min, Vec2::new(bw, 38.0));
                                    if v2::button_at(
                                        ui,
                                        b1,
                                        "agy_add_save_compact",
                                        "Save login",
                                        None,
                                        if has_live { v2::BtnStyle::Primary } else { v2::BtnStyle::Secondary },
                                        has_live && id_ok,
                                        10,
                                        false,
                                    )
                                    .clicked()
                                    {
                                        save_live = true;
                                    }
                                    let b2 = Rect::from_min_size(Pos2::new(b1.max.x + 8.0, row.min.y), Vec2::new(bw, 38.0));
                                    if v2::button_at(
                                        ui,
                                        b2,
                                        "agy_add_clear_compact",
                                        "Add another\u{2026}",
                                        None,
                                        if has_live { v2::BtnStyle::Secondary } else { v2::BtnStyle::Primary },
                                        true,
                                        10,
                                        false,
                                    )
                                    .clicked()
                                    {
                                        ask_clear = true;
                                    }
                                } else {
                                    let (r1, _) = ui.allocate_exact_size(Vec2::new(field_w, 40.0), egui::Sense::hover());
                                    if v2::button_at(
                                        ui,
                                        r1,
                                        "agy_add_save",
                                        "Save current login",
                                        None,
                                        if has_live { v2::BtnStyle::Primary } else { v2::BtnStyle::Secondary },
                                        has_live && id_ok,
                                        10,
                                        false,
                                    )
                                    .clicked()
                                    {
                                        save_live = true;
                                    }
                                    ui.add_space(8.0);
                                    let (r2, _) = ui.allocate_exact_size(Vec2::new(field_w, 40.0), egui::Sense::hover());
                                    if v2::button_at(
                                        ui,
                                        r2,
                                        "agy_add_clear",
                                        "Clear live login & add new",
                                        None,
                                        if has_live { v2::BtnStyle::Secondary } else { v2::BtnStyle::Primary },
                                        true,
                                        10,
                                        false,
                                    )
                                    .clicked()
                                    {
                                        ask_clear = true;
                                    }
                                }
                            });

                        if save_live && !self.preview_mode {
                            match self.save_current_agy_login(&name_input, &label_input, &note_input) {
                                Ok(()) => stay_in_add = false,
                                Err(err) => login_error = Some(err),
                            }
                        } else if ask_clear {
                            self.mode = UiMode::ConfirmClearAgy {
                                return_to_add: true,
                                name_input,
                                label_input,
                                note_input,
                                focus_cancel_once: true,
                            };
                            return;
                        }
                        if stay_in_add {
                            self.mode = UiMode::AddAccount {
                                name_input,
                                label_input,
                                note_input,
                                browser_login_active: false,
                                login_error,
                            };
                        }
                    }
                    return;
                }

                // 2b. Antigravity Empty State & Accounts / Manage List (Board 22 & 22b)
                if in_agy && !matches!(self.mode, UiMode::AddAccount { .. }) {
                    if !has_profiles {
                        egui::Frame::new()
                            .fill(v2::pal().sheet)
                            .corner_radius(CornerRadius::same(15))
                            .show(ui, |ui| {
                                ui.set_min_size(ui.available_size());
                                egui::ScrollArea::vertical()
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        let avail = ui.available_size();
                                        let (sheet, _) = ui.allocate_exact_size(
                                            Vec2::new(avail.x, avail.y.max(240.0)),
                                            egui::Sense::hover(),
                                        );
                                        let p = ui.painter();
                                        let cx = sheet.center().x;
                                        let y0 = if compact { sheet.min.y + 18.0 } else { sheet.min.y + 84.0 };
                                        let btn_w = (sheet.width() - 40.0).min(280.0);

                                        if let Some(live_email) = self.agy_live_email.clone() {
                                            let seed = live_email.split('@').next().unwrap_or("studio");
                                            v2::paint_avatar(
                                                p,
                                                Rect::from_min_size(Pos2::new(cx - 16.0, y0), Vec2::splat(32.0)),
                                                seed,
                                                v2::pal().accent,
                                            );
                                            p.text(
                                                Pos2::new(cx, y0 + 44.0),
                                                egui::Align2::CENTER_TOP,
                                                "Save this login?",
                                                v2::font_semibold(21.0),
                                                v2::pal().ink,
                                            );
                                            p.text(
                                                Pos2::new(cx, y0 + 76.0),
                                                egui::Align2::CENTER_TOP,
                                                &live_email,
                                                v2::font_regular(14.0),
                                                v2::pal().body,
                                            );
                                            let b1 = Rect::from_min_size(Pos2::new(cx - btn_w / 2.0, y0 + 114.0), Vec2::new(btn_w, 38.0));
                                            if v2::button_at(
                                                ui,
                                                b1,
                                                "agy_empty_save",
                                                "Save current account",
                                                None,
                                                v2::BtnStyle::Primary,
                                                !is_switching,
                                                10,
                                                false,
                                            )
                                            .clicked()
                                                && !self.preview_mode
                                            {
                                                if let Err(err) = self.save_current_agy_login("", "", "") {
                                                    self.footer_banner = Some(FooterBanner::Error(err));
                                                }
                                            }
                                            let b2 = Rect::from_min_size(Pos2::new(cx - btn_w / 2.0, y0 + 162.0), Vec2::new(btn_w, 38.0));
                                            if v2::button_at(
                                                ui,
                                                b2,
                                                "agy_empty_another",
                                                "Sign into another account",
                                                None,
                                                v2::BtnStyle::Secondary,
                                                !is_switching,
                                                10,
                                                false,
                                            )
                                            .clicked()
                                            {
                                                self.mode = UiMode::ConfirmClearAgy {
                                                    return_to_add: false,
                                                    name_input: String::new(),
                                                    label_input: String::new(),
                                                    note_input: String::new(),
                                                    focus_cancel_once: true,
                                                };
                                            }
                                        } else {
                                            v2::paint_icon(
                                                p,
                                                Rect::from_min_size(Pos2::new(cx - 20.0, y0), Vec2::splat(40.0)),
                                                v2::Icon::Monogram,
                                                v2::pal().accent,
                                            );
                                            p.text(
                                                Pos2::new(cx, y0 + 54.0),
                                                egui::Align2::CENTER_TOP,
                                                "No Antigravity profiles yet",
                                                v2::font_semibold(20.0),
                                                v2::pal().ink,
                                            );
                                            p.text(
                                                Pos2::new(cx, y0 + 86.0),
                                                egui::Align2::CENTER_TOP,
                                                "Sign in through Antigravity to save a profile.",
                                                v2::font_regular(13.5),
                                                v2::pal().body,
                                            );
                                            let b1 = Rect::from_min_size(Pos2::new(cx - btn_w / 2.0, y0 + 126.0), Vec2::new(btn_w, 38.0));
                                            if v2::button_at(
                                                ui,
                                                b1,
                                                "agy_empty_new",
                                                "Launch Antigravity to sign in",
                                                None,
                                                v2::BtnStyle::Primary,
                                                !is_switching,
                                                10,
                                                false,
                                            )
                                            .clicked()
                                                && !self.preview_mode
                                            {
                                                self.clear_live_agy_and_add_new("", "", "");
                                            }
                                        }
                                    });
                            });
                        return;
                    }

                    // Antigravity Accounts / Manage List
                    let mut agy_switch_target: Option<String> = None;
                    let mut agy_move_req: Option<(String, isize)> = None;
                    let mut agy_delete_target: Option<String> = None;
                    let mut agy_commit_rename = false;
                    let mut agy_cancel_rename = false;
                    let mut agy_commit_note = false;
                    let mut agy_cancel_note = false;
                    let mut agy_focus_after: Option<egui::Id> = None;
                    let count = self.agy_profiles.len();
                    let list_snapshot = self.agy_profiles.clone();
                    let now_sys = SystemTime::now();

                    egui::Frame::new()
                        .fill(v2::pal().sheet)
                        .corner_radius(CornerRadius::same(15))
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical()
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    ui.spacing_mut().item_spacing.y = 0.0;
                                    let w = ui.available_width();

                                    for (idx, prof) in list_snapshot.iter().enumerate() {
                                        let is_active = self.agy_active.as_deref() == Some(prof.name.as_str());
                                        let is_this_switching = is_switching_agy
                                            && switching_target.as_deref() == Some(prof.name.as_str());
                                        let is_renaming = self
                                            .renaming
                                            .as_ref()
                                            .is_some_and(|(n, _)| n == &prof.name);
                                        let is_editing_note = self
                                            .editing_note
                                            .as_ref()
                                            .is_some_and(|(n, _)| n == &prof.name);
                                        let is_confirming_del = self.confirm_delete.as_deref() == Some(prof.name.as_str());

                                        let row_h = if in_manage {
                                            if is_renaming || is_editing_note || is_confirming_del {
                                                126.0
                                            } else {
                                                104.0
                                            }
                                        } else {
                                            88.0
                                        };
                                        let (row, _) = ui.allocate_exact_size(Vec2::new(w, row_h), egui::Sense::hover());
                                        let p = ui.painter();
                                        let rx = row.min.x + 16.0;
                                        let ry = row.min.y + 16.0;

                                        // 32x32 pixel portrait
                                        let seed = prof.email_display().split('@').next().unwrap_or(&prof.name);
                                        let av_color = if is_active { v2::pal().accent } else { v2::pal().ink };
                                        v2::paint_avatar(
                                            p,
                                            Rect::from_min_size(Pos2::new(rx, ry + 2.0), Vec2::splat(32.0)),
                                            seed,
                                            av_color,
                                        );

                                        let tx = rx + 44.0;
                                        let right_edge = row.max.x - 16.0;
                                        let name_max_w = (right_edge - tx - 92.0).max(80.0);
                                        v2::paint_truncated_text(
                                            ui,
                                            Pos2::new(tx, ry),
                                            name_max_w,
                                            &prof.label,
                                            v2::font_semibold(15.5),
                                            v2::pal().ink,
                                            row,
                                            &mut self.tooltip_dismissed,
                                        );
                                        v2::paint_truncated_text(
                                            ui,
                                            Pos2::new(tx, ry + 21.0),
                                            name_max_w,
                                            prof.email_display(),
                                            v2::font_regular(13.0),
                                            v2::pal().body,
                                            row,
                                            &mut self.tooltip_dismissed,
                                        );
                                        let p = ui.painter();

                                        if !in_manage {
                                            // Compact metadata line: Active now / relative time · Note
                                            let mut parts: Vec<String> = Vec::new();
                                            if is_active && self.agy_running {
                                                parts.push("Active now".to_string());
                                            } else if let Some(lu) = prof.last_used {
                                                parts.push(agy::format_relative_time(lu, now_sys));
                                            } else if prof.login.is_some() {
                                                parts.push("Saved".to_string());
                                            } else {
                                                parts.push("Not saved".to_string());
                                            }
                                            if is_active && self.agy_sessions > 0 {
                                                parts.push(format!("{} sessions", self.agy_sessions));
                                            }
                                            if !prof.note.is_empty() {
                                                parts.push(prof.note.clone());
                                            }
                                            let meta_line = parts.join("   \u{00B7}   ");
                                            p.text(
                                                Pos2::new(tx, ry + 43.0),
                                                egui::Align2::LEFT_TOP,
                                                meta_line,
                                                v2::font_regular(12.0),
                                                v2::pal().meta,
                                            );

                                            // Right-aligned Active badge / Switch button
                                            if is_active {
                                                let g = p.layout_no_wrap(
                                                    "Active".to_string(),
                                                    v2::font_semibold(13.5),
                                                    v2::pal().accent,
                                                );
                                                let ax = right_edge - g.size().x;
                                                v2::paint_icon(
                                                    p,
                                                    Rect::from_min_size(Pos2::new(ax - 20.0, ry + 11.0), Vec2::splat(15.0)),
                                                    v2::Icon::Tick,
                                                    v2::pal().accent,
                                                );
                                                p.galley(Pos2::new(ax, ry + 9.5), g, v2::pal().accent);
                                            } else if is_this_switching {
                                                let g = p.layout_no_wrap(
                                                    "Switching\u{2026}".to_string(),
                                                    v2::font_semibold(13.5),
                                                    v2::pal().body,
                                                );
                                                p.galley(Pos2::new(right_edge - g.size().x, ry + 9.5), g, v2::pal().body);
                                            } else {
                                                let sw_rect = Rect::from_min_size(
                                                    Pos2::new(right_edge - 76.0, ry + 4.0),
                                                    Vec2::new(76.0, 34.0),
                                                );
                                                if v2::button_at(
                                                    ui,
                                                    sw_rect,
                                                    ("agy_sw", &prof.name),
                                                    "Switch",
                                                    None,
                                                    v2::BtnStyle::Secondary,
                                                    !is_switching,
                                                    10,
                                                    false,
                                                )
                                                .clicked()
                                                {
                                                    agy_switch_target = Some(prof.name.clone());
                                                }
                                            }
                                        } else {
                                            // Manage mode: Up/Down arrows on right
                                            let dn_rect = Rect::from_min_size(
                                                Pos2::new(right_edge - 28.0, ry + 4.0),
                                                Vec2::splat(28.0),
                                            );
                                            if v2::icon_button_at(
                                                ui,
                                                dn_rect,
                                                ("agy_dn", &prof.name),
                                                v2::Icon::Down,
                                                16.0,
                                                idx + 1 < count,
                                                false,
                                                8,
                                                "Move down",
                                            )
                                            .clicked()
                                            {
                                                agy_move_req = Some((prof.name.clone(), 1));
                                            }
                                            let up_rect = Rect::from_min_size(
                                                Pos2::new(dn_rect.min.x - 32.0, ry + 4.0),
                                                Vec2::splat(28.0),
                                            );
                                            if v2::icon_button_at(
                                                ui,
                                                up_rect,
                                                ("agy_up", &prof.name),
                                                v2::Icon::Up,
                                                16.0,
                                                idx > 0,
                                                false,
                                                8,
                                                "Move up",
                                            )
                                            .clicked()
                                            {
                                                agy_move_req = Some((prof.name.clone(), -1));
                                            }

                                            // Bottom action row (or inline rename / note / delete confirm)
                                            let ay = ry + 48.0;
                                            if is_renaming {
                                                if let Some((_, ref mut draft)) = self.renaming {
                                                    let input_w = (right_edge - rx - 132.0).max(110.0);
                                                    let ir = Rect::from_min_size(Pos2::new(rx, ay), Vec2::new(input_w, 32.0));
                                                    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(ir));
                                                    let resp = child.add_sized(
                                                        ir.size(),
                                                        egui::TextEdit::singleline(draft).font(v2::font_regular(13.5)),
                                                    );
                                                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                                        agy_commit_rename = true;
                                                    }
                                                    if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                                                        agy_cancel_rename = true;
                                                    }
                                                    let sv = Rect::from_min_size(Pos2::new(ir.max.x + 8.0, ay), Vec2::new(56.0, 32.0));
                                                    if v2::button_at(ui, sv, ("agy_r_ok", &prof.name), "Save", None, v2::BtnStyle::Primary, true, 8, false).clicked() {
                                                        agy_commit_rename = true;
                                                    }
                                                    let cn = Rect::from_min_size(Pos2::new(sv.max.x + 6.0, ay), Vec2::new(62.0, 32.0));
                                                    if v2::button_at(ui, cn, ("agy_r_no", &prof.name), "Cancel", None, v2::BtnStyle::Secondary, true, 8, false).clicked() {
                                                        agy_cancel_rename = true;
                                                    }
                                                }
                                            } else if is_editing_note {
                                                if let Some((_, ref mut draft)) = self.editing_note {
                                                    let input_w = (right_edge - rx - 132.0).max(110.0);
                                                    let ir = Rect::from_min_size(Pos2::new(rx, ay), Vec2::new(input_w, 32.0));
                                                    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(ir));
                                                    let resp = child.add_sized(
                                                        ir.size(),
                                                        egui::TextEdit::singleline(draft)
                                                            .hint_text("Short note")
                                                            .font(v2::font_regular(13.5)),
                                                    );
                                                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                                        agy_commit_note = true;
                                                    }
                                                    if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                                                        agy_cancel_note = true;
                                                    }
                                                    let sv = Rect::from_min_size(Pos2::new(ir.max.x + 8.0, ay), Vec2::new(56.0, 32.0));
                                                    if v2::button_at(ui, sv, ("agy_n_ok", &prof.name), "Save", None, v2::BtnStyle::Primary, true, 8, false).clicked() {
                                                        agy_commit_note = true;
                                                    }
                                                    let cn = Rect::from_min_size(Pos2::new(sv.max.x + 6.0, ay), Vec2::new(62.0, 32.0));
                                                    if v2::button_at(ui, cn, ("agy_n_no", &prof.name), "Cancel", None, v2::BtnStyle::Secondary, true, 8, false).clicked() {
                                                        agy_cancel_note = true;
                                                    }
                                                }
                                            } else if is_confirming_del {
                                                ui.painter().text(
                                                    Pos2::new(rx, ay),
                                                    egui::Align2::LEFT_TOP,
                                                    "Delete profile data?",
                                                    v2::font_semibold(13.0),
                                                    v2::pal().low,
                                                );
                                                ui.painter().text(
                                                    Pos2::new(rx, ay + 17.0),
                                                    egui::Align2::LEFT_TOP,
                                                    format!("Remove {} ({}) from this PC?", prof.label, prof.name),
                                                    v2::font_regular(12.0),
                                                    v2::pal().body,
                                                );
                                                let del_r = Rect::from_min_size(Pos2::new(right_edge - 68.0, ay + 4.0), Vec2::new(68.0, 32.0));
                                                if v2::button_at(ui, del_r, ("agy_d_ok", &prof.name), "Delete", None, v2::BtnStyle::Critical, true, 8, false).clicked() {
                                                    agy_delete_target = Some(prof.name.clone());
                                                }
                                                let cn_r = Rect::from_min_size(Pos2::new(del_r.min.x - 74.0, ay + 4.0), Vec2::new(66.0, 32.0));
                                                if v2::button_at(ui, cn_r, ("agy_d_no", &prof.name), "Cancel", None, v2::BtnStyle::Secondary, true, 8, false).clicked() {
                                                    self.confirm_delete = None;
                                                    agy_focus_after = Some(ui.make_persistent_id(("agy_del", &prof.name)));
                                                }
                                            } else {
                                                let b_ren = Rect::from_min_size(Pos2::new(rx, ay), Vec2::new(82.0, 30.0));
                                                if v2::button_at(ui, b_ren, ("agy_ren", &prof.name), "Rename", Some((v2::Icon::Pencil, 14.0)), v2::BtnStyle::Ghost, true, 8, false).clicked() {
                                                    self.editing_note = None;
                                                    self.confirm_delete = None;
                                                    self.renaming = Some((prof.name.clone(), prof.label.clone()));
                                                }
                                                let b_not = Rect::from_min_size(Pos2::new(b_ren.max.x + 6.0, ay), Vec2::new(66.0, 30.0));
                                                if v2::button_at(ui, b_not, ("agy_not", &prof.name), "Note", Some((v2::Icon::Note, 14.0)), v2::BtnStyle::Ghost, true, 8, false).clicked() {
                                                    self.renaming = None;
                                                    self.confirm_delete = None;
                                                    self.editing_note = Some((prof.name.clone(), prof.note.clone()));
                                                }
                                                let b_del = Rect::from_min_size(Pos2::new(b_not.max.x + 6.0, ay), Vec2::new(76.0, 30.0));
                                                if v2::button_at(ui, b_del, ("agy_del", &prof.name), "Delete", Some((v2::Icon::Trash, 14.0)), v2::BtnStyle::Ghost, true, 8, false).clicked() {
                                                    self.renaming = None;
                                                    self.editing_note = None;
                                                    self.confirm_delete = Some(prof.name.clone());
                                                }
                                                if is_active {
                                                    let g = ui.painter().layout_no_wrap(
                                                        "Active".to_string(),
                                                        v2::font_semibold(13.0),
                                                        v2::pal().accent,
                                                    );
                                                    let ax = right_edge - g.size().x;
                                                    v2::paint_icon(
                                                        ui.painter(),
                                                        Rect::from_min_size(Pos2::new(ax - 18.0, ay + 8.0), Vec2::splat(14.0)),
                                                        v2::Icon::Tick,
                                                        v2::pal().accent,
                                                    );
                                                    ui.painter().galley(Pos2::new(ax, ay + 6.5), g, v2::pal().accent);
                                                }
                                            }
                                        }

                                        if idx + 1 < count {
                                            ui.painter().rect_filled(
                                                Rect::from_min_size(Pos2::new(row.min.x + 16.0, row.max.y - 1.0), Vec2::new(w - 32.0, 1.0)),
                                                CornerRadius::ZERO,
                                                v2::pal().line,
                                            );
                                        }
                                    }
                                });
                        });

                    if let Some((name, delta)) = agy_move_req {
                        self.move_agy_profile(&name, delta);
                    }
                    if agy_commit_rename {
                        if let Some((name, draft)) = self.renaming.take() {
                            if !self.preview_mode {
                                let _ = agy::write_label(&name, &draft);
                                self.reload_agy_profiles();
                            }
                            agy_focus_after = Some(ui.make_persistent_id(("agy_ren", &name)));
                            self.footer_banner = Some(FooterBanner::Success("Name updated".to_string()));
                        }
                    } else if agy_cancel_rename {
                        if let Some((name, _)) = self.renaming.take() {
                            agy_focus_after = Some(ui.make_persistent_id(("agy_ren", &name)));
                        }
                    }
                    if agy_commit_note {
                        if let Some((name, draft)) = self.editing_note.take() {
                            if !self.preview_mode {
                                let _ = agy::write_note(&name, &draft);
                                self.reload_agy_profiles();
                            }
                            agy_focus_after = Some(ui.make_persistent_id(("agy_not", &name)));
                            self.footer_banner = Some(FooterBanner::Success("Note updated".to_string()));
                        }
                    } else if agy_cancel_note {
                        if let Some((name, _)) = self.editing_note.take() {
                            agy_focus_after = Some(ui.make_persistent_id(("agy_not", &name)));
                        }
                    }
                    if !self.preview_mode {
                        if let Some(target) = agy_switch_target {
                            self.begin_agy_switch(target);
                        }
                        if let Some(target) = agy_delete_target {
                            self.delete_agy_profile(&target);
                            if self.agy_profiles.is_empty() {
                                self.mode = UiMode::Normal;
                            }
                        }
                    }
                    if let Some(fid) = agy_focus_after {
                        self.pending_focus_id = Some(fid);
                    }
                    return;
                }

                // 2. Add Account Form (02-add-2, 02-add-3, 03-sign-in-2)
                if matches!(self.mode, UiMode::AddAccount { .. }) {
                    if let UiMode::AddAccount {
                        mut name_input,
                        mut label_input,
                        mut note_input,
                        mut browser_login_active,
                        mut login_error,
                    } = std::mem::replace(&mut self.mode, UiMode::Normal)
                    {
                        let mut stay_in_add = true;
                        let mut start_browser = false;
                        let mut cancel_browser = false;
                        let mut save_live = false;

                        egui::Frame::new()
                            .fill(v2::pal().sheet)
                            .corner_radius(CornerRadius::same(15))
                            .inner_margin(egui::Margin::symmetric(20, if compact { 12 } else { 18 }))
                            .show(ui, |ui| {
                                ui.set_min_size(ui.available_size());
                                ui.spacing_mut().item_spacing.y = 0.0;
                                let field_w = ui.available_width();

                                // Reserve space for action buttons at the bottom so they stay visible at 380x360
                                let actions_h = if compact {
                                    48.0
                                } else if browser_login_active || self.live_info.has_credentials {
                                    88.0
                                } else {
                                    40.0
                                };
                                let scroll_h = (ui.available_height() - actions_h - if compact { 8.0 } else { 16.0 }).max(80.0);

                                egui::ScrollArea::vertical()
                                    .max_height(scroll_h)
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        ui.spacing_mut().item_spacing.y = 0.0;
                                        let inner_w = ui.available_width();
                                        let trimmed_id = name_input.trim();
                                        let matching_existing = if !trimmed_id.is_empty() {
                                            self.profiles
                                                .iter()
                                                .find(|p| p.name.eq_ignore_ascii_case(trimmed_id))
                                                .cloned()
                                        } else {
                                            None
                                        };
                                        let invalid_id_err = if !trimmed_id.is_empty() {
                                            validate_profile_name(trimmed_id).err()
                                        } else {
                                            None
                                        };

                                        let draw_field = |ui: &mut egui::Ui,
                                                          lbl: &str,
                                                          val: &mut String,
                                                          enabled: bool,
                                                          border_override: Option<Color32>| {
                                            ui.label(v2::rt_semi(lbl, 14.0, v2::pal().body));
                                            ui.add_space(if compact { 4.0 } else { 6.0 });
                                            ui.scope(|ui| {
                                                if let Some(col) = border_override {
                                                    ui.visuals_mut().widgets.inactive.bg_stroke =
                                                        egui::Stroke::new(1.0_f32, col);
                                                    ui.visuals_mut().widgets.hovered.bg_stroke =
                                                        egui::Stroke::new(1.0_f32, col);
                                                    ui.visuals_mut().widgets.active.bg_stroke =
                                                        egui::Stroke::new(1.0_f32, col);
                                                }
                                                ui.add_enabled(
                                                    enabled,
                                                    egui::TextEdit::singleline(val)
                                                        .font(v2::font_regular(14.0))
                                                        .margin(egui::Margin::symmetric(
                                                            12,
                                                            if compact { 6 } else { 9 },
                                                        ))
                                                        .desired_width(inner_w),
                                                );
                                            });
                                            ui.add_space(if compact { 8.0 } else { 14.0 });
                                        };

                                        let id_border = if invalid_id_err.is_some() {
                                            Some(v2::pal().low)
                                        } else if matching_existing.is_some() {
                                            Some(v2::pal().warn)
                                        } else {
                                            None
                                        };
                                        draw_field(ui, "Profile ID (optional)", &mut name_input, !browser_login_active, id_border);
                                        draw_field(ui, "Display name (optional)", &mut label_input, !browser_login_active, None);
                                        draw_field(ui, "Note (optional)", &mut note_input, !browser_login_active, None);

                                        ui.add_space(if compact { 4.0 } else { 12.0 });
                                        if let Some(err) = &login_error {
                                            ui.horizontal(|ui| {
                                                let (ic_r, _) = ui.allocate_exact_size(Vec2::splat(16.0), egui::Sense::hover());
                                                v2::paint_icon(ui.painter(), ic_r, v2::Icon::Alert, v2::pal().low);
                                                ui.label(v2::rt_semi(err, 13.5, v2::pal().low));
                                            });
                                        } else if let Some(err) = invalid_id_err {
                                            ui.horizontal(|ui| {
                                                let (ic_r, _) = ui.allocate_exact_size(Vec2::splat(16.0), egui::Sense::hover());
                                                v2::paint_icon(ui.painter(), ic_r, v2::Icon::Alert, v2::pal().low);
                                                ui.label(v2::rt_semi("Invalid profile ID", 13.5, v2::pal().low));
                                            });
                                            ui.add_space(3.0);
                                            ui.label(v2::rt_reg(format!("{err}. Your entries are still here."), 13.0, v2::pal().body));
                                        } else if let Some(existing) = &matching_existing {
                                            ui.horizontal(|ui| {
                                                let (ic_r, _) = ui.allocate_exact_size(Vec2::splat(16.0), egui::Sense::hover());
                                                v2::paint_icon(ui.painter(), ic_r, v2::Icon::Alert, v2::pal().warn);
                                                ui.label(v2::rt_semi("This will replace a saved login", 13.5, v2::pal().warn));
                                            });
                                            ui.add_space(3.0);
                                            let plan_s = existing
                                                .info
                                                .plan
                                                .as_deref()
                                                .map(|p| format!(" ({p})"))
                                                .unwrap_or_default();
                                            ui.label(v2::rt_reg(
                                                format!(
                                                    "Profile ID {} belongs to {}{plan_s}. Use another ID to save a separate login.",
                                                    existing.name, existing.label
                                                ),
                                                13.0,
                                                v2::pal().body,
                                            ));
                                        } else if browser_login_active {
                                            ui.label(v2::rt_reg(
                                                "Complete sign-in in your browser. Codex stays open and the new login saves automatically.",
                                                14.0,
                                                v2::pal().body,
                                            ));
                                        } else {
                                            ui.label(v2::rt_reg(
                                                "Browser sign-in keeps Codex open. Reusing a profile ID replaces its saved login.",
                                                14.0,
                                                v2::pal().body,
                                            ));
                                        }
                                    });

                                ui.add_space(if compact { 8.0 } else { 16.0 });
                                if compact {
                                    // Side-by-side actions at 380x360 so both stay visible without scrolling
                                    let (row_r, _) = ui.allocate_exact_size(Vec2::new(field_w, 38.0), egui::Sense::hover());
                                    if browser_login_active {
                                        let half = (field_w - 8.0) / 2.0;
                                        let r1 = Rect::from_min_size(row_r.min, Vec2::new(half, 38.0));
                                        let r2 = Rect::from_min_size(Pos2::new(row_r.min.x + half + 8.0, row_r.min.y), Vec2::new(half, 38.0));
                                        v2::button_at(ui, r1, "add_waiting", "Waiting\u{2026}", Some((v2::Icon::Browser, 16.0)), v2::BtnStyle::Secondary, false, 10, false);
                                        if v2::button_at(ui, r2, "add_cancel_browser", "Cancel sign-in", None, v2::BtnStyle::Secondary, true, 10, false).clicked() {
                                            cancel_browser = true;
                                        }
                                    } else if self.live_info.has_credentials {
                                        let half = (field_w - 8.0) / 2.0;
                                        let r1 = Rect::from_min_size(row_r.min, Vec2::new(half, 38.0));
                                        let r2 = Rect::from_min_size(Pos2::new(row_r.min.x + half + 8.0, row_r.min.y), Vec2::new(half, 38.0));
                                        let primary_lbl = if login_error.is_some() { "Try browser again" } else { "Sign in with browser" };
                                        if v2::button_at(ui, r1, "add_browser", primary_lbl, Some((v2::Icon::Browser, 14.0)), v2::BtnStyle::Primary, !is_switching, 10, false).clicked() {
                                            browser_login_active = true;
                                            login_error = None;
                                            start_browser = true;
                                        }
                                        if v2::button_at(ui, r2, "add_save_live", "Save current login", None, v2::BtnStyle::Secondary, !is_switching, 10, false).clicked() {
                                            save_live = true;
                                        }
                                    } else {
                                        let primary_lbl = if login_error.is_some() { "Try browser again" } else { "Sign in with browser" };
                                        if v2::button_at(ui, row_r, "add_browser", primary_lbl, Some((v2::Icon::Browser, 16.0)), v2::BtnStyle::Primary, !is_switching, 10, false).clicked() {
                                            browser_login_active = true;
                                            login_error = None;
                                            start_browser = true;
                                        }
                                    }
                                } else {
                                    let (b1_rect, _) = ui.allocate_exact_size(Vec2::new(field_w, 40.0), egui::Sense::hover());
                                    if browser_login_active {
                                        v2::button_at(
                                            ui,
                                            b1_rect,
                                            "add_waiting",
                                            "Waiting for browser\u{2026}",
                                            Some((v2::Icon::Browser, 16.0)),
                                            v2::BtnStyle::Secondary,
                                            false,
                                            10,
                                            false,
                                        );
                                        ui.add_space(10.0);
                                        let (b2_rect, _) = ui.allocate_exact_size(Vec2::new(field_w, 38.0), egui::Sense::hover());
                                        if v2::button_at(
                                            ui,
                                            b2_rect,
                                            "add_cancel_browser",
                                            "Cancel sign-in",
                                            None,
                                            v2::BtnStyle::Secondary,
                                            true,
                                            10,
                                            false,
                                        )
                                        .clicked()
                                        {
                                            cancel_browser = true;
                                        }
                                    } else {
                                        let primary_lbl = if login_error.is_some() {
                                            "Try browser again"
                                        } else {
                                            "Sign in with browser"
                                        };
                                        if v2::button_at(
                                            ui,
                                            b1_rect,
                                            "add_browser",
                                            primary_lbl,
                                            Some((v2::Icon::Browser, 16.0)),
                                            v2::BtnStyle::Primary,
                                            !is_switching,
                                            10,
                                            false,
                                        )
                                        .clicked()
                                        {
                                            browser_login_active = true;
                                            login_error = None;
                                            start_browser = true;
                                        }
                                        if self.live_info.has_credentials {
                                            ui.add_space(10.0);
                                            let (b2_rect, _) = ui.allocate_exact_size(Vec2::new(field_w, 38.0), egui::Sense::hover());
                                            if v2::button_at(
                                                ui,
                                                b2_rect,
                                                "add_save_live",
                                                "Save current login",
                                                None,
                                                v2::BtnStyle::Secondary,
                                                !is_switching,
                                                10,
                                                false,
                                            )
                                            .clicked()
                                            {
                                                save_live = true;
                                            }
                                        }
                                    }
                                }
                            });

                        if start_browser && !self.preview_mode {
                            self.start_isolated_browser_login();
                        }
                        if cancel_browser {
                            if let Some(c) = self.login_cancel.take() {
                                c.store(true, Ordering::Relaxed);
                            }
                            browser_login_active = false;
                        }
                        if save_live && !self.preview_mode {
                            match self.save_current_login(&name_input, &label_input, &note_input) {
                                Ok(()) => stay_in_add = false,
                                Err(err) => {
                                    login_error = Some(err);
                                    browser_login_active = false;
                                }
                            }
                        }
                        if stay_in_add {
                            self.mode = UiMode::AddAccount {
                                name_input,
                                label_input,
                                note_input,
                                browser_login_active,
                                login_error,
                            };
                        }
                    }
                    return;
                }

                // 3. Empty States (02-add-1 with live login, 03-sign-in-1 without live login)
                if !has_profiles {
                    egui::Frame::new()
                        .fill(v2::pal().sheet)
                        .corner_radius(CornerRadius::same(15))
                        .show(ui, |ui| {
                            ui.set_min_size(ui.available_size());
                            egui::ScrollArea::vertical()
                                .auto_shrink([false, false])
                                .show(ui, |ui| {
                                    let min_h = if self.live_info.has_credentials { 280.0 } else { 250.0 };
                                    let avail = ui.available_size();
                                    let (sheet, _) = ui.allocate_exact_size(
                                        Vec2::new(avail.x, avail.y.max(min_h)),
                                        egui::Sense::hover(),
                                    );
                                    let p = ui.painter();
                                    let cx = sheet.center().x;

                                    if self.live_info.has_credentials {
                                        let y0 = if compact { sheet.min.y + 20.0 } else { sheet.min.y + 106.5 };
                                        let avatar_id = self
                                            .live_info
                                            .email
                                            .as_deref()
                                            .and_then(|e| e.split('@').next())
                                            .unwrap_or("studio");
                                        let av_rect = Rect::from_min_size(Pos2::new(cx - 16.0, y0), Vec2::splat(32.0));
                                        v2::paint_avatar(p, av_rect, avatar_id, v2::pal().accent);

                                        p.text(
                                            Pos2::new(cx, y0 + 46.0),
                                            egui::Align2::CENTER_TOP,
                                            "Save this login?",
                                            v2::font_semibold(23.0),
                                            v2::pal().ink,
                                        );
                                        let sub = match (&self.live_info.email, &self.live_info.plan) {
                                            (Some(e), Some(pl)) => format!("{e}   \u{00B7}   {pl}"),
                                            (Some(e), None) => e.clone(),
                                            (None, Some(pl)) => pl.clone(),
                                            (None, None) => "Detected Codex session".to_string(),
                                        };
                                        p.text(
                                            Pos2::new(cx, y0 + 90.0),
                                            egui::Align2::CENTER_TOP,
                                            sub,
                                            v2::font_regular(15.0),
                                            v2::pal().body,
                                        );

                                        let btn_w = (sheet.width() - 40.0).min(280.0);
                                        let b1 = Rect::from_min_size(Pos2::new(cx - btn_w / 2.0, y0 + 141.0), Vec2::new(btn_w, 40.0));
                                        if v2::button_at(
                                            ui,
                                            b1,
                                            "empty_save_current",
                                            "Save current account",
                                            None,
                                            v2::BtnStyle::Primary,
                                            !is_switching,
                                            10,
                                            false,
                                        )
                                        .clicked()
                                            && !self.preview_mode
                                        {
                                            if let Err(err) = self.save_current_login("", "", "") {
                                                self.footer_banner = Some(FooterBanner::Error(err));
                                            }
                                        }
                                        let b2 = Rect::from_min_size(Pos2::new(cx - btn_w / 2.0, y0 + 191.0), Vec2::new(btn_w, 40.0));
                                        if v2::button_at(
                                            ui,
                                            b2,
                                            "empty_browser",
                                            "Sign in with browser",
                                            Some((v2::Icon::Browser, 16.0)),
                                            v2::BtnStyle::Secondary,
                                            !is_switching,
                                            10,
                                            false,
                                        )
                                        .clicked()
                                        {
                                            self.mode = UiMode::AddAccount {
                                                name_input: String::new(),
                                                label_input: String::new(),
                                                note_input: String::new(),
                                                browser_login_active: true,
                                                login_error: None,
                                            };
                                            if !self.preview_mode {
                                                self.start_isolated_browser_login();
                                            }
                                        }
                                    } else {
                                        let y0 = if compact { sheet.min.y + 20.0 } else { sheet.min.y + 115.0 };
                                        let m_rect = Rect::from_min_size(Pos2::new(cx - 22.0, y0), Vec2::splat(44.0));
                                        v2::paint_icon(p, m_rect, v2::Icon::Monogram, v2::pal().accent);

                                        p.text(
                                            Pos2::new(cx, y0 + 58.0),
                                            egui::Align2::CENTER_TOP,
                                            "Add your first account",
                                            v2::font_semibold(23.0),
                                            v2::pal().ink,
                                        );
                                        let desc = p.layout(
                                            "Sign in through your browser to save a Codex account on this PC.".to_string(),
                                            v2::font_regular(15.0),
                                            v2::pal().body,
                                            (sheet.width() - 40.0).min(300.0),
                                        );
                                        p.galley(Pos2::new(cx - desc.size().x / 2.0, y0 + 102.0), desc, v2::pal().body);

                                        let btn_w = (sheet.width() - 40.0).min(280.0);
                                        let b1 = Rect::from_min_size(Pos2::new(cx - btn_w / 2.0, y0 + 174.0), Vec2::new(btn_w, 40.0));
                                        if v2::button_at(
                                            ui,
                                            b1,
                                            "empty_add_first",
                                            "Add account",
                                            Some((v2::Icon::Plus, 16.0)),
                                            v2::BtnStyle::Primary,
                                            !is_switching,
                                            10,
                                            false,
                                        )
                                        .clicked()
                                        {
                                            self.mode = UiMode::AddAccount {
                                                name_input: String::new(),
                                                label_input: String::new(),
                                                note_input: String::new(),
                                                browser_login_active: false,
                                                login_error: None,
                                            };
                                        }
                                    }
                                });
                        });
                    return;
                }

                // 4. Account List & Manage Mode inside single rounded sheet
                let now = now_unix_secs();
                let profile_count = self.profiles.len();
                let mut switch_target: Option<String> = None;
                let mut delete_target: Option<String> = None;
                let mut save_rename: Option<(String, String)> = None;
                let mut cancel_rename = false;
                let mut start_rename: Option<(String, String)> = None;
                let mut save_note: Option<(String, String)> = None;
                let mut cancel_note = false;
                let mut start_note: Option<(String, String)> = None;
                let mut start_confirm_delete: Option<String> = None;
                let mut cancel_confirm_delete = false;
                let mut move_action: Option<(String, isize)> = None;

                let any_row_expanded =
                    self.renaming.is_some() || self.editing_note.is_some() || self.confirm_delete.is_some();

                let mut focus_after_action: Option<egui::Id> = None;

                egui::Frame::new()
                    .fill(v2::pal().sheet)
                    .corner_radius(CornerRadius::same(15))
                    .show(ui, |ui| {
                        ui.set_min_size(ui.available_size());
                        let sheet_bounds = ui.max_rect();
                        egui::ScrollArea::vertical()
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.y = 0.0;
                                let sheet_w = ui.available_width();

                                for (idx, profile) in self.profiles.iter().enumerate() {
                                    let is_active =
                                        self.active_profile.as_deref() == Some(profile.name.as_str());
                                    let is_waiting =
                                        switching_target.as_deref() == Some(profile.name.as_str());
                                    let is_renaming = self
                                        .renaming
                                        .as_ref()
                                        .map(|(n, _)| n == &profile.name)
                                        .unwrap_or(false);
                                    let is_editing_note = self
                                        .editing_note
                                        .as_ref()
                                        .map(|(n, _)| n == &profile.name)
                                        .unwrap_or(false);
                                    let is_confirming = self.confirm_delete.as_deref()
                                        == Some(profile.name.as_str());
                                    let collision = self.has_label_email_collision(profile);

                                    let row_h = if in_manage {
                                        if is_renaming || is_editing_note || is_confirming {
                                            186.0
                                        } else if any_row_expanded {
                                            128.0
                                        } else if idx == 0 {
                                            148.0
                                        } else {
                                            147.0
                                        }
                                    } else if compact {
                                        124.0
                                    } else if idx == 0 {
                                        148.0
                                    } else {
                                        147.0
                                    };

                                    let (row_rect, _) = ui.allocate_exact_size(
                                        Vec2::new(sheet_w, row_h),
                                        egui::Sense::hover(),
                                    );
                                    let x_left = row_rect.min.x + 16.0;
                                    let x_right = row_rect.max.x - 16.0;
                                    let y_top = row_rect.min.y;

                                    // Identity block (120ms fade on active portrait color, instant with reduced motion)
                                    let active_t = ctx.animate_value_with_time(
                                        egui::Id::new(("active_fade", &profile.name)),
                                        if is_active { 1.0 } else { 0.0 },
                                        if self.preview_mode { 0.0 } else { v2::fade_duration() },
                                    );
                                    let avatar_color = v2::lerp_color(v2::pal().body, v2::pal().accent, active_t);
                                    let av_y = y_top + if in_manage { 16.0 } else { 18.0 };
                                    v2::paint_avatar(
                                        ui.painter(),
                                        Rect::from_min_size(Pos2::new(x_left, av_y), Vec2::splat(32.0)),
                                        &profile.name,
                                        avatar_color,
                                    );

                                    let text_x = x_left + 44.0;
                                    let right_reserve = if in_manage { 86.0 } else { 90.0 };
                                    let text_max_w = (x_right - right_reserve - text_x).max(80.0);

                                    let plan_text = self
                                        .sub_map
                                        .get(&profile.name)
                                        .map(|s| s.plan_type.as_str())
                                        .or(profile.info.plan.as_deref());
                                    let plan_w = plan_text
                                        .map(|pl| {
                                            ui.painter()
                                                .layout_no_wrap(pl.to_string(), v2::font_regular(13.0), v2::pal().meta)
                                                .size()
                                                .x
                                                + 8.0
                                        })
                                        .unwrap_or(0.0);

                                    let name_y = av_y - 3.5;
                                    let rendered_name_w = v2::paint_truncated_text(
                                        ui,
                                        Pos2::new(text_x, name_y),
                                        (text_max_w - plan_w).max(50.0),
                                        &profile.label,
                                        v2::font_semibold(16.0),
                                        v2::pal().ink,
                                        sheet_bounds,
                                        &mut self.tooltip_dismissed,
                                    );
                                    if let Some(pl) = plan_text {
                                        ui.painter().text(
                                            Pos2::new(text_x + rendered_name_w + 8.0, name_y + 2.5),
                                            egui::Align2::LEFT_TOP,
                                            pl,
                                            v2::font_regular(13.0),
                                            v2::pal().meta,
                                        );
                                    }

                                    let base_email = profile
                                        .info
                                        .email
                                        .as_deref()
                                        .unwrap_or(&profile.name);
                                    let secondary_line = if collision {
                                        format!("{base_email} \u{00B7} {}", profile.name)
                                    } else {
                                        base_email.to_string()
                                    };
                                    v2::paint_truncated_text(
                                        ui,
                                        Pos2::new(text_x, name_y + 21.0),
                                        text_max_w,
                                        &secondary_line,
                                        v2::font_regular(13.0),
                                        v2::pal().body,
                                        sheet_bounds,
                                        &mut self.tooltip_dismissed,
                                    );

                                    // --- MANAGE MODE ROW ---
                                    if in_manage {
                                        // Reorder arrows (hidden while editing/confirming this row)
                                        if !is_renaming && !is_editing_note && !is_confirming {
                                            let up_rect = Rect::from_min_size(
                                                Pos2::new(x_right - 70.0, av_y + 1.0),
                                                Vec2::new(32.0, 30.0),
                                            );
                                            let dn_rect = Rect::from_min_size(
                                                Pos2::new(x_right - 32.0, av_y + 1.0),
                                                Vec2::new(32.0, 30.0),
                                            );
                                            if v2::icon_button_at(
                                                ui,
                                                up_rect,
                                                ("mv_up", &profile.name),
                                                v2::Icon::Up,
                                                15.0,
                                                idx > 0,
                                                true,
                                                8,
                                                "Move up",
                                            )
                                            .clicked()
                                            {
                                                move_action = Some((profile.name.clone(), -1));
                                            }
                                            if v2::icon_button_at(
                                                ui,
                                                dn_rect,
                                                ("mv_dn", &profile.name),
                                                v2::Icon::Down,
                                                15.0,
                                                idx + 1 < profile_count,
                                                true,
                                                8,
                                                "Move down",
                                            )
                                            .clicked()
                                            {
                                                move_action = Some((profile.name.clone(), 1));
                                            }
                                        }

                                        if is_renaming || is_editing_note {
                                            let lbl = if is_renaming { "Display name" } else { "Note" };
                                            ui.painter().text(
                                                Pos2::new(x_left, y_top + 65.0),
                                                egui::Align2::LEFT_TOP,
                                                lbl,
                                                v2::font_semibold(14.0),
                                                v2::pal().body,
                                            );
                                            let edit_rect = Rect::from_min_size(
                                                Pos2::new(x_left, y_top + 89.0),
                                                Vec2::new(x_right - x_left, 40.0),
                                            );
                                            let buf_opt = if is_renaming {
                                                self.renaming.as_mut().map(|(_, b)| b)
                                            } else {
                                                self.editing_note.as_mut().map(|(_, b)| b)
                                            };
                                            if let Some(buf) = buf_opt {
                                                let mut child_ui = ui.new_child(
                                                    egui::UiBuilder::new().max_rect(edit_rect),
                                                );
                                                let resp = child_ui.add_sized(
                                                    edit_rect.size(),
                                                    egui::TextEdit::singleline(buf)
                                                        .font(v2::font_regular(14.0))
                                                        .margin(egui::Margin::symmetric(12, 10)),
                                                );
                                                resp.request_focus();
                                                if ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                                    if is_renaming {
                                                        save_rename = Some((profile.name.clone(), sanitize_label(buf)));
                                                    } else {
                                                        save_note = Some((profile.name.clone(), sanitize_label(buf)));
                                                    }
                                                } else if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                                                    if is_renaming {
                                                        cancel_rename = true;
                                                    } else {
                                                        cancel_note = true;
                                                    }
                                                }
                                            }
                                            let cancel_r = Rect::from_min_size(Pos2::new(x_left, y_top + 142.0), Vec2::new(70.0, 32.0));
                                            let save_r = Rect::from_min_size(Pos2::new(x_left + 78.0, y_top + 142.0), Vec2::new(80.0, 32.0));
                                            if v2::button_at(ui, cancel_r, ("ed_cancel", &profile.name), "Cancel", None, v2::BtnStyle::Ghost, true, 10, false).clicked() {
                                                if is_renaming { cancel_rename = true; } else { cancel_note = true; }
                                            }
                                            if v2::button_at(ui, save_r, ("ed_save", &profile.name), "Save", None, v2::BtnStyle::Primary, true, 10, false).clicked() {
                                                if is_renaming {
                                                    if let Some((_, b)) = &self.renaming {
                                                        save_rename = Some((profile.name.clone(), sanitize_label(b)));
                                                    }
                                                } else if let Some((_, b)) = &self.editing_note {
                                                    save_note = Some((profile.name.clone(), sanitize_label(b)));
                                                }
                                            }
                                        } else if is_confirming {
                                            let prompt = if collision {
                                                format!("Delete {} ({}) from this PC?", profile.label, profile.name)
                                            } else {
                                                format!("Delete {} from this PC?", profile.label)
                                            };
                                            ui.painter().text(
                                                Pos2::new(x_left, y_top + 75.0),
                                                egui::Align2::LEFT_TOP,
                                                prompt,
                                                v2::font_semibold(16.0),
                                                v2::pal().ink,
                                            );
                                            ui.painter().text(
                                                Pos2::new(x_left, y_top + 101.0),
                                                egui::Align2::LEFT_TOP,
                                                "This removes its login, note and local profile data.",
                                                v2::font_regular(13.0),
                                                v2::pal().body,
                                            );
                                            let cancel_r = Rect::from_min_size(Pos2::new(x_left, y_top + 142.0), Vec2::new(70.0, 32.0));
                                            let del_r = Rect::from_min_size(Pos2::new(x_left + 78.0, y_top + 142.0), Vec2::new(80.0, 32.0));
                                            if v2::button_at(ui, cancel_r, ("del_cancel", &profile.name), "Cancel", None, v2::BtnStyle::Ghost, true, 10, false).clicked() {
                                                cancel_confirm_delete = true;
                                            }
                                            if v2::button_at(ui, del_r, ("del_confirm", &profile.name), "Delete", None, v2::BtnStyle::Critical, true, 10, false).clicked() {
                                                delete_target = Some(profile.name.clone());
                                            }
                                        } else {
                                            // Middle line: Active or Note (tighter spacing on 128pt sibling rows)
                                            let mid_y = y_top + if any_row_expanded { 59.0 } else { 69.0 };
                                            if is_active {
                                                v2::paint_icon(
                                                    ui.painter(),
                                                    Rect::from_min_size(Pos2::new(x_left, mid_y + 1.5), Vec2::splat(15.0)),
                                                    v2::Icon::Tick,
                                                    v2::pal().accent,
                                                );
                                                ui.painter().text(
                                                    Pos2::new(x_left + 21.0, mid_y),
                                                    egui::Align2::LEFT_TOP,
                                                    "Active",
                                                    v2::font_semibold(13.0),
                                                    v2::pal().accent,
                                                );
                                            } else if !profile.note.is_empty() {
                                                v2::paint_icon(
                                                    ui.painter(),
                                                    Rect::from_min_size(Pos2::new(x_left, mid_y + 1.5), Vec2::splat(15.0)),
                                                    v2::Icon::Note,
                                                    v2::pal().meta,
                                                );
                                                v2::paint_truncated_text(
                                                    ui,
                                                    Pos2::new(x_left + 21.0, mid_y),
                                                    x_right - x_left - 24.0,
                                                    &profile.note,
                                                    v2::font_regular(13.0),
                                                    v2::pal().body,
                                                    sheet_bounds,
                                                    &mut self.tooltip_dismissed,
                                                );
                                            }

                                            // Action row: Rename, Note, Delete
                                            let act_y = y_top + if any_row_expanded { 84.0 } else { 104.0 };
                                            let r_ren = Rect::from_min_size(Pos2::new(x_left, act_y), Vec2::new(78.0, 32.0));
                                            let r_not = Rect::from_min_size(Pos2::new(x_left + 90.0, act_y), Vec2::new(66.0, 32.0));
                                            let r_del = Rect::from_min_size(Pos2::new(x_left + 168.0, act_y), Vec2::new(72.0, 32.0));
                                            if v2::button_at(ui, r_ren, ("m_ren", &profile.name), "Rename", Some((v2::Icon::Pencil, 16.0)), v2::BtnStyle::Ghost, true, 10, false).clicked() {
                                                start_rename = Some((profile.name.clone(), profile.label.clone()));
                                            }
                                            if v2::button_at(ui, r_not, ("m_not", &profile.name), "Note", Some((v2::Icon::Note, 16.0)), v2::BtnStyle::Ghost, true, 10, false).clicked() {
                                                start_note = Some((profile.name.clone(), profile.note.clone()));
                                            }
                                            if v2::button_at(ui, r_del, ("m_del", &profile.name), "Delete", Some((v2::Icon::Trash, 16.0)), v2::BtnStyle::Ghost, true, 10, false).clicked() {
                                                start_confirm_delete = Some(profile.name.clone());
                                            }
                                        }
                                    } else {
                                        // --- NORMAL ACCOUNTS ROW ---
                                        let act_rect = Rect::from_min_size(Pos2::new(x_right - 76.0, av_y), Vec2::new(76.0, 32.0));
                                        if is_active {
                                            let active_col = v2::lerp_color(v2::pal().body, v2::pal().accent, active_t);
                                            v2::paint_icon(
                                                ui.painter(),
                                                Rect::from_min_size(Pos2::new(act_rect.min.x + 8.0, av_y + 8.0), Vec2::splat(16.0)),
                                                v2::Icon::Tick,
                                                active_col,
                                            );
                                            ui.painter().text(
                                                Pos2::new(act_rect.min.x + 28.0, av_y + 6.5),
                                                egui::Align2::LEFT_TOP,
                                                "Active",
                                                v2::font_semibold(14.0),
                                                active_col,
                                            );
                                        } else if is_waiting {
                                            let w_rect = Rect::from_min_size(Pos2::new(x_right - 80.0, av_y), Vec2::new(80.0, 32.0));
                                            ui.painter().text(
                                                w_rect.center(),
                                                egui::Align2::CENTER_CENTER,
                                                "Waiting\u{2026}",
                                                v2::font_semibold(14.0),
                                                v2::pal().body,
                                            );
                                        } else {
                                            let force_focus = self.preview_focus_switch.as_deref() == Some(profile.name.as_str());
                                            if v2::button_at(
                                                ui,
                                                act_rect,
                                                ("sw", &profile.name),
                                                "Switch",
                                                None,
                                                v2::BtnStyle::Secondary,
                                                !is_switching,
                                                10,
                                                force_focus,
                                            )
                                            .clicked()
                                            {
                                                switch_target = Some(profile.name.clone());
                                            }
                                        }

                                        // Usage bars (y_top + 65 normal, y_top + 68 compact)
                                        let u_y = y_top + if compact { 66.0 } else { 65.0 };
                                        if let Some(u) = self.usage_map.get(&profile.name) {
                                            if u.error.is_some() {
                                                v2::paint_icon(
                                                    ui.painter(),
                                                    Rect::from_min_size(Pos2::new(x_left, u_y + 10.0), Vec2::splat(16.0)),
                                                    v2::Icon::Alert,
                                                    v2::pal().warn,
                                                );
                                                ui.painter().text(
                                                    Pos2::new(x_left + 22.0, u_y + 9.0),
                                                    egui::Align2::LEFT_TOP,
                                                    "Usage unavailable. Refresh to try again.",
                                                    v2::font_regular(13.0),
                                                    v2::pal().body,
                                                );
                                            } else {
                                                v2::paint_usage_bar_row(
                                                    ui,
                                                    egui::Id::new(("bar5h", &profile.name)),
                                                    self.preview_mode,
                                                    x_left,
                                                    u_y,
                                                    x_right,
                                                    compact,
                                                    "5h",
                                                    u.five_hour_remaining_pct,
                                                    u.five_hour_resets_at,
                                                    now,
                                                    "No 5h limit reported",
                                                );
                                                v2::paint_usage_bar_row(
                                                    ui,
                                                    egui::Id::new(("bar7d", &profile.name)),
                                                    self.preview_mode,
                                                    x_left,
                                                    u_y + 22.0,
                                                    x_right,
                                                    compact,
                                                    "7d",
                                                    u.weekly_remaining_pct,
                                                    u.weekly_resets_at,
                                                    now,
                                                    "No weekly limit reported",
                                                );
                                            }
                                        } else if self.refreshing {
                                            if self.preview_mode {
                                                v2::paint_icon(
                                                    ui.painter(),
                                                    Rect::from_min_size(Pos2::new(x_left, u_y + 10.0), Vec2::splat(16.0)),
                                                    v2::Icon::Refresh,
                                                    v2::pal().meta,
                                                );
                                                ui.painter().text(
                                                    Pos2::new(x_left + 22.0, u_y + 9.0),
                                                    egui::Align2::LEFT_TOP,
                                                    "Fetching usage\u{2026}",
                                                    v2::font_regular(13.0),
                                                    v2::pal().meta,
                                                );
                                            } else {
                                                v2::paint_shimmer_usage_rows(
                                                    ui,
                                                    self.preview_mode,
                                                    x_left,
                                                    u_y,
                                                    x_right,
                                                    compact,
                                                );
                                            }
                                        }

                                        // Metadata line (dropped in compact recovery mode)
                                        if !compact {
                                            let meta_y = y_top + 118.0;
                                            let mut items: Vec<(String, Color32)> = Vec::new();
                                            if let Some(sub) = self.sub_map.get(&profile.name) {
                                                if let Some((badge, warn)) = sub.summary_badge() {
                                                    items.push((badge, if warn { v2::pal().low } else { v2::pal().meta }));
                                                }
                                            }
                                            if let Some(u) = self.usage_map.get(&profile.name) {
                                                if let Some(rc) = u.reset_credits_available {
                                                    let s = if rc == 0 {
                                                        "No reset credits".to_string()
                                                    } else if rc == 1 {
                                                        "1 reset".to_string()
                                                    } else {
                                                        format!("{rc} resets")
                                                    };
                                                    items.push((s, v2::pal().meta));
                                                }
                                                if let Some(bal) = &u.credit_balance {
                                                    let s = if bal.eq_ignore_ascii_case("unlimited") {
                                                        "Unlimited credit".to_string()
                                                    } else {
                                                        format!("{bal} credit")
                                                    };
                                                    items.push((s, v2::pal().meta));
                                                }
                                            }
                                            if is_active && self.codex_sessions > 0 {
                                                items.push((
                                                    format!("{} sessions", self.codex_sessions),
                                                    v2::pal().meta,
                                                ));
                                            }
                                            if !profile.note.is_empty() {
                                                items.push((profile.note.clone(), v2::pal().meta));
                                            }
                                            let mut mx = x_left;
                                            for (mi, (txt, col)) in items.iter().enumerate() {
                                                if mi > 0 {
                                                    let dot = ui.painter().layout_no_wrap("\u{00B7}".to_string(), v2::font_regular(12.0), v2::pal().meta);
                                                    let dw = dot.size().x;
                                                    if mx + 16.0 + dw > x_right {
                                                        break;
                                                    }
                                                    ui.painter().galley(Pos2::new(mx + 8.0, meta_y), dot, v2::pal().meta);
                                                    mx += 16.0 + dw;
                                                }
                                                let avail_w = x_right - mx;
                                                if avail_w < 30.0 {
                                                    break;
                                                }
                                                let w_used = v2::paint_truncated_text(
                                                    ui,
                                                    Pos2::new(mx, meta_y),
                                                    avail_w,
                                                    txt,
                                                    v2::font_regular(12.0),
                                                    *col,
                                                    sheet_bounds,
                                                    &mut self.tooltip_dismissed,
                                                );
                                                mx += w_used;
                                            }
                                        }
                                    }

                                    // 1pt divider inset 16 between rows
                                    if idx + 1 < profile_count {
                                        let (div_rect, _) = ui.allocate_exact_size(Vec2::new(sheet_w, 1.0), egui::Sense::hover());
                                        ui.painter().rect_filled(
                                            Rect::from_min_size(Pos2::new(div_rect.min.x + 16.0, div_rect.min.y), Vec2::new(sheet_w - 32.0, 1.0)),
                                            CornerRadius::ZERO,
                                            v2::pal().line,
                                        );
                                    }
                                }
                            });
                    });

                // Apply deferred state mutations
                if let Some((name, delta)) = move_action {
                    self.move_profile(&name, delta);
                }
                if let Some((name, label)) = start_rename {
                    self.renaming = Some((name, label));
                    self.editing_note = None;
                    self.confirm_delete = None;
                }
                if let Some((name, note)) = start_note {
                    self.editing_note = Some((name, note));
                    self.renaming = None;
                    self.confirm_delete = None;
                }
                if let Some(name) = start_confirm_delete {
                    self.confirm_delete = Some(name);
                    self.renaming = None;
                    self.editing_note = None;
                }
                if cancel_confirm_delete {
                    self.confirm_delete = None;
                }
                if let Some((name, new_label)) = save_rename {
                    if new_label.is_empty() {
                        self.labels.remove(&name);
                    } else {
                        self.labels.insert(name.clone(), new_label);
                    }
                    if !self.preview_mode {
                        let _ = save_kv_map(&self.paths.labels_file, &self.labels);
                        self.reload_profiles();
                    }
                    self.renaming = None;
                    focus_after_action = Some(ui.make_persistent_id(("m_ren", &name)));
                    self.footer_banner = Some(FooterBanner::Success("Name updated".to_string()));
                } else if cancel_rename {
                    if let Some((name, _)) = self.renaming.take() {
                        focus_after_action = Some(ui.make_persistent_id(("m_ren", &name)));
                    }
                }
                if let Some((name, new_note)) = save_note {
                    if new_note.is_empty() {
                        self.notes.remove(&name);
                    } else {
                        self.notes.insert(name.clone(), new_note);
                    }
                    if !self.preview_mode {
                        let _ = save_kv_map(&self.paths.notes_file, &self.notes);
                        self.reload_profiles();
                    }
                    self.editing_note = None;
                    focus_after_action = Some(ui.make_persistent_id(("m_not", &name)));
                    self.footer_banner = Some(FooterBanner::Success("Note updated".to_string()));
                } else if cancel_note {
                    if let Some((name, _)) = self.editing_note.take() {
                        focus_after_action = Some(ui.make_persistent_id(("m_not", &name)));
                    }
                }

                if !self.preview_mode {
                    if let Some(target) = switch_target {
                        self.begin_switch(target);
                    }
                    if let Some(target) = delete_target {
                        let del_idx = self.profiles.iter().position(|p| p.name == target);
                        self.delete_profile(&target);
                        if self.profiles.is_empty() {
                            self.mode = UiMode::Normal;
                            focus_after_action = Some(ui.make_persistent_id(
                                if self.live_info.has_credentials {
                                    "empty_save_current"
                                } else {
                                    "empty_add_first"
                                },
                            ));
                        } else if let Some(i) = del_idx {
                            let next_idx = i.min(self.profiles.len() - 1);
                            let next_name = self.profiles[next_idx].name.clone();
                            focus_after_action = Some(ui.make_persistent_id(("m_ren", &next_name)));
                        }
                    }
                }

                if let Some(fid) = focus_after_action {
                    self.pending_focus_id = Some(fid);
                }
            });
    }
}

fn parse_preview_args() -> (Option<String>, Option<(f32, f32)>, Option<PathBuf>, Option<f32>) {
    let mut args = env::args().skip(1);
    let mut preview = None;
    let mut size = None;
    let mut capture = None;
    let mut scale = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--preview" => preview = args.next(),
            "--size" => {
                if let Some(s) = args.next() {
                    if let Some((w, h)) = s.split_once('x') {
                        if let (Ok(wf), Ok(hf)) = (w.parse::<f32>(), h.parse::<f32>()) {
                            size = Some((wf, hf));
                        }
                    }
                }
            }
            "--capture" => capture = args.next().map(PathBuf::from),
            "--scale" => {
                if let Some(s) = args.next() {
                    if let Ok(sc) = s.parse::<f32>() {
                        if (0.5..=4.0).contains(&sc) {
                            scale = Some(sc);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    (preview, size, capture, scale)
}

fn maybe_run_cli() -> Option<i32> {
    let args: Vec<String> = env::args().skip(1).collect();
    let first = args.first()?.as_str();
    if matches!(
        first,
        "--preview" | "--size" | "--capture" | "--scale"
    ) {
        return None;
    }
    if !matches!(first, "list" | "status" | "switch" | "agy" | "help" | "-h" | "--help") {
        return None;
    }
    #[cfg(windows)]
    win32::attach_parent_console();

    let paths = match AppPaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return Some(1);
        }
    };

    match first {
        "help" | "-h" | "--help" => {
            println!(
                "Codex Switch {APP_VERSION}\n\
                 Usage:\n\
                 \x20 codex-switch                    Launch GUI\n\
                 \x20 codex-switch list               List saved Codex profiles\n\
                 \x20 codex-switch status             Show active Codex & Antigravity profiles\n\
                 \x20 codex-switch switch <id>        Switch Codex auth.json to <id>\n\
                 \x20 codex-switch agy list           List Antigravity profiles\n\
                 \x20 codex-switch agy switch <id>    Switch Antigravity login to <id>"
            );
            Some(0)
        }
        "list" => {
            let active = load_active_profile(&paths.active_file);
            let labels = load_kv_map(&paths.labels_file);
            let names = cred_list_profiles().unwrap_or_default();
            if names.is_empty() {
                println!("No saved Codex profiles.");
            } else {
                for n in names {
                    let mark = if active.as_deref() == Some(n.as_str()) { "*" } else { " " };
                    let lbl = labels.get(&n).map(String::as_str).unwrap_or(&n);
                    println!("{mark} {n}\t{lbl}");
                }
            }
            Some(0)
        }
        "status" => {
            let codex_active = load_active_profile(&paths.active_file).unwrap_or_else(|| "(none)".to_string());
            let agy_active = agy::peek_active().unwrap_or_else(|| "(none)".to_string());
            println!("Codex active:       {codex_active}");
            println!("Antigravity active: {agy_active}");
            Some(0)
        }
        "switch" => {
            let Some(target) = args.get(1) else {
                eprintln!("Usage: codex-switch switch <profile-id>");
                return Some(2);
            };
            if let Err(e) = validate_profile_name(target) {
                eprintln!("error: {e}");
                return Some(1);
            }
            if let Some(active) = load_active_profile(&paths.active_file) {
                if active != *target {
                    let auth_p = paths.auth_json();
                    if auth_p.is_file() && !is_symlink_or_reparse(&auth_p) {
                        if let Ok(raw) = fs::read(&auth_p) {
                            let live_buf = ZeroizingBuf::new(raw);
                            let live_info = parse_auth_snapshot(live_buf.as_slice());
                            let saved_info = cred_load_profile(&active)
                                .ok()
                                .flatten()
                                .map(|b| parse_auth_snapshot(b.as_slice()))
                                .unwrap_or_default();
                            if auth_matches_profile(&saved_info, &live_info) {
                                let _ = cred_save_profile(&active, live_buf.as_slice());
                            }
                        }
                    }
                }
            }
            match cred_load_profile(target) {
                Ok(Some(buf)) if !buf.is_empty() => {
                    if let Err(e) = write_auth_json_safe(&paths.auth_json(), buf.as_slice()) {
                        eprintln!("error: {e}");
                        return Some(1);
                    }
                    let _ = save_active_profile(&paths.active_file, Some(target));
                    println!("Switched Codex to {target}");
                    Some(0)
                }
                Ok(_) => {
                    eprintln!("error: profile '{target}' not found");
                    Some(1)
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    Some(1)
                }
            }
        }
        "agy" => match args.get(1).map(String::as_str) {
            Some("list") => {
                let active = agy::peek_active();
                let profiles = agy::discover_profiles();
                if profiles.is_empty() {
                    println!("No Antigravity profiles found.");
                } else {
                    for p in profiles {
                        let mark = if active.as_deref() == Some(p.name.as_str()) { "*" } else { " " };
                        println!("{mark} {}\t{}\t{}", p.name, p.label, p.email_display());
                    }
                }
                Some(0)
            }
            Some("switch") => {
                let Some(target) = args.get(2) else {
                    eprintln!("Usage: codex-switch agy switch <Antigravity[N]>");
                    return Some(2);
                };
                if !agy::is_launchable(target) {
                    eprintln!("error: invalid Antigravity profile ID '{target}'");
                    return Some(1);
                }
                if agy::is_running(false) {
                    eprintln!("error: close Antigravity before switching from CLI");
                    return Some(1);
                }
                if let Some(active) = agy::peek_active() {
                    if active != *target {
                        let _ = agy::snapshot_live_credential(&active);
                    }
                }
                if agy::restore_snapshot(target) {
                    agy::set_active(target);
                    println!("Restored Antigravity login for {target}");
                    Some(0)
                } else {
                    eprintln!("error: no saved snapshot for '{target}'");
                    Some(1)
                }
            }
            _ => {
                eprintln!("Usage: codex-switch agy [list | switch <id>]");
                Some(2)
            }
        },
        _ => None,
    }
}

fn main() -> eframe::Result<()> {
    if let Some(code) = maybe_run_cli() {
        std::process::exit(code);
    }
    let (preview_screen, custom_size, capture_path, custom_scale) = parse_preview_args();

    #[cfg(windows)]
    let _instance_guard = if preview_screen.is_none() {
        match win32::acquire_single_instance("Local\\codex-switch-single-instance", APP_TITLE) {
            Some(g) => Some(g),
            None => return Ok(()),
        }
    } else {
        None
    };

    #[cfg(unix)]
    let _instance_guard = if preview_screen.is_none() {
        match unix_sys::acquire_single_instance() {
            Some(g) => Some(g),
            None => {
                eprintln!("Codex Switch is already running.");
                return Ok(());
            }
        }
    } else {
        None
    };

    let paths = match AppPaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("codex-switch startup error: {e}");
            return Ok(());
        }
    };

    let (win_w, win_h) = custom_size.unwrap_or_else(|| {
        if preview_screen.as_deref() == Some("08-recovery-3") {
            (380.0, 360.0)
        } else {
            (450.0, 560.0)
        }
    });

    // When testing explicit DPI scale (e.g. --scale 1.25 or 2.0), size the native viewport
    // proportionally so logical client dimensions stay exact at win_w x win_h.
    let (vp_w, vp_h) = if let Some(sc) = custom_scale {
        (win_w * sc, win_h * sc)
    } else {
        (win_w, win_h)
    };

    let initial_settings = AppSettings::load(&paths.settings_file);
    let start_hidden = cfg!(windows)
        && preview_screen.is_none()
        && initial_settings.tray_enabled
        && initial_settings.start_minimized;

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([vp_w, vp_h])
        .with_min_inner_size([380.0, 360.0])
        .with_visible(!start_hidden)
        .with_resizable(true);
    if let Some(icon) = load_window_icon_from_ico(ICON_ICO) {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        APP_TITLE,
        options,
        Box::new(move |cc| {
            #[cfg(windows)]
            win32::set_tray_egui_ctx(cc.egui_ctx.clone());
            if let Some(sc) = custom_scale {
                cc.egui_ctx.set_pixels_per_point(sc);
            }
            v2::install_fonts(&cc.egui_ctx);
            let start_light = preview_screen
                .as_deref()
                .map(|s| s == "accounts-light" || s.starts_with("16-light-parity"))
                .unwrap_or_else(|| initial_settings.theme_mode.is_light());
            v2::apply_visuals(&cc.egui_ctx, start_light);
            if let Some(screen) = preview_screen {
                Ok(Box::new(CodexSwitchApp::new_preview(
                    paths,
                    &screen,
                    capture_path,
                )))
            } else {
                Ok(Box::new(CodexSwitchApp::new(paths)))
            }
        }),
    )
}

// ---------------------------------------------------------------------------
// Unit & Integration Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn b64url_encode(data: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        let mut i = 0;
        while i < data.len() {
            let a = data[i] as u32;
            let b = if i + 1 < data.len() {
                data[i + 1] as u32
            } else {
                0
            };
            let c = if i + 2 < data.len() {
                data[i + 2] as u32
            } else {
                0
            };
            out.push(TABLE[((a >> 2) & 0x3F) as usize] as char);
            out.push(TABLE[(((a & 0x03) << 4) | ((b >> 4) & 0x0F)) as usize] as char);
            if i + 1 < data.len() {
                out.push(TABLE[(((b & 0x0F) << 2) | ((c >> 6) & 0x03)) as usize] as char);
            }
            if i + 2 < data.len() {
                out.push(TABLE[(c & 0x3F) as usize] as char);
            }
            i += 3;
        }
        out
    }

    #[test]
    fn parse_auth_snapshot_jwt_email_plan_and_account() {
        let header = b64url_encode(br#"{"alg":"RS256"}"#);
        let payload = b64url_encode(
            br#"{"email":"user@example.com","https://api.openai.com/auth":{"chatgpt_plan_type":"pro","chatgpt_account_id":"acc-123"}}"#,
        );
        let jwt = format!("{header}.{payload}.sig");
        let auth_json = format!(
            r#"{{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{{"id_token":"{jwt}","access_token":"at_dummy","refresh_token":"rt_dummy"}}}}"#
        );
        let info = parse_auth_snapshot(auth_json.as_bytes());
        assert_eq!(info.email.as_deref(), Some("user@example.com"));
        assert_eq!(info.plan.as_deref(), Some("Pro"));
        assert_eq!(info.account_id.as_deref(), Some("acc-123"));
        assert!(info.has_credentials);
    }

    #[test]
    fn parse_auth_snapshot_api_key_mode() {
        let auth_json = br#"{"auth_mode":"api_key","OPENAI_API_KEY":"sk-test-dummy"}"#;
        let info = parse_auth_snapshot(auth_json);
        assert_eq!(info.email, None);
        assert_eq!(info.plan.as_deref(), Some("API Key"));
        assert!(info.has_credentials);
    }

    #[test]
    fn parse_rate_limits_windows_credits_and_resets() {
        let raw = r#"{
            "rateLimitsByLimitId": {
                "codex": {
                    "primary": { "usedPercent": 18.4, "windowDurationMins": 300, "resetsAt": 2000000 },
                    "secondary": { "usedPercent": 41.6, "windowDurationMins": 10080, "resetsAt": 2500000 },
                    "credits": { "hasCredits": true, "unlimited": false, "balance": "$12.50" }
                }
            },
            "rateLimitResetCredits": {
                "availableCount": 2,
                "credits": [
                    { "id": "cr_1", "status": "available", "resetType": "codexRateLimits", "expiresAt": 2000500 }
                ]
            }
        }"#;
        let val = JsonParser::parse(raw).expect("valid json");
        let snap = parse_rate_limits_result(&val, 1999000).expect("parsed");
        assert_eq!(snap.five_hour_remaining_pct, Some(82));
        assert_eq!(snap.five_hour_resets_at, Some(2000000));
        assert_eq!(snap.weekly_remaining_pct, Some(58));
        assert_eq!(snap.weekly_resets_at, Some(2500000));
        assert_eq!(snap.reset_credits_available, Some(2));
        assert_eq!(snap.credit_balance.as_deref(), Some("$12.50"));
        assert_eq!(snap.banked_credits.len(), 1);
        assert_eq!(snap.banked_credits[0].id, "cr_1");
    }

    #[test]
    fn parse_subscription_payload() {
        let raw = r#"{"plan_type":"plus","is_active":true,"will_renew":true,"is_delinquent":false,"active_until":"2027-01-15T00:00:00Z"}"#;
        let sub = parse_subscription_response(raw).expect("sub");
        assert_eq!(sub.plan_type, "Plus");
        assert_eq!(sub.summary_badge(), Some(("Renews Jan 15".to_string(), false)));
    }

    #[test]
    fn reset_countdown_formatting() {
        assert_eq!(format_reset_countdown(1000, 1000), "resetting");
        assert_eq!(format_reset_countdown(1000, 1030), "<1m");
        assert_eq!(format_reset_countdown(1000, 1000 + 45 * 60), "45m");
        assert_eq!(
            format_reset_countdown(1000, 1000 + 2 * 3600 + 15 * 60),
            "2h 15m"
        );
        assert_eq!(
            format_reset_countdown(1000, 1000 + 3 * 86_400 + 4 * 3600),
            "3d 4h"
        );
    }

    #[test]
    fn auto_naming_separates_same_email_workspaces() {
        let make_entry = |name: &str, email: &str, plan: &str, acc: &str| ProfileEntry {
            name: name.to_string(),
            label: name.to_string(),
            note: String::new(),
            info: AuthInfo {
                email: Some(email.to_string()),
                plan: Some(plan.to_string()),
                auth_mode: Some("chatgpt".to_string()),
                account_id: Some(acc.to_string()),
                has_credentials: true,
            },
        };
        let mut existing = Vec::new();
        let plus_info = AuthInfo {
            email: Some("user@example.com".to_string()),
            plan: Some("Plus".to_string()),
            auth_mode: Some("chatgpt".to_string()),
            account_id: Some("acc-personal".to_string()),
            has_credentials: true,
        };
        // First login uses email prefix
        assert_eq!(resolve_auto_profile_name(&plus_info, &existing), "user");
        existing.push(make_entry("user", "user@example.com", "Plus", "acc-personal"));

        // Re-login to same account_id updates existing profile
        assert_eq!(resolve_auto_profile_name(&plus_info, &existing), "user");

        // Second workspace (Team) on same email gets plan suffix
        let team_info = AuthInfo {
            email: Some("user@example.com".to_string()),
            plan: Some("Team".to_string()),
            auth_mode: Some("chatgpt".to_string()),
            account_id: Some("acc-team-1".to_string()),
            has_credentials: true,
        };
        assert_eq!(
            resolve_auto_profile_name(&team_info, &existing),
            "user-team"
        );
        existing.push(make_entry("user-team", "user@example.com", "Team", "acc-team-1"));

        // Third workspace (another Team) on same email gets numeric suffix
        let team2_info = AuthInfo {
            account_id: Some("acc-team-2".to_string()),
            ..team_info
        };
        assert_eq!(
            resolve_auto_profile_name(&team2_info, &existing),
            "user-team-2"
        );
    }

    #[test]
    fn label_sanitization_strips_control_chars() {
        assert_eq!(sanitize_label("  Work\r\nAccount\t1  "), "WorkAccount1");
        assert_eq!(sanitize_label("\r\n\t"), "");
    }

    #[test]
    fn profile_name_validation_blocks_traversal_and_reserved() {
        assert!(validate_profile_name("work-1_main.acc").is_ok());
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("../evil").is_err());
        assert!(validate_profile_name("a..b").is_err());
        assert!(validate_profile_name("a/b").is_err());
        assert!(validate_profile_name("a\\b").is_err());
        assert!(validate_profile_name(".hidden").is_err());
        assert!(validate_profile_name("CON").is_err());
        assert!(validate_profile_name("nul.txt").is_err());
        assert!(validate_profile_name(&"a".repeat(65)).is_err());
    }

    #[test]
    fn chunked_credential_roundtrip_large_blob() {
        let payload = vec![b'x'; 5200];
        let chunks = encode_cred_chunks(&payload).expect("encode");
        assert_eq!(chunks.len(), 3);
        for c in &chunks {
            assert!(c.as_slice().len() <= 2560);
        }
        let decoded = decode_cred_chunks(&chunks).expect("decode");
        assert_eq!(decoded.as_slice(), payload.as_slice());
    }

    #[test]
    fn parse_profile_from_target_filters_continuation_chunks() {
        assert_eq!(parse_profile_from_target("codex-switch:work"), Some("work"));
        assert_eq!(parse_profile_from_target("codex-switch:work:1"), None);
        assert_eq!(parse_profile_from_target("codex-switch:../bad"), None);
        assert_eq!(parse_profile_from_target("other:work"), None);
    }

    #[test]
    fn embedded_icon_decodes() {
        let icon = load_window_icon_from_ico(ICON_ICO).expect("icon should decode");
        assert_eq!(icon.width, 32);
        assert_eq!(icon.height, 32);
        assert_eq!(icon.rgba.len(), 32 * 32 * 4);
    }

    #[test]
    fn v2_color_lerp_and_preview_screens_are_distinct() {
        assert_eq!(v2::lerp_color(v2::pal().body, v2::pal().accent, 0.0), v2::pal().body);
        assert_eq!(v2::lerp_color(v2::pal().body, v2::pal().accent, 1.0), v2::pal().accent);

        let paths = AppPaths::from_roots(
            env::temp_dir().join("csw-test-local"),
            env::temp_dir().join("csw-test-codex"),
        );

        let s_done = CodexSwitchApp::new_preview(paths.clone(), "01-switch-3", None);
        assert_eq!(s_done.active_profile.as_deref(), Some("personal"));
        assert!(matches!(s_done.footer_banner, Some(FooterBanner::Success(_))));

        let s_signin3 = CodexSwitchApp::new_preview(paths.clone(), "03-sign-in-3", None);
        assert!(matches!(s_signin3.footer_banner, Some(FooterBanner::Success(_))));

        let s_m2 = CodexSwitchApp::new_preview(paths.clone(), "04-manage-2", None);
        assert!(matches!(s_m2.mode, UiMode::Manage));
        assert_eq!(s_m2.profiles[0].name, "personal");

        let s_n1 = CodexSwitchApp::new_preview(paths.clone(), "05-notes-delete-1", None);
        assert!(s_n1.editing_note.is_some());

        let s_n2 = CodexSwitchApp::new_preview(paths.clone(), "05-notes-delete-2", None);
        assert_eq!(s_n2.profiles[0].note, "Weekend projects");

        let s_set2 = CodexSwitchApp::new_preview(paths.clone(), "06-settings-2", None);
        assert!(s_set2.settings.auto_reset);
        assert_eq!(s_set2.settings.low_alert_pct, 10);

        let s_set3 = CodexSwitchApp::new_preview(paths.clone(), "06-settings-3", None);
        assert!(!s_set3.settings.auto_poll);
        assert!(!s_set3.settings.tray_enabled);

        let s_rec1 = CodexSwitchApp::new_preview(paths.clone(), "08-recovery-1", None);
        assert!(s_rec1.refreshing);
        assert!(!s_rec1.usage_map.contains_key("research"));

        let s_cr1 = CodexSwitchApp::new_preview(paths.clone(), "09-credits-1", None);
        assert_eq!(
            s_cr1.usage_map.get("studio").and_then(|u| u.five_hour_remaining_pct),
            Some(100)
        );

        let s_cr2 = CodexSwitchApp::new_preview(paths, "09-credits-2", None);
        assert!(matches!(s_cr2.footer_banner, Some(FooterBanner::Error(_))));
    }

    #[test]
    fn failed_save_preserves_add_form_and_clears_waiting_state() {
        let paths = AppPaths::from_roots(
            env::temp_dir().join("csw-test-local"),
            env::temp_dir().join("csw-test-codex"),
        );
        let mut app = CodexSwitchApp::new_preview(paths, "02-add-3", None);
        let bad_auth = ZeroizingBuf::new(br#"{"auth_mode":"chatgpt"}"#.to_vec());
        // Invalid profile ID ("../bad") must return Err and never clear the AddAccount form
        let res = app.save_auth_buf(bad_auth, "../bad", "Research", "Model experiments", false);
        assert!(res.is_err());
        assert!(matches!(app.mode, UiMode::AddAccount { .. }));

        // Simulate BrowserLoginFinished with invalid profile ID through drain_worker_events
        if let UiMode::AddAccount { ref mut name_input, .. } = app.mode {
            *name_input = "../bad".to_string();
        }
        let valid_auth = ZeroizingBuf::new(
            br#"{"auth_mode":"api_key","OPENAI_API_KEY":"sk-test-dummy"}"#.to_vec(),
        );
        app.worker_tx
            .send(WorkerEvent::BrowserLoginFinished {
                result: Ok(valid_auth),
            })
            .unwrap();
        app.drain_worker_events();
        match &app.mode {
            UiMode::AddAccount {
                name_input,
                label_input,
                note_input,
                browser_login_active,
                login_error,
            } => {
                assert_eq!(name_input, "../bad");
                assert_eq!(label_input, "Research");
                assert_eq!(note_input, "Model experiments");
                assert!(!browser_login_active);
                assert!(login_error.is_some());
            }
            _ => panic!("expected AddAccount mode to be preserved on save error"),
        }
    }

    #[test]
    fn metadata_bundle_roundtrip_excludes_secrets() {
        let mut c_labels = BTreeMap::new();
        c_labels.insert("studio".to_string(), "Studio Team".to_string());
        let mut c_notes = BTreeMap::new();
        c_notes.insert("studio".to_string(), "Client work".to_string());
        let c_order = vec!["studio".to_string(), "personal".to_string()];

        let mut a_labels = BTreeMap::new();
        a_labels.insert("Antigravity2".to_string(), "Work".to_string());
        let mut a_notes = BTreeMap::new();
        a_notes.insert("Antigravity2".to_string(), "Side projects".to_string());
        let a_order = vec!["Antigravity2".to_string()];

        let encoded = encode_metadata_bundle(
            &c_labels, &c_notes, &c_order, &a_labels, &a_notes, &a_order,
        );
        assert!(!encoded.contains("refresh_token"));
        assert!(!encoded.contains("access_token"));
        assert!(!encoded.contains("eyJ"));

        let (mut c_l2, mut c_n2, mut c_o2) = (BTreeMap::new(), BTreeMap::new(), Vec::new());
        let (mut a_l2, mut a_n2, mut a_o2) = (BTreeMap::new(), BTreeMap::new(), Vec::new());
        let n = apply_metadata_bundle(
            &encoded, &mut c_l2, &mut c_n2, &mut c_o2, &mut a_l2, &mut a_n2, &mut a_o2,
        );
        assert_eq!(n, 6);
        assert_eq!(c_l2.get("studio").map(String::as_str), Some("Studio Team"));
        assert_eq!(a_l2.get("Antigravity2").map(String::as_str), Some("Work"));
        assert_eq!(c_o2, c_order);
        assert_eq!(a_o2, a_order);
    }

    #[test]
    fn agy_profile_helpers_match_agy_switch() {
        assert!(agy::is_launchable("Antigravity"));
        assert!(agy::is_launchable("antigravity"));
        assert!(agy::is_launchable("Antigravity2"));
        assert!(agy::is_launchable("Antigravity10"));
        assert!(!agy::is_launchable("Antigravity IDE"));
        assert!(!agy::is_launchable("../Antigravity"));
        assert!(agy::profile_order("Antigravity") < agy::profile_order("Antigravity2"));
        assert!(agy::profile_order("Antigravity2") < agy::profile_order("Antigravity10"));
        assert_eq!(
            agy::account_from_storage(r#"{"agy.onboarding.lastLoginUsername": "user@example.com"}"#)
                .as_deref(),
            Some("user@example.com")
        );
        let live = agy::AgySnapshot {
            user: "antigravity-unified".to_string(),
            email: "a@example.com".to_string(),
            blob: ZeroizingBuf::new(b"tok".to_vec()),
        };
        assert!(!agy::should_clear_live_for_unsaved("a@example.com", Some(&live)));
        assert!(agy::should_clear_live_for_unsaved("b@example.com", Some(&live)));
        let now = SystemTime::now();
        assert_eq!(agy::format_relative_time(now, now), "just now");
        assert_eq!(
            agy::format_relative_time(now - Duration::from_secs(7200), now),
            "2h ago"
        );
        let mk = |name: &str, email: &str| agy::AgyProfile {
            name: name.to_string(),
            dir: PathBuf::from(name),
            account: email.to_string(),
            login: Some(email.to_string()),
            label: name.to_string(),
            note: String::new(),
            last_used: None,
        };
        let mut profs = vec![
            mk("Antigravity2", "mira@gmail.com"),
            mk("Antigravity3", "mira@studio.example"),
            mk("Antigravity4", "mira@studio.example"),
            mk("Antigravity5", "(not signed in)"),
        ];
        profs[3].login = None;
        let mut custom = BTreeMap::new();
        custom.insert("Antigravity4".to_string(), "Custom".to_string());
        profs[2].label = "Custom".to_string();
        agy::apply_auto_labels(&mut profs, &custom);
        assert_eq!(profs[0].label, "mira");
        assert_eq!(profs[1].label, "mira-studio");
        assert_eq!(profs[2].label, "Custom");
        assert_eq!(profs[3].label, "Antigravity5");
    }

    #[test]
    fn auth_matches_profile_prevents_cross_account_overwrite() {
        let studio = AuthInfo {
            email: Some("mira@studio.example".to_string()),
            account_id: Some("acc-studio".to_string()),
            has_credentials: true,
            ..Default::default()
        };
        let studio_refreshed = AuthInfo {
            email: Some("mira@studio.example".to_string()),
            account_id: Some("acc-studio".to_string()),
            has_credentials: true,
            ..Default::default()
        };
        let personal = AuthInfo {
            email: Some("mira@example.com".to_string()),
            account_id: Some("acc-personal".to_string()),
            has_credentials: true,
            ..Default::default()
        };
        let empty = AuthInfo::default();
        assert!(auth_matches_profile(&studio, &studio_refreshed));
        assert!(!auth_matches_profile(&studio, &personal));
        assert!(!auth_matches_profile(&studio, &empty));
        assert!(auth_matches_profile(&empty, &studio));
    }

    #[cfg(windows)]
    #[test]
    fn winhttp_rejects_invalid_token_and_account_id() {
        assert!(win32::winhttp_get_subscription("", "acc-123").is_err());
        assert!(win32::winhttp_get_subscription("tok\r\nX-Injected: 1", "acc-123").is_err());
        assert!(win32::winhttp_get_subscription("tok with space", "acc-123").is_err());
        assert!(win32::winhttp_get_subscription("valid.jwt-token_1", "../bad").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn unix_https_rejects_invalid_token_and_account_id() {
        assert!(unix_sys::https_get_subscription("", "acc-123").is_err());
        assert!(unix_sys::https_get_subscription("tok\r\nX-Injected: 1", "acc-123").is_err());
        assert!(unix_sys::https_get_subscription("tok\"quote", "acc-123").is_err());
        assert!(unix_sys::https_get_subscription("tok with space", "acc-123").is_err());
        assert!(unix_sys::https_get_subscription("valid.jwt-token_1", "../bad").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn win32_struct_sizes_match_abi() {
        use std::mem::size_of;
        assert_eq!(size_of::<win32::FILETIME>(), 8);
        assert_eq!(size_of::<win32::RECT>(), 16);
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(size_of::<win32::CREDENTIALW>(), 80);
            assert_eq!(size_of::<win32::PROCESSENTRY32W>(), 568);
        }
        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(size_of::<win32::CREDENTIALW>(), 52);
            assert_eq!(size_of::<win32::PROCESSENTRY32W>(), 556);
        }
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "writes and deletes a live Windows Credential Manager test entry"]
    fn live_windows_credential_manager_roundtrip() {
        let profile = "test-roundtrip-ci";
        let sample = format!(
            r#"{{"auth_mode":"chatgpt","tokens":{{"id_token":"{}","refresh_token":"dummy"}}}}"#,
            "A".repeat(4200)
        );
        cred_save_profile(profile, sample.as_bytes()).expect("cred_save_profile");
        let loaded = cred_load_profile(profile)
            .expect("cred_load_profile")
            .expect("entry should exist");
        assert_eq!(loaded.as_slice(), sample.as_bytes());
        cred_delete_profile(profile).expect("cred_delete_profile");
        let after = cred_load_profile(profile).expect("cred_load_profile after delete");
        assert!(after.is_none());
    }
}
