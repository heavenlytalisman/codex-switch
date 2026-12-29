#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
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

const APP_TITLE: &str = "codex-switch";
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const CRED_PREFIX: &str = "codex-switch:";
const CHUNK_MAGIC: &[u8; 4] = b"CSW1";
const CHUNK_HEADER_LEN: usize = 8;
const CHUNK_DATA_LIMIT: usize = 2400; // safely below CRED_MAX_CREDENTIAL_BLOB_SIZE (2560)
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
    use std::sync::OnceLock;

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
    pub const WM_COMMAND: u32 = 0x0111;
    pub const WM_APP: u32 = 0x8000;
    pub const WM_TRAY: u32 = WM_APP + 1;
    pub const WM_LBUTTONUP: usize = 0x0202;
    pub const WM_LBUTTONDBLCLK: usize = 0x0203;
    pub const WM_RBUTTONUP: usize = 0x0205;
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
    const MF_STRING: u32 = 0x0000_0000;
    const MF_SEPARATOR: u32 = 0x0000_0800;
    const TPM_BOTTOMALIGN: u32 = 0x0020;
    const TPM_LEFTALIGN: u32 = 0x0000;
    const IMAGE_ICON: u32 = 1;
    const LR_DEFAULTSIZE: u32 = 0x0000_0040;
    const HWND_MESSAGE: isize = -3;

    const MENU_OPEN: usize = 1001;
    const MENU_REFRESH: usize = 1002;
    const MENU_QUIT: usize = 1003;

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
    }

    #[link(name = "user32")]
    extern "system" {
        fn FindWindowW(class_name: *const u16, window_name: *const u16) -> isize;
        fn ShowWindow(hwnd: isize, cmd_show: i32) -> i32;
        fn SetForegroundWindow(hwnd: isize) -> i32;
        fn EnumWindows(enum_func: EnumWindowsProc, lparam: isize) -> i32;
        fn GetWindowThreadProcessId(hwnd: isize, process_id: *mut u32) -> u32;
        fn IsWindowVisible(hwnd: isize) -> i32;
        fn GetWindowRect(hwnd: isize, rect: *mut RECT) -> i32;
        fn PostMessageW(hwnd: isize, msg: u32, wparam: usize, lparam: isize) -> i32;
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
        fn CreatePopupMenu() -> isize;
        fn AppendMenuW(menu: isize, flags: u32, id: usize, item: *const u16) -> i32;
        fn TrackPopupMenu(
            menu: isize,
            flags: u32,
            x: i32,
            y: i32,
            reserved: i32,
            hwnd: isize,
            rect: *const RECT,
        ) -> i32;
        fn DestroyMenu(menu: isize) -> i32;
        fn GetCursorPos(pt: *mut POINT) -> i32;
        fn LoadImageW(
            inst: isize,
            name: *const u16,
            img_type: u32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> isize;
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

    pub fn cred_read_raw(target: &str) -> Result<Option<ZeroizingBuf>, String> {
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
            let out = if cred.credential_blob.is_null() || cred.credential_blob_size == 0 {
                Ok(Some(ZeroizingBuf::new(Vec::new())))
            } else {
                let len = cred.credential_blob_size as usize;
                let bytes = std::slice::from_raw_parts(cred.credential_blob, len).to_vec();
                Ok(Some(ZeroizingBuf::new(bytes)))
            };
            CredFree(pcred as *mut core::ffi::c_void);
            out
        }
    }

    pub fn cred_write_raw(target: &str, data: &[u8]) -> Result<(), String> {
        if data.len() > CRED_MAX_CREDENTIAL_BLOB_SIZE {
            return Err(format!(
                "credential blob too large ({} > {})",
                data.len(),
                CRED_MAX_CREDENTIAL_BLOB_SIZE
            ));
        }
        let blob_size = u32::try_from(data.len()).map_err(|_| "blob size overflow".to_string())?;
        let mut wide_target = to_wide(target);
        let mut wide_user = to_wide("codex-switch");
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
            let nul = entry
                .sz_exe_file
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.sz_exe_file.len());
            let name = String::from_utf16_lossy(&entry.sz_exe_file[..nul]).to_ascii_lowercase();
            let pid = entry.th32_process_id;
            if name == "codex.exe" || name == "codex-code-mode-host.exe" {
                // Skip our own isolated child app-server processes (they live in %TEMP%, not WindowsApps/AppData/Codex)
                // Wait: desktop's codex.exe lives in Local\OpenAI\Codex\bin or WindowsApps, so include those.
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
        let agent = to_wide(&format!("codex-switch/{APP_VERSION}"));
        let host = to_wide("chatgpt.com");
        let verb = to_wide("GET");
        let path = to_wide(&format!("/backend-api/subscriptions?account_id={account_id}"));
        let headers = to_wide(&format!(
            "Authorization: Bearer {access_token}\r\nAccept: application/json\r\nChatGPT-Account-ID: {account_id}\r\nOpenAI-Beta: codex-1\r\nOriginator: codex-switch\r\n"
        ));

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

            let _ = WinHttpAddRequestHeaders(
                request,
                headers.as_ptr(),
                u32::MAX,
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
            );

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

    // --- System Tray Icon + Balloon Alerts ---

    #[derive(Clone, Debug)]
    pub enum TrayEvent {
        OpenWindow,
        RefreshNow,
        QuitApp,
    }

    static TRAY_TX: OnceLock<mpsc::Sender<TrayEvent>> = OnceLock::new();

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: isize,
        msg: u32,
        wparam: usize,
        lparam: isize,
    ) -> isize {
        match msg {
            WM_TRAY => {
                let event = (lparam as usize) & 0xFFFF;
                if event == WM_LBUTTONUP || event == WM_LBUTTONDBLCLK {
                    focus_main_window();
                    if let Some(tx) = TRAY_TX.get() {
                        let _ = tx.send(TrayEvent::OpenWindow);
                    }
                } else if event == WM_RBUTTONUP {
                    let menu = CreatePopupMenu();
                    if menu != 0 {
                        let open = to_wide("Open codex-switch");
                        let refresh = to_wide("Refresh usage");
                        let quit = to_wide("Quit");
                        AppendMenuW(menu, MF_STRING, MENU_OPEN, open.as_ptr());
                        AppendMenuW(menu, MF_STRING, MENU_REFRESH, refresh.as_ptr());
                        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
                        AppendMenuW(menu, MF_STRING, MENU_QUIT, quit.as_ptr());
                        let mut pt = POINT::default();
                        GetCursorPos(&mut pt);
                        SetForegroundWindow(hwnd);
                        TrackPopupMenu(
                            menu,
                            TPM_BOTTOMALIGN | TPM_LEFTALIGN,
                            pt.x,
                            pt.y,
                            0,
                            hwnd,
                            ptr::null(),
                        );
                        DestroyMenu(menu);
                    }
                }
                0
            }
            WM_COMMAND => {
                let id = wparam & 0xFFFF;
                if let Some(tx) = TRAY_TX.get() {
                    match id {
                        MENU_OPEN => {
                            focus_main_window();
                            let _ = tx.send(TrayEvent::OpenWindow);
                        }
                        MENU_REFRESH => {
                            let _ = tx.send(TrayEvent::RefreshNow);
                        }
                        MENU_QUIT => {
                            let _ = tx.send(TrayEvent::QuitApp);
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
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub struct TrayController {
        hwnd: isize,
        icon: isize,
    }

    impl TrayController {
        pub fn start(tx: mpsc::Sender<TrayEvent>) -> Option<Self> {
            let _ = TRAY_TX.set(tx);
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
                // Load embedded icon resource #1 from assets/app.rc
                let icon = LoadImageW(hinst, 1usize as *const u16, IMAGE_ICON, 16, 16, LR_DEFAULTSIZE);
                let mut nid = Self::make_nid(hwnd, icon);
                nid.u_flags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                nid.u_callback_message = WM_TRAY;
                copy_wide_fixed("codex-switch", &mut nid.sz_tip);
                Shell_NotifyIconW(NIM_ADD, &nid);
                let _ = ready_tx.send(Some((hwnd, icon)));

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                Shell_NotifyIconW(NIM_DELETE, &nid);
            });
            let (hwnd, icon) = ready_rx.recv_timeout(Duration::from_secs(2)).ok()??;
            Some(Self { hwnd, icon })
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

// ---------------------------------------------------------------------------
// Chunked Credential Store (DPAPI via Windows Credential Manager)
// ---------------------------------------------------------------------------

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

fn cred_target_base(profile: &str) -> String {
    format!("{CRED_PREFIX}{profile}")
}

fn cred_target_chunk(profile: &str, idx: u16) -> String {
    if idx == 0 {
        cred_target_base(profile)
    } else {
        format!("{CRED_PREFIX}{profile}:{idx}")
    }
}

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

#[derive(Clone, Debug)]
struct AppSettings {
    auto_poll: bool,
    auto_reset: bool,
    low_alert_pct: u8, // 0 = off, else 10 / 20 / 30
    tray_enabled: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            auto_poll: true,
            auto_reset: false,
            low_alert_pct: 20,
            tray_enabled: true,
        }
    }
}

impl AppSettings {
    fn load(path: &Path) -> Self {
        let mut s = Self::default();
        let Ok(content) = fs::read_to_string(path) else {
            return s;
        };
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
                    _ => {}
                }
            }
        }
        s
    }

    fn save(&self, path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let body = format!(
            "auto_poll={}\nauto_reset={}\nlow_alert_pct={}\ntray_enabled={}\n",
            if self.auto_poll { 1 } else { 0 },
            if self.auto_reset { 1 } else { 0 },
            self.low_alert_pct,
            if self.tray_enabled { 1 } else { 0 },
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
        let local_app_data = env::var("LOCALAPPDATA")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or_else(|| "LOCALAPPDATA environment variable is missing or relative".to_string())?;

        let user_profile = env::var("USERPROFILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .ok_or_else(|| "USERPROFILE environment variable is missing or relative".to_string())?;

        let codex_home = env::var("CODEX_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| user_profile.join(".codex"));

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

#[cfg(windows)]
mod codex_rpc {
    use super::*;
    use std::os::windows::process::CommandExt;

    pub fn find_codex_cli(local_app_data: &Path) -> Option<PathBuf> {
        // 1. CODEX_CLI_PATH override
        if let Ok(p) = env::var("CODEX_CLI_PATH") {
            let pb = PathBuf::from(p.trim());
            if pb.is_file() {
                return Some(pb);
            }
        }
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

    struct TempCodexHome(PathBuf);

    impl TempCodexHome {
        fn new(auth_bytes: Option<&[u8]>) -> Result<Self, String> {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = env::temp_dir().join(format!(
                "codex-switch-rpc-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).map_err(|e| format!("temp dir failed: {e}"))?;
            if let Some(bytes) = auth_bytes {
                fs::write(dir.join("auth.json"), bytes)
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
        .stderr(Stdio::null())
        .creation_flags(win32::CREATE_NO_WINDOW);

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
            r#"{{"method":"initialize","id":0,"params":{{"clientInfo":{{"name":"codex_switch","title":"codex-switch","version":{}}}}}}}"#,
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
            win32::shell_execute_open(auth_url)?;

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

#[cfg(windows)]
fn resolve_codex_launch_target(paths: &AppPaths) -> Option<String> {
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
    let bin_root = paths.local_app_data.join("OpenAI").join("Codex").join("bin");
    if let Ok(entries) = fs::read_dir(&bin_root) {
        for entry in entries.flatten() {
            let candidate = entry.path().join("codex.exe");
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().to_string());
            }
        }
    }
    None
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

#[cfg(windows)]
enum PendingAction {
    Switching {
        target: String,
        outgoing_profile: Option<String>,
        outgoing_auth: Option<ZeroizingBuf>,
        saved_rect: Option<win32::RECT>,
        was_running: bool,
        close_sent_at: Instant,
    },
    RestoringWindow {
        rect: win32::RECT,
        deadline: Instant,
    },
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
    },
}

struct CodexSwitchApp {
    paths: AppPaths,
    settings: AppSettings,
    profiles: Vec<ProfileEntry>,
    active_profile: Option<String>,
    labels: BTreeMap<String, String>,
    notes: BTreeMap<String, String>,
    order: Vec<String>,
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
    status_msg: Option<(String, bool)>,
    worker_tx: mpsc::Sender<WorkerEvent>,
    worker_rx: mpsc::Receiver<WorkerEvent>,
    login_cancel: Option<Arc<AtomicBool>>,
    alerted_windows: HashSet<String>,
    attempted_credits: HashSet<String>,
    #[cfg(windows)]
    pending: Option<PendingAction>,
    #[cfg(windows)]
    tray: Option<win32::TrayController>,
    #[cfg(windows)]
    tray_rx: Option<mpsc::Receiver<win32::TrayEvent>>,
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
            (win32::TrayController::start(tx), Some(rx))
        } else {
            (None, None)
        };

        let mut app = Self {
            paths,
            settings,
            profiles: Vec::new(),
            active_profile,
            labels,
            notes,
            order,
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
            status_msg: None,
            worker_tx,
            worker_rx,
            login_cancel: None,
            alerted_windows: HashSet::new(),
            attempted_credits: HashSet::new(),
            #[cfg(windows)]
            pending: None,
            #[cfg(windows)]
            tray,
            #[cfg(windows)]
            tray_rx,
        };
        app.snapshot_live_to_active();
        app.reload_profiles();
        app.poll_processes();
        #[cfg(windows)]
        if !app.profiles.is_empty() {
            app.trigger_usage_refresh();
        }
        app
    }

    fn set_status(&mut self, msg: impl Into<String>, is_error: bool) {
        self.status_msg = Some((msg.into(), is_error));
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

    fn snapshot_live_to_active(&mut self) {
        let Some(active) = self.active_profile.clone() else {
            return;
        };
        if let Ok(Some(buf)) = self.read_live_auth() {
            if !buf.is_empty() {
                #[cfg(windows)]
                {
                    let _ = cred_save_profile(&active, buf.as_slice());
                }
            }
        }
    }

    fn reload_profiles(&mut self) {
        self.live_info = self
            .read_live_auth()
            .ok()
            .flatten()
            .map(|b| parse_auth_snapshot(b.as_slice()))
            .unwrap_or_default();

        #[cfg(windows)]
        let names = match cred_list_profiles() {
            Ok(n) => n,
            Err(e) => {
                self.set_status(format!("Credential read error: {e}"), true);
                Vec::new()
            }
        };
        #[cfg(not(windows))]
        let names: Vec<String> = Vec::new();

        // Keep saved order for existing profiles, append new ones alphabetically
        self.order.retain(|n| names.contains(n));
        for n in &names {
            if !self.order.contains(n) {
                self.order.push(n.clone());
            }
        }

        let mut list = Vec::with_capacity(self.order.len());
        for name in &self.order {
            #[cfg(windows)]
            let info = cred_load_profile(name)
                .ok()
                .flatten()
                .map(|b| parse_auth_snapshot(b.as_slice()))
                .unwrap_or_default();
            #[cfg(not(windows))]
            let info = AuthInfo::default();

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
        self.order.swap(idx, target as usize);
        save_order(&self.paths.order_file, &self.order);
        self.reload_profiles();
    }

    fn poll_processes(&mut self) {
        #[cfg(windows)]
        {
            let running = win32::detect_codex_processes();
            self.codex_running = !running.pids.is_empty();
            self.codex_desktop_running = running.has_desktop;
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
                    (Some(h5), Some(w7)) => format!("codex-switch · {label} ({h5}% 5h / {w7}% 7d)"),
                    (None, Some(w7)) => format!("codex-switch · {label} ({w7}% 7d)"),
                    (Some(h5), None) => format!("codex-switch · {label} ({h5}% 5h)"),
                    (None, None) => format!("codex-switch · {label}"),
                }
            } else {
                format!("codex-switch · {label}")
            }
        } else {
            "codex-switch".to_string()
        };
        tray.set_tooltip(&tip);
    }

    #[cfg(windows)]
    fn trigger_usage_refresh(&mut self) {
        if self.refreshing || self.profiles.is_empty() {
            return;
        }
        let Some(cli) = codex_rpc::find_codex_cli(&self.paths.local_app_data) else {
            self.set_status("codex.exe not found", true);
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
                        win32::winhttp_get_subscription(&token, &acc_id)
                            .ok()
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

    #[cfg(windows)]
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
                            if let Some(tray) = &self.tray {
                                let label = self
                                    .labels
                                    .get(profile)
                                    .map(String::as_str)
                                    .unwrap_or(profile);
                                tray.show_balloon(
                                    "Low Codex quota",
                                    &format!("{label} has {pct}% {kind} quota left"),
                                );
                            }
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

    #[cfg(windows)]
    fn start_isolated_browser_login(&mut self) {
        let Some(cli) = codex_rpc::find_codex_cli(&self.paths.local_app_data) else {
            self.set_status("codex.exe not found", true);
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

    #[cfg(windows)]
    fn save_auth_buf(&mut self, buf: ZeroizingBuf, raw_name: &str, raw_label: &str, raw_note: &str, make_active: bool) {
        let info = parse_auth_snapshot(buf.as_slice());
        if !info.has_credentials {
            self.set_status("Auth snapshot has no valid tokens", true);
            return;
        }
        let name = if raw_name.trim().is_empty() {
            resolve_auto_profile_name(&info, &self.profiles)
        } else {
            raw_name.trim().to_string()
        };
        if let Err(e) = validate_profile_name(&name) {
            self.set_status(e, true);
            return;
        }
        if let Err(e) = cred_save_profile(&name, buf.as_slice()) {
            self.set_status(format!("Failed to save credential: {e}"), true);
            return;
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
        if make_active {
            self.active_profile = Some(name.clone());
            let _ = save_active_profile(&self.paths.active_file, Some(&name));
        }
        self.mode = UiMode::Normal;
        self.reload_profiles();
        self.trigger_usage_refresh();
        self.set_status(format!("Saved account '{name}'"), false);
    }

    #[cfg(windows)]
    fn save_current_login(&mut self, raw_name: &str, raw_label: &str, raw_note: &str) {
        let buf = match self.read_live_auth() {
            Ok(Some(b)) if !b.is_empty() => b,
            Ok(_) => {
                self.set_status("No live Codex auth.json found", true);
                return;
            }
            Err(e) => {
                self.set_status(e, true);
                return;
            }
        };
        self.save_auth_buf(buf, raw_name, raw_label, raw_note, true);
    }

    #[cfg(windows)]
    fn begin_switch(&mut self, target: String) {
        if self.pending.is_some() {
            return;
        }
        if validate_profile_name(&target).is_err() {
            self.set_status("Invalid target profile name", true);
            return;
        }
        let outgoing_profile = self.active_profile.clone();
        let outgoing_auth = self.read_live_auth().ok().flatten();
        if let (Some(out_name), Some(out_buf)) = (&outgoing_profile, &outgoing_auth) {
            if !out_buf.is_empty() {
                if let Err(e) = cred_save_profile(out_name, out_buf.as_slice()) {
                    self.set_status(format!("Failed to snapshot active profile: {e}"), true);
                    return;
                }
            }
        }

        let running = win32::detect_codex_processes();
        let was_running = !running.pids.is_empty();
        if was_running {
            let saved_rect = win32::close_codex_windows(&running.pids);
            self.set_status("Closing Codex…", false);
            self.pending = Some(PendingAction::Switching {
                target,
                outgoing_profile,
                outgoing_auth,
                saved_rect,
                was_running,
                close_sent_at: Instant::now(),
            });
        } else {
            self.complete_switch(target, outgoing_profile, outgoing_auth, None, false);
        }
    }

    #[cfg(windows)]
    fn complete_switch(
        &mut self,
        target: String,
        outgoing_profile: Option<String>,
        outgoing_auth: Option<ZeroizingBuf>,
        saved_rect: Option<win32::RECT>,
        was_running: bool,
    ) {
        let latest_outgoing = self.read_live_auth().ok().flatten().or(outgoing_auth);
        if let (Some(out_name), Some(out_buf)) = (&outgoing_profile, &latest_outgoing) {
            if !out_buf.is_empty() {
                let _ = cred_save_profile(out_name, out_buf.as_slice());
            }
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
        if is_symlink_or_reparse(&auth_path) {
            self.set_status("Refusing to overwrite auth.json symlink", true);
            return;
        }
        if let Some(parent) = auth_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Err(e) = fs::write(&auth_path, target_auth.as_slice()) {
            self.set_status(format!("Failed to write auth.json: {e}"), true);
            return;
        }

        let launch_target = resolve_codex_launch_target(&self.paths);
        if was_running || launch_target.is_some() {
            if let Some(cmd) = launch_target {
                if let Err(e) = win32::shell_execute_open(&cmd) {
                    if let Some(out_buf) = &latest_outgoing {
                        let _ = fs::write(self.paths.auth_json(), out_buf.as_slice());
                    }
                    self.set_status(format!("Launch failed (rolled back): {e}"), true);
                    return;
                }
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

    #[cfg(windows)]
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

    #[cfg(windows)]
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
                    self.update_tray_tooltip();
                }
                WorkerEvent::RefreshComplete => {
                    self.refreshing = false;
                }
                WorkerEvent::AutoResetDone { profile, outcome } => match outcome {
                    Ok(out) => {
                        self.set_status(format!("Auto-reset {profile}: {out}"), false);
                        self.trigger_usage_refresh();
                    }
                    Err(e) => {
                        self.set_status(format!("Auto-reset {profile} failed: {e}"), true);
                    }
                },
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
                            let make_active = self.active_profile.is_none();
                            self.save_auth_buf(buf, &name_in, &label_in, &note_in, make_active);
                        }
                        Err(e) => {
                            if let UiMode::AddAccount {
                                ref mut browser_login_active,
                                ..
                            } = self.mode
                            {
                                *browser_login_active = false;
                            }
                            self.set_status(e, true);
                        }
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    fn tick_pending(&mut self) {
        let Some(action) = self.pending.take() else {
            return;
        };
        match action {
            PendingAction::Switching {
                target,
                outgoing_profile,
                outgoing_auth,
                saved_rect,
                was_running,
                close_sent_at,
            } => {
                let running = win32::detect_codex_processes();
                if running.pids.is_empty() {
                    self.complete_switch(
                        target,
                        outgoing_profile,
                        outgoing_auth,
                        saved_rect,
                        was_running,
                    );
                } else {
                    if close_sent_at.elapsed() >= Duration::from_secs(1) {
                        win32::force_kill_codex_processes(&running.pids);
                        self.set_status("Force closing Codex…", false);
                    }
                    self.pending = Some(PendingAction::Switching {
                        target,
                        outgoing_profile,
                        outgoing_auth,
                        saved_rect,
                        was_running,
                        close_sent_at,
                    });
                }
            }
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
        }
    }
}

// ---------------------------------------------------------------------------
// Modern Minimalist Theme & Native Font Setup
// ---------------------------------------------------------------------------

mod theme {
    use eframe::egui::{self, Color32, CornerRadius, Margin, Stroke};

    pub const BG_CANVAS: Color32 = Color32::from_rgb(14, 14, 16);
    pub const BG_SURFACE: Color32 = Color32::from_rgb(22, 22, 26);
    pub const BG_SURFACE_HOVER: Color32 = Color32::from_rgb(28, 28, 33);
    pub const BG_ACTIVE: Color32 = Color32::from_rgb(20, 26, 24);
    pub const BG_INPUT: Color32 = Color32::from_rgb(16, 16, 19);
    pub const BG_BADGE: Color32 = Color32::from_rgb(32, 32, 38);
    pub const BG_TRACK: Color32 = Color32::from_rgb(34, 34, 40);

    pub const BORDER_HAIRLINE: Color32 = Color32::from_rgb(36, 36, 42);
    pub const BORDER_HOVER: Color32 = Color32::from_rgb(56, 56, 66);
    pub const BORDER_ACTIVE: Color32 = Color32::from_rgb(34, 72, 58);

    pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(244, 244, 246);
    pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(161, 161, 170);
    pub const TEXT_MUTED: Color32 = Color32::from_rgb(113, 113, 122);

    pub const ACCENT: Color32 = Color32::from_rgb(16, 185, 129);
    pub const WARN: Color32 = Color32::from_rgb(245, 158, 11);
    pub const DANGER: Color32 = Color32::from_rgb(248, 113, 113);
    pub const DANGER_BG: Color32 = Color32::from_rgb(42, 20, 22);

    pub const BTN_PRIMARY_BG: Color32 = Color32::from_rgb(244, 244, 246);
    pub const BTN_PRIMARY_FG: Color32 = Color32::from_rgb(14, 14, 16);

    pub fn install_native_font(ctx: &egui::Context) {
        let candidates = [
            r"C:\Windows\Fonts\SegUIVar.ttf",
            r"C:\Windows\Fonts\segoeui.ttf",
        ];
        for path in candidates {
            if let Ok(bytes) = std::fs::read(path) {
                let mut fonts = egui::FontDefinitions::default();
                fonts.font_data.insert(
                    "segoe".to_owned(),
                    egui::FontData::from_owned(bytes).into(),
                );
                if let Some(fam) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
                    fam.insert(0, "segoe".to_owned());
                }
                ctx.set_fonts(fonts);
                break;
            }
        }
    }

    pub fn apply_visuals(ctx: &egui::Context) {
        let mut style = (*ctx.style()).clone();
        style.spacing.item_spacing = egui::vec2(8.0, 8.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.interact_size.y = 26.0;
        style.spacing.scroll = egui::style::ScrollStyle::floating();

        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = BG_CANVAS;
        visuals.window_fill = BG_CANVAS;
        visuals.extreme_bg_color = BG_INPUT;
        visuals.faint_bg_color = BG_SURFACE;
        visuals.override_text_color = Some(TEXT_PRIMARY);
        visuals.selection.bg_fill = Color32::from_rgb(36, 56, 49);
        visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);

        let r7 = CornerRadius::same(7);
        visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
        visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_HAIRLINE);
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_SECONDARY);
        visuals.widgets.noninteractive.corner_radius = r7;

        visuals.widgets.inactive.bg_fill = BG_SURFACE;
        visuals.widgets.inactive.weak_bg_fill = BG_SURFACE;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_HAIRLINE);
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
        visuals.widgets.inactive.corner_radius = r7;

        visuals.widgets.hovered.bg_fill = BG_SURFACE_HOVER;
        visuals.widgets.hovered.weak_bg_fill = BG_SURFACE_HOVER;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, BORDER_HOVER);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
        visuals.widgets.hovered.corner_radius = r7;
        visuals.widgets.hovered.expansion = 0.0_f32;

        visuals.widgets.active.bg_fill = Color32::from_rgb(36, 36, 42);
        visuals.widgets.active.weak_bg_fill = Color32::from_rgb(36, 36, 42);
        visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, BORDER_HOVER);
        visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
        visuals.widgets.active.corner_radius = r7;
        visuals.widgets.active.expansion = 0.0_f32;

        style.visuals = visuals;
        ctx.set_style(style);
    }

    pub fn primary_button(label: &str) -> egui::Button<'_> {
        egui::Button::new(egui::RichText::new(label).size(12.0).color(BTN_PRIMARY_FG))
            .fill(BTN_PRIMARY_BG)
            .stroke(Stroke::NONE)
            .corner_radius(CornerRadius::same(7))
    }

    pub fn secondary_button(label: &str) -> egui::Button<'_> {
        egui::Button::new(egui::RichText::new(label).size(12.0).color(TEXT_PRIMARY))
            .fill(BG_SURFACE)
            .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
            .corner_radius(CornerRadius::same(7))
    }

    pub fn ghost_button(label: &str, selected: bool) -> egui::Button<'_> {
        let (fill, stroke, fg) = if selected {
            (
                BG_SURFACE_HOVER,
                Stroke::new(1.0_f32, BORDER_HOVER),
                TEXT_PRIMARY,
            )
        } else {
            (Color32::TRANSPARENT, Stroke::NONE, TEXT_SECONDARY)
        };
        egui::Button::new(egui::RichText::new(label).size(12.0).color(fg))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(7))
    }

    pub fn danger_button(label: &str) -> egui::Button<'_> {
        egui::Button::new(egui::RichText::new(label).size(12.0).color(DANGER))
            .fill(DANGER_BG)
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(76, 32, 36)))
            .corner_radius(CornerRadius::same(7))
    }

    pub fn paint_status_dot(ui: &mut egui::Ui, color: Color32) {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
        ui.painter().circle_filled(rect.center(), 3.0_f32, color);
    }

    pub fn quota_color(pct: u8) -> Color32 {
        if pct <= 15 {
            DANGER
        } else if pct <= 35 {
            WARN
        } else {
            ACCENT
        }
    }

    pub fn paint_usage_row(ui: &mut egui::Ui, label: &str, pct: u8, reset_str: &str) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            ui.add_sized(
                [22.0, 14.0],
                egui::Label::new(egui::RichText::new(label).size(11.0).color(TEXT_MUTED)),
            );
            let bar_w = (ui.available_width() - 96.0).max(60.0);
            let (rect, _) = ui.allocate_exact_size(egui::vec2(bar_w, 5.0), egui::Sense::hover());
            let p = ui.painter();
            p.rect_filled(rect, CornerRadius::same(3), BG_TRACK);
            if pct > 0 {
                let fill_w = (bar_w * (pct as f32 / 100.0)).max(4.0);
                let fill_rect =
                    egui::Rect::from_min_size(rect.min, egui::vec2(fill_w, rect.height()));
                p.rect_filled(fill_rect, CornerRadius::same(3), quota_color(pct));
            }
            ui.add_sized(
                [30.0, 14.0],
                egui::Label::new(
                    egui::RichText::new(format!("{pct}%"))
                        .size(11.0)
                        .color(TEXT_PRIMARY),
                ),
            );
            ui.label(
                egui::RichText::new(reset_str)
                    .size(11.0)
                    .color(TEXT_MUTED),
            );
        });
    }

    pub fn paint_empty_glyph(ui: &mut egui::Ui) {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(44.0, 44.0), egui::Sense::hover());
        let p = ui.painter();
        p.rect_filled(rect, CornerRadius::same(12), BG_SURFACE);
        p.rect_stroke(
            rect,
            CornerRadius::same(12),
            Stroke::new(1.0_f32, BORDER_HAIRLINE),
            egui::StrokeKind::Inside,
        );
        let c = rect.center();
        let top_y = c.y - 5.0;
        let bot_y = c.y + 5.0;
        let left_x = c.x - 10.0;
        let right_x = c.x + 10.0;
        let s_accent = Stroke::new(1.6_f32, ACCENT);
        let s_muted = Stroke::new(1.6_f32, TEXT_SECONDARY);
        p.line_segment(
            [egui::pos2(left_x, top_y), egui::pos2(right_x, top_y)],
            s_accent,
        );
        p.line_segment(
            [
                egui::pos2(right_x - 4.0, top_y - 3.5),
                egui::pos2(right_x, top_y),
            ],
            s_accent,
        );
        p.line_segment(
            [
                egui::pos2(right_x - 4.0, top_y + 3.5),
                egui::pos2(right_x, top_y),
            ],
            s_accent,
        );
        p.line_segment(
            [egui::pos2(right_x, bot_y), egui::pos2(left_x, bot_y)],
            s_muted,
        );
        p.line_segment(
            [
                egui::pos2(left_x + 4.0, bot_y - 3.5),
                egui::pos2(left_x, bot_y),
            ],
            s_muted,
        );
        p.line_segment(
            [
                egui::pos2(left_x + 4.0, bot_y + 3.5),
                egui::pos2(left_x, bot_y),
            ],
            s_muted,
        );
    }

    pub fn header_frame() -> egui::Frame {
        egui::Frame::new()
            .fill(BG_CANVAS)
            .inner_margin(Margin::symmetric(14, 10))
    }

    pub fn footer_frame() -> egui::Frame {
        egui::Frame::new()
            .fill(BG_CANVAS)
            .inner_margin(Margin::symmetric(14, 8))
    }
}

impl eframe::App for CodexSwitchApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        #[cfg(windows)]
        {
            self.drain_worker_events();
            let mut tray_events = Vec::new();
            if let Some(rx) = &self.tray_rx {
                while let Ok(ev) = rx.try_recv() {
                    tray_events.push(ev);
                }
            }
            for ev in tray_events {
                match ev {
                    win32::TrayEvent::OpenWindow => {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    }
                    win32::TrayEvent::RefreshNow => {
                        self.trigger_usage_refresh();
                    }
                    win32::TrayEvent::QuitApp => {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            }
        }

        #[cfg(windows)]
        let is_pending = self.pending.is_some();
        #[cfg(not(windows))]
        let is_pending = false;

        if is_pending || self.refreshing || self.login_cancel.is_some() {
            #[cfg(windows)]
            self.tick_pending();
            ctx.request_repaint_after(Duration::from_millis(200));
        } else {
            if self.last_poll.elapsed() >= Duration::from_secs(2) {
                self.poll_processes();
            }
            #[cfg(windows)]
            if self.settings.auto_poll
                && !self.profiles.is_empty()
                && self.last_usage_poll.elapsed() >= Duration::from_secs(5 * 60)
            {
                self.trigger_usage_refresh();
            }
            ctx.request_repaint_after(Duration::from_secs(2));
        }

        // Top bar
        let (dot_color, proc_label) = if self.codex_desktop_running {
            (theme::ACCENT, "Desktop")
        } else if self.codex_running {
            (theme::ACCENT, "CLI")
        } else {
            (theme::TEXT_MUTED, "Idle")
        };
        let in_add = matches!(self.mode, UiMode::AddAccount { .. });
        let in_settings = matches!(self.mode, UiMode::Settings);
        let manage_active = matches!(self.mode, UiMode::Manage);
        let has_profiles = !self.profiles.is_empty();

        let mut clicked_refresh = false;
        let mut clicked_settings = false;
        let mut clicked_manage = false;
        let mut clicked_add = false;

        egui::TopBottomPanel::top("header")
            .frame(theme::header_frame())
            .show_separator_line(true)
            .show(ctx, |ui| {
                egui::Sides::new().show(
                    ui,
                    |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new("codex-switch")
                                    .size(14.5)
                                    .color(theme::TEXT_PRIMARY),
                            );
                            ui.add_space(2.0);
                            theme::paint_status_dot(ui, dot_color);
                            ui.label(
                                egui::RichText::new(proc_label)
                                    .size(11.5)
                                    .color(theme::TEXT_MUTED),
                            );
                        });
                    },
                    |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            if !in_add && !in_settings && has_profiles {
                                if ui
                                    .add_enabled(
                                        !self.refreshing,
                                        theme::ghost_button(
                                            if self.refreshing { "Syncing…" } else { "Refresh" },
                                            false,
                                        ),
                                    )
                                    .clicked()
                                {
                                    clicked_refresh = true;
                                }
                                if ui
                                    .add(theme::ghost_button(
                                        if manage_active { "Done" } else { "Manage" },
                                        manage_active,
                                    ))
                                    .clicked()
                                {
                                    clicked_manage = true;
                                }
                            }
                            if !in_add {
                                if ui
                                    .add(theme::ghost_button(
                                        if in_settings { "Back" } else { "Settings" },
                                        in_settings,
                                    ))
                                    .clicked()
                                {
                                    clicked_settings = true;
                                }
                            }
                            if !in_add && !in_settings {
                                if ui
                                    .add_enabled(!is_pending, theme::primary_button("+ Add"))
                                    .clicked()
                                {
                                    clicked_add = true;
                                }
                            }
                        });
                    },
                );
            });

        if clicked_refresh {
            #[cfg(windows)]
            self.trigger_usage_refresh();
        } else if clicked_settings {
            self.renaming = None;
            self.editing_note = None;
            self.confirm_delete = None;
            self.mode = if in_settings {
                UiMode::Normal
            } else {
                UiMode::Settings
            };
        } else if clicked_manage {
            self.renaming = None;
            self.editing_note = None;
            self.confirm_delete = None;
            self.mode = if manage_active {
                UiMode::Normal
            } else {
                UiMode::Manage
            };
        } else if clicked_add {
            self.renaming = None;
            self.editing_note = None;
            self.confirm_delete = None;
            self.live_info = self
                .read_live_auth()
                .ok()
                .flatten()
                .map(|b| parse_auth_snapshot(b.as_slice()))
                .unwrap_or_default();
            self.mode = UiMode::AddAccount {
                name_input: String::new(),
                label_input: String::new(),
                note_input: String::new(),
                browser_login_active: false,
            };
        }

        // Bottom status bar
        let (footer_text, footer_color) = if let Some((msg, is_err)) = &self.status_msg {
            (
                msg.clone(),
                if *is_err {
                    theme::DANGER
                } else {
                    theme::TEXT_SECONDARY
                },
            )
        } else {
            let count = self.profiles.len();
            let noun = if count == 1 { "account" } else { "accounts" };
            let state = if self.refreshing {
                "refreshing usage…"
            } else if self.live_info.has_credentials {
                "ready"
            } else {
                "signed out"
            };
            (format!("{count} {noun} · {state}"), theme::TEXT_MUTED)
        };
        #[cfg(windows)]
        let can_cancel_pending =
            matches!(self.pending, Some(PendingAction::Switching { .. })) || self.login_cancel.is_some();
        #[cfg(not(windows))]
        let can_cancel_pending = false;
        let mut clicked_cancel_pending = false;

        egui::TopBottomPanel::bottom("footer")
            .frame(theme::footer_frame())
            .show_separator_line(true)
            .show(ctx, |ui| {
                egui::Sides::new().show(
                    ui,
                    |ui| {
                        ui.label(
                            egui::RichText::new(&footer_text)
                                .size(11.5)
                                .color(footer_color),
                        );
                    },
                    |ui| {
                        if can_cancel_pending
                            && ui.add(theme::secondary_button("Cancel")).clicked()
                        {
                            clicked_cancel_pending = true;
                        }
                    },
                );
            });

        #[cfg(windows)]
        if clicked_cancel_pending {
            self.pending = None;
            if let Some(c) = self.login_cancel.take() {
                c.store(true, Ordering::Relaxed);
            }
            if let UiMode::AddAccount {
                ref mut browser_login_active,
                ..
            } = self.mode
            {
                *browser_login_active = false;
            }
            self.set_status("Cancelled", false);
        }

        // Main panel
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(theme::BG_CANVAS)
                    .inner_margin(egui::Margin::symmetric(14, 12)),
            )
            .show(ctx, |ui| {
                // --- Settings View ---
                if matches!(self.mode, UiMode::Settings) {
                    let mut changed = false;
                    egui::Frame::new()
                        .fill(theme::BG_SURFACE)
                        .stroke(egui::Stroke::new(1.0_f32, theme::BORDER_HAIRLINE))
                        .corner_radius(egui::CornerRadius::same(10))
                        .inner_margin(16.0)
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                egui::RichText::new("Settings")
                                    .size(14.0)
                                    .color(theme::TEXT_PRIMARY),
                            );
                            ui.add_space(10.0);

                            if ui
                                .checkbox(
                                    &mut self.settings.auto_poll,
                                    "Auto-refresh usage every 5 minutes",
                                )
                                .changed()
                            {
                                changed = true;
                            }
                            ui.add_space(6.0);
                            if ui
                                .checkbox(
                                    &mut self.settings.auto_reset,
                                    "Auto-consume expiring reset credits (within 10m)",
                                )
                                .changed()
                            {
                                changed = true;
                            }
                            ui.add_space(6.0);
                            if ui
                                .checkbox(
                                    &mut self.settings.tray_enabled,
                                    "Show system tray icon",
                                )
                                .changed()
                            {
                                changed = true;
                                #[cfg(windows)]
                                {
                                    if self.settings.tray_enabled && self.tray.is_none() {
                                        let (tx, rx) = mpsc::channel();
                                        self.tray = win32::TrayController::start(tx);
                                        self.tray_rx = Some(rx);
                                        self.update_tray_tooltip();
                                    } else if !self.settings.tray_enabled {
                                        self.tray = None;
                                        self.tray_rx = None;
                                    }
                                }
                            }
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("Low-quota alert:")
                                        .size(12.0)
                                        .color(theme::TEXT_SECONDARY),
                                );
                                for (val, lbl) in
                                    [(0u8, "Off"), (10, "10%"), (20, "20%"), (30, "30%")]
                                {
                                    if ui
                                        .add(theme::ghost_button(
                                            lbl,
                                            self.settings.low_alert_pct == val,
                                        ))
                                        .clicked()
                                    {
                                        self.settings.low_alert_pct = val;
                                        changed = true;
                                    }
                                }
                            });
                        });
                    if changed {
                        self.settings.save(&self.paths.settings_file);
                    }
                    return;
                }

                // --- Add Account View ---
                if let UiMode::AddAccount {
                    mut name_input,
                    mut label_input,
                    mut note_input,
                    mut browser_login_active,
                } = std::mem::replace(&mut self.mode, UiMode::Normal)
                {
                    let mut stay_in_add = true;
                    let mut start_browser = false;
                    let mut save_live = false;

                    egui::Frame::new()
                        .fill(theme::BG_SURFACE)
                        .stroke(egui::Stroke::new(1.0_f32, theme::BORDER_HAIRLINE))
                        .corner_radius(egui::CornerRadius::same(10))
                        .inner_margin(16.0)
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            egui::Sides::new().show(
                                ui,
                                |ui| {
                                    ui.label(
                                        egui::RichText::new("Add account")
                                            .size(14.0)
                                            .color(theme::TEXT_PRIMARY),
                                    );
                                },
                                |ui| {
                                    if ui.add(theme::ghost_button("Back", false)).clicked() {
                                        if let Some(c) = self.login_cancel.take() {
                                            c.store(true, Ordering::Relaxed);
                                        }
                                        stay_in_add = false;
                                    }
                                },
                            );
                            ui.add_space(10.0);

                            egui::Grid::new("add_account_grid")
                                .num_columns(2)
                                .spacing([12.0, 8.0])
                                .show(ui, |ui| {
                                    ui.label(
                                        egui::RichText::new("Profile ID")
                                            .size(12.0)
                                            .color(theme::TEXT_SECONDARY),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(&mut name_input)
                                            .hint_text("auto from email")
                                            .margin(egui::Margin::symmetric(10, 6))
                                            .desired_width(230.0),
                                    );
                                    ui.end_row();

                                    ui.label(
                                        egui::RichText::new("Label")
                                            .size(12.0)
                                            .color(theme::TEXT_SECONDARY),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(&mut label_input)
                                            .hint_text("Optional display name")
                                            .margin(egui::Margin::symmetric(10, 6))
                                            .desired_width(230.0),
                                    );
                                    ui.end_row();

                                    ui.label(
                                        egui::RichText::new("Note")
                                            .size(12.0)
                                            .color(theme::TEXT_SECONDARY),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(&mut note_input)
                                            .hint_text("Optional note (e.g. work, team)")
                                            .margin(egui::Margin::symmetric(10, 6))
                                            .desired_width(230.0),
                                    );
                                    ui.end_row();
                                });

                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                if ui
                                    .add_enabled(
                                        !browser_login_active && !is_pending,
                                        theme::primary_button(if browser_login_active {
                                            "Waiting for browser…"
                                        } else {
                                            "Sign in via Browser"
                                        }),
                                    )
                                    .clicked()
                                {
                                    browser_login_active = true;
                                    start_browser = true;
                                }
                                if self.live_info.has_credentials
                                    && ui
                                        .add_enabled(
                                            !browser_login_active && !is_pending,
                                            theme::secondary_button("Save current login"),
                                        )
                                        .clicked()
                                {
                                    save_live = true;
                                }
                            });
                            ui.add_space(6.0);
                            let hint = if browser_login_active {
                                "Finish sign-in in your browser. Your active Codex window stays open."
                            } else if let Some(email) = &self.live_info.email {
                                email.as_str()
                            } else {
                                "Browser sign-in runs isolated without closing Codex."
                            };
                            ui.label(
                                egui::RichText::new(hint)
                                    .size(11.5)
                                    .color(theme::TEXT_MUTED),
                            );
                        });

                    if start_browser {
                        #[cfg(windows)]
                        self.start_isolated_browser_login();
                    }
                    if save_live {
                        #[cfg(windows)]
                        self.save_current_login(&name_input, &label_input, &note_input);
                        stay_in_add = false;
                    }
                    if stay_in_add {
                        self.mode = UiMode::AddAccount {
                            name_input,
                            label_input,
                            note_input,
                            browser_login_active,
                        };
                    }
                    return;
                }

                // --- Empty State ---
                if self.profiles.is_empty() {
                    ui.vertical_centered(|ui| {
                        ui.add_space(56.0);
                        theme::paint_empty_glyph(ui);
                        ui.add_space(16.0);
                        ui.label(
                            egui::RichText::new("No saved accounts")
                                .size(15.0)
                                .color(theme::TEXT_PRIMARY),
                        );
                        ui.add_space(4.0);
                        if self.live_info.has_credentials {
                            let who = self
                                .live_info
                                .email
                                .as_deref()
                                .unwrap_or("Current Codex login");
                            ui.label(
                                egui::RichText::new(format!("Live login: {who}"))
                                    .size(12.5)
                                    .color(theme::ACCENT),
                            );
                            ui.add_space(16.0);
                            if ui
                                .add_enabled(
                                    !is_pending,
                                    theme::primary_button("Save current account"),
                                )
                                .clicked()
                            {
                                #[cfg(windows)]
                                self.save_current_login("", "", "");
                            }
                            ui.add_space(8.0);
                            if ui
                                .add_enabled(
                                    !is_pending,
                                    theme::secondary_button("Sign in via Browser"),
                                )
                                .clicked()
                            {
                                self.mode = UiMode::AddAccount {
                                    name_input: String::new(),
                                    label_input: String::new(),
                                    note_input: String::new(),
                                    browser_login_active: true,
                                };
                                #[cfg(windows)]
                                self.start_isolated_browser_login();
                            }
                        } else {
                            ui.label(
                                egui::RichText::new("Sign in with a Codex account to get started")
                                    .size(12.5)
                                    .color(theme::TEXT_MUTED),
                            );
                            ui.add_space(16.0);
                            if ui
                                .add_enabled(!is_pending, theme::primary_button("Add account"))
                                .clicked()
                            {
                                self.mode = UiMode::AddAccount {
                                    name_input: String::new(),
                                    label_input: String::new(),
                                    note_input: String::new(),
                                    browser_login_active: false,
                                };
                            }
                        }
                    });
                    return;
                }

                // --- Profile List ---
                let manage_mode = matches!(self.mode, UiMode::Manage);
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

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (idx, profile) in self.profiles.iter().enumerate() {
                            let is_active =
                                self.active_profile.as_deref() == Some(profile.name.as_str());
                            let is_confirming = self.confirm_delete.as_deref()
                                == Some(profile.name.as_str());
                            let (fill, stroke) = if is_active {
                                (
                                    theme::BG_ACTIVE,
                                    egui::Stroke::new(1.0_f32, theme::BORDER_ACTIVE),
                                )
                            } else {
                                (
                                    theme::BG_SURFACE,
                                    egui::Stroke::new(1.0_f32, theme::BORDER_HAIRLINE),
                                )
                            };

                            egui::Frame::new()
                                .fill(fill)
                                .stroke(stroke)
                                .corner_radius(egui::CornerRadius::same(10))
                                .inner_margin(egui::Margin::symmetric(14, 11))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.spacing_mut().item_spacing.y = 5.0;

                                    // Row 1: Label / Plan / Active + Right action buttons
                                    egui::Sides::new().show(
                                        ui,
                                        |ui| {
                                            let is_renaming = self
                                                .renaming
                                                .as_ref()
                                                .map(|(n, _)| n == &profile.name)
                                                .unwrap_or(false);
                                            if is_renaming {
                                                if let Some((_, ref mut buf)) = self.renaming {
                                                    let resp = ui.add(
                                                        egui::TextEdit::singleline(buf)
                                                            .margin(egui::Margin::symmetric(8, 3))
                                                            .desired_width(160.0),
                                                    );
                                                    resp.request_focus();
                                                    if ui.input(|i| i.key_pressed(egui::Key::Enter))
                                                    {
                                                        save_rename = Some((
                                                            profile.name.clone(),
                                                            sanitize_label(buf),
                                                        ));
                                                    } else if ui
                                                        .input(|i| i.key_pressed(egui::Key::Escape))
                                                    {
                                                        cancel_rename = true;
                                                    }
                                                }
                                            } else {
                                                ui.horizontal(|ui| {
                                                    ui.spacing_mut().item_spacing.x = 6.0;
                                                    ui.label(
                                                        egui::RichText::new(&profile.label)
                                                            .size(13.5)
                                                            .color(theme::TEXT_PRIMARY),
                                                    );
                                                    let plan_text = self
                                                        .sub_map
                                                        .get(&profile.name)
                                                        .map(|s| s.plan_type.as_str())
                                                        .or(profile.info.plan.as_deref());
                                                    if let Some(plan) = plan_text {
                                                        egui::Frame::new()
                                                            .fill(theme::BG_BADGE)
                                                            .corner_radius(
                                                                egui::CornerRadius::same(4),
                                                            )
                                                            .inner_margin(egui::Margin::symmetric(
                                                                6, 1,
                                                            ))
                                                            .show(ui, |ui| {
                                                                ui.label(
                                                                    egui::RichText::new(plan)
                                                                        .size(10.5)
                                                                        .color(
                                                                            theme::TEXT_SECONDARY,
                                                                        ),
                                                                );
                                                            });
                                                    }
                                                    if is_active {
                                                        theme::paint_status_dot(ui, theme::ACCENT);
                                                        ui.label(
                                                            egui::RichText::new("Active")
                                                                .size(11.0)
                                                                .color(theme::ACCENT),
                                                        );
                                                    }
                                                });
                                            }
                                        },
                                        |ui| {
                                            ui.horizontal(|ui| {
                                                ui.spacing_mut().item_spacing.x = 4.0;
                                                if manage_mode {
                                                    if is_confirming {
                                                        if ui
                                                            .add(theme::ghost_button(
                                                                "Cancel", false,
                                                            ))
                                                            .clicked()
                                                        {
                                                            cancel_confirm_delete = true;
                                                        }
                                                        if ui
                                                            .add(theme::danger_button("Confirm"))
                                                            .clicked()
                                                        {
                                                            delete_target =
                                                                Some(profile.name.clone());
                                                        }
                                                    } else {
                                                        if ui
                                                            .add_enabled(
                                                                idx > 0,
                                                                theme::ghost_button("↑", false),
                                                            )
                                                            .clicked()
                                                        {
                                                            move_action =
                                                                Some((profile.name.clone(), -1));
                                                        }
                                                        if ui
                                                            .add_enabled(
                                                                idx + 1 < profile_count,
                                                                theme::ghost_button("↓", false),
                                                            )
                                                            .clicked()
                                                        {
                                                            move_action =
                                                                Some((profile.name.clone(), 1));
                                                        }
                                                        if ui
                                                            .add(theme::ghost_button("Note", false))
                                                            .clicked()
                                                        {
                                                            start_note = Some((
                                                                profile.name.clone(),
                                                                profile.note.clone(),
                                                            ));
                                                        }
                                                        if ui
                                                            .add(theme::ghost_button(
                                                                "Rename", false,
                                                            ))
                                                            .clicked()
                                                        {
                                                            start_rename = Some((
                                                                profile.name.clone(),
                                                                profile.label.clone(),
                                                            ));
                                                        }
                                                        if ui
                                                            .add(theme::danger_button("Delete"))
                                                            .clicked()
                                                        {
                                                            start_confirm_delete =
                                                                Some(profile.name.clone());
                                                        }
                                                    }
                                                } else if !is_active {
                                                    if ui
                                                        .add_enabled(
                                                            !is_pending,
                                                            theme::secondary_button("Switch"),
                                                        )
                                                        .clicked()
                                                    {
                                                        switch_target = Some(profile.name.clone());
                                                    }
                                                }
                                            });
                                        },
                                    );

                                    // Row 2: Email + Subscription date + Credits/Resets
                                    ui.horizontal_wrapped(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        let email_str = profile
                                            .info
                                            .email
                                            .as_deref()
                                            .unwrap_or(&profile.name);
                                        ui.label(
                                            egui::RichText::new(email_str)
                                                .size(11.5)
                                                .color(theme::TEXT_MUTED),
                                        );
                                        if let Some(sub) = self.sub_map.get(&profile.name) {
                                            if let Some((badge, warn)) = sub.summary_badge() {
                                                ui.label(
                                                    egui::RichText::new("·")
                                                        .size(11.5)
                                                        .color(theme::TEXT_MUTED),
                                                );
                                                ui.label(
                                                    egui::RichText::new(badge)
                                                        .size(11.5)
                                                        .color(if warn {
                                                            theme::DANGER
                                                        } else {
                                                            theme::TEXT_SECONDARY
                                                        }),
                                                );
                                            }
                                        }
                                        if let Some(u) = self.usage_map.get(&profile.name) {
                                            if let Some(rc) = u.reset_credits_available {
                                                if rc > 0 {
                                                    ui.label(
                                                        egui::RichText::new("·")
                                                            .size(11.5)
                                                            .color(theme::TEXT_MUTED),
                                                    );
                                                    let noun =
                                                        if rc == 1 { "reset" } else { "resets" };
                                                    ui.label(
                                                        egui::RichText::new(format!("{rc} {noun}"))
                                                            .size(11.5)
                                                            .color(theme::ACCENT),
                                                    );
                                                }
                                            }
                                            if let Some(bal) = &u.credit_balance {
                                                ui.label(
                                                    egui::RichText::new("·")
                                                        .size(11.5)
                                                        .color(theme::TEXT_MUTED),
                                                );
                                                ui.label(
                                                    egui::RichText::new(bal)
                                                        .size(11.5)
                                                        .color(theme::TEXT_SECONDARY),
                                                );
                                            }
                                        }
                                    });

                                    // Optional Note / Inline Note Editor
                                    let is_editing_note = self
                                        .editing_note
                                        .as_ref()
                                        .map(|(n, _)| n == &profile.name)
                                        .unwrap_or(false);
                                    if is_editing_note {
                                        if let Some((_, ref mut buf)) = self.editing_note {
                                            let resp = ui.add(
                                                egui::TextEdit::singleline(buf)
                                                    .hint_text("Add note (Enter to save)")
                                                    .margin(egui::Margin::symmetric(8, 3))
                                                    .desired_width(ui.available_width() - 8.0),
                                            );
                                            resp.request_focus();
                                            if ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                                save_note = Some((
                                                    profile.name.clone(),
                                                    sanitize_label(buf),
                                                ));
                                            } else if ui.input(|i| i.key_pressed(egui::Key::Escape))
                                            {
                                                cancel_note = true;
                                            }
                                        }
                                    } else if !profile.note.is_empty() {
                                        ui.label(
                                            egui::RichText::new(&profile.note)
                                                .size(11.5)
                                                .color(theme::TEXT_SECONDARY),
                                        );
                                    }

                                    // Row 3: Real 5h & 7d usage bars
                                    if let Some(u) = self.usage_map.get(&profile.name) {
                                        if let Some(err) = &u.error {
                                            ui.label(
                                                egui::RichText::new(format!("Usage error: {err}"))
                                                    .size(11.0)
                                                    .color(theme::TEXT_MUTED),
                                            );
                                        } else {
                                            ui.add_space(2.0);
                                            if let Some(h5) = u.five_hour_remaining_pct {
                                                let r = u
                                                    .five_hour_resets_at
                                                    .map(|t| format_reset_countdown(now, t))
                                                    .unwrap_or_default();
                                                theme::paint_usage_row(ui, "5h", h5, &r);
                                            }
                                            if let Some(w7) = u.weekly_remaining_pct {
                                                let r = u
                                                    .weekly_resets_at
                                                    .map(|t| format_reset_countdown(now, t))
                                                    .unwrap_or_default();
                                                theme::paint_usage_row(ui, "7d", w7, &r);
                                            }
                                        }
                                    } else if self.refreshing {
                                        ui.label(
                                            egui::RichText::new("Fetching usage…")
                                                .size(11.0)
                                                .color(theme::TEXT_MUTED),
                                        );
                                    }
                                });
                            ui.add_space(4.0);
                        }
                    });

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
                    let _ = save_kv_map(&self.paths.labels_file, &self.labels);
                    self.renaming = None;
                    self.reload_profiles();
                    self.set_status("Label updated", false);
                } else if cancel_rename {
                    self.renaming = None;
                }
                if let Some((name, new_note)) = save_note {
                    if new_note.is_empty() {
                        self.notes.remove(&name);
                    } else {
                        self.notes.insert(name.clone(), new_note);
                    }
                    let _ = save_kv_map(&self.paths.notes_file, &self.notes);
                    self.editing_note = None;
                    self.reload_profiles();
                    self.set_status("Note updated", false);
                } else if cancel_note {
                    self.editing_note = None;
                }

                #[cfg(windows)]
                if let Some(target) = switch_target {
                    self.begin_switch(target);
                }
                #[cfg(windows)]
                if let Some(target) = delete_target {
                    self.delete_profile(&target);
                }
            });
    }
}

fn main() -> eframe::Result<()> {
    #[cfg(windows)]
    let _instance_guard = match win32::acquire_single_instance(
        "Local\\codex-switch-single-instance",
        APP_TITLE,
    ) {
        Some(g) => g,
        None => return Ok(()),
    };

    let paths = match AppPaths::resolve() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("codex-switch startup error: {e}");
            return Ok(());
        }
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([450.0, 560.0])
        .with_min_inner_size([380.0, 360.0])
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
            theme::install_native_font(&cc.egui_ctx);
            theme::apply_visuals(&cc.egui_ctx);
            Ok(Box::new(CodexSwitchApp::new(paths)))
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
