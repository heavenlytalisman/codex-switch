#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{compiler_fence, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const APP_TITLE: &str = "codex-switch";
const CRED_PREFIX: &str = "codex-switch:";
const CHUNK_MAGIC: &[u8; 4] = b"CSW1";
const CHUNK_HEADER_LEN: usize = 8;
const CHUNK_DATA_LIMIT: usize = 2400; // safely below CRED_MAX_CREDENTIAL_BLOB_SIZE (2560)
const MAX_CHUNKS: u16 = 64;
const SESSION_ITEMS: [&str; 3] = ["sessions", "archived_sessions", "session_index.jsonl"];
const ICON_ICO: &[u8] = include_bytes!("../assets/icon.ico");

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
// Win32 FFI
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
    pub const SW_RESTORE: i32 = 9;
    pub const SW_SHOWNORMAL: i32 = 1;
    pub const SWP_NOZORDER: u32 = 0x0004;
    pub const SWP_NOACTIVATE: u32 = 0x0010;
    pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    pub const INVALID_FILE_ATTRIBUTES: u32 = u32::MAX;
    pub const INVALID_HANDLE_VALUE: isize = -1;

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

    type EnumWindowsProc = unsafe extern "system" fn(hwnd: isize, lparam: isize) -> i32;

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
    }

    pub fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn from_wide_ptr(p: *const u16) -> Option<String> {
        if p.is_null() {
            return None;
        }
        let mut len = 0usize;
        // SAFETY: `p` is a non-null NUL-terminated UTF-16 string from Win32.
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

    pub struct SingleInstanceGuard(isize);

    impl Drop for SingleInstanceGuard {
        fn drop(&mut self) {
            if self.0 != 0 {
                // SAFETY: `self.0` is a valid mutex handle created by `CreateMutexW`.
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
        // SAFETY: `wide_mutex` is a valid NUL-terminated UTF-16 string.
        let handle = unsafe { CreateMutexW(ptr::null(), 0, wide_mutex.as_ptr()) };
        if handle == 0 {
            return Some(SingleInstanceGuard(0));
        }
        // SAFETY: Immediately called after `CreateMutexW`.
        let err = unsafe { GetLastError() };
        if err == ERROR_ALREADY_EXISTS {
            let wide_title = to_wide(window_title);
            // SAFETY: Valid NUL-terminated UTF-16 string.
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
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 string.
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }

    pub fn cred_read_raw(target: &str) -> Result<Option<ZeroizingBuf>, String> {
        let wide = to_wide(target);
        let mut pcred: *mut CREDENTIALW = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated; `pcred` is valid out-pointer.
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
        // SAFETY: `pcred` is non-null and owned until `CredFree`.
        let result = unsafe {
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
        };
        result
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
        // SAFETY: All pointers in `cred` remain valid for the duration of `CredWriteW`.
        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("CredWriteW failed (code {err})"));
        }
        Ok(())
    }

    pub fn cred_delete_raw(target: &str) -> Result<bool, String> {
        let wide = to_wide(target);
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 string.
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
        // SAFETY: `wide` is NUL-terminated; out-pointers are valid.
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
        // SAFETY: `pcreds` points to `count` credential pointers owned until `CredFree`.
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
        // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is read-only.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle == 0 {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: `buf` has length `len`.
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
        // SAFETY: Standard Toolhelp32 snapshot.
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
        // SAFETY: `entry.dw_size` is initialized to `size_of::<PROCESSENTRY32W>()`.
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
                pids.push(pid);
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
        // SAFETY: `state` lives for the full duration of `EnumWindows`.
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
            // SAFETY: `hwnd` was returned by `EnumWindows`.
            unsafe {
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
        saved
    }

    pub fn force_kill_codex_processes(pids: &[u32]) {
        for &pid in pids {
            // SAFETY: `OpenProcess` + `TerminateProcess` on matched Codex PIDs only.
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
        // SAFETY: `hwnd` is a top-level window handle; `rect` has positive dimensions.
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
        // SAFETY: Both strings are valid NUL-terminated UTF-16.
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
        // ShellExecuteW returns > 32 on success.
        if res <= 32 {
            return Err(format!("ShellExecuteW failed (code {res}) for {target}"));
        }
        Ok(())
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
        // Legacy / raw unchunked blob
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
        return None; // continuation chunk
    }
    validate_profile_name(rest).ok()?;
    Some(rest)
}

#[cfg(windows)]
fn cred_save_profile(profile: &str, data: &[u8]) -> Result<(), String> {
    validate_profile_name(profile).map_err(str::to_string)?;
    let chunks = encode_cred_chunks(data)?;
    // Determine prior chunk count so we can clean up stale tail chunks.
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
    // Sweep any leftover continuation chunks matching `codex-switch:<profile>:*`.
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
// Path safety, validation, and flat metadata files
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
    let trimmed = cleaned.trim();
    trimmed.chars().take(80).collect()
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

#[derive(Clone, Debug)]
struct AppPaths {
    codex_home: PathBuf,
    local_app_data: PathBuf,
    profiles_dir: PathBuf,
    labels_file: PathBuf,
    active_file: PathBuf,
    last_used_file: PathBuf,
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
        let profiles_dir = data_dir.join("profiles");
        let labels_file = data_dir.join("labels.txt");
        let active_file = data_dir.join("active.txt");
        let last_used_file = data_dir.join("last_used.txt");
        Self {
            codex_home,
            local_app_data,
            profiles_dir,
            labels_file,
            active_file,
            last_used_file,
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

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    if is_symlink_or_reparse(src) {
        return Err(format!("Refusing to copy symlink: {}", src.display()));
    }
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        if is_symlink_or_reparse(&p) {
            continue;
        }
        let target = dst.join(entry.file_name());
        if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
            copy_dir_recursive(&p, &target)?;
        } else {
            fs::copy(&p, &target).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn move_entry(src: &Path, dst: &Path) -> Result<(), String> {
    if !src.exists() {
        return Ok(());
    }
    if is_symlink_or_reparse(src) {
        return Err(format!("Refusing to move symlink: {}", src.display()));
    }
    if dst.exists() {
        safe_remove_path(dst)?;
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    // Cross-volume fallback
    if src.is_dir() {
        copy_dir_recursive(src, dst)?;
        safe_remove_path(src)?;
    } else {
        fs::copy(src, dst).map_err(|e| e.to_string())?;
        fs::remove_file(src).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn stash_sessions_to_profile(codex_home: &Path, profile_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(profile_dir).map_err(|e| e.to_string())?;
    for item in SESSION_ITEMS {
        let src = codex_home.join(item);
        if src.exists() {
            let dst = profile_dir.join(item);
            move_entry(&src, &dst)?;
        }
    }
    Ok(())
}

fn restore_sessions_from_profile(profile_dir: &Path, codex_home: &Path) -> Result<(), String> {
    fs::create_dir_all(codex_home).map_err(|e| e.to_string())?;
    for item in SESSION_ITEMS {
        let dst = codex_home.join(item);
        if dst.exists() {
            safe_remove_path(&dst)?;
        }
        let src = profile_dir.join(item);
        if src.exists() {
            move_entry(&src, &dst)?;
        }
    }
    Ok(())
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
            out.push_str(k);
            out.push('\t');
            out.push_str(&sanitize_label(v));
            out.push('\n');
        }
    }
    fs::write(path, out).map_err(|e| e.to_string())
}

fn load_timestamps(path: &Path) -> BTreeMap<String, u64> {
    load_kv_map(path)
        .into_iter()
        .filter_map(|(k, v)| v.parse::<u64>().ok().map(|ts| (k, ts)))
        .collect()
}

fn save_timestamps(path: &Path, map: &BTreeMap<String, u64>) -> Result<(), String> {
    let str_map: BTreeMap<String, String> =
        map.iter().map(|(k, v)| (k.clone(), v.to_string())).collect();
    save_kv_map(path, &str_map)
}

fn load_active_profile(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if validate_profile_name(trimmed).is_ok() {
        Some(trimmed.to_string())
    } else {
        None
    }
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

fn format_relative_time(now: u64, then: u64) -> String {
    if then == 0 {
        return "never".to_string();
    }
    let diff = now.saturating_sub(then);
    if diff < 60 {
        "just now".to_string()
    } else if diff < 3600 {
        format!("{}m ago", diff / 60)
    } else if diff < 86_400 {
        format!("{}h ago", diff / 3600)
    } else {
        format!("{}d ago", diff / 86_400)
    }
}

// ---------------------------------------------------------------------------
// Flat JSON + JWT parser (zero external JSON/base64 crates)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AuthInfo {
    email: Option<String>,
    plan: Option<String>,
    auth_mode: Option<String>,
    has_credentials: bool,
}

fn extract_json_string(src: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let bytes = src.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = src[search_from..].find(&needle) {
        let mut i = search_from + rel + needle.len();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b':' {
            search_from = search_from + rel + needle.len();
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        if bytes[i] != b'"' {
            // null or non-string value
            search_from = i;
            continue;
        }
        i += 1;
        let mut out = String::new();
        let mut escaped = false;
        while i < bytes.len() {
            let b = bytes[i];
            if escaped {
                match b {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => out.push(b as char),
                }
                escaped = false;
                i += 1;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                i += 1;
                continue;
            }
            if b == b'"' {
                return Some(out);
            }
            // Copy UTF-8 character safely
            let ch = src[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
        return None;
    }
    None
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
    let auth_mode = extract_json_string(text, "auth_mode");
    let api_key = extract_json_string(text, "OPENAI_API_KEY").filter(|s| !s.is_empty());
    let id_token = extract_json_string(text, "id_token").filter(|s| !s.is_empty());
    let refresh_token = extract_json_string(text, "refresh_token").filter(|s| !s.is_empty());

    let mut email = None;
    let mut plan = None;

    if let Some(jwt) = &id_token {
        let mut parts = jwt.split('.');
        let _header = parts.next();
        if let Some(payload_b64) = parts.next() {
            if let Some(decoded) = decode_base64url(payload_b64) {
                let payload_buf = ZeroizingBuf::new(decoded);
                if let Ok(payload_str) = std::str::from_utf8(payload_buf.as_slice()) {
                    email = extract_json_string(payload_str, "email").filter(|s| !s.is_empty());
                    plan = extract_json_string(payload_str, "chatgpt_plan_type")
                        .map(|p| format_plan_name(&p))
                        .filter(|s| !s.is_empty());
                }
            }
        }
    }

    if plan.is_none() && api_key.is_some() {
        plan = Some("API Key".to_string());
    }

    let has_credentials = id_token.is_some() || refresh_token.is_some() || api_key.is_some();

    AuthInfo {
        email,
        plan,
        auth_mode,
        has_credentials,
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
    // Prefer 32x32 frame, else first available 32bpp DIB frame.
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
            rgba[d] = ico[s + 2]; // R
            rgba[d + 1] = ico[s + 1]; // G
            rgba[d + 2] = ico[s]; // B
            rgba[d + 3] = ico[s + 3]; // A
        }
    }
    Some(egui::IconData {
        rgba,
        width: w as u32,
        height: h as u32,
    })
}

// ---------------------------------------------------------------------------
// Codex desktop launch helper
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn resolve_codex_launch_target(paths: &AppPaths) -> Option<String> {
    // 1. Installed OpenAI.Codex MSIX package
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
    // 2. Fallback to Codex binary under %LOCALAPPDATA%\OpenAI\Codex\bin\*\codex.exe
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
// Application State & GUI
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct ProfileEntry {
    name: String,
    label: String,
    info: AuthInfo,
    last_used: u64,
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
    PreparingAdd {
        outgoing_profile: Option<String>,
        saved_rect: Option<win32::RECT>,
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
    AddAccount {
        name_input: String,
        label_input: String,
        awaiting_login: bool,
    },
}

struct CodexSwitchApp {
    paths: AppPaths,
    profiles: Vec<ProfileEntry>,
    active_profile: Option<String>,
    labels: BTreeMap<String, String>,
    timestamps: BTreeMap<String, u64>,
    live_info: AuthInfo,
    codex_running: bool,
    codex_desktop_running: bool,
    last_poll: Instant,
    mode: UiMode,
    renaming: Option<(String, String)>,
    confirm_delete: Option<String>,
    status_msg: Option<(String, bool)>, // (text, is_error)
    #[cfg(windows)]
    pending: Option<PendingAction>,
}

impl CodexSwitchApp {
    fn new(paths: AppPaths) -> Self {
        let _ = paths.ensure_dirs();
        let labels = load_kv_map(&paths.labels_file);
        let timestamps = load_timestamps(&paths.last_used_file);
        let active_profile = load_active_profile(&paths.active_file);

        let mut app = Self {
            paths,
            profiles: Vec::new(),
            active_profile,
            labels,
            timestamps,
            live_info: AuthInfo::default(),
            codex_running: false,
            codex_desktop_running: false,
            last_poll: Instant::now() - Duration::from_secs(10),
            mode: UiMode::Normal,
            renaming: None,
            confirm_delete: None,
            status_msg: None,
            #[cfg(windows)]
            pending: None,
        };
        // Crash/restart resilience: if an active profile is recorded and live auth exists,
        // refresh its DPAPI snapshot immediately.
        app.snapshot_live_to_active();
        app.reload_profiles();
        app.poll_processes();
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
                    if cred_save_profile(&active, buf.as_slice()).is_ok() {
                        let now = now_unix_secs();
                        self.timestamps.insert(active, now);
                        let _ = save_timestamps(&self.paths.last_used_file, &self.timestamps);
                    }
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

        let mut list = Vec::with_capacity(names.len());
        for name in names {
            #[cfg(windows)]
            let info = cred_load_profile(&name)
                .ok()
                .flatten()
                .map(|b| parse_auth_snapshot(b.as_slice()))
                .unwrap_or_default();
            #[cfg(not(windows))]
            let info = AuthInfo::default();

            let label = self
                .labels
                .get(&name)
                .cloned()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| name.clone());
            let last_used = self.timestamps.get(&name).copied().unwrap_or(0);
            list.push(ProfileEntry {
                name,
                label,
                info,
                last_used,
            });
        }
        // Sort: active first, then most recently used, then name
        let active = self.active_profile.clone();
        list.sort_by(|a, b| {
            let a_act = active.as_deref() == Some(a.name.as_str());
            let b_act = active.as_deref() == Some(b.name.as_str());
            b_act
                .cmp(&a_act)
                .then_with(|| b.last_used.cmp(&a.last_used))
                .then_with(|| a.name.cmp(&b.name))
        });
        self.profiles = list;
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
    fn begin_switch(&mut self, target: String) {
        if self.pending.is_some() {
            return;
        }
        if validate_profile_name(&target).is_err() {
            self.set_status("Invalid target profile name", true);
            return;
        }
        // Snapshot outgoing active profile before closing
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
            self.set_status("Closing Codex… (Cancel if prompted)", false);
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
        // Re-snapshot live auth after Codex exited cleanly (captures any last-second token refresh)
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

        // 1. Stash outgoing profile sessions
        if let Some(out_name) = &outgoing_profile {
            if out_name != &target {
                if let Ok(out_dir) = self.paths.profile_dir(out_name) {
                    if let Err(e) = stash_sessions_to_profile(&self.paths.codex_home, &out_dir) {
                        self.set_status(format!("Failed to stash sessions: {e}"), true);
                        return;
                    }
                }
            }
        }

        // 2. Restore target profile sessions
        if outgoing_profile.as_deref() != Some(target.as_str()) {
            if let Ok(target_dir) = self.paths.profile_dir(&target) {
                if let Err(e) = restore_sessions_from_profile(&target_dir, &self.paths.codex_home) {
                    self.set_status(format!("Failed to restore sessions: {e}"), true);
                    return;
                }
            }
        }

        // 3. Write target auth.json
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

        // 4. Relaunch Codex if it was running (or desktop app is installed)
        let launch_target = resolve_codex_launch_target(&self.paths);
        if was_running || launch_target.is_some() {
            if let Some(cmd) = launch_target {
                if let Err(e) = win32::shell_execute_open(&cmd) {
                    // Rollback live credential & sessions on launch failure
                    if let Some(out_buf) = &latest_outgoing {
                        let _ = fs::write(self.paths.auth_json(), out_buf.as_slice());
                    }
                    if let Some(out_name) = &outgoing_profile {
                        if out_name != &target {
                            if let (Ok(t_dir), Ok(o_dir)) = (
                                self.paths.profile_dir(&target),
                                self.paths.profile_dir(out_name),
                            ) {
                                let _ = stash_sessions_to_profile(&self.paths.codex_home, &t_dir);
                                let _ =
                                    restore_sessions_from_profile(&o_dir, &self.paths.codex_home);
                            }
                        }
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
        let now = now_unix_secs();
        self.timestamps.insert(target.clone(), now);
        let _ = save_timestamps(&self.paths.last_used_file, &self.timestamps);
        self.reload_profiles();
        let display = self
            .labels
            .get(&target)
            .cloned()
            .unwrap_or_else(|| target.clone());
        self.set_status(format!("Switched to {display}"), false);
    }

    #[cfg(windows)]
    fn begin_prepare_new_account(&mut self) {
        if self.pending.is_some() {
            return;
        }
        // Snapshot current active account first
        self.snapshot_live_to_active();
        let outgoing_profile = self.active_profile.clone();

        let running = win32::detect_codex_processes();
        if !running.pids.is_empty() {
            let saved_rect = win32::close_codex_windows(&running.pids);
            self.set_status("Closing Codex to sign in cleanly…", false);
            self.pending = Some(PendingAction::PreparingAdd {
                outgoing_profile,
                saved_rect,
                close_sent_at: Instant::now(),
            });
        } else {
            self.finish_prepare_new_account(outgoing_profile, None);
        }
    }

    #[cfg(windows)]
    fn finish_prepare_new_account(
        &mut self,
        outgoing_profile: Option<String>,
        saved_rect: Option<win32::RECT>,
    ) {
        self.snapshot_live_to_active();
        if let Some(out_name) = &outgoing_profile {
            if let Ok(out_dir) = self.paths.profile_dir(out_name) {
                let _ = stash_sessions_to_profile(&self.paths.codex_home, &out_dir);
            }
        }
        let auth_path = self.paths.auth_json();
        if is_symlink_or_reparse(&auth_path) {
            self.set_status("Refusing to delete auth.json symlink", true);
            return;
        }
        if auth_path.exists() {
            if let Err(e) = fs::remove_file(&auth_path) {
                self.set_status(format!("Failed to clear live auth.json: {e}"), true);
                return;
            }
        }
        self.active_profile = None;
        let _ = save_active_profile(&self.paths.active_file, None);

        if let Some(cmd) = resolve_codex_launch_target(&self.paths) {
            let _ = win32::shell_execute_open(&cmd);
            if let Some(rect) = saved_rect {
                self.pending = Some(PendingAction::RestoringWindow {
                    rect,
                    deadline: Instant::now() + Duration::from_secs(15),
                });
            }
        }

        self.mode = UiMode::AddAccount {
            name_input: String::new(),
            label_input: String::new(),
            awaiting_login: true,
        };
        self.reload_profiles();
        self.set_status("Sign in to Codex, then click Capture & Save", false);
    }

    #[cfg(windows)]
    fn save_current_login(&mut self, raw_name: &str, raw_label: &str) {
        let buf = match self.read_live_auth() {
            Ok(Some(b)) if !b.is_empty() => b,
            Ok(_) => {
                self.set_status("No live Codex auth.json found. Sign in first.", true);
                return;
            }
            Err(e) => {
                self.set_status(e, true);
                return;
            }
        };
        let info = parse_auth_snapshot(buf.as_slice());
        if !info.has_credentials {
            self.set_status("Live auth.json has no valid tokens yet.", true);
            return;
        }
        let name = if raw_name.trim().is_empty() {
            if let Some(email) = &info.email {
                slugify_profile_name(email.split('@').next().unwrap_or(email))
            } else {
                format!("account-{}", self.profiles.len() + 1)
            }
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
        let now = now_unix_secs();
        self.timestamps.insert(name.clone(), now);
        let _ = save_timestamps(&self.paths.last_used_file, &self.timestamps);
        self.active_profile = Some(name.clone());
        let _ = save_active_profile(&self.paths.active_file, Some(&name));
        self.mode = UiMode::Normal;
        self.reload_profiles();
        self.set_status(format!("Saved profile '{name}'"), false);
    }

    #[cfg(windows)]
    fn delete_profile(&mut self, name: &str) {
        if let Err(e) = cred_delete_profile(name) {
            self.set_status(format!("Failed to delete credential: {e}"), true);
            return;
        }
        if let Ok(dir) = self.paths.profile_dir(name) {
            if let Err(e) = safe_remove_path(&dir) {
                self.set_status(format!("Credential removed, but profile dir failed: {e}"), true);
                return;
            }
        }
        self.labels.remove(name);
        let _ = save_kv_map(&self.paths.labels_file, &self.labels);
        self.timestamps.remove(name);
        let _ = save_timestamps(&self.paths.last_used_file, &self.timestamps);
        if self.active_profile.as_deref() == Some(name) {
            self.active_profile = None;
            let _ = save_active_profile(&self.paths.active_file, None);
        }
        self.confirm_delete = None;
        self.reload_profiles();
        self.set_status(format!("Deleted profile '{name}'"), false);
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
            PendingAction::PreparingAdd {
                outgoing_profile,
                saved_rect,
                close_sent_at,
            } => {
                let running = win32::detect_codex_processes();
                if running.pids.is_empty() {
                    self.finish_prepare_new_account(outgoing_profile, saved_rect);
                } else {
                    if close_sent_at.elapsed() >= Duration::from_secs(1) {
                        win32::force_kill_codex_processes(&running.pids);
                        self.set_status("Force closing Codex…", false);
                    }
                    self.pending = Some(PendingAction::PreparingAdd {
                        outgoing_profile,
                        saved_rect,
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
    pub const BG_ACTIVE: Color32 = Color32::from_rgb(24, 27, 26);
    pub const BG_INPUT: Color32 = Color32::from_rgb(16, 16, 19);
    pub const BG_BADGE: Color32 = Color32::from_rgb(32, 32, 38);

    pub const BORDER_HAIRLINE: Color32 = Color32::from_rgb(36, 36, 42);
    pub const BORDER_HOVER: Color32 = Color32::from_rgb(56, 56, 66);
    pub const BORDER_ACTIVE: Color32 = Color32::from_rgb(34, 72, 58);

    pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(244, 244, 246);
    pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(161, 161, 170);
    pub const TEXT_MUTED: Color32 = Color32::from_rgb(113, 113, 122);

    pub const ACCENT: Color32 = Color32::from_rgb(16, 185, 129);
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
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        style.spacing.interact_size.y = 28.0;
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
        egui::Button::new(
            egui::RichText::new(label)
                .size(12.5)
                .color(BTN_PRIMARY_FG),
        )
        .fill(BTN_PRIMARY_BG)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(7))
    }

    pub fn secondary_button(label: &str) -> egui::Button<'_> {
        egui::Button::new(
            egui::RichText::new(label)
                .size(12.5)
                .color(TEXT_PRIMARY),
        )
        .fill(BG_SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER_HAIRLINE))
        .corner_radius(CornerRadius::same(7))
    }

    pub fn ghost_button(label: &str, selected: bool) -> egui::Button<'_> {
        let (fill, stroke, fg) = if selected {
            (BG_SURFACE_HOVER, Stroke::new(1.0_f32, BORDER_HOVER), TEXT_PRIMARY)
        } else {
            (Color32::TRANSPARENT, Stroke::NONE, TEXT_SECONDARY)
        };
        egui::Button::new(egui::RichText::new(label).size(12.5).color(fg))
            .fill(fill)
            .stroke(stroke)
            .corner_radius(CornerRadius::same(7))
    }

    pub fn danger_button(label: &str) -> egui::Button<'_> {
        egui::Button::new(egui::RichText::new(label).size(12.5).color(DANGER))
            .fill(DANGER_BG)
            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(76, 32, 36)))
            .corner_radius(CornerRadius::same(7))
    }

    pub fn paint_status_dot(ui: &mut egui::Ui, color: Color32) {
        let (rect, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
        ui.painter().circle_filled(rect.center(), 3.2_f32, color);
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
        // Top arrow ->
        p.line_segment([egui::pos2(left_x, top_y), egui::pos2(right_x, top_y)], s_accent);
        p.line_segment(
            [egui::pos2(right_x - 4.0, top_y - 3.5), egui::pos2(right_x, top_y)],
            s_accent,
        );
        p.line_segment(
            [egui::pos2(right_x - 4.0, top_y + 3.5), egui::pos2(right_x, top_y)],
            s_accent,
        );
        // Bottom arrow <-
        p.line_segment([egui::pos2(right_x, bot_y), egui::pos2(left_x, bot_y)], s_muted);
        p.line_segment(
            [egui::pos2(left_x + 4.0, bot_y - 3.5), egui::pos2(left_x, bot_y)],
            s_muted,
        );
        p.line_segment(
            [egui::pos2(left_x + 4.0, bot_y + 3.5), egui::pos2(left_x, bot_y)],
            s_muted,
        );
    }

    pub fn header_frame() -> egui::Frame {
        egui::Frame::new()
            .fill(BG_CANVAS)
            .inner_margin(Margin::symmetric(16, 12))
    }

    pub fn footer_frame() -> egui::Frame {
        egui::Frame::new()
            .fill(BG_CANVAS)
            .inner_margin(Margin::symmetric(16, 10))
    }
}

impl eframe::App for CodexSwitchApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        #[cfg(windows)]
        let is_pending = self.pending.is_some();
        #[cfg(not(windows))]
        let is_pending = false;

        if is_pending {
            #[cfg(windows)]
            self.tick_pending();
            ctx.request_repaint_after(Duration::from_millis(200));
        } else if self.last_poll.elapsed() >= Duration::from_secs(2) {
            self.poll_processes();
            if matches!(self.mode, UiMode::AddAccount { awaiting_login: true, .. }) {
                self.live_info = self
                    .read_live_auth()
                    .ok()
                    .flatten()
                    .map(|b| parse_auth_snapshot(b.as_slice()))
                    .unwrap_or_default();
            }
            ctx.request_repaint_after(Duration::from_secs(2));
        } else {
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
        let has_profiles = !self.profiles.is_empty();
        let manage_active = matches!(self.mode, UiMode::Manage);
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
                                    .size(15.0)
                                    .color(theme::TEXT_PRIMARY),
                            );
                            ui.add_space(4.0);
                            theme::paint_status_dot(ui, dot_color);
                            ui.label(
                                egui::RichText::new(proc_label)
                                    .size(12.0)
                                    .color(theme::TEXT_MUTED),
                            );
                        });
                    },
                    |ui| {
                        ui.horizontal(|ui| {
                            if !in_add && has_profiles {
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
                            if !in_add
                                && ui
                                    .add_enabled(!is_pending, theme::primary_button("+ Add"))
                                    .clicked()
                            {
                                clicked_add = true;
                            }
                        });
                    },
                );
            });

        if clicked_manage {
            self.renaming = None;
            self.confirm_delete = None;
            self.mode = if manage_active {
                UiMode::Normal
            } else {
                UiMode::Manage
            };
        } else if clicked_add {
            self.renaming = None;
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
                awaiting_login: false,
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
            let auth_state = if self.live_info.has_credentials {
                "auth ready"
            } else {
                "signed out"
            };
            (format!("{count} {noun} · {auth_state}"), theme::TEXT_MUTED)
        };
        #[cfg(windows)]
        let can_cancel_pending = matches!(
            self.pending,
            Some(PendingAction::Switching { .. } | PendingAction::PreparingAdd { .. })
        );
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
            self.set_status("Cancelled", false);
        }

        // Main content
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(theme::BG_CANVAS)
                    .inner_margin(egui::Margin::symmetric(16, 12)),
            )
            .show(ctx, |ui| {
                if let UiMode::AddAccount {
                    mut name_input,
                    mut label_input,
                    awaiting_login,
                } = std::mem::replace(&mut self.mode, UiMode::Normal)
                {
                    let mut stay_in_add = true;
                    egui::Frame::new()
                        .fill(theme::BG_SURFACE)
                        .stroke(egui::Stroke::new(1.0_f32, theme::BORDER_HAIRLINE))
                        .corner_radius(egui::CornerRadius::same(10))
                        .inner_margin(16.0)
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(if awaiting_login {
                                        "Capture new account"
                                    } else {
                                        "Add account"
                                    })
                                    .size(14.0)
                                    .color(theme::TEXT_PRIMARY),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.add(theme::ghost_button("Back", false)).clicked() {
                                            stay_in_add = false;
                                        }
                                    },
                                );
                            });
                            ui.add_space(10.0);

                            if !awaiting_login {
                                if self.live_info.has_credentials {
                                    let who = self
                                        .live_info
                                        .email
                                        .as_deref()
                                        .unwrap_or("Current Codex login");
                                    ui.horizontal(|ui| {
                                        theme::paint_status_dot(ui, theme::ACCENT);
                                        ui.label(
                                            egui::RichText::new(format!("Live session: {who}"))
                                                .size(12.0)
                                                .color(theme::TEXT_SECONDARY),
                                        );
                                    });
                                    ui.add_space(10.0);
                                }
                                if ui
                                    .add_enabled(
                                        !is_pending,
                                        theme::secondary_button("Sign in to another account"),
                                    )
                                    .clicked()
                                {
                                    #[cfg(windows)]
                                    self.begin_prepare_new_account();
                                    stay_in_add = false;
                                }
                                ui.add_space(12.0);
                                let rect = ui.available_rect_before_wrap();
                                ui.painter().line_segment(
                                    [
                                        egui::pos2(rect.left(), rect.top()),
                                        egui::pos2(rect.right(), rect.top()),
                                    ],
                                    egui::Stroke::new(1.0_f32, theme::BORDER_HAIRLINE),
                                );
                                ui.add_space(10.0);
                                ui.label(
                                    egui::RichText::new("Save current login")
                                        .size(12.0)
                                        .color(theme::TEXT_MUTED),
                                );
                            } else {
                                let (dot, status_line) = if let Some(email) = &self.live_info.email
                                {
                                    (theme::ACCENT, format!("Signed in as {email}"))
                                } else if self.live_info.has_credentials {
                                    (theme::ACCENT, "New credentials detected".to_string())
                                } else {
                                    (
                                        theme::TEXT_MUTED,
                                        "Finish signing in to Codex, then save below".to_string(),
                                    )
                                };
                                ui.horizontal(|ui| {
                                    theme::paint_status_dot(ui, dot);
                                    ui.label(
                                        egui::RichText::new(status_line)
                                            .size(12.0)
                                            .color(theme::TEXT_SECONDARY),
                                    );
                                });
                            }

                            ui.add_space(8.0);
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
                                            .desired_width(220.0),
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
                                            .desired_width(220.0),
                                    );
                                    ui.end_row();
                                });

                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                if ui
                                    .add_enabled(
                                        self.live_info.has_credentials && !is_pending,
                                        theme::primary_button("Capture & Save"),
                                    )
                                    .clicked()
                                {
                                    #[cfg(windows)]
                                    self.save_current_login(&name_input, &label_input);
                                    stay_in_add = false;
                                }
                            });
                        });

                    if stay_in_add {
                        self.mode = UiMode::AddAccount {
                            name_input,
                            label_input,
                            awaiting_login,
                        };
                    }
                    return;
                }

                let manage_mode = matches!(self.mode, UiMode::Manage);
                let now = now_unix_secs();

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
                                egui::RichText::new(format!("Detected live login: {who}"))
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
                                self.save_current_login("", "");
                            }
                            ui.add_space(8.0);
                            if ui
                                .add_enabled(
                                    !is_pending,
                                    theme::secondary_button("Sign in to another account"),
                                )
                                .clicked()
                            {
                                #[cfg(windows)]
                                self.begin_prepare_new_account();
                            }
                        } else {
                            ui.label(
                                egui::RichText::new(
                                    "Sign in to Codex or add an account to get started",
                                )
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
                                    awaiting_login: false,
                                };
                            }
                        }
                    });
                    return;
                }

                let mut switch_target: Option<String> = None;
                let mut delete_target: Option<String> = None;
                let mut save_rename: Option<(String, String)> = None;
                let mut cancel_rename = false;
                let mut start_rename: Option<(String, String)> = None;
                let mut start_confirm_delete: Option<String> = None;
                let mut cancel_confirm_delete = false;

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for profile in &self.profiles {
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
                                .inner_margin(egui::Margin::symmetric(14, 12))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    egui::Sides::new().show(
                                        ui,
                                        |ui| {
                                            ui.vertical(|ui| {
                                                ui.spacing_mut().item_spacing.y = 4.0;
                                                let is_renaming = self
                                                    .renaming
                                                    .as_ref()
                                                    .map(|(n, _)| n == &profile.name)
                                                    .unwrap_or(false);

                                                if is_renaming {
                                                    if let Some((_, ref mut buf)) = self.renaming {
                                                        let resp = ui.add(
                                                            egui::TextEdit::singleline(buf)
                                                                .margin(egui::Margin::symmetric(
                                                                    8, 4,
                                                                ))
                                                                .desired_width(170.0),
                                                        );
                                                        resp.request_focus();
                                                        if ui.input(|i| {
                                                            i.key_pressed(egui::Key::Enter)
                                                        }) {
                                                            save_rename = Some((
                                                                profile.name.clone(),
                                                                sanitize_label(buf),
                                                            ));
                                                        } else if ui.input(|i| {
                                                            i.key_pressed(egui::Key::Escape)
                                                        }) {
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
                                                        if let Some(plan) = &profile.info.plan {
                                                            egui::Frame::new()
                                                                .fill(theme::BG_BADGE)
                                                                .corner_radius(
                                                                    egui::CornerRadius::same(4),
                                                                )
                                                                .inner_margin(
                                                                    egui::Margin::symmetric(6, 2),
                                                                )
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
                                                            theme::paint_status_dot(
                                                                ui,
                                                                theme::ACCENT,
                                                            );
                                                            ui.label(
                                                                egui::RichText::new("Active")
                                                                    .size(11.5)
                                                                    .color(theme::ACCENT),
                                                            );
                                                        }
                                                    });
                                                }

                                                let email_str = profile
                                                    .info
                                                    .email
                                                    .as_deref()
                                                    .unwrap_or(&profile.name);
                                                let rel =
                                                    format_relative_time(now, profile.last_used);
                                                ui.label(
                                                    egui::RichText::new(format!(
                                                        "{email_str} · {rel}"
                                                    ))
                                                    .size(12.0)
                                                    .color(theme::TEXT_MUTED),
                                                );
                                            });
                                        },
                                        |ui| {
                                            ui.horizontal(|ui| {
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
                                });
                            ui.add_space(4.0);
                        }
                    });

                if let Some((name, label)) = start_rename {
                    self.renaming = Some((name, label));
                    self.confirm_delete = None;
                }
                if let Some(name) = start_confirm_delete {
                    self.confirm_delete = Some(name);
                    self.renaming = None;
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
        .with_inner_size([420.0, 500.0])
        .with_min_inner_size([360.0, 340.0])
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
    fn parse_auth_snapshot_jwt_email_and_plan() {
        let header = b64url_encode(br#"{"alg":"RS256"}"#);
        let payload = b64url_encode(
            br#"{"email":"user@example.com","https://api.openai.com/auth":{"chatgpt_plan_type":"pro"}}"#,
        );
        let jwt = format!("{header}.{payload}.sig");
        let auth_json = format!(
            r#"{{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{{"id_token":"{jwt}","refresh_token":"rt_dummy"}}}}"#
        );
        let info = parse_auth_snapshot(auth_json.as_bytes());
        assert_eq!(info.email.as_deref(), Some("user@example.com"));
        assert_eq!(info.plan.as_deref(), Some("Pro"));
        assert_eq!(info.auth_mode.as_deref(), Some("chatgpt"));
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
    fn relative_time_formatting() {
        assert_eq!(format_relative_time(1000, 0), "never");
        assert_eq!(format_relative_time(1000, 995), "just now");
        assert_eq!(format_relative_time(1000, 700), "5m ago");
        assert_eq!(format_relative_time(10_000, 2_800), "2h ago");
        assert_eq!(format_relative_time(300_000, 40_000), "3d ago");
    }

    #[test]
    fn chunked_credential_roundtrip_large_blob() {
        let payload = vec![b'x'; 5200]; // larger than 2560-byte CRED_MAX_CREDENTIAL_BLOB_SIZE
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
        assert_eq!(
            parse_profile_from_target("codex-switch:work"),
            Some("work")
        );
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
    fn session_stash_and_restore_isolates_profiles() {
        let base = env::temp_dir().join(format!(
            "codex-switch-test-{}",
            now_unix_secs()
        ));
        let codex_home = base.join("codex");
        let prof_a = base.join("prof_a");
        let prof_b = base.join("prof_b");

        fs::create_dir_all(codex_home.join("sessions")).unwrap();
        fs::write(codex_home.join("sessions").join("a.jsonl"), "session-a").unwrap();
        fs::write(codex_home.join("session_index.jsonl"), "idx-a").unwrap();

        stash_sessions_to_profile(&codex_home, &prof_a).unwrap();
        assert!(!codex_home.join("sessions").exists());
        assert_eq!(
            fs::read_to_string(prof_a.join("sessions").join("a.jsonl")).unwrap(),
            "session-a"
        );

        // Restore empty prof_b leaves codex_home clean
        restore_sessions_from_profile(&prof_b, &codex_home).unwrap();
        assert!(!codex_home.join("sessions").exists());

        // Restore prof_a brings session-a back
        restore_sessions_from_profile(&prof_a, &codex_home).unwrap();
        assert_eq!(
            fs::read_to_string(codex_home.join("sessions").join("a.jsonl")).unwrap(),
            "session-a"
        );

        let _ = safe_remove_path(&base);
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
