use std::ffi::{c_void, CString};

#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, BOOL, HANDLE, HWND, INVALID_HANDLE_VALUE, LPARAM};
#[cfg(windows)]
use windows_sys::Win32::System::Diagnostics::Debug::{
    CheckRemoteDebuggerPresent, GetThreadContext, IsDebuggerPresent, CONTEXT,
};
#[cfg(windows)]
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
#[cfg(windows)]
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
#[cfg(windows)]
use windows_sys::Win32::System::Performance::QueryPerformanceCounter;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread};
#[cfg(windows)]
use windows_sys::Win32::UI::WindowsAndMessaging::{EnumWindows, GetWindowTextW};

pub const fn fnv1a64_lower(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    let mut i = 0;
    while i < bytes.len() {
        let mut b = bytes[i];
        if b >= b'A' && b <= b'Z' {
            b += 32;
        }
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
        i += 1;
    }
    hash
}

pub const fn obf_byte(b: u8, idx: usize, key: u8) -> u8 {
    b ^ key.wrapping_add((idx as u8).wrapping_mul(0x53))
}

pub fn deobf_bytes(enc: &[u8], key: u8) -> Vec<u8> {
    enc.iter()
        .enumerate()
        .map(|(i, &b)| obf_byte(b, i, key))
        .collect()
}

#[macro_export]
macro_rules! obf_str {
    ($s:literal, $k:expr) => {{
        const RAW: &[u8] = $s.as_bytes();
        const LEN: usize = RAW.len();
        const ENC: [u8; LEN] = {
            let mut out = [0u8; LEN];
            let mut i = 0;
            while i < LEN {
                out[i] = $crate::security::obf_byte(RAW[i], i, $k);
                i += 1;
            }
            out
        };
        String::from_utf8($crate::security::deobf_bytes(&ENC, $k)).unwrap_or_default()
    }};
}

const SUSPICIOUS_PROC_HASHES: &[u64] = &[
    fnv1a64_lower(b"x64dbg.exe"),
    fnv1a64_lower(b"x32dbg.exe"),
    fnv1a64_lower(b"ollydbg.exe"),
    fnv1a64_lower(b"ida.exe"),
    fnv1a64_lower(b"ida64.exe"),
    fnv1a64_lower(b"cheatengine-x86_64.exe"),
    fnv1a64_lower(b"cheatengine-x86_64-sse4-avx2.exe"),
    fnv1a64_lower(b"processhacker.exe"),
    fnv1a64_lower(b"systeminformer.exe"),
    fnv1a64_lower(b"wireshark.exe"),
    fnv1a64_lower(b"fiddler.exe"),
    fnv1a64_lower(b"httpdebuggerui.exe"),
    fnv1a64_lower(b"scylla_x64.exe"),
    fnv1a64_lower(b"frida-server.exe"),
    fnv1a64_lower(b"dnspy.exe"),
    fnv1a64_lower(b"windbg.exe"),
];

/// Compile-time pinned Ed25519 public key (set ASTRAL_PINNED_PUBKEY_HEX at build time for production).
pub fn compile_time_pinned_pubkey() -> Option<&'static str> {
    option_env!("ASTRAL_PINNED_PUBKEY_HEX").filter(|s| !s.trim().is_empty())
}

#[derive(serde::Deserialize, Debug, Clone)]
pub struct EmbeddedConfig {
    pub backend_url: Option<String>,
    pub pinned_pubkey: Option<String>,
    #[serde(default)]
    pub loader_token: Option<String>,
}

/// Reads an optional `ASTRCFG1` JSON overlay stamped onto the tail of `astral-loader.exe`
/// by the backend at download time so no backend URL or key needs to be hardcoded.
pub fn read_embedded_config() -> Option<EmbeddedConfig> {
    use std::io::{Read, Seek, SeekFrom};
    const MAGIC: &[u8; 8] = b"ASTRCFG1";

    let exe_path = std::env::current_exe().ok()?;
    let mut f = std::fs::File::open(exe_path).ok()?;
    let file_len = f.metadata().ok()?.len();
    if file_len < 16 {
        return None;
    }

    f.seek(SeekFrom::End(-12)).ok()?;
    let mut trailer = [0u8; 12];
    f.read_exact(&mut trailer).ok()?;
    if &trailer[4..12] != MAGIC {
        return None;
    }

    let json_len = u32::from_le_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]) as u64;
    if json_len == 0 || json_len > 8192 || file_len < 12 + json_len {
        return None;
    }

    f.seek(SeekFrom::End(-(12 + json_len as i64))).ok()?;
    let mut buf = vec![0u8; json_len as usize];
    f.read_exact(&mut buf).ok()?;
    serde_json::from_slice::<EmbeddedConfig>(&buf).ok()
}

#[cfg(windows)]
fn check_nt_debug() -> u64 {
    type NtQueryInformationProcessFn = unsafe extern "system" fn(
        HANDLE,
        u32,
        *mut c_void,
        u32,
        *mut u32,
    ) -> i32;

    let mut flags = 0u64;
    unsafe {
        let Ok(ntdll_c) = CString::new(obf_str!("ntdll.dll", 0x41)) else {
            return 0;
        };
        let Ok(proc_c) = CString::new(obf_str!("NtQueryInformationProcess", 0x77)) else {
            return 0;
        };
        let h_ntdll = GetModuleHandleA(ntdll_c.as_ptr() as *const u8);
        if h_ntdll.is_null() {
            return 0;
        }
        let Some(fp) = GetProcAddress(h_ntdll, proc_c.as_ptr() as *const u8) else {
            return 0;
        };
        let code = std::slice::from_raw_parts(fp as *const u8, 8);
        if code[0] == 0xCC || code[0] == 0xE9 || code[0] == 0xEB || (code[0] == 0xFF && code[1] == 0x25) {
            flags |= 0x0080;
        }
        let nt_query: NtQueryInformationProcessFn = std::mem::transmute(fp);
        let cur = GetCurrentProcess();

        let mut debug_port: usize = 0;
        let mut ret_len: u32 = 0;
        if nt_query(
            cur,
            7,
            &mut debug_port as *mut usize as *mut c_void,
            std::mem::size_of::<usize>() as u32,
            &mut ret_len,
        ) >= 0
            && debug_port != 0
        {
            flags |= 0x0004;
        }

        let mut debug_obj: usize = 0;
        if nt_query(
            cur,
            0x1E,
            &mut debug_obj as *mut usize as *mut c_void,
            std::mem::size_of::<usize>() as u32,
            &mut ret_len,
        ) >= 0
            && debug_obj != 0
        {
            flags |= 0x0008;
        }

        let mut debug_flags: u32 = 1;
        if nt_query(
            cur,
            0x1F,
            &mut debug_flags as *mut u32 as *mut c_void,
            std::mem::size_of::<u32>() as u32,
            &mut ret_len,
        ) >= 0
            && debug_flags == 0
        {
            flags |= 0x0010;
        }
    }
    flags
}

#[cfg(windows)]
fn check_hw_bp() -> bool {
    unsafe {
        let mut ctx: CONTEXT = std::mem::zeroed();
        ctx.ContextFlags = 0x00100010;
        if GetThreadContext(GetCurrentThread(), &mut ctx) != 0 {
            return ctx.Dr0 != 0 || ctx.Dr1 != 0 || ctx.Dr2 != 0 || ctx.Dr3 != 0;
        }
    }
    false
}

#[cfg(windows)]
fn check_timing() -> bool {
    unsafe {
        let mut t1: i64 = 0;
        let mut t2: i64 = 0;
        QueryPerformanceCounter(&mut t1);
        let mut acc: u64 = 0x9E37_79B9_7F4A_7C15;
        for i in 0..512u64 {
            acc = acc.wrapping_mul(6364136223846793005).wrapping_add(i | 1);
            std::hint::black_box(acc);
        }
        QueryPerformanceCounter(&mut t2);
        t2.saturating_sub(t1) > 2_500_000
    }
}

#[cfg(windows)]
fn check_processes() -> bool {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return false;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = false;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                if let Ok(name) = String::from_utf16(&entry.szExeFile[..len]) {
                    let h = fnv1a64_lower(name.as_bytes());
                    if SUSPICIOUS_PROC_HASHES.contains(&h) {
                        found = true;
                        break;
                    }
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        found
    }
}

#[cfg(windows)]
unsafe extern "system" fn enum_win_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let flag_ptr = lparam as *mut bool;
    let mut buf = [0u16; 128];
    let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
    if len > 0 {
        if let Ok(title) = String::from_utf16(&buf[..len as usize]) {
            let lower = title.to_ascii_lowercase();
            if lower.contains(&obf_str!("x64dbg", 0x3A))
                || lower.contains(&obf_str!("ollydbg", 0x51))
                || lower.contains(&obf_str!("cheat engine", 0x22))
                || lower.contains(&obf_str!("http debugger", 0x6C))
            {
                *flag_ptr = true;
                return 0;
            }
        }
    }
    1
}

#[cfg(windows)]
fn check_windows() -> bool {
    let mut found = false;
    unsafe {
        EnumWindows(Some(enum_win_cb), &mut found as *mut bool as LPARAM);
    }
    found
}

/// Calls NtSetInformationThread(GetCurrentThread(), ThreadHideFromDebugger = 0x11)
/// so debuggers cannot receive events or breakpoints on the loader's watchdog thread.
pub fn hide_current_thread() {
    #[cfg(windows)]
    unsafe {
        type NtSetInformationThreadFn =
            unsafe extern "system" fn(HANDLE, u32, *const c_void, u32) -> i32;
        if let (Ok(ntdll_c), Ok(fn_c)) = (
            CString::new(obf_str!("ntdll.dll", 0x5C)),
            CString::new(obf_str!("NtSetInformationThread", 0x2F)),
        ) {
            let h_ntdll = GetModuleHandleA(ntdll_c.as_ptr() as *const u8);
            if !h_ntdll.is_null() {
                if let Some(fp) = GetProcAddress(h_ntdll, fn_c.as_ptr() as *const u8) {
                    let nt_set: NtSetInformationThreadFn = std::mem::transmute(fp);
                    let _ = nt_set(GetCurrentThread(), 0x11, std::ptr::null(), 0);
                }
            }
        }
    }
}

/// Returns a bitmask of detected analysis/debugging/tampering anomalies (0 = clean).
pub fn scan_environment_flags() -> u64 {
    let mut flags = 0u64;
    #[cfg(windows)]
    unsafe {
        if IsDebuggerPresent() != 0 {
            flags |= 0x0001;
        }
        let mut remote: BOOL = 0;
        if CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote) != 0 && remote != 0 {
            flags |= 0x0002;
        }
        flags |= check_nt_debug();
        if check_hw_bp() {
            flags |= 0x0020;
        }
        if check_timing() {
            flags |= 0x0040;
        }
        if check_processes() {
            flags |= 0x0100;
        }
        if check_windows() {
            flags |= 0x0200;
        }
    }
    flags
}
