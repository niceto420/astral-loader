use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use directories::ProjectDirs;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use windows_sys::core::GUID;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, BOOL, HWND, INVALID_HANDLE_VALUE, LPARAM};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, WriteFile, PIPE_ACCESS_OUTBOUND};
#[cfg(windows)]
use windows_sys::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
};
#[cfg(windows)]
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
#[cfg(windows)]
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
#[cfg(windows)]
use windows_sys::Win32::System::Threading::AttachThreadInput;
#[cfg(windows)]
use windows_sys::Win32::UI::Shell::{SHCreateItemFromParsingName, SIGDN_FILESYSPATH};
#[cfg(windows)]
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, BringWindowToTop, EnumWindows, GetForegroundWindow, GetWindowTextW,
    GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible, SetForegroundWindow, ShowWindow,
    SW_RESTORE, SW_SHOW,
};

pub enum LaunchOutcome {
    Running(Child, PathBuf),
    #[allow(dead_code)]
    TokenOnly(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LaunchPrefs {
    pub game_dir: String,
    pub jvm_args: String,
}

pub fn load_launch_prefs() -> LaunchPrefs {
    let path = loader_data_dir().join("launch_prefs.json");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_launch_prefs(prefs: &LaunchPrefs) {
    let path = loader_data_dir().join("launch_prefs.json");
    if let Ok(json) = serde_json::to_string_pretty(prefs) {
        let _ = fs::write(path, json);
    }
}

/// Opens the modern Windows 10/11 File Explorer folder picker (`IFileOpenDialog` + `FOS_PICKFOLDERS`).
#[cfg(windows)]
pub fn pick_directory_dialog(initial_dir: &str) -> Option<String> {
    const CLSID_FILE_OPEN_DIALOG: GUID = GUID::from_u128(0xdc1c5a9c_e88a_4dde_a5a1_60f82a20aef7);
    const IID_IFILE_OPEN_DIALOG: GUID = GUID::from_u128(0xd57c7288_d4ad_4768_be02_9d969532d960);
    const IID_ISHELL_ITEM: GUID = GUID::from_u128(0x43826d1e_e718_42ee_bc55_a1e261c37bfe);
    const FOS_PICKFOLDERS: u32 = 0x0000_0020;
    const FOS_FORCEFILESYSTEM: u32 = 0x0000_0040;
    const FOS_PATHMUSTEXIST: u32 = 0x0000_0800;

    unsafe {
        let hr_init = CoInitializeEx(
            std::ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
        let should_uninit = hr_init >= 0;

        let mut dialog_ptr: *mut c_void = std::ptr::null_mut();
        let hr_create = CoCreateInstance(
            &CLSID_FILE_OPEN_DIALOG,
            std::ptr::null_mut(),
            CLSCTX_INPROC_SERVER,
            &IID_IFILE_OPEN_DIALOG,
            &mut dialog_ptr,
        );
        if hr_create < 0 || dialog_ptr.is_null() {
            if should_uninit {
                CoUninitialize();
            }
            return None;
        }

        let vtable = *(dialog_ptr as *const *const usize);

        // IUnknown::Release (index 2)
        let release_fn: unsafe extern "system" fn(*mut c_void) -> u32 =
            std::mem::transmute(*vtable.add(2));
        // IModalWindow::Show (index 3)
        let show_fn: unsafe extern "system" fn(*mut c_void, HWND) -> i32 =
            std::mem::transmute(*vtable.add(3));
        // IFileDialog::SetOptions (index 9)
        let set_options_fn: unsafe extern "system" fn(*mut c_void, u32) -> i32 =
            std::mem::transmute(*vtable.add(9));
        // IFileDialog::GetOptions (index 10)
        let get_options_fn: unsafe extern "system" fn(*mut c_void, *mut u32) -> i32 =
            std::mem::transmute(*vtable.add(10));
        // IFileDialog::SetFolder (index 12)
        let set_folder_fn: unsafe extern "system" fn(*mut c_void, *mut c_void) -> i32 =
            std::mem::transmute(*vtable.add(12));
        // IFileDialog::SetTitle (index 17)
        let set_title_fn: unsafe extern "system" fn(*mut c_void, *const u16) -> i32 =
            std::mem::transmute(*vtable.add(17));
        // IFileDialog::GetResult (index 20)
        let get_result_fn: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
            std::mem::transmute(*vtable.add(20));

        let mut opts: u32 = 0;
        let _ = get_options_fn(dialog_ptr, &mut opts);
        let _ = set_options_fn(
            dialog_ptr,
            opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST,
        );

        let title_w: Vec<u16> = "Select Minecraft Game Directory"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let _ = set_title_fn(dialog_ptr, title_w.as_ptr());

        let trimmed = initial_dir.trim();
        if !trimmed.is_empty() && Path::new(trimmed).exists() {
            let init_w: Vec<u16> = trimmed.encode_utf16().chain(Some(0)).collect();
            let mut folder_item: *mut c_void = std::ptr::null_mut();
            if SHCreateItemFromParsingName(
                init_w.as_ptr(),
                std::ptr::null_mut(),
                &IID_ISHELL_ITEM,
                &mut folder_item,
            ) >= 0
                && !folder_item.is_null()
            {
                let _ = set_folder_fn(dialog_ptr, folder_item);
                let item_vt = *(folder_item as *const *const usize);
                let item_release: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(*item_vt.add(2));
                item_release(folder_item);
            }
        }

        let mut picked: Option<String> = None;
        if show_fn(dialog_ptr, std::ptr::null_mut()) >= 0 {
            let mut item_ptr: *mut c_void = std::ptr::null_mut();
            if get_result_fn(dialog_ptr, &mut item_ptr) >= 0 && !item_ptr.is_null() {
                let item_vt = *(item_ptr as *const *const usize);
                let item_release: unsafe extern "system" fn(*mut c_void) -> u32 =
                    std::mem::transmute(*item_vt.add(2));
                // IShellItem::GetDisplayName (index 5)
                let get_display_name: unsafe extern "system" fn(
                    *mut c_void,
                    i32,
                    *mut *mut u16,
                ) -> i32 = std::mem::transmute(*item_vt.add(5));

                let mut psz_path: *mut u16 = std::ptr::null_mut();
                if get_display_name(item_ptr, SIGDN_FILESYSPATH, &mut psz_path) >= 0
                    && !psz_path.is_null()
                {
                    let mut len = 0usize;
                    while *psz_path.add(len) != 0 {
                        len += 1;
                    }
                    let slice = std::slice::from_raw_parts(psz_path, len);
                    let path_str = String::from_utf16_lossy(slice);
                    if !path_str.is_empty() {
                        picked = Some(path_str);
                    }
                    CoTaskMemFree(psz_path as *const c_void);
                }
                item_release(item_ptr);
            }
        }

        release_fn(dialog_ptr);
        if should_uninit {
            CoUninitialize();
        }
        picked
    }
}

#[cfg(not(windows))]
pub fn pick_directory_dialog(_initial_dir: &str) -> Option<String> {
    None
}

pub fn loader_data_dir() -> PathBuf {
    if let Some(dirs) = ProjectDirs::from("cc", "astralclient", "AstralLoader") {
        let path = dirs.data_local_dir().to_path_buf();
        let _ = fs::create_dir_all(&path);
        return path;
    }
    let fallback = std::env::temp_dir().join("astral-loader");
    let _ = fs::create_dir_all(&fallback);
    fallback
}

/// Spawns a one-shot encrypted Windows Named Pipe server that streams `payload_bytes`
/// encrypted with ChaCha20-Poly1305 directly to `astral_guard.dll` in RAM (ZERO disk write!),
/// then immediately closes the pipe and zeroizes all memory.
#[cfg(windows)]
fn spawn_in_memory_payload_pipe(mut payload_bytes: Vec<u8>) -> Option<(String, String)> {
    let mut id_bytes = [0u8; 12];
    let mut ipc_key = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut id_bytes);
    rand::rngs::OsRng.fill_bytes(&mut ipc_key);
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

    let pipe_name = format!("{}{}", crate::obf_str!(r"\\.\pipe\astral_m_", 0x64), hex::encode(id_bytes));
    let key_hex = hex::encode(ipc_key);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&ipc_key));
    let ct_res = cipher.encrypt(
        Nonce::from_slice(&nonce_bytes),
        Payload {
            msg: &payload_bytes,
            aad: pipe_name.as_bytes(),
        },
    );
    payload_bytes.zeroize();
    ipc_key.zeroize();

    let mut ciphertext = ct_res.ok()?;
    let pipe_name_clone = pipe_name.clone();

    thread::spawn(move || {
        let wide: Vec<u16> = pipe_name_clone.encode_utf16().chain(Some(0)).collect();
        unsafe {
            // PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
            let h = CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_OUTBOUND,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | 0x0000_0008,
                1,
                65536,
                65536,
                30_000,
                std::ptr::null(),
            );
            if h != INVALID_HANDLE_VALUE && !h.is_null() {
                let connected = ConnectNamedPipe(h, std::ptr::null_mut());
                if connected != 0 {
                    // Frame: [12B nonce][4B BE len][ciphertext]
                    let mut frame = Vec::with_capacity(16 + ciphertext.len());
                    frame.extend_from_slice(&nonce_bytes);
                    frame.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
                    frame.extend_from_slice(&ciphertext);

                    let mut offset = 0usize;
                    while offset < frame.len() {
                        let mut written: u32 = 0;
                        let chunk = (frame.len() - offset).min(65536) as u32;
                        if WriteFile(
                            h,
                            frame[offset..].as_ptr(),
                            chunk,
                            &mut written,
                            std::ptr::null_mut(),
                        ) == 0
                            || written == 0
                        {
                            break;
                        }
                        offset += written as usize;
                    }
                    FlushFileBuffers(h);
                    DisconnectNamedPipe(h);
                    frame.zeroize();
                }
                CloseHandle(h);
            }
        }
        ciphertext.zeroize();
    });

    Some((pipe_name, key_hex))
}

#[cfg(not(windows))]
fn spawn_in_memory_payload_pipe(mut payload_bytes: Vec<u8>) -> Option<(String, String)> {
    payload_bytes.zeroize();
    None
}

/// Seals the single-use launch token with a per-launch random mask so it is never stored in
/// plaintext on disk, streams any downloaded client payload strictly in memory over an encrypted
/// one-shot Named Pipe (NEVER writing the JAR to a disk cache folder), and launches the JVM
/// in hardened mode.
#[allow(dead_code)]
pub fn launch_client(
    launch_token: &str,
    backend_url: &str,
    astral_project_dir: &str,
    pinned_pubkey_hex: Option<&str>,
    in_memory_payload: Option<Vec<u8>>,
    game_dir: Option<&str>,
    jvm_args: Option<&str>,
) -> Result<LaunchOutcome, String> {
    let data_dir = loader_data_dir();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);

    let mut mask_key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut mask_key);
    let mask_hex = hex::encode(mask_key);

    let sealed_hex = seal_token(launch_token.as_bytes(), &mask_key);
    mask_key.zeroize();
    let token_file = data_dir.join(format!("lt_{}_{}.bin", std::process::id(), nonce));
    fs::write(&token_file, sealed_hex)
        .map_err(|e| format!("Failed writing sealed launch token file: {e}"))?;

    let ipc_pipe = in_memory_payload.and_then(spawn_in_memory_payload_pipe);

    let project_path = Path::new(astral_project_dir.trim());
    let gradlew = project_path.join("gradlew.bat");

    if gradlew.exists() {
        let mut cmd = Command::new(&gradlew);
        cmd.arg("runClient")
            .current_dir(project_path)
            .env(crate::obf_str!("ASTRAL_LAUNCH_TOKEN_FILE", 0x33), &token_file)
            .env(crate::obf_str!("ASTRAL_LAUNCH_TOKEN_MASK", 0x45), &mask_hex)
            .env(crate::obf_str!("ASTRAL_BACKEND_URL", 0x58), backend_url.trim())
            .env(crate::obf_str!("ASTRAL_HARDENED_MODE", 0x2C), "1");

        if let Some(pk) = pinned_pubkey_hex.filter(|s| !s.trim().is_empty()) {
            cmd.env(crate::obf_str!("ASTRAL_PUBKEY_HEX", 0x71), pk.trim());
        }
        if let Some((ref pipe_name, ref ipc_key_hex)) = ipc_pipe {
            cmd.env(crate::obf_str!("ASTRAL_IPC_PIPE", 0x1D), pipe_name)
                .env(crate::obf_str!("ASTRAL_IPC_KEY_HEX", 0x6E), ipc_key_hex);
        }
        if let Some(dir) = game_dir.map(str::trim).filter(|s| !s.is_empty()) {
            cmd.env("ASTRAL_GAME_DIR", dir);
        }
        if let Some(args) = jvm_args.map(str::trim).filter(|s| !s.is_empty()) {
            cmd.env("ASTRAL_JVM_ARGS", args);
        }

        // Prefer JDK 25 for Gradle + Minecraft 26.3 if installed
        if let Some(jdk25) = detect_jdk25() {
            cmd.env("JAVA_HOME", jdk25);
        }

        // Redirect output to a log file so Gradle/JVM never blocks on a pipe
        let log_path = data_dir.join("last_launch.log");
        if let Ok(log_file) = File::create(&log_path) {
            if let Ok(err_file) = log_file.try_clone() {
                cmd.stdout(Stdio::from(log_file))
                    .stderr(Stdio::from(err_file));
            }
        }

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let child = cmd
            .spawn()
            .map_err(|e| format!("Failed to start Astral client: {e}"))?;
        Ok(LaunchOutcome::Running(child, log_path))
    } else {
        Ok(LaunchOutcome::TokenOnly(format!(
            "Sealed token ready (gradlew.bat not found in {}). File={}",
            project_path.display(),
            token_file.display()
        )))
    }
}

/// Production (release) launcher: spawns Minecraft 26.4.1 + Fabric 0.20.1 directly via Java 25
/// without Gradle, streaming the encrypted client JAR strictly in memory over a one-shot
/// Windows Named Pipe into `astral_guard.dll` + `astral-bootstrap.jar`.
#[allow(dead_code)]
pub fn launch_production_client(
    runtime: &crate::mc_runtime::PreparedRuntime,
    launch_token: &str,
    backend_url: &str,
    pinned_pubkey_hex: Option<&str>,
    in_memory_payload: Vec<u8>,
    game_dir: Option<&str>,
    jvm_args: Option<&str>,
) -> Result<LaunchOutcome, String> {
    let data_dir = loader_data_dir();
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);

    let mut mask_key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut mask_key);
    let mask_hex = hex::encode(mask_key);

    let sealed_hex = seal_token(launch_token.as_bytes(), &mask_key);
    mask_key.zeroize();
    let token_file = data_dir.join(format!("lt_{}_{}.bin", std::process::id(), nonce));
    fs::write(&token_file, sealed_hex)
        .map_err(|e| format!("Failed writing sealed launch token file: {e}"))?;

    let (pipe_name, ipc_key_hex) = spawn_in_memory_payload_pipe(in_memory_payload)
        .ok_or_else(|| "Failed initializing in-memory payload transport".to_string())?;

    let resolved_game_dir = game_dir
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| data_dir.join("game"));
    fs::create_dir_all(&resolved_game_dir)
        .map_err(|e| format!("Failed creating game directory: {e}"))?;

    let mut cmd = Command::new(&runtime.java_exe);
    cmd.current_dir(&resolved_game_dir);

    let default_vm_args: Vec<&str> = vec![
        "-Xms2G",
        "-Xmx4G",
        "--enable-native-access=ALL-UNNAMED",
        "-XX:+DisableAttachMechanism",
        "-Djdk.attach.allowAttachSelf=false",
        "-XX:+UnlockExperimentalVMOptions",
        "-XX:+UseG1GC",
        "-XX:G1NewSizePercent=20",
        "-XX:G1ReservePercent=20",
        "-XX:MaxGCPauseMillis=10",
        "-XX:G1HeapRegionSize=32M",
    ];

    let extra_args: Vec<String> = jvm_args
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.split_whitespace()
                .filter(|a| {
                    let l = a.to_ascii_lowercase();
                    !(l.starts_with("-javaagent")
                        || l.starts_with("-agentpath")
                        || l.starts_with("-agentlib")
                        || l.starts_with("-xrun")
                        || l.starts_with("-xdebug")
                        || l.starts_with("-dastral."))
                })
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let has_xms = extra_args.iter().any(|a| a.starts_with("-Xms"));
    let has_xmx = extra_args.iter().any(|a| a.starts_with("-Xmx"));
    for arg in default_vm_args {
        if (arg.starts_with("-Xms") && has_xms) || (arg.starts_with("-Xmx") && has_xmx) {
            continue;
        }
        cmd.arg(arg);
    }
    for arg in &extra_args {
        cmd.arg(arg);
    }
    for arg in &runtime.fabric_jvm_args {
        cmd.arg(arg);
    }

    let add_mods_joined = runtime
        .add_mods
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join(";");

    let cp_joined = runtime
        .classpath
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join(";");

    cmd.arg(format!(
        "-Djava.library.path={}",
        runtime.natives_dir.display()
    ))
    .arg(format!(
        "-Dastral.guard.path={}",
        runtime.guard_dll.display()
    ))
    .arg(format!("-Dfabric.addMods={add_mods_joined}"))
    .arg(format!("-Xbootclasspath/a:{}", runtime.bootstrap_jar.display()))
    .arg(format!("-agentpath:{}", runtime.guard_dll.display()))
    .arg(format!("-javaagent:{}", runtime.bootstrap_jar.display()))
    .arg("-cp")
    .arg(&cp_joined)
    .arg(&runtime.main_class)
    .arg("--version")
    .arg("26.4.1")
    .arg("--gameDir")
    .arg(&resolved_game_dir)
    .arg("--assetsDir")
    .arg(&runtime.assets_dir)
    .arg("--assetIndex")
    .arg(&runtime.asset_index_id)
    .arg("--uuid")
    .arg("00000000-0000-0000-0000-000000000000")
    .arg("--accessToken")
    .arg("0")
    .arg("--userType")
    .arg("msa")
    .arg("--username")
    .arg("Player");

    cmd.env(crate::obf_str!("ASTRAL_LAUNCH_TOKEN_FILE", 0x33), &token_file)
        .env(crate::obf_str!("ASTRAL_LAUNCH_TOKEN_MASK", 0x45), &mask_hex)
        .env(crate::obf_str!("ASTRAL_BACKEND_URL", 0x58), backend_url.trim())
        .env(crate::obf_str!("ASTRAL_HARDENED_MODE", 0x2C), "1")
        .env(crate::obf_str!("ASTRAL_IPC_PIPE", 0x1D), &pipe_name)
        .env(crate::obf_str!("ASTRAL_IPC_KEY_HEX", 0x6E), &ipc_key_hex)
        .env("DISABLE_RTSS_LAYER", "1");

    if let Some(pk) = pinned_pubkey_hex.filter(|s| !s.trim().is_empty()) {
        cmd.env(crate::obf_str!("ASTRAL_PUBKEY_HEX", 0x71), pk.trim());
    }

    let log_path = data_dir.join("last_launch.log");
    if let Ok(log_file) = File::create(&log_path) {
        if let Ok(err_file) = log_file.try_clone() {
            cmd.stdout(Stdio::from(log_file))
                .stderr(Stdio::from(err_file));
        }
    }

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let child = cmd
        .spawn()
        .map_err(|e| format!("Failed to start Astral client: {e}"))?;
    Ok(LaunchOutcome::Running(child, log_path))
}

fn seal_token(raw: &[u8], key: &[u8; 32]) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let mut block_idx: u32 = 0;
    let mut offset = 0;
    while offset < raw.len() {
        let mut h = Sha256::new();
        h.update(crate::obf_str!("astral-lt-seal-v2:", 0x2A).as_bytes());
        h.update(key);
        h.update(block_idx.to_be_bytes());
        let stream = h.finalize();
        for &b in stream.iter() {
            if offset >= raw.len() {
                break;
            }
            out.push(raw[offset] ^ b);
            offset += 1;
        }
        block_idx += 1;
    }
    hex::encode(out)
}

pub fn detect_jdk25() -> Option<PathBuf> {
    if let Ok(existing) = std::env::var("JAVA_HOME") {
        if existing.contains("25") && Path::new(&existing).exists() {
            return Some(PathBuf::from(existing));
        }
    }
    let mut search_bases: Vec<PathBuf> = vec![
        PathBuf::from(r"C:\Program Files\Eclipse Adoptium"),
        PathBuf::from(r"C:\Program Files\Java"),
    ];
    if let Ok(profile) = std::env::var("USERPROFILE") {
        search_bases.push(PathBuf::from(profile).join(".jdks"));
    }
    for base in search_bases {
        if let Ok(entries) = fs::read_dir(&base) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if (name.starts_with("jdk-25") || name.contains("25."))
                    && !name.starts_with('.')
                    && entry.path().is_dir()
                {
                    return Some(entry.path());
                }
            }
        }
    }
    None
}

/// Captures the PIDs of all currently running `java.exe` / `javaw.exe` processes.
#[cfg(windows)]
pub fn snapshot_java_pids() -> HashSet<u32> {
    let mut pids = HashSet::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return pids;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]).to_ascii_lowercase();
                if name == "java.exe" || name == "javaw.exe" {
                    pids.insert(entry.th32ProcessID);
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    pids
}

#[cfg(not(windows))]
pub fn snapshot_java_pids() -> HashSet<u32> {
    HashSet::new()
}

/// Returns `true` if a new `java.exe` / `javaw.exe` process (not in `pre_existing_pids`) is alive.
pub fn has_new_java_process(pre_existing_pids: &HashSet<u32>) -> bool {
    let current = snapshot_java_pids();
    current.iter().any(|pid| !pre_existing_pids.contains(pid))
}

/// Finds the visible top-level Minecraft window (`HWND` as `isize`) owned by a newly spawned
/// `java.exe` / `javaw.exe` process.
#[cfg(windows)]
pub fn find_minecraft_window(pre_existing_pids: &HashSet<u32>) -> Option<isize> {
    struct SearchState<'a> {
        current_java: HashSet<u32>,
        pre_existing: &'a HashSet<u32>,
        self_pid: u32,
        found: Option<isize>,
    }

    unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let state = &mut *(lparam as *mut SearchState<'_>);
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0
            || pid == state.self_pid
            || !state.current_java.contains(&pid)
            || state.pre_existing.contains(&pid)
        {
            return 1;
        }
        let mut buf = [0u16; 256];
        let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if len > 0 {
            let title = String::from_utf16_lossy(&buf[..len as usize]).to_ascii_lowercase();
            if title.contains("minecraft") {
                state.found = Some(hwnd as isize);
                return 0;
            }
        }
        1
    }

    let current_java = snapshot_java_pids();
    if !current_java.iter().any(|pid| !pre_existing_pids.contains(pid)) {
        return None;
    }

    let mut state = SearchState {
        current_java,
        pre_existing: pre_existing_pids,
        self_pid: std::process::id(),
        found: None,
    };
    unsafe {
        EnumWindows(Some(enum_proc), (&mut state as *mut SearchState<'_>) as LPARAM);
    }
    state.found
}

#[cfg(not(windows))]
pub fn find_minecraft_window(_pre_existing_pids: &HashSet<u32>) -> Option<isize> {
    None
}

/// Brings the detected Minecraft window to the foreground and gives it keyboard/window focus.
#[cfg(windows)]
pub fn focus_minecraft_window(hwnd_raw: isize) {
    if hwnd_raw == 0 {
        return;
    }
    unsafe {
        let hwnd = hwnd_raw as HWND;
        if IsWindow(hwnd) == 0 {
            return;
        }
        let mut target_pid: u32 = 0;
        let target_tid = GetWindowThreadProcessId(hwnd, &mut target_pid);
        if target_pid != 0 {
            AllowSetForegroundWindow(target_pid);
        }

        let fg_hwnd = GetForegroundWindow();
        let fg_tid = if !fg_hwnd.is_null() {
            GetWindowThreadProcessId(fg_hwnd, std::ptr::null_mut())
        } else {
            0
        };
        let cur_tid = GetCurrentThreadId();

        let attached_fg = fg_tid != 0 && fg_tid != cur_tid && AttachThreadInput(cur_tid, fg_tid, 1) != 0;
        let attached_target =
            target_tid != 0 && target_tid != cur_tid && AttachThreadInput(cur_tid, target_tid, 1) != 0;

        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        } else {
            ShowWindow(hwnd, SW_SHOW);
        }
        BringWindowToTop(hwnd);
        SetForegroundWindow(hwnd);

        if attached_target {
            AttachThreadInput(cur_tid, target_tid, 0);
        }
        if attached_fg {
            AttachThreadInput(cur_tid, fg_tid, 0);
        }
    }
}

#[cfg(not(windows))]
pub fn focus_minecraft_window(_hwnd_raw: isize) {}
