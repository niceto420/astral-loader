use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use directories::ProjectDirs;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, WriteFile, PIPE_ACCESS_OUTBOUND};
#[cfg(windows)]
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
    PIPE_WAIT,
};

pub enum LaunchOutcome {
    Running(Child),
    TokenOnly(String),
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
pub fn launch_client(
    launch_token: &str,
    backend_url: &str,
    astral_project_dir: &str,
    pinned_pubkey_hex: Option<&str>,
    in_memory_payload: Option<Vec<u8>>,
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
        Ok(LaunchOutcome::Running(child))
    } else {
        Ok(LaunchOutcome::TokenOnly(format!(
            "Sealed token ready (gradlew.bat not found in {}). File={}",
            project_path.display(),
            token_file.display()
        )))
    }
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

fn detect_jdk25() -> Option<PathBuf> {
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
