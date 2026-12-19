use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use jni::objects::{JClass, JObjectArray, JString};
use jni::sys::{jboolean, jbyteArray, jlong, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use rand::RngCore;
use std::collections::{BTreeSet, HashMap};
use std::ffi::{c_char, c_void};
use std::io::{Cursor, Read};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;
use zeroize::Zeroize;

#[cfg(windows)]
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_PIPE_BUSY, GENERIC_READ, INVALID_HANDLE_VALUE,
};
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING,
};
#[cfg(windows)]
use windows_sys::Win32::System::Diagnostics::Debug::{
    CheckRemoteDebuggerPresent, IsDebuggerPresent,
};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::GetCurrentProcess;

const SHIELD_KEY_ENTRY: &str = "META-INF/.astral.k";

struct EncryptedEntry {
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
    plain_len: usize,
}

struct InMemoryJarStore {
    ram_key: [u8; 32],
    shield_key: u64,
    files: HashMap<String, EncryptedEntry>,
    dirs: HashMap<String, Vec<String>>,
}

const RUNTIME_POISON_CONST: u64 = 0x517C_C1B7_2722_0A95u64;

static STORE: OnceLock<InMemoryJarStore> = OnceLock::new();
static POISON_MASK: AtomicU64 = AtomicU64::new(RUNTIME_POISON_CONST);
static WATCHDOG_STARTED: AtomicBool = AtomicBool::new(false);

#[inline(never)]
fn native_shield_mask() -> u64 {
    // Split/computed at runtime so no single static 64-bit constant sits verbatim in .rdata
    let a: u64 = 0x5A17_93E1_C4D2_8B05u64.rotate_left(13);
    let b: u64 = 0x3F82_19A7_6E41_D093u64.wrapping_mul(0x9E37_79B9_7F4A_7C15u64);
    a ^ b ^ 0xA5A5_5A5A_F00D_CAFEu64
}

#[inline(never)]
fn splitmix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn normalize_path(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while s.starts_with('/') {
        s.remove(0);
    }
    while s.ends_with('/') {
        s.pop();
    }
    s
}

fn register_dir_chain(dir_sets: &mut HashMap<String, BTreeSet<String>>, dir_path: &str) {
    dir_sets.entry(String::new()).or_default();
    if dir_path.is_empty() {
        return;
    }
    let mut current = String::new();
    for part in dir_path.split('/').filter(|p| !p.is_empty()) {
        dir_sets
            .entry(current.clone())
            .or_default()
            .insert(part.to_string());
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(part);
        dir_sets.entry(current.clone()).or_default();
    }
}

fn load_zip_into_store(zip_bytes: &[u8]) -> Result<InMemoryJarStore, String> {
    let cursor = Cursor::new(zip_bytes);
    let mut archive =
        zip::ZipArchive::new(cursor).map_err(|e| format!("Invalid payload archive: {e}"))?;

    let mut ram_key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut ram_key);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&ram_key));

    let mut files: HashMap<String, EncryptedEntry> = HashMap::with_capacity(archive.len());
    let mut dir_sets: HashMap<String, BTreeSet<String>> = HashMap::new();
    dir_sets.insert(String::new(), BTreeSet::new());

    let mut shield_key: u64 = 0;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("Failed reading archive entry {i}: {e}"))?;
        let norm = normalize_path(entry.name());
        if norm.is_empty() {
            continue;
        }
        if entry.is_dir() {
            register_dir_chain(&mut dir_sets, &norm);
        } else {
            let mut buf = Vec::with_capacity(entry.size() as usize);
            entry
                .read_to_end(&mut buf)
                .map_err(|e| format!("Failed decompressing entry {norm}: {e}"))?;

            // Consume and strip hidden build shield key so Java / memory dumpers can never access it.
            if norm == SHIELD_KEY_ENTRY {
                if buf.len() >= 16 {
                    let masked = u64::from_be_bytes([
                        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                    ]);
                    let tag = u64::from_be_bytes([
                        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
                    ]);
                    let candidate = masked ^ native_shield_mask();
                    if splitmix64(candidate ^ 0x5348_4945_4C44_5633u64) == tag {
                        shield_key = candidate;
                    }
                }
                buf.zeroize();
                continue;
            }

            if let Some(pos) = norm.rfind('/') {
                let parent = &norm[..pos];
                let name = &norm[pos + 1..];
                register_dir_chain(&mut dir_sets, parent);
                dir_sets
                    .entry(parent.to_string())
                    .or_default()
                    .insert(name.to_string());
            } else {
                dir_sets
                    .entry(String::new())
                    .or_default()
                    .insert(norm.clone());
            }

            // Encrypt every entry at rest in native RAM using per-process ephemeral ChaCha20-Poly1305
            // so zero plaintext 0xCAFEBABE classfiles or ZIP headers sit in native heap memory.
            let mut entry_nonce = [0u8; 12];
            rand::rngs::OsRng.fill_bytes(&mut entry_nonce);
            let plain_len = buf.len();
            let ciphertext = cipher
                .encrypt(
                    Nonce::from_slice(&entry_nonce),
                    Payload {
                        msg: &buf,
                        aad: norm.as_bytes(),
                    },
                )
                .map_err(|_| format!("Failed sealing RAM entry {norm}"))?;
            buf.zeroize();

            files.insert(
                norm,
                EncryptedEntry {
                    nonce: entry_nonce,
                    ciphertext,
                    plain_len,
                },
            );
        }
    }

    let dirs = dir_sets
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();

    Ok(InMemoryJarStore {
        ram_key,
        shield_key,
        files,
        dirs,
    })
}

#[cfg(windows)]
#[inline(always)]
fn is_debugger_fast() -> bool {
    // Pure user-mode PEB read (~1ns, zero kernel syscalls) for hot-path runtimeMask()/deriveKey().
    unsafe { IsDebuggerPresent() != 0 }
}

#[cfg(not(windows))]
#[inline(always)]
fn is_debugger_fast() -> bool {
    false
}

#[cfg(windows)]
fn is_debugger_attached() -> bool {
    unsafe {
        if IsDebuggerPresent() != 0 {
            return true;
        }
        let mut remote: i32 = 0;
        if CheckRemoteDebuggerPresent(GetCurrentProcess(), &mut remote) != 0 && remote != 0 {
            return true;
        }
    }
    false
}

fn start_debugger_watchdog() {
    if WATCHDOG_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let _ = thread::Builder::new()
        .name("astral-guard-wd".to_string())
        .spawn(|| loop {
            if is_debugger_attached() {
                POISON_MASK.store(RUNTIME_POISON_CONST, Ordering::Release);
            }
            thread::sleep(Duration::from_millis(500));
        });
}

#[cfg(not(windows))]
fn is_debugger_attached() -> bool {
    false
}

#[cfg(windows)]
fn read_exact_handle(handle: *mut c_void, buf: &mut [u8]) -> Result<(), String> {
    let mut offset = 0usize;
    while offset < buf.len() {
        let mut read_now: u32 = 0;
        let to_read = (buf.len() - offset).min(65536) as u32;
        let ok = unsafe {
            ReadFile(
                handle,
                buf[offset..].as_mut_ptr(),
                to_read,
                &mut read_now,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || read_now == 0 {
            return Err("Unexpected EOF while reading IPC pipe".to_string());
        }
        offset += read_now as usize;
    }
    Ok(())
}

#[cfg(windows)]
fn read_payload_from_pipe(pipe_name: &str, key_hex: &str) -> Result<Vec<u8>, String> {
    let mut key_bytes = hex::decode(key_hex.trim()).map_err(|_| "Invalid IPC key".to_string())?;
    if key_bytes.len() != 32 {
        key_bytes.zeroize();
        return Err("Invalid IPC key length".to_string());
    }

    let wide: Vec<u16> = pipe_name.encode_utf16().chain(Some(0)).collect();
    let mut handle = INVALID_HANDLE_VALUE;
    for _ in 0..100 {
        handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if handle != INVALID_HANDLE_VALUE && !handle.is_null() {
            break;
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_BUSY || err == 2 {
            thread::sleep(Duration::from_millis(50));
        } else {
            key_bytes.zeroize();
            return Err(format!("Failed to connect IPC pipe (err={err})"));
        }
    }

    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        key_bytes.zeroize();
        return Err("Timed out connecting to IPC pipe".to_string());
    }

    let mut header = [0u8; 16];
    let read_res = (|| -> Result<Vec<u8>, String> {
        read_exact_handle(handle, &mut header)?;
        let ct_len = u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as usize;
        if ct_len == 0 || ct_len > 256 * 1024 * 1024 {
            return Err("Invalid IPC payload length".to_string());
        }
        let mut ct = vec![0u8; ct_len];
        read_exact_handle(handle, &mut ct)?;
        Ok(ct)
    })();

    unsafe {
        CloseHandle(handle);
    }

    let mut ciphertext = match read_res {
        Ok(c) => c,
        Err(e) => {
            key_bytes.zeroize();
            header.zeroize();
            return Err(e);
        }
    };

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    let decrypted = cipher.decrypt(
        Nonce::from_slice(&header[..12]),
        Payload {
            msg: &ciphertext,
            aad: pipe_name.as_bytes(),
        },
    );

    key_bytes.zeroize();
    header.zeroize();
    ciphertext.zeroize();

    decrypted.map_err(|_| "IPC payload decryption failed".to_string())
}

#[cfg(not(windows))]
fn read_payload_from_pipe(_pipe_name: &str, _key_hex: &str) -> Result<Vec<u8>, String> {
    Err("Named pipe IPC is only supported on Windows".to_string())
}

/// JVMTI entry point invoked by the JVM via `-agentpath:<path>\astral_guard.dll`
/// before any Java class or `main()` executes.
#[no_mangle]
pub unsafe extern "system" fn Agent_OnLoad(
    _vm: *mut c_void,
    _options: *const c_char,
    _reserved: *mut c_void,
) -> i32 {
    if is_debugger_attached() {
        eprintln!("[astral-guard] Environment check failed.");
        return -1;
    }

    let pipe_name = match std::env::var("ASTRAL_IPC_PIPE") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => {
            eprintln!("[astral-guard] Missing IPC pipe handle.");
            return -1;
        }
    };
    let mut key_hex = match std::env::var("ASTRAL_IPC_KEY_HEX") {
        Ok(v) if !v.trim().is_empty() => v,
        _ => {
            eprintln!("[astral-guard] Missing IPC key.");
            return -1;
        }
    };

    // Immediately wipe secrets from process environment before Java code runs.
    std::env::remove_var("ASTRAL_IPC_PIPE");
    std::env::remove_var("ASTRAL_IPC_KEY_HEX");

    let mut plaintext = match read_payload_from_pipe(&pipe_name, &key_hex) {
        Ok(bytes) => bytes,
        Err(e) => {
            key_hex.zeroize();
            eprintln!("[astral-guard] {e}");
            return -1;
        }
    };
    key_hex.zeroize();

    let store = match load_zip_into_store(&plaintext) {
        Ok(s) => s,
        Err(e) => {
            plaintext.zeroize();
            eprintln!("[astral-guard] {e}");
            return -1;
        }
    };
    plaintext.zeroize();

    let _ = STORE.set(store);
    if !is_debugger_attached() {
        POISON_MASK.store(0, Ordering::Release);
    }
    start_debugger_watchdog();
    0
}

#[no_mangle]
pub extern "system" fn Java_cc_astralclient_bootstrap_AstralGuardNative_isReady(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    if STORE.get().is_some() && !is_debugger_attached() {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

/// Native key derivation bound to the build's stripped `shield_key` and live environment integrity.
/// Without a valid live Named Pipe delivery + clean non-debugged process, returns corrupted entropy.
#[no_mangle]
pub extern "system" fn Java_cc_astralclient_bootstrap_AstralGuardNative_deriveKey(
    _env: JNIEnv,
    _class: JClass,
    salt: jlong,
) -> jlong {
    let Some(store) = STORE.get() else {
        return splitmix64((salt as u64) ^ 0xDEAD_BEEF_CAFE_BABEu64) as jlong;
    };
    let tamper_poison: u64 = if POISON_MASK.load(Ordering::Relaxed) != 0 || is_debugger_fast() {
        0xBAAD_F00D_1337_C0DEu64
    } else {
        0u64
    };
    splitmix64((salt as u64) ^ store.shield_key ^ tamper_poison) as jlong
}

/// Returns 0 in a valid un-tampered runtime; non-zero under debugger or missing native store.
/// Used by Astral-Shield v3 control-flow flattening & opaque predicates so static analysis cannot fold them.
/// Hot-path: uses a lock-free atomic populated by the background anti-debug watchdog + user-mode PEB read
/// (zero kernel syscalls per call so high-FPS render loops stay at full speed).
#[no_mangle]
pub extern "system" fn Java_cc_astralclient_bootstrap_AstralGuardNative_runtimeMask(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    let mask = POISON_MASK.load(Ordering::Relaxed);
    if mask == 0 && !is_debugger_fast() {
        0
    } else {
        RUNTIME_POISON_CONST as jlong
    }
}

#[no_mangle]
pub extern "system" fn Java_cc_astralclient_bootstrap_AstralGuardNative_runtimeMaskNative(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    let mask = POISON_MASK.load(Ordering::Relaxed);
    if mask == 0 && !is_debugger_fast() {
        0
    } else {
        RUNTIME_POISON_CONST as jlong
    }
}

#[no_mangle]
pub extern "system" fn Java_cc_astralclient_bootstrap_AstralGuardNative_exists(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jboolean {
    let Some(store) = STORE.get() else {
        return JNI_FALSE;
    };
    let Ok(raw) = env.get_string(&path) else {
        return JNI_FALSE;
    };
    let norm = normalize_path(&raw.to_string_lossy());
    if store.files.contains_key(&norm) || store.dirs.contains_key(&norm) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_cc_astralclient_bootstrap_AstralGuardNative_isDirectory(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jboolean {
    let Some(store) = STORE.get() else {
        return JNI_FALSE;
    };
    let Ok(raw) = env.get_string(&path) else {
        return JNI_FALSE;
    };
    let norm = normalize_path(&raw.to_string_lossy());
    if store.dirs.contains_key(&norm) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_cc_astralclient_bootstrap_AstralGuardNative_getSize(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jlong {
    let Some(store) = STORE.get() else {
        return -1;
    };
    let Ok(raw) = env.get_string(&path) else {
        return -1;
    };
    let norm = normalize_path(&raw.to_string_lossy());
    store
        .files
        .get(&norm)
        .map(|e| e.plain_len as jlong)
        .unwrap_or(-1)
}

#[no_mangle]
pub extern "system" fn Java_cc_astralclient_bootstrap_AstralGuardNative_readEntry(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jbyteArray {
    let Some(store) = STORE.get() else {
        return std::ptr::null_mut();
    };
    let Ok(raw) = env.get_string(&path) else {
        return std::ptr::null_mut();
    };
    let norm = normalize_path(&raw.to_string_lossy());
    let Some(enc) = store.files.get(&norm) else {
        return std::ptr::null_mut();
    };
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&store.ram_key));
    let Ok(mut plain) = cipher.decrypt(
        Nonce::from_slice(&enc.nonce),
        Payload {
            msg: &enc.ciphertext,
            aad: norm.as_bytes(),
        },
    ) else {
        return std::ptr::null_mut();
    };
    let res = match env.byte_array_from_slice(&plain) {
        Ok(arr) => arr.into_raw(),
        Err(_) => std::ptr::null_mut(),
    };
    plain.zeroize();
    res
}

#[no_mangle]
pub extern "system" fn Java_cc_astralclient_bootstrap_AstralGuardNative_listDir(
    mut env: JNIEnv,
    _class: JClass,
    path: JString,
) -> jni::sys::jobjectArray {
    let Some(store) = STORE.get() else {
        return std::ptr::null_mut();
    };
    let Ok(raw) = env.get_string(&path) else {
        return std::ptr::null_mut();
    };
    let norm = normalize_path(&raw.to_string_lossy());
    let Some(entries) = store.dirs.get(&norm) else {
        return std::ptr::null_mut();
    };
    let Ok(str_class) = env.find_class("java/lang/String") else {
        return std::ptr::null_mut();
    };
    let Ok(arr): Result<JObjectArray, _> =
        env.new_object_array(entries.len() as i32, str_class, JString::default())
    else {
        return std::ptr::null_mut();
    };
    for (i, name) in entries.iter().enumerate() {
        if let Ok(jstr) = env.new_string(name) {
            let _ = env.set_object_array_element(&arr, i as i32, jstr);
        }
    }
    arr.into_raw()
}
