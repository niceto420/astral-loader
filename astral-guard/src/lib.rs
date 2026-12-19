use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use jni::objects::{JClass, JObjectArray, JString};
use jni::sys::{jboolean, jbyteArray, jlong, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use std::collections::{BTreeSet, HashMap};
use std::ffi::{c_char, c_void};
use std::io::{Cursor, Read};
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

struct InMemoryJarStore {
    files: HashMap<String, Vec<u8>>,
    dirs: HashMap<String, Vec<String>>,
}

static STORE: OnceLock<InMemoryJarStore> = OnceLock::new();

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

fn register_dir_chain(
    dir_sets: &mut HashMap<String, BTreeSet<String>>,
    dir_path: &str,
) {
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

    let mut files: HashMap<String, Vec<u8>> = HashMap::with_capacity(archive.len());
    let mut dir_sets: HashMap<String, BTreeSet<String>> = HashMap::new();
    dir_sets.insert(String::new(), BTreeSet::new());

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
            files.insert(norm, buf);
        }
    }

    let dirs = dir_sets
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect();

    Ok(InMemoryJarStore { files, dirs })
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
    0
}

#[no_mangle]
pub extern "system" fn Java_cc_astralclient_bootstrap_AstralGuardNative_isReady(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    if STORE.get().is_some() {
        JNI_TRUE
    } else {
        JNI_FALSE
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
    store.files.get(&norm).map(|b| b.len() as jlong).unwrap_or(-1)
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
    let Some(bytes) = store.files.get(&norm) else {
        return std::ptr::null_mut();
    };
    match env.byte_array_from_slice(bytes) {
        Ok(arr) => arr.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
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
