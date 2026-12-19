use crate::mc_runtime::PreparedRuntime;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use jni::objects::{JByteArray, JClass, JObject, JObjectArray, JString, JValue};
use jni::sys::{jboolean, jbyteArray, jint, jlong, jobject, jobjectArray, JNI_FALSE, JNI_OK, JNI_TRUE};
use jni::{JNIEnv, JavaVM, NativeMethod};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::ffi::{c_char, c_void, CStr, CString};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::Duration;
use zeroize::Zeroize;

#[cfg(windows)]
use windows_sys::Win32::System::Diagnostics::Debug::{
    CheckRemoteDebuggerPresent, IsDebuggerPresent,
};
#[cfg(windows)]
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryW, SetDllDirectoryW,
};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::GetCurrentProcess;

include!(concat!(env!("OUT_DIR"), "/boot_bundle.rs"));

const SHIELD_KEY_ENTRY: &str = "META-INF/.astral.k";
const TARGET_DISCOVERER: &str = "net/fabricmc/loader/impl/discovery/ModDiscoverer";

const JVMTI_VERSION_1_2: jint = 0x3001_0200;
const JVMTI_ENABLE: jint = 1;
const JVMTI_DISABLE: jint = 0;
const JVMTI_EVENT_CLASS_FILE_LOAD_HOOK: jint = 54;

#[derive(Serialize, Deserialize)]
struct HostLaunchSpec {
    runtime: PreparedRuntime,
    launch_token: String,
    backend_url: String,
    pinned_pubkey_hex: Option<String>,
    game_dir: String,
    jvm_args: String,
}

pub const HOST_MODE_ENV: &str = "ASTRAL_HOST_MODE";
const HOST_KEY_ENV: &str = "ASTRAL_HOST_KEY";

pub struct PendingJvmLaunch {
    pub runtime: PreparedRuntime,
    pub launch_token: String,
    pub backend_url: String,
    pub pinned_pubkey_hex: Option<String>,
    pub payload_bytes: Vec<u8>,
    pub game_dir: String,
    pub jvm_args: String,
}

/// Spawns a clean, headless child instance of `astral-loader.exe` (zero `eframe`/`winit`/`OpenGL`/COM
/// state so Minecraft 26.4.1's SDL3 + Vulkan window initializes without any Win32/WGL deadlock),
/// streaming the ChaCha20-Poly1305 encrypted launch spec + client JAR strictly over an anonymous
/// inherited stdin pipe (invisible in `\\.\pipe\`, zero Astral files on disk).
pub fn spawn_clean_host_process(
    mut pending: PendingJvmLaunch,
) -> Result<(Child, PathBuf), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Failed resolving loader executable path: {e}"))?;

    let spec = HostLaunchSpec {
        runtime: pending.runtime,
        launch_token: pending.launch_token,
        backend_url: pending.backend_url,
        pinned_pubkey_hex: pending.pinned_pubkey_hex,
        game_dir: pending.game_dir,
        jvm_args: pending.jvm_args,
    };
    let mut meta_json = serde_json::to_vec(&spec)
        .map_err(|e| format!("Failed serializing launch spec: {e}"))?;

    let mut plain = Vec::with_capacity(4 + meta_json.len() + pending.payload_bytes.len());
    plain.extend_from_slice(&(meta_json.len() as u32).to_be_bytes());
    plain.extend_from_slice(&meta_json);
    plain.extend_from_slice(&pending.payload_bytes);
    meta_json.zeroize();
    pending.payload_bytes.zeroize();

    let mut key_bytes = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut key_bytes);
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
    let mut ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plain,
                aad: b"astral-host-v1",
            },
        )
        .map_err(|_| "Failed encrypting in-memory launch payload".to_string())?;
    plain.zeroize();

    let mut key_nonce_hex = format!("{}{}", hex::encode(key_bytes), hex::encode(nonce_bytes));
    key_bytes.zeroize();
    nonce_bytes.zeroize();

    let data_dir = crate::launcher::loader_data_dir();
    let log_path = data_dir.join("last_launch.log");
    let _ = fs::write(&log_path, b"");

    let mut cmd = Command::new(&exe);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env(HOST_MODE_ENV, "1")
        .env(HOST_KEY_ENV, &key_nonce_hex);
    key_nonce_hex.zeroize();

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed starting clean game host process: {e}"))?;

    let Some(mut stdin) = child.stdin.take() else {
        ct.zeroize();
        let _ = child.kill();
        return Err("Failed acquiring anonymous host pipe".to_string());
    };

    thread::spawn(move || {
        let len_hdr = (ct.len() as u32).to_be_bytes();
        let _ = stdin.write_all(&len_hdr);
        let _ = stdin.write_all(&ct);
        let _ = stdin.flush();
        drop(stdin);
        ct.zeroize();
    });

    Ok((child, log_path))
}

/// Entry point for the clean headless child process (`ASTRAL_HOST_MODE=1`).
/// Runs BEFORE `eframe`/`winit`/`OpenGL` is ever touched.
pub fn run_host_mode() -> i32 {
    let res = (|| -> Result<(), String> {
        let mut key_hex = std::env::var(HOST_KEY_ENV)
            .map_err(|_| "Missing host transport key".to_string())?;
        std::env::remove_var(HOST_KEY_ENV);

        let mut raw_kn = hex::decode(key_hex.trim())
            .map_err(|_| "Invalid host transport key".to_string())?;
        key_hex.zeroize();
        if raw_kn.len() != 44 {
            raw_kn.zeroize();
            return Err("Invalid host transport key length".to_string());
        }
        let mut key_bytes = [0u8; 32];
        let mut nonce_bytes = [0u8; 12];
        key_bytes.copy_from_slice(&raw_kn[..32]);
        nonce_bytes.copy_from_slice(&raw_kn[32..44]);
        raw_kn.zeroize();

        let mut stdin = std::io::stdin().lock();
        let mut len_buf = [0u8; 4];
        stdin
            .read_exact(&mut len_buf)
            .map_err(|_| "Failed reading host payload header".to_string())?;
        let ct_len = u32::from_be_bytes(len_buf) as usize;
        if ct_len == 0 || ct_len > 256 * 1024 * 1024 {
            key_bytes.zeroize();
            nonce_bytes.zeroize();
            return Err("Invalid host payload length".to_string());
        }
        let mut ct = vec![0u8; ct_len];
        stdin
            .read_exact(&mut ct)
            .map_err(|_| "Failed reading host payload".to_string())?;
        drop(stdin);

        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key_bytes));
        let plain_res = cipher.decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &ct,
                aad: b"astral-host-v1",
            },
        );
        key_bytes.zeroize();
        nonce_bytes.zeroize();
        ct.zeroize();

        let mut plain = plain_res.map_err(|_| "Host payload decryption failed".to_string())?;
        if plain.len() < 4 {
            plain.zeroize();
            return Err("Corrupted host payload".to_string());
        }
        let meta_len = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]) as usize;
        if plain.len() < 4 + meta_len {
            plain.zeroize();
            return Err("Truncated host metadata".to_string());
        }
        let spec: HostLaunchSpec = serde_json::from_slice(&plain[4..4 + meta_len])
            .map_err(|_| "Invalid host metadata".to_string())?;
        let payload_bytes = plain[4 + meta_len..].to_vec();
        plain.zeroize();

        launch_in_process(PendingJvmLaunch {
            runtime: spec.runtime,
            launch_token: spec.launch_token,
            backend_url: spec.backend_url,
            pinned_pubkey_hex: spec.pinned_pubkey_hex,
            payload_bytes,
            game_dir: spec.game_dir,
            jvm_args: spec.jvm_args,
        })
    })();

    match res {
        Ok(()) => 0,
        Err(err) => {
            let _ = fs::write(
                crate::launcher::loader_data_dir().join("last_error.log"),
                &err,
            );
            1
        }
    }
}

struct EncryptedEntry {
    nonce: [u8; 12],
    ciphertext: Vec<u8>,
    plain_len: usize,
}

struct InMemoryJarStore {
    ram_key: [u8; 32],
    shield_key: u64,
    gate_token: i64,
    files: HashMap<String, EncryptedEntry>,
    dirs: HashMap<String, Vec<String>>,
}

static STORE: OnceLock<InMemoryJarStore> = OnceLock::new();
static HOOK_DONE: AtomicBool = AtomicBool::new(false);
static WATCHDOG_STARTED: AtomicBool = AtomicBool::new(false);
static POISON_MASK: AtomicU64 = AtomicU64::new(0);

#[inline(never)]
fn native_shield_mask() -> u64 {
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

fn decrypt_boot_class(enc: &[u8], salt: u64) -> Vec<u8> {
    let seed = BOOT_KEY_A ^ BOOT_KEY_B;
    let mut out = Vec::with_capacity(enc.len());
    let mut state = splitmix64(seed ^ salt);
    for (i, &b) in enc.iter().enumerate() {
        if i % 8 == 0 {
            state = splitmix64(state.wrapping_add(i as u64));
        }
        let k = ((state >> ((i % 8) * 8)) & 0xFF) as u8;
        out.push(b ^ k);
    }
    out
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
        zip::ZipArchive::new(cursor).map_err(|_| "Client package verification failed".to_string())?;

    let mut ram_key = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut ram_key);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&ram_key));

    let mut gate_bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut gate_bytes);
    let mut gate_token = i64::from_ne_bytes(gate_bytes);
    if gate_token == 0 {
        gate_token = 0x5A3C_71E9_2B4D_80F1u64 as i64;
    }

    let mut files: HashMap<String, EncryptedEntry> = HashMap::with_capacity(archive.len());
    let mut dir_sets: HashMap<String, BTreeSet<String>> = HashMap::new();
    dir_sets.insert(String::new(), BTreeSet::new());

    let mut shield_key: u64 = 0;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|_| "Failed reading client package entry".to_string())?;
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
                .map_err(|_| "Failed unpacking client entry".to_string())?;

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
                .map_err(|_| "Failed sealing client RAM entry".to_string())?;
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
        gate_token,
        files,
        dirs,
    })
}

#[cfg(windows)]
fn is_debugger_attached_fast() -> bool {
    unsafe { IsDebuggerPresent() != 0 }
}

#[cfg(not(windows))]
fn is_debugger_attached_fast() -> bool {
    false
}

fn start_watchdog() {
    if WATCHDOG_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = thread::Builder::new()
        .name("astral-native-wd".to_string())
        .spawn(|| loop {
            if is_debugger_attached() {
                POISON_MASK.store(0x517C_C1B7_2722_0A95u64, Ordering::Relaxed);
            }
            thread::sleep(Duration::from_millis(500));
        });
}

fn verified_store(gate: jlong) -> Option<&'static InMemoryJarStore> {
    let store = STORE.get()?;
    if gate == 0
        || gate != store.gate_token
        || POISON_MASK.load(Ordering::Relaxed) != 0
        || is_debugger_attached_fast()
    {
        return None;
    }
    Some(store)
}

extern "system" fn jni_derive_key(_env: JNIEnv, _class: JClass, salt: jlong) -> jlong {
    let Some(store) = STORE.get() else {
        return splitmix64((salt as u64) ^ 0xDEAD_BEEF_CAFE_BABEu64) as jlong;
    };
    let tamper_poison: u64 =
        if POISON_MASK.load(Ordering::Relaxed) != 0 || is_debugger_attached_fast() {
            0xBAAD_F00D_1337_C0DEu64
        } else {
            0u64
        };
    splitmix64((salt as u64) ^ store.shield_key ^ tamper_poison) as jlong
}

extern "system" fn jni_runtime_mask(_env: JNIEnv, _class: JClass) -> jlong {
    if STORE.get().is_none() {
        return 0x517C_C1B7_2722_0A95u64 as jlong;
    }
    let p = POISON_MASK.load(Ordering::Relaxed);
    if p != 0 || is_debugger_attached_fast() {
        0x517C_C1B7_2722_0A95u64 as jlong
    } else {
        0
    }
}

extern "system" fn jni_is_ready(_env: JNIEnv, _class: JClass, gate: jlong) -> jboolean {
    if verified_store(gate).is_some() {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

extern "system" fn jni_exists(
    mut env: JNIEnv,
    _class: JClass,
    gate: jlong,
    path: JString,
) -> jboolean {
    let Some(store) = verified_store(gate) else {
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

extern "system" fn jni_is_directory(
    mut env: JNIEnv,
    _class: JClass,
    gate: jlong,
    path: JString,
) -> jboolean {
    let Some(store) = verified_store(gate) else {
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

extern "system" fn jni_get_size(
    mut env: JNIEnv,
    _class: JClass,
    gate: jlong,
    path: JString,
) -> jlong {
    let Some(store) = verified_store(gate) else {
        return -1;
    };
    let Ok(raw) = env.get_string(&path) else {
        return -1;
    };
    let norm = normalize_path(&raw.to_string_lossy());
    match store.files.get(&norm) {
        Some(entry) => entry.plain_len as jlong,
        None => -1,
    }
}

extern "system" fn jni_read_entry(
    mut env: JNIEnv,
    _class: JClass,
    gate: jlong,
    path: JString,
) -> jbyteArray {
    let Some(store) = verified_store(gate) else {
        return std::ptr::null_mut();
    };
    let Ok(raw) = env.get_string(&path) else {
        return std::ptr::null_mut();
    };
    let norm = normalize_path(&raw.to_string_lossy());
    let Some(entry) = store.files.get(&norm) else {
        return std::ptr::null_mut();
    };

    let cipher = ChaCha20Poly1305::new(Key::from_slice(&store.ram_key));
    let Ok(mut plain) = cipher.decrypt(
        Nonce::from_slice(&entry.nonce),
        Payload {
            msg: &entry.ciphertext,
            aad: norm.as_bytes(),
        },
    ) else {
        return std::ptr::null_mut();
    };

    let arr = env.byte_array_from_slice(&plain);
    plain.zeroize();
    match arr {
        Ok(a) => a.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

extern "system" fn jni_list_dir(
    mut env: JNIEnv,
    _class: JClass,
    gate: jlong,
    path: JString,
) -> jobjectArray {
    let Some(store) = verified_store(gate) else {
        return std::ptr::null_mut();
    };
    let Ok(raw) = env.get_string(&path) else {
        return std::ptr::null_mut();
    };
    let norm = normalize_path(&raw.to_string_lossy());
    let Some(children) = store.dirs.get(&norm) else {
        return std::ptr::null_mut();
    };
    let Ok(string_class) = env.find_class("java/lang/String") else {
        return std::ptr::null_mut();
    };
    let Ok(arr): Result<JObjectArray, _> =
        env.new_object_array(children.len() as i32, string_class, JObject::null())
    else {
        return std::ptr::null_mut();
    };
    for (idx, child) in children.iter().enumerate() {
        if let Ok(jstr) = env.new_string(child) {
            let _ = env.set_object_array_element(&arr, idx as i32, jstr);
        }
    }
    arr.into_raw()
}

// --- Minimal JVMTI 1.2 FFI (verified against JDK 25 jvmti.h) ---

type JvmtiEnv = *const *const *const c_void;

type JvmtiSetEventNotificationModeFn =
    unsafe extern "system" fn(JvmtiEnv, jint, jint, jobject) -> jint;
type JvmtiAllocateFn = unsafe extern "system" fn(JvmtiEnv, jlong, *mut *mut u8) -> jint;
type JvmtiSetEventCallbacksFn = unsafe extern "system" fn(JvmtiEnv, *const c_void, jint) -> jint;

unsafe fn jvmti_set_event_notification_mode(
    jvmti: JvmtiEnv,
    mode: jint,
    event_type: jint,
) -> jint {
    // jvmtiInterface_1_ slot 2 -> 0-based index 1
    let vtable = *jvmti;
    let f: JvmtiSetEventNotificationModeFn = std::mem::transmute(*vtable.add(1));
    f(jvmti, mode, event_type, std::ptr::null_mut())
}

unsafe fn jvmti_allocate(jvmti: JvmtiEnv, size: jlong, mem_ptr: *mut *mut u8) -> jint {
    // jvmtiInterface_1_ slot 46 -> 0-based index 45
    let vtable = *jvmti;
    let f: JvmtiAllocateFn = std::mem::transmute(*vtable.add(45));
    f(jvmti, size, mem_ptr)
}

unsafe fn jvmti_set_event_callbacks(
    jvmti: JvmtiEnv,
    callbacks: *const c_void,
    size_of_callbacks: jint,
) -> jint {
    // jvmtiInterface_1_ slot 122 -> 0-based index 121
    let vtable = *jvmti;
    let f: JvmtiSetEventCallbacksFn = std::mem::transmute(*vtable.add(121));
    f(jvmti, callbacks, size_of_callbacks)
}

unsafe extern "system" fn on_class_file_load_hook(
    jvmti_env: JvmtiEnv,
    jni_env_raw: *mut jni::sys::JNIEnv,
    _class_being_redefined: jni::sys::jclass,
    _loader: jobject,
    name: *const c_char,
    _protection_domain: jobject,
    class_data_len: jint,
    class_data: *const u8,
    new_class_data_len: *mut jint,
    new_class_data: *mut *mut u8,
) {
    if name.is_null() || class_data.is_null() || class_data_len <= 0 {
        return;
    }
    let Ok(name_str) = CStr::from_ptr(name).to_str() else {
        return;
    };
    if name_str != TARGET_DISCOVERER {
        return;
    }
    if HOOK_DONE.swap(true, Ordering::SeqCst) {
        return;
    }

    let Ok(mut env) = JNIEnv::from_raw(jni_env_raw) else {
        return;
    };
    let slice = std::slice::from_raw_parts(class_data, class_data_len as usize);
    let Ok(raw_arr) = env.byte_array_from_slice(slice) else {
        return;
    };
    let Ok(hook_cls) = env.find_class("cc/astralclient/bootstrap/MemHook") else {
        let _ = env.exception_clear();
        return;
    };
    let res = env.call_static_method(
        hook_cls,
        "tx",
        "([B)[B",
        &[JValue::Object(&JObject::from(raw_arr))],
    );
    let Ok(val) = res else {
        let _ = env.exception_clear();
        return;
    };
    let Ok(out_obj) = val.l() else {
        return;
    };
    if out_obj.is_null() {
        return;
    }
    let out_arr = JByteArray::from(out_obj);
    let Ok(transformed) = env.convert_byte_array(out_arr) else {
        let _ = env.exception_clear();
        return;
    };
    if transformed.is_empty() {
        return;
    }

    let mut buf: *mut u8 = std::ptr::null_mut();
    if jvmti_allocate(jvmti_env, transformed.len() as jlong, &mut buf) == 0 && !buf.is_null() {
        std::ptr::copy_nonoverlapping(transformed.as_ptr(), buf, transformed.len());
        *new_class_data = buf;
        *new_class_data_len = transformed.len() as jint;
    }

    // Immediately disable the hook once ModDiscoverer has been patched (zero overhead for MC).
    let _ = jvmti_set_event_notification_mode(
        jvmti_env,
        JVMTI_DISABLE,
        JVMTI_EVENT_CLASS_FILE_LOAD_HOOK,
    );
}

fn install_jvmti_hook(vm_ptr: *mut jni::sys::JavaVM) -> Result<(), String> {
    unsafe {
        let get_env = (**vm_ptr)
            .GetEnv
            .ok_or_else(|| "JVM GetEnv unavailable".to_string())?;
        let mut jvmti_raw: *mut c_void = std::ptr::null_mut();
        let rc = get_env(vm_ptr, &mut jvmti_raw, JVMTI_VERSION_1_2);
        if rc != JNI_OK || jvmti_raw.is_null() {
            return Err(format!("Failed obtaining JVMTI environment ({rc})"));
        }
        let jvmti = jvmti_raw as JvmtiEnv;

        // jvmtiEventCallbacks has 39 pointer slots (events 50..=88); slot 54 = index 4.
        let mut callbacks = [std::ptr::null::<c_void>(); 39];
        callbacks[4] = on_class_file_load_hook as *const c_void;
        let cb_size = std::mem::size_of_val(&callbacks) as jint;

        let rc_cb = jvmti_set_event_callbacks(jvmti, callbacks.as_ptr() as *const c_void, cb_size);
        if rc_cb != 0 {
            return Err(format!("JVMTI callback setup failed ({rc_cb})"));
        }
        let rc_en = jvmti_set_event_notification_mode(
            jvmti,
            JVMTI_ENABLE,
            JVMTI_EVENT_CLASS_FILE_LOAD_HOOK,
        );
        if rc_en != 0 {
            return Err(format!("JVMTI event enable failed ({rc_en})"));
        }
    }
    Ok(())
}

fn register_mem_fs_provider(env: &mut JNIEnv) -> Result<(), String> {
    let fsp_cls = env
        .find_class("java/nio/file/spi/FileSystemProvider")
        .map_err(|_| "Failed resolving FileSystemProvider".to_string())?;

    // Trigger default provider initialization first ([file, jar, jrt])
    let existing = env
        .call_static_method(
            &fsp_cls,
            "installedProviders",
            "()Ljava/util/List;",
            &[],
        )
        .and_then(|v| v.l())
        .map_err(|_| "Failed initializing FileSystemProvider list".to_string())?;

    let list_cls = env
        .find_class("java/util/ArrayList")
        .map_err(|_| "Failed resolving ArrayList".to_string())?;
    let mutable_list = env
        .new_object(
            list_cls,
            "(Ljava/util/Collection;)V",
            &[JValue::Object(&existing)],
        )
        .map_err(|_| "Failed cloning provider list".to_string())?;

    let memfs_cls = env
        .find_class("cc/astralclient/bootstrap/MemFs")
        .map_err(|_| "Failed resolving MemFs".to_string())?;
    let memfs_inst = env
        .get_static_field(&memfs_cls, "I", "Lcc/astralclient/bootstrap/MemFs;")
        .and_then(|v| v.l())
        .map_err(|_| "Failed reading MemFs singleton".to_string())?;

    env.call_method(
        &mutable_list,
        "add",
        "(Ljava/lang/Object;)Z",
        &[JValue::Object(&memfs_inst)],
    )
    .map_err(|_| "Failed appending MemFs provider".to_string())?;

    let collections_cls = env
        .find_class("java/util/Collections")
        .map_err(|_| "Failed resolving Collections".to_string())?;
    let unmod = env
        .call_static_method(
            collections_cls,
            "unmodifiableList",
            "(Ljava/util/List;)Ljava/util/List;",
            &[JValue::Object(&mutable_list)],
        )
        .and_then(|v| v.l())
        .map_err(|_| "Failed freezing provider list".to_string())?;

    env.set_static_field(
        &fsp_cls,
        (&fsp_cls, "installedProviders", "Ljava/util/List;"),
        JValue::Object(&unmod),
    )
    .map_err(|_| "Failed registering in-memory FileSystemProvider".to_string())?;

    Ok(())
}

fn define_bootstrap_classes(env: &mut JNIEnv, gate_token: i64) -> Result<(), String> {
    let null_loader = JObject::null();
    let mut guard_class: Option<JClass> = None;

    for &(class_name, salt, enc_bytes) in BOOT_ENTRIES {
        let mut plain = decrypt_boot_class(enc_bytes, salt);
        let res = env.define_class(class_name, &null_loader, &plain);
        plain.zeroize();
        let cls = res.map_err(|_| "Failed initializing in-memory bootstrap".to_string())?;
        if class_name == "cc/astralclient/bootstrap/AstralGuardNative" {
            guard_class = Some(cls);
        }
    }

    let guard_cls = guard_class.ok_or_else(|| "Missing native bridge class".to_string())?;
    let methods = [
        NativeMethod {
            name: "deriveKey".into(),
            sig: "(J)J".into(),
            fn_ptr: jni_derive_key as *mut c_void,
        },
        NativeMethod {
            name: "r".into(),
            sig: "()J".into(),
            fn_ptr: jni_runtime_mask as *mut c_void,
        },
        NativeMethod {
            name: "a".into(),
            sig: "(J)Z".into(),
            fn_ptr: jni_is_ready as *mut c_void,
        },
        NativeMethod {
            name: "b".into(),
            sig: "(JLjava/lang/String;)Z".into(),
            fn_ptr: jni_exists as *mut c_void,
        },
        NativeMethod {
            name: "c".into(),
            sig: "(JLjava/lang/String;)Z".into(),
            fn_ptr: jni_is_directory as *mut c_void,
        },
        NativeMethod {
            name: "d".into(),
            sig: "(JLjava/lang/String;)J".into(),
            fn_ptr: jni_get_size as *mut c_void,
        },
        NativeMethod {
            name: "e".into(),
            sig: "(JLjava/lang/String;)[B".into(),
            fn_ptr: jni_read_entry as *mut c_void,
        },
        NativeMethod {
            name: "f".into(),
            sig: "(JLjava/lang/String;)[Ljava/lang/String;".into(),
            fn_ptr: jni_list_dir as *mut c_void,
        },
    ];

    env.register_native_methods(&guard_cls, &methods)
        .map_err(|_| "Failed registering native bridge methods".to_string())?;

    env.set_static_field(&guard_cls, (&guard_cls, "g", "J"), JValue::Long(gate_token))
        .map_err(|_| "Failed sealing native bridge gate".to_string())?;

    start_watchdog();
    env.call_static_method(&guard_cls, "syncMask", "()V", &[])
        .map_err(|_| "Failed syncing native bridge mask".to_string())?;

    Ok(())
}

#[cfg(windows)]
fn resolve_jvm_dll(java_exe: &Path) -> Result<(PathBuf, PathBuf), String> {
    let bin_dir = java_exe
        .parent()
        .ok_or_else(|| "Invalid Java runtime path".to_string())?
        .to_path_buf();
    let server_dll = bin_dir.join("server").join("jvm.dll");
    if server_dll.exists() {
        return Ok((bin_dir, server_dll));
    }
    let client_dll = bin_dir.join("client").join("jvm.dll");
    if client_dll.exists() {
        return Ok((bin_dir, client_dll));
    }
    Err(format!(
        "jvm.dll not found under {}",
        bin_dir.display()
    ))
}

#[cfg(windows)]
fn create_embedded_jvm(
    java_exe: &Path,
    jvm_options: &[String],
) -> Result<(*mut jni::sys::JavaVM, *mut jni::sys::JNIEnv), String> {
    type CreateJavaVmFn = unsafe extern "system" fn(
        *mut *mut jni::sys::JavaVM,
        *mut *mut c_void,
        *mut c_void,
    ) -> jint;

    let (bin_dir, jvm_dll) = resolve_jvm_dll(java_exe)?;
    let server_dir = bin_dir.join("server");

    // Prepend JRE bin dirs to PATH so jvm.dll's sibling DLLs (vcruntime140, java.dll, etc.) resolve cleanly.
    let prev_path = std::env::var_os("PATH").unwrap_or_default();
    let mut new_path = std::ffi::OsString::new();
    new_path.push(&bin_dir);
    new_path.push(";");
    new_path.push(&server_dir);
    if !prev_path.is_empty() {
        new_path.push(";");
        new_path.push(&prev_path);
    }
    std::env::set_var("PATH", &new_path);

    let bin_wide: Vec<u16> = bin_dir
        .to_string_lossy()
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let dll_wide: Vec<u16> = jvm_dll
        .to_string_lossy()
        .encode_utf16()
        .chain(Some(0))
        .collect();

    let hmod = unsafe {
        SetDllDirectoryW(bin_wide.as_ptr());
        let h = LoadLibraryW(dll_wide.as_ptr());
        SetDllDirectoryW(std::ptr::null());
        h
    };
    if hmod.is_null() {
        return Err(format!("Failed loading JVM library ({})", jvm_dll.display()));
    }

    let sym = CString::new("JNI_CreateJavaVM").unwrap();
    let proc = unsafe { GetProcAddress(hmod, sym.as_ptr() as *const u8) };
    let Some(proc_fn) = proc else {
        return Err("JNI_CreateJavaVM entry point not found".to_string());
    };
    let create_vm: CreateJavaVmFn = unsafe { std::mem::transmute(proc_fn) };

    let c_opts: Vec<CString> = jvm_options
        .iter()
        .filter_map(|s| CString::new(s.as_str()).ok())
        .collect();
    let mut raw_opts: Vec<jni::sys::JavaVMOption> = c_opts
        .iter()
        .map(|cs| jni::sys::JavaVMOption {
            optionString: cs.as_ptr() as *mut c_char,
            extraInfo: std::ptr::null_mut(),
        })
        .collect();

    let mut init_args = jni::sys::JavaVMInitArgs {
        version: jni::sys::JNI_VERSION_1_8,
        nOptions: raw_opts.len() as jint,
        options: raw_opts.as_mut_ptr(),
        ignoreUnrecognized: JNI_TRUE,
    };

    let mut vm_ptr: *mut jni::sys::JavaVM = std::ptr::null_mut();
    let mut env_ptr: *mut c_void = std::ptr::null_mut();
    let rc = unsafe {
        create_vm(
            &mut vm_ptr,
            &mut env_ptr,
            &mut init_args as *mut _ as *mut c_void,
        )
    };
    if rc != JNI_OK || vm_ptr.is_null() || env_ptr.is_null() {
        return Err(format!("Failed starting embedded JVM (code {rc})"));
    }

    Ok((vm_ptr, env_ptr as *mut jni::sys::JNIEnv))
}

#[cfg(not(windows))]
fn create_embedded_jvm(
    _java_exe: &Path,
    _jvm_options: &[String],
) -> Result<(*mut jni::sys::JavaVM, *mut jni::sys::JNIEnv), String> {
    Err("Embedded zero-disk JVM is only supported on Windows".to_string())
}

pub fn launch_in_process(mut pending: PendingJvmLaunch) -> Result<(), String> {
    if is_debugger_attached() {
        pending.payload_bytes.zeroize();
        return Err("Security environment check failed".to_string());
    }

    let store = load_zip_into_store(&pending.payload_bytes)?;
    pending.payload_bytes.zeroize();
    let gate_token = store.gate_token;
    let _ = STORE.set(store);

    let data_dir = crate::launcher::loader_data_dir();
    let (token_file, mask_hex) = crate::launcher::write_sealed_launch_token(&data_dir, &pending.launch_token)?;

    let resolved_game_dir = if !pending.game_dir.trim().is_empty() {
        PathBuf::from(pending.game_dir.trim())
    } else {
        data_dir.join("game")
    };
    let _ = fs::create_dir_all(&resolved_game_dir);
    let _ = std::env::set_current_dir(&resolved_game_dir);

    std::env::set_var(
        crate::obf_str!("ASTRAL_LAUNCH_TOKEN_FILE", 0x33),
        &token_file,
    );
    std::env::set_var(
        crate::obf_str!("ASTRAL_LAUNCH_TOKEN_MASK", 0x45),
        &mask_hex,
    );
    std::env::set_var(
        crate::obf_str!("ASTRAL_BACKEND_URL", 0x58),
        pending.backend_url.trim(),
    );
    std::env::set_var(crate::obf_str!("ASTRAL_HARDENED_MODE", 0x2C), "1");
    std::env::set_var("DISABLE_RTSS_LAYER", "1");
    if let Some(ref pk) = pending.pinned_pubkey_hex {
        if !pk.trim().is_empty() {
            std::env::set_var(crate::obf_str!("ASTRAL_PUBKEY_HEX", 0x71), pk.trim());
        }
    }

    let extra_args = crate::launcher::parse_jvm_args(Some(&pending.jvm_args));
    let has_custom_xmx = extra_args.iter().any(|a| a.starts_with("-Xmx"));

    let mut jvm_options: Vec<String> = Vec::new();
    for arg in [
        "-Xms2G",
        "-Xmx4G",
        "--enable-native-access=ALL-UNNAMED",
        "-XX:+DisableAttachMechanism",
        "-XX:+UnlockExperimentalVMOptions",
        "-XX:+UseG1GC",
        "-XX:G1NewSizePercent=20",
        "-XX:G1ReservePercent=20",
        "-XX:MaxGCPauseMillis=10",
        "-XX:G1HeapRegionSize=32M",
    ] {
        if has_custom_xmx && arg == "-Xmx4G" {
            continue;
        }
        jvm_options.push(arg.to_string());
    }
    for arg in &extra_args {
        jvm_options.push(arg.clone());
    }
    for arg in &pending.runtime.fabric_jvm_args {
        jvm_options.push(arg.clone());
    }

    let add_mods_joined = pending
        .runtime
        .add_mods
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join(";");
    let cp_joined = pending
        .runtime
        .classpath
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join(";");

    jvm_options.push(format!(
        "-Djava.library.path={}",
        pending.runtime.natives_dir.display()
    ));
    jvm_options.push(format!("-Dfabric.addMods={add_mods_joined}"));
    jvm_options.push(format!("-Djava.class.path={cp_joined}"));

    let mc_args: Vec<String> = vec![
        "--version".into(),
        "26.4.1".into(),
        "--gameDir".into(),
        resolved_game_dir.to_string_lossy().into_owned(),
        "--assetsDir".into(),
        pending.runtime.assets_dir.to_string_lossy().into_owned(),
        "--assetIndex".into(),
        pending.runtime.asset_index_id.clone(),
        "--uuid".into(),
        "00000000-0000-0000-0000-000000000000".into(),
        "--accessToken".into(),
        "0".into(),
        "--userType".into(),
        "msa".into(),
        "--username".into(),
        "Player".into(),
    ];

    let java_exe = pending.runtime.java_exe.clone();
    let main_class_internal = pending.runtime.main_class.replace('.', "/");
    let log_path = data_dir.join("last_launch.log");

    // Run JVM creation + Minecraft main loop on a dedicated 4 MiB stack thread (matches java.exe).
    let handle = thread::Builder::new()
        .name("main".to_string())
        .stack_size(4 * 1024 * 1024)
        .spawn(move || -> Result<(), String> {
            let (vm_ptr, env_ptr) = create_embedded_jvm(&java_exe, &jvm_options)?;
            let vm = unsafe { JavaVM::from_raw(vm_ptr) }
                .map_err(|_| "Failed wrapping JVM handle".to_string())?;
            let mut env = unsafe { JNIEnv::from_raw(env_ptr) }
                .map_err(|_| "Failed wrapping JNI environment".to_string())?;

            define_bootstrap_classes(&mut env, gate_token)?;
            register_mem_fs_provider(&mut env)?;

            // Redirect Java stdout/stderr to last_launch.log + bind astralmem:// URL handler
            let hook_cls = env
                .find_class("cc/astralclient/bootstrap/MemHook")
                .map_err(|_| "Failed resolving bootstrap hook".to_string())?;
            let log_jstr = env
                .new_string(log_path.to_string_lossy().as_ref())
                .map_err(|_| "Failed creating log path string".to_string())?;
            env.call_static_method(
                hook_cls,
                "init",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&JObject::from(log_jstr))],
            )
            .map_err(|_| "Failed initializing bootstrap hook".to_string())?;

            // Enable JVMTI ClassFileLoadHook in live phase to patch ModDiscoverer with intact signed PD
            install_jvmti_hook(vm_ptr)?;

            // Build String[] args and invoke Fabric KnotClient.main(String[])
            let str_cls = env
                .find_class("java/lang/String")
                .map_err(|_| "Failed resolving java/lang/String".to_string())?;
            let args_arr = env
                .new_object_array(mc_args.len() as i32, str_cls, JObject::null())
                .map_err(|_| "Failed allocating main args array".to_string())?;
            for (i, a) in mc_args.iter().enumerate() {
                let s = env
                    .new_string(a)
                    .map_err(|_| "Failed allocating arg string".to_string())?;
                env.set_object_array_element(&args_arr, i as i32, s)
                    .map_err(|_| "Failed populating main args".to_string())?;
            }

            let main_cls = env
                .find_class(&main_class_internal)
                .map_err(|_| format!("Failed loading main class {main_class_internal}"))?;
            let invoke_res = env.call_static_method(
                main_cls,
                "main",
                "([Ljava/lang/String;)V",
                &[JValue::Object(&JObject::from(args_arr))],
            );

            if let Err(e) = invoke_res {
                if env.exception_check().unwrap_or(false) {
                    let _ = env.exception_describe();
                    let _ = env.exception_clear();
                }
                return Err(format!("Minecraft failed to start: {e}"));
            }

            // Wait for all non-daemon JVM threads (Minecraft window/game loop) to finish cleanly.
            unsafe {
                let _ = vm.destroy();
            }
            Ok(())
        })
        .map_err(|e| format!("Failed spawning JVM thread: {e}"))?;

    handle
        .join()
        .map_err(|_| "JVM thread panicked".to_string())?
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn live_embedded_jvm_zero_disk_smoke() {
        let java_exe = PathBuf::from(
            r"C:\Program Files\Eclipse Adoptium\jdk-25.0.3.9-hotspot\bin\java.exe",
        );
        let shielded_jar = PathBuf::from(r"D:\JAVA-Projects\Astral\build\libs\astral-1.0.0-shielded.jar");
        let fabric_loader_jar = PathBuf::from(
            r"C:\Users\niceto\AppData\Local\astralclient\AstralLoader\data\runtime\libraries\net\fabricmc\fabric-loader\0.20.1\fabric-loader-0.20.1.jar",
        );
        if !java_exe.exists() || !shielded_jar.exists() || !fabric_loader_jar.exists() {
            eprintln!("Skipping live JVM smoke test (local fixtures missing)");
            return;
        }

        let jar_bytes = fs::read(&shielded_jar).expect("read shielded jar");
        let store = load_zip_into_store(&jar_bytes).expect("load zip into encrypted RAM store");
        assert_ne!(store.shield_key, 0, "shield_key must be extracted from META-INF/.astral.k");
        assert!(
            !store.files.contains_key(SHIELD_KEY_ENTRY),
            "META-INF/.astral.k must be stripped from RAM store"
        );
        let gate_token = store.gate_token;
        let _ = STORE.set(store);

        let opts = vec![
            "--enable-native-access=ALL-UNNAMED".to_string(),
            format!("-Djava.class.path={}", fabric_loader_jar.display()),
        ];
        let (vm_ptr, env_ptr) = create_embedded_jvm(&java_exe, &opts).expect("JNI_CreateJavaVM");
        let mut env = unsafe { JNIEnv::from_raw(env_ptr) }.expect("JNIEnv::from_raw");

        define_bootstrap_classes(&mut env, gate_token).expect("define_bootstrap_classes");
        register_mem_fs_provider(&mut env).expect("register_mem_fs_provider");

        // Bind URL handler without redirecting test stdout
        let url_cls = env.find_class("cc/astralclient/bootstrap/MemUrl").expect("find MemUrl");
        env.call_static_method(url_cls, "bind", "()V", &[])
            .expect("MemUrl.bind");

        install_jvmti_hook(vm_ptr).expect("install_jvmti_hook");

        // 1. Verify AstralGuardNative public methods + Bootstrap ClassLoader (null)
        let guard_cls = env
            .find_class("cc/astralclient/bootstrap/AstralGuardNative")
            .expect("find AstralGuardNative");
        let cl = env
            .call_method(&guard_cls, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])
            .expect("getClassLoader")
            .l()
            .unwrap();
        assert!(cl.is_null(), "AstralGuardNative must live in Bootstrap ClassLoader (null)");

        let mask = env
            .call_static_method(&guard_cls, "runtimeMask", "()J", &[])
            .expect("runtimeMask")
            .j()
            .unwrap();
        assert_eq!(mask, 0, "runtimeMask() must return 0 in clean runtime");

        let derived = env
            .call_static_method(&guard_cls, "deriveKey", "(J)J", &[JValue::Long(42)])
            .expect("deriveKey")
            .j()
            .unwrap();
        let poisoned = splitmix64(42u64 ^ 0xDEAD_BEEF_CAFE_BABEu64) as i64;
        assert_ne!(derived, poisoned, "deriveKey must use live shield_key");

        // 2. Verify gate_token blocks forged native calls with wrong gate
        let forged_path = env.new_string("fabric.mod.json").unwrap();
        let forged = env
            .call_static_method(
                &guard_cls,
                "e",
                "(JLjava/lang/String;)[B",
                &[JValue::Long(12345), JValue::Object(&JObject::from(forged_path))],
            )
            .expect("call e")
            .l()
            .unwrap();
        assert!(forged.is_null(), "forged gate token must return null");

        // 3. Verify StackWalker blocks direct untrusted call to AstralGuardNative.rd
        let direct_path = env.new_string("fabric.mod.json").unwrap();
        let direct = env
            .call_static_method(
                &guard_cls,
                "rd",
                "(Ljava/lang/String;)[B",
                &[JValue::Object(&JObject::from(direct_path))],
            )
            .expect("call rd")
            .l()
            .unwrap();
        assert!(direct.is_null(), "direct untrusted caller to rd() must be rejected by StackWalker");

        // 4. Verify Paths.get(URI.create("astralmem:/mod/fabric.mod.json")) via installedProviders
        let uri_cls = env.find_class("java/net/URI").unwrap();
        let uri_str = env.new_string("astralmem:/mod/fabric.mod.json").unwrap();
        let uri_obj = env
            .call_static_method(
                &uri_cls,
                "create",
                "(Ljava/lang/String;)Ljava/net/URI;",
                &[JValue::Object(&JObject::from(uri_str))],
            )
            .expect("URI.create")
            .l()
            .unwrap();
        let paths_cls = env.find_class("java/nio/file/Paths").unwrap();
        let path_obj = env
            .call_static_method(
                paths_cls,
                "get",
                "(Ljava/net/URI;)Ljava/nio/file/Path;",
                &[JValue::Object(&uri_obj)],
            )
            .expect("Paths.get(astralmem URI)")
            .l()
            .unwrap();
        let files_cls = env.find_class("java/nio/file/Files").unwrap();
        let mod_json_bytes_obj = env
            .call_static_method(
                &files_cls,
                "readAllBytes",
                "(Ljava/nio/file/Path;)[B",
                &[JValue::Object(&path_obj)],
            )
            .expect("Files.readAllBytes(astralmem:/mod/fabric.mod.json)")
            .l()
            .unwrap();
        let mod_json = env
            .convert_byte_array(JByteArray::from(mod_json_bytes_obj))
            .unwrap();
        let mod_json_str = String::from_utf8_lossy(&mod_json);
        assert!(
            mod_json_str.contains("\"astral\""),
            "fabric.mod.json from RAM must contain astral id"
        );

        // 5. Verify META-INF/.astral.k is NOT readable through astralmem
        let key_uri_str = env.new_string("astralmem:/mod/META-INF/.astral.k").unwrap();
        let key_uri = env
            .call_static_method(
                &uri_cls,
                "create",
                "(Ljava/lang/String;)Ljava/net/URI;",
                &[JValue::Object(&JObject::from(key_uri_str))],
            )
            .unwrap()
            .l()
            .unwrap();
        let paths_cls2 = env.find_class("java/nio/file/Paths").unwrap();
        let key_path = env
            .call_static_method(
                paths_cls2,
                "get",
                "(Ljava/net/URI;)Ljava/nio/file/Path;",
                &[JValue::Object(&key_uri)],
            )
            .unwrap()
            .l()
            .unwrap();
        let link_opt_cls = env.find_class("java/nio/file/LinkOption").unwrap();
        let empty_opts = env
            .new_object_array(0, link_opt_cls, JObject::null())
            .unwrap();
        let key_exists = env
            .call_static_method(
                &files_cls,
                "exists",
                "(Ljava/nio/file/Path;[Ljava/nio/file/LinkOption;)Z",
                &[
                    JValue::Object(&key_path),
                    JValue::Object(&JObject::from(empty_opts)),
                ],
            )
            .unwrap()
            .z()
            .unwrap();
        assert!(!key_exists, "META-INF/.astral.k must not exist in MemFs");

        // 6. Verify astralmem:// URLStreamHandlerFactory works
        let url_obj = env
            .call_method(&uri_obj, "toURL", "()Ljava/net/URL;", &[])
            .expect("URI.toURL")
            .l()
            .unwrap();
        let conn = env
            .call_method(&url_obj, "openConnection", "()Ljava/net/URLConnection;", &[])
            .expect("URL.openConnection")
            .l()
            .unwrap();
        let content_len = env
            .call_method(&conn, "getContentLengthLong", "()J", &[])
            .expect("getContentLengthLong")
            .j()
            .unwrap();
        assert_eq!(content_len as usize, mod_json.len(), "URL handler must return exact mod json length");

        // 7. Verify JVMTI ClassFileLoadHook intercepts signed Fabric ModDiscoverer cleanly
        let disc_cls = env
            .find_class(TARGET_DISCOVERER)
            .expect("ModDiscoverer loaded through JVMTI ClassFileLoadHook");
        assert!(!disc_cls.is_null());
        assert!(
            HOOK_DONE.load(Ordering::SeqCst),
            "JVMTI ClassFileLoadHook must have patched ModDiscoverer"
        );
        // Verify sibling signed class in same package also loads with ZERO SecurityException!
        let resolver_cls = env
            .find_class("net/fabricmc/loader/impl/discovery/ModResolver")
            .expect("ModResolver in same signed package must load without SecurityException");
        assert!(!resolver_cls.is_null());

        println!("ALL 7 ZERO-DISK EMBEDDED JVM CHECKS PASSED!");
    }
}
