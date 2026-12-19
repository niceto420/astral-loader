use reqwest::blocking::Client;
use serde::Deserialize;
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const MC_VERSION: &str = "26.4.1";
const FABRIC_LOADER_VERSION: &str = "0.20.1";
const FABRIC_API_VERSION: &str = "0.170.0+26.4.1";
const VIAFABRICPLUS_VERSION: &str = "5.2.1";

const MOJANG_MANIFEST_URL: &str = "https://piston-meta.mojang.com/mc/game/version_manifest_v2.json";
const FABRIC_PROFILE_URL: &str =
    "https://meta.fabricmc.net/v2/versions/loader/26.4.1/0.20.1/profile/json";
const FABRIC_API_URL: &str = "https://maven.fabricmc.net/net/fabricmc/fabric-api/fabric-api/0.170.0+26.4.1/fabric-api-0.170.0+26.4.1.jar";
const VIAFABRICPLUS_URL: &str =
    "https://repo.viaversion.com/com/viaversion/viafabricplus/5.2.1/viafabricplus-5.2.1.jar";
const ADOPTIUM_JRE25_URL: &str =
    "https://api.adoptium.net/v3/binary/latest/25/ga/windows/x64/jre/hotspot/normal/eclipse";

const EMBEDDED_GUARD_DLL: &[u8] = include_bytes!("../assets/guard/astral_guard.dll");
const EMBEDDED_BOOTSTRAP_JAR: &[u8] = include_bytes!("../assets/guard/astral-bootstrap.jar");

pub struct PreparedRuntime {
    pub java_exe: PathBuf,
    pub classpath: Vec<PathBuf>,
    pub natives_dir: PathBuf,
    pub assets_dir: PathBuf,
    pub asset_index_id: String,
    pub main_class: String,
    pub fabric_jvm_args: Vec<String>,
    pub add_mods: Vec<PathBuf>,
    pub guard_dll: PathBuf,
    pub bootstrap_jar: PathBuf,
}

#[derive(Deserialize)]
struct VersionManifest {
    versions: Vec<VersionEntry>,
}

#[derive(Deserialize)]
struct VersionEntry {
    id: String,
    url: String,
}

#[derive(Deserialize)]
struct MojangVersionJson {
    #[serde(rename = "assetIndex")]
    asset_index: AssetIndexRef,
    downloads: MojangDownloads,
    libraries: Vec<MojangLibrary>,
}

#[derive(Deserialize)]
struct AssetIndexRef {
    id: String,
    sha1: String,
    url: String,
}

#[derive(Deserialize)]
struct MojangDownloads {
    client: DownloadArtifact,
}

#[derive(Deserialize)]
struct DownloadArtifact {
    sha1: String,
    url: String,
    #[serde(default)]
    path: Option<String>,
}

#[derive(Deserialize)]
struct MojangLibrary {
    name: String,
    #[serde(default)]
    downloads: Option<LibraryDownloads>,
    #[serde(default)]
    rules: Option<Vec<LibraryRule>>,
    #[serde(default)]
    natives: Option<HashMap<String, String>>,
}

#[derive(Deserialize)]
struct LibraryDownloads {
    #[serde(default)]
    artifact: Option<DownloadArtifact>,
    #[serde(default)]
    classifiers: Option<HashMap<String, DownloadArtifact>>,
}

#[derive(Deserialize)]
struct LibraryRule {
    action: String,
    #[serde(default)]
    os: Option<RuleOs>,
}

#[derive(Deserialize)]
struct RuleOs {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    arch: Option<String>,
}

#[derive(Deserialize)]
struct FabricProfileJson {
    #[serde(rename = "mainClass")]
    main_class: String,
    #[serde(default)]
    arguments: Option<FabricArguments>,
    libraries: Vec<FabricLibrary>,
}

#[derive(Deserialize)]
struct FabricArguments {
    #[serde(default)]
    jvm: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct FabricLibrary {
    name: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    sha1: Option<String>,
}

#[derive(Deserialize)]
struct AssetIndexFile {
    objects: HashMap<String, AssetObject>,
}

#[derive(Deserialize)]
struct AssetObject {
    hash: String,
    size: u64,
}

fn build_http_client() -> Result<Client, String> {
    Client::builder()
        .timeout(Duration::from_secs(120))
        .connect_timeout(Duration::from_secs(15))
        .user_agent("AstralLoader/26.4.1")
        .build()
        .map_err(|e| format!("Failed creating HTTP client: {e}"))
}

fn sha1_file(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut hasher = Sha1::new();
    let mut buf = [0u8; 16384];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

fn sha256_file(path: &Path) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16384];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

fn unique_tmp_path(dest: &Path) -> PathBuf {
    static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "download".to_string());
    dest.with_file_name(format!("{name}.{pid}.{seq}.tmp"))
}

fn finalize_temp_file(tmp: &Path, dest: &Path, expected_sha1: Option<&str>) -> Result<(), String> {
    let mut last_err = None;
    for attempt in 0..5 {
        let _ = fs::remove_file(dest);
        match fs::rename(tmp, dest) {
            Ok(()) => return Ok(()),
            Err(e) => {
                if let Some(exp) = expected_sha1 {
                    if sha1_file(dest)
                        .map(|got| got.eq_ignore_ascii_case(exp))
                        .unwrap_or(false)
                    {
                        let _ = fs::remove_file(tmp);
                        return Ok(());
                    }
                }
                last_err = Some(e);
                thread::sleep(Duration::from_millis(50 * (attempt + 1)));
            }
        }
    }

    // Fallback for transient Windows Defender locks / rename restrictions
    if fs::copy(tmp, dest).is_ok() {
        let _ = fs::remove_file(tmp);
        if let Some(exp) = expected_sha1 {
            if !sha1_file(dest)
                .map(|got| got.eq_ignore_ascii_case(exp))
                .unwrap_or(false)
            {
                let _ = fs::remove_file(dest);
                return Err(format!(
                    "SHA-1 verification failed after copying {}",
                    dest.display()
                ));
            }
        }
        return Ok(());
    }

    let _ = fs::remove_file(tmp);
    Err(format!(
        "Failed finalizing {}: {}",
        dest.display(),
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_string())
    ))
}

fn download_file_verified(
    http: &Client,
    url: &str,
    dest: &Path,
    expected_sha1: Option<&str>,
) -> Result<(), String> {
    if dest.exists() {
        if let Some(exp) = expected_sha1 {
            if let Some(got) = sha1_file(dest) {
                if got.eq_ignore_ascii_case(exp) {
                    return Ok(());
                }
            }
        } else if fs::metadata(dest).map(|m| m.len() > 0).unwrap_or(false) {
            return Ok(());
        }
    }

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating directory {}: {e}", parent.display()))?;
    }

    let mut last_err = String::new();
    for attempt in 0..4 {
        if attempt > 0 {
            thread::sleep(Duration::from_millis(250 * (attempt as u64)));
        }

        let resp = match http.get(url).send() {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("Download failed ({url}): {e}");
                continue;
            }
        };
        if !resp.status().is_success() {
            let status = resp.status();
            last_err = format!("Download failed ({url}): HTTP {status}");
            if status.is_client_error() && status.as_u16() != 408 && status.as_u16() != 429 {
                break;
            }
            continue;
        }
        let bytes = match resp.bytes() {
            Ok(b) => b,
            Err(e) => {
                last_err = format!("Failed reading response ({url}): {e}");
                continue;
            }
        };

        if let Some(exp) = expected_sha1 {
            let got = hex::encode(Sha1::digest(&bytes));
            if !got.eq_ignore_ascii_case(exp) {
                last_err = format!(
                    "SHA-1 mismatch for {} (expected {exp}, got {got})",
                    dest.display()
                );
                continue;
            }
        }

        let tmp = unique_tmp_path(dest);
        if let Err(e) = fs::write(&tmp, &bytes) {
            let _ = fs::remove_file(&tmp);
            last_err = format!("Failed writing {}: {e}", tmp.display());
            continue;
        }
        match finalize_temp_file(&tmp, dest, expected_sha1) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = e;
                continue;
            }
        }
    }

    Err(last_err)
}

fn rule_allows_windows(rules: &Option<Vec<LibraryRule>>) -> bool {
    let Some(list) = rules else {
        return true;
    };
    if list.is_empty() {
        return true;
    }
    let mut allowed = false;
    for rule in list {
        let matches = match &rule.os {
            None => true,
            Some(os) => {
                let name_ok = os
                    .name
                    .as_deref()
                    .map(|n| n.eq_ignore_ascii_case("windows"))
                    .unwrap_or(true);
                let arch_ok = os
                    .arch
                    .as_deref()
                    .map(|a| a.eq_ignore_ascii_case("x86_64") || a.eq_ignore_ascii_case("amd64"))
                    .unwrap_or(true);
                name_ok && arch_ok
            }
        };
        if matches {
            allowed = rule.action == "allow";
        }
    }
    allowed
}

/// Parses Maven coordinate `group:artifact:version[:classifier]` into `(group:artifact, relative_path)`.
fn maven_coord_to_path(coord: &str) -> Result<(String, String), String> {
    let parts: Vec<&str> = coord.split(':').collect();
    if parts.len() < 3 {
        return Err(format!("Invalid Maven coordinate: {coord}"));
    }
    let group = parts[0];
    let artifact = parts[1];
    let version = parts[2];
    let classifier = parts.get(3).copied();

    let group_path = group.replace('.', "/");
    let filename = match classifier {
        Some(c) if !c.is_empty() => format!("{artifact}-{version}-{c}.jar"),
        _ => format!("{artifact}-{version}.jar"),
    };
    let rel = format!("{group_path}/{artifact}/{version}/{filename}");
    let key = match classifier {
        Some(c) if !c.is_empty() => format!("{group}:{artifact}:{c}"),
        _ => format!("{group}:{artifact}"),
    };
    Ok((key, rel))
}

fn extract_natives_from_jar(jar_path: &Path, natives_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(natives_dir)
        .map_err(|e| format!("Failed creating natives dir: {e}"))?;
    let file = File::open(jar_path)
        .map_err(|e| format!("Failed opening native jar {}: {e}", jar_path.display()))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| format!("Invalid native jar {}: {e}", jar_path.display()))?;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("Failed reading native entry: {e}"))?;
        let name = entry.name().to_string();
        if entry.is_dir() || name.starts_with("META-INF/") {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if !(lower.ends_with(".dll") || lower.ends_with(".so") || lower.ends_with(".dylib")) {
            continue;
        }
        let Some(file_name) = Path::new(&name).file_name() else {
            continue;
        };
        let out_path = natives_dir.join(file_name);
        if out_path.exists() {
            continue;
        }
        let mut out = File::create(&out_path)
            .map_err(|e| format!("Failed creating native {}: {e}", out_path.display()))?;
        io::copy(&mut entry, &mut out)
            .map_err(|e| format!("Failed extracting native {}: {e}", out_path.display()))?;
    }
    Ok(())
}

fn find_java_exe_in_dir(dir: &Path) -> Option<PathBuf> {
    let direct = dir.join("bin").join("java.exe");
    if direct.exists() {
        return Some(direct);
    }
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let candidate = entry.path().join("bin").join("java.exe");
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    None
}

fn ensure_java25(
    http: &Client,
    runtime_dir: &Path,
    progress: &dyn Fn(&str, &str, f32),
) -> Result<PathBuf, String> {
    let jre_dir = runtime_dir.join("jre25");
    if let Some(java) = find_java_exe_in_dir(&jre_dir) {
        return Ok(java);
    }
    if let Some(jdk) = crate::launcher::detect_jdk25() {
        let java = jdk.join("bin").join("java.exe");
        if java.exists() {
            return Ok(java);
        }
    }

    progress("Downloading files", "Downloading Java 25 runtime", 0.34);
    fs::create_dir_all(&jre_dir).map_err(|e| format!("Failed creating JRE dir: {e}"))?;
    let zip_path = runtime_dir.join("jre25.zip");
    download_file_verified(http, ADOPTIUM_JRE25_URL, &zip_path, None)?;

    progress("Downloading files", "Extracting Java 25 runtime", 0.40);
    let file = File::open(&zip_path).map_err(|e| format!("Failed opening JRE zip: {e}"))?;
    let mut archive =
        zip::ZipArchive::new(file).map_err(|e| format!("Invalid JRE 25 archive: {e}"))?;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| format!("Failed reading JRE archive entry: {e}"))?;
        let Some(rel) = entry.enclosed_name().map(PathBuf::from) else {
            continue;
        };
        let out_path = jre_dir.join(rel);
        if entry.is_dir() {
            fs::create_dir_all(&out_path)
                .map_err(|e| format!("Failed creating JRE subdir: {e}"))?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed creating JRE parent dir: {e}"))?;
            }
            let mut out = File::create(&out_path)
                .map_err(|e| format!("Failed writing JRE file: {e}"))?;
            io::copy(&mut entry, &mut out)
                .map_err(|e| format!("Failed extracting JRE file: {e}"))?;
        }
    }
    let _ = fs::remove_file(&zip_path);

    find_java_exe_in_dir(&jre_dir)
        .ok_or_else(|| "Java 25 binary not found after extraction".to_string())
}

fn ensure_guard_files(runtime_dir: &Path) -> Result<(PathBuf, PathBuf), String> {
    let guard_dir = runtime_dir.join("guard");
    fs::create_dir_all(&guard_dir).map_err(|e| format!("Failed creating guard dir: {e}"))?;

    let dll_path = guard_dir.join("astral_guard.dll");
    let jar_path = guard_dir.join("astral-bootstrap.jar");

    let dll_hash = hex::encode(Sha256::digest(EMBEDDED_GUARD_DLL));
    if sha256_file(&dll_path).as_deref() != Some(dll_hash.as_str()) {
        fs::write(&dll_path, EMBEDDED_GUARD_DLL)
            .map_err(|e| format!("Failed writing astral_guard.dll: {e}"))?;
    }

    let jar_hash = hex::encode(Sha256::digest(EMBEDDED_BOOTSTRAP_JAR));
    if sha256_file(&jar_path).as_deref() != Some(jar_hash.as_str()) {
        fs::write(&jar_path, EMBEDDED_BOOTSTRAP_JAR)
            .map_err(|e| format!("Failed writing astral-bootstrap.jar: {e}"))?;
    }

    Ok((dll_path, jar_path))
}

pub fn prepare_runtime(progress: &dyn Fn(&str, &str, f32)) -> Result<PreparedRuntime, String> {
    let runtime_dir = crate::launcher::loader_data_dir().join("runtime");
    fs::create_dir_all(&runtime_dir)
        .map_err(|e| format!("Failed creating runtime directory: {e}"))?;

    let http = build_http_client()?;

    // 1. Java 25
    let java_exe = ensure_java25(&http, &runtime_dir, progress)?;

    // 2. Mojang 26.4.1 version JSON
    progress("Downloading files", "Fetching Minecraft 26.4.1 metadata", 0.42);
    let version_dir = runtime_dir.join("versions").join(MC_VERSION);
    let version_json_path = version_dir.join(format!("{MC_VERSION}.json"));
    if !version_json_path.exists() {
        let manifest: VersionManifest = http
            .get(MOJANG_MANIFEST_URL)
            .send()
            .map_err(|e| format!("Failed fetching Mojang manifest: {e}"))?
            .error_for_status()
            .map_err(|e| format!("Mojang manifest HTTP error: {e}"))?
            .json()
            .map_err(|e| format!("Invalid Mojang manifest JSON: {e}"))?;

        let entry = manifest
            .versions
            .into_iter()
            .find(|v| v.id == MC_VERSION)
            .ok_or_else(|| format!("Minecraft {MC_VERSION} not found in Mojang manifest"))?;

        download_file_verified(&http, &entry.url, &version_json_path, None)?;
    }

    let mc_json: MojangVersionJson = serde_json::from_str(
        &fs::read_to_string(&version_json_path)
            .map_err(|e| format!("Failed reading version JSON: {e}"))?,
    )
    .map_err(|e| format!("Invalid Minecraft version JSON: {e}"))?;

    // 3. Minecraft client JAR
    progress("Downloading files", "Verifying Minecraft 26.4.1 client", 0.45);
    let client_jar = version_dir.join(format!("{MC_VERSION}.jar"));
    download_file_verified(
        &http,
        &mc_json.downloads.client.url,
        &client_jar,
        Some(&mc_json.downloads.client.sha1),
    )?;

    // 4. Fabric profile JSON
    let fabric_json_path = runtime_dir
        .join("versions")
        .join(format!("fabric-{FABRIC_LOADER_VERSION}-{MC_VERSION}.json"));
    if !fabric_json_path.exists() {
        download_file_verified(&http, FABRIC_PROFILE_URL, &fabric_json_path, None)?;
    }
    let fabric_json: FabricProfileJson = serde_json::from_str(
        &fs::read_to_string(&fabric_json_path)
            .map_err(|e| format!("Failed reading Fabric profile JSON: {e}"))?,
    )
    .map_err(|e| format!("Invalid Fabric profile JSON: {e}"))?;

    // 5. Libraries (Fabric first so Fabric's ASM/Mixin take precedence over Mojang's)
    progress("Downloading files", "Preparing libraries", 0.48);
    let libs_dir = runtime_dir.join("libraries");
    let natives_dir = runtime_dir.join("natives").join(MC_VERSION);
    fs::create_dir_all(&natives_dir)
        .map_err(|e| format!("Failed creating natives dir: {e}"))?;

    let mut classpath: Vec<PathBuf> = Vec::new();
    let mut seen_coords: HashSet<String> = HashSet::new();

    for lib in &fabric_json.libraries {
        let (key, rel) = maven_coord_to_path(&lib.name)?;
        if !seen_coords.insert(key) {
            continue;
        }
        let base_url = lib
            .url
            .as_deref()
            .unwrap_or("https://maven.fabricmc.net/")
            .trim_end_matches('/');
        let url = format!("{base_url}/{rel}");
        let dest = libs_dir.join(&rel);
        download_file_verified(&http, &url, &dest, lib.sha1.as_deref())?;
        classpath.push(dest);
    }

    for lib in &mc_json.libraries {
        if !rule_allows_windows(&lib.rules) {
            continue;
        }
        let (key, fallback_rel) = maven_coord_to_path(&lib.name)?;
        if let Some(dls) = &lib.downloads {
            if let Some(art) = &dls.artifact {
                if seen_coords.insert(key.clone()) {
                    let rel = art.path.as_deref().unwrap_or(&fallback_rel);
                    let dest = libs_dir.join(rel);
                    download_file_verified(&http, &art.url, &dest, Some(&art.sha1))?;
                    if lib.name.contains("natives-windows") {
                        let _ = extract_natives_from_jar(&dest, &natives_dir);
                    }
                    classpath.push(dest);
                }
            }
            if let (Some(natives_map), Some(classifiers)) = (&lib.natives, &dls.classifiers) {
                if let Some(classifier_key) = natives_map.get("windows") {
                    let resolved_key = classifier_key.replace("${arch}", "64");
                    if let Some(nat_art) = classifiers.get(&resolved_key) {
                        let rel = nat_art
                            .path
                            .as_deref()
                            .unwrap_or(&fallback_rel);
                        let dest = libs_dir.join(rel);
                        download_file_verified(&http, &nat_art.url, &dest, Some(&nat_art.sha1))?;
                        extract_natives_from_jar(&dest, &natives_dir)?;
                    }
                }
            }
        }
    }

    classpath.push(client_jar);

    // 6. Required public mods (Fabric API + ViaFabricPlus)
    progress("Downloading files", "Preparing Fabric API & ViaFabricPlus", 0.54);
    let mods_dir = runtime_dir.join("mods");
    fs::create_dir_all(&mods_dir).map_err(|e| format!("Failed creating runtime mods dir: {e}"))?;

    let fabric_api_jar = mods_dir.join(format!("fabric-api-{FABRIC_API_VERSION}.jar"));
    download_file_verified(&http, FABRIC_API_URL, &fabric_api_jar, None)?;

    let vfp_jar = mods_dir.join(format!("viafabricplus-{VIAFABRICPLUS_VERSION}.jar"));
    download_file_verified(&http, VIAFABRICPLUS_URL, &vfp_jar, None)?;

    let add_mods = vec![fabric_api_jar, vfp_jar];

    // 7. Assets (parallel download of missing objects)
    let assets_dir = runtime_dir.join("assets");
    let asset_index_path = assets_dir
        .join("indexes")
        .join(format!("{}.json", mc_json.asset_index.id));
    download_file_verified(
        &http,
        &mc_json.asset_index.url,
        &asset_index_path,
        Some(&mc_json.asset_index.sha1),
    )?;

    let asset_index: AssetIndexFile = serde_json::from_str(
        &fs::read_to_string(&asset_index_path)
            .map_err(|e| format!("Failed reading asset index: {e}"))?,
    )
    .map_err(|e| format!("Invalid asset index JSON: {e}"))?;

    let objects_dir = assets_dir.join("objects");
    let mut seen_hashes: HashSet<String> = HashSet::new();
    let mut missing_assets: Vec<(String, u64)> = Vec::new();
    for obj in asset_index.objects.values() {
        if obj.hash.len() < 2 {
            continue;
        }
        if !seen_hashes.insert(obj.hash.clone()) {
            continue;
        }
        let prefix = &obj.hash[..2];
        let path = objects_dir.join(prefix).join(&obj.hash);
        let ok = fs::metadata(&path)
            .map(|m| m.len() == obj.size)
            .unwrap_or(false);
        if !ok {
            missing_assets.push((obj.hash.clone(), obj.size));
        }
    }

    if !missing_assets.is_empty() {
        let total = missing_assets.len();
        progress(
            "Downloading files",
            &format!("Downloading assets (0/{total})"),
            0.56,
        );
        let queue = Arc::new(Mutex::new(missing_assets));
        let done = Arc::new(AtomicUsize::new(0));
        let first_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let workers = total.min(12);
        let mut handles = Vec::with_capacity(workers);

        for _ in 0..workers {
            let q = Arc::clone(&queue);
            let d = Arc::clone(&done);
            let err_slot = Arc::clone(&first_err);
            let obj_dir = objects_dir.clone();
            handles.push(thread::spawn(move || {
                let Ok(client) = build_http_client() else {
                    return;
                };
                loop {
                    if err_slot.lock().map(|g| g.is_some()).unwrap_or(true) {
                        break;
                    }
                    let next = q.lock().ok().and_then(|mut g| g.pop());
                    let Some((hash, _size)) = next else {
                        break;
                    };
                    let prefix = &hash[..2];
                    let url =
                        format!("https://resources.download.minecraft.net/{prefix}/{hash}");
                    let dest = obj_dir.join(prefix).join(&hash);
                    if let Err(e) = download_file_verified(&client, &url, &dest, Some(&hash)) {
                        if let Ok(mut g) = err_slot.lock() {
                            if g.is_none() {
                                *g = Some(e);
                            }
                        }
                        break;
                    }
                    d.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }

        while handles.iter().any(|h| !h.is_finished()) {
            let cur = done.load(Ordering::Relaxed);
            let frac = (cur as f32 / total as f32).clamp(0.0, 1.0);
            progress(
                "Downloading files",
                &format!("Downloading assets ({cur}/{total})"),
                0.56 + frac * 0.14,
            );
            thread::sleep(Duration::from_millis(120));
        }
        for h in handles {
            let _ = h.join();
        }
        if let Some(e) = first_err.lock().ok().and_then(|mut g| g.take()) {
            return Err(e);
        }
    }

    // 8. Guard DLL + Bootstrap JAR (loaded on Bootstrap ClassLoader via -Xbootclasspath/a,
    // NEVER on -cp so Fabric's KnotClassLoader never loads a duplicate AstralGuardNative)
    let (guard_dll, bootstrap_jar) = ensure_guard_files(&runtime_dir)?;

    let mut fabric_jvm_args = Vec::new();
    if let Some(args) = fabric_json.arguments {
        for v in args.jvm {
            if let Some(s) = v.as_str() {
                fabric_jvm_args.push(s.to_string());
            }
        }
    }

    Ok(PreparedRuntime {
        java_exe,
        classpath,
        natives_dir,
        assets_dir,
        asset_index_id: mc_json.asset_index.id,
        main_class: fabric_json.main_class,
        fabric_jvm_args,
        add_mods,
        guard_dll,
        bootstrap_jar,
    })
}
