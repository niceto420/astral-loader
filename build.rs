use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const BOOT_CLASSES: &[&str] = &[
    "cc/astralclient/bootstrap/AstralGuardNative",
    "cc/astralclient/bootstrap/MemFs$A",
    "cc/astralclient/bootstrap/MemFs$B",
    "cc/astralclient/bootstrap/MemFs$C",
    "cc/astralclient/bootstrap/MemFs$D",
    "cc/astralclient/bootstrap/MemFs$E",
    "cc/astralclient/bootstrap/MemFs$F",
    "cc/astralclient/bootstrap/MemFs",
    "cc/astralclient/bootstrap/MemUrl$A",
    "cc/astralclient/bootstrap/MemUrl$F",
    "cc/astralclient/bootstrap/MemUrl",
    "cc/astralclient/bootstrap/MemHook$T",
    "cc/astralclient/bootstrap/MemHook$P",
    "cc/astralclient/bootstrap/MemHook",
];

fn splitmix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn xor_stream(data: &[u8], seed: u64, salt: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut state = splitmix64(seed ^ salt);
    for (i, &b) in data.iter().enumerate() {
        if i % 8 == 0 {
            state = splitmix64(state.wrapping_add(i as u64));
        }
        let k = ((state >> ((i % 8) * 8)) & 0xFF) as u8;
        out.push(b ^ k);
    }
    out
}

fn generate_boot_bundle() {
    let boot_root = Path::new("assets/guard/boot");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let out_file = out_dir.join("boot_bundle.rs");

    let now_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0xA574_A110_2026_1219);
    let seed = splitmix64(now_nanos ^ 0x4153_5452_414C_4232u64);
    let key_a = splitmix64(seed.rotate_left(19) ^ 0xD1B5_4A32_D192_ED03u64);
    let key_b = seed ^ key_a;

    let mut code = String::new();
    code.push_str(&format!("pub const BOOT_KEY_A: u64 = 0x{key_a:016X}u64;\n"));
    code.push_str(&format!("pub const BOOT_KEY_B: u64 = 0x{key_b:016X}u64;\n"));
    code.push_str("pub const BOOT_ENTRIES: &[(&str, u64, &[u8])] = &[\n");

    for (idx, class_name) in BOOT_CLASSES.iter().enumerate() {
        let rel = format!("{class_name}.class");
        let path = boot_root.join(&rel);
        println!("cargo:rerun-if-changed={}", path.display());
        let raw = fs::read(&path)
            .unwrap_or_else(|e| panic!("Missing bootstrap class {}: {e}", path.display()));
        let salt = splitmix64((idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x517C_C1B7_2722_0A95u64);
        let enc = xor_stream(&raw, seed, salt);

        code.push_str(&format!("    ({class_name:?}, 0x{salt:016X}u64, &["));
        for (bi, byte) in enc.iter().enumerate() {
            if bi > 0 {
                code.push(',');
            }
            code.push_str(&format!("0x{byte:02X}"));
        }
        code.push_str("]),\n");
    }

    code.push_str("];\n");
    fs::write(&out_file, code).expect("Failed writing boot_bundle.rs");
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=assets/icons/astral.ico");
    generate_boot_bundle();

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/icons/astral.ico");
        res.set("ProductName", "Astral Loader");
        res.set("FileDescription", "Astral Loader");
        res.set_manifest(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity
    version="1.0.0.0"
    processorArchitecture="*"
    name="Astral.Loader"
    type="win32"
  />
  <description>Astral Loader</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
      <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
      <supportedOS Id="{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}"/>
      <supportedOS Id="{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"/>
      <supportedOS Id="{e2011457-1546-43c5-a5fe-008deee3d3f0}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
"#,
        );
        if let Err(e) = res.compile() {
            panic!("Failed to compile Windows resources (icon + UAC manifest): {e}");
        }
    }
}
