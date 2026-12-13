use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;
#[cfg(windows)]
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY,
};
#[cfg(windows)]
use windows_sys::Win32::System::SystemInformation::GetSystemFirmwareTable;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub cpu_id: Option<String>,
    pub motherboard_serial: Option<String>,
    pub disk_serial: Option<String>,
    pub machine_guid: Option<String>,
    pub gpu_name: Option<String>,
    pub os_info: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HardwareSnapshot {
    pub composite_hwid: String,
    pub profile: HardwareProfile,
}

fn clean_opt(raw: Option<String>) -> Option<String> {
    let trimmed = raw?.trim().to_string();
    let lower = trimmed.to_ascii_lowercase();
    if trimmed.is_empty()
        || lower == "none"
        || lower == "default string"
        || lower == "to be filled by o.e.m."
        || lower == "unknown"
    {
        None
    } else {
        Some(trimmed)
    }
}

#[cfg(windows)]
fn reg_read_string(subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        ) != 0
        {
            return None;
        }
        let mut buf = [0u16; 256];
        let mut buf_bytes = (buf.len() * 2) as u32;
        let mut reg_type: u32 = 0;
        let rc = RegQueryValueExW(
            hkey,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr() as *mut u8,
            &mut buf_bytes,
        );
        RegCloseKey(hkey);
        if rc == 0 && buf_bytes >= 2 {
            let wlen = (buf_bytes as usize / 2).min(buf.len());
            let end = buf[..wlen].iter().position(|&c| c == 0).unwrap_or(wlen);
            clean_opt(Some(String::from_utf16_lossy(&buf[..end])))
        } else {
            None
        }
    }
}

#[cfg(not(windows))]
fn reg_read_string(_subkey: &str, _value_name: &str) -> Option<String> {
    None
}

#[cfg(target_arch = "x86_64")]
fn cpuid_fingerprint() -> Option<String> {
    #[allow(unused_unsafe)]
    let (r0, r1) = unsafe { (core::arch::x86_64::__cpuid(0), core::arch::x86_64::__cpuid(1)) };
    Some(format!(
        "{:08x}-{:08x}-{:08x}-{:08x}",
        r0.ebx, r0.edx, r0.ecx, r1.eax
    ))
}

#[cfg(not(target_arch = "x86_64"))]
fn cpuid_fingerprint() -> Option<String> {
    None
}

#[cfg(windows)]
fn volume_serial_hex() -> Option<String> {
    let root: Vec<u16> = "C:\\".encode_utf16().chain(Some(0)).collect();
    let mut serial: u32 = 0;
    let ok = unsafe {
        GetVolumeInformationW(
            root.as_ptr(),
            std::ptr::null_mut(),
            0,
            &mut serial,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            0,
        )
    };
    if ok != 0 && serial != 0 {
        Some(format!("VOL-{serial:08X}"))
    } else {
        None
    }
}

#[cfg(not(windows))]
fn volume_serial_hex() -> Option<String> {
    None
}

#[cfg(windows)]
fn smbios_digest() -> Option<String> {
    const RSMB: u32 = 0x5253_4D42;
    unsafe {
        let needed = GetSystemFirmwareTable(RSMB, 0, std::ptr::null_mut(), 0);
        if needed == 0 || needed > 2 * 1024 * 1024 {
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let got = GetSystemFirmwareTable(RSMB, 0, buf.as_mut_ptr(), needed);
        if got == 0 {
            return None;
        }
        let mut h = Sha256::new();
        h.update(&buf[..got as usize]);
        Some(hex::encode(h.finalize())[..24].to_string())
    }
}

#[cfg(not(windows))]
fn smbios_digest() -> Option<String> {
    None
}

pub fn collect_hardware() -> HardwareSnapshot {
    let cpu_name = reg_read_string(
        &crate::obf_str!("HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0x31),
        &crate::obf_str!("ProcessorNameString", 0x42),
    );
    let cpu_id = match (cpuid_fingerprint(), cpu_name) {
        (Some(sig), Some(name)) => Some(format!("{sig}|{name}")),
        (Some(sig), None) => Some(sig),
        (None, Some(name)) => Some(name),
        (None, None) => None,
    };

    let board_product = reg_read_string(
        &crate::obf_str!("HARDWARE\\DESCRIPTION\\System\\BIOS", 0x55),
        &crate::obf_str!("BaseBoardProduct", 0x24),
    );
    let motherboard_serial = match (board_product, smbios_digest()) {
        (Some(prod), Some(sm)) => Some(format!("{prod}:{sm}")),
        (Some(prod), None) => Some(prod),
        (None, Some(sm)) => Some(sm),
        (None, None) => None,
    };

    let disk_serial = volume_serial_hex();

    let machine_guid = reg_read_string(
        &crate::obf_str!("SOFTWARE\\Microsoft\\Cryptography", 0x62),
        &crate::obf_str!("MachineGuid", 0x19),
    );

    let gpu_name = reg_read_string(
        &crate::obf_str!(
            "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000",
            0x2D
        ),
        &crate::obf_str!("DriverDesc", 0x4E),
    );

    let os_info = reg_read_string(
        &crate::obf_str!("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0x73),
        &crate::obf_str!("ProductName", 0x15),
    )
    .or_else(|| Some(std::env::consts::OS.to_string()));

    let profile = HardwareProfile {
        cpu_id,
        motherboard_serial,
        disk_serial,
        machine_guid,
        gpu_name,
        os_info,
    };

    let canonical = format!(
        "{}|{}|{}|{}|{}|{}",
        crate::obf_str!("astral-hw-v2", 0x47),
        profile.cpu_id.as_deref().unwrap_or(""),
        profile.motherboard_serial.as_deref().unwrap_or(""),
        profile.disk_serial.as_deref().unwrap_or(""),
        profile.machine_guid.as_deref().unwrap_or(""),
        profile.gpu_name.as_deref().unwrap_or(""),
    );

    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let composite_hwid = hex::encode(hasher.finalize());

    HardwareSnapshot {
        composite_hwid,
        profile,
    }
}
