use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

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

fn clean_value(raw: String) -> Option<String> {
    let trimmed = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .trim()
        .to_string();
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
fn run_ps(script: &str) -> Option<String> {
    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    clean_value(String::from_utf8_lossy(&output.stdout).to_string())
}

#[cfg(not(windows))]
fn run_ps(_script: &str) -> Option<String> {
    None
}

pub fn collect_hardware() -> HardwareSnapshot {
    let cpu_id = run_ps(
        "(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty ProcessorId)",
    )
    .or_else(|| {
        run_ps("(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty Name)")
    });

    let motherboard_serial = run_ps(
        "(Get-CimInstance Win32_BaseBoard | Select-Object -First 1 -ExpandProperty SerialNumber)",
    );

    let disk_serial = run_ps(
        "(Get-CimInstance Win32_DiskDrive | Where-Object { $_.MediaType -notmatch 'Removable' } | Select-Object -First 1 -ExpandProperty SerialNumber)",
    );

    let machine_guid = run_ps(
        "(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Cryptography' -Name MachineGuid -ErrorAction SilentlyContinue).MachineGuid",
    );

    let gpu_name = run_ps(
        "(Get-CimInstance Win32_VideoController | Select-Object -First 1 -ExpandProperty Name)",
    );

    let os_info = run_ps(
        "(Get-CimInstance Win32_OperatingSystem | Select-Object -First 1 -ExpandProperty Caption)",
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
        "astral-hw-v1|{}|{}|{}|{}|{}",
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
