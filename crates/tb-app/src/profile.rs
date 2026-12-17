//! Local device profile: computer name, hardware summary and a stable profile id.
//!
//! Everything is stored locally in `%LOCALAPPDATA%\Trackbane\profile.json` and is never sent
//! over the network. The file survives uninstalling/reinstalling Trackbane (the uninstaller
//! only removes the installation directory).

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareProfile {
    /// Stable random identifier generated once per Windows profile/data folder.
    pub profile_id: String,
    pub computer_name: String,
    pub os_name: String,
    pub architecture: String,
    pub cpu: String,
    pub cpu_logical_cores: u32,
    pub ram_total_mb: u64,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct HardwareInfo {
    computer_name: String,
    os_name: String,
    architecture: String,
    cpu: String,
    cpu_logical_cores: u32,
    ram_total_mb: u64,
}

pub fn profile_file_path() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .unwrap_or_else(std::env::temp_dir);
    Some(base.join("Trackbane").join("profile.json"))
}

fn unix_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Generate a 32-hex-character local profile id (no external crates).
pub fn generate_profile_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let pid = u128::from(std::process::id());
    let mut state = nanos
        ^ (pid << 64)
        ^ (u128::from(&nanos as *const u128 as usize) << 32)
        ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = String::with_capacity(32);
    for _ in 0..2 {
        // SplitMix64-style mixer (two rounds give 32 hex characters).
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15_9E37_79B9);
        let mut z = (state & u128::from(u64::MAX)) as u64;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        out.push_str(&format!("{z:016x}"));
    }
    out
}

pub fn decode_profile(text: &str) -> Result<HardwareProfile, String> {
    let profile: HardwareProfile = serde_json::from_str(text).map_err(|err| err.to_string())?;
    if profile.profile_id.trim().is_empty() {
        return Err("profile_id is empty".to_owned());
    }
    Ok(profile)
}

pub fn encode_profile(profile: &HardwareProfile) -> Result<String, String> {
    serde_json::to_string_pretty(profile).map_err(|err| err.to_string())
}

pub fn save_profile(profile: &HardwareProfile) -> Result<(), String> {
    let path = profile_file_path()
        .ok_or_else(|| "Не удалось определить путь для profile.json".to_owned())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("Не удалось создать {}: {err}", parent.display()))?;
    }
    let text = encode_profile(profile)?;
    std::fs::write(&path, text)
        .map_err(|err| format!("Не удалось сохранить {}: {err}", path.display()))
}

/// Load the existing profile (or create a new one), refresh hardware information and
/// `last_seen_ms`, save it back and return it with an optional warning message.
pub fn load_or_refresh_profile() -> (HardwareProfile, Option<String>) {
    let now = unix_ms_now();
    let detected = detect_hardware();
    let path = profile_file_path();
    let mut message = None;
    let existing = path
        .as_ref()
        .and_then(|path| std::fs::read_to_string(path).ok());
    let existing_profile = match existing {
        Some(text) => match decode_profile(&text) {
            Ok(profile) => Some(profile),
            Err(err) => {
                message = Some(format!(
                    "Файл профиля повреждён ({err}); создан новый профиль"
                ));
                None
            }
        },
        None => None,
    };
    let profile = match existing_profile {
        Some(old) => HardwareProfile {
            profile_id: old.profile_id,
            computer_name: detected.computer_name,
            os_name: detected.os_name,
            architecture: detected.architecture,
            cpu: detected.cpu,
            cpu_logical_cores: detected.cpu_logical_cores,
            ram_total_mb: detected.ram_total_mb,
            first_seen_ms: if old.first_seen_ms > 0 {
                old.first_seen_ms
            } else {
                now
            },
            last_seen_ms: now,
        },
        None => HardwareProfile {
            profile_id: generate_profile_id(),
            computer_name: detected.computer_name,
            os_name: detected.os_name,
            architecture: detected.architecture,
            cpu: detected.cpu,
            cpu_logical_cores: detected.cpu_logical_cores,
            ram_total_mb: detected.ram_total_mb,
            first_seen_ms: now,
            last_seen_ms: now,
        },
    };
    if let Err(err) = save_profile(&profile) {
        crate::logging::warn(format!("profile save failed: {err}"));
        if message.is_none() {
            message = Some(format!("Не удалось сохранить профиль: {err}"));
        }
    }
    crate::logging::info(format!(
        "local profile: id={} computer={} os={} cpu={} cores={} ram_mb={}",
        profile.profile_id,
        profile.computer_name,
        profile.os_name,
        profile.cpu,
        profile.cpu_logical_cores,
        profile.ram_total_mb
    ));
    (profile, message)
}

#[cfg(windows)]
fn detect_hardware() -> HardwareInfo {
    use std::mem::size_of;
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
    use windows_sys::Win32::System::SystemInformation::{
        ComputerNamePhysicalDnsHostname, GetComputerNameExW, GetSystemInfo, GlobalMemoryStatusEx,
        MEMORYSTATUSEX, SYSTEM_INFO,
    };

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn reg_string(subkey: &str, value: &str) -> Option<String> {
        let subkey = wide(subkey);
        let value = wide(value);
        let mut buffer = vec![0u16; 512];
        let mut size = (buffer.len() * 2) as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if status != 0 {
            return None;
        }
        let chars = ((size as usize) / 2).min(buffer.len());
        let slice = &buffer[..chars];
        let end = slice
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(slice.len());
        let text = String::from_utf16_lossy(&slice[..end]);
        let trimmed = text.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    }

    let computer_name = unsafe {
        let mut buffer = [0u16; 256];
        let mut size = buffer.len() as u32;
        if GetComputerNameExW(
            ComputerNamePhysicalDnsHostname,
            buffer.as_mut_ptr(),
            &mut size,
        ) != 0
        {
            let len = (size as usize).min(buffer.len());
            let end = buffer[..len]
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(len);
            let name = String::from_utf16_lossy(&buffer[..end]);
            if !name.trim().is_empty() {
                Some(name)
            } else {
                None
            }
        } else {
            None
        }
    }
    .or_else(|| std::env::var("COMPUTERNAME").ok())
    .unwrap_or_else(|| "unknown-pc".to_owned());

    let os_name = {
        let product = reg_string(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "ProductName",
        );
        let build = reg_string(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "CurrentBuildNumber",
        )
        .or_else(|| {
            reg_string(
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "CurrentBuild",
            )
        });
        let version = reg_string(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "DisplayVersion",
        )
        .or_else(|| reg_string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ReleaseId"));
        match (product, build, version) {
            (Some(product), Some(build), Some(version)) => {
                format!("{product} {version} (сборка {build})")
            }
            (Some(product), Some(build), None) => format!("{product} (сборка {build})"),
            (Some(product), None, _) => product,
            _ => format!("Windows ({})", std::env::consts::OS),
        }
    };

    let cpu = reg_string(
        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        "ProcessorNameString",
    )
    .or_else(|| std::env::var("PROCESSOR_IDENTIFIER").ok())
    .map(|cpu| cpu.split_whitespace().collect::<Vec<_>>().join(" "))
    .unwrap_or_else(|| "unknown CPU".to_owned());

    let cpu_logical_cores = unsafe {
        let mut info: SYSTEM_INFO = std::mem::zeroed();
        GetSystemInfo(&mut info);
        info.dwNumberOfProcessors
    };
    let cpu_logical_cores = if cpu_logical_cores > 0 {
        cpu_logical_cores
    } else {
        std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(0)
    };

    let ram_total_mb = unsafe {
        let mut status: MEMORYSTATUSEX = std::mem::zeroed();
        status.dwLength = size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut status) != 0 {
            status.ullTotalPhys / (1024 * 1024)
        } else {
            0
        }
    };

    HardwareInfo {
        computer_name,
        os_name,
        architecture: std::env::consts::ARCH.to_owned(),
        cpu,
        cpu_logical_cores,
        ram_total_mb,
    }
}

#[cfg(not(windows))]
fn detect_hardware() -> HardwareInfo {
    HardwareInfo {
        computer_name: std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "unknown-pc".to_owned()),
        os_name: format!("{} ({})", std::env::consts::OS, std::env::consts::ARCH),
        architecture: std::env::consts::ARCH.to_owned(),
        cpu: std::env::var("PROCESSOR_IDENTIFIER").unwrap_or_else(|_| "unknown CPU".to_owned()),
        cpu_logical_cores: std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(0),
        ram_total_mb: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_id_is_stable_format_and_unique() {
        let first = generate_profile_id();
        let second = generate_profile_id();
        assert_eq!(first.len(), 32);
        assert!(first.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(first, second);
    }

    #[test]
    fn profile_roundtrip() {
        let profile = HardwareProfile {
            profile_id: "0123456789abcdef0123456789abcdef".to_owned(),
            computer_name: "TEST-PC".to_owned(),
            os_name: "Windows Test".to_owned(),
            architecture: "x86_64".to_owned(),
            cpu: "Test CPU".to_owned(),
            cpu_logical_cores: 8,
            ram_total_mb: 16384,
            first_seen_ms: 1000,
            last_seen_ms: 2000,
        };
        let text = encode_profile(&profile).expect("encode");
        assert_eq!(decode_profile(&text).expect("decode"), profile);
        assert!(decode_profile("{}").is_err());
        assert!(decode_profile("not json").is_err());
    }
}
