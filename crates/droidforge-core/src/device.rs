use crate::error::{DroidForgeError, Result};
use crate::verify::run_command_with_timeout;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const DEFAULT_ADB_TIMEOUT_MS: u64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdbDeviceState {
    Device,
    Unauthorized,
    Offline,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdbDeviceSummary {
    pub serial: String,
    pub state: AdbDeviceState,
    pub raw_state: String,
    pub product: Option<String>,
    pub model: Option<String>,
    pub device_code: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceStorageInfo {
    pub mount_path: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceInspectReport {
    pub serial: String,
    pub state: AdbDeviceState,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub android_version: Option<String>,
    pub sdk_level: Option<u32>,
    pub abis: Vec<String>,
    pub is_xiaomi_hyperos: bool,
    pub miui_or_hyperos_version: Option<String>,
    pub storage: Option<DeviceStorageInfo>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AdbOptions {
    pub adb_override: Option<PathBuf>,
    pub timeout_ms: u64,
}

impl Default for AdbOptions {
    fn default() -> Self {
        Self {
            adb_override: None,
            timeout_ms: DEFAULT_ADB_TIMEOUT_MS,
        }
    }
}

pub fn resolve_adb_binary(options: &AdbOptions) -> Result<PathBuf> {
    if let Some(p) = &options.adb_override {
        return Ok(p.clone());
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("adb");
            if cand.is_file() {
                return Ok(cand);
            }
            #[cfg(windows)]
            {
                let exe = dir.join("adb.exe");
                if exe.is_file() {
                    return Ok(exe);
                }
            }
        }
    }
    Err(DroidForgeError::Archive(
        "adb binary not found on PATH; install Android Platform-Tools or check droidforge doctor"
            .to_string(),
    ))
}

pub fn list_devices(options: &AdbOptions) -> Result<Vec<AdbDeviceSummary>> {
    let adb = resolve_adb_binary(options)?;
    let mut cmd = Command::new(&adb);
    cmd.args(["devices", "-l"]);
    let out = run_command_with_timeout(cmd, Duration::from_millis(options.timeout_ms))?;
    if out.timed_out {
        return Err(DroidForgeError::Archive(
            "adb devices -l timed out".to_string(),
        ));
    }
    if !out.status.is_some_and(|s| s.success()) {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(DroidForgeError::Archive(format!(
            "adb devices -l failed: {}",
            err.trim()
        )));
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut devices = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("List of devices") || trimmed.starts_with('*')
        {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(serial) = parts.next() else {
            continue;
        };
        let Some(raw_state) = parts.next() else {
            continue;
        };
        let state = match raw_state {
            "device" => AdbDeviceState::Device,
            "unauthorized" => AdbDeviceState::Unauthorized,
            "offline" => AdbDeviceState::Offline,
            _ => AdbDeviceState::Unknown,
        };
        let mut product = None;
        let mut model = None;
        let mut device_code = None;
        for token in parts {
            if let Some(v) = token.strip_prefix("product:") {
                product = Some(v.to_string());
            } else if let Some(v) = token.strip_prefix("model:") {
                model = Some(v.to_string());
            } else if let Some(v) = token.strip_prefix("device:") {
                device_code = Some(v.to_string());
            }
        }
        devices.push(AdbDeviceSummary {
            serial: serial.to_string(),
            state,
            raw_state: raw_state.to_string(),
            product,
            model,
            device_code,
        });
    }
    Ok(devices)
}

pub fn select_authorized_device(
    requested_serial: Option<&str>,
    options: &AdbOptions,
) -> Result<AdbDeviceSummary> {
    let devices = list_devices(options)?;
    if devices.is_empty() {
        return Err(DroidForgeError::Archive(
            "No ADB devices connected. Connect your Android phone via USB and enable USB debugging."
                .to_string(),
        ));
    }

    let chosen = if let Some(req) = requested_serial {
        validate_adb_serial(req)?;
        devices
            .into_iter()
            .find(|d| d.serial == req)
            .ok_or_else(|| {
                DroidForgeError::NotFound(format!("ADB device with serial '{req}' not found"))
            })?
    } else if devices.len() == 1 {
        devices.into_iter().next().unwrap()
    } else {
        let list: Vec<String> = devices
            .iter()
            .map(|d| format!("{} ({})", d.serial, d.raw_state))
            .collect();
        return Err(DroidForgeError::Archive(format!(
            "Multiple ADB devices connected ({}); pass --device <SERIAL> explicitly",
            list.join(", ")
        )));
    };

    match chosen.state {
        AdbDeviceState::Device => Ok(chosen),
        AdbDeviceState::Unauthorized => Err(DroidForgeError::SecurityViolation(format!(
            "ADB device '{}' is unauthorized; accept the USB debugging RSA prompt on the phone screen",
            chosen.serial
        ))),
        AdbDeviceState::Offline => Err(DroidForgeError::Archive(format!(
            "ADB device '{}' is offline; reconnect USB cable or run 'adb reconnect'",
            chosen.serial
        ))),
        AdbDeviceState::Unknown => Err(DroidForgeError::Archive(format!(
            "ADB device '{}' is in state '{}'",
            chosen.serial, chosen.raw_state
        ))),
    }
}

pub fn inspect_device(
    requested_serial: Option<&str>,
    options: &AdbOptions,
) -> Result<DeviceInspectReport> {
    let dev = select_authorized_device(requested_serial, options)?;
    let adb = resolve_adb_binary(options)?;

    let manufacturer = adb_getprop(&adb, &dev.serial, "ro.product.manufacturer", options);
    let model = adb_getprop(&adb, &dev.serial, "ro.product.model", options).or(dev.model);
    let android_version = adb_getprop(&adb, &dev.serial, "ro.build.version.release", options);
    let sdk_level = adb_getprop(&adb, &dev.serial, "ro.build.version.sdk", options)
        .and_then(|s| s.parse::<u32>().ok());
    let abilist_raw = adb_getprop(&adb, &dev.serial, "ro.product.cpu.abilist", options)
        .or_else(|| adb_getprop(&adb, &dev.serial, "ro.product.cpu.abi", options));
    let abis: Vec<String> = abilist_raw
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        })
        .unwrap_or_default();

    let miui_ver = adb_getprop(&adb, &dev.serial, "ro.miui.ui.version.name", options)
        .or_else(|| adb_getprop(&adb, &dev.serial, "ro.build.version.incremental", options));
    let is_xiaomi_hyperos = manufacturer.as_deref().is_some_and(|m| {
        m.eq_ignore_ascii_case("Xiaomi")
            || m.eq_ignore_ascii_case("Redmi")
            || m.eq_ignore_ascii_case("POCO")
    });

    let mut warnings = Vec::new();
    let storage = match query_device_sdcard_storage(&adb, &dev.serial, options) {
        Some(s) => Some(s),
        None => {
            warnings.push("Could not determine /sdcard free space via adb shell df".to_string());
            None
        }
    };

    if is_xiaomi_hyperos {
        warnings.push(
            "Xiaomi/HyperOS detected: ensure 'Install via USB' and 'USB debugging (Security settings)' are enabled in Developer Options."
                .to_string(),
        );
    }

    Ok(DeviceInspectReport {
        serial: dev.serial,
        state: dev.state,
        manufacturer,
        model,
        android_version,
        sdk_level,
        abis,
        is_xiaomi_hyperos,
        miui_or_hyperos_version: miui_ver,
        storage,
        warnings,
    })
}

pub(crate) fn validate_adb_serial(serial: &str) -> Result<()> {
    if serial.is_empty()
        || !serial
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(DroidForgeError::SecurityViolation(format!(
            "invalid ADB serial '{serial}'"
        )));
    }
    Ok(())
}

fn adb_getprop(adb: &Path, serial: &str, prop: &str, options: &AdbOptions) -> Option<String> {
    let mut cmd = Command::new(adb);
    cmd.args(["-s", serial, "shell", "getprop", prop]);
    let out = run_command_with_timeout(cmd, Duration::from_millis(options.timeout_ms)).ok()?;
    if out.timed_out || !out.status.is_some_and(|s| s.success()) {
        return None;
    }
    let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if val.is_empty() { None } else { Some(val) }
}

pub(crate) fn query_device_sdcard_storage(
    adb: &Path,
    serial: &str,
    options: &AdbOptions,
) -> Option<DeviceStorageInfo> {
    let mut cmd = Command::new(adb);
    cmd.args(["-s", serial, "shell", "df", "-B1", "/sdcard"]);
    let out = run_command_with_timeout(cmd, Duration::from_millis(options.timeout_ms)).ok()?;
    if out.timed_out || !out.status.is_some_and(|s| s.success()) {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Parse standard toybox/GNU df -B1 output: Filesystem 1B-blocks Used Available Use% Mounted on
    for line in stdout.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4
            && let (Ok(total), Ok(avail)) = (cols[1].parse::<u64>(), cols[3].parse::<u64>())
        {
            return Some(DeviceStorageInfo {
                mount_path: "/sdcard".to_string(),
                total_bytes: total,
                available_bytes: avail,
            });
        }
    }
    None
}
