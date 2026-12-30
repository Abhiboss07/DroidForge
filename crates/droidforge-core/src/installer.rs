use crate::archive::{
    ensure_safe_dir, is_unix_symlink_mode, query_available_disk_bytes, reject_if_existing_symlink,
    sanitize_entry_path,
};
use crate::device::{
    AdbOptions, DeviceInspectReport, inspect_device, resolve_adb_binary, validate_adb_serial,
};
use crate::error::{DroidForgeError, Result};
use crate::identify::{
    DetectedFormat, IdentifyOptions, ZipEocdCheck, identify_file, inspect_zip_eocd_limits,
};
use crate::inspect::{ApkInspection, InspectionDetails, inspect_package};
use crate::scanner::{
    CoverageStatus, FindingSeverity, ScanFinding, ScanOptions, ScanOutput, Verdict,
    aggregate_verdict, combine_verdicts, compile_ruleset, run_optional_clamav, run_yara_on_buffer,
    scan_zip_entries,
};
use crate::verify::run_command_with_timeout;
use crate::verify::{ApkVerifyReport, SignatureStatus, VerifyOptions, verify_single_apk};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use yara_x::Scanner;
use zip::ZipArchive;

const STREAM_BUF_BYTES: usize = 64 * 1024;
const YARA_CHUNK_BYTES: usize = 8 * 1024 * 1024; // 8 MiB streaming scan chunk
const YARA_CHUNK_OVERLAP: usize = 4 * 1024; // 4 KiB overlap for cross-boundary signatures
const DEFAULT_HOST_MARGIN_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
const DEFAULT_DEVICE_MARGIN_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB
const DEFAULT_OBB_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024 * 1024; // 64 GiB (supports ~45 GB games)
const DEFAULT_REMOTE_HASH_TIMEOUT_MS: u64 = 600_000; // 10 minutes
const DEFAULT_ADB_TRANSFER_TIMEOUT_MS: u64 = 3_600_000; // 60 minutes for 45 GB USB transfer

#[derive(Debug, Clone)]
pub struct InstallerScanOptions {
    pub scan: ScanOptions,
    pub verify: VerifyOptions,
    pub max_obb_total_bytes: u64,
    pub max_obb_files: usize,
    pub max_compression_ratio: u64,
    pub host_margin_bytes: u64,
    pub device_margin_bytes: u64,
    pub remote_hash_timeout_ms: u64,
    pub transfer_timeout_ms: u64,
    pub skip_remote_hash: bool,
    pub overwrite_obb: bool,
    pub keep_prepared: bool,
    pub show_progress: bool,
}

impl Default for InstallerScanOptions {
    fn default() -> Self {
        Self {
            scan: ScanOptions::default(),
            verify: VerifyOptions::default(),
            max_obb_total_bytes: DEFAULT_OBB_MAX_TOTAL_BYTES,
            max_obb_files: 5_000,
            max_compression_ratio: 100,
            host_margin_bytes: DEFAULT_HOST_MARGIN_BYTES,
            device_margin_bytes: DEFAULT_DEVICE_MARGIN_BYTES,
            remote_hash_timeout_ms: DEFAULT_REMOTE_HASH_TIMEOUT_MS,
            transfer_timeout_ms: DEFAULT_ADB_TRANSFER_TIMEOUT_MS,
            skip_remote_hash: false,
            overwrite_obb: false,
            keep_prepared: false,
            show_progress: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ObbEntrySummary {
    pub archive_path: String,
    pub obb_filename: String,
    pub expected_remote_path: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub encrypted: bool,
    pub matches_expected_package: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ObbSecurityScanReport {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub verdict: Verdict,
    pub coverage: CoverageStatus,
    pub clamav_status: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub encrypted_entries: usize,
    pub bytes_scanned: u64,
    pub findings: Vec<ScanFinding>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PreInstallSecuritySummary {
    pub apk_filename: String,
    pub obb_zip_filename: String,
    pub package_name: String,
    pub version_name: Option<String>,
    pub version_code: Option<u64>,
    pub apk_size_bytes: u64,
    pub apk_sha256: String,
    pub obb_zip_size_bytes: u64,
    pub obb_zip_sha256: String,
    pub total_obb_uncompressed_bytes: u64,
    pub estimated_device_required_bytes: u64,
    pub apk_signature_status: SignatureStatus,
    pub apk_scan_verdict: Verdict,
    pub obb_scan_verdict: Verdict,
    pub obb_scan_coverage: CoverageStatus,
    pub overall_verdict: Verdict,
    pub analysis_status_summary: String,
    pub blocked_by_malware_policy: bool,
    pub disclaimer: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApkObbInspectReport {
    pub apk_inspection: ApkInspection,
    pub apk_verification: ApkVerifyReport,
    pub apk_scan_findings: Vec<ScanFinding>,
    pub apk_clamav_status: String,
    pub obb_entries: Vec<ObbEntrySummary>,
    pub obb_scan: ObbSecurityScanReport,
    pub summary: PreInstallSecuritySummary,
    pub compatibility_warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PreparedObbFile {
    pub archive_path: String,
    pub obb_filename: String,
    pub local_path: String,
    pub remote_path: String,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrepareManifest {
    pub schema_version: &'static str,
    pub package_name: String,
    pub version_code: Option<u64>,
    pub apk_path: String,
    pub apk_sha256: String,
    pub work_dir: String,
    pub manifest_path: String,
    pub prepared_obbs: Vec<PreparedObbFile>,
    pub total_prepared_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StageStatus {
    Passed,
    Failed,
    Skipped,
    Blocked,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstallStageRecord {
    pub stage: &'static str,
    pub status: StageStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteObbVerification {
    pub remote_path: String,
    pub expected_size_bytes: u64,
    pub remote_size_bytes: Option<u64>,
    pub size_matched: bool,
    pub expected_sha256: String,
    pub remote_sha256: Option<String>,
    pub hash_matched: Option<bool>,
    pub used_staged_move_fallback: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct InstallGameReport {
    pub overall_success: bool,
    pub apk_installed: bool,
    pub obb_transferred: bool,
    pub remote_integrity_verified: bool,
    pub package_verified_on_device: bool,
    pub security_summary: PreInstallSecuritySummary,
    pub device: Option<DeviceInspectReport>,
    pub stages: Vec<InstallStageRecord>,
    pub remote_verifications: Vec<RemoteObbVerification>,
    pub remaining_limitations: Vec<String>,
    pub owner_guidance: Vec<String>,
}

pub fn inspect_apk_obb(
    apk_path: &Path,
    obb_zip_path: &Path,
    options: &InstallerScanOptions,
) -> Result<ApkObbInspectReport> {
    let apk_id = identify_file(apk_path, &IdentifyOptions { compute_hash: true })?;
    if matches!(
        apk_id.detected_format,
        DetectedFormat::Apks | DetectedFormat::Xapk | DetectedFormat::Aab
    ) {
        return Err(DroidForgeError::UnsupportedArchiveFormat(format!(
            "input '{}' is {:?}; this APK + OBB workflow only supports a standalone APK + OBB ZIP (split APKS/XAPK/AAB are not supported here yet)",
            apk_path.display(),
            apk_id.detected_format
        )));
    }
    if apk_id.detected_format != DetectedFormat::Apk {
        return Err(DroidForgeError::UnsupportedArchiveFormat(format!(
            "expected standalone APK file, got {:?}",
            apk_id.detected_format
        )));
    }

    let insp = inspect_package(apk_path)?;
    let apk_inspection = match insp.details {
        InspectionDetails::Apk(a) => *a,
        _ => {
            return Err(DroidForgeError::UnsupportedArchiveFormat(
                "failed inspecting APK details".to_string(),
            ));
        }
    };

    let package_name = apk_inspection.package_name.clone().ok_or_else(|| {
        DroidForgeError::Archive("APK AndroidManifest.xml did not yield a package name".to_string())
    })?;
    validate_android_package_name(&package_name)?;

    let mut compatibility_warnings = Vec::new();
    let apk_verification = verify_single_apk(apk_path, &options.verify)?;

    // Mandatory APK scan via existing DroidForge v0.1 scanner
    let apk_scan_out = crate::scanner::scan_target(apk_path, &options.scan)?;
    let apk_scan = match apk_scan_out {
        ScanOutput::SingleFile(r) => *r,
        _ => {
            return Err(DroidForgeError::Archive(
                "unexpected directory scan output for APK".to_string(),
            ));
        }
    };

    // Mandatory OBB ZIP central directory inspection & bounded streaming scan
    let obb_id = identify_file(obb_zip_path, &IdentifyOptions { compute_hash: true })?;
    if obb_id.detected_format != DetectedFormat::Zip {
        return Err(DroidForgeError::UnsupportedArchiveFormat(format!(
            "expected OBB ZIP archive, got {:?}",
            obb_id.detected_format
        )));
    }

    let (obb_entries, obb_scan) = inspect_and_scan_obb_zip(
        obb_zip_path,
        obb_id.size_bytes,
        obb_id.sha256.clone().unwrap_or_default(),
        &package_name,
        apk_inspection.version_code,
        options,
        &mut compatibility_warnings,
    )?;

    if obb_entries.is_empty() {
        return Err(DroidForgeError::Archive(
            "OBB ZIP archive contains no .obb files".to_string(),
        ));
    }

    let total_obb_uncompressed_bytes: u64 = obb_entries.iter().map(|e| e.uncompressed_bytes).sum();
    let estimated_device_required_bytes = apk_id
        .size_bytes
        .saturating_add(total_obb_uncompressed_bytes)
        .saturating_add(options.device_margin_bytes);

    let overall_verdict = combine_verdicts(apk_scan.verdict, obb_scan.verdict);
    let blocked_by_malware_policy = overall_verdict == Verdict::MaliciousMatch;
    let analysis_status_summary = match overall_verdict {
        Verdict::MaliciousMatch => {
            "Malware detected (MALICIOUS_MATCH) — installation unconditionally blocked".to_string()
        }
        Verdict::IncompleteAnalysis => {
            "No known threats detected in scanned portions, but analysis is INCOMPLETE (incomplete coverage)".to_string()
        }
        Verdict::Suspicious => {
            "Suspicious indicators detected — review findings before installing".to_string()
        }
        Verdict::PotentiallyUnwanted => {
            "Potentially unwanted indicators detected — review findings before installing"
                .to_string()
        }
        Verdict::NoKnownThreatsFound => {
            if obb_scan.coverage == CoverageStatus::FullStatic
                && apk_scan.coverage == CoverageStatus::FullStatic
            {
                "No known threats detected (complete static analysis)".to_string()
            } else {
                "No known threats detected (partial engine coverage; see ClamAV/warnings)"
                    .to_string()
            }
        }
    };

    let summary = PreInstallSecuritySummary {
        apk_filename: apk_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("game.apk")
            .to_string(),
        obb_zip_filename: obb_zip_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("obb.zip")
            .to_string(),
        package_name,
        version_name: apk_inspection.version_name.clone(),
        version_code: apk_inspection.version_code,
        apk_size_bytes: apk_id.size_bytes,
        apk_sha256: apk_id.sha256.unwrap_or_default(),
        obb_zip_size_bytes: obb_id.size_bytes,
        obb_zip_sha256: obb_id.sha256.unwrap_or_default(),
        total_obb_uncompressed_bytes,
        estimated_device_required_bytes,
        apk_signature_status: apk_verification.status,
        apk_scan_verdict: apk_scan.verdict,
        obb_scan_verdict: obb_scan.verdict,
        obb_scan_coverage: obb_scan.coverage,
        overall_verdict,
        analysis_status_summary,
        blocked_by_malware_policy,
        disclaimer: "Static YARA-X and heuristic analysis only; never guarantees an APK or OBB is 100% virus-free."
            .to_string(),
    };

    Ok(ApkObbInspectReport {
        apk_inspection,
        apk_verification,
        apk_scan_findings: apk_scan.findings,
        apk_clamav_status: apk_scan.clamav_status,
        obb_entries,
        obb_scan,
        summary,
        compatibility_warnings,
    })
}

pub fn prepare_apk_obb(
    apk_path: &Path,
    obb_zip_path: &Path,
    work_dir: &Path,
    options: &InstallerScanOptions,
) -> Result<PrepareManifest> {
    let inspect_rep = inspect_apk_obb(apk_path, obb_zip_path, options)?;
    prepare_apk_obb_with_report(&inspect_rep, apk_path, obb_zip_path, work_dir, options)
}

pub(crate) fn prepare_apk_obb_with_report(
    inspect_rep: &ApkObbInspectReport,
    apk_path: &Path,
    obb_zip_path: &Path,
    work_dir: &Path,
    options: &InstallerScanOptions,
) -> Result<PrepareManifest> {
    let pkg = &inspect_rep.summary.package_name;

    // Host disk preflight before extracting OBBs (supports 45 GB+ archives)
    let required_host = inspect_rep
        .summary
        .total_obb_uncompressed_bytes
        .saturating_add(options.host_margin_bytes);
    if let Some(avail) = query_available_disk_bytes(work_dir)
        && avail < required_host
    {
        return Err(DroidForgeError::Archive(format!(
            "insufficient host disk space in '{}': required {required_host} bytes (including {} margin), available {avail} bytes",
            work_dir.display(),
            options.host_margin_bytes
        )));
    }

    match fs::symlink_metadata(work_dir) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(DroidForgeError::SecurityViolation(format!(
                "work_dir must not be a symlink: {}",
                work_dir.display()
            )));
        }
        Ok(m) if !m.file_type().is_dir() => {
            return Err(DroidForgeError::Archive(format!(
                "work_dir exists and is not a directory: {}",
                work_dir.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir_all(work_dir)?,
        Err(e) => return Err(DroidForgeError::Io(e)),
    }

    let prep_root = work_dir.join(format!("droidforge_prep_{}", std::process::id()));
    let obb_out_dir = prep_root.join("obb");
    fs::create_dir_all(&obb_out_dir)?;
    let canon_obb_out = fs::canonicalize(&obb_out_dir)?;

    let extract_res: Result<Vec<PreparedObbFile>> = (|| {
        let mut file = File::open(obb_zip_path)?;
        let file_size = file.metadata()?.len();
        if !matches!(
            inspect_zip_eocd_limits(&mut file, file_size),
            ZipEocdCheck::WithinLimits
        ) {
            return Err(DroidForgeError::SecurityViolation(
                "OBB ZIP failed EOCD/ZIP64 safety bounds".to_string(),
            ));
        }
        file.seek(SeekFrom::Start(0))?;
        let mut archive = ZipArchive::new(BufReader::new(file))
            .map_err(|e| DroidForgeError::Archive(format!("invalid OBB ZIP: {e}")))?;

        let mut prepared = Vec::new();
        let mut total_written = 0u64;

        for idx in 0..archive.len() {
            let mut entry = match archive.by_index(idx) {
                Ok(e) => e,
                Err(zip::result::ZipError::UnsupportedArchive(msg))
                    if msg.contains("Password") || msg.to_ascii_lowercase().contains("encrypt") =>
                {
                    return Err(DroidForgeError::SecurityViolation(format!(
                        "refusing encrypted OBB ZIP entry #{idx}: {msg}"
                    )));
                }
                Err(e) => {
                    return Err(DroidForgeError::Archive(format!(
                        "failed reading OBB ZIP entry {idx}: {e}"
                    )));
                }
            };
            if entry.is_dir() {
                continue;
            }
            if entry.encrypted() {
                return Err(DroidForgeError::SecurityViolation(format!(
                    "refusing encrypted OBB ZIP entry '{}'",
                    entry.name()
                )));
            }
            if entry.is_symlink() || is_unix_symlink_mode(entry.unix_mode()) {
                return Err(DroidForgeError::SecurityViolation(format!(
                    "refusing symlink entry in OBB ZIP: {}",
                    entry.name()
                )));
            }
            let rel = sanitize_entry_path(entry.name())?;
            let Some(fname) = rel.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !fname.to_ascii_lowercase().ends_with(".obb") {
                continue;
            }
            validate_obb_filename(fname)?;

            let target_path = obb_out_dir.join(fname);
            ensure_safe_dir(target_path.parent().unwrap(), &canon_obb_out)?;
            reject_if_existing_symlink(&target_path)?;

            if options.show_progress {
                eprintln!("Preparing OBB {} ({} bytes)...", fname, entry.size());
            }

            let (written, sha256) = stream_extract_and_hash_obb(
                &mut entry,
                &target_path,
                total_written,
                options.max_obb_total_bytes,
            )?;
            total_written = total_written
                .checked_add(written)
                .ok_or_else(|| DroidForgeError::SecurityViolation("OBB byte overflow".into()))?;

            prepared.push(PreparedObbFile {
                archive_path: entry.name().to_string(),
                obb_filename: fname.to_string(),
                local_path: target_path.display().to_string(),
                remote_path: format!("/sdcard/Android/obb/{pkg}/{fname}"),
                size_bytes: written,
                sha256,
            });
        }
        Ok(prepared)
    })();

    let prepared_obbs = match extract_res {
        Ok(list) => list,
        Err(e) => {
            let _ = fs::remove_dir_all(&prep_root);
            return Err(e);
        }
    };

    let total_prepared_bytes = prepared_obbs.iter().map(|p| p.size_bytes).sum();
    let manifest_path = prep_root.join("install-manifest.json");
    let manifest = PrepareManifest {
        schema_version: "0.2.0-dev",
        package_name: pkg.clone(),
        version_code: inspect_rep.summary.version_code,
        apk_path: apk_path.display().to_string(),
        apk_sha256: inspect_rep.summary.apk_sha256.clone(),
        work_dir: prep_root.display().to_string(),
        manifest_path: manifest_path.display().to_string(),
        prepared_obbs,
        total_prepared_bytes,
    };

    let json_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| DroidForgeError::Archive(format!("manifest serialization failed: {e}")))?;
    fs::write(&manifest_path, json_bytes)?;

    Ok(manifest)
}

#[allow(clippy::too_many_arguments)]
pub fn install_game(
    apk_path: &Path,
    obb_zip_path: &Path,
    work_dir: &Path,
    requested_serial: Option<&str>,
    confirmed: bool,
    adb_options: &AdbOptions,
    options: &InstallerScanOptions,
) -> Result<InstallGameReport> {
    let mut stages = Vec::new();
    let mut remaining_limitations = Vec::new();

    // Stage 1-2: Device check & inspection
    let device = match inspect_device(requested_serial, adb_options) {
        Ok(d) => {
            stages.push(InstallStageRecord {
                stage: "device_inspect",
                status: StageStatus::Passed,
                detail: format!(
                    "Connected {} {} (Android {}, SDK {:?}, ABIs {:?})",
                    d.manufacturer.as_deref().unwrap_or("Unknown"),
                    d.model.as_deref().unwrap_or("Device"),
                    d.android_version.as_deref().unwrap_or("?"),
                    d.sdk_level,
                    d.abis
                ),
            });
            d
        }
        Err(e) => {
            stages.push(InstallStageRecord {
                stage: "device_inspect",
                status: StageStatus::Failed,
                detail: e.to_string(),
            });
            return Err(e);
        }
    };

    // Stage 3: Mandatory APK + OBB inspection & security scan
    let insp = inspect_apk_obb(apk_path, obb_zip_path, options)?;
    let summary = insp.summary.clone();

    if summary.apk_signature_status != SignatureStatus::Verified {
        remaining_limitations.push(format!(
            "APK cryptographic signature status is {:?} (apksigner not verified).",
            summary.apk_signature_status
        ));
    }
    if insp.apk_clamav_status == "not_installed" || insp.obb_scan.clamav_status == "not_installed" {
        remaining_limitations
            .push("ClamAV is not installed; ClamAV verification was not performed.".to_string());
    }

    if summary.blocked_by_malware_policy {
        stages.push(InstallStageRecord {
            stage: "security_scan",
            status: StageStatus::Blocked,
            detail: "Unconditional hard block: MALICIOUS_MATCH detected in APK or OBB".to_string(),
        });
        return Ok(InstallGameReport {
            overall_success: false,
            apk_installed: false,
            obb_transferred: false,
            remote_integrity_verified: false,
            package_verified_on_device: false,
            security_summary: summary,
            device: Some(device),
            stages,
            remote_verifications: Vec::new(),
            remaining_limitations,
            owner_guidance: vec![
                "Installation was BLOCKED by DroidForge malware policy (MALICIOUS_MATCH). Do not install this package."
                    .to_string(),
            ],
        });
    }

    stages.push(InstallStageRecord {
        stage: "security_scan",
        status: StageStatus::Passed,
        detail: format!(
            "Verdict {:?} (APK={:?}, OBB={:?})",
            summary.overall_verdict, summary.apk_scan_verdict, summary.obb_scan_verdict
        ),
    });

    // Device compatibility & storage preflight
    if let (Some(min_sdk), Some(dev_sdk)) = (insp.apk_inspection.min_sdk, device.sdk_level)
        && dev_sdk < min_sdk
    {
        let msg = format!("Device SDK {dev_sdk} is below APK minSdkVersion {min_sdk}");
        stages.push(InstallStageRecord {
            stage: "compatibility_check",
            status: StageStatus::Failed,
            detail: msg.clone(),
        });
        return Err(DroidForgeError::Archive(msg));
    }
    if !insp.apk_inspection.cpu_architectures.is_empty() && !device.abis.is_empty() {
        let abi_ok = insp
            .apk_inspection
            .cpu_architectures
            .iter()
            .any(|a| device.abis.iter().any(|da| da == a));
        if !abi_ok {
            let msg = format!(
                "APK ABIs {:?} are incompatible with device ABIs {:?}",
                insp.apk_inspection.cpu_architectures, device.abis
            );
            stages.push(InstallStageRecord {
                stage: "compatibility_check",
                status: StageStatus::Failed,
                detail: msg.clone(),
            });
            return Err(DroidForgeError::Archive(msg));
        }
    }
    if let Some(st) = &device.storage
        && st.available_bytes < summary.estimated_device_required_bytes
    {
        let msg = format!(
            "Insufficient device /sdcard space: required {} bytes, available {} bytes",
            summary.estimated_device_required_bytes, st.available_bytes
        );
        stages.push(InstallStageRecord {
            stage: "device_storage_preflight",
            status: StageStatus::Failed,
            detail: msg.clone(),
        });
        return Err(DroidForgeError::Archive(msg));
    }
    stages.push(InstallStageRecord {
        stage: "compatibility_check",
        status: StageStatus::Passed,
        detail: "SDK, ABI, and device storage preflight passed".to_string(),
    });

    if !confirmed {
        stages.push(InstallStageRecord {
            stage: "confirmation_gate",
            status: StageStatus::Blocked,
            detail: "User confirmation declined or --yes not provided".to_string(),
        });
        return Ok(InstallGameReport {
            overall_success: false,
            apk_installed: false,
            obb_transferred: false,
            remote_integrity_verified: false,
            package_verified_on_device: false,
            security_summary: summary,
            device: Some(device),
            stages,
            remote_verifications: Vec::new(),
            remaining_limitations,
            owner_guidance: vec![
                "Installation cancelled by user before modifying device.".to_string(),
            ],
        });
    }

    // Stage 5: Prepare OBB files on host (reusing the already-completed inspection report)
    let manifest = prepare_apk_obb_with_report(&insp, apk_path, obb_zip_path, work_dir, options)?;
    let prep_root = PathBuf::from(&manifest.work_dir);
    stages.push(InstallStageRecord {
        stage: "prepare_obb",
        status: StageStatus::Passed,
        detail: format!(
            "Prepared {} OBB file(s) ({} bytes) in {}",
            manifest.prepared_obbs.len(),
            manifest.total_prepared_bytes,
            manifest.work_dir
        ),
    });

    let adb = resolve_adb_binary(adb_options)?;
    validate_adb_serial(&device.serial)?;

    // Stage 6: Install APK via ADB
    let mut install_cmd = Command::new(&adb);
    install_cmd
        .args(["-s", &device.serial, "install", "-r"])
        .arg(apk_path);
    let inst_out = run_command_with_timeout(
        install_cmd,
        Duration::from_millis(options.transfer_timeout_ms),
    )?;
    if inst_out.timed_out || !inst_out.status.is_some_and(|s| s.success()) {
        let stderr = String::from_utf8_lossy(&inst_out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&inst_out.stdout).trim().to_string();
        let mut msg = format!("adb install failed: {stdout} {stderr}");
        if (stdout.contains("INSTALL_FAILED_USER_RESTRICTED")
            || stderr.contains("INSTALL_FAILED_USER_RESTRICTED"))
            && device.is_xiaomi_hyperos
        {
            msg.push_str(" | Xiaomi HyperOS hint: enable 'Install via USB' and 'USB debugging (Security settings)' in Developer Options and tap Allow on the phone.");
        }
        stages.push(InstallStageRecord {
            stage: "install_apk",
            status: StageStatus::Failed,
            detail: msg,
        });
        if !options.keep_prepared {
            let _ = fs::remove_dir_all(&prep_root);
        }
        return Ok(InstallGameReport {
            overall_success: false,
            apk_installed: false,
            obb_transferred: false,
            remote_integrity_verified: false,
            package_verified_on_device: false,
            security_summary: summary,
            device: Some(device),
            stages,
            remote_verifications: Vec::new(),
            remaining_limitations,
            owner_guidance: vec![
                "APK installation failed; existing device OBB data was not modified.".to_string(),
            ],
        });
    }
    stages.push(InstallStageRecord {
        stage: "install_apk",
        status: StageStatus::Passed,
        detail: "adb install -r succeeded".to_string(),
    });

    // Stage 7: Check existing OBB directory & create target dir
    let remote_obb_dir = format!("/sdcard/Android/obb/{}", manifest.package_name);
    if !options.overwrite_obb
        && remote_dir_has_obb_files(&adb, &device.serial, &remote_obb_dir, adb_options)
    {
        stages.push(InstallStageRecord {
            stage: "check_existing_obb",
            status: StageStatus::Blocked,
            detail: format!(
                "Existing OBB files detected in {remote_obb_dir}; pass --overwrite-obb to replace them"
            ),
        });
        if !options.keep_prepared {
            let _ = fs::remove_dir_all(&prep_root);
        }
        return Ok(InstallGameReport {
            overall_success: false,
            apk_installed: true,
            obb_transferred: false,
            remote_integrity_verified: false,
            package_verified_on_device: true,
            security_summary: summary,
            device: Some(device),
            stages,
            remote_verifications: Vec::new(),
            remaining_limitations,
            owner_guidance: vec![format!(
                "APK was installed, but existing OBB data in {remote_obb_dir} was preserved because --overwrite-obb was not set."
            )],
        });
    }

    let mut mkdir_cmd = Command::new(&adb);
    mkdir_cmd.args([
        "-s",
        &device.serial,
        "shell",
        "mkdir",
        "-p",
        &remote_obb_dir,
    ]);
    let mkdir_out =
        run_command_with_timeout(mkdir_cmd, Duration::from_millis(adb_options.timeout_ms))?;
    if !mkdir_out.status.is_some_and(|s| s.success()) {
        let err = String::from_utf8_lossy(&mkdir_out.stderr)
            .trim()
            .to_string();
        stages.push(InstallStageRecord {
            stage: "create_remote_obb_dir",
            status: StageStatus::Failed,
            detail: format!("Cannot create {remote_obb_dir}: {err}"),
        });
        if !options.keep_prepared {
            let _ = fs::remove_dir_all(&prep_root);
        }
        return Ok(InstallGameReport {
            overall_success: false,
            apk_installed: true,
            obb_transferred: false,
            remote_integrity_verified: false,
            package_verified_on_device: false,
            security_summary: summary,
            device: Some(device),
            stages,
            remote_verifications: Vec::new(),
            remaining_limitations,
            owner_guidance: vec![format!(
                "APK was installed, but DroidForge could not create {remote_obb_dir}. Check Android storage permissions; do not use root workarounds."
            )],
        });
    }

    // Stage 8 & 9: Push OBB files (direct push, or Android 11-16 Download staging + mv fallback) & verify
    let mut remote_verifications = Vec::new();
    let mut all_obb_ok = true;
    let mut all_integrity_ok = true;

    for obb in &manifest.prepared_obbs {
        let mut used_fallback = false;
        if options.show_progress {
            eprintln!(
                "Transferring {} ({} bytes) to device...",
                obb.obb_filename, obb.size_bytes
            );
        }
        let mut push_cmd = Command::new(&adb);
        push_cmd.args([
            "-s",
            &device.serial,
            "push",
            &obb.local_path,
            &obb.remote_path,
        ]);
        let push_out =
            run_command_with_timeout(push_cmd, Duration::from_millis(options.transfer_timeout_ms))?;

        if push_out.timed_out || !push_out.status.is_some_and(|s| s.success()) {
            let push_err = format!(
                "{} {}",
                String::from_utf8_lossy(&push_out.stdout),
                String::from_utf8_lossy(&push_out.stderr)
            );
            if push_err.contains("Permission denied") {
                used_fallback = true;
                let stage_dir =
                    format!("/sdcard/Download/.droidforge_stage_{}", std::process::id());
                let stage_file = format!("{stage_dir}/{}", obb.obb_filename);
                let mut mk_stage_cmd = Command::new(&adb);
                mk_stage_cmd.args(["-s", &device.serial, "shell", "mkdir", "-p", &stage_dir]);
                let _ = run_command_with_timeout(
                    mk_stage_cmd,
                    Duration::from_millis(adb_options.timeout_ms),
                );
                let mut sp_cmd = Command::new(&adb);
                sp_cmd.args(["-s", &device.serial, "push", &obb.local_path, &stage_file]);
                let sp_out = run_command_with_timeout(
                    sp_cmd,
                    Duration::from_millis(options.transfer_timeout_ms),
                )?;
                if sp_out.timed_out || !sp_out.status.is_some_and(|s| s.success()) {
                    cleanup_remote_stage_dir(
                        &adb,
                        &device.serial,
                        &stage_dir,
                        adb_options,
                        &mut remaining_limitations,
                    );
                    all_obb_ok = false;
                    stages.push(InstallStageRecord {
                        stage: "push_obb",
                        status: StageStatus::Failed,
                        detail: format!("Staged push failed for {}", obb.obb_filename),
                    });
                    break;
                }
                let mut mv_cmd = Command::new(&adb);
                mv_cmd.args([
                    "-s",
                    &device.serial,
                    "shell",
                    "mv",
                    &stage_file,
                    &obb.remote_path,
                ]);
                let mv_out = run_command_with_timeout(
                    mv_cmd,
                    Duration::from_millis(adb_options.timeout_ms),
                )?;
                cleanup_remote_stage_dir(
                    &adb,
                    &device.serial,
                    &stage_dir,
                    adb_options,
                    &mut remaining_limitations,
                );
                if mv_out.timed_out || !mv_out.status.is_some_and(|s| s.success()) {
                    all_obb_ok = false;
                    stages.push(InstallStageRecord {
                        stage: "push_obb",
                        status: StageStatus::Failed,
                        detail: format!(
                            "Permission denied moving {} into {}",
                            obb.obb_filename, obb.remote_path
                        ),
                    });
                    break;
                }
            } else {
                all_obb_ok = false;
                stages.push(InstallStageRecord {
                    stage: "push_obb",
                    status: StageStatus::Failed,
                    detail: format!(
                        "adb push failed for {}: {}",
                        obb.obb_filename,
                        push_err.trim()
                    ),
                });
                break;
            }
        }

        // Verify remote size and (unless skipped) remote SHA-256
        let remote_size =
            query_remote_file_size(&adb, &device.serial, &obb.remote_path, adb_options);
        let size_matched = remote_size == Some(obb.size_bytes);
        if !size_matched {
            all_integrity_ok = false;
        }

        let (remote_sha256, hash_matched) = if options.skip_remote_hash {
            remaining_limitations.push(format!(
                "Remote SHA-256 verification skipped (--skip-remote-hash) for {}",
                obb.obb_filename
            ));
            all_integrity_ok = false;
            (None, None)
        } else {
            let rhash = query_remote_sha256(
                &adb,
                &device.serial,
                &obb.remote_path,
                options.remote_hash_timeout_ms,
            );
            let matched = rhash.as_deref() == Some(obb.sha256.as_str());
            if !matched {
                all_integrity_ok = false;
            }
            (rhash, Some(matched))
        };

        remote_verifications.push(RemoteObbVerification {
            remote_path: obb.remote_path.clone(),
            expected_size_bytes: obb.size_bytes,
            remote_size_bytes: remote_size,
            size_matched,
            expected_sha256: obb.sha256.clone(),
            remote_sha256,
            hash_matched,
            used_staged_move_fallback: used_fallback,
        });
    }

    if all_obb_ok {
        stages.push(InstallStageRecord {
            stage: "push_obb",
            status: StageStatus::Passed,
            detail: format!("Transferred {} OBB file(s)", manifest.prepared_obbs.len()),
        });
        let all_sizes_ok = remote_verifications.iter().all(|v| v.size_matched);
        if options.skip_remote_hash {
            remaining_limitations.push(
                "INTEGRITY_NOT_FULLY_VERIFIED: remote SHA-256 verification skipped (--skip-remote-hash)"
                    .to_string(),
            );
            if !all_sizes_ok {
                stages.push(InstallStageRecord {
                    stage: "verify_remote_obb",
                    status: StageStatus::Failed,
                    detail: "Remote OBB size verification failed".to_string(),
                });
            } else {
                stages.push(InstallStageRecord {
                    stage: "verify_remote_obb",
                    status: StageStatus::Skipped,
                    detail: "INTEGRITY_NOT_FULLY_VERIFIED: remote SHA-256 skipped (--skip-remote-hash); size matched"
                        .to_string(),
                });
            }
        } else if all_integrity_ok {
            stages.push(InstallStageRecord {
                stage: "verify_remote_obb",
                status: StageStatus::Passed,
                detail: "Remote file sizes and SHA-256 digests matched".to_string(),
            });
        } else {
            stages.push(InstallStageRecord {
                stage: "verify_remote_obb",
                status: StageStatus::Failed,
                detail: "Remote file size or SHA-256 verification failed or timed out".to_string(),
            });
        }
    }

    // Stage 10: Verify package installed via `pm path`
    let pkg_installed =
        verify_package_on_device(&adb, &device.serial, &manifest.package_name, adb_options);
    stages.push(InstallStageRecord {
        stage: "verify_package",
        status: if pkg_installed {
            StageStatus::Passed
        } else {
            StageStatus::Failed
        },
        detail: if pkg_installed {
            format!("Package {} verified via pm path", manifest.package_name)
        } else {
            format!("Package {} not found via pm path", manifest.package_name)
        },
    });

    if !options.keep_prepared {
        let _ = fs::remove_dir_all(&prep_root);
    }

    let all_sizes_ok = remote_verifications.iter().all(|v| v.size_matched);
    let integrity_gate_ok = if options.skip_remote_hash {
        all_sizes_ok
    } else {
        all_integrity_ok
    };
    let overall_success = all_obb_ok && pkg_installed && integrity_gate_ok;
    let owner_guidance =
        build_owner_guidance(&manifest.package_name, &remote_obb_dir, overall_success);

    Ok(InstallGameReport {
        overall_success,
        apk_installed: true,
        obb_transferred: all_obb_ok,
        remote_integrity_verified: all_integrity_ok && all_obb_ok,
        package_verified_on_device: pkg_installed,
        security_summary: summary,
        device: Some(device),
        stages,
        remote_verifications,
        remaining_limitations,
        owner_guidance,
    })
}

fn inspect_and_scan_obb_zip(
    obb_zip_path: &Path,
    obb_size: u64,
    _obb_sha256: String,
    expected_pkg: &str,
    expected_vc: Option<u64>,
    options: &InstallerScanOptions,
    compat_warnings: &mut Vec<String>,
) -> Result<(Vec<ObbEntrySummary>, ObbSecurityScanReport)> {
    let mut file = File::open(obb_zip_path)?;
    match inspect_zip_eocd_limits(&mut file, obb_size) {
        ZipEocdCheck::WithinLimits => {}
        _ => {
            return Err(DroidForgeError::SecurityViolation(
                "OBB ZIP failed EOCD/ZIP64 safety bounds".to_string(),
            ));
        }
    }
    file.seek(SeekFrom::Start(0))?;
    let mut archive = ZipArchive::new(BufReader::new(file))
        .map_err(|e| DroidForgeError::Archive(format!("invalid OBB ZIP archive: {e}")))?;

    if archive.len() > options.max_obb_files {
        return Err(DroidForgeError::SecurityViolation(format!(
            "OBB ZIP entry count {} exceeds limit {}",
            archive.len(),
            options.max_obb_files
        )));
    }

    let (rules, _sources, compile_warnings) = compile_ruleset(&options.scan)?;
    let mut scanner = Scanner::new(&rules);
    let deadline = Instant::now() + Duration::from_millis(options.transfer_timeout_ms);

    let mut seen_paths = HashSet::with_capacity(archive.len());
    let mut obb_entries = Vec::new();
    let mut findings = Vec::new();
    let mut warnings = compile_warnings;
    let mut files_scanned = 0usize;
    let mut files_skipped = 0usize;
    let mut encrypted_entries = 0usize;
    let mut bytes_scanned = 0u64;
    let mut incomplete_reason: Option<CoverageStatus> = None;

    for idx in 0..archive.len() {
        let mut entry = match archive.by_index(idx) {
            Ok(e) => e,
            Err(zip::result::ZipError::UnsupportedArchive(msg))
                if msg.contains("Password") || msg.to_ascii_lowercase().contains("encrypt") =>
            {
                encrypted_entries += 1;
                files_skipped += 1;
                incomplete_reason = Some(CoverageStatus::PartialCorruptContainer);
                warnings.push(format!(
                    "Encrypted OBB ZIP entry #{idx} cannot be inspected ({msg})"
                ));
                continue;
            }
            Err(e) => {
                return Err(DroidForgeError::Archive(format!(
                    "failed reading OBB ZIP entry {idx}: {e}"
                )));
            }
        };
        let name = entry.name().to_string();

        if entry.is_dir() {
            continue;
        }
        if entry.is_symlink() || is_unix_symlink_mode(entry.unix_mode()) {
            return Err(DroidForgeError::SecurityViolation(format!(
                "OBB ZIP contains symlink entry: {name}"
            )));
        }
        let rel = sanitize_entry_path(&name)?;
        let norm = rel.to_string_lossy().to_ascii_lowercase();
        if !seen_paths.insert(norm) {
            return Err(DroidForgeError::SecurityViolation(format!(
                "OBB ZIP contains duplicate or case-colliding path: {name}"
            )));
        }

        if entry.encrypted() {
            encrypted_entries += 1;
            files_skipped += 1;
            incomplete_reason = Some(CoverageStatus::PartialCorruptContainer);
            warnings.push(format!(
                "Encrypted OBB ZIP entry '{name}' cannot be inspected"
            ));
            continue;
        }

        let declared = entry.size();
        let compressed = entry.compressed_size();
        if declared >= 1024 * 1024
            && compressed > 0
            && (declared / compressed) > options.max_compression_ratio
        {
            return Err(DroidForgeError::SecurityViolation(format!(
                "OBB ZIP entry '{name}' compression ratio ({}:1) exceeds limit",
                declared / compressed
            )));
        }

        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".exe")
            || lower.ends_with(".sh")
            || lower.ends_with(".bat")
            || lower.ends_with(".apk")
        {
            findings.push(ScanFinding {
                id: "DF-OBB-UNEXPECTED-EXEC".to_string(),
                engine: "heuristic".to_string(),
                severity: FindingSeverity::High,
                category: "suspicious-obb-content".to_string(),
                title: format!("Unexpected executable/script inside OBB ZIP: {name}"),
                location: name.clone(),
                evidence: format!("Entry '{name}' ({declared} bytes)"),
            });
        }

        if lower.ends_with(".obb")
            && let Some(fname) = rel.file_name().and_then(|s| s.to_str())
        {
            validate_obb_filename(fname)?;
            let matches_pkg = fname.contains(expected_pkg);
            if !matches_pkg {
                compat_warnings.push(format!(
                    "OBB filename '{fname}' does not contain APK package '{expected_pkg}'"
                ));
            }
            if let Some(vc) = expected_vc
                && !fname.contains(&format!(".{vc}."))
            {
                compat_warnings.push(format!(
                    "OBB filename '{fname}' does not match APK versionCode {vc}"
                ));
            }
            obb_entries.push(ObbEntrySummary {
                archive_path: name.clone(),
                obb_filename: fname.to_string(),
                expected_remote_path: format!("/sdcard/Android/obb/{expected_pkg}/{fname}"),
                compressed_bytes: compressed,
                uncompressed_bytes: declared,
                encrypted: false,
                matches_expected_package: matches_pkg,
            });
        }

        // Bounded chunked streaming YARA-X scan (supports 45 GB+ entries without OOM!)
        if declared > YARA_CHUNK_BYTES as u64 {
            warnings.push(format!(
                "Large OBB entry '{name}' ({declared} bytes > 8 MiB) scanned with independent 8 MiB / 4 KiB-overlap windows; rules using filesize or patterns spanning multiple windows cannot be guaranteed, so clean windows yield INCOMPLETE_ANALYSIS"
            ));
            if incomplete_reason.is_none() {
                incomplete_reason = Some(CoverageStatus::PartialSizeOrEntryLimit);
            }
        }
        let is_nested_zip_ext = lower.ends_with(".zip") || lower.ends_with(".apk");
        let is_nested_7z_ext = lower.ends_with(".7z");
        let mut chunk_buf = vec![0u8; YARA_CHUNK_BYTES];
        let mut overlap = Vec::new();
        let mut entry_failed = false;
        let mut dedup_keys: HashSet<(String, String, String)> = HashSet::new();
        let mut is_first_chunk = true;
        let mut nested_magic_zip = is_nested_zip_ext;
        let mut nested_magic_7z = is_nested_7z_ext;
        let mut nested_buf: Option<Vec<u8>> =
            if (is_nested_zip_ext || is_nested_7z_ext) && declared <= options.scan.max_file_bytes {
                Some(Vec::new())
            } else {
                None
            };

        loop {
            if Instant::now() >= deadline {
                warnings.push(format!("OBB scan deadline expired during '{name}'"));
                incomplete_reason = Some(CoverageStatus::PartialTimeout);
                files_skipped += 1;
                entry_failed = true;
                break;
            }
            let n = match entry.read(&mut chunk_buf) {
                Ok(n) => n,
                Err(e) => {
                    warnings.push(format!("Failed reading OBB entry '{name}': {e}"));
                    incomplete_reason = Some(CoverageStatus::PartialCorruptContainer);
                    files_skipped += 1;
                    entry_failed = true;
                    break;
                }
            };
            if n == 0 {
                break;
            }
            if is_first_chunk {
                is_first_chunk = false;
                if n >= 4 && &chunk_buf[..4] == b"PK\x03\x04" {
                    nested_magic_zip = true;
                }
                if n >= 6 && &chunk_buf[..6] == b"7z\xBC\xAF\x27\x1C" {
                    nested_magic_7z = true;
                }
                if nested_buf.is_none()
                    && (nested_magic_zip || nested_magic_7z)
                    && declared <= options.scan.max_file_bytes
                {
                    nested_buf = Some(Vec::new());
                }
            }
            if let Some(nb) = nested_buf.as_mut() {
                if (nb.len() as u64).saturating_add(n as u64) <= options.scan.max_file_bytes {
                    nb.extend_from_slice(&chunk_buf[..n]);
                } else {
                    nested_buf = None;
                }
            }

            bytes_scanned = bytes_scanned.saturating_add(n as u64);
            let mut window = Vec::with_capacity(overlap.len() + n);
            window.extend_from_slice(&overlap);
            window.extend_from_slice(&chunk_buf[..n]);

            let mut chunk_findings = Vec::new();
            run_yara_on_buffer(
                &mut scanner,
                &window,
                &name,
                false,
                deadline,
                &mut chunk_findings,
                &mut warnings,
                &mut incomplete_reason,
            );
            for f in chunk_findings {
                let key = (f.id.clone(), f.location.clone(), f.evidence.clone());
                if dedup_keys.insert(key) {
                    findings.push(f);
                }
            }

            let keep = window.len().min(YARA_CHUNK_OVERLAP);
            overlap.clear();
            overlap.extend_from_slice(&window[window.len() - keep..]);
        }

        if !entry_failed && (nested_magic_zip || nested_magic_7z) {
            if options.scan.max_nesting_depth == 0 {
                warnings.push(format!(
                    "Nested archive '{name}' skipped (max_nesting_depth is 0)"
                ));
                incomplete_reason = Some(CoverageStatus::PartialSizeOrEntryLimit);
                files_skipped += 1;
            } else if let Some(nb) = nested_buf {
                if nested_magic_zip {
                    match ZipArchive::new(Cursor::new(nb)) {
                        Ok(mut nested_zip) => {
                            let mut nested_entries = 0usize;
                            scan_zip_entries(
                                &mut nested_zip,
                                &mut scanner,
                                &name,
                                1,
                                deadline,
                                &options.scan,
                                &mut nested_entries,
                                &mut bytes_scanned,
                                &mut findings,
                                &mut warnings,
                                &mut incomplete_reason,
                            );
                        }
                        Err(e) => {
                            warnings.push(format!(
                                "Failed opening nested ZIP inside OBB '{name}': {e}"
                            ));
                            incomplete_reason = Some(CoverageStatus::PartialCorruptContainer);
                            files_skipped += 1;
                        }
                    }
                } else if nested_magic_7z {
                    warnings.push(format!(
                        "Nested 7z archive '{name}' inside OBB ZIP cannot be unpacked in streaming OBB mode"
                    ));
                    incomplete_reason = Some(CoverageStatus::PartialCorruptContainer);
                    files_skipped += 1;
                }
            } else {
                warnings.push(format!(
                    "Nested archive '{name}' exceeds max_file_bytes ({}) and was not unpacked",
                    options.scan.max_file_bytes
                ));
                incomplete_reason = Some(CoverageStatus::PartialSizeOrEntryLimit);
                files_skipped += 1;
            }
        }

        if !entry_failed {
            files_scanned += 1;
        }
    }

    let clamav_status = if options.scan.use_clamav {
        run_optional_clamav(
            obb_zip_path,
            deadline,
            &options.scan,
            &mut findings,
            &mut warnings,
            &mut incomplete_reason,
        )
    } else {
        "disabled (--no-clamav)".to_string()
    };

    let coverage = if let Some(reason) = incomplete_reason {
        reason
    } else if options.scan.use_clamav && clamav_status == "not_installed" {
        CoverageStatus::PartialMissingEngine
    } else {
        CoverageStatus::FullStatic
    };
    let verdict = aggregate_verdict(&findings, incomplete_reason.is_some());

    Ok((
        obb_entries,
        ObbSecurityScanReport {
            path: obb_zip_path.display().to_string(),
            size_bytes: obb_size,
            sha256: _obb_sha256,
            verdict,
            coverage,
            clamav_status,
            files_scanned,
            files_skipped,
            encrypted_entries,
            bytes_scanned,
            findings,
            warnings,
        },
    ))
}

fn stream_extract_and_hash_obb<R: Read>(
    reader: &mut R,
    target_path: &Path,
    total_written: u64,
    max_total_bytes: u64,
) -> Result<(u64, String)> {
    let remaining = max_total_bytes.saturating_sub(total_written);
    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let tmp_path = target_path.with_extension("obb.part");
    let out_file = open_opts.open(&tmp_path)?;

    let res: Result<(u64, String)> = (|| {
        let mut writer = BufWriter::new(out_file);
        let mut hasher = Sha256::new();
        let mut bounded = reader.take(remaining.saturating_add(1));
        let mut buf = vec![0u8; STREAM_BUF_BYTES];
        let mut written = 0u64;
        loop {
            let n = bounded.read(&mut buf)?;
            if n == 0 {
                break;
            }
            written += n as u64;
            if written > remaining {
                return Err(DroidForgeError::SecurityViolation(format!(
                    "OBB extraction exceeded max_obb_total_bytes ({max_total_bytes})"
                )));
            }
            hasher.update(&buf[..n]);
            writer.write_all(&buf[..n])?;
        }
        writer.flush()?;
        Ok((written, hex::encode(hasher.finalize())))
    })();

    match res {
        Ok((w, sha)) => {
            fs::rename(&tmp_path, target_path)?;
            Ok((w, sha))
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(e)
        }
    }
}

fn validate_android_package_name(pkg: &str) -> Result<()> {
    if pkg.is_empty()
        || !pkg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
        || pkg.contains("..")
    {
        return Err(DroidForgeError::SecurityViolation(format!(
            "invalid Android package name '{pkg}'"
        )));
    }
    Ok(())
}

fn validate_obb_filename(name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        || name.contains("..")
    {
        return Err(DroidForgeError::SecurityViolation(format!(
            "invalid OBB filename '{name}'"
        )));
    }
    Ok(())
}

fn remote_dir_has_obb_files(
    adb: &Path,
    serial: &str,
    remote_dir: &str,
    options: &AdbOptions,
) -> bool {
    let mut cmd = Command::new(adb);
    cmd.args(["-s", serial, "shell", "ls", remote_dir]);
    if let Ok(out) = run_command_with_timeout(cmd, Duration::from_millis(options.timeout_ms))
        && out.status.is_some_and(|s| s.success())
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        return stdout.lines().any(|l| l.trim().ends_with(".obb"));
    }
    false
}

fn query_remote_file_size(
    adb: &Path,
    serial: &str,
    remote_path: &str,
    options: &AdbOptions,
) -> Option<u64> {
    let mut cmd = Command::new(adb);
    cmd.args(["-s", serial, "shell", "stat", "-c", "%s", remote_path]);
    let out = run_command_with_timeout(cmd, Duration::from_millis(options.timeout_ms)).ok()?;
    if out.status.is_some_and(|s| s.success())
        && let Ok(sz) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>()
    {
        return Some(sz);
    }
    None
}

fn cleanup_remote_stage_dir(
    adb: &Path,
    serial: &str,
    stage_dir: &str,
    options: &AdbOptions,
    remaining_limitations: &mut Vec<String>,
) {
    let mut rm_cmd = Command::new(adb);
    rm_cmd.args(["-s", serial, "shell", "rm", "-rf", stage_dir]);
    match run_command_with_timeout(rm_cmd, Duration::from_millis(options.timeout_ms)) {
        Ok(out) if !out.timed_out && out.status.is_some_and(|s| s.success()) => {}
        Ok(out) if out.timed_out => {
            remaining_limitations.push(format!("Remote staging cleanup timed out for {stage_dir}"));
        }
        Ok(out) => {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            remaining_limitations.push(format!(
                "Remote staging cleanup failed for {stage_dir}: {err}"
            ));
        }
        Err(e) => {
            remaining_limitations.push(format!(
                "Remote staging cleanup failed for {stage_dir}: {e}"
            ));
        }
    }
}

pub fn parse_sha256_output(stdout: &str) -> Option<String> {
    let tok = stdout.split_whitespace().next()?;
    if tok.len() == 64 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(tok.to_ascii_lowercase())
    } else {
        None
    }
}

fn query_remote_sha256(
    adb: &Path,
    serial: &str,
    remote_path: &str,
    timeout_ms: u64,
) -> Option<String> {
    let mut cmd = Command::new(adb);
    cmd.args(["-s", serial, "shell", "sha256sum", remote_path]);
    let out = run_command_with_timeout(cmd, Duration::from_millis(timeout_ms)).ok()?;
    if out.timed_out || !out.status.is_some_and(|s| s.success()) {
        return None;
    }
    parse_sha256_output(&String::from_utf8_lossy(&out.stdout))
}

fn verify_package_on_device(
    adb: &Path,
    serial: &str,
    package_name: &str,
    options: &AdbOptions,
) -> bool {
    let mut cmd = Command::new(adb);
    cmd.args(["-s", serial, "shell", "pm", "path", package_name]);
    if let Ok(out) = run_command_with_timeout(cmd, Duration::from_millis(options.timeout_ms))
        && out.status.is_some_and(|s| s.success())
    {
        return !String::from_utf8_lossy(&out.stdout).trim().is_empty();
    }
    false
}

fn build_owner_guidance(pkg: &str, remote_obb_dir: &str, success: bool) -> Vec<String> {
    if !success {
        return vec![
            format!(
                "Installation was incomplete for {pkg}. Check stage statuses above before launching the game."
            ),
            format!("To remove any partial installation safely: adb uninstall {pkg}"),
        ];
    }
    vec![
        format!("1. Where to find the game: Open your Android app drawer and look for the newly installed app ({pkg})."),
        "2. Permissions to review: Open Android Settings -> Apps -> [Game] -> Permissions and review storage/media and network permissions.".to_string(),
        "3. Network / sign-in: Some games require an active internet connection or publisher/Play Games account sign-in on first launch.".to_string(),
        format!("4. If the game reports missing data: Verify that {remote_obb_dir}/ contains the exact main.<versionCode>.{pkg}.obb filename."),
        format!("5. Safe uninstall: Uninstall via Settings -> Apps or run 'adb uninstall {pkg}' (which removes both the app and its OBB directory)."),
    ]
}
