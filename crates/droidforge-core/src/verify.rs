use crate::doctor::find_apksigner_path;
use crate::error::{DroidForgeError, Result};
use crate::identify::{
    DetectedFormat, IdentifyOptions, ZipEocdCheck, identify_file, inspect_zip_eocd_limits,
};
use crate::inspect::{InspectionDetails, inspect_package};
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use zip::ZipArchive;

const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const APK_SIG_V2_BLOCK_ID: u32 = 0x7109_871a;
const APK_SIG_V3_BLOCK_ID: u32 = 0xf053_68c0;
const APK_SIG_V31_BLOCK_ID: u32 = 0x1b93_ad61;
const MAX_SIG_BLOCK_BYTES: u64 = 16 * 1024 * 1024;
const ZIP_EOCD_MAX_SEARCH: usize = 22 + 65_535;
const ZIP_EOCD_MIN_BYTES: usize = 22;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SignatureStatus {
    Verified,
    Invalid,
    Unsigned,
    IncompleteAnalysis,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SignatureSchemes {
    pub v1_jar_present: bool,
    pub v1_jar_verified: Option<bool>,
    pub v2_block_present: bool,
    pub v2_verified: Option<bool>,
    pub v3_block_present: bool,
    pub v3_verified: Option<bool>,
    pub v31_block_present: bool,
    pub v31_verified: Option<bool>,
    pub v4_idsig_present: bool,
    pub v4_verified: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SignerCertInfo {
    pub signer_index: usize,
    pub subject_dn: Option<String>,
    pub sha256_fingerprint: Option<String>,
    pub sha1_fingerprint: Option<String>,
    pub md5_fingerprint: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApkVerifyReport {
    pub path: String,
    pub size_bytes: u64,
    pub file_sha256: String,
    pub package_name: Option<String>,
    pub version_code: Option<u64>,
    pub version_name: Option<String>,
    pub status: SignatureStatus,
    pub verifier_authority: String,
    pub schemes: SignatureSchemes,
    pub signers: Vec<SignerCertInfo>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SplitSetVerifyReport {
    pub directory: String,
    pub status: SignatureStatus,
    pub total_apks: usize,
    pub has_base_apk: bool,
    pub package_consistent: bool,
    pub version_consistent: bool,
    pub signer_consistent: Option<bool>,
    pub apks: Vec<ApkVerifyReport>,
    pub consistency_issues: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "target_kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerifyOutput {
    SingleApk(ApkVerifyReport),
    SplitSet(SplitSetVerifyReport),
}

#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    /// Override `apksigner` binary path (primarily for testing).
    pub apksigner_override: Option<Option<PathBuf>>,
}

pub fn verify_target(path: &Path, options: &VerifyOptions) -> Result<VerifyOutput> {
    let sym_meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(DroidForgeError::NotFound(path.display().to_string()));
        }
        Err(e) => return Err(DroidForgeError::Io(e)),
    };
    if sym_meta.file_type().is_symlink() {
        return Err(DroidForgeError::SymlinkRejected(path.display().to_string()));
    }
    if sym_meta.file_type().is_dir() {
        return Ok(VerifyOutput::SplitSet(verify_split_directory(
            path, options,
        )?));
    }
    if !sym_meta.file_type().is_file() {
        return Err(DroidForgeError::NotAFile(path.display().to_string()));
    }

    let id = identify_file(
        path,
        &IdentifyOptions {
            compute_hash: false,
        },
    )?;
    match id.detected_format {
        DetectedFormat::Apk => Ok(VerifyOutput::SingleApk(verify_single_apk(path, options)?)),
        other => Err(DroidForgeError::UnsupportedArchiveFormat(format!(
            "verify requires an APK file or a directory of split APKs (got {other:?})"
        ))),
    }
}

pub fn verify_single_apk(path: &Path, options: &VerifyOptions) -> Result<ApkVerifyReport> {
    let id = identify_file(path, &IdentifyOptions { compute_hash: true })?;
    if id.detected_format != DetectedFormat::Apk {
        return Err(DroidForgeError::UnsupportedArchiveFormat(format!(
            "expected APK file, got {:?}",
            id.detected_format
        )));
    }
    let file_sha256 = id.sha256.unwrap_or_default();

    let (package_name, version_code, version_name, min_sdk, mut warnings) =
        match inspect_package(path) {
            Ok(insp) => match insp.details {
                InspectionDetails::Apk(apk) => (
                    apk.package_name,
                    apk.version_code,
                    apk.version_name,
                    apk.min_sdk,
                    apk.structural_anomalies,
                ),
                _ => (None, None, None, None, Vec::new()),
            },
            Err(e) => (
                None,
                None,
                None,
                None,
                vec![format!("APK metadata inspection partial/failed: {e}")],
            ),
        };

    let mut schemes = probe_apk_signature_metadata(path, id.size_bytes, &mut warnings)?;

    if schemes.v1_jar_present
        && !schemes.v2_block_present
        && !schemes.v3_block_present
        && !schemes.v31_block_present
        && min_sdk.is_none_or(|sdk| sdk < 24)
    {
        warnings.push(
            "V1_ONLY_SIGNATURE: Signed with JAR v1 only without v2/v3 block; susceptible to Janus (CVE-2017-13156) on unpatched Android < 7.0 (API < 24)."
                .to_string(),
        );
    }

    let apksigner_bin = match &options.apksigner_override {
        Some(custom) => custom.clone(),
        None => find_apksigner_path(),
    };

    let mut signers = Vec::new();
    let mut errors = Vec::new();
    let (status, verifier_authority) = if let Some(bin) = apksigner_bin {
        run_apksigner_verify(
            &bin,
            path,
            &mut schemes,
            &mut signers,
            &mut warnings,
            &mut errors,
        )
    } else if !schemes.v1_jar_present
        && !schemes.v2_block_present
        && !schemes.v3_block_present
        && !schemes.v31_block_present
        && !schemes.v4_idsig_present
    {
        errors.push("No v1, v2, v3, v3.1, or v4 signature metadata found in APK.".to_string());
        (
            SignatureStatus::Unsigned,
            "native-structural-check (apksigner absent)".to_string(),
        )
    } else {
        warnings.push(
            "apksigner not found; cryptographic signature verification could not be completed. Structural presence of META-INF or APK Sig Block does NOT prove signature validity."
                .to_string(),
        );
        (
            SignatureStatus::IncompleteAnalysis,
            "native-structural-check (apksigner absent)".to_string(),
        )
    };

    Ok(ApkVerifyReport {
        path: path.display().to_string(),
        size_bytes: id.size_bytes,
        file_sha256,
        package_name,
        version_code,
        version_name,
        status,
        verifier_authority,
        schemes,
        signers,
        warnings,
        errors,
    })
}

pub fn verify_split_directory(dir: &Path, options: &VerifyOptions) -> Result<SplitSetVerifyReport> {
    let mut apk_paths = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        if p.extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("apk"))
        {
            apk_paths.push(p);
        }
    }
    apk_paths.sort();

    if apk_paths.is_empty() {
        return Err(DroidForgeError::UnsupportedArchiveFormat(format!(
            "no .apk files found in directory: {}",
            dir.display()
        )));
    }

    let mut apks = Vec::with_capacity(apk_paths.len());
    let mut has_base_apk = false;
    let mut packages = BTreeSet::new();
    let mut versions = BTreeSet::new();
    let mut signer_sets: Vec<BTreeSet<String>> = Vec::new();
    let mut consistency_issues = Vec::new();

    for p in &apk_paths {
        if let Some(fname) = p.file_name().and_then(|s| s.to_str())
            && (fname.eq_ignore_ascii_case("base.apk")
                || fname.eq_ignore_ascii_case("base-master.apk")
                || fname.eq_ignore_ascii_case("universal.apk"))
        {
            has_base_apk = true;
        }
        let rep = verify_single_apk(p, options)?;
        if let Some(pkg) = &rep.package_name {
            packages.insert(pkg.clone());
        }
        if let Some(vc) = rep.version_code {
            versions.insert(vc);
        }
        let fps: BTreeSet<String> = rep
            .signers
            .iter()
            .filter_map(|s| s.sha256_fingerprint.clone())
            .collect();
        if !fps.is_empty() {
            signer_sets.push(fps);
        }
        apks.push(rep);
    }

    if !has_base_apk {
        consistency_issues
            .push("MISSING_BASE_APK: No base.apk or universal.apk in directory".into());
    }

    let package_consistent = packages.len() <= 1;
    if !package_consistent {
        consistency_issues.push(format!(
            "PACKAGE_MISMATCH: Found multiple packages {packages:?}"
        ));
    }

    let version_consistent = versions.len() <= 1;
    if !version_consistent {
        consistency_issues.push(format!(
            "VERSION_CODE_MISMATCH: Found multiple version codes {versions:?}"
        ));
    }

    let signer_consistent = if signer_sets.len() == apks.len() && !signer_sets.is_empty() {
        let first = &signer_sets[0];
        let all_match = signer_sets.iter().all(|s| s == first);
        if !all_match {
            consistency_issues.push(
                "SIGNER_MISMATCH: Split APKs do not share identical signing certificate fingerprints"
                    .to_string(),
            );
        }
        Some(all_match)
    } else {
        None
    };

    let any_invalid_or_unsigned = apks.iter().any(|a| {
        matches!(
            a.status,
            SignatureStatus::Invalid | SignatureStatus::Unsigned
        )
    });
    let any_incomplete = apks
        .iter()
        .any(|a| a.status == SignatureStatus::IncompleteAnalysis);

    let status = if any_invalid_or_unsigned
        || !has_base_apk
        || !package_consistent
        || !version_consistent
        || signer_consistent == Some(false)
    {
        SignatureStatus::Invalid
    } else if any_incomplete || signer_consistent.is_none() {
        SignatureStatus::IncompleteAnalysis
    } else {
        SignatureStatus::Verified
    };

    Ok(SplitSetVerifyReport {
        directory: dir.display().to_string(),
        status,
        total_apks: apks.len(),
        has_base_apk,
        package_consistent,
        version_consistent,
        signer_consistent,
        apks,
        consistency_issues,
    })
}

fn probe_apk_signature_metadata(
    path: &Path,
    file_size: u64,
    warnings: &mut Vec<String>,
) -> Result<SignatureSchemes> {
    let mut schemes = SignatureSchemes::default();

    let idsig_path = PathBuf::from(format!("{}.idsig", path.display()));
    if fs::symlink_metadata(&idsig_path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
    {
        schemes.v4_idsig_present = true;
    }

    let mut file = File::open(path)?;
    match inspect_zip_eocd_limits(&mut file, file_size) {
        ZipEocdCheck::WithinLimits => {}
        _ => {
            warnings.push("Skipped ZIP central-directory signature metadata scan due to EOCD limits/malformed ZIP".to_string());
            return Ok(schemes);
        }
    }

    // 1. Check META-INF v1 JAR signing files in ZIP central directory
    file.seek(SeekFrom::Start(0))?;
    if let Ok(archive) = ZipArchive::new(BufReader::new(&file)) {
        let mut has_sf = false;
        let mut has_cert = false;
        for idx in 0..archive.len() {
            let Some(name) = archive.name_for_index(idx) else {
                continue;
            };
            if let Some(rest) = name.strip_prefix("META-INF/")
                && !rest.contains('/')
            {
                let upper = rest.to_ascii_uppercase();
                if upper.ends_with(".SF") {
                    has_sf = true;
                } else if upper.ends_with(".RSA")
                    || upper.ends_with(".DSA")
                    || upper.ends_with(".EC")
                {
                    has_cert = true;
                }
            }
        }
        schemes.v1_jar_present = has_sf && has_cert;
    }

    // 2. Check APK Signing Block (v2 / v3 / v3.1) immediately preceding Central Directory
    if let Some(cd_offset) = find_zip_cd_offset(&mut file, file_size)
        && cd_offset >= 24
    {
        let mut footer = [0u8; 24];
        if file.seek(SeekFrom::Start(cd_offset - 24)).is_ok()
            && file.read_exact(&mut footer).is_ok()
            && &footer[8..24] == APK_SIG_BLOCK_MAGIC
        {
            let block_size_of_block = u64::from_le_bytes(footer[0..8].try_into().unwrap_or([0; 8]));
            if (24..=MAX_SIG_BLOCK_BYTES).contains(&block_size_of_block)
                && let Some(block_start) = cd_offset.checked_sub(block_size_of_block + 8)
            {
                let mut block = vec![0u8; (block_size_of_block + 8) as usize];
                if file.seek(SeekFrom::Start(block_start)).is_ok()
                    && file.read_exact(&mut block).is_ok()
                    && block.len() >= 32
                {
                    let pairs = &block[8..block.len() - 24];
                    let mut pos = 0usize;
                    while pos + 12 <= pairs.len() {
                        let pair_len =
                            u64::from_le_bytes(pairs[pos..pos + 8].try_into().unwrap_or([0; 8]))
                                as usize;
                        if pair_len < 4 || pos + 8 + pair_len > pairs.len() {
                            break;
                        }
                        let id = u32::from_le_bytes(
                            pairs[pos + 8..pos + 12].try_into().unwrap_or([0; 4]),
                        );
                        match id {
                            APK_SIG_V2_BLOCK_ID => schemes.v2_block_present = true,
                            APK_SIG_V3_BLOCK_ID => schemes.v3_block_present = true,
                            APK_SIG_V31_BLOCK_ID => schemes.v31_block_present = true,
                            _ => {}
                        }
                        pos += 8 + pair_len;
                    }
                }
            }
        }
    }

    Ok(schemes)
}

fn find_zip_cd_offset(file: &mut File, file_size: u64) -> Option<u64> {
    if file_size < ZIP_EOCD_MIN_BYTES as u64 {
        return None;
    }
    let tail_len = file_size.min(ZIP_EOCD_MAX_SEARCH as u64) as usize;
    let tail_start = file_size - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start)).ok()?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail).ok()?;
    let max_i = tail.len().saturating_sub(ZIP_EOCD_MIN_BYTES);
    for i in (0..=max_i).rev() {
        if tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            let comment_len = u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize;
            if i + ZIP_EOCD_MIN_BYTES + comment_len == tail.len() {
                let cd_off =
                    u32::from_le_bytes([tail[i + 16], tail[i + 17], tail[i + 18], tail[i + 19]])
                        as u64;
                if cd_off != 0xFFFF_FFFF {
                    return Some(cd_off);
                }
                return None;
            }
        }
    }
    None
}

fn run_apksigner_verify(
    apksigner_bin: &Path,
    apk_path: &Path,
    schemes: &mut SignatureSchemes,
    signers: &mut Vec<SignerCertInfo>,
    warnings: &mut Vec<String>,
    errors: &mut Vec<String>,
) -> (SignatureStatus, String) {
    let authority = format!("apksigner ({})", apksigner_bin.display());
    let output = match Command::new(apksigner_bin)
        .args(["verify", "--verbose", "--print-certs", "--"])
        .arg(apk_path)
        .output()
    {
        Ok(out) => out,
        Err(e) => {
            errors.push(format!("failed executing apksigner: {e}"));
            return (SignatureStatus::IncompleteAnalysis, authority);
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);

    let mut saw_verifies = false;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed == "Verifies" {
            saw_verifies = true;
        } else if let Some(val) = trimmed.strip_prefix("Verified using v1 scheme (JAR signing):") {
            schemes.v1_jar_verified = parse_bool_str(val);
        } else if let Some(val) =
            trimmed.strip_prefix("Verified using v2 scheme (APK Signature Scheme v2):")
        {
            schemes.v2_verified = parse_bool_str(val);
        } else if let Some(val) =
            trimmed.strip_prefix("Verified using v3 scheme (APK Signature Scheme v3):")
        {
            schemes.v3_verified = parse_bool_str(val);
        } else if let Some(val) =
            trimmed.strip_prefix("Verified using v3.1 scheme (APK Signature Scheme v3.1):")
        {
            schemes.v31_verified = parse_bool_str(val);
        } else if let Some(val) =
            trimmed.strip_prefix("Verified using v4 scheme (APK Signature Scheme v4):")
        {
            schemes.v4_verified = parse_bool_str(val);
        } else if let Some((idx, kind, val)) = parse_signer_line(trimmed) {
            let entry = ensure_signer_slot(signers, idx);
            match kind {
                "DN" => entry.subject_dn = Some(val.to_string()),
                "SHA-256 digest" => entry.sha256_fingerprint = Some(val.to_string()),
                "SHA-1 digest" => entry.sha1_fingerprint = Some(val.to_string()),
                "MD5 digest" => entry.md5_fingerprint = Some(val.to_string()),
                _ => {}
            }
        } else if trimmed.starts_with("WARNING:") {
            warnings.push(trimmed.to_string());
        }
    }

    for line in stderr.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("WARNING:") {
            warnings.push(trimmed.to_string());
        } else if !output.status.success() {
            errors.push(trimmed.to_string());
        }
    }

    if output.status.success() {
        if saw_verifies {
            (SignatureStatus::Verified, authority)
        } else {
            errors.push("apksigner exited 0 but output did not contain 'Verifies'".to_string());
            (SignatureStatus::IncompleteAnalysis, authority)
        }
    } else {
        if errors.is_empty() {
            errors.push(format!("apksigner exited with status {}", output.status));
        }
        (SignatureStatus::Invalid, authority)
    }
}

fn parse_bool_str(s: &str) -> Option<bool> {
    match s.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn parse_signer_line(line: &str) -> Option<(usize, &str, &str)> {
    let rest = line.strip_prefix("Signer #")?;
    let (num_str, tail) = rest.split_once(" certificate ")?;
    let idx = num_str.parse::<usize>().ok()?;
    let (kind, val) = tail.split_once(':')?;
    Some((idx, kind.trim(), val.trim()))
}

fn ensure_signer_slot(signers: &mut Vec<SignerCertInfo>, idx: usize) -> &mut SignerCertInfo {
    if let Some(pos) = signers.iter().position(|s| s.signer_index == idx) {
        return &mut signers[pos];
    }
    signers.push(SignerCertInfo {
        signer_index: idx,
        subject_dn: None,
        sha256_fingerprint: None,
        sha1_fingerprint: None,
        md5_fingerprint: None,
    });
    signers.last_mut().unwrap()
}
