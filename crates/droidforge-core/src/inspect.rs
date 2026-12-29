use crate::axml::{DecodedManifest, parse_axml_manifest};
use crate::error::{DroidForgeError, Result};
use crate::identify::{
    DetectedFormat, IdentifyOptions, ZipEocdCheck, identify_file, inspect_zip_eocd_limits,
};
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::Path;
use zip::{CompressionMethod, ZipArchive};

const MAX_MANIFEST_READ_BYTES: u64 = 16 * 1024 * 1024;
const MAX_XAPK_MANIFEST_JSON_BYTES: u64 = 4 * 1024 * 1024;
const MAX_NESTED_APK_INSPECT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_INVENTORY_ITEMS: usize = 5_000;

#[derive(Debug, Clone, Serialize)]
pub struct DexInfo {
    pub path: String,
    pub size_bytes: u64,
    pub version: Option<String>,
    pub declared_file_size: Option<u32>,
    pub string_ids_count: Option<u32>,
    pub type_ids_count: Option<u32>,
    pub method_ids_count: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApkInspection {
    pub package_name: Option<String>,
    pub version_name: Option<String>,
    pub version_code: Option<u64>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub application_label: Option<String>,
    pub debuggable: Option<bool>,
    pub uses_cleartext_traffic: Option<bool>,
    pub manifest_decoded: bool,
    pub manifest_error: Option<String>,
    pub permissions: Vec<String>,
    pub activities: Vec<String>,
    pub services: Vec<String>,
    pub receivers: Vec<String>,
    pub providers: Vec<String>,
    pub dex_count: usize,
    pub dex_files: Vec<DexInfo>,
    pub cpu_architectures: Vec<String>,
    pub native_libraries: Vec<String>,
    pub total_entries: usize,
    pub embedded_inventory_truncated: bool,
    pub embedded_files: Vec<String>,
    pub structural_anomalies: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SplitApkRole {
    Base,
    ConfigSplit,
    FeatureSplit,
    Universal,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApksEntryInfo {
    pub archive_path: String,
    pub role: SplitApkRole,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub abi_targeting: Option<String>,
    pub language_targeting: Option<String>,
    pub density_targeting: Option<String>,
    pub nested_apk: Option<ApkInspection>,
    pub nested_inspection_note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApksInspection {
    pub toc_pb_present: bool,
    pub has_universal_apk: bool,
    pub has_base_apk: bool,
    pub total_entries: usize,
    pub total_compressed_bytes: u64,
    pub total_uncompressed_bytes: u64,
    pub apk_entries: Vec<ApksEntryInfo>,
    pub other_entries: Vec<String>,
    pub structural_anomalies: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct XapkInspection {
    pub manifest_json_present: bool,
    pub manifest_json_summary: Option<serde_json::Value>,
    pub apk_entries: Vec<String>,
    pub obb_entries: Vec<String>,
    pub total_entries: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AabInspection {
    pub bundle_config_present: bool,
    pub base_manifest_present: bool,
    pub modules: Vec<String>,
    pub total_entries: usize,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InspectionDetails {
    Apk(Box<ApkInspection>),
    Apks(ApksInspection),
    Xapk(XapkInspection),
    Aab(AabInspection),
}

#[derive(Debug, Clone, Serialize)]
pub struct InspectReport {
    pub path: String,
    pub size_bytes: u64,
    pub detected_format: DetectedFormat,
    pub details: InspectionDetails,
}

pub fn inspect_package(path: &Path) -> Result<InspectReport> {
    let id = identify_file(
        path,
        &IdentifyOptions {
            compute_hash: false,
        },
    )?;
    let mut file = File::open(path)?;

    match inspect_zip_eocd_limits(&mut file, id.size_bytes) {
        ZipEocdCheck::WithinLimits => {}
        ZipEocdCheck::LimitExceeded {
            declared_entries,
            central_dir_bytes,
        } => {
            return Err(DroidForgeError::SecurityViolation(format!(
                "ZIP central directory exceeds inspection safety limits ({declared_entries} entries, {central_dir_bytes} bytes)"
            )));
        }
        ZipEocdCheck::MalformedZip64 => {
            return Err(DroidForgeError::SecurityViolation(
                "Malformed ZIP64 EOCD metadata".to_string(),
            ));
        }
        ZipEocdCheck::NotZip => {
            return Err(DroidForgeError::UnsupportedArchiveFormat(format!(
                "{:?} is not a valid ZIP-based Android package",
                id.detected_format
            )));
        }
    }

    file.seek(SeekFrom::Start(0))?;
    let mut archive = ZipArchive::new(BufReader::new(file))
        .map_err(|e| DroidForgeError::Archive(format!("failed opening ZIP container: {e}")))?;

    let details = match id.detected_format {
        DetectedFormat::Apk => InspectionDetails::Apk(Box::new(inspect_apk_archive(&mut archive)?)),
        DetectedFormat::Apks => InspectionDetails::Apks(inspect_apks_archive(&mut archive)?),
        DetectedFormat::Xapk => InspectionDetails::Xapk(inspect_xapk_archive(&mut archive)?),
        DetectedFormat::Aab => InspectionDetails::Aab(inspect_aab_archive(&mut archive)?),
        other => {
            return Err(DroidForgeError::UnsupportedArchiveFormat(format!(
                "inspect supports APK, APKS, XAPK, and AAB (got {other:?})"
            )));
        }
    };

    Ok(InspectReport {
        path: path.display().to_string(),
        size_bytes: id.size_bytes,
        detected_format: id.detected_format,
        details,
    })
}

fn inspect_apk_archive<R: Read + Seek>(archive: &mut ZipArchive<R>) -> Result<ApkInspection> {
    let total_entries = archive.len();
    let mut manifest = DecodedManifest::default();
    let mut manifest_decoded = false;
    let mut manifest_error = None;
    let mut dex_files = Vec::new();
    let mut cpu_archs = BTreeSet::new();
    let mut native_libs = BTreeSet::new();
    let mut embedded_files = Vec::new();
    let mut structural_anomalies = Vec::new();

    for idx in 0..total_entries {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| DroidForgeError::Archive(format!("ZIP entry {idx} error: {e}")))?;
        let name = entry.name().to_string();

        if embedded_files.len() < MAX_INVENTORY_ITEMS {
            embedded_files.push(name.clone());
        }

        // BadPack heuristic: STORE compression with compressed_size != uncompressed_size
        if entry.compression() == CompressionMethod::Stored
            && entry.compressed_size() != entry.size()
        {
            structural_anomalies.push(format!(
                "BADPACK_STORE_SIZE_MISMATCH: '{name}' uses STORE with compressed={} != size={}",
                entry.compressed_size(),
                entry.size()
            ));
        }

        if name == "AndroidManifest.xml" {
            let mut buf = Vec::new();
            match (&mut entry)
                .take(MAX_MANIFEST_READ_BYTES)
                .read_to_end(&mut buf)
            {
                Ok(_) => match parse_axml_manifest(&buf) {
                    Ok(decoded) => {
                        manifest = decoded;
                        manifest_decoded = true;
                    }
                    Err(e) => {
                        manifest_error = Some(format!("AXML decode failed: {e}"));
                        structural_anomalies.push(format!("MANIFEST_DECODE_FAILED: {e}"));
                    }
                },
                Err(e) => {
                    manifest_error = Some(format!("failed reading AndroidManifest.xml: {e}"));
                }
            }
        } else if name.starts_with("classes") && name.ends_with(".dex") && !name.contains('/') {
            let size_bytes = entry.size();
            let mut hdr = [0u8; 112];
            let read_res = (&mut entry).take(112).read_exact(&mut hdr);
            if read_res.is_ok() && hdr.starts_with(b"dex\n") {
                let ver = String::from_utf8_lossy(&hdr[4..7]).into_owned();
                let declared_file_size =
                    Some(u32::from_le_bytes([hdr[32], hdr[33], hdr[34], hdr[35]]));
                let string_ids_count =
                    Some(u32::from_le_bytes([hdr[56], hdr[57], hdr[58], hdr[59]]));
                let type_ids_count = Some(u32::from_le_bytes([hdr[64], hdr[65], hdr[66], hdr[67]]));
                let method_ids_count =
                    Some(u32::from_le_bytes([hdr[88], hdr[89], hdr[90], hdr[91]]));
                dex_files.push(DexInfo {
                    path: name,
                    size_bytes,
                    version: Some(ver),
                    declared_file_size,
                    string_ids_count,
                    type_ids_count,
                    method_ids_count,
                });
            } else {
                structural_anomalies.push(format!("INVALID_DEX_HEADER: '{name}'"));
                dex_files.push(DexInfo {
                    path: name,
                    size_bytes,
                    version: None,
                    declared_file_size: None,
                    string_ids_count: None,
                    type_ids_count: None,
                    method_ids_count: None,
                });
            }
        } else if let Some(rest) = name.strip_prefix("lib/")
            && let Some((abi, lib_name)) = rest.split_once('/')
            && !abi.is_empty()
            && !lib_name.is_empty()
        {
            cpu_archs.insert(abi.to_string());
            native_libs.insert(name);
        }
    }

    if !manifest_decoded && manifest_error.is_none() {
        manifest_error = Some("AndroidManifest.xml not found in APK".to_string());
        structural_anomalies.push("MISSING_ANDROID_MANIFEST".to_string());
    }
    if manifest.debuggable == Some(true) {
        structural_anomalies.push("MANIFEST_DEBUGGABLE_TRUE".to_string());
    }
    if manifest.uses_cleartext_traffic == Some(true) {
        structural_anomalies.push("MANIFEST_CLEARTEXT_TRAFFIC_ENABLED".to_string());
    }

    Ok(ApkInspection {
        package_name: manifest.package_name,
        version_name: manifest.version_name,
        version_code: manifest.version_code,
        min_sdk: manifest.min_sdk,
        target_sdk: manifest.target_sdk,
        application_label: manifest.application_label,
        debuggable: manifest.debuggable,
        uses_cleartext_traffic: manifest.uses_cleartext_traffic,
        manifest_decoded,
        manifest_error,
        permissions: manifest.permissions,
        activities: manifest.activities,
        services: manifest.services,
        receivers: manifest.receivers,
        providers: manifest.providers,
        dex_count: dex_files.len(),
        dex_files,
        cpu_architectures: cpu_archs.into_iter().collect(),
        native_libraries: native_libs.into_iter().collect(),
        total_entries,
        embedded_inventory_truncated: total_entries > MAX_INVENTORY_ITEMS,
        embedded_files,
        structural_anomalies,
    })
}

fn inspect_apks_archive<R: Read + Seek>(archive: &mut ZipArchive<R>) -> Result<ApksInspection> {
    let total_entries = archive.len();
    let mut toc_pb_present = false;
    let mut has_universal_apk = false;
    let mut has_base_apk = false;
    let mut total_compressed_bytes = 0u64;
    let mut total_uncompressed_bytes = 0u64;
    let mut apk_entries = Vec::new();
    let mut other_entries = Vec::new();
    let mut structural_anomalies = Vec::new();

    for idx in 0..total_entries {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| DroidForgeError::Archive(format!("APKS entry {idx} error: {e}")))?;
        let name = entry.name().to_string();
        let compressed = entry.compressed_size();
        let uncompressed = entry.size();
        total_compressed_bytes = total_compressed_bytes.saturating_add(compressed);
        total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(uncompressed);

        if name == "toc.pb" {
            toc_pb_present = true;
            other_entries.push(name);
            continue;
        }

        if name.ends_with(".apk") {
            let (role, abi_t, lang_t, dpi_t) = classify_apks_split_name(&name);
            match role {
                SplitApkRole::Base => has_base_apk = true,
                SplitApkRole::Universal => has_universal_apk = true,
                _ => {}
            }

            let (nested_apk, nested_note) = if uncompressed <= MAX_NESTED_APK_INSPECT_BYTES {
                let mut buf = Vec::with_capacity(uncompressed as usize);
                match (&mut entry)
                    .take(MAX_NESTED_APK_INSPECT_BYTES + 1)
                    .read_to_end(&mut buf)
                {
                    Ok(n) if (n as u64) <= MAX_NESTED_APK_INSPECT_BYTES => {
                        match ZipArchive::new(Cursor::new(buf)) {
                            Ok(mut nested_zip) => match inspect_apk_archive(&mut nested_zip) {
                                Ok(insp) => (Some(insp), None),
                                Err(e) => (None, Some(format!("nested APK inspect error: {e}"))),
                            },
                            Err(e) => (None, Some(format!("nested APK ZIP invalid: {e}"))),
                        }
                    }
                    Ok(_) => (
                        None,
                        Some("nested APK exceeded 64 MiB inspection cap".to_string()),
                    ),
                    Err(e) => (None, Some(format!("failed reading nested APK: {e}"))),
                }
            } else {
                (
                    None,
                    Some(format!(
                        "nested APK is {uncompressed} bytes (> 64 MiB in-memory cap); extract first to inspect deeply"
                    )),
                )
            };

            apk_entries.push(ApksEntryInfo {
                archive_path: name,
                role,
                compressed_bytes: compressed,
                uncompressed_bytes: uncompressed,
                abi_targeting: abi_t,
                language_targeting: lang_t,
                density_targeting: dpi_t,
                nested_apk,
                nested_inspection_note: nested_note,
            });
        } else {
            other_entries.push(name);
        }
    }

    if !has_base_apk && !has_universal_apk {
        structural_anomalies.push("NO_BASE_OR_UNIVERSAL_APK_FOUND".to_string());
    }

    Ok(ApksInspection {
        toc_pb_present,
        has_universal_apk,
        has_base_apk,
        total_entries,
        total_compressed_bytes,
        total_uncompressed_bytes,
        apk_entries,
        other_entries,
        structural_anomalies,
    })
}

fn classify_apks_split_name(
    path: &str,
) -> (SplitApkRole, Option<String>, Option<String>, Option<String>) {
    let fname = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path)
        .to_ascii_lowercase();

    if fname == "universal.apk" {
        return (SplitApkRole::Universal, None, None, None);
    }
    if fname == "base.apk" || fname == "base-master.apk" || fname == "base-master_2.apk" {
        return (SplitApkRole::Base, None, None, None);
    }

    let stem = fname.strip_suffix(".apk").unwrap_or(&fname);
    if let Some(cfg) = stem
        .strip_prefix("split_config.")
        .or_else(|| stem.strip_prefix("base-"))
    {
        let abi = if matches!(
            cfg,
            "armeabi"
                | "armeabi_v7a"
                | "armeabi-v7a"
                | "arm64_v8a"
                | "arm64-v8a"
                | "x86"
                | "x86_64"
        ) {
            Some(cfg.replace('_', "-"))
        } else {
            None
        };
        let dpi = if cfg.ends_with("dpi") {
            Some(cfg.to_string())
        } else {
            None
        };
        let lang = if abi.is_none() && dpi.is_none() && (cfg.len() == 2 || cfg.contains('-')) {
            Some(cfg.to_string())
        } else {
            None
        };
        return (SplitApkRole::ConfigSplit, abi, lang, dpi);
    }

    if stem.starts_with("split_") {
        return (SplitApkRole::FeatureSplit, None, None, None);
    }

    (SplitApkRole::Unknown, None, None, None)
}

fn inspect_xapk_archive<R: Read + Seek>(archive: &mut ZipArchive<R>) -> Result<XapkInspection> {
    let total_entries = archive.len();
    let mut manifest_json_present = false;
    let mut manifest_json_summary = None;
    let mut apk_entries = Vec::new();
    let mut obb_entries = Vec::new();

    for idx in 0..total_entries {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| DroidForgeError::Archive(format!("XAPK entry {idx} error: {e}")))?;
        let name = entry.name().to_string();
        if name == "manifest.json" {
            manifest_json_present = true;
            let mut buf = Vec::new();
            if (&mut entry)
                .take(MAX_XAPK_MANIFEST_JSON_BYTES)
                .read_to_end(&mut buf)
                .is_ok()
            {
                manifest_json_summary = serde_json::from_slice(&buf).ok();
            }
        } else if name.ends_with(".apk") {
            apk_entries.push(name);
        } else if name.ends_with(".obb") {
            obb_entries.push(name);
        }
    }

    Ok(XapkInspection {
        manifest_json_present,
        manifest_json_summary,
        apk_entries,
        obb_entries,
        total_entries,
    })
}

fn inspect_aab_archive<R: Read + Seek>(archive: &mut ZipArchive<R>) -> Result<AabInspection> {
    let total_entries = archive.len();
    let mut bundle_config_present = false;
    let mut base_manifest_present = false;
    let mut modules = BTreeSet::new();

    for idx in 0..total_entries {
        let Some(name) = archive.name_for_index(idx) else {
            continue;
        };
        if name == "BundleConfig.pb" {
            bundle_config_present = true;
        }
        if name == "base/manifest/AndroidManifest.xml" {
            base_manifest_present = true;
        }
        if let Some((top, _)) = name.split_once('/')
            && top != "BUNDLE-METADATA"
            && top != "META-INF"
        {
            modules.insert(top.to_string());
        }
    }

    Ok(AabInspection {
        bundle_config_present,
        base_manifest_present,
        modules: modules.into_iter().collect(),
        total_entries,
        limitations: vec![
            "AAB uses protobuf-encoded manifests (not APK AXML); full manifest dump and APK generation require Google bundletool (deferred to v0.2 conversion engine).".to_string(),
        ],
    })
}
