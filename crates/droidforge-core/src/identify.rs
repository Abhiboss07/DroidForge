use crate::error::{DroidForgeError, Result};
use goblin::Object;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use zip::ZipArchive;

const HEADER_PEEK_BYTES: usize = 64 * 1024;
const HASH_BUF_BYTES: usize = 64 * 1024;
const MAX_ZIP_ENTRIES_INSPECTED: usize = 20_000;
const MAX_ZIP_CENTRAL_DIR_ENTRIES: u64 = 50_000;
const MAX_ZIP_CENTRAL_DIR_BYTES: u64 = 64 * 1024 * 1024;
const ZIP_EOCD_MIN_BYTES: usize = 22;
const ZIP_EOCD_MAX_SEARCH: usize = 22 + 65_535;
const ZIP64_LOCATOR_BYTES: usize = 20;
const ZIP64_EOCD_MIN_BYTES: usize = 56;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DetectedFormat {
    Apk,
    Apks,
    Xapk,
    Aab,
    Jar,
    AndroidGradleProjectZip,
    Zip,
    SevenZip,
    Rar,
    Dex,
    PeExecutable,
    ElfBinary,
    MachOBinary,
    Pdf,
    Png,
    Jpeg,
    Mp4,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ConversionFeasibility {
    NativeAndroidPackage,
    OfficialRepackageable,
    ExtractableArchive,
    ConditionalBuild,
    RejectedImpossible,
    RejectedNoValueWrapper,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdentifyOptions {
    pub compute_hash: bool,
}

impl Default for IdentifyOptions {
    fn default() -> Self {
        Self { compute_hash: true }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct IdentifyReport {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub file_extension: Option<String>,
    pub detected_format: DetectedFormat,
    pub mime_type: String,
    pub extension_mismatch: bool,
    pub polyglot_flags: Vec<String>,
    pub zip_entry_count: Option<usize>,
    pub conversion_feasibility: ConversionFeasibility,
    pub feasibility_reason: String,
}

pub fn identify_file(path: &Path, options: &IdentifyOptions) -> Result<IdentifyReport> {
    let sym_meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(DroidForgeError::NotFound(path.display().to_string()));
        }
        Err(e) => return Err(DroidForgeError::Io(e)),
    };
    if sym_meta.file_type().is_symlink() {
        return Err(DroidForgeError::SymlinkRejected(path.display().to_string()));
    }
    if !sym_meta.file_type().is_file() {
        return Err(DroidForgeError::NotAFile(path.display().to_string()));
    }

    let size_bytes = sym_meta.len();
    let mut file = File::open(path)?;

    let mut header = vec![0u8; HEADER_PEEK_BYTES.min(size_bytes as usize)];
    if !header.is_empty() {
        file.read_exact(&mut header)?;
    }

    let mut polyglot_flags = Vec::new();
    let starts_with_dex = header.starts_with(b"dex\n");

    let (mut detected_format, mut mime_type, mut zip_entry_count) = classify_from_header(&header);

    // Untrusted ZIP central-directory-only inspection (no decompression, no extraction).
    // Pre-check EOCD / ZIP64 EOCD limits before calling ZipArchive::new to prevent unbounded allocation.
    match inspect_zip_eocd_limits(&mut file, size_bytes) {
        ZipEocdCheck::NotZip => {}
        ZipEocdCheck::WithinLimits => {
            file.seek(SeekFrom::Start(0))?;
            let reader = BufReader::new(&file);
            if let Ok(archive) = ZipArchive::new(reader) {
                let count = archive.len();
                zip_entry_count = Some(count);

                if starts_with_dex {
                    polyglot_flags.push(
                        "DEX_AND_ZIP_POLYGLOT: File starts with DEX magic and has a valid ZIP central directory (Janus-style indicator)".to_string(),
                    );
                }

                let zip_kind = classify_zip_central_directory(&archive);
                detected_format = zip_kind;
                mime_type = match zip_kind {
                    DetectedFormat::Apk => "application/vnd.android.package-archive".to_string(),
                    DetectedFormat::Jar => "application/java-archive".to_string(),
                    _ => "application/zip".to_string(),
                };
            }
        }
        ZipEocdCheck::LimitExceeded {
            declared_entries,
            central_dir_bytes,
        } => {
            detected_format = DetectedFormat::Zip;
            mime_type = "application/zip".to_string();
            zip_entry_count = usize::try_from(declared_entries).ok();
            polyglot_flags.push(format!(
                "ZIP_CENTRAL_DIR_LIMIT_EXCEEDED: Declared {declared_entries} entries ({central_dir_bytes} bytes); skipped full central-directory parsing"
            ));
        }
        ZipEocdCheck::MalformedZip64 => {
            detected_format = DetectedFormat::Zip;
            mime_type = "application/zip".to_string();
            polyglot_flags.push(
                "MALFORMED_ZIP64_EOCD: ZIP64 sentinel present without valid ZIP64 EOCD; skipped full central-directory parsing"
                    .to_string(),
            );
        }
    }

    let sha256 = if options.compute_hash {
        file.seek(SeekFrom::Start(0))?;
        Some(compute_sha256(&mut file)?)
    } else {
        None
    };

    let file_extension = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());

    let extension_mismatch = check_extension_mismatch(file_extension.as_deref(), detected_format);
    let (conversion_feasibility, feasibility_reason) = feasibility_for(detected_format);

    Ok(IdentifyReport {
        path: path.display().to_string(),
        size_bytes,
        sha256,
        file_extension,
        detected_format,
        mime_type,
        extension_mismatch,
        polyglot_flags,
        zip_entry_count,
        conversion_feasibility,
        feasibility_reason,
    })
}

fn classify_from_header(header: &[u8]) -> (DetectedFormat, String, Option<usize>) {
    if header.starts_with(b"dex\n") {
        return (
            DetectedFormat::Dex,
            "application/vnd.android.dex".to_string(),
            None,
        );
    }

    // Check binary executable headers safely on bounded header slice
    if let Ok(obj) = Object::parse(header) {
        match obj {
            Object::PE(_) => {
                return (
                    DetectedFormat::PeExecutable,
                    "application/vnd.microsoft.portable-executable".to_string(),
                    None,
                );
            }
            Object::Elf(_) => {
                return (
                    DetectedFormat::ElfBinary,
                    "application/x-elf".to_string(),
                    None,
                );
            }
            Object::Mach(_) => {
                return (
                    DetectedFormat::MachOBinary,
                    "application/x-mach-binary".to_string(),
                    None,
                );
            }
            _ => {}
        }
    } else if header.starts_with(b"MZ") {
        return (
            DetectedFormat::PeExecutable,
            "application/vnd.microsoft.portable-executable".to_string(),
            None,
        );
    } else if header.starts_with(b"\x7fELF") {
        return (
            DetectedFormat::ElfBinary,
            "application/x-elf".to_string(),
            None,
        );
    }

    if let Some(kind) = infer::get(header) {
        let fmt = match kind.mime_type() {
            "application/zip" => DetectedFormat::Zip,
            "application/x-7z-compressed" => DetectedFormat::SevenZip,
            "application/vnd.rar" | "application/x-rar-compressed" => DetectedFormat::Rar,
            "application/pdf" => DetectedFormat::Pdf,
            "image/png" => DetectedFormat::Png,
            "image/jpeg" => DetectedFormat::Jpeg,
            "video/mp4" => DetectedFormat::Mp4,
            _ => DetectedFormat::Unknown,
        };
        return (fmt, kind.mime_type().to_string(), None);
    }

    (
        DetectedFormat::Unknown,
        "application/octet-stream".to_string(),
        None,
    )
}

fn classify_zip_central_directory<R: Read + Seek>(archive: &ZipArchive<R>) -> DetectedFormat {
    let mut has_android_manifest = false;
    let mut has_classes_dex = false;
    let mut has_resources_arsc = false;
    let mut has_apk_payload_dir = false;
    let mut has_bundle_config = false;
    let mut has_base_manifest = false;
    let mut has_toc_pb = false;
    let mut has_manifest_json = false;
    let mut has_nested_apk = false;
    let mut has_meta_inf_manifest = false;
    let mut has_class_file = false;
    let mut has_gradle = false;
    let mut has_project_manifest = false;

    let limit = archive.len().min(MAX_ZIP_ENTRIES_INSPECTED);
    for idx in 0..limit {
        let Some(name) = archive.name_for_index(idx) else {
            continue;
        };
        match name {
            "AndroidManifest.xml" => has_android_manifest = true,
            "resources.arsc" => has_resources_arsc = true,
            "BundleConfig.pb" => has_bundle_config = true,
            "base/manifest/AndroidManifest.xml" => has_base_manifest = true,
            "toc.pb" => has_toc_pb = true,
            "manifest.json" => has_manifest_json = true,
            "META-INF/MANIFEST.MF" => has_meta_inf_manifest = true,
            _ => {}
        }

        if name.starts_with("classes") && name.ends_with(".dex") && !name.contains('/') {
            has_classes_dex = true;
        }
        if name.starts_with("lib/") || name.starts_with("assets/") || name.starts_with("res/") {
            has_apk_payload_dir = true;
        }
        if name.ends_with(".apk") {
            has_nested_apk = true;
        }
        if name.ends_with(".class") {
            has_class_file = true;
        }
        if name.ends_with("build.gradle")
            || name.ends_with("build.gradle.kts")
            || name.ends_with("settings.gradle")
            || name.ends_with("settings.gradle.kts")
        {
            has_gradle = true;
        }
        if name.ends_with("/AndroidManifest.xml") {
            has_project_manifest = true;
        }
    }

    if has_android_manifest && (has_classes_dex || has_resources_arsc || has_apk_payload_dir) {
        DetectedFormat::Apk
    } else if has_bundle_config || has_base_manifest {
        DetectedFormat::Aab
    } else if has_toc_pb && has_nested_apk {
        DetectedFormat::Apks
    } else if has_manifest_json && has_nested_apk {
        DetectedFormat::Xapk
    } else if has_gradle && has_project_manifest {
        DetectedFormat::AndroidGradleProjectZip
    } else if has_meta_inf_manifest || has_class_file {
        DetectedFormat::Jar
    } else if has_nested_apk {
        // Fallback for split APK sets without toc.pb
        DetectedFormat::Apks
    } else {
        DetectedFormat::Zip
    }
}

fn check_extension_mismatch(ext: Option<&str>, format: DetectedFormat) -> bool {
    let Some(ext) = ext else {
        return false;
    };
    match format {
        DetectedFormat::Apk => ext != "apk",
        DetectedFormat::Apks => ext != "apks" && ext != "apkm",
        DetectedFormat::Xapk => ext != "xapk",
        DetectedFormat::Aab => ext != "aab",
        DetectedFormat::Jar => ext != "jar",
        DetectedFormat::Zip | DetectedFormat::AndroidGradleProjectZip => ext != "zip",
        DetectedFormat::SevenZip => ext != "7z",
        DetectedFormat::Rar => ext != "rar",
        DetectedFormat::Dex => ext != "dex",
        DetectedFormat::PeExecutable => !matches!(ext, "exe" | "dll" | "sys"),
        DetectedFormat::ElfBinary => !matches!(ext, "so" | "elf" | "bin" | "o"),
        DetectedFormat::Pdf => ext != "pdf",
        DetectedFormat::Png => ext != "png",
        DetectedFormat::Jpeg => !matches!(ext, "jpg" | "jpeg"),
        DetectedFormat::Mp4 => ext != "mp4",
        DetectedFormat::MachOBinary | DetectedFormat::Unknown => false,
    }
}

fn feasibility_for(format: DetectedFormat) -> (ConversionFeasibility, String) {
    match format {
        DetectedFormat::Apk => (
            ConversionFeasibility::NativeAndroidPackage,
            "Already a native Android APK package (inspectable/verifiable; no conversion needed)."
                .to_string(),
        ),
        DetectedFormat::Aab => (
            ConversionFeasibility::OfficialRepackageable,
            "Official Android App Bundle; convertible to .apks or universal .apk via bundletool (planned v0.2)."
                .to_string(),
        ),
        DetectedFormat::Apks | DetectedFormat::Xapk => (
            ConversionFeasibility::ExtractableArchive,
            "Split APK container; supports safe extraction and per-APK inspection (not a single-step conversion)."
                .to_string(),
        ),
        DetectedFormat::Zip | DetectedFormat::SevenZip | DetectedFormat::Rar => (
            ConversionFeasibility::ExtractableArchive,
            "Archive container; supports safe extraction only. Not directly convertible to APK."
                .to_string(),
        ),
        DetectedFormat::AndroidGradleProjectZip => (
            ConversionFeasibility::ConditionalBuild,
            "Detected Android Gradle source project inside ZIP; requires full Android SDK + Gradle build."
                .to_string(),
        ),
        DetectedFormat::Jar => (
            ConversionFeasibility::ConditionalBuild,
            "Java archive; only Android-compatible bytecode can be compiled to DEX via d8 with an Android manifest."
                .to_string(),
        ),
        DetectedFormat::PeExecutable => (
            ConversionFeasibility::RejectedImpossible,
            "Windows PE executable (.exe/.dll) cannot be converted to a native Android APK (incompatible ISA, PE vs DEX/ELF, Win32 vs ART/Binder)."
                .to_string(),
        ),
        DetectedFormat::Pdf | DetectedFormat::Png | DetectedFormat::Jpeg | DetectedFormat::Mp4 => (
            ConversionFeasibility::RejectedNoValueWrapper,
            "Static document/media format; DroidForge rejects wrapping media files into viewer APKs."
                .to_string(),
        ),
        DetectedFormat::Dex | DetectedFormat::ElfBinary | DetectedFormat::MachOBinary | DetectedFormat::Unknown => (
            ConversionFeasibility::Unknown,
            "Not a standalone installable Android package.".to_string(),
        ),
    }
}

pub(crate) enum ZipEocdCheck {
    NotZip,
    WithinLimits,
    LimitExceeded {
        declared_entries: u64,
        central_dir_bytes: u64,
    },
    MalformedZip64,
}

pub(crate) fn inspect_zip_eocd_limits(file: &mut File, file_size: u64) -> ZipEocdCheck {
    if file_size < ZIP_EOCD_MIN_BYTES as u64 {
        return ZipEocdCheck::NotZip;
    }

    let tail_len = (file_size.min(ZIP_EOCD_MAX_SEARCH as u64)) as usize;
    let tail_start = file_size - tail_len as u64;
    if file.seek(SeekFrom::Start(tail_start)).is_err() {
        return ZipEocdCheck::NotZip;
    }

    let mut tail = vec![0u8; tail_len];
    if file.read_exact(&mut tail).is_err() {
        return ZipEocdCheck::NotZip;
    }

    // Scan backwards for EOCD signature PK\x05\x06 where comment_len matches remaining bytes
    let mut eocd_rel_idx = None;
    let max_i = tail.len().saturating_sub(ZIP_EOCD_MIN_BYTES);
    for i in (0..=max_i).rev() {
        if tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06] {
            let comment_len = u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize;
            if i + ZIP_EOCD_MIN_BYTES + comment_len == tail.len() {
                eocd_rel_idx = Some(i);
                break;
            }
        }
    }

    let Some(eocd_idx) = eocd_rel_idx else {
        return ZipEocdCheck::NotZip;
    };

    let eocd = &tail[eocd_idx..];
    let entries_16 = u16::from_le_bytes([eocd[10], eocd[11]]) as u64;
    let cd_size_32 = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as u64;
    let cd_offset_32 = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;

    let needs_zip64 =
        entries_16 == 0xFFFF || cd_size_32 == 0xFFFF_FFFF || cd_offset_32 == 0xFFFF_FFFF;

    if !needs_zip64 {
        if entries_16 > MAX_ZIP_CENTRAL_DIR_ENTRIES || cd_size_32 > MAX_ZIP_CENTRAL_DIR_BYTES {
            return ZipEocdCheck::LimitExceeded {
                declared_entries: entries_16,
                central_dir_bytes: cd_size_32,
            };
        }
        return ZipEocdCheck::WithinLimits;
    }

    // Check ZIP64 EOCD Locator (20 bytes immediately preceding EOCD)
    let eocd_abs_offset = tail_start + eocd_idx as u64;
    let Some(locator_abs_offset) = eocd_abs_offset.checked_sub(ZIP64_LOCATOR_BYTES as u64) else {
        return ZipEocdCheck::MalformedZip64;
    };

    let mut locator = [0u8; ZIP64_LOCATOR_BYTES];
    if file.seek(SeekFrom::Start(locator_abs_offset)).is_err()
        || file.read_exact(&mut locator).is_err()
    {
        return ZipEocdCheck::MalformedZip64;
    }
    if locator[0..4] != [0x50, 0x4b, 0x06, 0x07] {
        return ZipEocdCheck::MalformedZip64;
    }

    let zip64_eocd_offset = u64::from_le_bytes(locator[8..16].try_into().unwrap_or([0; 8]));
    let Some(zip64_end) = zip64_eocd_offset.checked_add(ZIP64_EOCD_MIN_BYTES as u64) else {
        return ZipEocdCheck::MalformedZip64;
    };
    if zip64_end > locator_abs_offset {
        return ZipEocdCheck::MalformedZip64;
    }

    let mut zip64_eocd = [0u8; ZIP64_EOCD_MIN_BYTES];
    if file.seek(SeekFrom::Start(zip64_eocd_offset)).is_err()
        || file.read_exact(&mut zip64_eocd).is_err()
    {
        return ZipEocdCheck::MalformedZip64;
    }
    if zip64_eocd[0..4] != [0x50, 0x4b, 0x06, 0x06] {
        return ZipEocdCheck::MalformedZip64;
    }

    let entries_64 = u64::from_le_bytes(zip64_eocd[32..40].try_into().unwrap_or([0; 8]));
    let cd_size_64 = u64::from_le_bytes(zip64_eocd[40..48].try_into().unwrap_or([0; 8]));

    if entries_64 > MAX_ZIP_CENTRAL_DIR_ENTRIES || cd_size_64 > MAX_ZIP_CENTRAL_DIR_BYTES {
        return ZipEocdCheck::LimitExceeded {
            declared_entries: entries_64,
            central_dir_bytes: cd_size_64,
        };
    }

    ZipEocdCheck::WithinLimits
}

fn compute_sha256(file: &mut File) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; HASH_BUF_BYTES];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}
