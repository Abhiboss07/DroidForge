use crate::error::{DroidForgeError, Result};
use crate::identify::{
    DetectedFormat, IdentifyOptions, ZipEocdCheck, identify_file, inspect_zip_eocd_limits,
};
use serde::Serialize;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use zip::ZipArchive;

const COPY_BUF_BYTES: usize = 64 * 1024;
const RATIO_CHECK_MIN_UNCOMPRESSED: u64 = 1024 * 1024; // 1 MiB

#[derive(Debug, Clone, Serialize)]
pub struct ExtractOptions {
    pub max_total_bytes: u64,
    pub max_file_bytes: u64,
    pub max_files: usize,
    pub max_compression_ratio: u64,
    pub dry_run: bool,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            max_total_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB
            max_file_bytes: 512 * 1024 * 1024,       // 512 MiB
            max_files: 50_000,
            max_compression_ratio: 100,
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtractReport {
    pub input_path: String,
    pub output_dir: String,
    pub detected_format: DetectedFormat,
    pub dry_run: bool,
    pub files_extracted: usize,
    pub dirs_created: usize,
    pub bytes_written: u64,
}

pub fn extract_archive(
    input_path: &Path,
    out_dir: &Path,
    options: &ExtractOptions,
) -> Result<ExtractReport> {
    let id_report = identify_file(
        input_path,
        &IdentifyOptions {
            compute_hash: false,
        },
    )?;

    match id_report.detected_format {
        DetectedFormat::Zip
        | DetectedFormat::Apk
        | DetectedFormat::Apks
        | DetectedFormat::Xapk
        | DetectedFormat::Aab
        | DetectedFormat::Jar
        | DetectedFormat::AndroidGradleProjectZip => {
            extract_zip(input_path, out_dir, id_report.detected_format, options)
        }
        DetectedFormat::SevenZip => extract_7z(input_path, out_dir, options),
        other => Err(DroidForgeError::UnsupportedArchiveFormat(format!(
            "{other:?} cannot be safely extracted by built-in Phase 2 extractors"
        ))),
    }
}

fn prepare_output_dir(out_dir: &Path, dry_run: bool) -> Result<Option<PathBuf>> {
    match fs::symlink_metadata(out_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DroidForgeError::SecurityViolation(format!(
                    "output directory must not be a symlink: {}",
                    out_dir.display()
                )));
            }
            if !meta.file_type().is_dir() {
                return Err(DroidForgeError::Archive(format!(
                    "output path exists and is not a directory: {}",
                    out_dir.display()
                )));
            }
            if dry_run {
                Ok(None)
            } else {
                Ok(Some(fs::canonicalize(out_dir)?))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if dry_run {
                Ok(None)
            } else {
                fs::create_dir_all(out_dir)?;
                Ok(Some(fs::canonicalize(out_dir)?))
            }
        }
        Err(e) => Err(DroidForgeError::Io(e)),
    }
}

fn extract_zip(
    input_path: &Path,
    out_dir: &Path,
    format: DetectedFormat,
    options: &ExtractOptions,
) -> Result<ExtractReport> {
    let mut file = File::open(input_path)?;
    let file_size = file.metadata()?.len();

    match inspect_zip_eocd_limits(&mut file, file_size) {
        ZipEocdCheck::WithinLimits => {}
        ZipEocdCheck::LimitExceeded {
            declared_entries,
            central_dir_bytes,
        } => {
            return Err(DroidForgeError::SecurityViolation(format!(
                "ZIP central directory exceeds safety limits ({declared_entries} entries, {central_dir_bytes} bytes)"
            )));
        }
        ZipEocdCheck::MalformedZip64 => {
            return Err(DroidForgeError::SecurityViolation(
                "Malformed ZIP64 EOCD metadata".to_string(),
            ));
        }
        ZipEocdCheck::NotZip => {
            return Err(DroidForgeError::Archive(
                "Truncated or invalid ZIP End-of-Central-Directory".to_string(),
            ));
        }
    }

    file.seek(SeekFrom::Start(0))?;
    let mut archive = ZipArchive::new(BufReader::new(file))
        .map_err(|e| DroidForgeError::Archive(format!("invalid ZIP archive: {e}")))?;

    if archive.len() > options.max_files {
        return Err(DroidForgeError::SecurityViolation(format!(
            "archive entry count {} exceeds max_files limit {}",
            archive.len(),
            options.max_files
        )));
    }

    let canon_out = prepare_output_dir(out_dir, options.dry_run)?;
    let mut files_extracted = 0usize;
    let mut dirs_created = 0usize;
    let mut total_written = 0u64;

    for idx in 0..archive.len() {
        let mut entry = archive.by_index(idx).map_err(|e| {
            DroidForgeError::Archive(format!("failed reading ZIP entry {idx}: {e}"))
        })?;

        if entry.is_symlink() || is_unix_symlink_mode(entry.unix_mode()) {
            return Err(DroidForgeError::SecurityViolation(format!(
                "refusing to extract symlink entry: {}",
                entry.name()
            )));
        }

        let rel_path = sanitize_entry_path(entry.name())?;

        if entry.is_dir() {
            if !options.dry_run {
                let target = out_dir.join(&rel_path);
                ensure_safe_dir(&target, canon_out.as_deref().unwrap())?;
            }
            dirs_created += 1;
            continue;
        }

        let declared_size = entry.size();
        let compressed_size = entry.compressed_size();
        check_declared_bomb(
            declared_size,
            compressed_size,
            total_written,
            options,
            entry.name(),
        )?;

        if options.dry_run {
            total_written = total_written.checked_add(declared_size).ok_or_else(|| {
                DroidForgeError::SecurityViolation("byte counter overflow".into())
            })?;
            files_extracted += 1;
            continue;
        }

        let target_path = out_dir.join(&rel_path);
        if let Some(parent) = target_path.parent() {
            ensure_safe_dir(parent, canon_out.as_deref().unwrap())?;
        }
        reject_if_existing_symlink(&target_path)?;

        let written = stream_bounded_write(&mut entry, &target_path, total_written, options)?;
        total_written = total_written
            .checked_add(written)
            .ok_or_else(|| DroidForgeError::SecurityViolation("byte counter overflow".into()))?;
        files_extracted += 1;
    }

    Ok(ExtractReport {
        input_path: input_path.display().to_string(),
        output_dir: out_dir.display().to_string(),
        detected_format: format,
        dry_run: options.dry_run,
        files_extracted,
        dirs_created,
        bytes_written: total_written,
    })
}

fn extract_7z(
    input_path: &Path,
    out_dir: &Path,
    options: &ExtractOptions,
) -> Result<ExtractReport> {
    let canon_out = prepare_output_dir(out_dir, options.dry_run)?;
    let mut files_extracted = 0usize;
    let mut dirs_created = 0usize;
    let mut total_written = 0u64;
    let mut entry_count = 0usize;

    let file = File::open(input_path)?;
    let mut reader = BufReader::new(file);
    let archive = sevenz_rust2::Archive::read(&mut reader, &sevenz_rust2::Password::empty())
        .map_err(|e| DroidForgeError::Archive(format!("invalid 7z archive: {e}")))?;

    if archive.files.len() > options.max_files {
        return Err(DroidForgeError::SecurityViolation(format!(
            "7z entry count {} exceeds max_files limit {}",
            archive.files.len(),
            options.max_files
        )));
    }

    // Pre-validate all 7z paths, symlinks, and declared sizes before any decompression
    for entry in &archive.files {
        entry_count += 1;
        if entry_count > options.max_files {
            return Err(DroidForgeError::SecurityViolation(
                "7z entry count exceeds max_files limit".to_string(),
            ));
        }
        // Check Windows reparse point (0x0400) and POSIX symlink mode (upper 16 bits)
        let unix_mode = entry.windows_attributes >> 16;
        let is_reparse_point = (entry.windows_attributes & 0x0400) != 0;
        if entry.has_windows_attributes
            && (is_reparse_point || is_unix_symlink_mode(Some(unix_mode)))
        {
            return Err(DroidForgeError::SecurityViolation(format!(
                "refusing to extract symlink/reparse entry from 7z: {}",
                entry.name
            )));
        }
        if entry.is_directory && entry.name.is_empty() {
            continue;
        }
        let _ = sanitize_entry_path(&entry.name)?;
        if !entry.is_directory {
            check_declared_bomb(
                entry.size,
                entry.compressed_size,
                total_written,
                options,
                &entry.name,
            )?;
        }
    }

    if options.dry_run {
        for entry in &archive.files {
            if entry.is_directory {
                dirs_created += 1;
            } else {
                total_written = total_written.checked_add(entry.size).ok_or_else(|| {
                    DroidForgeError::SecurityViolation("byte counter overflow".into())
                })?;
                files_extracted += 1;
            }
        }
        return Ok(ExtractReport {
            input_path: input_path.display().to_string(),
            output_dir: out_dir.display().to_string(),
            detected_format: DetectedFormat::SevenZip,
            dry_run: true,
            files_extracted,
            dirs_created,
            bytes_written: total_written,
        });
    }

    // Stream decompress using sevenz-rust2 BlockDecoder
    let file2 = File::open(input_path)?;
    let mut reader2 = BufReader::new(file2);
    sevenz_rust2::decompress_with_extract_fn(&mut reader2, out_dir, |entry, reader, dest| {
        if entry.is_directory && entry.name.is_empty() {
            return Ok(true);
        }
        let rel_path = sanitize_entry_path(&entry.name)
            .map_err(|e| sevenz_rust2::Error::Other(e.to_string().into()))?;

        if entry.is_directory {
            let target = out_dir.join(&rel_path);
            ensure_safe_dir(&target, canon_out.as_deref().unwrap())
                .map_err(|e| sevenz_rust2::Error::Other(e.to_string().into()))?;
            dirs_created += 1;
            return Ok(true);
        }

        let target = out_dir.join(&rel_path);
        if let Some(parent) = target.parent() {
            ensure_safe_dir(parent, canon_out.as_deref().unwrap())
                .map_err(|e| sevenz_rust2::Error::Other(e.to_string().into()))?;
        }
        reject_if_existing_symlink(&target)
            .map_err(|e| sevenz_rust2::Error::Other(e.to_string().into()))?;

        // Ignore `dest` and write strictly to our sanitized `target`
        let _ = dest;
        let written = stream_bounded_write(reader, &target, total_written, options)
            .map_err(|e| sevenz_rust2::Error::Other(e.to_string().into()))?;
        total_written = total_written
            .checked_add(written)
            .ok_or_else(|| sevenz_rust2::Error::Other("byte counter overflow".into()))?;
        files_extracted += 1;
        Ok(true)
    })
    .map_err(|e| DroidForgeError::Archive(format!("7z extraction failed: {e}")))?;

    Ok(ExtractReport {
        input_path: input_path.display().to_string(),
        output_dir: out_dir.display().to_string(),
        detected_format: DetectedFormat::SevenZip,
        dry_run: false,
        files_extracted,
        dirs_created,
        bytes_written: total_written,
    })
}

fn is_unix_symlink_mode(mode: Option<u32>) -> bool {
    matches!(mode, Some(m) if (m & 0o170_000) == 0o120_000)
}

fn check_declared_bomb(
    declared_size: u64,
    compressed_size: u64,
    total_written: u64,
    options: &ExtractOptions,
    name: &str,
) -> Result<()> {
    if declared_size > options.max_file_bytes {
        return Err(DroidForgeError::SecurityViolation(format!(
            "entry '{name}' size ({declared_size} bytes) exceeds max_file_bytes ({})",
            options.max_file_bytes
        )));
    }
    let projected = total_written
        .checked_add(declared_size)
        .ok_or_else(|| DroidForgeError::SecurityViolation("total size overflow".into()))?;
    if projected > options.max_total_bytes {
        return Err(DroidForgeError::SecurityViolation(format!(
            "projected total extracted size ({projected} bytes) exceeds max_total_bytes ({})",
            options.max_total_bytes
        )));
    }
    if declared_size >= RATIO_CHECK_MIN_UNCOMPRESSED
        && compressed_size > 0
        && (declared_size / compressed_size) > options.max_compression_ratio
    {
        return Err(DroidForgeError::SecurityViolation(format!(
            "entry '{name}' compression ratio ({}:1) exceeds limit ({}:1)",
            declared_size / compressed_size,
            options.max_compression_ratio
        )));
    }
    Ok(())
}

fn stream_bounded_write<R: Read + ?Sized>(
    reader: &mut R,
    target_path: &Path,
    total_written: u64,
    options: &ExtractOptions,
) -> Result<u64> {
    let remaining_total = options.max_total_bytes.saturating_sub(total_written);
    let entry_limit = options.max_file_bytes.min(remaining_total);

    let out_file = File::create(target_path)?;
    let mut writer = BufWriter::new(out_file);
    let mut bounded = reader.take(entry_limit.saturating_add(1));
    let mut buf = vec![0u8; COPY_BUF_BYTES];
    let mut written = 0u64;

    loop {
        let n = bounded.read(&mut buf)?;
        if n == 0 {
            break;
        }
        written += n as u64;
        if written > entry_limit {
            drop(writer);
            let _ = fs::remove_file(target_path);
            return Err(DroidForgeError::SecurityViolation(format!(
                "decompressed stream exceeded safety byte limit ({entry_limit} bytes) at {}",
                target_path.display()
            )));
        }
        writer.write_all(&buf[..n])?;
    }

    writer.flush()?;
    Ok(written)
}

fn ensure_safe_dir(dir: &Path, canon_out: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    let canon_dir = fs::canonicalize(dir)?;
    if !canon_dir.starts_with(canon_out) {
        return Err(DroidForgeError::SecurityViolation(format!(
            "resolved directory escapes extraction root: {}",
            dir.display()
        )));
    }
    Ok(())
}

fn reject_if_existing_symlink(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(DroidForgeError::SecurityViolation(format!(
            "refusing to overwrite existing symlink: {}",
            path.display()
        )));
    }
    Ok(())
}

fn sanitize_entry_path(raw: &str) -> Result<PathBuf> {
    if raw.is_empty() {
        return Err(DroidForgeError::SecurityViolation(
            "empty archive entry path".to_string(),
        ));
    }
    if raw.contains('\0') || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(DroidForgeError::SecurityViolation(format!(
            "archive entry contains control/NUL characters: {raw:?}"
        )));
    }
    if raw.contains('\\') || raw.starts_with('/') {
        return Err(DroidForgeError::SecurityViolation(format!(
            "archive entry uses forbidden separator or absolute path: {raw}"
        )));
    }

    let mut clean = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    DroidForgeError::SecurityViolation("non-UTF8 path segment".to_string())
                })?;
                if s.contains(':') || is_windows_reserved_name(s) {
                    return Err(DroidForgeError::SecurityViolation(format!(
                        "forbidden path segment '{s}' in entry '{raw}'"
                    )));
                }
                clean.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DroidForgeError::SecurityViolation(format!(
                    "path traversal or root/prefix component in entry: {raw}"
                )));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        return Err(DroidForgeError::SecurityViolation(format!(
            "archive entry resolves to empty path: {raw}"
        )));
    }

    Ok(clean)
}

fn is_windows_reserved_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}
