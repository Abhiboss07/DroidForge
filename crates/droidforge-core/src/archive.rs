use crate::error::{DroidForgeError, Result};
use crate::identify::{
    DetectedFormat, IdentifyOptions, ZipEocdCheck, identify_file, inspect_zip_eocd_limits,
};
use serde::Serialize;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use zip::ZipArchive;

const COPY_BUF_BYTES: usize = 64 * 1024;
const RATIO_CHECK_MIN_UNCOMPRESSED: u64 = 1024 * 1024; // 1 MiB
const DEFAULT_RESERVED_DISK_MARGIN_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB

#[derive(Debug, Clone, Serialize)]
pub struct ExtractOptions {
    pub max_total_bytes: u64,
    pub max_file_bytes: u64,
    pub max_files: usize,
    pub max_compression_ratio: u64,
    pub reserved_disk_margin_bytes: u64,
    pub dry_run: bool,
    pub show_progress: bool,
}

impl Default for ExtractOptions {
    fn default() -> Self {
        Self {
            max_total_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB
            max_file_bytes: 512 * 1024 * 1024,       // 512 MiB
            max_files: 50_000,
            max_compression_ratio: 100,
            reserved_disk_margin_bytes: DEFAULT_RESERVED_DISK_MARGIN_BYTES,
            dry_run: false,
            show_progress: false,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct DiskPreflight {
    pub estimated_uncompressed_bytes: u64,
    pub estimate_complete: bool,
    pub reserved_margin_bytes: u64,
    pub estimated_required_bytes: u64,
    pub available_disk_bytes: Option<u64>,
    pub fits_on_disk: Option<bool>,
    pub warnings: Vec<String>,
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
    pub preflight: DiskPreflight,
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

fn build_preflight(
    out_dir: &Path,
    estimated_uncompressed_bytes: u64,
    estimate_complete: bool,
    warnings: Vec<String>,
    options: &ExtractOptions,
) -> DiskPreflight {
    let estimated_required_bytes =
        estimated_uncompressed_bytes.saturating_add(options.reserved_disk_margin_bytes);
    let available_disk_bytes = query_available_disk_bytes(out_dir);
    let fits_on_disk = available_disk_bytes.map(|avail| avail >= estimated_required_bytes);

    DiskPreflight {
        estimated_uncompressed_bytes,
        estimate_complete,
        reserved_margin_bytes: options.reserved_disk_margin_bytes,
        estimated_required_bytes,
        available_disk_bytes,
        fits_on_disk,
        warnings,
    }
}

pub(crate) fn query_available_disk_bytes(path: &Path) -> Option<u64> {
    let mut probe = path;
    while !probe.exists() {
        probe = probe.parent()?;
    }

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = CString::new(probe.as_os_str().as_bytes()).ok()?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
        if rc == 0 {
            return Some((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64));
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = probe;
        None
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

    // Pass 1: Pre-validate all entry paths, duplicates/case-collisions, symlinks, and bomb limits
    let mut seen_paths = HashSet::with_capacity(archive.len());
    let mut estimated_bytes = 0u64;
    let mut estimate_complete = true;
    let mut warnings = Vec::new();
    let mut planned_files = 0usize;
    let mut planned_dirs = 0usize;

    for idx in 0..archive.len() {
        let entry = archive.by_index(idx).map_err(|e| {
            DroidForgeError::Archive(format!("failed reading ZIP entry {idx}: {e}"))
        })?;

        if entry.is_symlink() || is_unix_symlink_mode(entry.unix_mode()) {
            return Err(DroidForgeError::SecurityViolation(format!(
                "refusing to extract symlink entry: {}",
                entry.name()
            )));
        }

        let rel_path = sanitize_entry_path(entry.name())?;
        let norm_key = rel_path.to_string_lossy().to_ascii_lowercase();
        if !seen_paths.insert(norm_key) {
            return Err(DroidForgeError::SecurityViolation(format!(
                "duplicate or case-colliding archive entry path: {}",
                entry.name()
            )));
        }

        if entry.is_dir() {
            planned_dirs += 1;
            continue;
        }

        let declared_size = entry.size();
        let compressed_size = entry.compressed_size();
        if declared_size == 0 && compressed_size > 0 {
            estimate_complete = false;
            warnings.push(format!(
                "entry '{}' has compressed data ({compressed_size} bytes) with 0 declared size; estimate incomplete",
                entry.name()
            ));
        }

        check_declared_bomb(
            declared_size,
            compressed_size,
            estimated_bytes,
            options,
            entry.name(),
        )?;
        estimated_bytes = estimated_bytes
            .checked_add(declared_size)
            .ok_or_else(|| DroidForgeError::SecurityViolation("byte counter overflow".into()))?;
        planned_files += 1;
    }

    let preflight = build_preflight(
        out_dir,
        estimated_bytes,
        estimate_complete,
        warnings,
        options,
    );

    if options.dry_run {
        let _ = prepare_output_dir(out_dir, true)?;
        return Ok(ExtractReport {
            input_path: input_path.display().to_string(),
            output_dir: out_dir.display().to_string(),
            detected_format: format,
            dry_run: true,
            files_extracted: planned_files,
            dirs_created: planned_dirs,
            bytes_written: estimated_bytes,
            preflight,
        });
    }

    if preflight.fits_on_disk == Some(false) {
        return Err(DroidForgeError::Archive(format!(
            "insufficient disk space: required {} bytes (including {} margin), available {} bytes",
            preflight.estimated_required_bytes,
            preflight.reserved_margin_bytes,
            preflight.available_disk_bytes.unwrap_or(0)
        )));
    }

    // Pass 2: Safe atomic streaming extraction
    let canon_out = prepare_output_dir(out_dir, false)?;
    let mut files_extracted = 0usize;
    let mut dirs_created = 0usize;
    let mut total_written = 0u64;

    for idx in 0..archive.len() {
        let mut entry = archive.by_index(idx).map_err(|e| {
            DroidForgeError::Archive(format!("failed reading ZIP entry {idx}: {e}"))
        })?;

        let rel_path = sanitize_entry_path(entry.name())?;
        if entry.is_dir() {
            let target = out_dir.join(&rel_path);
            ensure_safe_dir(&target, canon_out.as_deref().unwrap())?;
            dirs_created += 1;
            continue;
        }

        let target_path = out_dir.join(&rel_path);
        if let Some(parent) = target_path.parent() {
            ensure_safe_dir(parent, canon_out.as_deref().unwrap())?;
        }
        reject_if_existing_symlink(&target_path)?;

        if options.show_progress {
            eprintln!(
                "[{}/{}] Extracting {} ({} bytes)...",
                files_extracted + 1,
                planned_files,
                rel_path.display(),
                entry.size()
            );
        }

        let written =
            stream_atomic_bounded_write(&mut entry, &target_path, idx, total_written, options)?;
        total_written = total_written
            .checked_add(written)
            .ok_or_else(|| DroidForgeError::SecurityViolation("byte counter overflow".into()))?;
        files_extracted += 1;
    }

    Ok(ExtractReport {
        input_path: input_path.display().to_string(),
        output_dir: out_dir.display().to_string(),
        detected_format: format,
        dry_run: false,
        files_extracted,
        dirs_created,
        bytes_written: total_written,
        preflight,
    })
}

fn extract_7z(
    input_path: &Path,
    out_dir: &Path,
    options: &ExtractOptions,
) -> Result<ExtractReport> {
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

    let mut seen_paths = HashSet::with_capacity(archive.files.len());
    let mut estimated_bytes = 0u64;
    let mut planned_files = 0usize;
    let mut planned_dirs = 0usize;

    for entry in &archive.files {
        if entry.is_directory && entry.name.is_empty() {
            continue;
        }
        if entry.is_anti_item {
            return Err(DroidForgeError::SecurityViolation(format!(
                "refusing 7z anti-item entry: {}",
                entry.name
            )));
        }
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
        let rel_path = sanitize_entry_path(&entry.name)?;
        let norm_key = rel_path.to_string_lossy().to_ascii_lowercase();
        if !seen_paths.insert(norm_key) {
            return Err(DroidForgeError::SecurityViolation(format!(
                "duplicate or case-colliding 7z entry path: {}",
                entry.name
            )));
        }
        if entry.is_directory {
            planned_dirs += 1;
        } else {
            check_declared_bomb(
                entry.size,
                entry.compressed_size,
                estimated_bytes,
                options,
                &entry.name,
            )?;
            estimated_bytes = estimated_bytes.checked_add(entry.size).ok_or_else(|| {
                DroidForgeError::SecurityViolation("byte counter overflow".into())
            })?;
            planned_files += 1;
        }
    }

    let preflight = build_preflight(out_dir, estimated_bytes, true, Vec::new(), options);

    if options.dry_run {
        let _ = prepare_output_dir(out_dir, true)?;
        return Ok(ExtractReport {
            input_path: input_path.display().to_string(),
            output_dir: out_dir.display().to_string(),
            detected_format: DetectedFormat::SevenZip,
            dry_run: true,
            files_extracted: planned_files,
            dirs_created: planned_dirs,
            bytes_written: estimated_bytes,
            preflight,
        });
    }

    if preflight.fits_on_disk == Some(false) {
        return Err(DroidForgeError::Archive(format!(
            "insufficient disk space: required {} bytes (including {} margin), available {} bytes",
            preflight.estimated_required_bytes,
            preflight.reserved_margin_bytes,
            preflight.available_disk_bytes.unwrap_or(0)
        )));
    }

    let canon_out = prepare_output_dir(out_dir, false)?;
    let mut files_extracted = 0usize;
    let mut dirs_created = 0usize;
    let mut total_written = 0u64;
    let mut idx = 0usize;

    let file2 = File::open(input_path)?;
    let mut reader2 = BufReader::new(file2);
    sevenz_rust2::decompress_with_extract_fn(&mut reader2, out_dir, |entry, reader, dest| {
        let _ = dest;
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

        if options.show_progress {
            eprintln!(
                "[{}/{}] Extracting {} ({} bytes)...",
                files_extracted + 1,
                planned_files,
                rel_path.display(),
                entry.size
            );
        }

        idx += 1;
        let written = stream_atomic_bounded_write(reader, &target, idx, total_written, options)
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
        preflight,
    })
}

pub(crate) fn is_unix_symlink_mode(mode: Option<u32>) -> bool {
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

fn stream_atomic_bounded_write<R: Read + ?Sized>(
    reader: &mut R,
    target_path: &Path,
    entry_idx: usize,
    total_written: u64,
    options: &ExtractOptions,
) -> Result<u64> {
    let remaining_total = options.max_total_bytes.saturating_sub(total_written);
    let entry_limit = options.max_file_bytes.min(remaining_total);

    let parent = target_path.parent().ok_or_else(|| {
        DroidForgeError::Archive("target path has no parent directory".to_string())
    })?;
    let tmp_path = parent.join(format!(
        ".droidforge_part_{}_{}",
        std::process::id(),
        entry_idx
    ));

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let out_file = open_opts.open(&tmp_path)?;

    let write_res: Result<u64> = (|| {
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
                return Err(DroidForgeError::SecurityViolation(format!(
                    "decompressed stream exceeded safety byte limit ({entry_limit} bytes) at {}",
                    target_path.display()
                )));
            }
            writer.write_all(&buf[..n])?;
        }

        writer.flush()?;
        Ok(written)
    })();

    match write_res {
        Ok(written) => {
            reject_if_existing_symlink(target_path)?;
            fs::rename(&tmp_path, target_path)?;
            Ok(written)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(e)
        }
    }
}

pub(crate) fn ensure_safe_dir(dir: &Path, canon_out: &Path) -> Result<()> {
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

pub(crate) fn reject_if_existing_symlink(path: &Path) -> Result<()> {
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

pub(crate) fn sanitize_entry_path(raw: &str) -> Result<PathBuf> {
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
