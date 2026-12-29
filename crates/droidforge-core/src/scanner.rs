use crate::doctor::run_doctor;
use crate::error::{DroidForgeError, Result};
use crate::identify::{
    DetectedFormat, IdentifyOptions, ZipEocdCheck, identify_file, inspect_zip_eocd_limits,
};
use crate::inspect::{InspectionDetails, inspect_package};
use crate::verify::{TimedCommandOutput, run_command_with_timeout};
use serde::Serialize;
use std::fs::{self, File};
use std::io::{BufReader, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use yara_x::{Compiler, MetaValue, Rules, ScanError, Scanner, SourceCode};
use zip::ZipArchive;

const BASELINE_YARA_RULES: &str = include_str!("../../../rules/baseline_android.yar");
const MAX_RULE_FILE_BYTES: u64 = 1024 * 1024; // 1 MiB per rule file
const MAX_RULE_FILES: usize = 200;
const RATIO_CHECK_MIN_UNCOMPRESSED: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    NoKnownThreatsFound,
    IncompleteAnalysis,
    PotentiallyUnwanted,
    Suspicious,
    MaliciousMatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CoverageStatus {
    FullStatic,
    PartialMissingEngine,
    PartialSizeOrEntryLimit,
    PartialTimeout,
    PartialCorruptContainer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FindingSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanFinding {
    pub id: String,
    pub engine: String,
    pub severity: FindingSeverity,
    pub category: String,
    pub title: String,
    pub location: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanOptions {
    pub custom_yara_dir: Option<PathBuf>,
    pub use_bundled_rules: bool,
    pub use_clamav: bool,
    pub max_file_bytes: u64,
    pub max_entry_bytes: u64,
    pub max_total_scan_bytes: u64,
    pub max_entries: usize,
    pub max_compression_ratio: u64,
    pub max_nesting_depth: usize,
    pub timeout_ms: u64,
    pub clamav_override: Option<Option<PathBuf>>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            custom_yara_dir: None,
            use_bundled_rules: true,
            use_clamav: true,
            max_file_bytes: 64 * 1024 * 1024,        // 64 MiB
            max_entry_bytes: 32 * 1024 * 1024,       // 32 MiB
            max_total_scan_bytes: 256 * 1024 * 1024, // 256 MiB
            max_entries: 5_000,
            max_compression_ratio: 100,
            max_nesting_depth: 1,
            timeout_ms: 15_000,
            clamav_override: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanMetrics {
    pub rule_compile_ms: u64,
    pub scan_duration_ms: u64,
    pub entries_scanned: usize,
    pub bytes_scanned: u64,
    pub rules_loaded_sources: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileScanReport {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub detected_format: DetectedFormat,
    pub verdict: Verdict,
    pub coverage: CoverageStatus,
    pub clamav_status: String,
    pub disclaimer: String,
    pub findings: Vec<ScanFinding>,
    pub warnings: Vec<String>,
    pub metrics: ScanMetrics,
}

#[derive(Debug, Clone, Serialize)]
pub struct DirectoryScanReport {
    pub directory: String,
    pub verdict: Verdict,
    pub files_scanned: usize,
    pub reports: Vec<FileScanReport>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "target_kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScanOutput {
    SingleFile(Box<FileScanReport>),
    Directory(DirectoryScanReport),
}

pub fn scan_target(path: &Path, options: &ScanOptions) -> Result<ScanOutput> {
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

    let t_compile = Instant::now();
    let (rules, loaded_sources, compile_warnings) = compile_ruleset(options)?;
    let rule_compile_ms = t_compile.elapsed().as_millis() as u64;

    if sym_meta.file_type().is_dir() {
        let mut file_paths = Vec::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let p = entry.path();
            let m = fs::symlink_metadata(&p)?;
            if m.file_type().is_symlink() || !m.file_type().is_file() {
                continue;
            }
            file_paths.push(p);
            if file_paths.len() >= options.max_entries {
                break;
            }
        }
        file_paths.sort();

        let mut reports = Vec::with_capacity(file_paths.len());
        let mut overall_verdict = Verdict::NoKnownThreatsFound;
        for p in &file_paths {
            let rep = scan_single_file(
                p,
                &rules,
                loaded_sources,
                rule_compile_ms,
                &compile_warnings,
                options,
            )?;
            overall_verdict = combine_verdicts(overall_verdict, rep.verdict);
            reports.push(rep);
        }

        return Ok(ScanOutput::Directory(DirectoryScanReport {
            directory: path.display().to_string(),
            verdict: overall_verdict,
            files_scanned: reports.len(),
            reports,
        }));
    }

    if !sym_meta.file_type().is_file() {
        return Err(DroidForgeError::NotAFile(path.display().to_string()));
    }

    let rep = scan_single_file(
        path,
        &rules,
        loaded_sources,
        rule_compile_ms,
        &compile_warnings,
        options,
    )?;
    Ok(ScanOutput::SingleFile(Box::new(rep)))
}

fn compile_ruleset(options: &ScanOptions) -> Result<(Rules, usize, Vec<String>)> {
    let mut compiler = Compiler::new();
    let mut sources_count = 0usize;
    let mut warnings = Vec::new();

    if options.use_bundled_rules {
        let src = SourceCode::from(BASELINE_YARA_RULES).with_origin("bundled:baseline_android.yar");
        compiler.add_source(src).map_err(|e| {
            DroidForgeError::RuleCompile(format!("bundled:baseline_android.yar: {e}"))
        })?;
        sources_count += 1;
    }

    // Load XDG user rules directory if present
    if let Some(xdg_dir) = xdg_rules_dir()
        && xdg_dir.is_dir()
    {
        load_rules_from_dir(
            &xdg_dir,
            &mut compiler,
            &mut sources_count,
            &mut warnings,
            false,
        )?;
    }

    // Load explicit --yara directory if specified
    if let Some(custom_dir) = &options.custom_yara_dir {
        load_rules_from_dir(
            custom_dir,
            &mut compiler,
            &mut sources_count,
            &mut warnings,
            true,
        )?;
    }

    Ok((compiler.build(), sources_count, warnings))
}

fn xdg_rules_dir() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        return Some(PathBuf::from(xdg).join("droidforge").join("rules"));
    }
    #[cfg(unix)]
    if let Some(home) = std::env::var_os("HOME") {
        return Some(
            PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("droidforge")
                .join("rules"),
        );
    }
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return Some(PathBuf::from(local).join("droidforge").join("rules"));
    }
    None
}

fn load_rules_from_dir(
    dir: &Path,
    compiler: &mut Compiler<'_>,
    sources_count: &mut usize,
    warnings: &mut Vec<String>,
    explicit: bool,
) -> Result<()> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if explicit {
                return Err(DroidForgeError::NotFound(dir.display().to_string()));
            }
            return Ok(());
        }
        Err(e) => return Err(DroidForgeError::Io(e)),
    };
    if meta.file_type().is_symlink() {
        return Err(DroidForgeError::SymlinkRejected(dir.display().to_string()));
    }
    if !meta.file_type().is_dir() {
        return Err(DroidForgeError::NotAFile(format!(
            "rules path is not a directory: {}",
            dir.display()
        )));
    }

    let mut rule_files = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        let m = fs::symlink_metadata(&p)?;
        if m.file_type().is_symlink() || !m.file_type().is_file() {
            continue;
        }
        let is_yar = p
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"));
        if is_yar {
            if m.len() > MAX_RULE_FILE_BYTES {
                return Err(DroidForgeError::SecurityViolation(format!(
                    "YARA rule file {} exceeds {} byte limit",
                    p.display(),
                    MAX_RULE_FILE_BYTES
                )));
            }
            rule_files.push(p);
            if rule_files.len() > MAX_RULE_FILES {
                return Err(DroidForgeError::SecurityViolation(format!(
                    "YARA rule count in {} exceeds limit {}",
                    dir.display(),
                    MAX_RULE_FILES
                )));
            }
        }
    }
    rule_files.sort();

    if rule_files.is_empty() && explicit {
        warnings.push(format!(
            "Custom YARA rules directory '{}' contains no .yar/.yara files",
            dir.display()
        ));
    }

    for p in rule_files {
        let text = fs::read_to_string(&p).map_err(|e| {
            DroidForgeError::RuleCompile(format!("failed reading {}: {e}", p.display()))
        })?;
        let origin = p.display().to_string();
        let src = SourceCode::from(text.as_str()).with_origin(origin.as_str());
        compiler
            .add_source(src)
            .map_err(|e| DroidForgeError::RuleCompile(format!("{origin}: {e}")))?;
        *sources_count += 1;
    }

    Ok(())
}

fn scan_single_file(
    path: &Path,
    rules: &Rules,
    rules_loaded_sources: usize,
    rule_compile_ms: u64,
    compile_warnings: &[String],
    options: &ScanOptions,
) -> Result<FileScanReport> {
    let t_scan = Instant::now();
    let id = identify_file(path, &IdentifyOptions { compute_hash: true })?;
    let mut findings = Vec::new();
    let mut warnings = compile_warnings.to_vec();
    let mut entries_scanned = 0usize;
    let mut bytes_scanned = 0u64;
    let mut incomplete_reason: Option<CoverageStatus> = None;

    for flag in &id.polyglot_flags {
        findings.push(ScanFinding {
            id: "DF-STRUCT-POLYGLOT".to_string(),
            engine: "heuristic".to_string(),
            severity: FindingSeverity::High,
            category: "structural-anomaly".to_string(),
            title: "Polyglot or anomalous container header detected".to_string(),
            location: path.display().to_string(),
            evidence: flag.clone(),
        });
    }

    let mut scanner = Scanner::new(rules);
    let timeout = Duration::from_millis(options.timeout_ms);
    scanner.set_timeout(timeout);

    let is_zip_container = matches!(
        id.detected_format,
        DetectedFormat::Apk
            | DetectedFormat::Apks
            | DetectedFormat::Xapk
            | DetectedFormat::Aab
            | DetectedFormat::Zip
            | DetectedFormat::Jar
            | DetectedFormat::AndroidGradleProjectZip
    );

    if is_zip_container {
        // 1. Structural & manifest heuristics for Android packages
        if matches!(
            id.detected_format,
            DetectedFormat::Apk | DetectedFormat::Apks | DetectedFormat::Xapk | DetectedFormat::Aab
        ) {
            collect_package_heuristics(path, &mut findings, &mut warnings);
        }

        // 2. Bounded in-memory streaming YARA-X scan of ZIP entries (no temp extraction)
        let mut file = File::open(path)?;
        match inspect_zip_eocd_limits(&mut file, id.size_bytes) {
            ZipEocdCheck::WithinLimits => {
                file.seek(SeekFrom::Start(0))?;
                match ZipArchive::new(BufReader::new(file)) {
                    Ok(mut archive) => {
                        scan_zip_entries(
                            &mut archive,
                            &mut scanner,
                            path.display().to_string().as_str(),
                            0,
                            options,
                            &mut entries_scanned,
                            &mut bytes_scanned,
                            &mut findings,
                            &mut warnings,
                            &mut incomplete_reason,
                        );
                    }
                    Err(e) => {
                        warnings.push(format!("Corrupted or truncated ZIP archive: {e}"));
                        incomplete_reason = Some(CoverageStatus::PartialCorruptContainer);
                    }
                }
            }
            ZipEocdCheck::LimitExceeded {
                declared_entries,
                central_dir_bytes,
            } => {
                warnings.push(format!(
                    "ZIP central directory exceeded bounds ({declared_entries} entries, {central_dir_bytes} bytes)"
                ));
                incomplete_reason = Some(CoverageStatus::PartialSizeOrEntryLimit);
            }
            ZipEocdCheck::MalformedZip64 | ZipEocdCheck::NotZip => {
                warnings.push("Truncated or malformed ZIP EOCD/ZIP64 metadata".to_string());
                incomplete_reason = Some(CoverageStatus::PartialCorruptContainer);
            }
        }
    } else if id.size_bytes <= options.max_file_bytes {
        let mut f = File::open(path)?;
        let mut buf = Vec::with_capacity(id.size_bytes as usize);
        (&mut f)
            .take(options.max_file_bytes + 1)
            .read_to_end(&mut buf)?;
        if buf.len() as u64 > options.max_file_bytes {
            warnings.push("File exceeded max_file_bytes during scan".to_string());
            incomplete_reason = Some(CoverageStatus::PartialSizeOrEntryLimit);
        } else {
            bytes_scanned = buf.len() as u64;
            entries_scanned = 1;
            run_yara_on_buffer(
                &mut scanner,
                &buf,
                &path.display().to_string(),
                false,
                &mut findings,
                &mut warnings,
                &mut incomplete_reason,
            );
        }
    } else {
        warnings.push(format!(
            "Raw file ({} bytes) exceeds max_file_bytes ({} bytes); skipped YARA-X raw scan",
            id.size_bytes, options.max_file_bytes
        ));
        incomplete_reason = Some(CoverageStatus::PartialSizeOrEntryLimit);
    }

    // 3. Optional out-of-process ClamAV adapter
    let clamav_status = if options.use_clamav {
        run_optional_clamav(
            path,
            options,
            &mut findings,
            &mut warnings,
            &mut incomplete_reason,
        )
    } else {
        "disabled (--no-clamav)".to_string()
    };

    let coverage = if let Some(reason) = incomplete_reason {
        reason
    } else if options.use_clamav && clamav_status == "not_installed" {
        CoverageStatus::PartialMissingEngine
    } else {
        CoverageStatus::FullStatic
    };

    let verdict = aggregate_verdict(&findings, incomplete_reason.is_some());
    let scan_duration_ms = t_scan.elapsed().as_millis() as u64;

    Ok(FileScanReport {
        path: path.display().to_string(),
        size_bytes: id.size_bytes,
        sha256: id.sha256,
        detected_format: id.detected_format,
        verdict,
        coverage,
        clamav_status,
        disclaimer: "Static YARA-X and heuristic analysis only; never guarantees absence of unknown, encrypted, or runtime-packed threats.".to_string(),
        findings,
        warnings,
        metrics: ScanMetrics {
            rule_compile_ms,
            scan_duration_ms,
            entries_scanned,
            bytes_scanned,
            rules_loaded_sources,
        },
    })
}

fn collect_package_heuristics(
    path: &Path,
    findings: &mut Vec<ScanFinding>,
    warnings: &mut Vec<String>,
) {
    match inspect_package(path) {
        Ok(insp) => {
            if let InspectionDetails::Apk(apk) = insp.details {
                for anom in &apk.structural_anomalies {
                    let sev = if anom.starts_with("BADPACK_") {
                        FindingSeverity::High
                    } else if anom == "MANIFEST_DEBUGGABLE_TRUE"
                        || anom == "MANIFEST_CLEARTEXT_TRAFFIC_ENABLED"
                    {
                        FindingSeverity::Medium
                    } else {
                        FindingSeverity::Info
                    };
                    findings.push(ScanFinding {
                        id: "DF-APK-ANOMALY".to_string(),
                        engine: "heuristic".to_string(),
                        severity: sev,
                        category: "structural-anomaly".to_string(),
                        title: anom.clone(),
                        location: path.display().to_string(),
                        evidence: anom.clone(),
                    });
                }
                let has_acc = apk
                    .permissions
                    .iter()
                    .any(|p| p.ends_with("BIND_ACCESSIBILITY_SERVICE"));
                let has_install = apk
                    .permissions
                    .iter()
                    .any(|p| p.ends_with("REQUEST_INSTALL_PACKAGES"));
                if has_acc && has_install {
                    findings.push(ScanFinding {
                        id: "DF-PERM-DROPPER-COMBO".to_string(),
                        engine: "heuristic".to_string(),
                        severity: FindingSeverity::High,
                        category: "permission-combination".to_string(),
                        title:
                            "High-risk permission combination (Accessibility + Install Packages)"
                                .to_string(),
                        location: "AndroidManifest.xml".to_string(),
                        evidence:
                            "Declares both BIND_ACCESSIBILITY_SERVICE and REQUEST_INSTALL_PACKAGES"
                                .to_string(),
                    });
                }
            }
        }
        Err(e) => warnings.push(format!("Package metadata inspection skipped: {e}")),
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_zip_entries<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    scanner: &mut Scanner<'_>,
    container_label: &str,
    depth: usize,
    options: &ScanOptions,
    entries_scanned: &mut usize,
    bytes_scanned: &mut u64,
    findings: &mut Vec<ScanFinding>,
    warnings: &mut Vec<String>,
    incomplete_reason: &mut Option<CoverageStatus>,
) {
    let total = archive.len();
    if total > options.max_entries {
        warnings.push(format!(
            "Archive '{container_label}' has {total} entries (> max_entries {}); scanning capped",
            options.max_entries
        ));
        *incomplete_reason = Some(CoverageStatus::PartialSizeOrEntryLimit);
    }

    let limit = total.min(options.max_entries);
    for idx in 0..limit {
        if *bytes_scanned >= options.max_total_scan_bytes {
            warnings.push(format!(
                "Reached max_total_scan_bytes ({} bytes); stopping archive scan",
                options.max_total_scan_bytes
            ));
            *incomplete_reason = Some(CoverageStatus::PartialSizeOrEntryLimit);
            break;
        }

        let mut entry = match archive.by_index(idx) {
            Ok(e) => e,
            Err(e) => {
                warnings.push(format!("Failed reading archive entry {idx}: {e}"));
                *incomplete_reason = Some(CoverageStatus::PartialCorruptContainer);
                continue;
            }
        };

        let name = entry.name().to_string();
        if entry.is_dir() {
            continue;
        }
        if entry.is_symlink() {
            findings.push(ScanFinding {
                id: "DF-ARCHIVE-SYMLINK".to_string(),
                engine: "heuristic".to_string(),
                severity: FindingSeverity::High,
                category: "archive-security".to_string(),
                title: "Symlink entry inside archive".to_string(),
                location: format!("{container_label}!{name}"),
                evidence: format!("Symlink entry '{name}'"),
            });
            continue;
        }
        if name.contains("..") || name.starts_with('/') || name.contains('\\') {
            findings.push(ScanFinding {
                id: "DF-ARCHIVE-TRAVERSAL".to_string(),
                engine: "heuristic".to_string(),
                severity: FindingSeverity::High,
                category: "archive-security".to_string(),
                title: "Path traversal entry inside archive".to_string(),
                location: format!("{container_label}!{name}"),
                evidence: format!("Suspicious path '{name}'"),
            });
        }

        let declared = entry.size();
        let compressed = entry.compressed_size();
        if declared >= RATIO_CHECK_MIN_UNCOMPRESSED
            && compressed > 0
            && (declared / compressed) > options.max_compression_ratio
        {
            warnings.push(format!(
                "Skipped potential ZIP bomb entry '{name}' (ratio {}:1)",
                declared / compressed
            ));
            *incomplete_reason = Some(CoverageStatus::PartialSizeOrEntryLimit);
            continue;
        }
        if declared > options.max_entry_bytes {
            warnings.push(format!(
                "Skipped entry '{name}' ({declared} bytes > max_entry_bytes {})",
                options.max_entry_bytes
            ));
            *incomplete_reason = Some(CoverageStatus::PartialSizeOrEntryLimit);
            continue;
        }

        let remaining = options.max_total_scan_bytes.saturating_sub(*bytes_scanned);
        let cap = options.max_entry_bytes.min(remaining);
        let mut buf = Vec::with_capacity(declared.min(cap) as usize);
        match (&mut entry)
            .take(cap.saturating_add(1))
            .read_to_end(&mut buf)
        {
            Ok(_) => {}
            Err(e) => {
                warnings.push(format!("Failed decompressing '{name}': {e}"));
                *incomplete_reason = Some(CoverageStatus::PartialCorruptContainer);
                continue;
            }
        }
        if buf.len() as u64 > cap {
            warnings.push(format!("Entry '{name}' exceeded stream scan cap"));
            *incomplete_reason = Some(CoverageStatus::PartialSizeOrEntryLimit);
            continue;
        }

        *bytes_scanned = bytes_scanned.saturating_add(buf.len() as u64);
        *entries_scanned += 1;

        let is_expected_native_lib = name.starts_with("lib/") && name.ends_with(".so");
        let loc = format!("{container_label}!{name}");
        run_yara_on_buffer(
            scanner,
            &buf,
            &loc,
            is_expected_native_lib,
            findings,
            warnings,
            incomplete_reason,
        );

        // Bounded recursive scan for nested .apk/.zip inside .apks/.xapk
        if depth < options.max_nesting_depth
            && (name.ends_with(".apk") || name.ends_with(".zip"))
            && let Ok(mut nested) = ZipArchive::new(Cursor::new(buf))
        {
            scan_zip_entries(
                &mut nested,
                scanner,
                &loc,
                depth + 1,
                options,
                entries_scanned,
                bytes_scanned,
                findings,
                warnings,
                incomplete_reason,
            );
        }
    }
}

fn run_yara_on_buffer(
    scanner: &mut Scanner<'_>,
    buf: &[u8],
    location: &str,
    is_expected_native_lib: bool,
    findings: &mut Vec<ScanFinding>,
    warnings: &mut Vec<String>,
    incomplete_reason: &mut Option<CoverageStatus>,
) {
    match scanner.scan(buf) {
        Ok(results) => {
            for rule in results.matching_rules() {
                let id = rule.identifier().to_string();
                if is_expected_native_lib && id == "DroidForge_Android_Embedded_ELF_Header" {
                    continue;
                }
                let mut sev = FindingSeverity::Medium;
                let mut desc = id.clone();
                for (k, v) in rule.metadata() {
                    if k == "severity"
                        && let MetaValue::String(s) = v
                    {
                        sev = match s.to_ascii_lowercase().as_str() {
                            "critical" => FindingSeverity::Critical,
                            "malicious" | "high" => FindingSeverity::High,
                            "suspicious" => FindingSeverity::High,
                            "pua" | "medium" => FindingSeverity::Medium,
                            "low" => FindingSeverity::Low,
                            _ => FindingSeverity::Info,
                        };
                    } else if k == "description"
                        && let MetaValue::String(s) = v
                    {
                        desc = s.to_string();
                    }
                }
                let is_malicious_meta = rule.metadata().any(|(k, v)| {
                    k == "severity"
                        && matches!(v, MetaValue::String(s) if s.eq_ignore_ascii_case("malicious") || s.eq_ignore_ascii_case("critical"))
                });
                findings.push(ScanFinding {
                    id,
                    engine: "yara-x".to_string(),
                    severity: sev,
                    category: if is_malicious_meta {
                        "yara-malicious".to_string()
                    } else {
                        "yara-indicator".to_string()
                    },
                    title: desc,
                    location: location.to_string(),
                    evidence: format!("Matched YARA-X rule '{}'", rule.identifier()),
                });
            }
        }
        Err(ScanError::Timeout) => {
            warnings.push(format!("YARA-X scan timed out on '{location}'"));
            *incomplete_reason = Some(CoverageStatus::PartialTimeout);
        }
        Err(e) => {
            warnings.push(format!("YARA-X scan error on '{location}': {e}"));
            *incomplete_reason = Some(CoverageStatus::PartialCorruptContainer);
        }
    }
}

fn run_optional_clamav(
    path: &Path,
    options: &ScanOptions,
    findings: &mut Vec<ScanFinding>,
    warnings: &mut Vec<String>,
    incomplete_reason: &mut Option<CoverageStatus>,
) -> String {
    let bin_opt = match &options.clamav_override {
        Some(custom) => custom.clone(),
        None => {
            let doc = run_doctor();
            doc.tools
                .iter()
                .find(|t| t.name == "clamdscan" && t.available)
                .or_else(|| {
                    doc.tools
                        .iter()
                        .find(|t| t.name == "clamscan" && t.available)
                })
                .and_then(|t| t.path.as_ref().map(PathBuf::from))
        }
    };

    let Some(bin) = bin_opt else {
        return "not_installed".to_string();
    };

    let mut cmd = Command::new(&bin);
    cmd.args(["--no-summary", "--infected", "--"]).arg(path);
    let TimedCommandOutput {
        status,
        stdout,
        stderr,
        timed_out,
    } = match run_command_with_timeout(cmd, Duration::from_millis(options.timeout_ms)) {
        Ok(o) => o,
        Err(e) => {
            warnings.push(format!("ClamAV execution failed: {e}"));
            *incomplete_reason = Some(CoverageStatus::PartialMissingEngine);
            return "error".to_string();
        }
    };

    if timed_out {
        warnings.push("ClamAV scan timed out".to_string());
        *incomplete_reason = Some(CoverageStatus::PartialTimeout);
        return "timeout".to_string();
    }

    let Some(exit_status) = status else {
        return "error".to_string();
    };

    match exit_status.code() {
        Some(0) => "clean".to_string(),
        Some(1) => {
            let out = String::from_utf8_lossy(&stdout);
            for line in out.lines() {
                if let Some(sig) = line.trim().strip_suffix(" FOUND") {
                    findings.push(ScanFinding {
                        id: "CLAMAV-FOUND".to_string(),
                        engine: "clamav".to_string(),
                        severity: FindingSeverity::Critical,
                        category: "av-signature".to_string(),
                        title: format!("ClamAV signature match: {sig}"),
                        location: path.display().to_string(),
                        evidence: line.trim().to_string(),
                    });
                }
            }
            "infected".to_string()
        }
        _ => {
            let err = String::from_utf8_lossy(&stderr);
            warnings.push(format!("ClamAV returned error: {}", err.trim()));
            *incomplete_reason = Some(CoverageStatus::PartialMissingEngine);
            "error".to_string()
        }
    }
}

fn aggregate_verdict(findings: &[ScanFinding], has_incomplete: bool) -> Verdict {
    if findings
        .iter()
        .any(|f| f.category == "yara-malicious" || f.engine == "clamav")
    {
        return Verdict::MaliciousMatch;
    }
    if findings.iter().any(|f| f.severity >= FindingSeverity::High) {
        return Verdict::Suspicious;
    }
    if findings
        .iter()
        .any(|f| f.severity >= FindingSeverity::Medium)
    {
        return Verdict::PotentiallyUnwanted;
    }
    if has_incomplete {
        return Verdict::IncompleteAnalysis;
    }
    Verdict::NoKnownThreatsFound
}

fn combine_verdicts(a: Verdict, b: Verdict) -> Verdict {
    a.max(b)
}
