use anyhow::Result;
use clap::{Parser, Subcommand};
use droidforge_core::archive::{ExtractOptions, extract_archive};
use droidforge_core::doctor::run_doctor;
use droidforge_core::error::DroidForgeError;
use droidforge_core::identify::{IdentifyOptions, identify_file};
use droidforge_core::inspect::{InspectionDetails, inspect_package};
use droidforge_core::report::JsonEnvelope;
use droidforge_core::scanner::{ScanOptions, ScanOutput, Verdict, scan_target};
use droidforge_core::verify::{SignatureStatus, VerifyOptions, VerifyOutput, verify_target};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "droidforge",
    version,
    about = "DroidForge — Security-first Android package diagnostics, identification, and safe extraction"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Check DroidForge and optional external tool availability
    Doctor {
        /// Output machine-readable JSON to stdout
        #[arg(long)]
        json: bool,
    },
    /// Identify a file's real format using magic bytes and container structure
    Identify {
        /// Path to the file to identify
        file: PathBuf,
        /// Output machine-readable JSON to stdout
        #[arg(long)]
        json: bool,
        /// Skip SHA-256 computation (faster for multi-GB files)
        #[arg(long)]
        no_hash: bool,
    },
    /// Safely extract a supported archive (ZIP, 7Z, APK, APKS, XAPK, AAB, JAR)
    Extract {
        /// Path to the archive file to extract
        file: PathBuf,
        /// Target output directory
        #[arg(long)]
        out: PathBuf,
        /// Maximum total decompressed bytes allowed (default: 2 GiB)
        #[arg(long)]
        max_bytes: Option<u64>,
        /// Maximum single-entry decompressed bytes allowed (default: 512 MiB)
        #[arg(long)]
        max_file_bytes: Option<u64>,
        /// Maximum number of entries allowed (default: 50000)
        #[arg(long)]
        max_files: Option<usize>,
        /// Validate paths, disk space, and limits without writing files to disk
        #[arg(long)]
        dry_run: bool,
        /// Suppress progress output on stderr
        #[arg(long)]
        quiet: bool,
        /// Output machine-readable JSON to stdout
        #[arg(long)]
        json: bool,
    },
    /// Inspect Android package metadata (APK, APKS, XAPK, AAB) without executing code
    Inspect {
        /// Path to the Android package to inspect
        file: PathBuf,
        /// Output machine-readable JSON to stdout
        #[arg(long)]
        json: bool,
    },
    /// Verify APK or split-APK directory signatures and file integrity
    Verify {
        /// Path to an APK file or a directory of split APKs
        path: PathBuf,
        /// Exit with code 5 if verification is incomplete (e.g., apksigner missing)
        #[arg(long)]
        strict: bool,
        /// Output machine-readable JSON to stdout
        #[arg(long)]
        json: bool,
    },
    /// Scan an APK, archive, binary, or directory with YARA-X and heuristics
    Scan {
        /// Path to the file or directory to scan
        path: PathBuf,
        /// Optional custom YARA rules directory
        #[arg(long)]
        yara: Option<PathBuf>,
        /// Disable optional ClamAV out-of-process scan
        #[arg(long)]
        no_clamav: bool,
        /// Exit with code 5 if analysis is incomplete
        #[arg(long)]
        strict: bool,
        /// Output machine-readable JSON to stdout
        #[arg(long)]
        json: bool,
        /// Write JSON report to a file in addition to stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            let code = match err.downcast_ref::<DroidForgeError>() {
                Some(DroidForgeError::SecurityViolation(_))
                | Some(DroidForgeError::SymlinkRejected(_)) => 2,
                Some(DroidForgeError::UnsupportedArchiveFormat(_)) => 4,
                _ => 1,
            };
            eprintln!("error: {err:#}");
            ExitCode::from(code)
        }
    }
}

fn run() -> Result<ExitCode> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Doctor { json } => {
            let report = run_doctor();
            if json {
                let envelope = JsonEnvelope::new("doctor", &report);
                println!("{}", serde_json::to_string_pretty(&envelope)?);
            } else {
                println!(
                    "DroidForge v{} ({}/{})",
                    report.droidforge_version, report.os, report.arch
                );
                println!("\nCapabilities:");
                for cap in &report.capabilities {
                    let status = if cap.ready { "READY" } else { "MISSING" };
                    println!("  [{status}] {} ({}) — {}", cap.name, cap.phase, cap.detail);
                }
                println!("\nExternal Tools:");
                for tool in &report.tools {
                    let status = if tool.available { "FOUND" } else { "absent" };
                    let ver = tool.version.as_deref().unwrap_or("-");
                    println!(
                        "  [{status}] {:<12} {:<24} ({})",
                        tool.name, ver, tool.license
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Identify {
            file,
            json,
            no_hash,
        } => {
            let opts = IdentifyOptions {
                compute_hash: !no_hash,
            };
            let report = identify_file(&file, &opts)?;
            if json {
                let envelope = JsonEnvelope::new("identify", &report);
                println!("{}", serde_json::to_string_pretty(&envelope)?);
            } else {
                println!("Path:        {}", report.path);
                println!("Size:        {} bytes", report.size_bytes);
                if let Some(sha) = &report.sha256 {
                    println!("SHA-256:     {sha}");
                }
                println!(
                    "Format:      {:?} ({})",
                    report.detected_format, report.mime_type
                );
                if report.extension_mismatch {
                    println!(
                        "WARNING:     Extension mismatch detected (possible spoofed extension)!"
                    );
                }
                if let Some(entries) = report.zip_entry_count {
                    println!("ZIP Entries: {entries}");
                }
                for flag in &report.polyglot_flags {
                    println!("ALERT:       {flag}");
                }
                println!(
                    "Feasibility: {:?} — {}",
                    report.conversion_feasibility, report.feasibility_reason
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Extract {
            file,
            out,
            max_bytes,
            max_file_bytes,
            max_files,
            dry_run,
            quiet,
            json,
        } => {
            let mut opts = ExtractOptions {
                dry_run,
                show_progress: !json && !quiet && !dry_run,
                ..ExtractOptions::default()
            };
            if let Some(mb) = max_bytes {
                opts.max_total_bytes = mb;
            }
            if let Some(mfb) = max_file_bytes {
                opts.max_file_bytes = mfb;
            }
            if let Some(mf) = max_files {
                opts.max_files = mf;
            }
            let report = extract_archive(&file, &out, &opts)?;
            if json {
                let envelope = JsonEnvelope::new("extract", &report);
                println!("{}", serde_json::to_string_pretty(&envelope)?);
            } else {
                println!(
                    "{} {} ({:?})",
                    if report.dry_run {
                        "Extraction Plan (dry-run):"
                    } else {
                        "Extracted:"
                    },
                    report.input_path,
                    report.detected_format
                );
                println!("  Output Dir: {}", report.output_dir);
                println!("  Files:      {}", report.files_extracted);
                println!("  Dirs:       {}", report.dirs_created);
                println!("  Bytes:      {}", report.bytes_written);
                println!(
                    "  Disk Plan:  est_req={} B, avail={:?} B, fits={:?}, complete={}",
                    report.preflight.estimated_required_bytes,
                    report.preflight.available_disk_bytes,
                    report.preflight.fits_on_disk,
                    report.preflight.estimate_complete
                );
                for w in &report.preflight.warnings {
                    println!("  WARNING:    {w}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Inspect { file, json } => {
            let report = inspect_package(&file)?;
            if json {
                let envelope = JsonEnvelope::new("inspect", &report);
                println!("{}", serde_json::to_string_pretty(&envelope)?);
            } else {
                println!(
                    "Inspect: {} ({:?}, {} bytes)",
                    report.path, report.detected_format, report.size_bytes
                );
                match &report.details {
                    InspectionDetails::Apk(apk) => {
                        println!(
                            "  Package:     {}",
                            apk.package_name.as_deref().unwrap_or("<unknown>")
                        );
                        println!(
                            "  Version:     {} (code {:?})",
                            apk.version_name.as_deref().unwrap_or("-"),
                            apk.version_code
                        );
                        println!(
                            "  SDK:         min={:?}, target={:?}",
                            apk.min_sdk, apk.target_sdk
                        );
                        println!("  Permissions: {}", apk.permissions.len());
                        println!(
                            "  Components:  {} activities, {} services, {} receivers, {} providers",
                            apk.activities.len(),
                            apk.services.len(),
                            apk.receivers.len(),
                            apk.providers.len()
                        );
                        println!("  DEX Files:   {}", apk.dex_count);
                        println!("  ABIs:        {:?}", apk.cpu_architectures);
                        for anom in &apk.structural_anomalies {
                            println!("  ANOMALY:     {anom}");
                        }
                    }
                    InspectionDetails::Apks(apks) => {
                        println!(
                            "  APKS Set:    {} entries, {} APKs (base={}, universal={}, toc.pb={})",
                            apks.total_entries,
                            apks.apk_entries.len(),
                            apks.has_base_apk,
                            apks.has_universal_apk,
                            apks.toc_pb_present
                        );
                        for entry in &apks.apk_entries {
                            println!(
                                "    - {} [{:?}] ({} B)",
                                entry.archive_path, entry.role, entry.uncompressed_bytes
                            );
                        }
                    }
                    InspectionDetails::Xapk(xapk) => {
                        println!(
                            "  XAPK:        manifest.json={}, {} APKs, {} OBBs",
                            xapk.manifest_json_present,
                            xapk.apk_entries.len(),
                            xapk.obb_entries.len()
                        );
                    }
                    InspectionDetails::Aab(aab) => {
                        println!(
                            "  AAB:         BundleConfig.pb={}, modules={:?}",
                            aab.bundle_config_present, aab.modules
                        );
                        for lim in &aab.limitations {
                            println!("  Note:        {lim}");
                        }
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Verify { path, strict, json } => {
            let output = verify_target(&path, &VerifyOptions::default())?;
            let status = match &output {
                VerifyOutput::SingleApk(r) => r.status,
                VerifyOutput::SplitSet(r) => r.status,
            };
            if json {
                let envelope = JsonEnvelope::new("verify", &output);
                println!("{}", serde_json::to_string_pretty(&envelope)?);
            } else {
                match &output {
                    VerifyOutput::SingleApk(r) => {
                        println!("Verify APK:  {}", r.path);
                        println!("  Status:    {:?}", r.status);
                        println!("  Authority: {}", r.verifier_authority);
                        println!("  SHA-256:   {} (file integrity only)", r.file_sha256);
                        println!(
                            "  Schemes:   v1={} v2={} v3={} v3.1={} v4={}",
                            r.schemes.v1_jar_present,
                            r.schemes.v2_block_present,
                            r.schemes.v3_block_present,
                            r.schemes.v31_block_present,
                            r.schemes.v4_idsig_present
                        );
                        for s in &r.signers {
                            println!(
                                "  Signer #{}: {} (SHA-256: {})",
                                s.signer_index,
                                s.subject_dn.as_deref().unwrap_or("-"),
                                s.sha256_fingerprint.as_deref().unwrap_or("-")
                            );
                        }
                        for w in &r.warnings {
                            println!("  WARNING:   {w}");
                        }
                        for e in &r.errors {
                            println!("  ERROR:     {e}");
                        }
                    }
                    VerifyOutput::SplitSet(s) => {
                        println!("Verify Split Set: {}", s.directory);
                        println!(
                            "  Status:         {:?} ({} APKs, base={})",
                            s.status, s.total_apks, s.has_base_apk
                        );
                        println!(
                            "  Consistency:    pkg={} ver={} signer={:?}",
                            s.package_consistent, s.version_consistent, s.signer_consistent
                        );
                        for issue in &s.consistency_issues {
                            println!("  ISSUE:          {issue}");
                        }
                    }
                }
            }
            let code = match status {
                SignatureStatus::Verified => 0,
                SignatureStatus::Invalid | SignatureStatus::Unsigned => 3,
                SignatureStatus::IncompleteAnalysis => {
                    if strict {
                        5
                    } else {
                        0
                    }
                }
            };
            Ok(ExitCode::from(code))
        }
        Commands::Scan {
            path,
            yara,
            no_clamav,
            strict,
            json,
            out,
        } => {
            let opts = ScanOptions {
                custom_yara_dir: yara,
                use_clamav: !no_clamav,
                ..ScanOptions::default()
            };
            let output = scan_target(&path, &opts)?;
            let verdict = match &output {
                ScanOutput::SingleFile(r) => r.verdict,
                ScanOutput::Directory(d) => d.verdict,
            };

            let envelope = JsonEnvelope::new("scan", &output);
            let json_str = serde_json::to_string_pretty(&envelope)?;
            if let Some(out_path) = out {
                std::fs::write(out_path, &json_str)?;
            }

            if json {
                println!("{json_str}");
            } else {
                match &output {
                    ScanOutput::SingleFile(r) => {
                        println!("Scan:       {} ({:?})", r.path, r.detected_format);
                        println!("Verdict:    {:?}", r.verdict);
                        println!("Coverage:   {:?} (ClamAV: {})", r.coverage, r.clamav_status);
                        println!(
                            "Metrics:    compile={}ms, scan={}ms, entries={}, bytes={}",
                            r.metrics.rule_compile_ms,
                            r.metrics.scan_duration_ms,
                            r.metrics.entries_scanned,
                            r.metrics.bytes_scanned
                        );
                        for f in &r.findings {
                            println!(
                                "  [{:?}] {} ({}): {} @ {}",
                                f.severity, f.id, f.engine, f.title, f.location
                            );
                        }
                        for w in &r.warnings {
                            println!("  WARNING:  {w}");
                        }
                        println!("Disclaimer: {}", r.disclaimer);
                    }
                    ScanOutput::Directory(d) => {
                        println!(
                            "Scan Dir:   {} ({} files, truncated={})",
                            d.directory, d.files_scanned, d.truncated
                        );
                        println!("Verdict:    {:?}", d.verdict);
                        println!("Coverage:   {:?}", d.coverage);
                        for r in &d.reports {
                            println!(
                                "  - {}: {:?} [{:?}] ({} findings)",
                                r.path,
                                r.verdict,
                                r.coverage,
                                r.findings.len()
                            );
                        }
                        for w in &d.warnings {
                            println!("  WARNING:  {w}");
                        }
                    }
                }
            }

            let code = match verdict {
                Verdict::MaliciousMatch | Verdict::Suspicious => 2,
                Verdict::IncompleteAnalysis => {
                    if strict {
                        5
                    } else {
                        0
                    }
                }
                Verdict::PotentiallyUnwanted | Verdict::NoKnownThreatsFound => 0,
            };
            Ok(ExitCode::from(code))
        }
    }
}
