use anyhow::Result;
use clap::{Parser, Subcommand};
use droidforge_core::archive::{ExtractOptions, extract_archive};
use droidforge_core::doctor::run_doctor;
use droidforge_core::error::DroidForgeError;
use droidforge_core::identify::{IdentifyOptions, identify_file};
use droidforge_core::report::JsonEnvelope;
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
        /// Maximum number of entries allowed (default: 50000)
        #[arg(long)]
        max_files: Option<usize>,
        /// Validate paths and limits without writing files to disk
        #[arg(long)]
        dry_run: bool,
        /// Output machine-readable JSON to stdout
        #[arg(long)]
        json: bool,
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
            max_files,
            dry_run,
            json,
        } => {
            let mut opts = ExtractOptions {
                dry_run,
                ..ExtractOptions::default()
            };
            if let Some(mb) = max_bytes {
                opts.max_total_bytes = mb;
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
                        "Validated (dry-run):"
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
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
