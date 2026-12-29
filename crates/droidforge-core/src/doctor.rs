use serde::Serialize;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct ToolCheck {
    pub name: &'static str,
    pub category: &'static str,
    pub required_for_phase1: bool,
    pub available: bool,
    pub path: Option<String>,
    pub version: Option<String>,
    pub license: &'static str,
    pub notes: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct CapabilityStatus {
    pub name: &'static str,
    pub ready: bool,
    pub phase: &'static str,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub os: &'static str,
    pub arch: &'static str,
    pub droidforge_version: &'static str,
    pub tools: Vec<ToolCheck>,
    pub capabilities: Vec<CapabilityStatus>,
}

pub fn run_doctor() -> DoctorReport {
    let java = probe_tool(
        "java",
        "runtime",
        false,
        &["-version"],
        "GPL-2.0-with-classpath-exception",
        "Required for JVM-based Android tools (Phase 2+)",
    );
    let apksigner = probe_apksigner();
    let bundletool = probe_bundletool();
    let apktool = probe_tool(
        "apktool",
        "android-packaging",
        false,
        &["--version"],
        "Apache-2.0",
        "Optional APK decode/rebuild (Phase 2+)",
    );
    let jadx = probe_tool(
        "jadx",
        "reverse-engineering",
        false,
        &["--version"],
        "Apache-2.0",
        "Optional DEX-to-Java decompiler (Phase 2+)",
    );
    let clamscan = probe_tool(
        "clamscan",
        "malware-scanner",
        false,
        &["--version"],
        "GPL-2.0",
        "Optional out-of-process AV scanner (Phase 5)",
    );
    let clamdscan = probe_tool(
        "clamdscan",
        "malware-scanner",
        false,
        &["--version"],
        "GPL-2.0",
        "Optional ClamAV daemon client (Phase 5)",
    );
    let seven_z = probe_tool(
        "7z",
        "archive",
        false,
        &["i"],
        "LGPL-2.1+",
        "Optional external archive fallback",
    );
    let unrar = probe_tool(
        "unrar",
        "archive",
        false,
        &["-v"],
        "Non-Free (RARLAB)",
        "Optional user-installed RAR extractor; never bundled",
    );

    let capabilities = vec![
        CapabilityStatus {
            name: "core_identification",
            ready: true,
            phase: "Phase 1 (Active)",
            detail: "Pure-Rust magic-byte & container identification".to_string(),
        },
        CapabilityStatus {
            name: "aab_conversion",
            ready: java.available && bundletool.available,
            phase: "v0.2+ (Deferred)",
            detail: if java.available && bundletool.available {
                "java and bundletool detected".to_string()
            } else {
                "Requires java + bundletool".to_string()
            },
        },
        CapabilityStatus {
            name: "apk_signing_verification",
            ready: apksigner.available,
            phase: "Phase 4 (Deferred)",
            detail: if apksigner.available {
                "apksigner detected".to_string()
            } else {
                "apksigner not found on PATH or ANDROID_HOME".to_string()
            },
        },
        CapabilityStatus {
            name: "clamav_scanning",
            ready: clamdscan.available || clamscan.available,
            phase: "Phase 5 (Deferred)",
            detail: if clamdscan.available {
                "clamdscan daemon client detected".to_string()
            } else if clamscan.available {
                "clamscan standalone CLI detected".to_string()
            } else {
                "ClamAV not detected".to_string()
            },
        },
    ];

    DoctorReport {
        os: env::consts::OS,
        arch: env::consts::ARCH,
        droidforge_version: env!("CARGO_PKG_VERSION"),
        tools: vec![
            java, apksigner, bundletool, apktool, jadx, clamscan, clamdscan, seven_z, unrar,
        ],
        capabilities,
    }
}

fn find_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{bin}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

fn probe_tool(
    name: &'static str,
    category: &'static str,
    required_for_phase1: bool,
    args: &[&str],
    license: &'static str,
    notes: &'static str,
) -> ToolCheck {
    let Some(path) = find_in_path(name) else {
        return ToolCheck {
            name,
            category,
            required_for_phase1,
            available: false,
            path: None,
            version: None,
            license,
            notes,
        };
    };

    let version = run_version_probe(&path, args);
    ToolCheck {
        name,
        category,
        required_for_phase1,
        available: true,
        path: Some(path.display().to_string()),
        version,
        license,
        notes,
    }
}

fn probe_apksigner() -> ToolCheck {
    if let Some(path) = find_in_path("apksigner") {
        let version = run_version_probe(&path, &["--version"]);
        return ToolCheck {
            name: "apksigner",
            category: "android-signing",
            required_for_phase1: false,
            available: true,
            path: Some(path.display().to_string()),
            version,
            license: "Android SDK License (apksig is Apache-2.0)",
            notes: "Official APK v1-v4 signer & verifier (Phase 4)",
        };
    }

    // Check ANDROID_HOME / ANDROID_SDK_ROOT build-tools if present
    for env_key in ["ANDROID_HOME", "ANDROID_SDK_ROOT"] {
        if let Some(sdk_root) = env::var_os(env_key) {
            let build_tools = PathBuf::from(sdk_root).join("build-tools");
            if let Ok(entries) = std::fs::read_dir(build_tools) {
                let mut versions: Vec<PathBuf> = entries
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.is_dir())
                    .collect();
                versions.sort();
                if let Some(latest) = versions.last() {
                    let candidate = latest.join("apksigner");
                    if candidate.is_file() {
                        let version = run_version_probe(&candidate, &["--version"]);
                        return ToolCheck {
                            name: "apksigner",
                            category: "android-signing",
                            required_for_phase1: false,
                            available: true,
                            path: Some(candidate.display().to_string()),
                            version,
                            license: "Android SDK License (apksig is Apache-2.0)",
                            notes: "Found in Android SDK build-tools",
                        };
                    }
                }
            }
        }
    }

    ToolCheck {
        name: "apksigner",
        category: "android-signing",
        required_for_phase1: false,
        available: false,
        path: None,
        version: None,
        license: "Android SDK License (apksig is Apache-2.0)",
        notes: "Official APK v1-v4 signer & verifier (Phase 4)",
    }
}

fn probe_bundletool() -> ToolCheck {
    if let Some(path) = find_in_path("bundletool") {
        let version = run_version_probe(&path, &["version"]);
        return ToolCheck {
            name: "bundletool",
            category: "android-packaging",
            required_for_phase1: false,
            available: true,
            path: Some(path.display().to_string()),
            version,
            license: "Apache-2.0",
            notes: "Official AAB to APKS/APK converter (v0.2+)",
        };
    }

    if let Some(jar_path) = env::var_os("BUNDLETOOL_JAR") {
        let p = PathBuf::from(&jar_path);
        if p.is_file() {
            return ToolCheck {
                name: "bundletool",
                category: "android-packaging",
                required_for_phase1: false,
                available: true,
                path: Some(p.display().to_string()),
                version: None,
                license: "Apache-2.0",
                notes: "Configured via BUNDLETOOL_JAR (v0.2+)",
            };
        }
    }

    ToolCheck {
        name: "bundletool",
        category: "android-packaging",
        required_for_phase1: false,
        available: false,
        path: None,
        version: None,
        license: "Apache-2.0",
        notes: "Official AAB to APKS/APK converter (v0.2+)",
    }
}

fn run_version_probe(path: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new(path).args(args).output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = if stdout.trim().is_empty() {
        stderr.as_ref()
    } else {
        stdout.as_ref()
    };
    combined
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|s| s.chars().take(120).collect())
}
