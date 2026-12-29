use droidforge_core::error::DroidForgeError;
use droidforge_core::report::JsonEnvelope;
use droidforge_core::scanner::{CoverageStatus, ScanOptions, ScanOutput, Verdict, scan_target};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("droidforge_phase5_tests")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_zip(path: &Path, entries: &[(&str, &[u8])]) {
    let f = File::create(path).unwrap();
    let mut zip = ZipWriter::new(f);
    let opts = SimpleFileOptions::default();
    for (name, data) in entries {
        zip.start_file(*name, opts).unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap();
}

#[test]
fn scan_clean_benign_apk_and_json_envelope() {
    let base = temp_dir("clean_apk");
    let apk = base.join("clean.apk");
    build_zip(
        &apk,
        &[
            ("AndroidManifest.xml", b"stub-manifest"),
            ("classes.dex", b"dex\n035\0benign-code"),
            ("lib/arm64-v8a/libnative.so", b"\x7fELFbenign"),
        ],
    );

    let opts = ScanOptions {
        use_clamav: false,
        ..ScanOptions::default()
    };
    let ScanOutput::SingleFile(rep) = scan_target(&apk, &opts).unwrap() else {
        panic!("expected SingleFile");
    };
    // Legitimate lib/arm64-v8a/libnative.so must NOT trigger DF-YARA-004 false positive!
    assert_eq!(rep.verdict, Verdict::NoKnownThreatsFound);
    assert_eq!(rep.coverage, CoverageStatus::FullStatic);
    assert!(rep.disclaimer.contains("never guarantees"));

    let json = serde_json::to_string(&JsonEnvelope::new("scan", &rep)).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["data"]["verdict"], "NO_KNOWN_THREATS_FOUND");
}

#[test]
fn scan_eicar_test_pattern_produces_malicious_match() {
    let base = temp_dir("eicar");
    let apk = base.join("eicar.apk");
    let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    build_zip(
        &apk,
        &[("AndroidManifest.xml", b"stub"), ("classes.dex", eicar)],
    );

    let opts = ScanOptions {
        use_clamav: false,
        ..ScanOptions::default()
    };
    let ScanOutput::SingleFile(rep) = scan_target(&apk, &opts).unwrap() else {
        panic!("expected SingleFile");
    };
    assert_eq!(rep.verdict, Verdict::MaliciousMatch);
    assert!(
        rep.findings
            .iter()
            .any(|f| f.id == "DroidForge_EICAR_Harmless_Test" && f.engine == "yara-x")
    );
}

#[test]
fn scan_suspicious_heuristic_and_multiple_matches() {
    let base = temp_dir("suspicious_multi");
    let apk = base.join("suspicious.apk");
    let dex_payload = b"dex\n035\0dalvik/system/DexClassLoader /system/bin/su java/lang/Runtime;->exec android/accessibilityservice/AccessibilityService performGlobalAction TYPE_APPLICATION_OVERLAY";
    build_zip(
        &apk,
        &[
            ("AndroidManifest.xml", b"stub"),
            ("classes.dex", dex_payload),
            ("assets/hidden_bin", b"\x7fELFpayload"),
        ],
    );

    let opts = ScanOptions {
        use_clamav: false,
        ..ScanOptions::default()
    };
    let ScanOutput::SingleFile(rep) = scan_target(&apk, &opts).unwrap() else {
        panic!("expected SingleFile");
    };
    assert_eq!(rep.verdict, Verdict::Suspicious);
    assert!(rep.findings.len() >= 3);
}

#[test]
fn scan_custom_yara_invalid_empty_and_missing_dirs() {
    let base = temp_dir("custom_yara");
    let sample = base.join("sample.bin");
    fs::write(&sample, b"hello DROIDFORGE_CUSTOM_MARKER world").unwrap();

    // 1. Valid custom rule
    let rules_ok = base.join("rules_ok");
    fs::create_dir_all(&rules_ok).unwrap();
    fs::write(
        rules_ok.join("custom.yar"),
        r#"
rule Custom_Marker {
    meta:
        severity = "malicious"
        description = "Custom marker test"
    strings:
        $m = "DROIDFORGE_CUSTOM_MARKER"
    condition:
        $m
}
"#,
    )
    .unwrap();

    let ScanOutput::SingleFile(rep) = scan_target(
        &sample,
        &ScanOptions {
            custom_yara_dir: Some(rules_ok),
            use_clamav: false,
            ..ScanOptions::default()
        },
    )
    .unwrap() else {
        panic!("expected SingleFile");
    };
    assert_eq!(rep.verdict, Verdict::MaliciousMatch);
    assert!(rep.findings.iter().any(|f| f.id == "Custom_Marker"));

    // 2. Invalid rule -> must error with filename
    let rules_bad = base.join("rules_bad");
    fs::create_dir_all(&rules_bad).unwrap();
    fs::write(rules_bad.join("broken.yar"), "rule broken { condition: }").unwrap();
    let err_bad = scan_target(
        &sample,
        &ScanOptions {
            custom_yara_dir: Some(rules_bad),
            use_clamav: false,
            ..ScanOptions::default()
        },
    );
    assert!(
        matches!(err_bad, Err(DroidForgeError::RuleCompile(msg)) if msg.contains("broken.yar"))
    );

    // 3. Empty custom rules dir -> warning
    let rules_empty = base.join("rules_empty");
    fs::create_dir_all(&rules_empty).unwrap();
    let ScanOutput::SingleFile(rep_empty) = scan_target(
        &sample,
        &ScanOptions {
            custom_yara_dir: Some(rules_empty),
            use_clamav: false,
            ..ScanOptions::default()
        },
    )
    .unwrap() else {
        panic!("expected SingleFile");
    };
    assert!(
        rep_empty
            .warnings
            .iter()
            .any(|w| w.contains("no .yar/.yara files"))
    );

    // 4. Missing custom rules dir -> NotFound error
    let err_missing = scan_target(
        &sample,
        &ScanOptions {
            custom_yara_dir: Some(base.join("does_not_exist")),
            use_clamav: false,
            ..ScanOptions::default()
        },
    );
    assert!(matches!(err_missing, Err(DroidForgeError::NotFound(_))));
}

#[test]
fn scan_handles_truncated_bomb_excessive_entries_symlink_and_limits() {
    let base = temp_dir("edge_cases");

    // 1. Truncated ZIP/APK -> IncompleteAnalysis
    let trunc = base.join("trunc.apk");
    fs::write(&trunc, b"PK\x03\x04\x14\x00").unwrap();
    let opts = ScanOptions {
        use_clamav: false,
        ..ScanOptions::default()
    };
    let ScanOutput::SingleFile(r_trunc) = scan_target(&trunc, &opts).unwrap() else {
        panic!("expected SingleFile");
    };
    assert_eq!(r_trunc.verdict, Verdict::IncompleteAnalysis);
    assert_eq!(r_trunc.coverage, CoverageStatus::PartialCorruptContainer);

    // 2. ZIP size limit / bomb cap -> IncompleteAnalysis
    let big = base.join("big.apk");
    let big_payload = vec![b'B'; 4096];
    build_zip(
        &big,
        &[("AndroidManifest.xml", b"s"), ("classes.dex", &big_payload)],
    );
    let ScanOutput::SingleFile(r_big) = scan_target(
        &big,
        &ScanOptions {
            use_clamav: false,
            max_entry_bytes: 1024,
            ..ScanOptions::default()
        },
    )
    .unwrap() else {
        panic!("expected SingleFile");
    };
    assert_eq!(r_big.verdict, Verdict::IncompleteAnalysis);
    assert_eq!(r_big.coverage, CoverageStatus::PartialSizeOrEntryLimit);

    // 3. Excessive archive entries cap -> IncompleteAnalysis
    let many = base.join("many.zip");
    build_zip(&many, &[("a.txt", b"1"), ("b.txt", b"2"), ("c.txt", b"3")]);
    let ScanOutput::SingleFile(r_many) = scan_target(
        &many,
        &ScanOptions {
            use_clamav: false,
            max_entries: 2,
            ..ScanOptions::default()
        },
    )
    .unwrap() else {
        panic!("expected SingleFile");
    };
    assert_eq!(r_many.verdict, Verdict::IncompleteAnalysis);

    // 4. Symlink input -> SymlinkRejected
    #[cfg(unix)]
    {
        let link = base.join("sym.apk");
        std::os::unix::fs::symlink(&trunc, &link).unwrap();
        assert!(matches!(
            scan_target(&link, &opts),
            Err(DroidForgeError::SymlinkRejected(_))
        ));
    }
}

#[test]
fn scan_directory_and_timeout_and_mock_clamav() {
    let base = temp_dir("dir_and_clamav");
    let scan_dir = base.join("apks");
    fs::create_dir_all(&scan_dir).unwrap();

    let clean = scan_dir.join("a_clean.apk");
    build_zip(
        &clean,
        &[
            ("AndroidManifest.xml", b"s"),
            ("classes.dex", b"dex\n035\0"),
        ],
    );

    let eicar_apk = scan_dir.join("b_eicar.apk");
    build_zip(
        &eicar_apk,
        &[
            ("AndroidManifest.xml", b"s"),
            (
                "classes.dex",
                b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            ),
        ],
    );

    let ScanOutput::Directory(dir_rep) = scan_target(
        &scan_dir,
        &ScanOptions {
            use_clamav: false,
            ..ScanOptions::default()
        },
    )
    .unwrap() else {
        panic!("expected Directory");
    };
    assert_eq!(dir_rep.files_scanned, 2);
    assert_eq!(dir_rep.verdict, Verdict::MaliciousMatch);

    // Mock ClamAV detection + timeout=0ms (YARA-X timeout)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mock_clam = base.join("clamscan_mock.sh");
        fs::write(
            &mock_clam,
            "#!/bin/sh\necho '/tmp/x: Win.Test.EICAR_HDB-1 FOUND'\nexit 1\n",
        )
        .unwrap();
        fs::set_permissions(&mock_clam, fs::Permissions::from_mode(0o755)).unwrap();

        let ScanOutput::SingleFile(r_clam) = scan_target(
            &clean,
            &ScanOptions {
                use_clamav: true,
                clamav_override: Some(Some(mock_clam)),
                ..ScanOptions::default()
            },
        )
        .unwrap() else {
            panic!("expected SingleFile");
        };
        assert_eq!(r_clam.verdict, Verdict::MaliciousMatch);
        assert!(r_clam.findings.iter().any(|f| f.engine == "clamav"));
    }
}

#[test]
fn scan_directory_handles_unreadable_file_and_truncation_honestly() {
    let base = temp_dir("dir_resilience");
    let dir = base.join("mixed");
    fs::create_dir_all(&dir).unwrap();

    let clean = dir.join("a_clean.apk");
    build_zip(
        &clean,
        &[
            ("AndroidManifest.xml", b"s"),
            ("classes.dex", b"dex\n035\0"),
        ],
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let unreadable = dir.join("b_unreadable.apk");
        fs::write(&unreadable, b"secret").unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();

        let out = scan_target(
            &dir,
            &ScanOptions {
                use_clamav: false,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644));

        let ScanOutput::Directory(d) = out else {
            panic!("expected Directory");
        };
        assert_eq!(d.files_scanned, 2);
        // Must NEVER report NoKnownThreatsFound when a file was unreadable!
        assert_eq!(d.verdict, Verdict::IncompleteAnalysis);
        assert!(
            d.reports
                .iter()
                .any(|r| r.verdict == Verdict::NoKnownThreatsFound)
        );
        assert!(
            d.reports
                .iter()
                .any(|r| r.verdict == Verdict::IncompleteAnalysis)
        );

        // Now add an EICAR APK -> MaliciousMatch must be preserved despite unreadable file!
        let eicar = dir.join("c_eicar.apk");
        build_zip(
            &eicar,
            &[(
                "classes.dex",
                b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
            )],
        );
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        let out2 = scan_target(
            &dir,
            &ScanOptions {
                use_clamav: false,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644));
        let ScanOutput::Directory(d2) = out2 else {
            panic!("expected Directory");
        };
        assert_eq!(d2.verdict, Verdict::MaliciousMatch);
    }

    // Truncation test: max_entries = 1 on directory with >= 2 files
    let out_trunc = scan_target(
        &dir,
        &ScanOptions {
            use_clamav: false,
            max_entries: 1,
            ..ScanOptions::default()
        },
    )
    .unwrap();
    let ScanOutput::Directory(d_trunc) = out_trunc else {
        panic!("expected Directory");
    };
    assert!(d_trunc.truncated);
    assert_eq!(d_trunc.verdict, Verdict::IncompleteAnalysis);
    assert_eq!(d_trunc.coverage, CoverageStatus::PartialSizeOrEntryLimit);
}

#[test]
fn scan_7z_decompresses_entries_and_detects_eicar_and_corrupt_7z() {
    let base = temp_dir("sevenz_scan");
    let src = base.join("src");
    fs::create_dir_all(&src).unwrap();
    fs::write(
        src.join("payload.txt"),
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    )
    .unwrap();

    let sz_eicar = base.join("eicar.7z");
    sevenz_rust2::compress_to_path(&src, &sz_eicar).unwrap();

    let ScanOutput::SingleFile(rep) = scan_target(
        &sz_eicar,
        &ScanOptions {
            use_clamav: false,
            ..ScanOptions::default()
        },
    )
    .unwrap() else {
        panic!("expected SingleFile");
    };
    assert_eq!(rep.verdict, Verdict::MaliciousMatch);
    assert!(
        rep.findings
            .iter()
            .any(|f| f.id == "DroidForge_EICAR_Harmless_Test")
    );

    // Corrupt 7z -> IncompleteAnalysis (never NoKnownThreatsFound)
    let corrupt_7z = base.join("corrupt.7z");
    fs::write(&corrupt_7z, b"7z\xBC\xAF\x27\x1C\x00\x04corrupted").unwrap();
    let ScanOutput::SingleFile(rep_bad) = scan_target(
        &corrupt_7z,
        &ScanOptions {
            use_clamav: false,
            ..ScanOptions::default()
        },
    )
    .unwrap() else {
        panic!("expected SingleFile");
    };
    assert_eq!(rep_bad.verdict, Verdict::IncompleteAnalysis);
    assert_eq!(rep_bad.coverage, CoverageStatus::PartialCorruptContainer);
}

#[test]
fn scan_cumulative_deadline_zero_ms_is_deterministic_incomplete() {
    let base = temp_dir("deadline_zero");
    let apk = base.join("clean.apk");
    build_zip(
        &apk,
        &[
            ("AndroidManifest.xml", b"s"),
            ("classes.dex", b"dex\n035\0"),
        ],
    );

    let ScanOutput::SingleFile(rep) = scan_target(
        &apk,
        &ScanOptions {
            use_clamav: false,
            timeout_ms: 0,
            ..ScanOptions::default()
        },
    )
    .unwrap() else {
        panic!("expected SingleFile");
    };
    assert_eq!(rep.verdict, Verdict::IncompleteAnalysis);
    assert_eq!(rep.coverage, CoverageStatus::PartialTimeout);

    let json = serde_json::to_string(&JsonEnvelope::new("scan", &rep)).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed["data"]["verdict"], "INCOMPLETE_ANALYSIS");
    assert_eq!(parsed["data"]["coverage"], "PARTIAL_TIMEOUT");
}
