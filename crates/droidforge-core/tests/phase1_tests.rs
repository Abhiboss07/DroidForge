use droidforge_core::doctor::run_doctor;
use droidforge_core::error::DroidForgeError;
use droidforge_core::identify::{
    ConversionFeasibility, DetectedFormat, IdentifyOptions, identify_file,
};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn temp_file(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join("droidforge_phase1_tests");
    fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

fn write_zip_fixture(name: &str, entries: &[&str], prefix: &[u8]) -> PathBuf {
    let path = temp_file(name);
    let mut buf = Vec::from(prefix);
    {
        let mut cursor = std::io::Cursor::new(&mut buf);
        cursor.set_position(prefix.len() as u64);
        let mut zip = ZipWriter::new(cursor);
        let opts = SimpleFileOptions::default();
        for entry in entries {
            zip.start_file(*entry, opts).unwrap();
            zip.write_all(b"stub").unwrap();
        }
        zip.finish().unwrap();
    }
    fs::write(&path, buf).unwrap();
    path
}

#[test]
fn doctor_reports_core_ready() {
    let report = run_doctor();
    assert!(!report.tools.is_empty());
    let core = report
        .capabilities
        .iter()
        .find(|c| c.name == "core_identification")
        .expect("core_identification capability present");
    assert!(core.ready);
}

#[test]
fn identify_spoofed_pe_exe_as_apk() {
    let path = temp_file("spoofed.apk");
    let mut f = File::create(&path).unwrap();
    // Minimal MZ/PE header bytes
    let mut data = vec![0u8; 256];
    data[0] = b'M';
    data[1] = b'Z';
    f.write_all(&data).unwrap();

    let report = identify_file(&path, &IdentifyOptions::default()).unwrap();
    assert_eq!(report.detected_format, DetectedFormat::PeExecutable);
    assert!(report.extension_mismatch);
    assert_eq!(
        report.conversion_feasibility,
        ConversionFeasibility::RejectedImpossible
    );
    assert!(report.sha256.is_some());
}

#[test]
fn identify_apk_apks_xapk_aab_gradle_zip() {
    let apk = write_zip_fixture("sample.apk", &["AndroidManifest.xml", "classes.dex"], b"");
    let r_apk = identify_file(&apk, &IdentifyOptions::default()).unwrap();
    assert_eq!(r_apk.detected_format, DetectedFormat::Apk);
    assert!(!r_apk.extension_mismatch);

    let apks = write_zip_fixture("sample.apks", &["toc.pb", "splits/base-master.apk"], b"");
    let r_apks = identify_file(&apks, &IdentifyOptions::default()).unwrap();
    assert_eq!(r_apks.detected_format, DetectedFormat::Apks);

    let xapk = write_zip_fixture("sample.xapk", &["manifest.json", "com.example.apk"], b"");
    let r_xapk = identify_file(&xapk, &IdentifyOptions::default()).unwrap();
    assert_eq!(r_xapk.detected_format, DetectedFormat::Xapk);

    let aab = write_zip_fixture(
        "sample.aab",
        &["BundleConfig.pb", "base/manifest/AndroidManifest.xml"],
        b"",
    );
    let r_aab = identify_file(&aab, &IdentifyOptions::default()).unwrap();
    assert_eq!(r_aab.detected_format, DetectedFormat::Aab);
    assert_eq!(
        r_aab.conversion_feasibility,
        ConversionFeasibility::OfficialRepackageable
    );

    let gradle = write_zip_fixture(
        "proj.zip",
        &["build.gradle", "app/src/main/AndroidManifest.xml"],
        b"",
    );
    let r_gradle = identify_file(&gradle, &IdentifyOptions::default()).unwrap();
    assert_eq!(
        r_gradle.detected_format,
        DetectedFormat::AndroidGradleProjectZip
    );
}

#[test]
fn identify_dex_zip_polyglot() {
    let poly = write_zip_fixture(
        "janus_like.apk",
        &["AndroidManifest.xml", "classes.dex"],
        b"dex\n035\0",
    );
    let report = identify_file(
        &poly,
        &IdentifyOptions {
            compute_hash: false,
        },
    )
    .unwrap();
    assert_eq!(report.detected_format, DetectedFormat::Apk);
    assert!(!report.polyglot_flags.is_empty());
    assert!(report.sha256.is_none());
}

#[test]
fn identify_missing_and_dir_errors() {
    let missing = temp_file("does_not_exist_12345.apk");
    assert!(matches!(
        identify_file(&missing, &IdentifyOptions::default()),
        Err(DroidForgeError::NotFound(_))
    ));

    let dir = std::env::temp_dir().join("droidforge_phase1_tests");
    fs::create_dir_all(&dir).unwrap();
    assert!(matches!(
        identify_file(&dir, &IdentifyOptions::default()),
        Err(DroidForgeError::NotAFile(_))
    ));
}

#[test]
fn identify_rejects_symlink() {
    let target = temp_file("symlink_target.bin");
    fs::write(&target, b"hello").unwrap();
    let link = temp_file("symlink_input.apk");
    let _ = fs::remove_file(&link);

    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &link).unwrap();
    #[cfg(unix)]
    assert!(matches!(
        identify_file(&link, &IdentifyOptions::default()),
        Err(DroidForgeError::SymlinkRejected(_))
    ));
}

#[test]
fn identify_empty_random_truncated_and_manifest_only_zip() {
    let empty = temp_file("empty.bin");
    fs::write(&empty, b"").unwrap();
    let r_empty = identify_file(&empty, &IdentifyOptions::default()).unwrap();
    assert_eq!(r_empty.detected_format, DetectedFormat::Unknown);
    assert_eq!(r_empty.size_bytes, 0);

    let random = temp_file("random.bin");
    fs::write(&random, [0x9F, 0x12, 0xA4, 0x55, 0x00, 0x7E, 0xC1, 0x33]).unwrap();
    let r_rand = identify_file(&random, &IdentifyOptions::default()).unwrap();
    assert_eq!(r_rand.detected_format, DetectedFormat::Unknown);

    let trunc = temp_file("truncated.zip");
    fs::write(&trunc, b"PK\x03\x04\x14\x00\x00\x00\x08\x00").unwrap();
    let r_trunc = identify_file(&trunc, &IdentifyOptions::default()).unwrap();
    assert_eq!(r_trunc.detected_format, DetectedFormat::Zip);
    assert_eq!(r_trunc.zip_entry_count, None);

    // Manifest-only ZIP (no classes.dex and no resources.arsc) must NOT be misclassified as Apk
    let manifest_only = write_zip_fixture("manifest_only.zip", &["AndroidManifest.xml"], b"");
    let r_mo = identify_file(&manifest_only, &IdentifyOptions::default()).unwrap();
    assert_eq!(r_mo.detected_format, DetectedFormat::Zip);
}

#[test]
fn identify_rejects_excessive_eocd_and_malformed_zip64() {
    // Synthetic EOCD declaring 60,000 entries (> MAX_ZIP_CENTRAL_DIR_ENTRIES = 50,000)
    let mut eocd = [0u8; 22];
    eocd[0..4].copy_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    eocd[10..12].copy_from_slice(&60_000u16.to_le_bytes());
    eocd[12..16].copy_from_slice(&1024u32.to_le_bytes());
    let excess = temp_file("excess_eocd.zip");
    fs::write(&excess, eocd).unwrap();

    let r_excess = identify_file(
        &excess,
        &IdentifyOptions {
            compute_hash: false,
        },
    )
    .unwrap();
    assert_eq!(r_excess.detected_format, DetectedFormat::Zip);
    assert_eq!(r_excess.zip_entry_count, Some(60_000));
    assert!(
        r_excess
            .polyglot_flags
            .iter()
            .any(|f| f.starts_with("ZIP_CENTRAL_DIR_LIMIT_EXCEEDED"))
    );

    // Synthetic EOCD with ZIP64 sentinel (0xFFFF) but no ZIP64 EOCD locator
    let mut z64_bad = [0u8; 22];
    z64_bad[0..4].copy_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    z64_bad[10..12].copy_from_slice(&0xFFFFu16.to_le_bytes());
    let bad64 = temp_file("malformed_zip64.zip");
    fs::write(&bad64, z64_bad).unwrap();

    let r_bad64 = identify_file(
        &bad64,
        &IdentifyOptions {
            compute_hash: false,
        },
    )
    .unwrap();
    assert_eq!(r_bad64.detected_format, DetectedFormat::Zip);
    assert!(
        r_bad64
            .polyglot_flags
            .iter()
            .any(|f| f.starts_with("MALFORMED_ZIP64_EOCD"))
    );

    // Synthetic valid ZIP64 EOCD + Locator declaring 100,000 entries
    let mut z64_eocd = [0u8; 56];
    z64_eocd[0..4].copy_from_slice(&[0x50, 0x4b, 0x06, 0x06]);
    z64_eocd[32..40].copy_from_slice(&100_000u64.to_le_bytes());
    z64_eocd[40..48].copy_from_slice(&2048u64.to_le_bytes());

    let mut locator = [0u8; 20];
    locator[0..4].copy_from_slice(&[0x50, 0x4b, 0x06, 0x07]);
    locator[8..16].copy_from_slice(&0u64.to_le_bytes());

    let mut eocd64_end = [0u8; 22];
    eocd64_end[0..4].copy_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
    eocd64_end[10..12].copy_from_slice(&0xFFFFu16.to_le_bytes());

    let mut full_z64 = Vec::new();
    full_z64.extend_from_slice(&z64_eocd);
    full_z64.extend_from_slice(&locator);
    full_z64.extend_from_slice(&eocd64_end);
    let excess64 = temp_file("excess_zip64.zip");
    fs::write(&excess64, full_z64).unwrap();

    let r_z64 = identify_file(
        &excess64,
        &IdentifyOptions {
            compute_hash: false,
        },
    )
    .unwrap();
    assert_eq!(r_z64.zip_entry_count, Some(100_000));
    assert!(
        r_z64
            .polyglot_flags
            .iter()
            .any(|f| f.starts_with("ZIP_CENTRAL_DIR_LIMIT_EXCEEDED"))
    );
}

#[cfg(unix)]
#[test]
fn identify_permission_denied() {
    use std::os::unix::fs::PermissionsExt;
    let path = temp_file("unreadable.apk");
    fs::write(&path, b"secret").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();

    let res = identify_file(&path, &IdentifyOptions::default());
    // Restore permissions so cleanup works
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));

    assert!(matches!(res, Err(DroidForgeError::Io(_))));
}
