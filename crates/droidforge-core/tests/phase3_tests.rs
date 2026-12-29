use droidforge_core::axml::parse_axml_manifest;
use droidforge_core::error::DroidForgeError;
use droidforge_core::identify::DetectedFormat;
use droidforge_core::inspect::{InspectionDetails, SplitApkRole, inspect_package};
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("droidforge_phase3_tests")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Build a minimal valid UTF-8 AXML binary manifest with package, versionName, versionCode,
/// minSdkVersion, targetSdkVersion, uses-permission, and activity.
fn build_minimal_axml(pkg: &str, ver_name: &str, perm: &str, activity: &str) -> Vec<u8> {
    let strings = vec![
        "manifest",
        "package",
        pkg,
        "versionName",
        ver_name,
        "versionCode",
        "uses-sdk",
        "minSdkVersion",
        "targetSdkVersion",
        "uses-permission",
        "name",
        perm,
        "application",
        "activity",
        activity,
    ];

    // Encode UTF-8 string pool
    let mut pool_data = Vec::new();
    let mut offsets = Vec::new();
    for s in &strings {
        offsets.push(pool_data.len() as u32);
        let bytes = s.as_bytes();
        pool_data.push(bytes.len() as u8);
        pool_data.push(bytes.len() as u8);
        pool_data.extend_from_slice(bytes);
        pool_data.push(0);
    }
    while pool_data.len() % 4 != 0 {
        pool_data.push(0);
    }

    let strings_start = 28u32 + (strings.len() as u32 * 4);
    let pool_chunk_size = strings_start + pool_data.len() as u32;
    let mut pool = Vec::new();
    pool.extend_from_slice(&0x0001u16.to_le_bytes()); // RES_STRING_POOL_TYPE
    pool.extend_from_slice(&28u16.to_le_bytes());
    pool.extend_from_slice(&pool_chunk_size.to_le_bytes());
    pool.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes()); // styleCount
    pool.extend_from_slice(&(1u32 << 8).to_le_bytes()); // UTF8_FLAG
    pool.extend_from_slice(&strings_start.to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
    for off in offsets {
        pool.extend_from_slice(&off.to_le_bytes());
    }
    pool.extend_from_slice(&pool_data);

    fn start_elem(name_idx: u32, attrs: &[(u32, u32, u8, u32)]) -> Vec<u8> {
        let mut c = Vec::new();
        let size = 36u32 + (attrs.len() as u32 * 20);
        c.extend_from_slice(&0x0102u16.to_le_bytes()); // RES_XML_START_ELEMENT_TYPE
        c.extend_from_slice(&16u16.to_le_bytes());
        c.extend_from_slice(&size.to_le_bytes());
        c.extend_from_slice(&1u32.to_le_bytes()); // lineNumber
        c.extend_from_slice(&u32::MAX.to_le_bytes()); // comment
        c.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
        c.extend_from_slice(&name_idx.to_le_bytes());
        c.extend_from_slice(&20u16.to_le_bytes()); // attrStart
        c.extend_from_slice(&20u16.to_le_bytes()); // attrSize
        c.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        c.extend_from_slice(&0u16.to_le_bytes()); // idIndex
        c.extend_from_slice(&0u16.to_le_bytes()); // classIndex
        c.extend_from_slice(&0u16.to_le_bytes()); // styleIndex
        for &(aname, raw, dtype, dval) in attrs {
            c.extend_from_slice(&u32::MAX.to_le_bytes()); // ns
            c.extend_from_slice(&aname.to_le_bytes());
            c.extend_from_slice(&raw.to_le_bytes());
            c.extend_from_slice(&8u16.to_le_bytes()); // size
            c.push(0); // res0
            c.push(dtype);
            c.extend_from_slice(&dval.to_le_bytes());
        }
        c
    }

    let mut body = Vec::new();
    body.extend_from_slice(&pool);
    body.extend_from_slice(&start_elem(
        0,
        &[(1, 2, 0x03, 2), (3, 4, 0x03, 4), (5, u32::MAX, 0x10, 42)],
    ));
    body.extend_from_slice(&start_elem(
        6,
        &[(7, u32::MAX, 0x10, 24), (8, u32::MAX, 0x10, 34)],
    ));
    body.extend_from_slice(&start_elem(9, &[(10, 11, 0x03, 11)]));
    body.extend_from_slice(&start_elem(13, &[(10, 14, 0x03, 14)]));

    let total_size = 8u32 + body.len() as u32;
    let mut out = Vec::new();
    out.extend_from_slice(&0x0003u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&total_size.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

#[test]
fn axml_parser_decodes_synthetic_manifest() {
    let raw = build_minimal_axml(
        "com.example.test",
        "1.2.3",
        "android.permission.INTERNET",
        "com.example.test.MainActivity",
    );
    let m = parse_axml_manifest(&raw).unwrap();
    assert_eq!(m.package_name.as_deref(), Some("com.example.test"));
    assert_eq!(m.version_name.as_deref(), Some("1.2.3"));
    assert_eq!(m.version_code, Some(42));
    assert_eq!(m.min_sdk, Some(24));
    assert_eq!(m.target_sdk, Some(34));
    assert_eq!(m.permissions, vec!["android.permission.INTERNET"]);
    assert_eq!(m.activities, vec!["com.example.test.MainActivity"]);
}

#[test]
fn inspect_apk_dex_abi_and_apks_splits() {
    let base = temp_dir("apk_and_apks");
    let apk_path = base.join("base.apk");
    let axml = build_minimal_axml(
        "com.example.game",
        "2.0",
        "android.permission.VIBRATE",
        ".GameActivity",
    );

    let mut dex_hdr = vec![0u8; 112];
    dex_hdr[0..8].copy_from_slice(b"dex\n035\0");
    dex_hdr[32..36].copy_from_slice(&112u32.to_le_bytes());
    dex_hdr[56..60].copy_from_slice(&10u32.to_le_bytes());

    {
        let f = File::create(&apk_path).unwrap();
        let mut zip = ZipWriter::new(f);
        let opts = SimpleFileOptions::default();
        zip.start_file("AndroidManifest.xml", opts).unwrap();
        zip.write_all(&axml).unwrap();
        zip.start_file("classes.dex", opts).unwrap();
        zip.write_all(&dex_hdr).unwrap();
        zip.start_file("lib/arm64-v8a/libgame.so", opts).unwrap();
        zip.write_all(b"\x7fELF").unwrap();
        zip.finish().unwrap();
    }

    let rep = inspect_package(&apk_path).unwrap();
    assert_eq!(rep.detected_format, DetectedFormat::Apk);
    let InspectionDetails::Apk(apk) = rep.details else {
        panic!("expected APK details");
    };
    assert!(apk.manifest_decoded);
    assert_eq!(apk.package_name.as_deref(), Some("com.example.game"));
    assert_eq!(apk.dex_count, 1);
    assert_eq!(apk.cpu_architectures, vec!["arm64-v8a"]);

    // Build an APKS containing base.apk and split_config.arm64_v8a.apk
    let apks_path = base.join("bundle.apks");
    let apk_bytes = fs::read(&apk_path).unwrap();
    {
        let f = File::create(&apks_path).unwrap();
        let mut zip = ZipWriter::new(f);
        let opts = SimpleFileOptions::default();
        zip.start_file("toc.pb", opts).unwrap();
        zip.write_all(b"toc").unwrap();
        zip.start_file("splits/base-master.apk", opts).unwrap();
        zip.write_all(&apk_bytes).unwrap();
        zip.start_file("splits/split_config.arm64_v8a.apk", opts)
            .unwrap();
        zip.write_all(&apk_bytes).unwrap();
        zip.finish().unwrap();
    }

    let rep_apks = inspect_package(&apks_path).unwrap();
    assert_eq!(rep_apks.detected_format, DetectedFormat::Apks);
    let InspectionDetails::Apks(apks) = rep_apks.details else {
        panic!("expected APKS details");
    };
    assert!(apks.has_base_apk);
    assert!(!apks.has_universal_apk);
    assert_eq!(apks.apk_entries.len(), 2);
    assert_eq!(apks.apk_entries[0].role, SplitApkRole::Base);
    assert_eq!(apks.apk_entries[1].role, SplitApkRole::ConfigSplit);
    assert_eq!(
        apks.apk_entries[1].abi_targeting.as_deref(),
        Some("arm64-v8a")
    );
}

#[test]
fn inspect_rejects_non_android_binary() {
    let base = temp_dir("reject_exe");
    let exe = base.join("not_an_apk.exe");
    fs::write(&exe, b"MZ\x90\x00").unwrap();
    let res = inspect_package(&exe);
    assert!(matches!(
        res,
        Err(DroidForgeError::UnsupportedArchiveFormat(_))
    ));
}
