use droidforge_core::device::{
    AdbDeviceState, AdbOptions, inspect_device, list_devices, select_authorized_device,
};
use droidforge_core::error::DroidForgeError;
use droidforge_core::installer::{
    InstallerScanOptions, StageStatus, inspect_apk_obb, install_game, parse_sha256_output,
    prepare_apk_obb,
};
use droidforge_core::scanner::{CoverageStatus, Verdict};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("droidforge_game_installer_tests")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_axml(pkg: &str, version_code: u32) -> Vec<u8> {
    let strings = vec![
        "manifest",
        "package",
        pkg,
        "versionCode",
        "uses-sdk",
        "minSdkVersion",
    ];
    let mut pool_data = Vec::new();
    let mut offsets = Vec::new();
    for s in &strings {
        offsets.push(pool_data.len() as u32);
        let b = s.as_bytes();
        pool_data.push(b.len() as u8);
        pool_data.push(b.len() as u8);
        pool_data.extend_from_slice(b);
        pool_data.push(0);
    }
    while pool_data.len() % 4 != 0 {
        pool_data.push(0);
    }
    let strings_start = 28u32 + (strings.len() as u32 * 4);
    let pool_size = strings_start + pool_data.len() as u32;
    let mut pool = Vec::new();
    pool.extend_from_slice(&0x0001u16.to_le_bytes());
    pool.extend_from_slice(&28u16.to_le_bytes());
    pool.extend_from_slice(&pool_size.to_le_bytes());
    pool.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes());
    pool.extend_from_slice(&(1u32 << 8).to_le_bytes());
    pool.extend_from_slice(&strings_start.to_le_bytes());
    pool.extend_from_slice(&0u32.to_le_bytes());
    for o in offsets {
        pool.extend_from_slice(&o.to_le_bytes());
    }
    pool.extend_from_slice(&pool_data);

    fn elem(name_idx: u32, attrs: &[(u32, u32, u8, u32)]) -> Vec<u8> {
        let mut c = Vec::new();
        let size = 36u32 + (attrs.len() as u32 * 20);
        c.extend_from_slice(&0x0102u16.to_le_bytes());
        c.extend_from_slice(&16u16.to_le_bytes());
        c.extend_from_slice(&size.to_le_bytes());
        c.extend_from_slice(&1u32.to_le_bytes());
        c.extend_from_slice(&u32::MAX.to_le_bytes());
        c.extend_from_slice(&u32::MAX.to_le_bytes());
        c.extend_from_slice(&name_idx.to_le_bytes());
        c.extend_from_slice(&20u16.to_le_bytes());
        c.extend_from_slice(&20u16.to_le_bytes());
        c.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        c.extend_from_slice(&0u16.to_le_bytes());
        c.extend_from_slice(&0u16.to_le_bytes());
        c.extend_from_slice(&0u16.to_le_bytes());
        for &(an, raw, dt, dv) in attrs {
            c.extend_from_slice(&u32::MAX.to_le_bytes());
            c.extend_from_slice(&an.to_le_bytes());
            c.extend_from_slice(&raw.to_le_bytes());
            c.extend_from_slice(&8u16.to_le_bytes());
            c.push(0);
            c.push(dt);
            c.extend_from_slice(&dv.to_le_bytes());
        }
        c
    }

    let mut body = Vec::new();
    body.extend_from_slice(&pool);
    body.extend_from_slice(&elem(
        0,
        &[(1, 2, 0x03, 2), (3, u32::MAX, 0x10, version_code)],
    ));
    body.extend_from_slice(&elem(4, &[(5, u32::MAX, 0x10, 29)]));

    let total = 8u32 + body.len() as u32;
    let mut out = Vec::new();
    out.extend_from_slice(&0x0003u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn build_apk(path: &Path, pkg: &str, vc: u32, payload: &[u8]) {
    let f = File::create(path).unwrap();
    let mut zip = ZipWriter::new(f);
    let opts = SimpleFileOptions::default();
    zip.start_file("AndroidManifest.xml", opts).unwrap();
    zip.write_all(&build_axml(pkg, vc)).unwrap();
    zip.start_file("classes.dex", opts).unwrap();
    zip.write_all(payload).unwrap();
    zip.start_file("lib/arm64-v8a/libgame.so", opts).unwrap();
    zip.write_all(b"\x7fELFstub").unwrap();
    zip.finish().unwrap();
}

fn build_zip(path: &Path, entries: &[(&str, &[u8])]) {
    let f = File::create(path).unwrap();
    let mut zip = ZipWriter::new(f);
    let opts = SimpleFileOptions::default();
    for (n, d) in entries {
        zip.start_file(*n, opts).unwrap();
        zip.write_all(d).unwrap();
    }
    zip.finish().unwrap();
}

#[cfg(unix)]
fn write_mock_adb(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join(name);
    fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p
}

#[cfg(unix)]
#[test]
fn device_list_inspect_unauthorized_and_multi_device_selection() {
    let base = temp_dir("device_mock");

    let adb_multi = write_mock_adb(
        &base,
        "adb_multi.sh",
        r#"if [ "$1" = "devices" ]; then
  echo "List of devices attached"
  echo "SER_A001 device product:pong model:Nothing_Phone_3 device:pong"
  echo "SER_X002 unauthorized"
  exit 0
fi
if [ "$1" = "-s" ] && [ "$3" = "shell" ] && [ "$4" = "getprop" ]; then
  case "$5" in
    ro.product.manufacturer) echo "Nothing" ;;
    ro.product.model) echo "A059" ;;
    ro.build.version.release) echo "15" ;;
    ro.build.version.sdk) echo "35" ;;
    ro.product.cpu.abilist) echo "arm64-v8a,armeabi-v7a" ;;
  esac
  exit 0
fi
if [ "$1" = "-s" ] && [ "$3" = "shell" ] && [ "$4" = "df" ]; then
  echo "Filesystem 1B-blocks Used Available Use% Mounted on"
  echo "/dev/fuse 128000000000 28000000000 100000000000 22% /sdcard"
  exit 0
fi
exit 0"#,
    );

    let opts = AdbOptions {
        adb_override: Some(adb_multi),
        ..AdbOptions::default()
    };

    let devs = list_devices(&opts).unwrap();
    assert_eq!(devs.len(), 2);
    assert_eq!(devs[0].state, AdbDeviceState::Device);
    assert_eq!(devs[1].state, AdbDeviceState::Unauthorized);

    // Must refuse to pick arbitrarily when 2 devices exist
    assert!(select_authorized_device(None, &opts).is_err());

    // Selecting unauthorized device must return SecurityViolation
    assert!(matches!(
        select_authorized_device(Some("SER_X002"), &opts),
        Err(DroidForgeError::SecurityViolation(_))
    ));

    // Selecting authorized Nothing device succeeds dynamically
    let insp = inspect_device(Some("SER_A001"), &opts).unwrap();
    assert_eq!(insp.manufacturer.as_deref(), Some("Nothing"));
    assert_eq!(insp.sdk_level, Some(35));
    assert_eq!(insp.storage.unwrap().available_bytes, 100_000_000_000);
}

#[test]
fn inspect_and_prepare_apk_obb_valid_mismatch_and_security_guards() {
    let base = temp_dir("inspect_prepare");
    let apk = base.join("game.apk");
    build_apk(&apk, "com.example.biggame", 100, b"dex\n035\0clean");

    let obb_zip = base.join("data_archive.zip");
    build_zip(
        &obb_zip,
        &[(
            "Android/obb/com.example.biggame/main.100.com.example.biggame.obb",
            b"OBBDATA123",
        )],
    );

    let mut opts = InstallerScanOptions::default();
    opts.scan.use_clamav = false;
    let rep = inspect_apk_obb(&apk, &obb_zip, &opts).unwrap();
    assert_eq!(rep.summary.package_name, "com.example.biggame");
    assert_eq!(rep.obb_entries.len(), 1);
    assert!(rep.obb_entries[0].matches_expected_package);
    assert_eq!(rep.summary.overall_verdict, Verdict::NoKnownThreatsFound);

    // Prepare OBB -> creates install-manifest.json with SHA-256
    let work = base.join("work");
    let manifest = prepare_apk_obb(&apk, &obb_zip, &work, &opts).unwrap();
    assert_eq!(manifest.prepared_obbs.len(), 1);
    assert!(Path::new(&manifest.prepared_obbs[0].local_path).is_file());
    assert!(Path::new(&manifest.manifest_path).is_file());

    // Wrong package / wrong OBB filename warning
    let wrong_obb = base.join("wrong.zip");
    build_zip(&wrong_obb, &[("main.99.com.other.game.obb", b"OBBDATA")]);
    let rep_wrong = inspect_apk_obb(&apk, &wrong_obb, &opts).unwrap();
    assert!(!rep_wrong.obb_entries[0].matches_expected_package);
    assert!(!rep_wrong.compatibility_warnings.is_empty());

    // Path traversal & duplicate entries inside OBB ZIP
    let trav = base.join("trav.zip");
    build_zip(
        &trav,
        &[("../../main.100.com.example.biggame.obb", b"evil")],
    );
    assert!(matches!(
        inspect_apk_obb(&apk, &trav, &opts),
        Err(DroidForgeError::SecurityViolation(_))
    ));

    let dup = base.join("dup.zip");
    build_zip(
        &dup,
        &[
            ("Main.100.com.example.biggame.obb", b"a"),
            ("main.100.com.example.biggame.obb", b"b"),
        ],
    );
    assert!(matches!(
        inspect_apk_obb(&apk, &dup, &opts),
        Err(DroidForgeError::SecurityViolation(_))
    ));
}

#[test]
fn install_game_unconditional_hard_block_on_malicious_match() {
    let base = temp_dir("malicious_block");
    let apk = base.join("clean.apk");
    build_apk(&apk, "com.example.test", 1, b"dex\n035\0clean");

    let obb_eicar = base.join("obb_eicar.zip");
    build_zip(
        &obb_eicar,
        &[(
            "main.1.com.example.test.obb",
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
        )],
    );

    #[cfg(unix)]
    {
        let mock_adb = write_mock_adb(
            &base,
            "adb_ok.sh",
            r#"if [ "$1" = "devices" ]; then echo "List of devices attached"; echo "SER1 device"; exit 0; fi
if [ "$3" = "shell" ] && [ "$4" = "getprop" ]; then
  case "$5" in
    ro.product.manufacturer) echo "Nothing" ;;
    ro.build.version.sdk) echo "36" ;;
    ro.product.cpu.abilist) echo "arm64-v8a" ;;
  esac
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "df" ]; then
  echo "FS 1B-blocks Used Avail Use% Mnt"
  echo "/dev/fuse 10000000000 1000000000 9000000000 10% /sdcard"
  exit 0
fi
exit 0"#,
        );
        let mut opts = InstallerScanOptions::default();
        opts.scan.use_clamav = false;
        let rep = install_game(
            &apk,
            &obb_eicar,
            &base.join("work"),
            Some("SER1"),
            true, // Even with confirmed=true (--yes), MALICIOUS_MATCH must hard-block!
            &AdbOptions {
                adb_override: Some(mock_adb),
                ..AdbOptions::default()
            },
            &opts,
        )
        .unwrap();
        assert!(!rep.overall_success);
        assert!(rep.security_summary.blocked_by_malware_policy);
        assert_eq!(rep.stages.last().unwrap().status, StageStatus::Blocked);
    }
}

#[cfg(unix)]
#[test]
fn install_game_mock_e2e_existing_obb_and_permission_denied() {
    let base = temp_dir("install_e2e");
    let apk = base.join("game.apk");
    build_apk(&apk, "com.example.game", 10, b"dex\n035\0clean");

    let obb = base.join("obb.zip");
    build_zip(&obb, &[("main.10.com.example.game.obb", b"OBB_PAYLOAD")]);

    let mock_ok = write_mock_adb(
        &base,
        "adb_e2e.sh",
        r#"if [ "$1" = "devices" ]; then echo "List of devices attached"; echo "NPH3 device"; exit 0; fi
if [ "$3" = "shell" ] && [ "$4" = "getprop" ]; then
  case "$5" in
    ro.product.manufacturer) echo "Nothing" ;;
    ro.product.model) echo "Phone 3" ;;
    ro.build.version.release) echo "16" ;;
    ro.build.version.sdk) echo "36" ;;
    ro.product.cpu.abilist) echo "arm64-v8a" ;;
  esac
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "df" ]; then
  echo "FS 1B-blocks Used Avail Use% Mnt"
  echo "/dev/fuse 128000000000 10000000000 118000000000 10% /sdcard"
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "ls" ]; then exit 1; fi
if [ "$3" = "shell" ] && [ "$4" = "stat" ]; then echo "11"; exit 0; fi
if [ "$3" = "shell" ] && [ "$4" = "sha256sum" ]; then
  echo "1c74079f3adceead2c421f16c09924369bd82f1d7306a808fc3fcf9faa1e085b  /sdcard/Android/obb/com.example.game/main.10.com.example.game.obb"
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "pm" ]; then echo "package:/data/app/com.example.game/base.apk"; exit 0; fi
exit 0"#,
    );

    let mut opts = InstallerScanOptions {
        device_margin_bytes: 1024,
        host_margin_bytes: 1024,
        ..InstallerScanOptions::default()
    };
    opts.scan.use_clamav = false;

    let rep = install_game(
        &apk,
        &obb,
        &base.join("work"),
        Some("NPH3"),
        true,
        &AdbOptions {
            adb_override: Some(mock_ok),
            ..AdbOptions::default()
        },
        &opts,
    )
    .unwrap();
    assert!(rep.overall_success);
    assert!(rep.apk_installed);
    assert!(rep.obb_transferred);
    assert!(rep.package_verified_on_device);
    assert_eq!(rep.owner_guidance.len(), 5);
}

#[test]
fn inspect_obb_encrypted_entry_symlink_and_malformed_zip() {
    let base = temp_dir("obb_sec_edges");
    let apk = base.join("game.apk");
    build_apk(&apk, "com.example.game", 10, b"dex\n035\0clean");

    // 1. Symlink entry in OBB ZIP must be rejected
    let sym_obb = base.join("sym.obb.zip");
    {
        let f = File::create(&sym_obb).unwrap();
        let mut zw = ZipWriter::new(f);
        zw.add_symlink(
            "main.10.com.example.game.obb",
            "/etc/passwd",
            SimpleFileOptions::default(),
        )
        .unwrap();
        zw.finish().unwrap();
    }
    let mut scan_opts = InstallerScanOptions::default();
    scan_opts.scan.use_clamav = false;
    let err = inspect_apk_obb(&apk, &sym_obb, &scan_opts).unwrap_err();
    assert!(
        err.to_string().contains("symlink"),
        "expected symlink error, got: {err}"
    );

    // 2. Malformed / non-ZIP OBB must be rejected cleanly
    let bad_obb = base.join("not_a_zip.obb.zip");
    fs::write(&bad_obb, b"NOT_A_ZIP_HEADER_GARBAGE").unwrap();
    assert!(inspect_apk_obb(&apk, &bad_obb, &scan_opts).is_err());

    // 3. Encrypted ZIP entry (set general-purpose bit 0x0001 on second entry's local & central headers)
    let enc_obb = base.join("encrypted.obb.zip");
    build_zip(
        &enc_obb,
        &[
            ("main.10.com.example.game.obb", b"CLEAN_OBB_PAYLOAD"),
            ("patch.10.com.example.game.obb", b"SECRET_PAYLOAD"),
        ],
    );
    let mut raw = fs::read(&enc_obb).unwrap();
    if let Some(pos) = raw.windows(4).rposition(|w| w == b"PK\x03\x04") {
        raw[pos + 6] |= 0x01;
    }
    if let Some(pos) = raw.windows(4).rposition(|w| w == b"PK\x01\x02") {
        raw[pos + 8] |= 0x01;
    }
    fs::write(&enc_obb, &raw).unwrap();

    let rep = inspect_apk_obb(&apk, &enc_obb, &scan_opts).unwrap();
    assert_eq!(rep.obb_scan.encrypted_entries, 1);
    assert_eq!(rep.obb_scan.files_skipped, 1);
    assert_eq!(rep.summary.overall_verdict, Verdict::IncompleteAnalysis);
    assert!(
        prepare_apk_obb(&apk, &enc_obb, &base.join("prep_enc"), &scan_opts).is_err(),
        "prepare must refuse encrypted OBB entries"
    );
}

#[cfg(unix)]
#[test]
fn install_game_failure_modes_storage_existing_obb_perm_hyperos_and_skip_hash() {
    let base = temp_dir("install_failures");
    let apk = base.join("game.apk");
    build_apk(&apk, "com.example.game", 10, b"dex\n035\0clean");

    let obb = base.join("obb.zip");
    build_zip(&obb, &[("main.10.com.example.game.obb", b"OBB_PAYLOAD")]);

    let mut opts = InstallerScanOptions {
        device_margin_bytes: 1024,
        host_margin_bytes: 1024,
        ..InstallerScanOptions::default()
    };
    opts.scan.use_clamav = false;

    // 1. Insufficient device storage
    let mock_low_space = write_mock_adb(
        &base,
        "adb_low_space.sh",
        r#"if [ "$1" = "devices" ]; then echo "List of devices attached"; echo "NPH3 device"; exit 0; fi
if [ "$3" = "shell" ] && [ "$4" = "getprop" ]; then
  case "$5" in
    ro.product.manufacturer) echo "Nothing" ;;
    ro.product.model) echo "Phone 3" ;;
    ro.build.version.release) echo "16" ;;
    ro.build.version.sdk) echo "36" ;;
    ro.product.cpu.abilist) echo "arm64-v8a" ;;
  esac
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "df" ]; then
  echo "FS 1B-blocks Used Avail Use% Mnt"
  echo "/dev/fuse 10000 9900 100 99% /sdcard"
  exit 0
fi
exit 0"#,
    );
    let err = install_game(
        &apk,
        &obb,
        &base.join("work_low"),
        Some("NPH3"),
        true,
        &AdbOptions {
            adb_override: Some(mock_low_space),
            ..AdbOptions::default()
        },
        &opts,
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("Insufficient device /sdcard space"),
        "unexpected error: {err}"
    );

    // 2. Existing OBB directory without --overwrite-obb must fail and preserve existing data
    let mock_existing_obb = write_mock_adb(
        &base,
        "adb_existing_obb.sh",
        r#"if [ "$1" = "devices" ]; then echo "List of devices attached"; echo "NPH3 device"; exit 0; fi
if [ "$3" = "shell" ] && [ "$4" = "getprop" ]; then
  case "$5" in
    ro.product.manufacturer) echo "Nothing" ;;
    ro.product.model) echo "Phone 3" ;;
    ro.build.version.release) echo "16" ;;
    ro.build.version.sdk) echo "36" ;;
    ro.product.cpu.abilist) echo "arm64-v8a" ;;
  esac
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "df" ]; then
  echo "FS 1B-blocks Used Avail Use% Mnt"
  echo "/dev/fuse 128000000000 10000000000 118000000000 10% /sdcard"
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "ls" ]; then
  echo "main.10.com.example.game.obb"
  exit 0
fi
exit 0"#,
    );
    let rep_existing = install_game(
        &apk,
        &obb,
        &base.join("work_existing"),
        Some("NPH3"),
        true,
        &AdbOptions {
            adb_override: Some(mock_existing_obb),
            ..AdbOptions::default()
        },
        &opts,
    )
    .unwrap();
    assert!(!rep_existing.overall_success);
    assert!(rep_existing.apk_installed);
    assert!(!rep_existing.obb_transferred);
    assert!(
        rep_existing
            .stages
            .iter()
            .any(|s| s.status == StageStatus::Blocked && s.detail.contains("overwrite-obb")),
        "expected overwrite-obb guard message in stages: {:?}",
        rep_existing.stages
    );

    // 3. Permission denied on /sdcard/Android/obb/ (direct mkdir and fallback mv both denied)
    let mock_perm_denied = write_mock_adb(
        &base,
        "adb_perm_denied.sh",
        r#"if [ "$1" = "devices" ]; then echo "List of devices attached"; echo "NPH3 device"; exit 0; fi
if [ "$3" = "shell" ] && [ "$4" = "getprop" ]; then
  case "$5" in
    ro.product.manufacturer) echo "Nothing" ;;
    ro.product.model) echo "Phone 3" ;;
    ro.build.version.release) echo "16" ;;
    ro.build.version.sdk) echo "36" ;;
    ro.product.cpu.abilist) echo "arm64-v8a" ;;
  esac
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "df" ]; then
  echo "FS 1B-blocks Used Avail Use% Mnt"
  echo "/dev/fuse 128000000000 10000000000 118000000000 10% /sdcard"
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "ls" ]; then exit 1; fi
if [ "$3" = "shell" ] && [ "$4" = "mkdir" ]; then echo "mkdir: Permission denied" >&2; exit 1; fi
if [ "$3" = "shell" ] && [ "$4" = "mv" ]; then echo "mv: Permission denied" >&2; exit 1; fi
exit 0"#,
    );
    let rep_perm = install_game(
        &apk,
        &obb,
        &base.join("work_perm"),
        Some("NPH3"),
        true,
        &AdbOptions {
            adb_override: Some(mock_perm_denied),
            ..AdbOptions::default()
        },
        &opts,
    )
    .unwrap();
    assert!(!rep_perm.overall_success);
    assert!(!rep_perm.obb_transferred);

    // 4. Xiaomi HyperOS INSTALL_FAILED_USER_RESTRICTED hint
    let mock_hyperos_restrict = write_mock_adb(
        &base,
        "adb_hyperos.sh",
        r#"if [ "$1" = "devices" ]; then echo "List of devices attached"; echo "XIAOMI1 device"; exit 0; fi
if [ "$3" = "shell" ] && [ "$4" = "getprop" ]; then
  case "$5" in
    ro.product.manufacturer) echo "Xiaomi" ;;
    ro.product.model) echo "2412DPC0AI" ;;
    ro.build.version.release) echo "16" ;;
    ro.build.version.sdk) echo "36" ;;
    ro.product.cpu.abilist) echo "arm64-v8a" ;;
  esac
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "df" ]; then
  echo "FS 1B-blocks Used Avail Use% Mnt"
  echo "/dev/fuse 128000000000 10000000000 118000000000 10% /sdcard"
  exit 0
fi
if [ "$3" = "install" ]; then
  echo "Failure [INSTALL_FAILED_USER_RESTRICTED: Install canceled by user]" >&2
  exit 1
fi
exit 0"#,
    );
    let rep_hyperos = install_game(
        &apk,
        &obb,
        &base.join("work_hyperos"),
        Some("XIAOMI1"),
        true,
        &AdbOptions {
            adb_override: Some(mock_hyperos_restrict),
            ..AdbOptions::default()
        },
        &opts,
    )
    .unwrap();
    assert!(!rep_hyperos.overall_success);
    assert!(!rep_hyperos.apk_installed);
    assert!(
        rep_hyperos
            .stages
            .iter()
            .any(|s| s.detail.contains("Install via USB")),
        "expected HyperOS hint in stages: {:?}",
        rep_hyperos.stages
    );

    // 5. --skip-remote-hash marks remote integrity incomplete
    let mock_skip_hash = write_mock_adb(
        &base,
        "adb_skip_hash.sh",
        r#"if [ "$1" = "devices" ]; then echo "List of devices attached"; echo "NPH3 device"; exit 0; fi
if [ "$3" = "shell" ] && [ "$4" = "getprop" ]; then
  case "$5" in
    ro.product.manufacturer) echo "Nothing" ;;
    ro.product.model) echo "Phone 3" ;;
    ro.build.version.release) echo "16" ;;
    ro.build.version.sdk) echo "36" ;;
    ro.product.cpu.abilist) echo "arm64-v8a" ;;
  esac
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "df" ]; then
  echo "FS 1B-blocks Used Avail Use% Mnt"
  echo "/dev/fuse 128000000000 10000000000 118000000000 10% /sdcard"
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "ls" ]; then exit 1; fi
if [ "$3" = "shell" ] && [ "$4" = "stat" ]; then echo "11"; exit 0; fi
if [ "$3" = "shell" ] && [ "$4" = "pm" ]; then echo "package:/data/app/com.example.game/base.apk"; exit 0; fi
exit 0"#,
    );
    let mut skip_opts = opts.clone();
    skip_opts.skip_remote_hash = true;
    let rep_skip = install_game(
        &apk,
        &obb,
        &base.join("work_skip"),
        Some("NPH3"),
        true,
        &AdbOptions {
            adb_override: Some(mock_skip_hash),
            ..AdbOptions::default()
        },
        &skip_opts,
    )
    .unwrap();
    assert!(rep_skip.apk_installed);
    assert!(rep_skip.obb_transferred);
    assert!(!rep_skip.remote_integrity_verified);
    assert!(rep_skip.overall_success);
    assert!(
        rep_skip
            .remaining_limitations
            .iter()
            .any(|l| l.contains("INTEGRITY_NOT_FULLY_VERIFIED"))
    );
}

#[test]
fn gi_aud_05_parse_sha256_output_validation() {
    let valid = "10CFBE1D08E36FB80BA64501715F11B7EF85143575F0CB7F04CA5D6245F2C46E  /sdcard/a.obb\n";
    assert_eq!(
        parse_sha256_output(valid).as_deref(),
        Some("10cfbe1d08e36fb80ba64501715f11b7ef85143575f0cb7f04ca5d6245f2c46e")
    );
    assert_eq!(parse_sha256_output("sha256sum: not found"), None);
    assert_eq!(parse_sha256_output("10cfbe1d08e3"), None);
    assert_eq!(
        parse_sha256_output("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"),
        None
    );
    assert_eq!(parse_sha256_output(""), None);
}

#[test]
fn gi_aud_06_prepare_encrypted_obb_returns_security_violation() {
    let base = temp_dir("aud06_enc");
    let apk = base.join("game.apk");
    build_apk(&apk, "com.example.game", 10, b"dex\n035\0clean");

    let enc_obb = base.join("enc.obb.zip");
    build_zip(
        &enc_obb,
        &[
            ("main.10.com.example.game.obb", b"CLEAN_PAYLOAD"),
            ("patch.10.com.example.game.obb", b"SECRET_PAYLOAD"),
        ],
    );
    let mut raw = fs::read(&enc_obb).unwrap();
    if let Some(pos) = raw.windows(4).rposition(|w| w == b"PK\x03\x04") {
        raw[pos + 6] |= 0x01;
    }
    if let Some(pos) = raw.windows(4).rposition(|w| w == b"PK\x01\x02") {
        raw[pos + 8] |= 0x01;
    }
    fs::write(&enc_obb, &raw).unwrap();

    let mut opts = InstallerScanOptions::default();
    opts.scan.use_clamav = false;
    let err = prepare_apk_obb(&apk, &enc_obb, &base.join("prep"), &opts).unwrap_err();
    assert!(
        matches!(err, DroidForgeError::SecurityViolation(_)),
        "expected SecurityViolation, got: {err:?}"
    );
}

#[test]
fn gi_aud_03_yara_boundary_dedup_and_nested_zip_in_obb() {
    let base = temp_dir("aud03_boundary");
    let apk = base.join("game.apk");
    build_apk(&apk, "com.example.boundary", 1, b"dex\n035\0clean");

    const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    const CHUNK: usize = 8 * 1024 * 1024;

    // 1. Inside 4 KiB overlap: must match MALICIOUS_MATCH with NO duplicate finding (len == 1)
    let obb_overlap = base.join("overlap.obb.zip");
    let mut payload = vec![0u8; CHUNK + 4096];
    let pos = CHUNK - 2048;
    payload[pos..pos + EICAR.len()].copy_from_slice(EICAR);
    {
        let f = File::create(&obb_overlap).unwrap();
        let mut zw = ZipWriter::new(f);
        let zopts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zw.start_file("main.1.com.example.boundary.obb", zopts)
            .unwrap();
        zw.write_all(&payload).unwrap();
        zw.finish().unwrap();
    }

    let mut opts = InstallerScanOptions::default();
    opts.scan.use_clamav = false;
    let rep = inspect_apk_obb(&apk, &obb_overlap, &opts).unwrap();
    assert_eq!(rep.obb_scan.verdict, Verdict::MaliciousMatch);
    assert_eq!(
        rep.obb_scan.findings.len(),
        1,
        "expected deduplicated finding inside 4 KiB overlap, got: {:?}",
        rep.obb_scan.findings
    );

    // 2. Nested ZIP inside OBB ZIP containing EICAR must be detected
    let inner_zip_path = base.join("inner.zip");
    build_zip(&inner_zip_path, &[("evil.txt", EICAR)]);
    let inner_bytes = fs::read(&inner_zip_path).unwrap();
    let obb_nested = base.join("nested.obb.zip");
    build_zip(
        &obb_nested,
        &[
            ("main.1.com.example.boundary.obb", b"CLEAN_OBB"),
            ("extra.zip", &inner_bytes),
        ],
    );
    let rep_nested = inspect_apk_obb(&apk, &obb_nested, &opts).unwrap();
    assert_eq!(rep_nested.obb_scan.verdict, Verdict::MaliciousMatch);

    // 3. Nested ZIP when max_nesting_depth == 0 must report INCOMPLETE_ANALYSIS (never clean)
    let mut depth0_opts = opts.clone();
    depth0_opts.scan.max_nesting_depth = 0;
    let clean_inner = base.join("clean_inner.zip");
    build_zip(&clean_inner, &[("readme.txt", b"hello")]);
    let clean_inner_bytes = fs::read(&clean_inner).unwrap();
    let obb_nested_clean = base.join("nested_clean.obb.zip");
    build_zip(
        &obb_nested_clean,
        &[
            ("main.1.com.example.boundary.obb", b"CLEAN_OBB"),
            ("extra.zip", &clean_inner_bytes),
        ],
    );
    let rep_depth0 = inspect_apk_obb(&apk, &obb_nested_clean, &depth0_opts).unwrap();
    assert_eq!(rep_depth0.obb_scan.verdict, Verdict::IncompleteAnalysis);
}

#[cfg(unix)]
#[test]
fn gi_aud_01_02_remote_integrity_and_staging_cleanup_failures() {
    let base = temp_dir("aud01_02");
    let apk = base.join("game.apk");
    build_apk(&apk, "com.example.game", 10, b"dex\n035\0clean");

    let obb = base.join("obb.zip");
    build_zip(&obb, &[("main.10.com.example.game.obb", b"OBB_PAYLOAD")]);

    let mut opts = InstallerScanOptions {
        device_margin_bytes: 1024,
        host_margin_bytes: 1024,
        ..InstallerScanOptions::default()
    };
    opts.scan.use_clamav = false;

    // 1. GI-AUD-01: Remote SHA-256 mismatch must set overall_success = false and fail verify_remote_obb
    let mock_hash_mismatch = write_mock_adb(
        &base,
        "adb_hash_mismatch.sh",
        r#"if [ "$1" = "devices" ]; then echo "List of devices attached"; echo "NPH3 device"; exit 0; fi
if [ "$3" = "shell" ] && [ "$4" = "getprop" ]; then
  case "$5" in
    ro.product.manufacturer) echo "Nothing" ;;
    ro.product.model) echo "Phone 3" ;;
    ro.build.version.release) echo "16" ;;
    ro.build.version.sdk) echo "36" ;;
    ro.product.cpu.abilist) echo "arm64-v8a" ;;
  esac
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "df" ]; then
  echo "FS 1B-blocks Used Avail Use% Mnt"
  echo "/dev/fuse 128000000000 10000000000 118000000000 10% /sdcard"
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "ls" ]; then exit 1; fi
if [ "$3" = "shell" ] && [ "$4" = "stat" ]; then echo "11"; exit 0; fi
if [ "$3" = "shell" ] && [ "$4" = "sha256sum" ]; then
  echo "0000000000000000000000000000000000000000000000000000000000000000  /sdcard/Android/obb/com.example.game/main.10.com.example.game.obb"
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "pm" ]; then echo "package:/data/app/com.example.game/base.apk"; exit 0; fi
exit 0"#,
    );
    let rep_bad_hash = install_game(
        &apk,
        &obb,
        &base.join("work_bad_hash"),
        Some("NPH3"),
        true,
        &AdbOptions {
            adb_override: Some(mock_hash_mismatch),
            ..AdbOptions::default()
        },
        &opts,
    )
    .unwrap();
    assert!(!rep_bad_hash.overall_success);
    assert!(!rep_bad_hash.remote_integrity_verified);
    assert!(
        rep_bad_hash
            .stages
            .iter()
            .any(|s| s.stage == "verify_remote_obb" && s.status == StageStatus::Failed)
    );

    // 2. GI-AUD-02: Failed mv triggers `rm -rf` cleanup and failed cleanup records exact remote path
    let rm_log = base.join("rm_called.log");
    let mock_stage_cleanup_fail = write_mock_adb(
        &base,
        "adb_cleanup_fail.sh",
        &format!(
            r#"if [ "$1" = "devices" ]; then echo "List of devices attached"; echo "NPH3 device"; exit 0; fi
if [ "$3" = "shell" ] && [ "$4" = "getprop" ]; then
  case "$5" in
    ro.product.manufacturer) echo "Nothing" ;;
    ro.product.model) echo "Phone 3" ;;
    ro.build.version.release) echo "16" ;;
    ro.build.version.sdk) echo "36" ;;
    ro.product.cpu.abilist) echo "arm64-v8a" ;;
  esac
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "df" ]; then
  echo "FS 1B-blocks Used Avail Use% Mnt"
  echo "/dev/fuse 128000000000 10000000000 118000000000 10% /sdcard"
  exit 0
fi
if [ "$3" = "shell" ] && [ "$4" = "ls" ]; then exit 1; fi
if [ "$3" = "push" ] && [ "$5" != "${{5#/sdcard/Android/obb/}}" ]; then
  echo "adb: error: failed to copy: Permission denied" >&2
  exit 1
fi
if [ "$3" = "shell" ] && [ "$4" = "mv" ]; then
  echo "mv: Permission denied" >&2
  exit 1
fi
if [ "$3" = "shell" ] && [ "$4" = "rm" ] && [ "$5" = "-rf" ]; then
  echo "$6" > "{}"
  echo "rm: Permission denied" >&2
  exit 1
fi
exit 0"#,
            rm_log.display()
        ),
    );
    let rep_cleanup = install_game(
        &apk,
        &obb,
        &base.join("work_cleanup"),
        Some("NPH3"),
        true,
        &AdbOptions {
            adb_override: Some(mock_stage_cleanup_fail),
            ..AdbOptions::default()
        },
        &opts,
    )
    .unwrap();
    assert!(!rep_cleanup.overall_success);
    assert!(rm_log.exists(), "expected rm -rf to be called on stage_dir");
    assert!(rep_cleanup.remaining_limitations.iter().any(|l| {
        l.contains("Remote staging cleanup failed for /sdcard/Download/.droidforge_stage_")
    }));
}

#[test]
fn gi_aud_03_large_obb_incomplete_verdict_filesize_and_cross_window_rules() {
    let base = temp_dir("aud03_large_verdict");
    let apk = base.join("game.apk");
    build_apk(&apk, "com.example.large", 1, b"dex\n035\0clean");

    const CHUNK: usize = 8 * 1024 * 1024;
    const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    // Custom YARA rule with `filesize` + cross-window multi-pattern condition
    let rules_dir = base.join("rules");
    fs::create_dir_all(&rules_dir).unwrap();
    fs::write(
        rules_dir.join("cross_window.yar"),
        r#"rule CrossWindowAndFilesize {
    meta:
        severity = "critical"
        description = "Requires filesize > 8.5MB and two patterns 8.5MB apart"
    strings:
        $a = "START_MARKER_ALPHA"
        $b = "END_MARKER_OMEGA"
    condition:
        filesize > 8500000 and $a and $b
}"#,
    )
    .unwrap();

    // 1. Small (<= 8 MiB) clean OBB must still report NO_KNOWN_THREATS_FOUND + FullStatic
    let small_obb = base.join("small.obb.zip");
    build_zip(
        &small_obb,
        &[("main.1.com.example.large.obb", b"SMALL_CLEAN")],
    );
    let mut small_opts = InstallerScanOptions::default();
    small_opts.scan.use_clamav = false;
    let rep_small = inspect_apk_obb(&apk, &small_obb, &small_opts).unwrap();
    assert_eq!(rep_small.obb_scan.verdict, Verdict::NoKnownThreatsFound);
    assert_eq!(rep_small.obb_scan.coverage, CoverageStatus::FullStatic);
    assert!(
        rep_small
            .summary
            .analysis_status_summary
            .contains("complete static analysis")
    );

    // 2. Large (> 8 MiB) OBB with cross-window + filesize rule:
    //    Independent windows cannot match it, so verdict MUST be INCOMPLETE_ANALYSIS (never clean!)
    let large_obb = base.join("large_cross.obb.zip");
    let mut payload = vec![b'A'; CHUNK + 1024 * 1024]; // 9 MiB
    payload[100..118].copy_from_slice(b"START_MARKER_ALPHA");
    let end_pos = CHUNK + 600 * 1024;
    payload[end_pos..end_pos + 16].copy_from_slice(b"END_MARKER_OMEGA");
    {
        let f = File::create(&large_obb).unwrap();
        let mut zw = ZipWriter::new(f);
        let zopts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zw.start_file("main.1.com.example.large.obb", zopts)
            .unwrap();
        zw.write_all(&payload).unwrap();
        zw.finish().unwrap();
    }

    let mut custom_opts = InstallerScanOptions::default();
    custom_opts.scan.use_clamav = false;
    custom_opts.scan.custom_yara_dir = Some(rules_dir);
    let rep_large = inspect_apk_obb(&apk, &large_obb, &custom_opts).unwrap();
    assert_eq!(rep_large.obb_scan.verdict, Verdict::IncompleteAnalysis);
    assert_eq!(
        rep_large.obb_scan.coverage,
        CoverageStatus::PartialSizeOrEntryLimit
    );
    assert!(
        rep_large
            .summary
            .analysis_status_summary
            .contains("INCOMPLETE")
    );
    assert!(!rep_large.summary.blocked_by_malware_policy);

    // 3. Large (> 8 MiB) OBB containing EICAR: MALICIOUS_MATCH MUST take precedence over INCOMPLETE_ANALYSIS
    let large_mal = base.join("large_mal.obb.zip");
    payload[end_pos + 100..end_pos + 100 + EICAR.len()].copy_from_slice(EICAR);
    {
        let f = File::create(&large_mal).unwrap();
        let mut zw = ZipWriter::new(f);
        let zopts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zw.start_file("main.1.com.example.large.obb", zopts)
            .unwrap();
        zw.write_all(&payload).unwrap();
        zw.finish().unwrap();
    }
    let rep_mal = inspect_apk_obb(&apk, &large_mal, &custom_opts).unwrap();
    assert_eq!(rep_mal.obb_scan.verdict, Verdict::MaliciousMatch);
    assert!(rep_mal.summary.blocked_by_malware_policy);
    assert!(
        rep_mal
            .summary
            .analysis_status_summary
            .contains("Malware detected")
    );
}
