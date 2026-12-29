use droidforge_core::error::DroidForgeError;
use droidforge_core::report::JsonEnvelope;
use droidforge_core::verify::{
    SignatureStatus, VerifyOptions, VerifyOutput, verify_single_apk, verify_target,
};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("droidforge_phase4_tests")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_axml_pkg(pkg: &str, version_code: u32) -> Vec<u8> {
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
    body.extend_from_slice(&elem(4, &[(5, u32::MAX, 0x10, 21)]));

    let total = 8u32 + body.len() as u32;
    let mut out = Vec::new();
    out.extend_from_slice(&0x0003u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn build_apk(path: &PathBuf, pkg: &str, version_code: u32, with_v1_meta: bool) {
    let f = File::create(path).unwrap();
    let mut zip = ZipWriter::new(f);
    let opts = SimpleFileOptions::default();
    zip.start_file("AndroidManifest.xml", opts).unwrap();
    zip.write_all(&build_axml_pkg(pkg, version_code)).unwrap();
    zip.start_file("classes.dex", opts).unwrap();
    zip.write_all(b"dex\n035\0").unwrap();
    if with_v1_meta {
        zip.start_file("META-INF/MANIFEST.MF", opts).unwrap();
        zip.write_all(b"Manifest-Version: 1.0\r\n").unwrap();
        zip.start_file("META-INF/CERT.SF", opts).unwrap();
        zip.write_all(b"Signature-Version: 1.0\r\n").unwrap();
        zip.start_file("META-INF/CERT.RSA", opts).unwrap();
        zip.write_all(b"stub-pkcs7").unwrap();
    }
    zip.finish().unwrap();
}

#[cfg(unix)]
fn write_mock_apksigner(dir: &Path, name: &str, script_body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join(name);
    fs::write(&p, format!("#!/bin/sh\n{script_body}\n")).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p
}

#[test]
fn verify_unsigned_and_missing_apksigner_incomplete() {
    let base = temp_dir("unsigned_and_incomplete");
    let unsigned = base.join("unsigned.apk");
    build_apk(&unsigned, "com.example.unsigned", 1, false);

    let no_tool = VerifyOptions {
        apksigner_override: Some(None),
    };
    let r_unsigned = verify_single_apk(&unsigned, &no_tool).unwrap();
    assert_eq!(r_unsigned.status, SignatureStatus::Unsigned);

    // Signed metadata present, but apksigner absent -> must be IncompleteAnalysis (never Verified!)
    let v1_only = base.join("v1_only.apk");
    build_apk(&v1_only, "com.example.v1", 1, true);
    let r_v1 = verify_single_apk(&v1_only, &no_tool).unwrap();
    assert_eq!(r_v1.status, SignatureStatus::IncompleteAnalysis);
    assert!(r_v1.schemes.v1_jar_present);
    assert!(
        r_v1.warnings
            .iter()
            .any(|w| w.contains("V1_ONLY_SIGNATURE"))
    );

    // JSON serialization check
    let env = JsonEnvelope::new("verify", &r_v1);
    let json_str = serde_json::to_string(&env).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    assert_eq!(parsed["data"]["status"], "INCOMPLETE_ANALYSIS");
}

#[test]
fn verify_rejects_non_apk_truncated_empty_and_missing() {
    let base = temp_dir("invalid_inputs");
    let empty = base.join("empty.apk");
    fs::write(&empty, b"").unwrap();
    assert!(matches!(
        verify_target(&empty, &VerifyOptions::default()),
        Err(DroidForgeError::UnsupportedArchiveFormat(_))
    ));

    let trunc = base.join("trunc.apk");
    fs::write(&trunc, b"PK\x03\x04\x14\x00").unwrap();
    assert!(matches!(
        verify_target(&trunc, &VerifyOptions::default()),
        Err(DroidForgeError::UnsupportedArchiveFormat(_))
    ));

    let exe = base.join("bad.exe");
    fs::write(&exe, b"MZ\x90\x00").unwrap();
    assert!(matches!(
        verify_target(&exe, &VerifyOptions::default()),
        Err(DroidForgeError::UnsupportedArchiveFormat(_))
    ));

    let missing = base.join("missing.apk");
    assert!(matches!(
        verify_target(&missing, &VerifyOptions::default()),
        Err(DroidForgeError::NotFound(_))
    ));
}

#[cfg(unix)]
#[test]
fn verify_with_mock_apksigner_valid_invalid_multi_signer_and_garbled() {
    let base = temp_dir("mock_apksigner");
    let apk = base.join("signed.apk");
    build_apk(&apk, "com.example.app", 10, true);

    let mock_ok = write_mock_apksigner(
        &base,
        "apksigner_ok.sh",
        r#"cat <<'EOF'
Verifies
Verified using v1 scheme (JAR signing): false
Verified using v2 scheme (APK Signature Scheme v2): true
Verified using v3 scheme (APK Signature Scheme v3): true
Verified using v3.1 scheme (APK Signature Scheme v3.1): false
Verified using v4 scheme (APK Signature Scheme v4): false
Number of signers: 2
Signer #1 certificate DN: CN=Publisher One
Signer #1 certificate SHA-256 digest: aaaa1111
Signer #2 certificate DN: CN=Publisher Two
Signer #2 certificate SHA-256 digest: bbbb2222
EOF
exit 0"#,
    );

    let rep = verify_single_apk(
        &apk,
        &VerifyOptions {
            apksigner_override: Some(Some(mock_ok)),
        },
    )
    .unwrap();
    assert_eq!(rep.status, SignatureStatus::Verified);
    assert_eq!(rep.schemes.v2_verified, Some(true));
    assert_eq!(rep.schemes.v3_verified, Some(true));
    assert_eq!(rep.signers.len(), 2);
    assert_eq!(
        rep.signers[0].sha256_fingerprint.as_deref(),
        Some("aaaa1111")
    );

    let mock_bad = write_mock_apksigner(
        &base,
        "apksigner_bad.sh",
        r#"echo "DOES NOT VERIFY" >&2
echo "ERROR: APK integrity check failed" >&2
exit 1"#,
    );
    let rep_bad = verify_single_apk(
        &apk,
        &VerifyOptions {
            apksigner_override: Some(Some(mock_bad)),
        },
    )
    .unwrap();
    assert_eq!(rep_bad.status, SignatureStatus::Invalid);
    assert!(!rep_bad.errors.is_empty());

    let mock_garbled = write_mock_apksigner(&base, "apksigner_garbled.sh", "echo '???' && exit 0");
    let rep_garbled = verify_single_apk(
        &apk,
        &VerifyOptions {
            apksigner_override: Some(Some(mock_garbled)),
        },
    )
    .unwrap();
    assert_eq!(rep_garbled.status, SignatureStatus::IncompleteAnalysis);
}

#[cfg(unix)]
#[test]
fn verify_split_set_consistency_checks() {
    let base = temp_dir("split_sets");

    // Mock apksigner that prints different certs based on filename
    let mock_split = write_mock_apksigner(
        &base,
        "apksigner_split.sh",
        r#"target=""
for arg in "$@"; do target="$arg"; done
echo "Verifies"
echo "Verified using v2 scheme (APK Signature Scheme v2): true"
if echo "$target" | grep -q "wrong_signer"; then
  echo "Signer #1 certificate DN: CN=Evil"
  echo "Signer #1 certificate SHA-256 digest: deadbeef"
else
  echo "Signer #1 certificate DN: CN=Good"
  echo "Signer #1 certificate SHA-256 digest: cafebabe"
fi
exit 0"#,
    );
    let opts = VerifyOptions {
        apksigner_override: Some(Some(mock_split)),
    };

    // 1. Consistent split set
    let ok_dir = base.join("ok_set");
    fs::create_dir_all(&ok_dir).unwrap();
    build_apk(&ok_dir.join("base.apk"), "com.example.game", 5, true);
    build_apk(
        &ok_dir.join("split_config.arm64_v8a.apk"),
        "com.example.game",
        5,
        true,
    );
    let VerifyOutput::SplitSet(s_ok) = verify_target(&ok_dir, &opts).unwrap() else {
        panic!("expected SplitSet");
    };
    assert_eq!(s_ok.status, SignatureStatus::Verified);
    assert!(s_ok.package_consistent);
    assert!(s_ok.version_consistent);
    assert_eq!(s_ok.signer_consistent, Some(true));

    // 2. Mismatched package
    let pkg_bad = base.join("pkg_bad");
    fs::create_dir_all(&pkg_bad).unwrap();
    build_apk(&pkg_bad.join("base.apk"), "com.example.game", 5, true);
    build_apk(&pkg_bad.join("split_a.apk"), "com.example.other", 5, true);
    let VerifyOutput::SplitSet(s_pkg) = verify_target(&pkg_bad, &opts).unwrap() else {
        panic!("expected SplitSet");
    };
    assert_eq!(s_pkg.status, SignatureStatus::Invalid);
    assert!(!s_pkg.package_consistent);

    // 3. Mismatched signer
    let sig_bad = base.join("sig_bad");
    fs::create_dir_all(&sig_bad).unwrap();
    build_apk(&sig_bad.join("base.apk"), "com.example.game", 5, true);
    build_apk(
        &sig_bad.join("split_wrong_signer.apk"),
        "com.example.game",
        5,
        true,
    );
    let VerifyOutput::SplitSet(s_sig) = verify_target(&sig_bad, &opts).unwrap() else {
        panic!("expected SplitSet");
    };
    assert_eq!(s_sig.status, SignatureStatus::Invalid);
    assert_eq!(s_sig.signer_consistent, Some(false));

    // 4. Missing base.apk
    let no_base = base.join("no_base");
    fs::create_dir_all(&no_base).unwrap();
    build_apk(&no_base.join("split_only.apk"), "com.example.game", 5, true);
    let VerifyOutput::SplitSet(s_nb) = verify_target(&no_base, &opts).unwrap() else {
        panic!("expected SplitSet");
    };
    assert_eq!(s_nb.status, SignatureStatus::Invalid);
    assert!(!s_nb.has_base_apk);
}
