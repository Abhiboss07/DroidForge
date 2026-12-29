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
        ..VerifyOptions::default()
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
            ..VerifyOptions::default()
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
            ..VerifyOptions::default()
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
            ..VerifyOptions::default()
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
        ..VerifyOptions::default()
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

    // 5. Split directory with one corrupted .apk continues checking remaining APKs (P4-SEC-04)
    let partial_bad = base.join("partial_bad");
    fs::create_dir_all(&partial_bad).unwrap();
    build_apk(&partial_bad.join("base.apk"), "com.example.game", 5, true);
    fs::write(partial_bad.join("split_corrupt.apk"), b"not a zip").unwrap();
    let VerifyOutput::SplitSet(s_pb) = verify_target(&partial_bad, &opts).unwrap() else {
        panic!("expected SplitSet");
    };
    assert_eq!(s_pb.status, SignatureStatus::Invalid);
    assert_eq!(s_pb.total_apks, 2);
    assert!(
        s_pb.consistency_issues
            .iter()
            .any(|i| i.starts_with("FILE_VERIFY_ERROR"))
    );
    let env_pb = JsonEnvelope::new("verify", &s_pb);
    let parsed_pb: serde_json::Value =
        serde_json::from_str(&serde_json::to_string(&env_pb).unwrap()).unwrap();
    assert_eq!(parsed_pb["data"]["status"], "INVALID");
}

#[cfg(unix)]
#[test]
fn verify_malformed_apk_sig_block_v4_idsig_and_timeout() {
    use std::io::{Read, Seek, SeekFrom};

    let base = temp_dir("sig_block_and_timeout");
    let raw_apk = base.join("plain.apk");
    build_apk(&raw_apk, "com.example.sigblock", 1, false);

    // Helper: inject an APK Signing Block right before the Central Directory
    let inject_sig_block = |out_name: &str, lead_size: u64, trail_size: u64, pairs: &[u8]| {
        let bytes = fs::read(&raw_apk).unwrap();
        let eocd_off = bytes.len() - 22;
        let cd_off =
            u32::from_le_bytes(bytes[eocd_off + 16..eocd_off + 20].try_into().unwrap()) as usize;

        let mut block = Vec::new();
        block.extend_from_slice(&lead_size.to_le_bytes());
        block.extend_from_slice(pairs);
        block.extend_from_slice(&trail_size.to_le_bytes());
        block.extend_from_slice(b"APK Sig Block 42");

        let mut new_bytes = Vec::new();
        new_bytes.extend_from_slice(&bytes[..cd_off]);
        new_bytes.extend_from_slice(&block);
        new_bytes.extend_from_slice(&bytes[cd_off..]);

        // Update CD offset in EOCD
        let new_cd_off = (cd_off + block.len()) as u32;
        let new_eocd_off = new_bytes.len() - 22;
        new_bytes[new_eocd_off + 16..new_eocd_off + 20].copy_from_slice(&new_cd_off.to_le_bytes());

        let p = base.join(out_name);
        fs::write(&p, new_bytes).unwrap();
        p
    };

    // 1. P4-SEC-01: Leading size != trailing size -> MALFORMED_APK_SIG_BLOCK
    let mut pair = Vec::new();
    pair.extend_from_slice(&8u64.to_le_bytes());
    pair.extend_from_slice(&0x7109_871au32.to_le_bytes());
    pair.extend_from_slice(&[1, 2, 3, 4]);
    let exact_size = (pair.len() + 24) as u64;
    let mismatch_apk = inject_sig_block("mismatch.apk", exact_size + 8, exact_size, &pair);
    let r_mm = verify_single_apk(
        &mismatch_apk,
        &VerifyOptions {
            apksigner_override: Some(None),
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(
        r_mm.warnings
            .iter()
            .any(|w| w.contains("MALFORMED_APK_SIG_BLOCK"))
    );
    assert!(!r_mm.schemes.v2_block_present);

    // 2. P4-SEC-02: Pair length integer overflow (u64::MAX) -> MALFORMED_APK_SIG_BLOCK_PAIR
    let mut bad_pair = Vec::new();
    bad_pair.extend_from_slice(&u64::MAX.to_le_bytes());
    bad_pair.extend_from_slice(&0x7109_871au32.to_le_bytes());
    let bad_pair_size = (bad_pair.len() + 24) as u64;
    let overflow_apk = inject_sig_block("overflow.apk", bad_pair_size, bad_pair_size, &bad_pair);
    let r_ov = verify_single_apk(
        &overflow_apk,
        &VerifyOptions {
            apksigner_override: Some(None),
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(
        r_ov.warnings
            .iter()
            .any(|w| w.contains("MALFORMED_APK_SIG_BLOCK_PAIR"))
    );

    // 3. P4-SEC-03: v4 .idsig sidecar passed via --v4-signature-file
    let v4_apk = inject_sig_block("v4.apk", exact_size, exact_size, &pair);
    let idsig = PathBuf::from(format!("{}.idsig", v4_apk.display()));
    fs::write(&idsig, b"invalid-or-stub-idsig").unwrap();
    let mock_v4 = write_mock_apksigner(
        &base,
        "apksigner_v4.sh",
        r#"if echo "$*" | grep -q -- "--v4-signature-file"; then
  echo "DOES NOT VERIFY" >&2
  echo "ERROR: v4 signature invalid" >&2
  exit 1
fi
exit 0"#,
    );
    let r_v4 = verify_single_apk(
        &v4_apk,
        &VerifyOptions {
            apksigner_override: Some(Some(mock_v4)),
            ..VerifyOptions::default()
        },
    )
    .unwrap();
    assert!(r_v4.schemes.v4_idsig_present);
    assert_eq!(r_v4.status, SignatureStatus::Invalid);

    // 4. P4-SEC-03: apksigner timeout -> IncompleteAnalysis, child terminated
    let mock_hang = write_mock_apksigner(&base, "apksigner_hang.sh", "sleep 5");
    let r_to = verify_single_apk(
        &v4_apk,
        &VerifyOptions {
            apksigner_override: Some(Some(mock_hang)),
            timeout_ms: 100,
        },
    )
    .unwrap();
    assert_eq!(r_to.status, SignatureStatus::IncompleteAnalysis);
    assert!(r_to.errors.iter().any(|e| e.contains("timed out")));

    // Keep unused imports quiet in case
    let mut f = File::open(&v4_apk).unwrap();
    let _ = f.seek(SeekFrom::Start(0));
    let mut b = [0u8; 2];
    let _ = f.read(&mut b);
}
