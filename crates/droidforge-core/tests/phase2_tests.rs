use droidforge_core::archive::{ExtractOptions, extract_archive};
use droidforge_core::error::DroidForgeError;
use droidforge_core::identify::DetectedFormat;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir()
        .join("droidforge_phase2_tests")
        .join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_zip(path: &PathBuf, entries: &[(&str, &[u8])]) {
    let file = File::create(path).unwrap();
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default();
    for (name, data) in entries {
        zip.start_file(*name, opts).unwrap();
        zip.write_all(data).unwrap();
    }
    zip.finish().unwrap();
}

#[test]
fn extract_valid_apk_and_dry_run() {
    let base = temp_dir("valid_apk");
    let archive = base.join("app.apk");
    let out_dry = base.join("out_dry");
    let out_real = base.join("out_real");

    build_zip(
        &archive,
        &[
            ("AndroidManifest.xml", b"manifest"),
            ("classes.dex", b"dex\n035\0"),
            ("res/values/strings.xml", b"<resources/>"),
        ],
    );

    let dry = extract_archive(
        &archive,
        &out_dry,
        &ExtractOptions {
            dry_run: true,
            ..ExtractOptions::default()
        },
    )
    .unwrap();
    assert_eq!(dry.detected_format, DetectedFormat::Apk);
    assert_eq!(dry.files_extracted, 3);
    assert!(!out_dry.exists());

    let real = extract_archive(&archive, &out_real, &ExtractOptions::default()).unwrap();
    assert_eq!(real.files_extracted, 3);
    assert!(out_real.join("AndroidManifest.xml").is_file());
    assert!(out_real.join("res/values/strings.xml").is_file());
}

#[test]
fn extract_blocks_zip_slip_traversal() {
    let base = temp_dir("zip_slip");
    let archive = base.join("evil.zip");
    let out = base.join("out");

    build_zip(&archive, &[("../../outside.txt", b"pwned")]);

    let res = extract_archive(&archive, &out, &ExtractOptions::default());
    assert!(matches!(res, Err(DroidForgeError::SecurityViolation(_))));
    assert!(!base.join("outside.txt").exists());
}

#[test]
fn extract_blocks_zip_symlink_entry() {
    let base = temp_dir("zip_symlink");
    let archive = base.join("symlink.zip");
    let out = base.join("out");

    let file = File::create(&archive).unwrap();
    let mut zip = ZipWriter::new(file);
    zip.add_symlink("evil_link", "/etc/passwd", SimpleFileOptions::default())
        .unwrap();
    zip.finish().unwrap();

    let res = extract_archive(&archive, &out, &ExtractOptions::default());
    assert!(matches!(res, Err(DroidForgeError::SecurityViolation(_))));
    assert!(!out.join("evil_link").exists());
}

#[test]
fn extract_blocks_decompression_bomb_limit() {
    let base = temp_dir("bomb");
    let archive = base.join("bomb.zip");
    let out = base.join("out");

    let payload = vec![b'A'; 4096];
    build_zip(&archive, &[("big.txt", &payload)]);

    let res = extract_archive(
        &archive,
        &out,
        &ExtractOptions {
            max_total_bytes: 1024,
            ..ExtractOptions::default()
        },
    );
    assert!(matches!(res, Err(DroidForgeError::SecurityViolation(_))));
}

#[test]
fn extract_rejects_unsupported_format_and_7z_works() {
    let base = temp_dir("formats");
    let exe = base.join("app.exe");
    fs::write(&exe, b"MZ\x90\x00").unwrap();
    let out = base.join("out");

    let res_exe = extract_archive(&exe, &out, &ExtractOptions::default());
    assert!(matches!(
        res_exe,
        Err(DroidForgeError::UnsupportedArchiveFormat(_))
    ));

    // Create a real 7z archive using sevenz-rust2 and verify extraction
    let sz_path = base.join("sample.7z");
    let src_dir = base.join("src");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("hello.txt"), b"hello 7z").unwrap();
    sevenz_rust2::compress_to_path(&src_dir, &sz_path).unwrap();

    let out_7z = base.join("out_7z");
    let rep = extract_archive(&sz_path, &out_7z, &ExtractOptions::default()).unwrap();
    assert_eq!(rep.detected_format, DetectedFormat::SevenZip);
    assert_eq!(rep.files_extracted, 1);
    assert_eq!(fs::read(out_7z.join("hello.txt")).unwrap(), b"hello 7z");
}

#[test]
fn extract_blocks_duplicate_and_case_colliding_paths() {
    let base = temp_dir("dup_case");
    let archive = base.join("dup.zip");
    let out = base.join("out");

    build_zip(
        &archive,
        &[
            ("AndroidManifest.xml", b"first"),
            ("androidmanifest.xml", b"second"),
        ],
    );

    let res = extract_archive(&archive, &out, &ExtractOptions::default());
    assert!(matches!(res, Err(DroidForgeError::SecurityViolation(_))));
    assert!(!out.join("AndroidManifest.xml").exists());
}
