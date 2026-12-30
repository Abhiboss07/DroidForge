# DroidForge — USB Game Installer Audit Fix Report

**Branch:** `feat/usb-game-installer` (baseline `main` at `954d1ca`, pre-fix commit `15c1e5f`)  
**Pre-Fix Backup:** `backups/pre_audit_fixes_2026-12-30_1932.tar.gz`  
**Backup SHA-256:** `9a3e458821705dbcd70e140d333e7f4f25ab0b187d44a682d0ac2f838fd7ead9`

---

## 1. Findings & Resolutions

| ID | Severity | Resolution | Verification Test |
|---|---|---|---|
| `GI-AUD-01` | **HIGH** | `overall_success` now requires `all_integrity_ok` when `!options.skip_remote_hash` (and `all_sizes_ok` when `--skip-remote-hash` is set). Emits `verify_remote_obb` stage (`Failed`, `Passed`, or `Skipped` with `INTEGRITY_NOT_FULLY_VERIFIED`). | `gi_aud_01_02_remote_integrity_and_staging_cleanup_failures` + fixed E2E mock hash in `install_game_mock_e2e_existing_obb_and_permission_denied` |
| `GI-AUD-02` | **MEDIUM** | Android 11–16 fallback `mkdir -p` and `rm -rf` cleanup now use `run_command_with_timeout`; `rm -rf` runs on both `mv` success and failure; failed cleanup records exact remote `stage_dir` path in `remaining_limitations`. | `gi_aud_01_02_remote_integrity_and_staging_cleanup_failures` |
| `GI-AUD-03` | **MEDIUM** | `overlap` retains tail of `window` (safe against short reads); findings are deduplicated across chunk boundaries (`(id, location, evidence)`); nested ZIP/APK entries inside OBB ZIPs are inspected via `scanner::scan_zip_entries` within `max_file_bytes` & `max_nesting_depth`; oversized/disabled-depth/nested-7z entries explicitly mark `INCOMPLETE_ANALYSIS`. | `gi_aud_03_yara_boundary_dedup_and_nested_zip_in_obb` |
| `GI-AUD-04` | **MEDIUM** | Extracted `prepare_apk_obb_with_report` so `install_game` reuses the already-completed `inspect_apk_obb` report instead of scanning and hashing the OBB ZIP twice. | Verified via full `install_game` test suite |
| `GI-AUD-05` | **LOW** | Added `parse_sha256_output` validating exact 64-character hex digest. | `gi_aud_05_parse_sha256_output_validation` |
| `GI-AUD-06` | **LOW** | Mapped `ZipError::UnsupportedArchive` password/encryption errors in `prepare_apk_obb_with_report` to `DroidForgeError::SecurityViolation`. | `gi_aud_06_prepare_encrypted_obb_returns_security_violation` |

---

## 2. Before / After Large-File Processing Behavior

- **Before (`15c1e5f`):** `install_game` called `inspect_apk_obb` and then `prepare_apk_obb`, which called `inspect_apk_obb` a second time—scanning and SHA-256 hashing a 45 GB OBB ZIP twice before `adb install`.
- **After:** `install_game` runs `inspect_apk_obb` once and passes the resulting report to `prepare_apk_obb_with_report`, cutting OBB ZIP read/hash/scan passes in half.

---

## 3. Nested Archive & Scanning Limitations (GI-AUD-03 Verdict Correction)

- **What `8 MiB + 4 KiB` Sliding-Window Scanning Can Evaluate:**
  - Contiguous byte/string/regex signatures `<= 4 KiB` anywhere inside an entry (including across `8 MiB` chunk boundaries, at start/end of file, and in final partial chunks).
  - For entries `<= 8 MiB`, the entire entry fits in a single `Scanner::scan` buffer, so `filesize`, multi-pattern rules, and larger patterns evaluate completely (`CoverageStatus::FullStatic` -> `NO_KNOWN_THREATS_FOUND` when clean).
- **What `8 MiB + 4 KiB` Sliding-Window Scanning Cannot Guarantee:**
  - For entries `> 8 MiB`, `yara-x` `Scanner::scan(&window)` evaluates independent `8 MiB + 4 KiB` slices without cross-chunk state. Rules using `filesize`, patterns `> 4 KiB`, or multi-pattern conditions spanning multiple windows cannot be guaranteed.
  - **Honest Verdict Enforcement:** Whenever an OBB entry exceeds `8 MiB`, `inspect_and_scan_obb_zip` marks `CoverageStatus::PartialSizeOrEntryLimit`, so clean windows produce **`INCOMPLETE_ANALYSIS`** (never `NO_KNOWN_THREATS_FOUND`). Any actual `MALICIOUS_MATCH` found in any window still takes precedence and unconditionally blocks installation.
  - `PreInstallSecuritySummary` (`analysis_status_summary`, `obb_scan_coverage`) and CLI output explicitly distinguish complete `NO_KNOWN_THREATS_FOUND`, incomplete `INCOMPLETE_ANALYSIS`, and `MALICIOUS_MATCH`.
- **Nested Archive Coverage:**
  - Nested `.zip`/`.apk` entries inside an OBB ZIP are inspected via `scanner::scan_zip_entries` up to `max_file_bytes` and `max_nesting_depth`.
  - Oversized nested archives, `max_nesting_depth == 0`, and nested `.7z` in streaming OBB mode explicitly set `INCOMPLETE_ANALYSIS`.
- **Real-Device Status:** Nothing Phone 3 and Xiaomi `2412DPC0AI` remain **NOT VERIFIED** (neither phone physically connected yet).

---

## 4. Verification Results (After Final Code Edit)

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | **PASS** |
| `cargo test --workspace` | **PASS** (43 passed, 0 failed: 1 unit + 10 `game_installer_tests` + 32 v0.1 tests) |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** (0 warnings) |
| `cargo build --release` | **PASS** |
| `gitleaks git` | **PASS** (11 commits scanned, 0 leaks) |
| CLI smoke (`device list --json`, `install inspect --json`) | **PASS** |
