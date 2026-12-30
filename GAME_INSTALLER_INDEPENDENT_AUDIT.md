# DroidForge USB Game Installer — Independent Security & Reliability Audit

**Repository:** `/home/abhiboss/Projects/Apks`  
**Branch:** `feat/usb-game-installer`  
**Implementation Commit:** `15c1e5f60969ad15db8d24b673204781309e7d3c` (`15c1e5f`)  
**Baseline:** `main` at `954d1ca`  
**Audit Mode:** Read-only source inspection + external CLI boundary verification (no source files modified)

---

## Executive Verdict: **PASS WITH ISSUES (Fix `GI-AUD-01`..`GI-AUD-05` before real-device testing)**

The core architecture (generic dynamic ADB detection, `Command::new` discrete arguments, `MALICIOUS_MATCH` unconditional hard block, Zip Slip / symlink / EOCD / ratio / `O_NOFOLLOW` extraction guards, and non-destructive existing-OBB protection) is solid. However, read-only code inspection and boundary testing identified **1 High**, **3 Medium**, and **2 Low** defects that should be fixed with your approval before connecting a physical Nothing Phone 3 or Xiaomi device.

---

## 1. Git Baseline Verification

- `git status --short`: Clean working tree prior to audit report creation.
- `git branch -a`: `* feat/usb-game-installer`, `main`, `remotes/origin/main`.
- `git rev-parse HEAD`: `15c1e5f60969ad15db8d24b673204781309e7d3c`.

---

## 2. Audit Findings

### `GI-AUD-01` (HIGH) — Corrupted Remote OBB Transfer Still Reports `overall_success: true`
- **File & Lines:** `crates/droidforge-core/src/installer.rs:950-957`
- **Evidence:**
  ```rust
  let overall_success = all_obb_ok && pkg_installed;
  ```
  While `remote_integrity_verified` is set to `all_integrity_ok && all_obb_ok`, `overall_success` ignores `all_integrity_ok`. If `query_remote_file_size` mismatches or `query_remote_sha256` fails/mismatches (indicating a corrupted or truncated USB transfer), `install_game` still returns `overall_success: true`.
- **Smallest Safe Fix:** When `!options.skip_remote_hash`, require `all_integrity_ok` in `overall_success` (`let overall_success = all_obb_ok && pkg_installed && (options.skip_remote_hash || all_integrity_ok);`) and emit a `Failed` stage record for `verify_remote_obb` on size/hash mismatch.

### `GI-AUD-02` (MEDIUM) — Orphaned Multi-GB Staging File on Failed `adb shell mv` + Unbounded Cleanup Timeouts
- **File & Lines:** `crates/droidforge-core/src/installer.rs:820-865`
- **Evidence:**
  - `adb shell mkdir -p &stage_dir` and `adb shell rm -rf &stage_dir` use `.output()` without `run_command_with_timeout`.
  - When `mv &stage_file &obb.remote_path` fails (lines 853–868), cleanup runs `adb shell rmdir &stage_dir`, which **fails on a non-empty directory**, leaving a potentially multi-gigabyte `stage_file` orphaned in `/sdcard/Download/.droidforge_stage_<pid>/` on the phone.
- **Smallest Safe Fix:** Run `rm -rf &stage_dir` (and `mkdir -p &stage_dir`) via `run_command_with_timeout` on both success and failure paths of the fallback `mv`.

### `GI-AUD-03` (MEDIUM) — YARA-X Chunked Scanning Edge Cases (Overlap Shrink, Duplicate Findings, Multi-Pattern/Filesize Rules, Non-Nested OBB)
- **File & Lines:** `crates/droidforge-core/src/installer.rs:1132-1174`
- **Evidence:**
  1. **Duplicate findings in overlap:** Empirically reproduced with `3a_inside_overlap_4k` (`findings=2` for a single EICAR pattern inside `[8 MiB - 4 KiB, 8 MiB)`).
  2. **Short-read overlap shrink:** `overlap` copies from `&chunk_buf[n - keep..n]`; if `entry.read()` returns `n < 4096` (a short read), `overlap` shrinks to `n` bytes instead of keeping the last `4096` bytes of `window`.
  3. **No cross-chunk YARA-X state:** `yara-x` `Scanner::scan(&window)` scans each `8 MiB + 4 KiB` slice independently; rules using `filesize`, patterns > `4 KiB`, or multi-pattern `all of them` spanning > `8 MiB` cannot match across chunks.
  4. **No nested archive recursion inside OBB ZIP:** `inspect_and_scan_obb_zip` scans raw bytes of OBB ZIP entries without recursing into nested `.zip`/`.7z` entries inside the OBB ZIP.
- **Smallest Safe Fix:** Slice `overlap` from `window` tail (`window[window.len() - keep..]`), deduplicate identical `(id, location, evidence)` findings per entry, and document the `8 MiB` / `4 KiB` sliding-window and non-nested OBB scope explicitly.

### `GI-AUD-04` (MEDIUM) — `install_game` Scans & Hashes 45 GB OBB ZIP Twice
- **File & Lines:** `crates/droidforge-core/src/installer.rs:483, 638`
- **Evidence:** `install_game` calls `inspect_apk_obb(...)` at line 483, and then calls `prepare_apk_obb(...)` at line 638, which immediately calls `inspect_apk_obb(...)` a second time. For a 45 GB OBB ZIP, this doubles host SHA-256 and YARA-X scanning I/O.
- **Smallest Safe Fix:** Extract an internal `prepare_apk_obb_with_report(...)` helper used by `install_game` so `inspect_apk_obb` runs once.

### `GI-AUD-05` (LOW) — `query_remote_sha256` Does Not Validate 64-Char Hex Digest
- **File & Lines:** `crates/droidforge-core/src/installer.rs:1322-1335`
- **Evidence:** `split_whitespace().next()` accepts any non-empty token (e.g. an error word printed to stdout by a non-standard `sha256sum`) instead of verifying `tok.len() == 64 && tok.bytes().all(|b| b.is_ascii_hexdigit())`.
- **Smallest Safe Fix:** Validate 64-char hex format before returning `Some(hash)`.

### `GI-AUD-06` (LOW) — `prepare_apk_obb` Encrypted Entry Returns `Archive` Instead of `SecurityViolation`
- **File & Lines:** `crates/droidforge-core/src/installer.rs:394-406`
- **Evidence:** `archive.by_index(idx)` returns `ZipError::UnsupportedArchive("Password required...")` before `entry.encrypted()`. Extraction is still safely refused, but the error variant is `Archive` rather than `SecurityViolation`.
- **Smallest Safe Fix:** Match `ZipError::UnsupportedArchive` password errors as `DroidForgeError::SecurityViolation` in `prepare_apk_obb` too.

---

## 3. Audit Areas Verified Clean

- **ADB Argument Safety (`device.rs:60-316`, `installer.rs:656-940`):** All `adb` invocations use `Command::new(&adb)` with discrete `.args([...])` (zero local shell interpolation). `validate_adb_serial`, `validate_android_package_name`, and `validate_obb_filename` restrict identifiers to safe ASCII allowlists.
- **Multiple/Unauthorized/Offline Devices (`device.rs:161-205`):** Multiple devices require `--device <SERIAL>`; unauthorized and offline states are explicitly distinguished and rejected.
- **ZIP Extraction Safety (`installer.rs:350-460`, `1227-1274`):** `work_dir` rejects symlinks, `sanitize_entry_path` blocks traversal/absolute paths, `ensure_safe_dir` + `reject_if_existing_symlink` + `O_NOFOLLOW` prevent symlink races, and `stream_extract_and_hash_obb` enforces `max_obb_total_bytes` via `.take(remaining + 1)` and atomic `.obb.part` rename.
- **Verdict Policy (`installer.rs:536-565`):** `MALICIOUS_MATCH` is an unconditional hard block even with `--yes`; `PreInstallSecuritySummary` is preserved on block; missing `apksigner`/`clamscan` is disclosed honestly; disclaimer explicitly states static analysis never guarantees 100% virus-free status.
- **Real-Device Status:** Nothing Phone 3 and Xiaomi `2412DPC0AI` remain **NOT VERIFIED** (no physical device connected).
