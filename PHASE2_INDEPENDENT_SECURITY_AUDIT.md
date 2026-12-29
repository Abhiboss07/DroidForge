# DroidForge Phase 2 — Independent Security Audit

**Audit Date:** 2026-12-29  
**Files Audited:** `crates/droidforge-core/src/archive.rs`, `identify.rs`, `error.rs`, `report.rs`, `crates/droidforge-cli/src/main.rs`, `crates/droidforge-core/tests/phase2_tests.rs`, `Cargo.toml`, `LICENSING_INVENTORY.md`

---

## 1. Checklist Review (24 Security Vectors)

| # | Vector | Current Status | Notes |
|---|---|---|---|
| 1–8 | Zip Slip, ZIP64, EOCD limits, traversal, `/`, `\`, drive prefixes, reserved names, NUL/control chars | **STRONG** | Enforced in `sanitize_entry_path` + `inspect_zip_eocd_limits` + `ensure_safe_dir` |
| 9 | Symlink & reparse-point entries | **STRONG** | Rejects ZIP `is_symlink()` / `0o120000` and 7Z `0x0400` / `0o120000` |
| 10–13 | ZIP bombs, compression ratios, file-count, total byte limits | **STRONG** | `check_declared_bomb` + `Read::take(entry_limit + 1)` physical stream cap |
| 14 | Nested archives | **SAFE** | Extracted as inert regular files, never auto-recursively extracted or executed |
| 15–17 | **Duplicate filenames, case-insensitive collisions, overwriting existing files** | **FINDING (HIGH/MEDIUM)** | `File::create` silently overwrites earlier entries or case-colliding names (`Manifest.xml` vs `manifest.xml`) |
| 18 | Destination directory symlinks | **STRONG** | `prepare_output_dir` rejects symlink `out_dir`; `reject_if_existing_symlink` checks target |
| 19 | **Race conditions / TOCTOU** | **FINDING (LOW-MEDIUM)** | Window between `reject_if_existing_symlink` and `File::create` |
| 20 | **Partial extraction cleanup (interrupted/disk-full)** | **FINDING (MEDIUM)** | Direct `File::create(target_path)` leaves half-written files on Ctrl+C or disk-full |
| 21–22 | Disk-full & permission failures | **PARTIAL** | No preflight free-space check yet; I/O errors propagate cleanly |
| 23 | **Malformed 7Z / anti-items** | **FINDING (LOW)** | `entry.is_anti_item` not explicitly rejected in `extract_7z` |
| 24 | **Very large archives (>512 MiB single entry)** | **FINDING (LOW)** | `max_file_bytes` hardcoded to 512 MiB in CLI (blocks 1.57 GB legitimate `.apks` split) |

---

## 2. Detailed Findings & Required Fixes

### P2-SEC-01 (Medium-High): Duplicate & Case-Insensitive Path Collisions / Silent Overwrite
- **Evidence:** `extract_zip` (`archive.rs:170`) and `extract_7z` (`archive.rs:285`) call `File::create` directly without tracking previously seen paths.
- **Risk:** A crafted archive with duplicate paths (`classes.dex` twice) or case-colliding paths can silently overwrite an earlier entry (hiding malicious payloads behind a benign duplicate or causing cross-platform inconsistency).
- **Fix:** Track `HashSet<String>` of lowercased relative paths during extraction; reject duplicate or case-colliding entries with `DroidForgeError::SecurityViolation`.

### P2-SEC-02 (Medium): Non-Atomic File Creation on Interruption / Disk-Full
- **Evidence:** `stream_bounded_write` (`archive.rs:344`) opens `target_path` directly.
- **Risk:** Crash, `SIGINT`, or `ENOSPC` leaves a truncated file at `target_path` indistinguishable from a valid extracted file.
- **Fix:** Write to a sibling temporary file (e.g. `.droidforge_part_<idx>`) and `fs::rename` onto `target_path` only after `flush()` completes; remove temp file on error.

### P2-SEC-03 (Low-Medium): Symlink TOCTOU on Target Open (`O_NOFOLLOW`)
- **Evidence:** `reject_if_existing_symlink` + `File::create` (`archive.rs:168-170`).
- **Fix:** On Unix, open the destination/temp file with `OpenOptionsExt::custom_flags(libc::O_NOFOLLOW)` and `create_new(true)` for temp files.

### P2-SEC-04 (Low): 7Z Anti-Item Handling
- **Evidence:** `extract_7z` (`archive.rs:230-265`) does not check `entry.is_anti_item`.
- **Fix:** Reject `entry.is_anti_item` with `DroidForgeError::SecurityViolation`.

### P2-SEC-05 (Low): CLI `--max-file-bytes` Flag Missing
- **Evidence:** `main.rs` exposes `--max-bytes` and `--max-files`, but not `--max-file-bytes` (locked at 512 MiB).
- **Fix:** Add `--max-file-bytes` CLI flag (keeping 512 MiB as the safe default).
