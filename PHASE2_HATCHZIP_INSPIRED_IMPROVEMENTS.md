# Phase 2 HatchZip-Inspired Improvements Report

**Date:** 2026-12-29  
**Workspace:** `/home/abhiboss/Projects/Apks`

---

## 1. Implemented Improvements

| Feature | Status | Implementation | Notes |
|---|---|---|---|
| **Disk-Space Preflight** | **Implemented & Tested** | `build_preflight`, `query_available_disk_bytes` (`libc::statvfs` on Unix) in `archive.rs` | Calculates `estimated_uncompressed_bytes`, `reserved_margin_bytes` (64 MiB default), `estimated_required_bytes`, `available_disk_bytes`, and `fits_on_disk`. Aborts non-dry-run extraction if `fits_on_disk == Some(false)`. |
| **Incomplete Estimate Flagging** | **Implemented** | `estimate_complete: bool` + `warnings` in `DiskPreflight` | Flags entries with `compressed_size > 0 && declared_size == 0` as incomplete estimates rather than claiming exact requirements. |
| **Enhanced `--dry-run` Plan** | **Implemented & Tested** | `droidforge extract <FILE> --out <DIR> --dry-run [--json]` | Outputs format, file/dir counts, estimated bytes, available disk space, safety margin, `fits_on_disk`, and warnings without touching disk. |
| **`stderr` Progress Reporting** | **Implemented & Tested** | `show_progress: !json && !quiet && !dry_run` | Prints `[idx/total] Extracting ...` to `stderr`; never corrupts `--json` on `stdout`. |
| **Atomic Per-Entry Writes** | **Implemented & Tested** | `stream_atomic_bounded_write` in `archive.rs` | Writes to sibling `.droidforge_part_<pid>_<idx>` with `create_new(true)` + `O_NOFOLLOW` (Unix), flushes, then `fs::rename` onto `target_path`. Cleans up temp file on error. |
| **Duplicate / Case-Collision Guard** | **Implemented & Tested** | `seen_paths` (`HashSet<String>` lowercased) in `extract_zip` & `extract_7z` | Prevents silent overwrites and Windows/macOS case-collision attacks (`extract_blocks_duplicate_and_case_colliding_paths`). |

## 2. Deferred / Rejected Items
- **Destructive In-Place Extraction:** **Rejected / Deferred** — DroidForge never truncates or mutates source archives.
- **Full Crash-Resume Journal:** **Deferred** to v0.2+ (requires dedicated interruption/kill-9 test harness before claiming crash resumability).
