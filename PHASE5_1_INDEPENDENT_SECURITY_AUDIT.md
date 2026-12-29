# DroidForge — Phase 5.1 Independent Security Re-Audit Report

**Audit Date:** 2026-12-29  
**Audited Commit:** `d885798` (`main`, 5 commits ahead of `origin/main`)  
**Audit Mode:** Read-Only (zero source-code, rule, test, or existing report modifications)

---

## 1. Executive Verdict

**Verdict: `PASS`**

All four Phase 5 audit findings (`P5-SEC-01` through `P5-SEC-04`) have been genuinely and verifiably resolved in `crates/droidforge-core/src/scanner.rs`, `crates/droidforge-cli/src/main.rs`, and `crates/droidforge-core/tests/phase5_tests.rs`. No critical, high, or medium vulnerabilities remain. Two low-severity observations regarding `sevenz-rust2` multi-block abort semantics and `compile_ruleset` pre-deadline placement are documented for future polish.

---

## 2. Git Baseline & Backup Verification (`VERIFIED`)

- **Branch / HEAD:** `main` at `d885798` (5 commits ahead of `origin/main`; not pushed).
- **Pre-Phase-5.1 Backup:** `/home/abhiboss/Projects/Apks/backups/pre_phase5_1_2026-12-29_1330.tar.gz` — SHA-256 `15b56bf670551fd39b40860f5280f49329f6333071689d581c2d879cb3828ebca` (64 entries, verified).

---

## 3. Original Findings & Resolution Status

| ID | Status | Evidence & File/Line Verification |
|---|---|---|
| **P5-SEC-01** | **RESOLVED (`VERIFIED`)** | `scanner.rs:146-282`: `DirectoryScanReport` includes `coverage`, `truncated`, `warnings`. Unreadable/failed files are recorded as `FileScanReport` with `Verdict::IncompleteAnalysis` while scanning continues; `max_entries` truncation sets `truncated = true` and `combine_verdicts(..., IncompleteAnalysis)` so `NoKnownThreatsFound` is never returned on partial scans, while `MaliciousMatch` (`Verdict::MaliciousMatch` > `IncompleteAnalysis`) is preserved. Verified by `scan_directory_handles_unreadable_file_and_truncation_honestly`. |
| **P5-SEC-02** | **RESOLVED (`VERIFIED`)** | `scanner.rs:621-790`: `scan_sevenz_entries` uses `sevenz_rust2::decompress_with_extract_fn(&mut reader2, Path::new("."), ...)` (passing `.` which already exists, so `create_dir_all` is a no-op and zero files are written to disk). Enforces `max_entries`, `max_entry_bytes`, `max_total_scan_bytes` via `r.take(cap + 1)`, `max_compression_ratio`, `is_anti_item`/symlink/reparse/traversal checks, `max_nesting_depth`, and `deadline`. Corrupt/encrypted `.7z` returns `IncompleteAnalysis`. Verified by `scan_7z_decompresses_entries_and_detects_eicar_and_corrupt_7z`. |
| **P5-SEC-03** | **RESOLVED (`VERIFIED`)** | `scanner.rs:138`, `310`, `669`, `811`, `897`, `983`: Single `deadline = Instant::now() + Duration::from_millis(options.timeout_ms)` propagated through directory loop, `scan_zip_entries`, `scan_sevenz_entries`, `run_yara_on_buffer` (`scanner.set_timeout(remaining)`), and `run_optional_clamav` (`run_command_with_timeout(..., remaining)`). Confirmed `MaliciousMatch` findings prior to timeout are preserved by `aggregate_verdict`. |
| **P5-SEC-04** | **RESOLVED (`VERIFIED`)** | `scanner.rs:1218-1248` (`yara_timeout_error_maps_to_partial_timeout_and_incomplete_verdict`) and `phase5_tests.rs:445-470` (`scan_cumulative_deadline_zero_ms_is_deterministic_incomplete`) deterministically test `ScanError::Timeout`, `timeout_ms: 0`, JSON `PARTIAL_TIMEOUT` / `INCOMPLETE_ANALYSIS`, and `MaliciousMatch` preservation without fragile sleeps. |

---

## 4. Independent `sevenz-rust2` & Deadline Deep-Dive

- **Multi-block `Ok(false)` behavior (`Low` observation):** Inspecting `sevenz-rust2-0.20.2/src/reader.rs:1445` confirms `ArchiveReader::for_each_entries` calls `forder_dec.for_each_entries(&mut each)?;` without checking the returned `bool` across multiple 7z solid blocks. In `scan_sevenz_entries`, the callback still immediately returns `Ok(false)` on subsequent blocks without reading entry streams, so memory remains bounded; however, returning `Err(sevenz_rust2::Error::Other(...))` on abort would terminate multi-block iteration immediately.
- **Pre-deadline compilation (`Info` observation):** `compile_ruleset` runs before `deadline` is checked in the scan loop (`scanner.rs:138-140`).

---

## 5. Regression & Verification Results (`VERIFIED`)

| Check | Result | Details |
|---|---|---|
| `cargo fmt --all -- --check` | **PASS** (`0`) | Clean |
| `cargo test --workspace` | **PASS** (`0`) | **33 passed, 0 failed** (1 unit + 9 P1 + 6 P2 + 3 P3 + 5 P4/4.1 + 9 P5/5.1) |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** (`0`) | 0 warnings |
| `cargo build --release` | **PASS** (`0`) | Clean |
| `gitleaks git` | **PASS** (`0`) | 8 commits scanned, 0 leaks |

---

## 6. VERIFIED / NOT VERIFIED / NOT APPLICABLE Table

| Item | Status | Notes |
|---|---|---|
| `P5-SEC-01`..`04` fixes & 33 workspace tests | **VERIFIED** | Directly executed and code-inspected |
| Zero temp disk writes in `scan_sevenz_entries` | **VERIFIED** | Confirmed in `scanner.rs` + `sevenz-rust2` `decompress.rs:135-138` |
| Real `clamscan` / `clamdscan` binary execution | **NOT VERIFIED** | ClamAV not installed on host |
| Real `apksigner` binary execution | **NOT VERIFIED** | `apksigner` not installed on host |
| GUI, Android app, GitHub push, v0.2 | **NOT APPLICABLE** | Out of scope / unauthorized |

---

## 7. Prioritized Recommendations (Non-Blocking)
1. *(Optional v0.2)* Use `sevenz_rust2::ArchiveReader::new` directly and return a sentinel `Err` on abort to short-circuit multi-block `.7z` iteration immediately.
2. *(Optional v0.2)* Document the new `DirectoryScanReport` fields (`coverage`, `truncated`, `warnings`) in `research/12_V0_1_LOCKED_SPECIFICATION.md`.

**Conclusion:** DroidForge v0.1 MVP (`doctor`, `identify`, `extract`, `inspect`, `verify`, `scan`) is security-audited, clean, and ready for your decision on pushing to GitHub.
