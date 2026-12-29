# DroidForge — Phase 5 Independent Security Audit Report

**Audit Date:** 2026-12-29  
**Audited Commit:** `711c9c1` (`main`, 4 commits ahead of `origin/main`)  
**Audit Mode:** Read-Only (zero source-code, rule, test, or report modifications)

---

## 1. Executive Verdict

**Verdict: `PASS WITH ISSUES`**

Phase 5 (`droidforge scan`) delivers a fast, memory-safe, zero-temp-disk YARA-X (`1.25.0`, `BSD-3-Clause`) scanning pipeline with self-authored Apache-2.0 baseline rules, strict EOCD/byte/ratio/nesting bounds, and honest 5-state verdicts. No critical or high-severity vulnerabilities were found, but **one medium-severity resilience gap** (directory scan fail-fast on unreadable files) and **four low-severity coverage/timeout gaps** (`.7z` compressed payloads not unpacked during scan, per-entry rather than cumulative YARA-X timeout, unexercised `ScanError::Timeout` unit test, and `max_entries` directory cap without warning) are documented below.

---

## 2. Scope & Methodology
- Verified Git state (`711c9c1` on `main`), pre-Phase-5 backup (`a62925d5b342f8d5efb26ad6fa226580be01e607400b99f94dcf92d0206b7b8c`, 57 entries), `Cargo.toml`, `LICENSING_INVENTORY.md`, `rules/baseline_android.yar`, `crates/droidforge-core/src/scanner.rs`, `crates/droidforge-cli/src/main.rs`, and `crates/droidforge-core/tests/phase5_tests.rs`.
- Executed `cargo fmt --all -- --check`, `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --release`, `gitleaks git`, and live CLI JSON smoke tests across all 6 commands.

---

## 3. Security & Correctness Findings

| ID | Severity | Location | Finding |
|---|---|---|---|
| **P5-SEC-01** | **Medium** | `scanner.rs:151-162` | **Directory scan fails fast on single file error:** `scan_single_file(...)?` aborts the entire directory scan if one file is unreadable (e.g., `chmod 000`), instead of recording an `IncompleteAnalysis` entry and continuing. Also, `file_paths.len() >= options.max_entries` truncates directory enumeration without a warning. |
| **P5-SEC-02** | **Low** | `scanner.rs:384-419` | **`.7z` archives scanned as raw compressed bytes only:** `is_zip_container` excludes `DetectedFormat::SevenZip`, so `.7z` files are scanned as raw compressed streams rather than scanning decompressed entries (false-negative gap for `.7z` payloads). |
| **P5-SEC-03** | **Low** | `scanner.rs:375-377` | **Per-entry timeout instead of cumulative scan timeout:** `scanner.set_timeout(timeout)` bounds each `scanner.scan(buf)` call (`15s`), not total wall-clock time across up to `5,000` entries. |
| **P5-SEC-04** | **Low** | `phase5_tests.rs:268-307` | **YARA-X timeout path not exercised in tests:** `ScanError::Timeout` handling exists at `scanner.rs:733`, but `scan_directory_and_timeout_and_mock_clamav` only exercises mock ClamAV, not a YARA-X `ScanError::Timeout`. |
| **P5-INFO-01** | **Info** | `scanner.rs:843-862` | **Verdict & EICAR semantics:** `aggregate_verdict` enforces `MaliciousMatch` > `Suspicious` > `PotentiallyUnwanted` > `IncompleteAnalysis` > `NoKnownThreatsFound`. Heuristic findings alone never reach `MaliciousMatch`. `DroidForge_EICAR_Harmless_Test` triggers `MaliciousMatch` by design as a test pattern while explicitly stating *"harmless EICAR antivirus test string"*. |

---

## 4. Domain Assessments

- **Archive Security:** Zero temp extraction; pre-checks EOCD/ZIP64 limits (`inspect_zip_eocd_limits`), flags Zip Slip (`DF-ARCHIVE-TRAVERSAL`) & symlinks (`DF-ARCHIVE-SYMLINK`), enforces `32 MiB`/entry, `256 MiB`/total, `100:1` ratio, `5,000` entries, and `max_nesting_depth = 1`.
- **YARA-X & ClamAV:** `yara-x 1.25.0` (`BSD-3-Clause`) compiles bundled Apache-2.0 rules + `$XDG_DATA_HOME/droidforge/rules/` + `--yara <DIR>` (`1 MiB`/file, `200` files, symlinks rejected, compile errors report origin path). ClamAV runs strictly out-of-process with `--no-summary --infected -- <path>`, `1 MiB` output cap, and `15s` timeout.
- **Licensing:** `yara-x` (`BSD-3-Clause`) is compatible with `Apache-2.0` (`LICENSING_INVENTORY.md` updated). Bundled `rules/baseline_android.yar` is 100% self-authored `Apache-2.0`. ClamAV (`GPL-2.0`) is optional and out-of-process; distribution bundling would still require GPL-2.0 compliance review.

---

## 5. Verification, Smoke Tests & Benchmarks (`VERIFIED`)

| Check | Result | Details |
|---|---|---|
| `cargo fmt --all -- --check` | **PASS** (`0`) | Clean |
| `cargo test --workspace` | **PASS** (`0`) | **29 passed, 0 failed** (9+6+3+5+6) |
| `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** (`0`) | 0 warnings |
| `cargo build --release` | **PASS** (`0`) | Clean |
| `gitleaks git` | **PASS** (`0`) | 7 commits scanned, 0 leaks |
| All 6 CLI `--json` smoke tests | **PASS** | `doctor`/`identify`/`extract`/`inspect`/`scan` exit `0`, `verify` (unsigned) exit `3`, all `stderr_bytes=0` |

---

## 6. VERIFIED / NOT VERIFIED / NOT APPLICABLE Table

| Item | Status | Notes |
|---|---|---|
| YARA-X compilation, EICAR, heuristics, custom/invalid/empty/missing rules | **VERIFIED** | Covered by `phase5_tests.rs` |
| Verdict precedence & incomplete-coverage honesty | **VERIFIED** | Confirmed in `scanner.rs` + tests |
| Archive bomb, entry cap, truncated ZIP, symlink rejection | **VERIFIED** | Covered by `phase5_tests.rs` |
| Real `clamscan` / `clamdscan` binary execution | **NOT VERIFIED** | ClamAV not installed on host (mock script only) |
| YARA-X `ScanError::Timeout` live trigger | **NOT VERIFIED** | Implemented at `scanner.rs:733`, not triggered in tests |
| GUI, Android app, VirusTotal, live malware | **NOT APPLICABLE** | Explicitly out of scope |

---

## 7. Prioritized Remediation Recommendations
1. **Priority 1 (`P5-SEC-01`):** In `scan_target` directory mode, catch per-file `scan_single_file` errors as `IncompleteAnalysis` entries and warn if `max_entries` truncates directory enumeration.
2. **Priority 2 (`P5-SEC-04`):** Add a deterministic unit test triggering `ScanError::Timeout` (or cumulative budget check `P5-SEC-03`).
3. **Priority 3 (`P5-SEC-02`):** Add bounded in-memory `.7z` entry scanning (matching `archive.rs` safety caps) in v0.2.
