# DroidForge Phase 4 — Independent Security and Quality Audit

**Audit Date:** 2026-12-29  
**Target Commit:** `8b7b6b3` (`main`)  
**Files Audited:** `crates/droidforge-core/src/verify.rs`, `doctor.rs`, `crates/droidforge-cli/src/main.rs`, `crates/droidforge-core/tests/phase4_tests.rs`  
**Audit Mode:** Read-only (no implementation code modified)

---

## 1. Executive Verdict

**Verdict: `PASS WITH MINOR ISSUES`**

Phase 4 (`droidforge verify`) upholds the core security invariants: it never treats `META-INF` or APK Signing Block presence as cryptographic proof of validity, never equates SHA-256 file integrity with authorship, uses zero `unsafe` blocks and zero shell interpolation, enforces bounded reads, and returns honest `INCOMPLETE_ANALYSIS` / `UNSIGNED` / `INVALID` verdicts with spec-compliant exit codes (`0`, `3`, `4`, `5`). However, there are 4 low/medium hardening items in the native APK Signing Block parser and `apksigner` adapter that should be tightened before or alongside Phase 5.

---

## 2. Security & Correctness Findings

| ID | Severity | Location | Finding | Recommended Fix |
|---|---|---|---|---|
| **P4-SEC-01** | **Low-Medium** | `verify.rs:416-423` | **APK Signing Block header-vs-footer size check missing:** Android's APK Signing Block specification requires the leading 8-byte `size of block` (`block[0..8]`) to equal the trailing 8-byte `size of block` (`footer[0..8]`). Currently `verify.rs` only checks the trailing footer and `"APK Sig Block 42"` magic. | Verify `u64::from_le_bytes(block[0..8]) == block_size_of_block` before parsing ID-value pairs. |
| **P4-SEC-02** | **Low** | `verify.rs:431-434` | **32-bit `usize` cast & unchecked addition in ID-value loop:** `pair_len` (`u64`) is cast `as usize` before checking `pos + 8 + pair_len > pairs.len()`. Safe on 64-bit, but could wrap on 32-bit targets. | Use `usize::try_from(pair_len)` and `checked_add` when advancing `pos`. |
| **P4-SEC-03** | **Low** | `verify.rs:480-485` | **v4 `.idsig` verification & subprocess timeout:** (1) When `<apk>.idsig` is present, `apksigner verify` is invoked without `--v4-signature-file`, so `apksigner` may not verify the v4 signature unless explicitly passed. (2) `Command::output()` has no wall-clock timeout. | Pass `--v4-signature-file <idsig>` when `.idsig` exists (or note v4 is unverified); add a bounded subprocess timeout. |
| **P4-SEC-04** | **Low** | `verify.rs:230-231` | **Split-directory fail-fast on one bad `.apk`:** If a directory contains 12 valid APKs and 1 corrupted `.apk`, `verify_single_apk(p, options)?` aborts the entire directory report with an `Err` rather than recording that entry's failure in `SplitSetVerifyReport`. | Optional UX improvement: capture per-file errors into `consistency_issues` and mark set `Invalid`. |
| **P4-INFO-01** | **Info** | `verify.rs:146-154` | **Janus heuristic accuracy:** Correctly flags `V1_ONLY_SIGNATURE` only when `v1_jar_present` is true, `v2`/`v3`/`v3.1` blocks are absent, and `min_sdk < 24` (or unknown), avoiding false alarms on modern v2/v3-signed APKs. | Keep as-is. |
| **P4-INFO-02** | **Info** | `main.rs:256-265` | **Exit code compliance verified:** Tested live CLI exit codes: `3` (`Unsigned`), `0`/`5` (`IncompleteAnalysis` non-strict/`--strict`), `4` (`UnsupportedArchiveFormat` on `.exe`). | Verified. |

---

## 3. Verification Results (`VERIFIED` vs `NOT VERIFIED`)

- **Verified (`VERIFIED`):**
  - `cargo fmt --all -- --check`: exit `0`
  - `cargo test --workspace`: **22 passed, 0 failed** (9 Phase 1 + 6 Phase 2 + 3 Phase 3 + 4 Phase 4)
  - `cargo clippy --workspace --all-targets -- -D warnings`: exit `0`
  - Live CLI exit codes: `Unsigned` (`3`), `IncompleteAnalysis` (`0` / `5` with `--strict`), `PeExecutable` (`4`)
- **Not Verified (`NOT VERIFIED`):**
  - Real `apksigner` binary execution against a real signed APK (no `apksigner` / Android SDK installed on host; Phase 4 tests used `mock_apksigner` shell scripts).
  - Tomb Raider 13-APK split-set verification (files deleted by user prior to Phase 4).

---

## 4. Recommendation
Phase 4 is **approved to proceed** to **Phase 5 (`scan` — YARA-X malware scanning)**. Apply `P4-SEC-01` and `P4-SEC-02` (5 lines in `verify.rs`) either right before or alongside Phase 5.
