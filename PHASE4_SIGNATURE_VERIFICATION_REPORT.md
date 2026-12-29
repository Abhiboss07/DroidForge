# Phase 4 — APK Signature & Integrity Verification Report

**Date:** 2026-12-29  
**Workspace:** `/home/abhiboss/Projects/Apks`  
**Scope:** `droidforge verify <PATH> [--strict] [--json]` (Single APK & Split APK Directory)

---

## 1. Implementation Summary & Architecture

Implemented in [verify.rs](file:///home/abhiboss/Projects/Apks/crates/droidforge-core/src/verify.rs) and wired into [main.rs](file:///home/abhiboss/Projects/Apks/crates/droidforge-cli/src/main.rs):

1. **Layer A — Native Rust Structural & Integrity Inspection:**
   - Computes streaming **SHA-256** (`file_sha256`) — explicitly documented as file integrity/identity, **not** cryptographic authorship.
   - Scans `META-INF/` for v1 JAR signature files (`*.SF` + `*.RSA`/`*.DSA`/`*.EC`).
   - Parses the **APK Signing Block** (`"APK Sig Block 42"` immediately preceding the ZIP Central Directory) for Scheme **v2** (`0x7109871a`), **v3** (`0xf05368c0`), and **v3.1** (`0x1b93ad61`) ID-value pairs.
   - Checks for **v4** `.idsig` sidecar presence (`<apk>.idsig`).
   - Flags `V1_ONLY_SIGNATURE` (Janus `CVE-2017-13156` risk on Android < 7.0 / API < 24) **only** when v1 is present without v2/v3/v3.1 and `minSdk < 24` (or unknown).
2. **Layer B — Authoritative `apksigner` Subprocess Adapter:**
   - Discovers `apksigner` via `PATH` or `ANDROID_HOME`/`ANDROID_SDK_ROOT` (`doctor::find_apksigner_path`).
   - Invokes `Command::new(bin).args(["verify", "--verbose", "--print-certs", "--"]).arg(apk_path)` with **zero shell interpolation**.
   - Parses per-scheme verification booleans (`v1`, `v2`, `v3`, `v3.1`, `v4`) and all signer certificates (`Signer #N` DN, SHA-256, SHA-1, MD5 fingerprints).
   - **Honest Fallback:** If `apksigner` is absent and signature metadata exists, returns `INCOMPLETE_ANALYSIS` (exit `5` with `--strict`, `0` otherwise) — **never** marks an APK `VERIFIED` based solely on `META-INF` or APK Sig Block presence. If no signature metadata exists at all, returns `UNSIGNED` (exit `3`).
3. **Split APK Set Verification (Directory):**
   - Verifies every `.apk` in the directory, checks `base.apk` presence, `package_name` consistency, `version_code` consistency, and `sha256_fingerprint` signer consistency.

---

## 2. Security Decisions & Licensing

- Rejects symlinks (`SymlinkRejected`) and non-APK inputs (`UnsupportedArchiveFormat`, exit `4`).
- Bounded APK Signing Block read (`MAX_SIG_BLOCK_BYTES = 16 MiB`) + EOCD bounds pre-check.
- `apksigner` is invoked strictly out-of-process as a user-installed Android SDK tool (not bundled/redistributed).

---

## 3. Tomb Raider 13-APK Verification Status (`NOT VERIFIED`)

- **Status:** **`NOT VERIFIED` — Original `.apks` and `/home/abhiboss/Projects/Apks/output/Tomb-Raider-APKS/` were deleted by the user prior to Phase 4.**
- **Verified Environment Fact:** `apksigner` is also absent on this system (`ANDROID_HOME=unset`). Even if the files had been present, cryptographic verification would have returned `INCOMPLETE_ANALYSIS` until `apksigner` is installed.

---

## 4. Commands & JSON Example

```bash
droidforge verify app.apk
droidforge verify app.apk --strict --json
droidforge verify ./split_apks_dir/ --json
```

Exit codes: `0` (`Verified` or non-strict `IncompleteAnalysis`), `3` (`Invalid` / `Unsigned`), `4` (unsupported format), `5` (`IncompleteAnalysis` with `--strict`), `1`/`2` (I/O or security error).

---

## 5. Known Limitations & Remaining Risks
- Native Rust layer does not perform standalone PKCS#7/X.509/APK-v2 RSA/ECDSA signature math; cryptographic verification requires `apksigner`.
- Verification of `.apks` archives directly (without prior `extract`) is deferred; `verify` currently accepts single `.apk` files or an extracted directory of split `.apk`s.
- `apksigner` subprocess has no hard wall-clock timeout.
