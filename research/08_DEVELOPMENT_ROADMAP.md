# 08 — Phased Development Roadmap

**Research Date:** 2026-12-29  
**Constraint:** Honest complexity & risk assessment; no unrealistic delivery date promises.

---

## Phase 0: Research & Architecture (Current Phase)
- **Objectives:** Validate feasibility, lock scope, choose stack/license, define CLI contract and threat model.
- **Completion Criteria:** User review & explicit approval of the `research/` deliverables.

## Phase 1: Foundation & File Identification
- **Objectives:** Bootstrap Cargo workspace (`droidforge-core`, `droidforge-cli`), logging, config, `doctor`, and `identify`.
- **Features:** `doctor`, `identify` (magic bytes via `infer` + ZIP/APK/AAB/APKS/XAPK/PE/ELF probing), `--json` envelope, exit codes.
- **Dependencies:** `clap`, `infer`, `goblin`, `serde`, `tracing`, `directories`.
- **Risks:** Misclassifying polyglot files (e.g. Janus DEX+APK).
- **Complexity:** Low–Medium.
- **Testing:** Unit tests with synthetic magic headers, renamed/spoofed extensions, and polyglot fixtures.
- **Completion Criteria:** `doctor` and `identify` pass all fixture tests cleanly on CachyOS Linux.

## Phase 2: Safe Extraction & Android Package Inspection
- **Objectives:** Build hardened streaming archive extraction and native Rust APK/APKS/XAPK inspection.
- **Features:** `extract` (Zip Slip, ZIP bomb, symlink guards), `inspect` (AXML manifest, permissions, components, BadPack header audit), `verify` (native v2/v3 block check + `apksigner` adapter).
- **Dependencies:** `zip`, `sevenz-rust2`, custom AXML/APK-sig-block parser, optional `7z`/`unrar` & `apksigner`.
- **Risks:** AXML binary XML edge cases; handling 10+ GB `.apks` files without high RAM usage; BadPack parser edge cases.
- **Complexity:** High.
- **Testing:** Fuzzing (`cargo-fuzz`) on AXML/ZIP parsers, Zip Slip & ZIP bomb regression suite, real-world multi-GB `.apks` streaming test.
- **Completion Criteria:** Zero panics on fuzzed/malformed APKs; all security extraction tests pass.

## Phase 3: Malware Scanning & Security Intelligence (MVP Completion)
- **Objectives:** Deliver offline-first security scanning with honest verdicts.
- **Features:** `scan` with embedded `yara-x`, ClamAV (`clamdscan`/`clamscan`) adapter, DEX string/API/URL heuristics, ELF `.so` inspection, and honest verdict engine.
- **Dependencies:** `yara-x`, `goblin`, optional `clamd`/`clamscan`.
- **Risks:** High false positives from naive URL/string rules; ClamAV cold-start latency.
- **Complexity:** Medium–High.
- **Testing:** Benchmark against benign open-source APKs (F-Droid) and known malware rule fixtures.
- **Completion Criteria:** **v0.1 MVP Release** — all 6 MVP commands meet acceptance criteria.

## Phase 4: Conversion & Build Engine (v0.2)
- **Objectives:** Add legitimate, reproducible packaging workflows.
- **Features:** `convert` (`AAB` → `.apks` / `universal.apk` via `bundletool`; optional WebView/TWA via `bubblewrap`/`capacitor`; experimental `XAPK` split merge via `APKEditor`), keystore handling with `zeroize`.
- **Dependencies:** `bundletool`, `apksigner`, `aapt2`, JDK, optional `bubblewrap`.
- **Risks:** Keystore/credential leaks; JVM/SDK version mismatches across distros.
- **Complexity:** Medium–High.
- **Testing:** End-to-end AAB → universal APK → `verify` roundtrip tests.

## Phase 5: Reports & Advanced Workflows (v0.3)
- **Objectives:** Developer/CI polish and intelligence depth.
- **Features:** `report` (`--format html`, `--format sarif`), Exodus-style tracker DB, opt-in VirusTotal v3 (`--vt-hash` / `--vt-upload`), SQLite (`rusqlite`) historical diffing, batch `--jobs` mode.
- **Risks:** VT rate-limit handling (4 req/min); HTML report XSS if untrusted manifest strings aren't escaped.
- **Complexity:** Medium.

## Phase 6: Cross-Platform Release (v0.4)
- **Objectives:** Automated CI/CD builds and native packaging for CachyOS/Arch (AUR), Debian/Ubuntu (`.deb`), Fedora (`.rpm`), and Windows (`winget`/`scoop` + `.exe`).
- **Risks:** Path separator & symlink differences on Windows; external tool discovery on Windows.
- **Complexity:** Medium.

## Phase 7: Future Android Application (v1.0+)
- **Objectives:** Expose `droidforge-core` via **Mozilla UniFFI** to a Kotlin/Jetpack Compose Android app for on-device inspection, verification, and YARA-X scanning.
- **Dependencies:** `uniffi`, `cargo-ndk`, Android `Storage Access Framework` (`RawFd`).
- **Risks:** Android Scoped Storage restrictions, `.so` APK size bloat, inability to run JVM SDK tools (`bundletool`/`apksigner`) or `clamd` on-device.
- **Complexity:** High.
