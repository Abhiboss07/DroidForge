# DroidForge

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2024%20Edition-orange.svg)](Cargo.toml)
[![Tests](https://img.shields.io/badge/Workspace%20Tests-33%20Passed-brightgreen.svg)](PHASE5_1_INDEPENDENT_SECURITY_AUDIT.md)
[![Version](https://img.shields.io/badge/Version-v0.1.0--alpha.1-informational.svg)](V0_1_GITHUB_RELEASE_REPORT.md)

**A security-first Rust CLI and reusable core library for identifying, safely extracting, inspecting, verifying, and statically scanning Android packages (`APK`, `APKS`, `XAPK`, `AAB`, `ZIP`, `7Z`).**

---

## The Problem DroidForge Solves

Analyzing or unpacking untrusted Android packages typically requires chaining together fragmented Java, Python, and C utilities (`file`, `unzip`, `aapt2`, `apksigner`, `yara`, `clamscan`). Many general-purpose extractors lack strict Zip Slip or decompression-bomb bounds, crash on intentionally malformed ZIP headers (such as *BadPack* evasion), or conflate signature metadata presence with cryptographic validity.

DroidForge consolidates pre-install triage into a single native Rust CLI (`droidforge-cli`) backed by a portable library (`droidforge-core`) designed around **bounded streaming I/O, adversarial input hardening, and honest reporting**.

---

## Command Overview (`v0.1`)

| Command | Purpose | Key Flags |
|---|---|---|
| `doctor` | Probe local toolchain (`java`, `apksigner`, `bundletool`, `apktool`, `jadx`, `clamscan`, `clamdscan`, `7z`, `unrar`) and readiness | `--json` |
| `identify` | Magic-byte, binary header, and ZIP central-directory classification + extension-spoofing & DEX+ZIP polyglot detection | `--no-hash`, `--json` |
| `extract` | Hardened streaming extraction with `statvfs` disk preflight, Zip Slip / symlink / bomb / case-collision guards, and atomic writes | `--out`, `--max-bytes`, `--max-file-bytes`, `--max-files`, `--dry-run`, `--quiet`, `--json` |
| `inspect` | Pure-Rust binary AXML `AndroidManifest.xml` decoding, DEX header & `.so` ABI inventory, BadPack `STORE` checks, and `APKS`/`XAPK`/`AAB` inspection | `--json` |
| `verify` | Native APK Signing Block (`v2`/`v3`/`v3.1`), `META-INF` (`v1`), and `.idsig` (`v4`) pre-checks + authoritative `apksigner` adapter and split-set consistency checks | `--strict`, `--json` |
| `scan` | Embedded `yara-x` (`1.25.0`) static scanning with self-authored baseline rules, `--yara`, `$XDG_DATA_HOME/droidforge/rules/`, optional ClamAV, and 5-state verdicts | `--yara`, `--no-clamav`, `--strict`, `--json`, `--out` |

---

## Supported Formats & Explicit Scope Boundaries

| Format | Supported in `v0.1` | Notes & Limitations |
|---|---|---|
| **APK** | `identify`, `extract`, `inspect`, `verify`, `scan` | Split APKs without `classes.dex` (e.g., native/asset splits) are supported. |
| **APKS** | `identify`, `extract`, `inspect`, `scan` | Distinguishes `base.apk`, `universal.apk`, config splits (ABI/DPI/lang), and feature splits. Nested APKs > 64 MiB are not decoded in-memory during `inspect`. |
| **XAPK** | `identify`, `extract`, `inspect`, `scan` | Parses `manifest.json` and enumerates contained `.apk` and `.obb` entries. |
| **AAB** | `identify`, `extract`, `inspect`, `scan` | Identifies `BundleConfig.pb` and modules; protobuf manifest decoding and `.apks`/universal APK generation require `bundletool` (deferred to `v0.2+`). |
| **ZIP / JAR** | `identify`, `extract`, `scan` | Detects Android Gradle source projects inside ZIPs. |
| **7Z** | `identify`, `extract`, `scan` | Pure-Rust decompression via `sevenz-rust2` (`Apache-2.0`); `scan` streams entries in-memory under strict byte/ratio/deadline caps. |
| **RAR** | `identify` only | RARLAB `unrar` is non-free and GPL-incompatible; extraction is not bundled. |
| **EXE / PDF / JPG / PNG / MP4** | `identify` (Hard Reject) | Explicitly rejected for APK conversion (`RejectedImpossible` / `RejectedNoValueWrapper`). |

---

## Architecture

![DroidForge v0.1 Architecture](docs/assets/droidforge-architecture.svg)

### Technology Stack
- **Language:** Rust (`2024` Edition) — `droidforge-core` (library) + `droidforge-cli` (`clap` v4)
- **Format & Binary Parsing:** `infer` (`MIT`), `goblin` (`MIT`), `zip` (`MIT`), `sevenz-rust2` (`Apache-2.0`), custom pure-Rust AXML & APK Signing Block parsers
- **Static Malware Engine:** `yara-x` `1.25.0` (`BSD-3-Clause`)
- **Integrity & Serialization:** `sha2`, `serde`, `serde_json`, `chrono`, `thiserror`, `anyhow` (`MIT OR Apache-2.0`)
- **OS Primitives:** `libc` (`statvfs` disk-space preflight & `O_NOFOLLOW` on Unix)

---

## Installation & Build (Linux)

### Prerequisites
- Rust toolchain (`rustc` / `cargo`, edition `2024`, tested on `rustc 1.96.0` on CachyOS / Arch Linux)
- Optional runtime tools detected by `droidforge doctor`: `apksigner` (Android SDK Build-Tools), `clamscan` / `clamdscan` (ClamAV), `java`, `bundletool`, `apktool`, `jadx`

### Build from Source
```bash
git clone https://github.com/Abhiboss07/DroidForge.git
cd DroidForge
cargo build --release
./target/release/droidforge --help
```

---

## CLI Usage & Genuine Output

### 1. Environment Diagnostics & File Identification (`doctor`, `identify`)
```bash
droidforge doctor
droidforge identify sample-app.apk --no-hash
droidforge identify spoofed-binary.apk --no-hash
```
![DroidForge doctor and identify terminal output](docs/assets/droidforge-01-identify.png)

### 2. Safe Extraction & Package Inspection (`extract`, `inspect`)
```bash
droidforge extract sample-app.apk --out ./extracted --quiet
droidforge inspect sample-app.apk
```
![DroidForge extract and inspect terminal output](docs/assets/droidforge-02-extract-inspect.png)

### 3. Signature & Integrity Verification (`verify`)
```bash
droidforge verify sample-app.apk
droidforge verify v1-signed-app.apk
droidforge verify ./split-apks-dir/ --strict --json
```
![DroidForge verify terminal output showing Unsigned and IncompleteAnalysis states](docs/assets/droidforge-03-verify.png)

> **Important distinction:** `verify` never marks an APK `VERIFIED` based solely on `META-INF/` files or APK Signing Block headers, and never equates a `SHA-256` file hash with cryptographic authorship. When `apksigner` is unavailable, signed APKs honestly return `INCOMPLETE_ANALYSIS` (exit code `5` with `--strict`).

### 4. Static Malware Scanning (`scan`)
```bash
droidforge scan sample-app.apk --no-clamav
droidforge scan eicar-test.apk --no-clamav
droidforge scan ./sample.apk --yara ./custom-rules/ --json --out report.json
```
![DroidForge scan terminal output showing NoKnownThreatsFound and EICAR test match](docs/assets/droidforge-04-scan.png)

---

## Machine-Readable JSON Output (`--json`)

Every command supports `--json`, emitting a versioned envelope (`schema_version: "0.1.0"`) strictly to `stdout` while diagnostics and progress stay on `stderr`:

```json
{
  "schema_version": "0.1.0",
  "tool_version": "0.1.0-alpha.1",
  "timestamp_utc": "2026-12-29T08:01:37Z",
  "command": "scan",
  "data": {
    "target_kind": "SINGLE_FILE",
    "path": "sample-app.apk",
    "size_bytes": 1154,
    "detected_format": "APK",
    "verdict": "NO_KNOWN_THREATS_FOUND",
    "coverage": "FULL_STATIC",
    "clamav_status": "disabled (--no-clamav)",
    "disclaimer": "Static YARA-X and heuristic analysis only; never guarantees absence of unknown, encrypted, or runtime-packed threats.",
    "findings": [],
    "warnings": [],
    "metrics": {
      "rule_compile_ms": 3,
      "scan_duration_ms": 0,
      "entries_scanned": 3,
      "bytes_scanned": 796,
      "rules_loaded_sources": 1
    }
  }
}
```

### Exit Codes
| Code | Meaning |
|---|---|
| `0` | Success / `NO_KNOWN_THREATS_FOUND` (or non-strict `INCOMPLETE_ANALYSIS`) |
| `1` | Usage, I/O, or YARA-X rule compilation error |
| `2` | Security violation (`extract` Zip Slip / symlink / bomb) or `scan` finding (`MALICIOUS_MATCH` / `SUSPICIOUS`) |
| `3` | Signature verification failure (`INVALID` / `UNSIGNED`) |
| `4` | Unsupported format |
| `5` | `INCOMPLETE_ANALYSIS` (when `--strict` is set on `verify` or `scan`) |

---

## Security Architecture & Safeguards

- **Untrusted Input Handling:** `identify`, `extract`, `inspect`, `verify`, and `scan` reject symlinks (`symlink_metadata`), never execute APK code, and never invoke a shell (`std::process::Command::new` with explicit `--` argument separation).
- **ZIP EOCD / ZIP64 Pre-Checks:** `identify`, `extract`, `inspect`, `verify`, and `scan` validate EOCD and ZIP64 EOCD bounds (`50,000` entries / `64 MiB` central directory cap) *before* allocating central directories in `zip::ZipArchive`.
- **Hardened Extraction (`extract`):** Rejects `..`, `/`, `\`, NUL/control bytes, Windows reserved names, symlinks/reparse points, and duplicate/case-colliding paths; enforces `Read::take` physical byte limits, `100:1` compression-ratio caps, `statvfs` disk-space preflight with `64 MiB` safety margin, and atomic temp-file + `O_NOFOLLOW` + `rename` writes. Never performs destructive in-place truncation of source archives.
- **APK Signing Block Hardening (`verify`):** Validates matching leading and trailing 8-byte block sizes (`24..=16 MiB`) and overflow-safe ID-value pair bounds; enforces bounded `stdout`/`stderr` pipes (`1 MiB`) and child termination/reaping on subprocess timeouts.
- **Bounded Scanning (`scan`):** Scans ZIP and 7Z entries in-memory (`0` temporary disk extraction) under `32 MiB`/entry, `256 MiB`/total, `5,000`-entry, depth-`1` nesting, and cumulative wall-clock deadline (`15,000 ms` default) caps.

---

## YARA-X Verdicts & Custom Rules

### Verdict Precedence
1. `MALICIOUS_MATCH` — Confirmed YARA-X rule with `severity = "malicious"` / `"critical"` or ClamAV `FOUND` signature.
2. `SUSPICIOUS` — YARA-X `severity = "suspicious"` / `"high"` or structural/permission-cluster anomalies (e.g., `BADPACK_STORE_SIZE_MISMATCH`, `BIND_ACCESSIBILITY_SERVICE` + `REQUEST_INSTALL_PACKAGES`). Heuristic findings alone never produce `MALICIOUS_MATCH`.
3. `POTENTIALLY_UNWANTED` — PUA indicators (`debuggable=true`, `usesCleartextTraffic=true`, or `DF-YARA-004` outside `lib/<abi>/*.so`).
4. `INCOMPLETE_ANALYSIS` — Timeout, corrupt/truncated archive, size/entry cap exceeded, or unreadable file.
5. `NO_KNOWN_THREATS_FOUND` — Zero matches across completed static layers (**never** claims a file is 100% safe).

### Custom Rules
DroidForge compiles its self-authored `Apache-2.0` baseline rules (`rules/baseline_android.yar`) plus any `.yar`/`.yara` files in:
- `$XDG_DATA_HOME/droidforge/rules/` (or `~/.local/share/droidforge/rules/`)
- `--yara <DIR>` (enforces `1 MiB`/file and `200`-file limits, rejects symlinks, and reports syntax errors with file origin and line numbers).

---

## Testing & Independent Security Audits

All changes in `v0.1` underwent independent read-only security audits and remediation phases:
- **Workspace Test Suite:** `33` passed, `0` failed (`cargo test --workspace`), covering Phase 1–5.1 unit and adversarial fixture tests.
- **Static Checks:** `cargo fmt --all -- --check` (`0`), `cargo clippy --workspace --all-targets -- -D warnings` (`0` warnings), `gitleaks git` (`0` leaks).
- **Real-World Multi-GB Benchmark (`v0.1` Phase 3):** Stream-extracted a `10.54 GB` split `.apks` archive (`13` split APKs, `12.29 GB` uncompressed) in `23.45 s` at `12.5 MB` peak RSS with source SHA-256 unchanged (archived in [TOMB_RAIDER_APKS_EXTRACTION_REPORT.md](TOMB_RAIDER_APKS_EXTRACTION_REPORT.md)).
- **Audit Reports:** [PHASE1_INDEPENDENT_AUDIT_REPORT.md](PHASE1_INDEPENDENT_AUDIT_REPORT.md), [PHASE2_INDEPENDENT_SECURITY_AUDIT.md](PHASE2_INDEPENDENT_SECURITY_AUDIT.md), [PHASE4_1_INDEPENDENT_AUDIT_REPORT.md](PHASE4_1_INDEPENDENT_AUDIT_REPORT.md), [PHASE5_1_INDEPENDENT_SECURITY_AUDIT.md](PHASE5_1_INDEPENDENT_SECURITY_AUDIT.md).

---

## Limitations & Unverified Integrations

- **Real `apksigner` execution is `NOT VERIFIED`:** `apksigner` was not installed on the development host; `verify` integration was tested using mock `apksigner` scripts and synthetic fixtures.
- **Real ClamAV (`clamscan` / `clamdscan`) execution is `NOT VERIFIED`:** ClamAV was not installed on the development host; the optional out-of-process adapter was tested via mock scripts.
- **Static analysis only:** `scan` does not execute APKs or unpack runtime-encrypted DEX loaders; `NO_KNOWN_THREATS_FOUND` never guarantees an APK is safe.
- **Platform:** Developed and tested on CachyOS Linux (`x86_64`); Windows builds are not yet tested in CI.

---

## Roadmap

### Implemented (`v0.1`)
- `doctor`, `identify`, `extract`, `inspect`, `verify`, `scan` (terminal + versioned `--json`)

### Planned (`v0.2+`)
- `bundletool` integration for `.aab` → `.apks` / universal `.apk` generation
- `adb install-multiple` split-APK installation workflow
- HTML / SARIF report export and non-destructive extraction resume journal
- Windows CI builds and distribution packaging (AUR, `.deb`, `.rpm`, `winget`)

---

## Contributing

Contributions, bug reports, and security disclosures are welcome. Before opening a pull request:
```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```
Please keep bundled YARA rules strictly `Apache-2.0` / `MIT` / `BSD-3-Clause` compatible with documented provenance.

---

## License & Author

- **License:** [Apache-2.0](LICENSE) (see [LICENSING_INVENTORY.md](LICENSING_INVENTORY.md) for crate and external tool licensing boundaries).
- **Author / Repository:** [Abhiboss07/DroidForge](https://github.com/Abhiboss07/DroidForge)
