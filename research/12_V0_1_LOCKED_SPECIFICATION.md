# 12 — DroidForge v0.1 Locked Specification

**Status:** LOCKED FOR IMPLEMENTATION (Pending Phase 1 Start)  
**Date:** 2026-12-29  
**License:** Apache-2.0 (`droidforge-core`, `droidforge-cli`)  
**Primary Target:** CachyOS / Arch Linux (`x86_64`), with cross-platform Rust portability (`Linux` / `Windows` / future `Android` via `Read + Seek` streams).

---

## 1. Approved Corrections & Decisions

1. **v0.1 Scope Lock (6 Commands Only):**
   - **Included:** `doctor`, `identify`, `extract`, `inspect`, `verify`, `scan`.
   - **Deferred to v0.2+:** `convert` (`AAB`→`APKS`/`APK`, WebView/TWA, XAPK merge), `--format html`, `--format sarif`, VirusTotal API v3, SQLite history diffing.
2. **Hard Format Rejections:**
   - `EXE`→`APK` and `PDF`/`JPG`/`PNG`/`MP4`→`APK` wrappers are **permanently rejected**.
   - `ZIP`, `7Z`, `APKS`, and `XAPK` extraction is strictly classified as **safe archive extraction**, never "APK conversion".
3. **License Boundary:**
   - `droidforge-core` and `droidforge-cli` are **Apache-2.0**.
   - Embedded crates: `clap`, `infer`, `zip`, `goblin`, `serde`, `serde_json`, `toml`, `tracing`, `directories`, `zeroize`, `sevenz-rust2` (Apache-2.0), `yara-x` (BSD-3-Clause).
   - GPL-2.0/3.0 (`ClamAV`, `Quark`, `MobSF`, `APKiD`) and non-free (`unrar`) tools are **never linked or bundled**; ClamAV and `7z`/`unrar` are invoked **strictly out-of-process** as optional adapters.
4. **YARA-X Rule Sourcing (v0.1):**
   - v0.1 ships a minimal, self-authored **Apache-2.0 baseline YARA-X ruleset** (packer/obfuscator indicators, suspicious DEX/shell patterns) + loads user/local rules from `--yara <DIR>` or `$XDG_DATA_HOME/droidforge/rules/`.

---

## 2. Workspace Architecture

```text
droidforge/
├── Cargo.toml                  # Workspace (Apache-2.0)
├── crates/
│   ├── droidforge-core/        # Pure Rust library (no stdout/stderr printing, Read+Seek I/O)
│   │   ├── identify/           # Magic bytes (infer) + container probing (APK/APKS/XAPK/AAB/PE/ELF)
│   │   ├── archive/            # Hardened streaming extract (ZIP, 7Z, APKS, XAPK) + BadPack detector
│   │   ├── android/            # AXML manifest parser, DEX header/string scanner, APK Sig v2/v3 parser
│   │   ├── scanner/            # Embedded yara-x + heuristic rules + Honest Verdict engine
│   │   ├── adapters/           # External subprocess wrappers (apksigner, clamdscan/clamscan, 7z/unrar)
│   │   └── report/             # Versioned JSON schema types
│   └── droidforge-cli/         # clap v4 CLI, XDG config, tracing, progress/exit codes
└── rules/                      # Baseline Apache-2.0 .yar rules
```

---

## 3. CLI Contract (v0.1)

### 3.1 Commands & Flags
```bash
droidforge doctor [--json]
droidforge identify <FILE> [--json]
droidforge extract <FILE> --out <DIR> [--max-bytes <N>] [--max-files <N>] [--dry-run] [--json]
droidforge inspect <FILE> [--json]
droidforge verify <FILE.apk> [--strict] [--json]
droidforge scan <PATH...> [--yara <RULES_DIR>] [--no-clamav] [--jobs <N>] [--fail-on <LEVEL>] [--json] [--out <FILE>]
```

### 3.2 Exit Codes
| Code | Meaning |
|---|---|
| `0` | Success / `NO_KNOWN_THREATS_FOUND` |
| `1` | CLI usage, I/O, or internal error |
| `2` | Security finding at or above `--fail-on` (`MALICIOUS_MATCH` or `SUSPICIOUS`) |
| `3` | Signature/integrity verification failure (`verify`) |
| `4` | Unsupported format or rejected/impossible conversion |
| `5` | `INCOMPLETE_ANALYSIS` (only when `--strict` is set) |

### 3.3 `--json` Output Envelope
- `stdout` receives **only** valid JSON when `--json` is passed; human logs/progress go to `stderr`.
- Envelope fields:
  - `schema_version`: `"0.1.0"`
  - `tool_version`: string
  - `timestamp_utc`: ISO-8601 string
  - `command`: string
  - `target`: `{ path, size_bytes, sha256, detected_format, mime }`
  - `verdict`: `"MALICIOUS_MATCH" | "SUSPICIOUS" | "POTENTIALLY_UNWANTED" | "NO_KNOWN_THREATS_FOUND" | "INCOMPLETE_ANALYSIS" | null`
  - `coverage`: `"FULL_STATIC" | "PARTIAL_PACKED" | "PARTIAL_MISSING_ENGINE" | "METADATA_ONLY"`
  - `findings`: array of `{ id, severity, category, title, evidence, remediation }`

---

## 4. Hard Security & Ingestion Invariants

1. **Zip Slip Prevention:** Reject absolute paths, `..` traversal, drive prefixes, and NUL/control characters; canonicalize output root and assert `target.starts_with(root)`.
2. **ZIP Bomb Prevention:** Streaming `Read::take()` with default caps (e.g., max total extracted size, max single file size, max entry count, and compression-ratio anomaly threshold).
3. **Symlink/Hardlink Rejection:** Never create symlinks or hardlinks from archive entries.
4. **BadPack Resilience:** Detect Local File Header vs. Central Directory Header mismatches, invalid compression flags, and unindexed trailing bytes; **emit `HIGH` finding** instead of crashing.
5. **No Shell Execution:** All external tools (`apksigner`, `clamdscan`, `clamscan`, `7z`, `unrar`) invoked via `std::process::Command::new` with explicit arguments and `--` path separation.
6. **Honest Verdicts:** Never emit `"CLEAN"`, `"SAFE"`, or `"100% Virus-Free"`. `NO_KNOWN_THREATS_FOUND` always carries a disclaimer that static analysis cannot guarantee absence of unknown or runtime-packed threats.

---

## 5. v0.1 Completion Gate

v0.1 is complete when:
- All 6 commands pass unit + integration tests on CachyOS Linux (`x86_64`).
- `extract` and `inspect` stream multi-GB `.apks` files (e.g., >4 GB) without OOM and reject Zip Slip, symlink, and ZIP bomb test fixtures.
- `inspect` and `verify` detect BadPack header anomalies and v1-only (Janus-exposed) signatures.
- `scan` runs embedded `yara-x` + optional `clamscan`/`clamdscan` and outputs schema-valid `--json`.
- `cargo clippy --all-targets -- -D warnings` and `cargo test` pass with zero warnings.
