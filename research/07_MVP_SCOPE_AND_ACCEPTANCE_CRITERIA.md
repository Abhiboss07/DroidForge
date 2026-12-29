# 07 — MVP Scope, CLI Design & Acceptance Criteria

**Research Date:** 2026-12-29  
**Goal:** Independently critique the proposed 8-command MVP, define a realistic v0.1 MVP, and specify measurable acceptance criteria + clean CLI conventions.

---

## 1. Independent Critique of the Proposed 8-Feature MVP

The prompt proposed 8 MVP features:
1. `doctor`
2. `identify`
3. `extract`
4. `inspect`
5. `scan`
6. `verify`
7. `convert`
8. `report`

**Assessment:** **Slightly too ambitious for v0.1** because of #7 (`convert`) and #8 (`report` HTML).
- `convert` drags in `bundletool`, `aapt2`, `d8`, `apksigner`, keystore management, WebView/TWA scaffolding, and Android project detection — multiplying external failure modes before the core parser/scanner is battle-tested.
- Full `HTML` templating + `JSON` is fine, but **JSON + terminal summary** is sufficient for v0.1, with rich HTML reports landing in v0.2.

### Recommended v0.1 MVP ("Inspect, Extract, Verify, Scan")
1. `doctor` — detect OS, `java`, `bundletool`, `apksigner`, `clamdscan`/`clamscan`, `7z`/`unrar`, and YARA-X rule paths.
2. `identify` — magic-byte + structural classification (distinguishing `APK`, `APKS`, `XAPK`, `AAB`, `ZIP`, `7Z`, `RAR`, `JAR`, `PE/EXE`, `ELF`, `PDF`, etc.) + conversion feasibility note.
3. `extract` — safe streaming extraction of `ZIP`, `7Z`, `APKS`, `XAPK` with Zip Slip, ZIP bomb, symlink, and BadPack defenses.
4. `inspect` — native Rust APK/APKS/XAPK metadata, `AndroidManifest.xml` permissions, components, `debuggable`/`cleartext` flags, and BadPack header audit.
5. `verify` — APK Signature Scheme v1/v2/v3/v4 presence & integrity check (native Rust block check + `apksigner verify` when available, flagging v1-only Janus risk).
6. `scan` — local `yara-x` + optional `clamdscan`/`clamscan` + heuristic indicators → **honest verdict** (`MALICIOUS_MATCH`, `SUSPICIOUS`, `POTENTIALLY_UNWANTED`, `NO_KNOWN_THREATS_FOUND`, `INCOMPLETE_ANALYSIS`), outputting **Terminal** or **JSON**.

*(Defer `convert` (AAB→APKS/APK, WebView/TWA) and `--format html` to **v0.2**.)*

---

## 2. Measurable Acceptance Criteria for MVP

| Command | Acceptance Criteria |
|---|---|
| `doctor` | Exits `0` if core runs; reports version/path/status of all optional external tools in human and `--json` modes; never crashes if optional tools are missing. |
| `identify` | Accurately identifies spoofed extensions (e.g., an `.exe` renamed to `.apk` or a `.zip` containing `AndroidManifest.xml`) using magic bytes + container probing; outputs structured feasibility verdict. |
| `extract` | Extracts valid `ZIP`, `7Z`, `APKS`, `XAPK` streamingly (handles >4 GB archives without OOM); **rejects** Zip Slip (`../`), symlinks, and ratio/size bombs with non-zero exit code and zero files written outside target dir. |
| `inspect` | Extracts package name, versionCode/Name, `minSdk`/`targetSdk`, permissions, exported components, and flags BadPack header mismatches on test fixtures without panicking. |
| `verify` | Detects unsigned APKs, tampered ZIP entries, and v1-only (Janus-vulnerable) signatures; delegates to `apksigner verify` when present and clearly marks when full cryptographic chain check was skipped/unavailable. |
| `scan` | Runs embedded `yara-x` rules + optional `clamscan`/`clamdscan`; never outputs "100% safe"; produces valid schema-checked `--json` output with findings, severity, coverage status, and verdict. |

---

## 3. Recommended CLI Design

### Command Structure
```bash
droidforge doctor [--json]
droidforge identify <FILE> [--json]
droidforge extract <FILE> --out <DIR> [--max-size <BYTES>] [--dry-run]
droidforge inspect <FILE> [--json]
droidforge verify <FILE.apk> [--strict] [--json]
droidforge scan <PATH...> [--yara <RULES_DIR>] [--no-clamav] [--vt-hash] [--json] [--out <REPORT.json>]
# v0.2+:
droidforge convert <INPUT> --to <apk|apks> --out <OUT> [--ks <KEYSTORE>]
droidforge report <FILE> --format <json|html|sarif> --out <PATH>
```
*(Consolidate `analyze --deep` into `scan --deep` rather than having two overlapping analysis commands.)*

### Conventions
- **Exit Codes:**
  - `0`: Success / `NO_KNOWN_THREATS_FOUND`
  - `1`: Runtime / I/O / usage error
  - `2`: Security finding (`MALICIOUS_MATCH` or `SUSPICIOUS` above `--fail-on` threshold)
  - `3`: Verification failure (`verify` failed or tampered)
  - `4`: Unsupported or impossible conversion/format
  - `5`: `INCOMPLETE_ANALYSIS` (when `--strict` is set)
- **JSON Output:** `--json` emits a single versioned envelope (`schema_version`, `tool_version`, `timestamp`, `target`, `verdict`, `coverage`, `findings[]`) to `stdout`; human logs/progress go to `stderr` so `droidforge scan app.apk --json | jq .` always works cleanly.
- **Configuration:** TOML at `$XDG_CONFIG_HOME/droidforge/config.toml` (Linux) / `%APPDATA%\droidforge\config.toml` (Windows), overridable via `DROIDFORGE_*` env vars and CLI flags.
- **Batch & CI/CD:** Accept multiple paths / globs / `--stdin` list of files, `--jobs <N>` for parallel scanning, and `--no-color` / `NO_COLOR` env support.
