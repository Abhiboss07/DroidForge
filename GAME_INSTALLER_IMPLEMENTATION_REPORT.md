# DroidForge — USB Game Installer Implementation Report

**Branch:** `feat/usb-game-installer` (branched from `main` `954d1ca`)  
**Pre-Implementation Backup:** `backups/pre_game_installer_2026-12-30_1913.tar.gz`  
**Backup SHA-256:** `576651f61a6dc244e46645db55c38c49b47214ad2071249360a59b4a6463dd26`  
**Scope:** Phases 1–8 of the USB Android Game Installer (`APK + OBB ZIP`)

---

## 1. Delivered Commands

| Command | Purpose | Machine-Readable Output |
|---|---|---|
| `droidforge device list` | Enumerate connected ADB devices and states (`DEVICE`, `UNAUTHORIZED`, `OFFLINE`) | `--json` (`command: "device-list"`) |
| `droidforge device inspect [--device SERIAL]` | Query manufacturer, model, Android release/SDK, ABIs, HyperOS detection, `/sdcard` free space | `--json` (`command: "device-inspect"`) |
| `droidforge install inspect --apk GAME.apk --obb GAME.obb.zip` | Inspect APK + OBB ZIP, verify APK signature if `apksigner` present, run mandatory YARA-X (+ optional ClamAV) scan, validate package/version/OBB match | `--json` (`command: "install-inspect"`) |
| `droidforge install prepare --apk GAME.apk --obb GAME.obb.zip --out DIR` | Host disk preflight, safe streaming OBB extraction to `droidforge_prep_<pid>`, SHA-256 computation, `install-manifest.json` generation | `--json` (`command: "install-prepare"`) |
| `droidforge install game --apk GAME.apk --obb GAME.obb.zip [FLAGS]` | Full staged USB installation: device check, mandatory security gate, compatibility & storage preflight, OBB prep, `adb install -r`, OBB push + Android 11–16 fallback, remote size/SHA-256 verification, `pm path` check, 5-point owner guidance | `--json` (`command: "install-game"`) |

---

## 2. Key Engineering & Policy Decisions Implemented

1. **Host Temporary Storage:**
   - Configurable `--work-dir` (defaults to system temp directory).
   - `--keep-prepared` retains `droidforge_prep_<pid>` after installation; otherwise DroidForge cleans only its own `droidforge_prep_<pid>` directory.
   - Host `statvfs` storage preflight before OBB extraction (`total_obb_uncompressed_bytes + host_margin_bytes`).
   - Original APK and OBB ZIP inputs are never modified or deleted.
2. **Remote Verification:**
   - Remote `sha256sum` timeout defaults to `600_000 ms` (10 minutes) and is configurable via `--remote-hash-timeout-ms`.
   - `--skip-remote-hash` is explicit and sets `remote_integrity_verified = false` with an honest limitation entry.
3. **Unconditional Malware Policy:**
   - `Verdict::MaliciousMatch` is a hard block across `install game`—even when `--yes` is passed.
   - No `--force-malicious` or bypass flag exists.
   - The full `PreInstallSecuritySummary` is preserved in the report when blocked.
4. **v0.1 Preservation:**
   - All 6 v0.1 commands (`doctor`, `identify`, `extract`, `inspect`, `verify`, `scan`) and all 33 existing v0.1 tests remain intact and passing.
   - Only minimal `pub(crate)` visibility exports were added to `archive.rs` and `scanner.rs`.

---

## 3. Large-Game Streaming & Storage Support (~45 GB Targets)

- **YARA-X OBB Scanning:** Streams ZIP entries in `8 MiB` chunks (`YARA_CHUNK_BYTES`) with `4 KiB` overlap (`YARA_CHUNK_OVERLAP`) so multi-gigabyte OBB payloads never load entirely into RAM.
- **OBB Extraction & Hashing:** `stream_extract_and_hash_obb` uses a `64 KiB` copy buffer to stream directly to disk while computing SHA-256 in a single pass.
- **Default OBB Limit:** `DEFAULT_OBB_MAX_TOTAL_BYTES` is `64 GiB` (`68_719_476_736` bytes) to accommodate ~45 GB games.

---

## 4. Verification Summary (Latest Run)

| Check | Command | Result |
|---|---|---|
| Formatting | `cargo fmt --all -- --check` | **PASS** (exit 0) |
| Workspace Tests | `cargo test --workspace` | **PASS** (39 passed, 0 failed: 1 unit + 6 `game_installer_tests` + 32 v0.1 tests) |
| Linter | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** (0 warnings) |
| Release Build | `cargo build --release` | **PASS** |
| Secrets Scan | `gitleaks git` | **PASS** (10 commits scanned, 0 leaks) |
| CLI Smoke | `./target/release/droidforge device list --json` | **PASS** (valid JSON envelope, `data: []`) |
