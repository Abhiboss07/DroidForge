# DroidForge — USB Game Installer (APK + OBB) Architecture & Implementation Plan (Revised)

**Date:** 2026-12-30  
**Branch:** `feat/usb-game-installer` (branched cleanly from `main` `954d1ca`)  
**Pre-Work Backup:** `/home/abhiboss/Projects/Apks/backups/pre_game_installer_2026-12-30_1913.tar.gz` (`576651f61a6dc244e46645db55c38c49b47214ad2071249360a59b4a6463dd26`)  
**Status:** Phase 0 Architecture Revised — Awaiting Implementation Approval

---

## 1. Device Support Strategy (Generic, Dynamic Detection)

DroidForge must **never** hardcode device models, Android versions, or ABIs. All device properties are queried dynamically via `adb`:

- **Primary Test Target:** **Nothing Phone 3** (`NOT VERIFIED` until connected after user's game download completes). Android version, SDK level, `ro.product.cpu.abilist`, and `/sdcard` available space will be detected dynamically via `adb shell getprop` and `adb shell df -B1 /sdcard`.
- **Secondary Compatibility Target:** **Xiaomi `2412DPC0AI`** (Android 16 / API 36, `arm64-v8a`, `NOT VERIFIED`). HyperOS-specific USB installation blocks (`INSTALL_FAILED_USER_RESTRICTED`) are handled as generic manufacturer/OS diagnostics (detecting `ro.product.manufacturer == Xiaomi` / `ro.miui.ui.version.name` to surface actionable HyperOS Developer Options guidance on failure).
- **Multi-Device Rule:** `droidforge device list` enumerates all states (`device`, `unauthorized`, `offline`, missing). If `> 1` device is connected, `--device <SERIAL>` is mandatory; DroidForge never guesses.

---

## 2. Android 11–16 Storage Permission Handling

- OBB destination: `/sdcard/Android/obb/<package_name>/` (`main.<versionCode>.<packageName>.obb`, `patch.<versionCode>.<packageName>.obb`).
- **Android 11–16 Scoped Storage / FUSE:** Direct `adb push` to `/sdcard/Android/obb/<pkg>/` frequently fails with `Permission denied` for `shell` UID 2000.
- **Non-Root Transfer Strategy:**
  1. Attempt `adb shell mkdir -p /sdcard/Android/obb/<pkg>`.
  2. Push to `/sdcard/Android/obb/<pkg>/` if directly writable; otherwise push to a neutral staging path (`/sdcard/Download/.droidforge_stage_<pid>/`) and run `adb shell mv` into `/sdcard/Android/obb/<pkg>/`.
  3. **No root, no exploits, no security bypasses.** If the OS still denies write access, fail honestly, clean up staging files, and report manual remediation.
- **No Fake Resume:** `adb push` lacks reliable mid-file byte-offset resume; interrupted transfers clean up partial staging files and require a clean retry.

---

## 3. Mandatory Pre-Install Security Scanning (APK + OBB)

Before any installation step touches the phone, **both** the APK and the OBB ZIP are scanned by reusing `droidforge-core` v0.1 modules (`identify`, `inspect`, `verify`, `scanner` with embedded `yara-x 1.25.0` + optional ClamAV):

### 3.1 APK Scanning & Verification
- Decode `AndroidManifest.xml` (AXML), verify standalone APK (explicitly reject APKS/XAPK/split-requiring APKs in this APK+OBB workflow), extract `package_name`, `version_code`, `min_sdk`, `target_sdk`, and ABIs.
- Scan DEX, native `.so` libraries, and manifest heuristics via `scanner::scan_target`.
- Run `verify::verify_single_apk` (`apksigner` when available, else honest `INCOMPLETE_ANALYSIS` / `UNSIGNED`).

### 3.2 OBB ZIP Scanning (45 GB Safe Design)
- Inspect ZIP central directory via `inspect_zip_eocd_limits` + path sanitization: detect Zip Slip (`..`, `/`, `\`), symlinks, duplicate/case-colliding paths, ZIP bombs, nested archives (bounded depth), and **encrypted entries** (`entry.encrypted()` → flagged as `INCOMPLETE_ANALYSIS`).
- **45 GB Streaming Scan:** Never load multi-GB `.obb` payloads into `Vec<u8>` in RAM. During `prepare`/streaming scan, read entries in bounded chunks (or scan prepared `.obb` files via `yara_x::Scanner::scan_file`, which uses bounded memory-mapped I/O) and track `files_scanned` vs `files_skipped`.
- **No Silent Skips:** Any skipped, encrypted, oversized, or timed-out entry **must** set `INCOMPLETE_ANALYSIS` and display the exact reason.

### 3.3 Verdict Gating & Pre-Install Security Report
Verdicts: `NO_KNOWN_THREATS_FOUND`, `SUSPICIOUS`, `MALICIOUS_MATCH`, `INCOMPLETE_ANALYSIS` (never claims "100% virus-free").
- `MALICIOUS_MATCH` → **Blocks installation by default.**
- `SUSPICIOUS` / `INCOMPLETE_ANALYSIS` → Displays exact findings, `files_scanned`, `files_skipped`, `ClamAV` status (`not_installed` if absent), and requires an explicit informed decision.
- **Pre-Install Summary:** Displays APK/OBB filenames, `package_name`, `version`, sizes, SHA-256 hashes, APK signature status, YARA-X & ClamAV results, skipped files/timeouts, device compatibility, and host + device storage preflight before requesting explicit user confirmation (`--yes` for non-interactive automation, still blocked on `MALICIOUS_MATCH`).

---

## 4. Workspace & CLI Design (`feat/usb-game-installer`)

```text
crates/droidforge-core/src/
├── device.rs       # ADB enumeration, getprop inspection, /sdcard df -B1 preflight
└── installer.rs    # APK+OBB inspection, pre-install security gate, streaming prepare, ADB install + OBB push + remote verify
```

Commands:
- `droidforge device list [--json]`
- `droidforge device inspect [--device <SERIAL>] [--json]`
- `droidforge install inspect --apk <GAME.apk> --obb <GAME.obb.zip> [--json]`
- `droidforge install prepare --apk <GAME.apk> --obb <GAME.obb.zip> --out <DIR> [--json]`
- `droidforge install game --apk <GAME.apk> --obb <GAME.obb.zip> [--device <SERIAL>] [--yes] [--overwrite-obb] [--work-dir <DIR>] [--json]`

---

## 5. Post-Install Report & Phone-Owner Guidance

After installation, output a structured report covering:
1. APK install status (`adb install` + `pm path <pkg>` verification).
2. OBB transfer status & remote integrity (`adb shell ls -l` / `stat` size + `adb shell sha256sum` comparison).
3. Remaining limitations (e.g., if `apksigner` or `ClamAV` was absent, or if `sha256sum` on a 45 GB remote file timed out).
4. **Clear Owner Instructions:**
   - Where to find the installed game in the Android app drawer.
   - Which Android permissions to review in Settings → Apps (e.g., Storage/Media, Network).
   - Whether internet access or game account sign-in may be required on first launch.
   - What to do if the game reports missing data (verify `/sdcard/Android/obb/<pkg>/` filename matches `main.<versionCode>.<pkg>.obb`).
   - How to uninstall safely (`adb uninstall <pkg>` or Settings → Apps → Uninstall, which removes app + OBB).
   - *Never* advise disabling Play Protect or bypassing DRM/licensing.

---

## 6. Unresolved Technical Questions for Review
1. **45 GB OBB Host Disk Space:** Preparing an extracted `.obb` to a temporary directory before `adb push` requires ~45 GB of temporary host disk space (if the OBB is inside a ZIP). Should `install game` support streaming directly or require `--work-dir` on a partition with sufficient `statvfs` space (and clean it up immediately after `adb push`)?
2. **Remote `sha256sum` on 45 GB File:** Computing `sha256sum` over 45 GB on a phone's UFS storage via `adb shell sha256sum` can take 60–120+ seconds. Should `install game` use a dedicated generous verification timeout (e.g., 5–10 minutes) with an optional `--skip-remote-hash` (size-only) flag that honestly marks hash verification as skipped?
3. **HyperOS / Manufacturer Guidance:** Confirm whether you want `MALICIOUS_MATCH` to be a hard block (requiring a separate `--allow-malicious-override` or never overridable in `install game`).
