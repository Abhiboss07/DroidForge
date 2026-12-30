# DroidForge USB Game Installer — Failure Recovery & State Machine Report

**Scope:** `install_game` state machine (`crates/droidforge-core/src/installer.rs:463-975`)  
**Commit Audited:** `15c1e5f`

---

## 1. Failure Scenario Matrix

| Failure Scenario | Current Behavior (`installer.rs`) | Existing App / OBB Data Preserved? | Honest Reporting? | Defect? |
|---|---|---|---|---|
| **APK install fails** (`adb install -r` fails or `INSTALL_FAILED_USER_RESTRICTED`) | Returns early at Stage 6 (`apk_installed: false`, `obb_transferred: false`). Cleans `prep_root` unless `--keep-prepared`. | **Yes** — OBB transfer never starts; existing device OBB untouched. | **Yes** (`StageStatus::Failed`, HyperOS hint when applicable). | None |
| **Existing OBB dir present (without `--overwrite-obb`)** | Stage 7 (`check_existing_obb`) detects `.obb` via `adb shell ls`, blocks OBB transfer (`StageStatus::Blocked`), returns `overall_success: false`. | **Yes** — existing OBB files preserved. | **Yes** — explicitly notes APK was installed and existing OBB was preserved. | None |
| **Existing OBB dir present (with `--overwrite-obb`)** | Skips Stage 7 block and runs `adb push` directly to `obb.remote_path`. | Replaces target OBB file(s) as requested; does not uninstall app. | **Yes** | Note: if `adb push` fails mid-overwrite, target file on device is partial. |
| **OBB transfer fails halfway (`adb push` or staged `mv` fails)** | Breaks out of OBB loop (`all_obb_ok = false`), records `StageStatus::Failed` for `push_obb`, skips `overall_success`. | Does not uninstall APK or delete unrelated files. | **Partial defect (`GI-AUD-02`)**: if staged `mv` fails, `rmdir` fails and leaves `stage_file` orphaned in `/sdcard/Download/.droidforge_stage_<pid>/`. | **`GI-AUD-02`** |
| **Remote size or SHA-256 verification fails** | Records `size_matched: false` / `hash_matched: Some(false)` and `remote_integrity_verified: false`. | N/A | **Defect (`GI-AUD-01`)**: `overall_success` only checks `all_obb_ok && pkg_installed`, so a corrupted transfer still reports `overall_success: true`! | **`GI-AUD-01`** |
| **Device disconnects mid-transfer** | `adb` returns non-zero / timeout; treated as failed stage (`push_obb` or `install_apk`). Host `prep_root` cleaned unless `--keep-prepared`. | Existing app not uninstalled. | **Yes** — resumable ADB transfer is **not** implemented or claimed. | None |
| **Host or device runs out of storage** | Host `statvfs` check in `prepare_apk_obb` (`installer.rs:341-351`) and device `df -B1 /sdcard` check (`installer.rs:601-612`) fail **before** extraction or `adb install`. | **Yes** | **Yes** | None |
| **Process interrupted during host cleanup** | Only `work_dir/droidforge_prep_<pid>` is ever created/deleted; original APK and OBB ZIP are read-only inputs. | **Yes** | **Yes** | None |

---

## 2. Recommendations (Awaiting Approval)

1. Fix `GI-AUD-01` (`overall_success` must require `all_integrity_ok` when `!options.skip_remote_hash`).
2. Fix `GI-AUD-02` (clean `stage_dir` with `rm -rf` via `run_command_with_timeout` on both success and failure of staged `mv`).
3. Fix `GI-AUD-03`, `GI-AUD-04`, `GI-AUD-05`, `GI-AUD-06` as detailed in `GAME_INSTALLER_INDEPENDENT_AUDIT.md`.
