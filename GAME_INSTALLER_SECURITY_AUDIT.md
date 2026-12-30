# DroidForge — USB Game Installer Security Audit

**Audit Scope:** `crates/droidforge-core/src/device.rs`, `crates/droidforge-core/src/installer.rs`, `crates/droidforge-cli/src/main.rs`, `crates/droidforge-core/tests/game_installer_tests.rs`  
**Audit Type:** Source review + adversarial synthetic & mock-ADB test verification

---

## 1. Security Controls Verified

| Area | Control Implemented | Verification Evidence |
|---|---|---|
| **ADB Command Injection** | All `adb` calls use `std::process::Command::new(&adb)` with discrete `.args([...])`; `validate_adb_serial` rejects whitespace, control chars, and shell metacharacters. | `device.rs` (`validate_adb_serial`), `game_installer_tests.rs` |
| **Zip Slip & Symlink Protection** | `sanitize_entry_path`, `ensure_safe_dir`, `reject_if_existing_symlink`, `entry.is_symlink()`, `is_unix_symlink_mode`, and duplicate/case-colliding path rejection. | `installer.rs`, `game_installer_tests.rs` (`inspect_and_prepare_apk_obb_valid_mismatch_and_security_guards`, `inspect_obb_encrypted_entry_symlink_and_malformed_zip`) |
| **ZIP Bombs & EOCD Bounds** | `inspect_zip_eocd_limits` checked before opening `ZipArchive`; per-entry compression ratio guard (`declared / compressed > max_compression_ratio`); cumulative byte cap (`max_obb_total_bytes`). | `installer.rs`, `phase2_tests.rs`, `phase5_tests.rs` |
| **Encrypted OBB Entries** | Encrypted entries in `inspect_apk_obb` increment `encrypted_entries` & `files_skipped`, mark `Verdict::IncompleteAnalysis`, and are refused during `prepare_apk_obb`. | `installer.rs`, `game_installer_tests.rs` |
| **Unconditional Malware Block** | `Verdict::MaliciousMatch` unconditionally blocks `install_game` even when `confirmed=true` (`--yes`); no bypass flag exists. | `installer.rs`, `game_installer_tests.rs` (`install_game_unconditional_hard_block_on_malicious_match`) |
| **Existing Device OBB Protection** | `remote_dir_has_obb_files` blocks transfer unless `--overwrite-obb` is explicitly passed; APK install failure returns early without modifying OBB data. | `installer.rs`, `game_installer_tests.rs` (`install_game_failure_modes_storage_existing_obb_perm_hyperos_and_skip_hash`) |
| **Work Dir Cleanup Isolation** | `work_dir` symlink check; DroidForge creates and cleans only `work_dir/droidforge_prep_<pid>`. | `installer.rs` |

---

## 2. VERIFIED / NOT VERIFIED / NOT APPLICABLE

| Item | Status | Notes |
|---|---|---|
| Host YARA-X scanning on APK + chunked OBB ZIP | **VERIFIED** | Tested with clean, heuristic, and EICAR test-pattern fixtures |
| Multi-device selection, unauthorized/offline handling | **VERIFIED (Mock ADB)** | Tested via mock ADB scripts |
| Storage preflight (host `statvfs` & device `df`) | **VERIFIED (Host real / Device mock)** | Tested insufficient device space & host margin |
| Existing OBB guard, permission-denied fallback, HyperOS hint, `--skip-remote-hash` | **VERIFIED (Mock ADB)** | Tested via mock ADB scripts |
| Real USB installation on **Nothing Phone 3** | **NOT VERIFIED** | Device not connected during implementation |
| Real USB installation on **Xiaomi `2412DPC0AI`** | **NOT VERIFIED** | Device not connected during implementation |
| Real `apksigner` / `clamscan` binary execution | **NOT VERIFIED** | Neither binary is installed on the host |
| Arbitrary EXE/PDF/MP4-to-APK conversion | **NOT APPLICABLE** | Out of scope and explicitly prohibited |

---

## 3. Honest Limitations

1. Static YARA-X and heuristic scanning **never guarantees** an APK or OBB is 100% virus-free.
2. When `apksigner` or `clamscan` is absent, signature verification and ClamAV checks report honest incomplete/unavailable status rather than fabricating pass results.
3. Real-device ADB behavior (especially Android 16 scoped storage `/sdcard/Android/obb/` permissions and Xiaomi HyperOS USB install prompts) requires live connection testing on the target phones.
