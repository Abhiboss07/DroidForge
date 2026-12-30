# DroidForge — USB Game Installer Device Compatibility Report

**Architecture Principle:** Generic, dynamic Android device detection via `adb shell getprop` and `adb shell df`. Zero hardcoded device profiles.

---

## 1. Host Tooling Observed

| Tool | Path / Version | Status |
|---|---|---|
| `adb` | `/usr/bin/adb` (`Android Debug Bridge version 1.0.41`, `37.0.1-android-tools`) | **PRESENT** (0 devices attached during test run) |
| `apksigner` | Not found on `PATH` | **ABSENT** (falls back to structural signature-scheme inspection + `INCOMPLETE_ANALYSIS` / `Unsigned`) |
| `clamscan` / `clamdscan` | Not found on `PATH` | **ABSENT** (reported honestly as unavailable) |

---

## 2. Target Device Compatibility Matrix

| Target Device | Role | Android / SDK | Real-Device Test Status | Notes |
|---|---|---|---|---|
| **Nothing Phone 3** | Primary test target | Detected dynamically at runtime | **NOT VERIFIED** (not connected yet) | Will test once game download completes and phone is connected over USB ADB |
| **Xiaomi `2412DPC0AI`** | Secondary compatibility target | Android 16 / API 36 (ARM64) | **NOT VERIFIED** (not connected) | HyperOS `ro.miui.ui.version.name` detection + `INSTALL_FAILED_USER_RESTRICTED` guidance implemented and mock-tested |

---

## 3. Android 11–16 Scoped Storage & HyperOS Handling

1. **Direct Push & Fallback:** `install_game` attempts `adb shell mkdir -p /sdcard/Android/obb/<pkg>` and `adb push` first. If direct access to `/sdcard/Android/obb/` is denied by scoped-storage restrictions, DroidForge stages into `/sdcard/Download/.droidforge_stage_<pid>` and attempts `mv` into `/sdcard/Android/obb/<pkg>/`.
2. **Honest Failure:** If both direct creation and staged `mv` fail due to permissions, DroidForge cleans the staging directory and reports the failure honestly without claiming a complete installation or suggesting Play Protect / DRM bypasses.
3. **Xiaomi HyperOS:** When `ro.product.manufacturer` is `Xiaomi` / `Redmi` / `POCO` or `ro.miui.ui.version.name` is set, `device inspect` flags `is_xiaomi_hyperos: true` and `install game` surfaces actionable HyperOS Developer Options hints if `INSTALL_FAILED_USER_RESTRICTED` occurs.
