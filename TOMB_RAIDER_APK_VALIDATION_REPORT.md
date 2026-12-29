# Tomb Raider Extracted APK Validation Report

**Date:** 2026-12-29  
**Source:** `/home/abhiboss/Projects/Apks/Tomb-Raider-v1.4RC6-full-apkvision.apks`  
**Extracted Set:** `/home/abhiboss/Projects/Apks/output/Tomb-Raider-APKS/`

---

## 1. Case Assessment (Part 7): Case B — Split APK Set Only

- **`has_universal_apk`:** `false`
- **`has_base_apk`:** `true` (`base.apk`)
- **Original `.aab` available:** `No`
- **`bundletool` installed:** `No` (`droidforge doctor` confirmed absent)
- **Decision:** Per Part 7 rules, **no fake universal APK was fabricated** and no manual split merging was attempted. The validated 13-APK split set is preserved in `/home/abhiboss/Projects/Apks/output/Tomb-Raider-APKS/`.

---

## 2. Extracted Split APK Inventory & Validation

All 13 extracted files were verified to exist, match expected uncompressed sizes, have valid ZIP/APK structures, decode `AndroidManifest.xml` cleanly with package `com.feralinteractive.tombraider_android`, and show **`structural_anomalies: []`**:

| # | Filename | Role | Size (Bytes) | SHA-256 (Prefix) | Manifest / DEX / ABI |
|---|---|---|---|---|---|
| 1 | `base.apk` | `BASE` | `93,384,696` | `1469b718cb5cef97...` | `ver=1.4RC6`, `dex=3` |
| 2 | `split_config.arm64_v8a.apk` | `CONFIG_SPLIT` | `63,173,385` | `e86c9b2bfd8b5f3d...` | `abi=arm64-v8a`, `dex=0` |
| 3 | `split_config.xxxhdpi.apk` | `CONFIG_SPLIT` | `57,994` | `d8f5aa1d18cbb21c...` | `dpi=xxxhdpi`, `dex=0` |
| 4 | `split_data_core.apk` | `FEATURE_SPLIT` | `1,573,437,856` | `c9adc1077c38115d...` | `dex=0` (asset split) |
| 5 | `split_data_support1.apk` | `FEATURE_SPLIT` | `1,561,940,452` | `5976f0a2b8de8ae1...` | `dex=0` |
| 6 | `split_data_support2.apk` | `FEATURE_SPLIT` | `1,566,417,380` | `7d886cc180d8aa71...` | `dex=0` |
| 7 | `split_data_support3.apk` | `FEATURE_SPLIT` | `1,404,285,412` | `19c441caa294d6bc...` | `dex=0` |
| 8 | `split_data_support4.apk` | `FEATURE_SPLIT` | `1,485,480,420` | `29ed7d06335eba25...` | `dex=0` |
| 9 | `split_data_support5.apk` | `FEATURE_SPLIT` | `1,506,574,820` | `0cefde24c85eae69...` | `dex=0` |
| 10 | `split_data_support6.apk` | `FEATURE_SPLIT` | `1,458,872,804` | `4804b0e51084ee9d...` | `dex=0` |
| 11 | `split_data_support7.apk` | `FEATURE_SPLIT` | `1,572,872,676` | `f0984d5d24803af7...` | `dex=0` |
| 12 | `split_gpdeku.apk` | `FEATURE_SPLIT` | `164,291` | `8ecba3dce5a3f423...` | `dex=3` |
| 13 | `split_gpdeku.config.arm64_v8a.apk` | `FEATURE_SPLIT` | `434,526` | `5efaad10af48dae2...` | `abi=arm64-v8a`, `dex=0` |

*(Full 64-char SHA-256 hashes for all 13 APKs are recorded in `/home/abhiboss/Projects/Apks/output/reports/tomb_raider_extracted_validation.json`.)*
