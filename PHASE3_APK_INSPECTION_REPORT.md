# Phase 3 — Android Package Inspection (`inspect`) Report

**Date:** 2026-12-29  
**Scope:** `droidforge inspect <FILE> [--json]` (APK, APKS, XAPK, AAB) — **No signature verification (`verify`) or malware scanning (`scan`) implemented.**

---

## 1. Implemented Capabilities

1. **Pure-Rust AXML Binary Manifest Parser ([axml.rs](file:///home/abhiboss/Projects/Apks/crates/droidforge-core/src/axml.rs)):**
   - Parses `RES_XML_TYPE`, `RES_STRING_POOL_TYPE` (UTF-8 and UTF-16LE), and `RES_XML_START_ELEMENT_TYPE` with bounds-checked reads and a 100,000-string pool cap.
   - Extracts `package_name`, `version_name`, `version_code`, `min_sdk`, `target_sdk`, `application_label`, `debuggable`, `uses_cleartext_traffic`, `permissions`, `activities`, `services`, `receivers`, and `providers`.
   - Reports decode failures explicitly in `manifest_error` and `structural_anomalies` without inventing metadata.
2. **APK Inspection ([inspect.rs](file:///home/abhiboss/Projects/Apks/crates/droidforge-core/src/inspect.rs)):**
   - Enumerates `classes*.dex` files and parses 112-byte DEX headers (`version`, `declared_file_size`, `string_ids_count`, `type_ids_count`, `method_ids_count`).
   - Extracts `lib/<abi>/*.so` native libraries and CPU architectures.
   - Detects `BADPACK_STORE_SIZE_MISMATCH`, `INVALID_DEX_HEADER`, `MANIFEST_DEBUGGABLE_TRUE`, `MANIFEST_CLEARTEXT_TRAFFIC_ENABLED`, and `MISSING_ANDROID_MANIFEST`.
   - Split-APK fix applied: `identify.rs` recognizes split APKs containing `AndroidManifest.xml` + (`lib/`, `assets/`, or `res/`) even when `classes.dex` and `resources.arsc` are absent.
3. **APKS / XAPK / AAB Inspection:**
   - **APKS:** Distinguishes container metadata (`toc_pb_present`, `has_base_apk`, `has_universal_apk`, total sizes) from individual APK entries (`Base`, `ConfigSplit` with ABI/DPI/language targeting, `FeatureSplit`, `Universal`). Nested APKs ≤ 64 MiB are inspected in-memory; larger splits are flagged with a size-cap note to keep RAM bounded.
   - **XAPK:** Parses `manifest.json` (up to 4 MiB) and lists `.apk` and `.obb` entries.
   - **AAB:** Detects `BundleConfig.pb`, `base/manifest/AndroidManifest.xml`, and module directories, explicitly documenting that protobuf manifest decoding and APK generation require `bundletool`.

## 2. Test Results
- `cargo test -p droidforge-core --test phase3_tests`: **3 passed, 0 failed** (`axml_parser_decodes_synthetic_manifest`, `inspect_apk_dex_abi_and_apks_splits`, `inspect_rejects_non_android_binary`).
- Real-world verification: Successfully inspected all 13 APKs inside `Tomb-Raider-v1.4RC6-full-apkvision.apks`.
