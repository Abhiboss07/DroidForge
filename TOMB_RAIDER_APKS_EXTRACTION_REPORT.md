# Tomb Raider 10.54 GB APKS Extraction & Performance Report

**Date:** 2026-12-29  
**Input Archive:** `/home/abhiboss/Projects/Apks/Tomb-Raider-v1.4RC6-full-apkvision.apks`  
**Output Directory:** `/home/abhiboss/Projects/Apks/output/Tomb-Raider-APKS/`

---

## 1. Source Archive Preservation & Baseline

| Metric | Value |
|---|---|
| **File Type** | Regular file (not a symlink) |
| **Exact Byte Size** | `10,543,344,690` bytes (~10.54 GB / 9.82 GiB) |
| **Pre-Test SHA-256** | `b49f0627edbad947cc80ec4706e6237f6d4608e96b20e22d56bf4c537982ef5a` |
| **Post-Test SHA-256** | `b49f0627edbad947cc80ec4706e6237f6d4608e96b20e22d56bf4c537982ef5a` (**UNCHANGED**) |
| **Disk Free Before** | `623,265,988,608` bytes (~623.27 GB on `/dev/nvme0n1p2`) |
| **Disk Free After** | `612,102,868,992` bytes (~612.10 GB) |

---

## 2. Measured Performance (Release Binary `./target/release/droidforge`)

| Stage | Command | Wall Time | Peak RSS | Result |
|---|---|---|---|---|
| **Baseline Hashing** | `sha256sum Tomb-Raider-...apks` | `7.571 s` | — | Exit `0` |
| **Identification (`--no-hash`)** | `droidforge identify ... --no-hash --json` | `0.0024 s` | — | `APKS`, 13 entries |
| **APKS Inspection** | `droidforge inspect ... --json` | `0.1989 s` | `65,736 KB` (64.2 MB max across stage) | `has_base=true`, `has_universal=false`, 13 APKs |
| **Preflight (`--dry-run`)** | `droidforge extract ... --max-bytes 20000000000 --max-file-bytes 10000000000 --dry-run --json` | `0.0013 s` | — | `est=12,287,096,712 B`, `fits_on_disk=true` |
| **Full Extraction** | `droidforge extract ... --max-bytes 20000000000 --max-file-bytes 10000000000 --json` | **`23.447 s`** | **`12,800 KB` (~12.5 MB)** | `13` files, `12,287,096,712` bytes, CPU `15.462s user / 7.535s sys` |
| **Post-Extract Validation (13 APKs)** | `sha256sum` + `droidforge inspect --json` | `7.738 s` (initial) | — | All 13 APKs validated after split-APK fix |

---

## 3. Conclusion
Extraction completed cleanly with bounded **12.5 MB peak RSS**, zero modifications to the source archive, and all 13 split APK files written atomically to `/home/abhiboss/Projects/Apks/output/Tomb-Raider-APKS/`.
