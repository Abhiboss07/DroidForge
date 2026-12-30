# DroidForge USB Game Installer — YARA-X Boundary Test Report

**Binary Tested:** `/home/abhiboss/Projects/Apks/target/release/droidforge` (built from commit `15c1e5f`)  
**Command Used:** `droidforge install inspect --apk test.apk --obb <case>.obb.zip --no-clamav --json`  
**Chunk Size:** `YARA_CHUNK_BYTES = 8 MiB` (`8_388_608` bytes) (`crates/droidforge-core/src/installer.rs:31`)  
**Overlap Size:** `YARA_CHUNK_OVERLAP = 4 KiB` (`4_096` bytes) (`crates/droidforge-core/src/installer.rs:32`)

---

## 1. Boundary Test Results (Synthetic Benign EICAR Fixtures)

| Test Case | Payload Size | EICAR Offset (68 B) | Exit Code | Verdict | Findings Count | `bytes_scanned` |
|---|---|---|---|---|---:|---:|
| `1_inside_chunk1` | `8 MiB + 1024 B` | `1024` | `2` | `MALICIOUS_MATCH` | `1` | `8389632` |
| `2_across_8mib_boundary` | `8 MiB + 4096 B` | `8 MiB - 28` | `2` | `MALICIOUS_MATCH` | `1` | `8392704` |
| `3a_inside_overlap_4k` | `8 MiB + 4096 B` | `8 MiB - 2048` | `2` | `MALICIOUS_MATCH` | **`2` (duplicate)** | `8392704` |
| `3b_across_overlap_start` | `8 MiB + 4096 B` | `8 MiB - 4096 - 10` | `2` | `MALICIOUS_MATCH` | `1` | `8392704` |
| `4a_start_of_file` | `1024 B` | `0` | `2` | `MALICIOUS_MATCH` | `1` | `1024` |
| `4b_end_of_file` | `1024 B` | `956` (`1024 - 68`) | `2` | `MALICIOUS_MATCH` | `1` | `1024` |
| `5_final_partial_chunk_with_nulls` | `8 MiB + 500 B` | `8 MiB + 400` | `2` | `MALICIOUS_MATCH` | `1` | `8389108` |

---

## 2. Technical Analysis of Chunked Scanning

1. **Null-byte handling:** Surrounded EICAR with `0x00` padding across all 7 cases; `yara-x` matched accurately without truncation.
2. **Final partial chunk:** Case `5_final_partial_chunk_with_nulls` (`500` bytes past `8 MiB`) was scanned and matched.
3. **Overlap duplicate (`3a_inside_overlap_4k`):** Because `overlap` (`4 KiB`) is prepended to the next `8 MiB` read, any signature residing entirely inside `[chunk_end - 4096, chunk_end)` is reported twice (`findings=2`).
4. **Short-read edge case (`GI-AUD-03`):** `installer.rs:1168-1170` sets `overlap` from `&chunk_buf[n - keep..n]`; if `ZipFile::read` returns a short read `n < 4096`, `overlap` shrinks to `n` instead of retaining `4096` bytes from `window`.
5. **Streaming state limitation:** `yara-x` `Scanner::scan(&window)` does not maintain cross-chunk state; patterns `> 4 KiB`, `filesize` conditions, or multi-pattern rules spanning `> 8 MiB` cannot match across independent chunk calls.
6. **Nested archives:** `inspect_and_scan_obb_zip` scans raw entry bytes without recursing into nested `.zip`/`.7z` archives inside an OBB ZIP.
