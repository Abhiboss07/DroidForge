# HatchZip Technical Comparison & DroidForge Adoption Analysis

**Research Date:** 2026-12-29  
**Reference Project:** `https://github.com/xevrion/hatchzip` (README, `docs/embedding.md`, releases)  
**License of HatchZip:** Dual-licensed `MIT OR Apache-2.0` (`VERIFIED`)  
**Originality Rule:** Independently design and implement only security-aligned concepts in DroidForge; do not copy HatchZip source code.

---

## 1. HatchZip Architecture & Feature Summary

HatchZip (`xevrion/hatchzip`) is a Rust-based CLI + desktop archive extractor engineered to solve the "2× disk space" problem when unpacking huge archives (`VERIFIED`):
- **In-Place Extraction:** For indexed formats (ZIP/ZIP64), extracts from the tail backward and truncates the source file; for linear streams, uses sparse-file hole punching (`FALLOC_FL_PUNCH_HOLE` on Linux) (`VERIFIED`).
- **Preflight Disk-Space Check (`check --json`):** Computes a `space_plan` (`fits_with_archive_kept` vs `fits_in_place`) with `reserved_bytes` safety margin before modifying anything (`VERIFIED`).
- **Crash-Safe Journaling (`journal.rs`):** Logs atomic batches and verifies checksums before reclaiming source space, enabling resume after crash/`Ctrl+C` (`VERIFIED`).
- **Format Coverage:** ZIP, ZIP64, 7Z, RAR4/5 (via UnRAR logic), TAR/tarballs, split archives (`VERIFIED`).

---

## 2. Comparison: HatchZip vs. DroidForge (`archive.rs`)

| Feature | HatchZip | DroidForge `archive.rs` (Phase 2) | Gap / Assessment |
|---|---|---|---|
| **In-place destructive extraction** | Yes (core feature) | **No** (read-only source) | **Do NOT adopt by default.** Destroying the only copy of an untrusted/evidence APK or 10.5 GB `.apks` is unacceptable for a security tool. Defer indefinitely unless explicitly opted-in after dedicated audit. |
| **Disk-space preflight** | Yes (`check --json`, `reserved_bytes`) | Missing | **ADOPT (High Priority).** Essential before extracting multi-GB `.apks` files. |
| **Enhanced `--dry-run` plan** | Yes (`space_plan`) | Basic counts only | **ADOPT (High Priority).** Show format, entry counts, estimated bytes, available disk space, safety margin, and warnings. |
| **Progress reporting** | Yes | Missing | **ADOPT (High Priority).** Emit human progress to `stderr` only; never corrupt `--json` on `stdout`. |
| **Atomic writes & recovery** | `journal.rs` + checksums | Direct `File::create` | **PARTIAL ADOPT.** Add atomic temp-file + rename now; defer full source-mutating resume journal. |
| **ZIP / ZIP64** | Yes | Yes (with EOCD/ZIP64 bounds) | DroidForge's EOCD pre-check is specifically hardened against adversarial headers. |
| **7Z** | Yes | Yes (`sevenz-rust2`, Apache-2.0) | Equivalent safe streaming; DroidForge rejects symlinks/reparse points. |
| **RAR** | Embedded UnRAR | Not yet (probed by `doctor`) | **Do NOT embed RARLAB UnRAR** (non-free, GPL-incompatible). Keep optional external `7z`/`unrar` CLI for v0.2+. |
| **Zip Slip / Bomb / Symlink guards** | Standard | **Primary security focus** | DroidForge enforces stricter path/symlink/ratio/byte-cap invariants. |

---

## 3. Recommended Implementation Order for DroidForge

1. **Immediate (This Milestone):**
   - Disk-space preflight (`statvfs` on Unix) with explicit `estimate_complete` / `reserved_bytes` safety margin.
   - Enhanced `--dry-run` extraction plan.
   - `stderr`-only progress reporting (suppressed in `--json` or `--quiet` mode).
   - Atomic temp-file write + rename per extracted entry.
2. **Deferred (v0.2+):**
   - Non-destructive extraction resume journal (skipping already-verified complete files in `--out` without ever mutating source).
   - Optional external `unrar`/`7z` adapter for `.rar`.
3. **Rejected / Deferred Indefinitely:**
   - Destructive in-place truncation/hole-punching of source archives.
