# 10 — Threat Model & Engineering Risk Register

**Research Date:** 2026-12-29

---

## 1. Threat Model: Processing Untrusted & Hostile Files

DroidForge is explicitly used to inspect **unknown, suspicious, and potentially malicious files**. Assume every input file is crafted by an adversary.

| Threat Vector | Attack Mechanism | Mitigation in DroidForge |
|---|---|---|
| **Zip Slip (Path Traversal)** | Archive entry named `../../../../etc/cron.d/pwn` or `..\Windows\...` (`VERIFIED`) | Reject absolute paths, `..` components, drive letters; canonicalize target path and assert `starts_with(out_dir)` before writing (`RECOMMENDED`). |
| **ZIP / Decompression Bomb** | 10 KB compressed entry expanding to 100 GB (`42.zip`-style) | Enforce per-file & total uncompressed byte caps, compression-ratio thresholds, and `Read::take()` streaming limits (`RECOMMENDED`). |
| **Symlink / Hardlink Escape** | Archive extracts a symlink pointing outside `out_dir`, followed by a write through it | Ignore/reject all symlink and hardlink entries during untrusted extraction (`RECOMMENDED`). |
| **BadPack Header Tampering** | Mismatched Local/Central ZIP headers or invalid compression flags to crash tools (`VERIFIED`, Unit 42 2024) | Implement tolerant forensic ZIP header inspection that **logs and scores anomalies** instead of panicking (`RECOMMENDED`). |
| **Parser DoS / Memory Exhaustion** | Crafted AXML/DEX/ELF with huge string-pool counts or recursive XML | Pure-Rust bounds-checked parsing, `checked_mul`/`checked_add`, max recursion & allocation caps (`RECOMMENDED`). |
| **Malicious Build Scripts** | Trojanized `build.gradle`, `gradlew`, or `Makefile` inside a `ZIP` | `identify`, `extract`, and `scan` **never execute** any build script (`RECOMMENDED`). |
| **Command Injection** | Filename like `foo; rm -rf ~;.apk` passed to external tools | Always use `Command::new(bin).arg(path)` (no shell), and pass `--` before file paths (`RECOMMENDED`). |
| **Credential / Keystore Leak** | Keystore passwords or VT API keys leaked in `--json` reports, logs, or process `ps` args | Pass secrets via env/stdin/files (never CLI args where avoidable), `zeroize` memory, and redact in logs/reports (`RECOMMENDED`). |
| **HTML Report XSS** | Malicious `<script>` inside `AndroidManifest.xml` `android:label` | Auto-escape all untrusted strings in HTML templates (`askama`/`tera`) (`RECOMMENDED`). |

---

## 2. Engineering & Product Risk Register

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| **Scope Creep ("Universal Converter")** | High | Critical (stalled project) | Lock v0.1 MVP to Inspect/Extract/Verify/Scan; reject PDF/JPG/MP4/EXE conversion. |
| **False Sense of Security** | Medium | High (reputational/user harm) | Honest verdict model; never output "100% safe"; surface `INCOMPLETE_ANALYSIS` on packed APKs. |
| **GPL Contamination** | Medium | High | Keep core Apache-2.0; invoke ClamAV/Quark/MobSF/unrar strictly out-of-process. |
| **External Tool Drift** | Medium | Medium | `doctor` checks versions & warns; adapter traits isolate CLI flag changes. |
| **Android Scoped Storage Friction** | High (Phase 7) | Medium | Design `droidforge-core` I/O traits around `Read + Seek` streams, not raw `PathBuf`s. |
