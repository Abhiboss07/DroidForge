# 04 — Technology Stack Evaluation

**Research Date:** 2026-12-29  
**Candidates:** Rust, Go, Python, Kotlin  
**Goal:** Select a stack based on technical merit for a security-critical, cross-platform CLI + reusable core targeting Linux, Windows, and future Android.

---

## 1. Language Comparison

| Criterion | **Rust** | **Go** | **Python** | **Kotlin (JVM / KMP)** |
|---|---|---|---|---|
| **CLI UX & Distribution** | Single static/native binary; fast startup (`clap`) | Single static binary; very fast compile (`cobra`) | Slow startup; requires Python runtime/venv/PyInstaller | Needs JVM on desktop; Kotlin/Native ecosystem smaller for security |
| **Performance (Parsing/Hashing)** | Excellent (zero-copy, SIMD, streaming) | Very good (GC pauses minor for CLI) | Poor for large binary/DEX/ZIP parsing | Good on JVM (slow cold start) |
| **Memory Safety (Untrusted Inputs)** | **Best-in-class** (no GC, bounds-checked, zero UB in safe Rust) | Memory-safe (GC), though CGo introduces C risk | Memory-safe interpreter, C-ext risk (`yara-python`) | Memory-safe (JVM) |
| **Cross-Platform (Linux/Win)** | Excellent | Excellent | Good (packaging pain on Windows) | Good with bundled JRE (large) |
| **Android Shared Core** | **Strong** via `cargo-ndk` + **UniFFI** (`.so` + Kotlin bindings) (`VERIFIED`) | Moderate (`gomobile`, awkward FFI & GC overhead) | Poor (Chaquopy/embedded Python is heavy) | **Native on Android**, but poor as a lightweight native desktop CLI |
| **External Tool Orchestration** | `std::process::Command` / `tokio::process` | `os/exec` (very clean) | `subprocess` | `ProcessBuilder` |
| **Security & Binary Ecosystem** | `yara-x`, `goblin`, `zip`, `sevenz-rust2`, `infer`, `ring`/`rustls` | Strong stdlib `archive/zip`, weaker native YARA-X/ELF | `androguard`, `quark`, `yara-python` (rich, GPL-heavy) | `apksig`, `bundletool`, `apktool` (JVM native!) |
| **Long-Term Maintenance** | Steepest learning curve; compiler prevents whole classes of bugs | Fast onboarding, simple concurrency | Dynamic typing fragility at scale | Strong typing, tied to JVM on desktop |

---

## 2. Ecosystem Libraries Evaluated (Rust)

- **CLI:** `clap` (v4 derive API) — industry standard (`VERIFIED`).
- **Magic-byte Identification:** `infer` (MIT/Apache-2.0, `no_std`-capable, fast magic-number detection) (`VERIFIED`).
- **Archives:**
  - `zip` (MIT) — streaming ZIP reading/writing (`VERIFIED`).
  - `sevenz-rust2` (Apache-2.0) — pure-Rust 7z decompression/compression (`VERIFIED`).
  - RAR: **Do not link `unrar` C++ crate** directly into core if licensing hygiene matters (RARLAB license is non-free / GPL-incompatible) (`VERIFIED`). Shell out to user-installed `7z` or `unrar` CLI as an optional adapter (`RECOMMENDED`).
- **Binary & Pattern Analysis:**
  - `yara-x` (BSD-3-Clause) — VirusTotal's official pure-Rust YARA engine (`VERIFIED`).
  - `goblin` (MIT) — zero-copy ELF (`.so`), PE (`.exe`), Mach-O parser (`VERIFIED`).
- **Config, Logging, DB, Reporting:**
  - Config: `serde` + `toml` + `directories` (XDG-compliant on CachyOS/Linux, AppData on Windows).
  - Logging: `tracing` + `tracing-subscriber` (structured JSON + human logs).
  - Local History DB: `rusqlite` (bundled SQLite, MIT) or `redb` (pure Rust, MIT/Apache-2.0) for scan history & hash cache.
  - Reporting: `serde_json` (JSON/SARIF) + `askama` or `tera` (MIT/Apache-2.0) for self-contained HTML reports.
- **Android FFI Bridge:** `uniffi` (Mozilla, MPL-2.0) — generates Kotlin bindings + async support from a single Rust UDL/proc-macro interface (`VERIFIED`).
- **Secret Hygiene:** `zeroize` (MIT/Apache-2.0) for clearing API keys/passwords from memory.

---

## 3. Reasoned Recommendation

**Recommended Stack: Rust (`droidforge-core` + `droidforge-cli`) + External JVM/C Specialist Adapters.**

- **Why Rust wins here (not by hype, but by constraints):**
  1. DroidForge's #1 security boundary is **parsing untrusted, adversarial binaries and archives** (APK, ZIP, 7Z, ELF, AXML, DEX). Rust's ownership model + `yara-x` + `goblin` + `zip` gives memory safety *and* streaming performance on multi-GB `.apks` files without JVM cold-start or Python runtime bloat.
  2. **Android portability:** A Rust `droidforge-core` can realistically compile to `aarch64-linux-android` via `cargo-ndk` + `uniffi` to power a future Android app's offline inspector/scanner (`VERIFIED`). Go (`gomobile`) and Python cannot match that footprint.
- **Why NOT Pure Rust for everything:**
  - Android packaging (`bundletool`, `apksigner`, `apktool`, `aapt2`, `d8`) is a **JVM-first ecosystem**. Trying to rewrite `bundletool` or `aapt2` in Rust would derail the project for years. Orchestrate them cleanly as external adapters.
- **Why NOT Python:**
  - Poor single-binary distribution on Linux/Windows, slow on 10 GB `.apks` files, and impossible to share cleanly as a lightweight Android native core.
- **Why NOT Go:**
  - Go is a strong #2 for the CLI alone, but loses to Rust on two decisive axes: (a) native **`yara-x`** embedding (Go would need CGo to `libyara`), and (b) **`UniFFI`** mobile core sharing (much cleaner than `gomobile`).
