# 05 — Proposed System Architecture

**Research Date:** 2026-12-29  
**Goal:** Evaluate 5 candidate architectures and define a clean, reusable core that supports Linux CLI, Windows CLI, future Android app, and future developer API.

---

## 1. Architecture Options Evaluated

| Architecture | Pros | Cons | Verdict |
|---|---|---|---|
| **1. Pure Rust Monolithic CLI** | Single binary, zero external deps | Would require rewriting `bundletool`, `apksigner`, `aapt2`, `d8`, `apktool` (unrealistic) | **Reject** |
| **2. Modular Rust Workspace** | Clean separation (`core`, `cli`, `ffi`), easy testing | Still needs external tools for AAB/APK build & ClamAV | **Partial** (good internal structure) |
| **3. Rust Core + External Specialist Tools** | Best of both worlds: fast safe Rust core + authoritative Google/Android tools | Requires `doctor` to manage external tool discovery (`java`, `bundletool`, `apksigner`) | **Strong** |
| **4. Rust Core + Python Analysis Modules** | Access to Androguard/Quark | Forces Python venv/runtime onto every user; breaks clean single-binary UX & Android portability | **Reject for core** (keep Python tools optional) |
| **5. Hybrid Architecture with Replaceable Engines** | Trait-based adapters (`ScannerEngine`, `PackageBuilder`, `Extractor`), pure Rust core + optional external engines | Slightly more upfront trait design | **SELECTED** |

---

## 2. Selected Architecture: Hybrid Modular Rust Core + Replaceable Engine Adapters

```mermaid
flowchart TB
    subgraph Surfaces ["User & API Surfaces"]
        CLI["droidforge-cli (Linux / Windows)"]
        API["Future REST / Library API"]
        AND["Future Android App (Kotlin + Compose)"]
    end

    subgraph Bridge ["FFI / Bindings Layer"]
        UNIFFI["droidforge-uniffi (Mozilla UniFFI -> Kotlin)"]
    end

    subgraph Core ["droidforge-core (Pure Rust, Apache-2.0, Portable)"]
        ID["Magic & Format Identifier (infer + header probe)"]
        EXT["Safe Streaming Extractor (zip, sevenz-rust2, ZipSlip/Bomb guard)"]
        APK["Static APK/AXML/DEX/Sig Inspector + BadPack Detector"]
        YARA["Embedded YARA-X Scanner (BSD-3-Clause)"]
        TRACK["Tracker & Permission Analyzer"]
        VER["Honest Verdict & Risk Engine"]
        REP["Report Generator (JSON / SARIF / HTML)"]
    end

    subgraph Adapters ["External Specialist Adapters (Desktop / Server Only)"]
        BT["bundletool (AAB -> APKS/APK)"]
        AS["apksigner (v1-v4 Sign/Verify)"]
        AT["apktool / APKEditor / JADX"]
        CLAM["ClamAV (clamdscan / clamscan)"]
        VT["VirusTotal API v3 (Opt-in Hash/Upload)"]
        UNRAR["7z / unrar CLI (Optional RAR extract)"]
    end

    CLI --> Core
    API --> Core
    AND --> UNIFFI --> Core
    CLI --> Adapters
    Core -. "Trait interfaces (Scanner / Converter)" .-> Adapters
```

---

## 3. Shared Core Portability: Linux, Windows, Android & API

### What Runs Inside `droidforge-core` (Everywhere: Linux, Windows, Android)
- Magic-byte file identification (`infer` + ZIP/APK/AAB/APKS/XAPK/ELF/PE structural probing).
- Safe streaming archive extraction & Zip Slip / ZIP bomb / symlink protection.
- `AndroidManifest.xml` (AXML) decoding, permission & exported-component analysis.
- APK Signature Scheme v2/v3 block inspection & BadPack ZIP header anomaly detection.
- DEX header/string/suspicious-API/URL scanning & `goblin` ELF `.so` inspection.
- Embedded **`yara-x`** rule scanning.
- Tracker signature matching, risk scoring, honest verdict generation, and JSON/HTML reporting.

### What MUST Remain Desktop/Server-Only External Adapters
- `bundletool` (AAB compilation), `apksigner` (full signing & SDK-versioned verification), `apktool`, `jadx`, `aapt2`, `d8` — all require a **JVM** (`VERIFIED`), which is not embedded in an unprivileged Android consumer app.
- `clamd` / `clamscan` — requires ~1+ GB RAM database and GPL-2.0 process isolation (`VERIFIED` / `RECOMMENDED`).
- `unrar` CLI — isolated out-of-process due to RARLAB non-free license (`VERIFIED`).

### JNI / UniFFI Implications for Future Android App
- Using **Mozilla UniFFI** (`mozilla/uniffi-rs`, MPL-2.0) avoids hand-writing C-style JNI boilerplate and maps Rust `Result<T, E>` and async `tokio` tasks cleanly to Kotlin (`VERIFIED`).
- **Critical Android Constraint:** On Android 10+ (Scoped Storage), `droidforge-core` should accept **file descriptors (`RawFd`) or streaming readers** from Kotlin's `Storage Access Framework` (`ContentResolver.openFileDescriptor`) rather than assuming arbitrary filesystem paths (`RECOMMENDED`).
- **Binary Size Consideration:** Embedding `yara-x` + `rusqlite` + `zip` + `sevenz-rust2` into an `.so` per ABI (`arm64-v8a`, `armeabi-v7a`) will add several megabytes to the future Android app; keep optional heavy crates feature-gated (`RECOMMENDED`).
