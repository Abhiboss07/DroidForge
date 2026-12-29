# 02 — Format Compatibility & Conversion Feasibility Matrix

**Research Date:** 2026-12-29  
**Principle:** Strictly distinguish between **Android compilation**, **official repackaging**, **archive extraction**, **template wrapping**, and **technically impossible conversions**. Never classify archive extraction as APK conversion.

---

## 1. Summary Matrix

| Format | Category | Technically Possible? | Real Operation | Release Target |
|---|---|---|---|---|
| **APK** | Native Android Package | Yes | Inspect, verify, unpack/repack, sign | **MVP** (inspect/verify); **v0.2** (modify/sign) |
| **APKS** | Bundletool APK Set | Yes | Inspect, extract target splits, validate | **MVP** |
| **XAPK** | Third-party Bundle (APKPure-style) | Yes | Safe extract, inspect contained APKs + OBBs | **MVP** (extract/inspect); **Later** (merge) |
| **AAB** | Android App Bundle | Yes | Validate, compile to `.apks` / `universal.apk` | **v0.2** (via `bundletool`) |
| **ZIP** | Generic Archive | Conditional | Magic-byte identify, safe extract, detect Android project/APK | **MVP** (identify/extract) |
| **RAR** | Proprietary Archive | Extract only | Safe extract, detect Android project/APK (no RAR creation) | **v0.2** (via `unrar`/`7z`) |
| **7Z** | Archive | Yes | Inspect & safe extract, detect Android project/APK | **MVP** or **v0.2** (`sevenz-rust2`) |
| **JAR** | Java Archive | Conditional | Convert pure-Java/Android-compatible bytecode to DEX via `d8` | **Later** (or Reject for arbitrary desktop JARs) |
| **HTML/CSS/JS** | Web Assets | Yes (Wrapper) | Generate WebView/TWA Android wrapper project & build APK | **Later** (via Bubblewrap/Capacitor) |
| **PDF** | Document | Wrapper only | Bundle into a pre-built PDF viewer APK (low value) | **Reject** |
| **JPG/PNG** | Image | Wrapper only | Bundle into a pre-built image viewer APK (no value) | **Reject** |
| **MP4** | Video | Wrapper only | Bundle into a pre-built media player APK (no value) | **Reject** |
| **EXE** | Windows PE Binary | **No** | Impossible to convert directly to native Android APK | **Reject (Hard)** |

---

## 2. Detailed Format-by-Format Assessment

### 2.1 `APK` (Android Application Package)
1. **Technically Possible:** Full ZIP container inspection, `AndroidManifest.xml` (AXML) decoding, `resources.arsc` parsing, DEX header/string/API inspection, ELF `.so` inspection, APK Signature Scheme v1/v2/v3/v4 verification, and modification/re-signing (`VERIFIED`).
2. **Not Possible:** Re-signing with the original developer's private key (any modification breaks the original signature and requires a new signing key, changing app identity for updates) (`VERIFIED`).
3. **Dependencies:** Native Rust (`zip`, custom AXML/DEX/APK-sig-block parsers) for read-only inspection; `apksigner` + `apktool` + `zipalign` for modification/signing.
4. **Build Steps (Modify):** Unpack (`apktool d`) → edit → rebuild (`apktool b`) → `zipalign` → `apksigner sign`.
5. **Limitations:** Heavily obfuscated/packed or BadPack-tampered APKs may break `apktool`.
6. **Release:** **MVP** (inspection, verification, scanning); **Phase 3** (repackaging/signing).

### 2.2 `XAPK` (Third-Party Split + OBB Bundle)
1. **Technically Possible:** Safe ZIP extraction, parsing `manifest.json` (APKPure convention), inspecting each contained `.apk` and `.obb` asset, and optionally merging split APKs via `APKEditor` (`VERIFIED`).
2. **Not Possible:** Guaranteed single-APK merge for all XAPKs — apps with split native ABIs or Play Feature Delivery dynamic modules may fail or require re-signing (breaking original signature) (`RECOMMENDED`).
3. **Dependencies:** Native Rust `zip` + `serde_json`; optional `APKEditor` (Java) for merging.
4. **Build Steps:** Validate ZIP safely → parse `manifest.json` → inspect/scan every `.apk` inside → extract/install splits or merge.
5. **Limitations:** `XAPK` is not an official Google standard; metadata schemas vary slightly across third-party distributors.
6. **Release:** **MVP** (safe extraction & per-APK inspection/scanning); **Later** (experimental merge).

### 2.3 `APKS` (Google `bundletool` APK Set)
1. **Technically Possible:** Safe ZIP extraction, parsing `toc.pb` (protobuf table of contents), inspecting split APKs (base, ABI splits, density splits, language splits), and generating/extracting APKs for a target device spec via `bundletool` (`VERIFIED`).
2. **Not Possible:** Merging arbitrary split APKs back into an `.aab` (lossy direction) (`VERIFIED`).
3. **Dependencies:** Native Rust `zip` for inspection/extraction; `bundletool` (Java) for device-spec extraction.
4. **Limitations:** Large multi-ABI `.apks` files (e.g., multi-GB games) require streaming extraction rather than loading into RAM (`VERIFIED` — e.g., the 10.5 GB `.apks` file present in `/home/abhiboss/Projects/Apks`).
5. **Release:** **MVP** (streaming inspection & safe extraction).

### 2.4 `AAB` (Android App Bundle)
1. **Technically Possible:** Inspecting bundle structure/manifest/modules, validating via `bundletool validate`, and compiling `.aab` → `.apks` or `--mode=universal` `.apk` via `bundletool build-apks` (`VERIFIED`).
2. **Not Possible:** Installing an `.aab` directly on Android without `bundletool` conversion (`VERIFIED`).
3. **Dependencies:** `bundletool` + Java Runtime (JRE/JDK) + signing keystore (debug or release).
4. **Build Steps:** `bundletool build-apks --bundle=app.aab --output=app.apks [--mode=universal] --ks=...`.
5. **Limitations:** Universal APKs are significantly larger than device-targeted splits and may not support all Play Feature Delivery dynamic features (`VERIFIED`).
6. **Release:** **Phase 3 (v0.2)**.

### 2.5 `ZIP` (Generic Archive)
1. **Technically Possible:** Magic-byte verification, safe extraction with Zip Slip & ZIP bomb protection, and heuristic detection of contents (is it an unrenamed `.apk`, `.apks`, `.aab`, `.jar`, or an Android Gradle source project containing `build.gradle`/`AndroidManifest.xml`?) (`VERIFIED`).
2. **Not Possible:** "Converting" an arbitrary ZIP of random files into an APK (`VERIFIED`).
3. **Dependencies:** Rust `zip` crate (Apache-2.0 / MIT).
4. **Release:** **MVP** (identify + safe extract + project/package detection).

### 2.6 `RAR` (Proprietary Archive)
1. **Technically Possible:** Safe extraction and content identification (detecting contained APKs or Android source projects) (`VERIFIED`).
2. **Not Possible:** Creating RAR archives (RAR compression algorithm is proprietary; RARLAB's `unrar` license explicitly prohibits recreating the RAR compressor and is **GPL-incompatible**) (`VERIFIED`).
3. **Dependencies:** External `7z`/`unrar` CLI or `unrar` crate (careful with license!).
4. **Limitations:** License friction (RARLAB non-free license); cannot be bundled into GPL-compatible distributions (`VERIFIED`).
5. **Release:** **Phase 2 (v0.2)** via optional external binary (`unrar` / `7z`) so DroidForge core stays 100% Apache-2.0.

### 2.7 `7Z` (7-Zip Archive)
1. **Technically Possible:** Archive listing, safe extraction, and content detection (`VERIFIED`).
2. **Not Possible:** Converting arbitrary 7z contents into an APK (`VERIFIED`).
3. **Dependencies:** `sevenz-rust2` crate (**Apache-2.0**, pure Rust, supports LZMA/LZMA2/ZSTD/encrypted 7z) (`VERIFIED`).
4. **Release:** **MVP** or **Phase 2**.

### 2.8 `JAR` (Java Archive)
1. **Technically Possible:** Converting pure-Java bytecode (`.class` files inside `.jar`) into Dalvik `.dex` using Android SDK `d8` (`VERIFIED`).
2. **Not Possible:** Converting arbitrary desktop Java JARs (e.g., Swing/AWT/JavaFX, `javax.*`, native JNI `.dll`/`.so` desktop libs, or missing `android.jar` dependencies) into working Android apps (`VERIFIED`). Even valid bytecode requires an Android `Activity` entry point, `AndroidManifest.xml`, resources, and classpath resolution (`VERIFIED`).
3. **Dependencies:** Android SDK `d8` + `android.jar` + `aapt2` + `apksigner` + Java 17+.
4. **Limitations:** 64K method/field/type limit per DEX (requires `--multidex`), library desugaring (`coreLibraryDesugaring`), R8 reflection stripping, and lack of GUI entry point (`VERIFIED`).
5. **Release:** **Later / Experimental** (for valid Android-compatible library JARs with explicit manifest/entry wrapper) — **reject** misleading "any JAR to APK" claims.

### 2.9 `HTML/CSS/JS` (Web Apps)
1. **Technically Possible:** Generating an Android WebView wrapper or Trusted Web Activity (TWA) APK using **Bubblewrap** (Apache-2.0) or **Capacitor** (MIT) (`VERIFIED`).
2. **Not Possible:** Offline execution of server-side backends (Node/PHP/Python) inside a static WebView wrapper without bundling a runtime.
3. **Dependencies:** Node.js + Bubblewrap/Capacitor + Android SDK (`aapt2`, `d8`, `apksigner`, Gradle) + JDK.
4. **Build Steps:** Validate web root (`index.html`, `manifest.json`) → scaffold wrapper → compile resources & DEX → sign APK.
5. **Limitations:** Heavy toolchain requirement (JDK + Android SDK + Node); security risk if untrusted JS is wrapped with broad WebView permissions (`addJavascriptInterface`, `file://` access).
6. **Release:** **Later (Phase 3+)** via Bubblewrap/Capacitor integration.

### 2.10 `PDF`, `JPG/PNG`, `MP4` (Static Documents & Media)
1. **Technically Possible:** Technically, one *can* embed a PDF/image/video inside `assets/` of a pre-built Android viewer template APK (`ASSUMED` / standard Android packaging).
2. **Why It Should Be Rejected:**
   - It is **not** format conversion — it is bloatware wrapping.
   - Every wrapped file requires an APK signing key, `AndroidManifest.xml`, and ~5–20 MB of viewer boilerplate.
   - Creates severe **social-engineering / malware-disguise risk** (disguising APKs as "PDFs" or "videos" is a classic malware lure).
   - **Recommendation:** **REJECT** PDF/JPG/PNG/MP4-to-APK wrapping completely (`RECOMMENDED`).

### 2.11 `EXE` (Windows Portable Executable)
1. **Technically Possible:** **Nothing.** Direct conversion of a Windows `.exe` to a native Android APK is **technically impossible** (`VERIFIED`).
2. **Why:**
   - **ISA & Binary Format:** `.exe` uses PE/COFF headers targeting x86/x86_64 Windows; Android uses ELF (for `.so` via Bionic libc on ARM64/x86_64) and DEX/ART bytecode (`VERIFIED` / standard OS architecture).
   - **OS & Syscalls:** `.exe` depends on Win32/NT kernel APIs, Windows Registry, DirectX/GDI; Android uses Linux kernel, Binder IPC, and Android Framework Services.
   - *(Note: Running Windows apps on Android requires full emulation/translation layers like Wine/Box64/Winlator, which is virtualization/emulation, not APK conversion.)*
3. **Release:** **HARD REJECT** — `droidforge identify` should detect PE/EXE via `goblin` and explicitly explain why conversion is impossible (`RECOMMENDED`).
