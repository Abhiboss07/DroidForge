# Sources & Verification Log

**Research Date:** 2026-12-29  
**Epistemic Legend:**
- `VERIFIED`: Directly confirmed from official documentation, repository, license file, or credible primary technical source accessed during this session.
- `RECOMMENDED`: Engineering/architectural recommendation derived from verified facts.
- `ASSUMED`: Standard domain knowledge not separately fetched in this session.

---

## 1. Android Packaging & Reverse Engineering Tools

1. **Apktool (`iBotPeaches/Apktool`)**
   - URL: https://github.com/iBotPeaches/Apktool
   - Accessed: 2026-12-29 (`VERIFIED`)
   - Establishes: Apache-2.0 license, v3.x series (e.g., v3.0.3, Java 17), supports APK decoding to Smali + decoded resources and rebuilding.
2. **JADX (`skylot/jadx`)**
   - URL: https://github.com/skylot/jadx
   - Accessed: 2026-12-29 (`VERIFIED`)
   - Establishes: Apache-2.0 license, CLI and GUI, supports APK, DEX, AAB, APKS, APKM, XAPK, ZIP, JAR, CLASS, AAR, Smali.
3. **Google Bundletool (`google/bundletool`)**
   - URL: https://github.com/google/bundletool
   - Accessed: 2026-12-29 (`VERIFIED`)
   - Establishes: Apache-2.0 license, v1.18.3, official tool for `.aab` → `.apks` / `--mode=universal` APK conversion and device installation.
4. **`apksigner` & `apksig` (Android Developers / AOSP)**
   - URL: https://developer.android.com/tools/apksigner
   - Accessed: 2026-12-29 (`VERIFIED`)
   - Establishes: Supports JAR v1 and APK Signature Schemes v2, v3, v4; CLI distributed in Android SDK Build-Tools under Android SDK License, while `apksig` library is Apache-2.0.
5. **AAPT2 (Android Developers)**
   - URL: https://developer.android.com/tools/aapt2
   - Accessed: 2026-12-29 (`VERIFIED`)
   - Establishes: Official Android resource compiler and packaging tool in SDK Build-Tools.
6. **D8 / R8 (Android Developers / Google)**
   - URL: https://developer.android.com/tools/d8
   - Accessed: 2026-12-29 (`VERIFIED`)
   - Establishes: Converts Java bytecode (`.class`/`.jar`) to `.dex`; subject to 64K method/field/type limits per DEX (requiring MultiDEX), desugaring, classpath resolution, and R8 reflection `-keep` rules.
7. **REAndroid APKEditor (`REAndroid/APKEditor`)**
   - URL: https://github.com/REAndroid/APKEditor
   - Accessed: 2026-12-29 (`VERIFIED`)
   - Establishes: Apache-2.0 license, `aapt2`-independent APK/resource editor and split-APK merger using `ARSCLib`.
8. **GoogleChromeLabs Bubblewrap (`GoogleChromeLabs/bubblewrap`)**
   - URL: https://github.com/GoogleChromeLabs/bubblewrap
   - Accessed: 2026-12-29 (`VERIFIED`)
   - Establishes: Apache-2.0 license, CLI for wrapping PWAs into Android APKs via Trusted Web Activities (TWA).
9. **Ionic Capacitor**
   - URL: https://capacitorjs.com/
   - Accessed: 2026-12-29 (`VERIFIED`)
   - Establishes: MIT-licensed web-to-native WebView runtime wrapper for HTML/CSS/JS.

---

## 2. Security, Malware Scanning & Threat Intelligence

10. **MobSF (`MobSF/Mobile-Security-Framework-MobSF`) & `mobsfscan`**
    - URL: https://github.com/MobSF/Mobile-Security-Framework-MobSF
    - Accessed: 2026-12-29 (`VERIFIED`)
    - Establishes: GPL-3.0 license, SAST/DAST web/REST platform supporting APK, APKS, XAPK, AAB, JAR, AAR, DEX, SO, IPA, etc.; `mobsfscan` provides source-only CI CLI.
11. **ClamAV (`Cisco-Talos/clamav`)**
    - URL: https://github.com/Cisco-Talos/clamav
    - Accessed: 2026-12-29 (`VERIFIED`)
    - Establishes: GPL-2.0 license (with non-GPL UnRAR component), `clamscan` and `clamdscan`/`clamd` CLI utilities, supports archive/APK signature scanning.
12. **YARA & YARA-X (`VirusTotal/yara-x`)**
    - URL: https://github.com/VirusTotal/yara-x | https://crates.io/crates/yara-x
    - Accessed: 2026-12-29 (`VERIFIED`)
    - Establishes: Pure-Rust rewrite of YARA by VirusTotal, BSD-3-Clause license, ~99% rule compatibility, `yr` CLI and Rust library API.
13. **VirusTotal API v3 Documentation**
    - URL: https://docs.virustotal.com/reference/overview
    - Accessed: 2026-12-29 (`VERIFIED`)
    - Establishes: Free Public API limits (4 req/min, 500 req/day, 650 MB max upload), strictly non-commercial terms.
14. **Androguard (`androguard/androguard`)**
    - URL: https://github.com/androguard/androguard
    - Accessed: 2026-12-29 (`VERIFIED`)
    - Establishes: Apache-2.0 license, Python 3 APK/DEX/AXML/CFG analysis library & CLI (v4.x).
15. **Quark Engine (`quark-engine/quark-engine`)**
    - URL: https://github.com/quark-engine/quark-engine
    - Accessed: 2026-12-29 (`VERIFIED`)
    - Establishes: GPL-3.0 license, Python rule-based Android malware scoring CLI outputting JSON/HTML.
16. **APKiD (`rednaga/APKiD`)**
    - URL: https://github.com/rednaga/APKiD
    - Accessed: 2026-12-29 (`VERIFIED`)
    - Establishes: GPL-3.0 license, Python + `yara-python` packer/obfuscator/compiler identifier.
17. **Exodus Privacy (`Exodus-Privacy/exodus-standalone`)**
    - URL: https://github.com/Exodus-Privacy/exodus-standalone
    - Accessed: 2026-12-29 (`VERIFIED`)
    - Establishes: Local CLI/Docker tracker detector; `exodus-android-app` is GPL-3.0 and `exodus` core is AGPL-3.0.
18. **Zip Slip Vulnerability (Snyk)**
    - URL: https://security.snyk.io/research/zip-slip-vulnerability
    - Accessed: 2026-12-29 (`VERIFIED`)
    - Establishes: Directory traversal (`../`) during archive extraction leading to arbitrary file overwrite / RCE.
19. **Janus Vulnerability (CVE-2017-13156)**
    - URL: https://www.helpnetsecurity.com/2017/12/11/janus-android-vulnerability/
    - Accessed: 2026-12-29 (`VERIFIED`)
    - Establishes: DEX+APK polyglot attack bypassing v1 JAR signature verification on Android.
20. **BadPack (Palo Alto Networks Unit 42, 2024)**
    - URL: https://unit42.paloaltonetworks.com/
    - Accessed: 2026-12-29 (`VERIFIED`)
    - Establishes: Malformed ZIP headers (Local vs Central header mismatches, invalid compression flags) used by TeaBot/BianLian/Cerberus to break Apktool/JADX/7-Zip while still installing on Android.

---

## 3. Rust Ecosystem, UniFFI & Licensing

21. **Mozilla UniFFI (`mozilla/uniffi-rs`)**
    - URL: https://github.com/mozilla/uniffi-rs
    - Accessed: 2026-12-29 (`VERIFIED`)
    - Establishes: MPL-2.0 license, Rust-to-Kotlin/Swift bindings generator supporting async.
22. **Rust Crates (`crates.io` / `docs.rs`)**
    - `clap`, `zip`, `infer`, `goblin`, `sevenz-rust2` (Apache-2.0), `yara-x` (BSD-3-Clause).
    - Accessed: 2026-12-29 (`VERIFIED`)
23. **RARLAB UnRAR License & Debian Non-Free**
    - URL: https://www.debian.org/doc/debian-policy/ch-archive.html
    - Accessed: 2026-12-29 (`VERIFIED`)
    - Establishes: RARLAB `unrar` prohibits recreating RAR compression, is GPL-incompatible, and fails DFSG (placed in Debian `non-free`).
