# DroidForge — LinkedIn Launch Package

**GitHub Repository:** https://github.com/Abhiboss07/DroidForge  
**Target Audience:** Software Engineering Recruiters, Engineering Managers, Rust/Systems Engineers, and Android Security Practitioners

---

## 1. Final LinkedIn Post

I just published **DroidForge v0.1** — an open-source, security-first Rust CLI for identifying, safely extracting, inspecting, verifying, and statically scanning Android packages (`APK`, `APKS`, `XAPK`, `AAB`, `ZIP`, `7Z`).

When analyzing untrusted Android bundles, engineers usually have to glue together `file`, `unzip`, `aapt2`, `apksigner`, and `yara`. Standard extractors can fall over on Zip Slip paths, decompression bombs, or malformed ZIP headers (*BadPack* evasion), and superficial checks often confuse signature file presence with real cryptographic verification.

I built **DroidForge** in Rust (`droidforge-core` + `droidforge-cli`) to enforce strict defensive invariants from the ground up:

- **`identify`**: Magic-byte (`infer`), binary header (`goblin`), and ZIP EOCD/ZIP64-bounded classification, catching spoofed extensions (e.g., PE `.exe` renamed to `.apk`) and DEX+ZIP polyglots.
- **`extract`**: Bounded streaming extraction (`Read::take`), Zip Slip & case-collision rejection, symlink/`O_NOFOLLOW` guards, `statvfs` disk-space preflight, and atomic temp-file writes (tested on a 10.54 GB split `.apks` bundle at ~12.5 MB peak RSS).
- **`inspect`**: Pure-Rust binary AXML `AndroidManifest.xml` parser, DEX metadata & native `.so` ABI inventory, and split-APK classification.
- **`verify`**: Native APK Signing Block (`v2`/`v3`/`v3.1`) & `META-INF` pre-checks paired with an `apksigner` subprocess adapter, returning an honest `INCOMPLETE_ANALYSIS` when `apksigner` is absent rather than faking a pass.
- **`scan`**: Embedded `yara-x` (`1.25.0`) static scanning with self-authored Apache-2.0 baseline rules, custom `--yara` support, in-memory ZIP & `.7z` streaming, cumulative wall-clock deadlines, and a 5-state verdict model that never claims a file is "100% safe."

Every phase went through independent security audits and remediation (`33/33` workspace tests, `clippy -D warnings` clean, `gitleaks` verified).

Code, architecture diagram, and audit reports are on GitHub:
https://github.com/Abhiboss07/DroidForge

Feedback, code reviews, and contributions are welcome.

---

## 2. Suggested Hashtags
`#RustLang` `#SystemsProgramming` `#AndroidSecurity` `#AppSec` `#CLI` `#OpenSource` `#MalwareAnalysis` `#YARA` `#SoftwareEngineering` `#DevSecOps`

---

## 3. Suggested Image / Carousel Order & Alt Text

1. **Image 1 (`docs/assets/droidforge-architecture.svg` or PNG export):**  
   *Alt text:* `Architecture diagram of DroidForge v0.1 showing the clap CLI command layer, five pure-Rust droidforge-core modules, security hardening invariants, and JSON/terminal output.`
2. **Image 2 (`docs/assets/droidforge-01-identify.png`):**  
   *Alt text:* `Terminal output of droidforge doctor and droidforge identify detecting a valid APK and flagging a Windows PE executable spoofed with a .apk extension.`
3. **Image 3 (`docs/assets/droidforge-02-extract-inspect.png`):**  
   *Alt text:* `Terminal output of droidforge extract with disk-space preflight and droidforge inspect decoding binary AXML AndroidManifest.xml metadata, permissions, and arm64-v8a ABI.`
4. **Image 4 (`docs/assets/droidforge-03-verify.png`):**  
   *Alt text:* `Terminal output of droidforge verify reporting Unsigned and IncompleteAnalysis states honestly when apksigner is absent instead of treating META-INF presence as valid.`
5. **Image 5 (`docs/assets/droidforge-04-scan.png`):**  
   *Alt text:* `Terminal output of droidforge scan using embedded YARA-X on a clean APK (NoKnownThreatsFound with static analysis disclaimer) and a harmless EICAR test fixture.`

---

## 4. Suggested Publication Time
- **Day:** Wednesday  
- **Time:** **10:00 AM – 11:30 AM IST** (or **6:00 PM – 7:30 PM IST** to catch both Indian engineering teams and early European/US readers).

---

## 5. LinkedIn Projects Section Copy

- **Project Name:** DroidForge — Security-First Android Package Analysis CLI (Rust)
- **URL:** https://github.com/Abhiboss07/DroidForge
- **Concise Description (LinkedIn Projects):**  
  Built a modular Rust CLI (`droidforge-cli`) and core library (`droidforge-core`) for identifying, safely extracting, inspecting, verifying, and statically scanning Android packages (`APK`, `APKS`, `XAPK`, `AAB`, `ZIP`, `7Z`). Implemented pure-Rust binary AXML parsing, Zip Slip/decompression-bomb/symlink defenses, `statvfs` disk-space preflight, APK Signing Block (`v2`/`v3`/`v3.1`) inspection, and embedded `yara-x` static scanning with cumulative deadlines and 33 automated tests.

---

## 6. Short Recruiter-Facing Summary
> **DroidForge** is an Apache-2.0 Rust systems and security engineering project focused on defensive parsing of untrusted binary archives (`APK`/`APKS`/`7Z`). It demonstrates memory-safe Rust architecture (`droidforge-core` + `droidforge-cli`), adversarial file-format hardening, bounded streaming I/O (12.5 MB peak RSS on a 10.54 GB archive), embedded `yara-x` pattern matching, and disciplined security-audit-driven development.
