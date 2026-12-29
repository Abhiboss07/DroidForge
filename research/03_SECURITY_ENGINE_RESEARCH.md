# 03 — Security & Malware Detection Engine Research

**Research Date:** 2026-12-29  
**Goal:** Design a trustworthy, privacy-first, honest Android security scanning engine that operates primarily offline, with optional cloud enrichment.

---

## 1. Detection Capabilities: Offline vs. Online

| Capability | Offline? | Tool / Mechanism | What It Actually Catches |
|---|---|---|---|
| **Hash Reputation (Local)** | Yes | SHA-256 / BLAKE3 against local IOC blocklist | Exact known malware samples |
| **Container & Header Integrity** | Yes | Custom Rust ZIP parser (`BadPack` checks) | Malformed ZIP headers, compression method mismatches, hidden/unindexed entries (`VERIFIED`) |
| **Signature Verification** | Yes | Rust APK Sig Block v2/v3 parser + `apksigner` | Unsigned APKs, tampered bytes, v1-only **Janus (CVE-2017-13156)** exposure (`VERIFIED`), debug/test certificates |
| **Manifest & Permission Analysis** | Yes | Rust AXML parser | Dangerous permissions (`READ_SMS`, `BIND_ACCESSIBILITY_SERVICE`, `REQUEST_INSTALL_PACKAGES`), exported components without permissions, `android:debuggable="true"`, `usesCleartextTraffic="true"` |
| **YARA-X Pattern Matching** | Yes | Embedded `yara-x` (Rust, BSD-3-Clause) | Known malware families, packer/obfuscator fingerprints (APKiD-style), hardcoded secrets, C2 patterns (`VERIFIED`) |
| **ClamAV Scanning** | Yes | External `clamdscan` / `clamscan` (GPL-2.0) | Broad signature-based malware families (`VERIFIED`) |
| **DEX & Native ELF Inspection** | Yes | Rust DEX parser + `goblin` (ELF `.so`) | Suspicious reflection/dynamic loading (`DexClassLoader`), SMS/Accessibility abuse APIs, native `.so` JNI hooks, suspicious URLs/IPs |
| **Tracker & SDK Detection** | Yes | Local tracker signature DB (Exodus-style) | Known ad/analytics/telemetry SDKs (class/package prefixes) |
| **Hash Reputation (Cloud)** | **No** | VirusTotal API v3 (`GET /api/v3/files/{sha256}`) | Multi-engine (70+ AV) verdicts without uploading the file (`VERIFIED`) |
| **Cloud File Submission** | **No** | VirusTotal API v3 (`POST /api/v3/files`) | Full cloud multi-engine scan for unknown files (privacy risk!) (`VERIFIED`) |
| **Dynamic Analysis (DAST)** | Optional | Android Emulator + Frida / MobSF DAST | Runtime network traffic, dynamic DEX decryption, behavioral evasion |

---

## 2. Deep Dive on Key Engines & Limitations

### 2.1 ClamAV
- **Role:** Baseline known-malware signature sweep.
- **Limitations:** `clamscan` cold-starts slowly because it loads the entire signature database into memory on every run; `clamd` requires ~1+ GB RAM continuously (`VERIFIED` / operational reality). High false-negative rate on brand-new or custom-packed Android banking trojans. **Not feasible on mobile Android** (`RECOMMENDED`).

### 2.2 YARA-X (Rust)
- **Role:** Core embedded pattern-matching engine (`VERIFIED`).
- **Strengths:** Memory-safe Rust, ~99% compatible with existing YARA rules, BSD-3-Clause license, fast, works on Linux, Windows, and Android (`VERIFIED`).
- **Limitations:** Signature-based — cannot detect novel obfuscated logic if strings/opcodes are encrypted in a stub loader (`VERIFIED`).

### 2.3 VirusTotal API v3
- **Role:** Optional cloud enrichment.
- **Hard Constraints:**
  - Free Public API: **4 requests/minute, 500 requests/day, 650 MB max file size** (`VERIFIED`).
  - **Strictly non-commercial:** Cannot be used in commercial products or automated corporate pipelines without a paid license (`VERIFIED`).
  - **Privacy Risk:** Uploading an APK makes it accessible to VirusTotal Intelligence subscribers (`VERIFIED` / standard VT behavior). Therefore, DroidForge must default to **hash-only lookup** and require an explicit `--upload` + confirmation flag for file submission (`RECOMMENDED`).

### 2.4 Static vs. Dynamic Analysis Feasibility
- **Static Analysis (MVP & Core):** Fast, deterministic, safe (never executes untrusted code), works offline, scales to batch CLI runs. **Blind spots:** encrypted payloads unpacked at runtime (`DexClassLoader`), reflection, native `.so` obfuscation, server-side C2 triggers.
- **Dynamic Analysis (Out of Scope for MVP):** Requires an isolated Android emulator/device, instrumentation (Frida/Xposed), and significant orchestration. DroidForge should **not** build a DAST sandbox in MVP; instead, export clean JSON/artifacts for MobSF or dedicated sandboxes (`RECOMMENDED`).

---

## 3. Honest Verdict System Design

**Core Rule:** DroidForge **must never** output `"CLEAN"`, `"SAFE"`, or `"100% Virus-Free"`.

Instead, DroidForge should report a **two-axis assessment**:
1. **Risk / Finding Severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`)**
2. **Analysis Coverage & Confidence (`FULL_STATIC`, `PARTIAL_PACKED`, `UNSCANNED_NATIVE`, etc.)**

### Proposed Verdict States
| Verdict | Meaning | Example Trigger |
|---|---|---|
| `MALICIOUS_MATCH` | High-confidence match against known malware signatures/IOCs | ClamAV hit, high-confidence YARA-X malware rule, or VT > threshold |
| `SUSPICIOUS` | Strong behavioral/structural risk indicators; manual review required | BadPack malformed ZIP headers + Accessibility + `REQUEST_INSTALL_PACKAGES` |
| `POTENTIALLY_UNWANTED` | Aggressive trackers, adware SDKs, or risky config (e.g. `debuggable=true`) | Multiple ad/tracking SDKs + cleartext HTTP |
| `NO_KNOWN_THREATS_FOUND` | No malware signatures matched within inspected layers | Passed YARA-X + ClamAV + structural checks (explicitly states: *"Static analysis only; does not guarantee absence of unknown or runtime-packed threats"*) |
| `INCOMPLETE_ANALYSIS` | Scanner could not inspect all components (e.g. encrypted DEX, commercial packer, ClamAV unavailable) | Packer detected (e.g. Jiagu/Bangcle) or `clamd` offline |

---

## 4. Security Hardening Against Malicious Inputs

DroidForge processes **untrusted, potentially hostile files**. The parser and extractor themselves are high-value targets:

1. **ZIP Bombs / Decompression Bombs:** Enforce strict per-entry and total uncompressed size caps, compression-ratio limits (e.g., flag > 100:1), and streaming bounded readers (`io::Read::take`) (`RECOMMENDED`).
2. **Zip Slip (Path Traversal, Snyk 2018):** Canonicalize every archive entry path, reject `..` segments, reject absolute paths (`/`, `C:\`), and verify the resolved destination starts with the canonical extraction root (`VERIFIED` / `RECOMMENDED`).
3. **Symlink Extraction Attacks:** **Never** create symlinks or hardlinks when extracting untrusted archives; skip or reject symlink entries (`RECOMMENDED`).
4. **Malicious Filenames:** Strip/reject NUL bytes, control characters, Windows reserved names (`CON`, `PRN`, `NUL`), and excessive path lengths (`RECOMMENDED`).
5. **Parser Exploits (AXML/DEX/ELF):** Use memory-safe Rust parsers with strict bounds checking, integer-overflow checks (`checked_add`), and recursion depth limits (`RECOMMENDED`).
6. **BadPack Header Tampering (Unit 42, 2024):** Detect mismatches between ZIP Local File Headers and Central Directory Headers, invalid compression methods with `STORE`, and unindexed trailing data; **report them as `HIGH` risk findings** rather than silently crashing (`VERIFIED` / `RECOMMENDED`).
7. **Resource Exhaustion:** Enforce timeouts, memory budgets, and file-count caps per archive (`RECOMMENDED`).
8. **Malicious Build Scripts:** Never auto-execute `build.gradle`, `Makefile`, or shell hooks from untrusted ZIPs during `identify`, `extract`, or `scan` (`RECOMMENDED`).
9. **Scanner Sandbox Escapes:** Run external tools (`apktool`, `jadx`, `clamscan`) with minimal privileges, isolated temp directories, and no shell interpolation (`Command::new` with explicit args, never `sh -c`) (`RECOMMENDED`).
10. **Credential & Signing-Key Leaks:** Never log keystore passwords, VT API keys, or key material; read secrets from env vars or OS keyring, zeroize sensitive buffers (`zeroize` crate), and redact in JSON/HTML reports (`RECOMMENDED`).
