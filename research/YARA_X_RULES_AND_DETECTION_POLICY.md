# YARA-X Rules & Detection Policy

**Date:** 2026-12-29  
**Engine:** `yara-x` (`BSD-3-Clause`, VirusTotal pure-Rust YARA engine)  
**Bundled Ruleset:** `rules/baseline_android.yar` (`Apache-2.0`, self-authored)

---

## 1. Rule Provenance & Licensing Policy
1. All bundled rules in `rules/` must be self-authored or permissively licensed (`Apache-2.0` / `MIT` / `BSD-3-Clause`) with explicit `meta` fields (`id`, `description`, `author`, `date`, `severity`, `rationale`, `false_positives`).
2. Proprietary or unclear-license YARA feeds are never bundled. Users may supply their own local rules via `--yara <DIR>` or `$XDG_DATA_HOME/droidforge/rules/`.

## 2. Verdict Aggregation Policy
DroidForge never outputs `"CLEAN"`, `"SAFE"`, or `"100% Virus-Free"`.

| Verdict | Trigger Condition |
|---|---|
| `MALICIOUS_MATCH` | YARA-X rule with `meta.severity = "malicious"` / `"critical"` OR ClamAV `FOUND` signature match |
| `SUSPICIOUS` | YARA-X rule with `meta.severity = "suspicious"` / `"high"` OR high-risk structural anomaly (`BADPACK_STORE_SIZE_MISMATCH`, `DEX_AND_ZIP_POLYGLOT`, dangerous permission cluster) |
| `POTENTIALLY_UNWANTED` | YARA-X rule with `meta.severity = "pua"` / `"medium"` (outside expected `lib/*.so` context) OR manifest hygiene flags (`debuggable=true`, `usesCleartextTraffic=true`) |
| `INCOMPLETE_ANALYSIS` | Timeout, truncated/corrupted archive, size/entry cap exceeded, or unreadable file when no higher-severity match occurred |
| `NO_KNOWN_THREATS_FOUND` | Zero matches across all completed layers (always includes static-analysis limitation disclaimer) |

## 3. Known Limitations & False-Positive Controls
- Static YARA-X rules cannot decrypt runtime-packed DEX payloads.
- `DroidForge_Android_Embedded_ELF_Header` (`DF-YARA-004`) is suppressed on legitimate `lib/<abi>/*.so` entries inside APKs so normal native libraries do not trigger false positives.
- Heuristic findings alone never escalate to `MALICIOUS_MATCH`.
