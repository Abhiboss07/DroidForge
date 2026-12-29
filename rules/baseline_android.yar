/*
 * DroidForge Baseline Android YARA-X Ruleset
 * License: Apache-2.0
 * Author: DroidForge Project
 * Date: 2026-12-29
 *
 * Notice: These rules detect static indicators and harmless test patterns.
 * A match on a heuristic rule does NOT by itself prove an application is malicious.
 */

rule DroidForge_EICAR_Harmless_Test
{
    meta:
        id = "DF-YARA-001"
        description = "Detects the standard harmless EICAR antivirus test string"
        author = "DroidForge Project"
        date = "2026-12-29"
        severity = "malicious"
        rationale = "Industry-standard benign test pattern for verifying AV/YARA pipelines"
        false_positives = "Security test suites and documentation containing the EICAR string"

    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        $eicar
}

rule DroidForge_Android_Dynamic_Dex_And_Su_Execution
{
    meta:
        id = "DF-YARA-002"
        description = "Co-occurring dynamic DEX loading, root su binary paths, and process execution APIs"
        author = "DroidForge Project"
        date = "2026-12-29"
        severity = "suspicious"
        rationale = "Requires multiple co-occurring indicators commonly seen in privilege-escalating droppers"
        false_positives = "Root management utilities, developer terminals, and security research tools"

    strings:
        $dex1 = "dalvik/system/DexClassLoader" ascii
        $dex2 = "dalvik/system/InMemoryDexClassLoader" ascii
        $su1 = "/system/bin/su" ascii
        $su2 = "/system/xbin/su" ascii
        $exec1 = "java/lang/Runtime;->exec" ascii
        $exec2 = "java/lang/ProcessBuilder" ascii

    condition:
        any of ($dex*) and any of ($su*) and any of ($exec*)
}

rule DroidForge_Android_Accessibility_Overlay_Abuse_Pattern
{
    meta:
        id = "DF-YARA-003"
        description = "Co-occurring AccessibilityService global action APIs with overlay window flags"
        author = "DroidForge Project"
        date = "2026-12-29"
        severity = "suspicious"
        rationale = "Common indicator in Android banking trojans and credential-harvesting overlays"
        false_positives = "Legitimate accessibility helpers, screen readers, and UI automation apps"

    strings:
        $acc1 = "android/accessibilityservice/AccessibilityService" ascii
        $acc2 = "performGlobalAction" ascii
        $ovl1 = "TYPE_APPLICATION_OVERLAY" ascii
        $ovl2 = "android.permission.SYSTEM_ALERT_WINDOW" ascii

    condition:
        all of ($acc*) and any of ($ovl*)
}

rule DroidForge_Android_Embedded_ELF_Header
{
    meta:
        id = "DF-YARA-004"
        description = "Detects ELF executable header inside scanned non-standard payload"
        author = "DroidForge Project"
        date = "2026-12-29"
        severity = "pua"
        rationale = "Useful when scanning extracted assets or DEX payloads for hidden native binaries"
        false_positives = "Expected on legitimate .so files inside lib/<abi>/; context-filtered by scanner"

    strings:
        $elf = { 7F 45 4C 46 }

    condition:
        $elf at 0
}
