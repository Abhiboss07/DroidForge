# DroidForge Phase 1 Dependency & Licensing Inventory

**Last Updated:** 2026-12-29  
**Project License:** Apache-2.0 (`droidforge-core`, `droidforge-cli`)

---

## 1. Linked Rust Crate Dependencies (Phase 1)

| Crate | Purpose | License | Linking | Status |
|---|---|---|---|---|
| `clap` | CLI argument parsing | `MIT OR Apache-2.0` | Static (Rust) | Compatible |
| `serde` / `serde_json` | JSON serialization | `MIT OR Apache-2.0` | Static (Rust) | Compatible |
| `infer` | Magic-byte file detection | `MIT` | Static (Rust) | Compatible |
| `zip` (`deflate`) | ZIP central-directory reading & DEFLATE decompression | `MIT` | Static (Rust) | Compatible |
| `sevenz-rust2` | Pure-Rust 7z archive decompression | `Apache-2.0` | Static (Rust) | Compatible |
| `goblin` | PE/ELF/Mach-O header identification | `MIT` | Static (Rust) | Compatible |
| `sha2` | Streaming SHA-256 hashing | `MIT OR Apache-2.0` | Static (Rust) | Compatible |
| `hex` | Hex encoding | `MIT OR Apache-2.0` | Static (Rust) | Compatible |
| `thiserror` | Error types | `MIT OR Apache-2.0` | Static (Rust) | Compatible |
| `anyhow` | CLI error handling | `MIT OR Apache-2.0` | Static (Rust) | Compatible |
| `chrono` | UTC ISO-8601 timestamps | `MIT OR Apache-2.0` | Static (Rust) | Compatible |
| `libc` | Unix `statvfs` disk preflight & `O_NOFOLLOW` | `MIT OR Apache-2.0` | Static (Rust) | Compatible |
| `yara-x` | Pure-Rust YARA pattern-matching engine | `BSD-3-Clause` | Static (Rust) | Compatible (preserve BSD-3-Clause notice) |

*(Exact transitive dependency licenses will be verified via `cargo metadata` / `cargo-license`.)*

---

## 2. External Tools Probed by `doctor` (Not Linked, Not Bundled)

| External Tool | License | Invocation Model | Legal / Distribution Note |
|---|---|---|---|
| `java` (OpenJDK) | GPL-2.0 w/ Classpath Exception | `PATH` / `JAVA_HOME` probe only | User-installed system dependency. |
| `apksigner` | Android SDK License (`apksig` is Apache-2.0) | `PATH` / `ANDROID_HOME` probe | **Do not redistribute** proprietary Android SDK binaries. |
| `bundletool` | Apache-2.0 | `PATH` / config probe | User-installed; compatible if redistributed with notice. |
| `apktool` | Apache-2.0 | `PATH` probe | User-installed. |
| `jadx` | Apache-2.0 | `PATH` probe | User-installed. |
| `clamscan` / `clamdscan` | **GPL-2.0** | Out-of-process probe only | **FLAG FOR LEGAL REVIEW** if ever bundled in an installer/container. Running user-installed `clamscan` as a separate CLI process avoids static linking, but distribution packaging (e.g., containers/installers) still requires GPL-2.0 compliance review. |
| `7z` (7-Zip / p7zip) | LGPL-2.1+ / BSD | `PATH` probe | User-installed. |
| `unrar` (RARLAB) | **Non-Free / GPL-Incompatible** | `PATH` probe | **NEVER bundle or redistribute.** User-installed optional tool only. |
