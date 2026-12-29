# 09 — Open-Source Licensing & Distribution Analysis

**Research Date:** 2026-12-29

---

## 1. Project License Options Comparison

| License | Type | Commercial Use | Patent Grant | Copyleft Risk | Verdict for DroidForge |
|---|---|---|---|---|---|
| **Apache-2.0** | Permissive | Yes | **Explicit** | None | **RECOMMENDED** |
| **MIT** | Permissive | Yes | Implicit only | None | Good, but weaker patent clarity |
| **GPL-3.0** | Strong Copyleft | Yes (must share source) | Explicit | High — blocks proprietary/commercial SDK embedding | **Not recommended** for reusable core |

**Recommendation:** License `droidforge-core` and `droidforge-cli` under **Apache-2.0** (or `MIT OR Apache-2.0` dual-license, standard in Rust) (`RECOMMENDED`).

---

## 2. Dependency License Audit & Compatibility

| Component / Tool | License | Linking Model | Compatibility with Apache-2.0 Core |
|---|---|---|---|
| `clap`, `serde`, `tokio`, `infer`, `zip`, `goblin`, `tracing`, `rusqlite` | MIT / Apache-2.0 | Static Rust crate | **Fully compatible** (`VERIFIED`) |
| `sevenz-rust2` | Apache-2.0 | Static Rust crate | **Fully compatible** (`VERIFIED`) |
| `yara-x` | BSD-3-Clause | Static Rust crate | **Fully compatible** (preserve copyright notice) (`VERIFIED`) |
| `uniffi` | MPL-2.0 | Build/bindings | **Compatible** (file-level weak copyleft; keep UniFFI files untouched) (`VERIFIED`) |
| `bundletool`, `Apktool`, `JADX`, `Androguard`, `APKEditor`, `Bubblewrap` | Apache-2.0 | External CLI subprocess | **Compatible** (`VERIFIED`) |
| `apksigner` (SDK Build-Tools) | Android SDK License (`apksig` is Apache-2.0) | User-installed external CLI | **Compatible** (do not redistribute proprietary SDK binaries) (`VERIFIED`) |
| `ClamAV` (`libclamav` / `clamscan`) | **GPL-2.0** | **External subprocess/socket ONLY** | **Safe ONLY if out-of-process**; do NOT statically link `libclamav` (`VERIFIED` / `RECOMMENDED`) |
| `MobSF`, `Quark Engine`, `APKiD`, `Exodus` | **GPL-3.0** / **AGPL-3.0** | **Optional external subprocess/API ONLY** | **Safe ONLY if out-of-process**; never bundle into core (`VERIFIED` / `RECOMMENDED`) |
| `unrar` (RARLAB) | **Proprietary / Non-Free** (GPL-incompatible) | **External user-installed CLI ONLY** | **NEVER bundle** RARLAB source/binaries in repo (`VERIFIED`) |
| VirusTotal Public API v3 | Proprietary ToS (Non-commercial) | User-supplied API key | User-managed; clearly warn against commercial use (`VERIFIED`) |

---

## 3. Multi-Platform Distribution Strategy

1. **CachyOS / Arch Linux:**
   - Publish `droidforge` (builds from source via `cargo`) and `droidforge-bin` (pre-built x86_64/aarch64 GitHub release binary) to the **AUR** (`PKGBUILD`). Declare `java-runtime`, `clamav`, `p7zip`, `android-sdk-build-tools` as `optdepends`.
2. **Debian / Ubuntu:**
   - Build `.deb` packages in CI (e.g., `cargo-deb`) and host an APT repository or GitHub Release `.deb` assets. Keep core free of `non-free` dependencies (`unrar` remains optional `Suggests:`).
3. **Fedora:**
   - Build `.rpm` packages (e.g., `cargo-generate-rpm`) and publish via Fedora **COPR** + GitHub Releases.
4. **Windows:**
   - Ship signed/checksummed `x86_64-pc-windows-msvc` `.zip` archives on GitHub Releases, plus **Scoop** and **Winget** manifests.
5. **Rust Developers:**
   - `cargo install droidforge-cli` via `crates.io`.
