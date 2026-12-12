<div align="center">

# Multi Verse RS `v2.1.7`

**Run multiple isolated clones of any Windows application — rebuilt in pure Rust.**

[English](README.md) · [Tiếng Việt](README-vn.md)

[![Version](https://img.shields.io/badge/version-2.1.7-2563eb.svg)](https://github.com/toanbbpro/MultiVerse-RS/releases)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange.svg)](https://www.rust-lang.org/)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0078d4.svg)](#)
[![License](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-d97706.svg)](LICENSE)

</div>

---

## ✨ Features

- **Isolated Clone Environments**: Launch multiple independent instances of installed or portable Windows apps (e.g., multiple Zalo accounts) with completely isolated `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `HOME`, `TEMP`, and `TMP` folders.
- **1-Click Desktop Shortcuts (`.lnk`)**:
  - Creates native Windows shortcuts via Win32 COM (`IShellLinkW` + `IPersistFile`) and detects the real Desktop folder (including OneDrive Desktop via `SHGetKnownFolderPath`).
  - Automatically converts custom icons (`.png`, `.jpg`, `.webp`, `.bmp`, `.svg`) to multi-resolution `.ico` (`256/64/48/32/16px`) and refreshes Windows Explorer's icon cache.
  - Auto-syncs Desktop shortcuts on **Rename**, **Change Icon**, **Bind `.exe`**, and auto-cleans them on **Remove**.
- **Per-Clone Security Lock (PIN & Windows Hello)**:
  - **Unlocked**: Double-clicking a Desktop shortcut launches the clone directly (headless, instant, no main window).
  - **PIN Lock**: Opens a compact themed PIN prompt (supports a custom PIN per clone or the shared Vault PIN).
  - **Windows Hello**: Triggers the native Windows Hello consent dialog (fingerprint / face / Windows PIN via WinRT `UserConsentVerifier`), with automatic PIN fallback if Windows Hello is unavailable.
  - Optional enforcement when launching from inside the main app (`require_in_app`).
- **Vault Security & Data Protection**:
  - Master PIN protected with PBKDF2-HMAC-SHA256 (120,000 iterations, constant-time verification) + 12-character recovery code rotation.
  - File encryption (`.svpkg`) and data backup with SHA-256 manifest.
  - 100% compatible with existing runtime data in `%LOCALAPPDATA%\SecureVault`.
- **Installed App Scanner & Custom Icons**:
  - Scans Windows Registry (`HKLM`/`HKCU` Uninstall) & Start Menu shortcuts in a background thread.
  - High-resolution `.exe` icon extraction (`SHGetImageList` Jumbo/ExtraLarge) and direct `.ico` PE resource embedding (`BeginUpdateResourceW`).
- **Bilingual UI & 3 Themes**: Instant **`VI / EN`** switcher in the title bar and Settings, plus **Light**, **Dark**, and **Blur Glass** themes.
- **Built-in Auto-Update (`.msi`)**: Background check against GitHub Releases via native Windows WinHTTP (zero extra network crates); downloads the latest `.msi` and launches `msiexec /passive` to upgrade in place while preserving all clones & PIN data.

---

## 🛠 Tech Stack

| Layer | Technology |
|---|---|
| Language | **Rust** (Edition 2021, LTO + stripped single binary ~6.9 MB, zero external DLLs) |
| Native GUI | **`eframe` / `egui` 0.31** (`glow` OpenGL) + system `Segoe UI` Unicode fonts |
| Windows APIs | **`windows` 0.58** (Win32 COM `IShellLinkW`, `IPersistFile`, `SHGetKnownFolderPath`, `SHGetImageList`, Registry, PE Resource Updater) |
| Biometrics | **WinRT `Windows.Security.Credentials.UI.UserConsentVerifier`** (Native Windows Hello) |
| Cryptography | **`pbkdf2`**, **`hmac`**, **`sha2`**, **`subtle`**, **`rand`** |
| Graphics & Dialogs | **`image`**, **`resvg`** (SVG rendering), **`rfd`** (native Windows file/folder dialogs) |
| Installer & CI/CD | **WiX Toolset v5** (`.msi`) + **GitHub Actions** auto-release on `v*` tags |

---

## 🚀 Build & Usage

### Build from source
```powershell
# Run integration & unit tests
cargo test

# Build release executable, embed app icon & sync assets to dist\Multi Verse RS\
.\release_build.bat
```

### Automated `.msi` Release (GitHub Actions)
Push any `v*` tag to trigger `.github/workflows/release-msi.yml`, which runs tests, builds the release binary, packages `MultiVerseRS_<tag>_x64.msi` with WiX v5, and publishes a GitHub Release:
```powershell
git tag v2.1.7
git push origin v2.1.7
```

### CLI Arguments
- `"Multi Verse RS.exe" --launch-app "<app_id>"` — Launch clone `<app_id>` directly (prompts PIN / Windows Hello if locked).
- `"Multi Verse RS.exe" --runtime-dir "<dir>"` — Override runtime data directory (default: `%LOCALAPPDATA%\SecureVault`).
- `"Multi Verse RS.exe" --embed-icon "<target.exe>" "<icon.ico>"` — Embed a `.ico` file into a Windows `.exe` PE resource table.

---

## 📄 License

Licensed under the **[PolyForm Noncommercial License 1.0.0](LICENSE)** (`PolyForm-Noncommercial-1.0.0`). Free for personal and noncommercial use; commercial use is prohibited without permission.

`Required Notice: Copyright (c) 2026 toanbbpro (https://github.com/toanbbpro/MultiVerse-RS)`

---

## ⭐ Star History

<a href="https://www.star-history.com/#toanbbpro/MultiVerse-RS&Date">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=toanbbpro/MultiVerse-RS&type=Date&theme=dark" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/svg?repos=toanbbpro/MultiVerse-RS&type=Date" />
   <img alt="Star History Chart" src="https://api.star-history.com/svg?repos=toanbbpro/MultiVerse-RS&type=Date" />
 </picture>
</a>
