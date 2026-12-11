# Multi Verse RS v2.0.0

Native **Rust** Windows application for running installed or portable Windows apps inside isolated clone profiles (`USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `HOME`, `TEMP`, `TMP`), with **bilingual English / Vietnamese** UI, **Desktop shortcuts (`.lnk`)**, and **per-clone PIN / Windows Hello** lock.

100% compatible with existing runtime data at `%LOCALAPPDATA%\SecureVault`.

## Features

- **Isolated Clone Profiles**: Run multiple independent instances of Windows apps (e.g. multiple Zalo accounts) with isolated user data.
- **1-Click Desktop Shortcuts (`.lnk`)**:
  - Native Win32 COM (`IShellLinkW` + `IPersistFile`) & `SHGetKnownFolderPath(FOLDERID_Desktop)` (supports OneDrive Desktop and Unicode names).
  - Auto-converts custom icons (`.png`, `.jpg`, `.webp`, `.bmp`, `.svg`) into multi-size `.ico` and refreshes Windows Explorer icon cache.
  - Auto-syncs shortcuts on **Rename**, **Change Icon**, **Bind `.exe`**, and auto-removes on **Remove**.
- **Per-Clone Security Lock (PIN / Windows Hello)**:
  - **No Lock**: Double-clicking the Desktop shortcut launches the clone directly (headless, instant, no main window).
  - **PIN Lock**: Opens a compact themed PIN popup (supports per-clone custom PIN or shared Vault PIN).
  - **Windows Hello**: Triggers native WinRT `UserConsentVerifier` (fingerprint / face / Windows PIN), with automatic fallback to PIN if Windows Hello is unavailable.
- **Bilingual (VI / EN) & 3 Themes**: Instant `VI / EN` switcher in the title bar and Settings, plus Light, Dark, and Blur Glass themes.

## Build & Test

```powershell
cargo test
.\release_build.bat
```

## CLI Arguments

- `"Multi Verse RS.exe" --launch-app "<app_id>"`: Launch clone `<app_id>` directly (prompts PIN / Windows Hello if locked).
- `"Multi Verse RS.exe" --embed-icon "<target.exe>" "<icon.ico>"`: Embed `.ico` into a Windows `.exe` PE resource table.
