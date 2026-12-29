use crate::guard::strip_extended_length_prefix;
use crate::vault::shortcut::{
    create_windows_lnk, get_desktop_dir, remove_windows_lnk, resolve_launcher_command,
    resolve_shortcut_icon, resolve_shortcut_lnk_path, ShortcutSpec,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultAppRecord {
    pub app_id: String,
    pub name: String,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub exe_path: String,
    #[serde(default)]
    pub installer_path: String,
    #[serde(default)]
    pub install_dir: String,
    #[serde(default)]
    pub profile_dir: String,
    #[serde(default)]
    pub args: String,
    #[serde(default = "default_status")]
    pub status: String,
    #[serde(default)]
    pub auto_launch_on_open: bool,
    #[serde(default)]
    pub auto_start_windows: bool,
    #[serde(default)]
    pub desktop_shortcut_path: String,
}

fn default_mode() -> String {
    "app".into()
}
fn default_status() -> String {
    "ready".into()
}

/// Enriched view of a clone app returned to the UI & controller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultAppView {
    pub record: VaultAppRecord,
    pub running: bool,
    pub exe_exists: bool,
    pub desktop_shortcut_exists: bool,
    pub lock_mode: String,
    pub lock_require_in_app: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchResult {
    pub app_id: String,
    pub name: String,
    pub pid: u32,
    pub profile_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterAppResult {
    pub app: VaultAppRecord,
    pub message: String,
}

pub struct SandboxAppManager {
    pub root_dir: PathBuf,
    pub installed_dir: PathBuf,
    pub profiles_dir: PathBuf,
    pub installers_dir: PathBuf,
    pub registry_file: PathBuf,
    pub desktop_dir_override: Option<PathBuf>,
    pub runtime_dir_override: Option<PathBuf>,
    active_procs: HashMap<String, Child>,
}

impl SandboxAppManager {
    const INSTALLER_HINTS: &'static [&'static str] = &["setup", "install", "installer", "unins"];

    pub fn new(apps_root_dir: impl AsRef<Path>) -> Self {
        let root = apps_root_dir.as_ref();
        let _ = fs::create_dir_all(root);
        let root_dir = fs::canonicalize(root)
            .map(strip_extended_length_prefix)
            .unwrap_or_else(|_| root.to_path_buf());
        let installed_dir = root_dir.join("installed");
        let profiles_dir = root_dir.join("profiles");
        let installers_dir = root_dir.join("installers");
        let registry_file = root_dir.join("apps_registry.json");

        let _ = fs::create_dir_all(&installed_dir);
        let _ = fs::create_dir_all(&profiles_dir);
        let _ = fs::create_dir_all(&installers_dir);

        Self {
            root_dir,
            installed_dir,
            profiles_dir,
            installers_dir,
            registry_file,
            desktop_dir_override: None,
            runtime_dir_override: None,
            active_procs: HashMap::new(),
        }
    }

    pub fn load_registry(&self) -> Vec<VaultAppRecord> {
        if !self.registry_file.is_file() {
            return Vec::new();
        }
        let Ok(raw) = fs::read_to_string(&self.registry_file) else {
            return Vec::new();
        };
        serde_json::from_str::<Vec<VaultAppRecord>>(raw.trim_start_matches('\u{feff}')).unwrap_or_default()
    }

    pub fn save_registry(&self, items: &[VaultAppRecord]) -> Result<(), String> {
        let json = serde_json::to_string_pretty(items).map_err(|e| e.to_string())?;
        fs::write(&self.registry_file, json).map_err(|e| e.to_string())
    }

    pub fn slugify(name: &str) -> String {
        let mut out = String::new();
        let mut prev_underscore = false;
        for ch in name.trim().chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                out.push(ch.to_ascii_lowercase());
                prev_underscore = false;
            } else if !prev_underscore && !out.is_empty() {
                out.push('_');
                prev_underscore = true;
            }
        }
        let trimmed = out.trim_matches('_').to_string();
        if trimmed.is_empty() {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            format!("app_{}", secs)
        } else {
            trimmed
        }
    }

    fn windows_run_value_name(app_id: &str) -> String {
        format!("SecureVault_Auto_{}", app_id)
    }

    fn sync_windows_startup(&self, app_id: &str, exe_path: &str, enabled: bool) {
        #[cfg(windows)]
        {
            use windows::core::HSTRING;
            use windows::Win32::Foundation::ERROR_SUCCESS;
            use windows::Win32::System::Registry::{
                RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
                HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ,
            };

            let subkey = HSTRING::from(r"Software\Microsoft\Windows\CurrentVersion\Run");
            let val_name = HSTRING::from(Self::windows_run_value_name(app_id));
            let mut hkey = HKEY::default();
            if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, &subkey, 0, KEY_SET_VALUE, &mut hkey) }
                != ERROR_SUCCESS
            {
                return;
            }
            if enabled && !exe_path.is_empty() {
                let (launcher_exe, args, _) =
                    resolve_launcher_command(app_id, self.runtime_dir_override.as_deref());
                let cmd = format!("\"{}\" {}", launcher_exe, args);
                let mut wide: Vec<u16> = cmd.encode_utf16().collect();
                wide.push(0);
                let bytes = unsafe {
                    std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2)
                };
                let _ = unsafe { RegSetValueExW(hkey, &val_name, 0, REG_SZ, Some(bytes)) };
            } else {
                let _ = unsafe { RegDeleteValueW(hkey, &val_name) };
            }
            let _ = unsafe { RegCloseKey(hkey) };
        }
        #[cfg(not(windows))]
        {
            let _ = (app_id, exe_path, enabled);
        }
    }

    /// Builds the completely isolated per-clone environment (`APPDATA`, `LOCALAPPDATA`, `USERPROFILE`, `HOME`, `TEMP`, `TMP`).
    pub fn build_isolated_env(&self, app_id: &str) -> HashMap<String, String> {
        let profile_root = self.profiles_dir.join(app_id);
        let roaming = profile_root.join("AppData").join("Roaming");
        let local = profile_root.join("AppData").join("Local");
        let temp_dir = local.join("Temp");
        let docs_dir = profile_root.join("Documents");

        for d in [&roaming, &local, &temp_dir, &docs_dir] {
            let _ = fs::create_dir_all(d);
        }

        const OVERRIDE_KEYS: &[&str] = &[
            "APPDATA",
            "LOCALAPPDATA",
            "USERPROFILE",
            "HOME",
            "TEMP",
            "TMP",
            "SECUREVAULT_SANDBOX",
            "SECUREVAULT_APP_ID",
        ];

        // Windows env keys are case-insensitive; remove any case variant before inserting
        // so `CreateProcessW` never receives duplicate keys (e.g. `Temp` + `TEMP`).
        let mut map: HashMap<String, String> = env::vars()
            .filter(|(k, _)| !OVERRIDE_KEYS.iter().any(|ov| k.eq_ignore_ascii_case(ov)))
            .collect();
        map.insert("APPDATA".into(), roaming.to_string_lossy().to_string());
        map.insert("LOCALAPPDATA".into(), local.to_string_lossy().to_string());
        map.insert(
            "USERPROFILE".into(),
            profile_root.to_string_lossy().to_string(),
        );
        map.insert("HOME".into(), profile_root.to_string_lossy().to_string());
        map.insert("TEMP".into(), temp_dir.to_string_lossy().to_string());
        map.insert("TMP".into(), temp_dir.to_string_lossy().to_string());
        map.insert("SECUREVAULT_SANDBOX".into(), "1".into());
        map.insert("SECUREVAULT_APP_ID".into(), app_id.to_string());
        map
    }

    fn is_zalo_exe(exe_path: &Path) -> bool {
        exe_path
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case("zalo.exe"))
            .unwrap_or(false)
    }

    fn files_match_size_and_mtime(a: &Path, b: &Path) -> bool {
        let (Ok(ma), Ok(mb)) = (fs::metadata(a), fs::metadata(b)) else {
            return false;
        };
        if ma.len() != mb.len() {
            return false;
        }
        match (ma.modified(), mb.modified()) {
            (Ok(ta), Ok(tb)) => ta == tb,
            _ => false,
        }
    }

    /// Replaces a shadow `ZaloCap.exe` with the Multi Verse RS stub executable.
    /// On Windows, if the real `ZaloCap.exe` is currently running and locked, renames it aside
    /// to `ZaloCap.exe.old` (which Windows allows for running executables) and places the stub
    /// at `ZaloCap.exe` so the very next respawn uses the quiet stub.
    fn replace_zalocap_with_stub(stub_exe: &Path, dst: &Path) -> Result<bool, String> {
        if Self::files_match_size_and_mtime(stub_exe, dst) {
            return Ok(false);
        }
        if dst.exists() && fs::remove_file(dst).is_err() {
            let old_path = dst.with_file_name("ZaloCap.exe.old");
            let _ = fs::remove_file(&old_path);
            if fs::rename(dst, &old_path).is_err() {
                let alt_old = dst.with_file_name(format!("ZaloCap.exe.old.{}", std::process::id()));
                let _ = fs::remove_file(&alt_old);
                if fs::rename(dst, &alt_old).is_err() {
                    return Ok(false);
                }
            }
        }
        if let Some(parent) = dst.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::hard_link(stub_exe, dst).is_ok() {
            return Ok(true);
        }
        fs::copy(stub_exe, dst)
            .map(|_| true)
            .map_err(|e| format!("Không thể thay thế ZaloCap stub {}: {}", dst.display(), e))
    }

    /// Scans all `profiles/*/zalo_shadow` directories and ensures every `ZaloCap.exe`
    /// (including newly extracted versions from Zalo's own background auto-updater)
    /// is replaced with the quiet Multi Verse RS stub.
    pub fn patch_zalo_shadow_stubs_in_profiles(profiles_dir: &Path, stub_exe: &Path) -> usize {
        if !profiles_dir.is_dir() || !stub_exe.is_file() {
            return 0;
        }
        let mut patched = 0usize;
        let Ok(profile_entries) = fs::read_dir(profiles_dir) else {
            return 0;
        };
        for p_entry in profile_entries.flatten() {
            let shadow_root = p_entry.path().join("zalo_shadow");
            if !shadow_root.is_dir() {
                continue;
            }
            for entry in WalkDir::new(&shadow_root).max_depth(5).into_iter().flatten() {
                if !entry.file_type().is_file() {
                    continue;
                }
                let path = entry.path();
                let Some(fname) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if fname.eq_ignore_ascii_case("zalocap.exe") {
                    if let Ok(true) = Self::replace_zalocap_with_stub(stub_exe, path) {
                        patched += 1;
                    }
                } else if fname.to_ascii_lowercase().starts_with("zalocap.exe.old") {
                    let _ = fs::remove_file(path);
                }
            }
        }
        patched
    }

    fn sync_file_link_or_copy(src: &Path, dst: &Path) -> Result<(), String> {
        if Self::files_match_size_and_mtime(src, dst) {
            return Ok(());
        }
        if dst.exists() && fs::remove_file(dst).is_err() {
            // File changed; if locked by an already-running clone, keep the existing file.
            return Ok(());
        }
        if let Some(parent) = dst.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::hard_link(src, dst).is_ok() {
            return Ok(());
        }
        fs::copy(src, dst)
            .map(|_| ())
            .map_err(|e| format!("Không thể đồng bộ tệp {}: {}", dst.display(), e))
    }

    /// Creates/syncs a lightweight hardlink shadow of Zalo's install folder under the clone's
    /// profile and replaces `ZaloCap.exe` with Multi Verse RS itself (acting as a quiet idle stub).
    /// This prevents secondary Zalo instances from respawning `ZaloCap.exe` in a loop when
    /// primary Zalo already owns `ZaloCap`'s single-instance lock.
    fn prepare_zalo_shadow_exe(&self, app_id: &str, exe_path: &Path) -> Result<PathBuf, String> {
        let Some(source_root) = exe_path.parent() else {
            return Ok(exe_path.to_path_buf());
        };
        let Some(exe_name) = exe_path.file_name() else {
            return Ok(exe_path.to_path_buf());
        };
        let stub_exe = env::current_exe()
            .map(strip_extended_length_prefix)
            .map_err(|e| format!("Không thể xác định tệp thực thi Multi Verse RS: {}", e))?;

        let shadow_root = self.profiles_dir.join(app_id).join("zalo_shadow");
        if source_root == shadow_root {
            return Ok(exe_path.to_path_buf());
        }
        fs::create_dir_all(&shadow_root).map_err(|e| e.to_string())?;

        // Clean up stale top-level entries (e.g. old `Zalo-x.x.x` folders after Zalo updates).
        if let Ok(entries) = fs::read_dir(&shadow_root) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if !source_root.join(&name).exists() {
                    let p = entry.path();
                    if p.is_dir() {
                        let _ = fs::remove_dir_all(p);
                    } else {
                        let _ = fs::remove_file(p);
                    }
                }
            }
        }

        for entry in WalkDir::new(source_root).into_iter().flatten() {
            let src_path = entry.path();
            let Ok(rel) = src_path.strip_prefix(source_root) else {
                continue;
            };
            if rel.as_os_str().is_empty() {
                continue;
            }
            let dst_path = shadow_root.join(rel);
            if entry.file_type().is_dir() {
                let _ = fs::create_dir_all(&dst_path);
            } else if entry.file_type().is_file() {
                let is_zalocap = src_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .map(|s| s.eq_ignore_ascii_case("zalocap.exe"))
                    .unwrap_or(false);
                if is_zalocap {
                    let _ = Self::replace_zalocap_with_stub(&stub_exe, &dst_path)?;
                } else {
                    Self::sync_file_link_or_copy(src_path, &dst_path)?;
                }
            }
        }

        let shadow_exe = shadow_root.join(exe_name);
        if shadow_exe.is_file() {
            Ok(shadow_exe)
        } else {
            Ok(exe_path.to_path_buf())
        }
    }

    fn detect_mode(binary_path: &Path, requested_mode: &str) -> String {
        if matches!(requested_mode, "installer" | "app" | "portable_copy") {
            return requested_mode.to_string();
        }
        let suffix = binary_path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let stem_lower = binary_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if suffix == "msi"
            || Self::INSTALLER_HINTS
                .iter()
                .any(|h| stem_lower.contains(h))
        {
            "installer".into()
        } else {
            "app".into()
        }
    }

    fn scan_installed_executables(target_dir: &Path) -> Vec<PathBuf> {
        if !target_dir.is_dir() {
            return Vec::new();
        }
        let mut exes: Vec<(PathBuf, u64)> = Vec::new();
        for entry in WalkDir::new(target_dir).into_iter().flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let is_exe = p
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("exe"))
                .unwrap_or(false);
            if !is_exe {
                continue;
            }
            let low = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if ["unins", "setup", "update", "crashpad", "helper"]
                .iter()
                .any(|skip| low.contains(skip))
            {
                continue;
            }
            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
            exes.push((p.to_path_buf(), size));
        }
        exes.sort_by(|a, b| b.1.cmp(&a.1));
        exes.into_iter().map(|(p, _)| p).collect()
    }

    pub fn get_app(&self, app_id: &str) -> Option<VaultAppRecord> {
        self.load_registry()
            .into_iter()
            .find(|r| r.app_id == app_id)
    }

    pub fn list_apps(&mut self) -> Vec<VaultAppView> {
        let items = self.load_registry();
        items
            .into_iter()
            .map(|rec| {
                let running = self
                    .active_procs
                    .get_mut(&rec.app_id)
                    .map(|child| matches!(child.try_wait(), Ok(None)))
                    .unwrap_or(false);
                let exe_exists = !rec.exe_path.is_empty() && Path::new(&rec.exe_path).is_file();
                let desktop_shortcut_exists = !rec.desktop_shortcut_path.is_empty()
                    && Path::new(&rec.desktop_shortcut_path).is_file();
                VaultAppView {
                    record: rec,
                    running,
                    exe_exists,
                    desktop_shortcut_exists,
                    lock_mode: "none".into(),
                    lock_require_in_app: false,
                }
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn install_or_register(
        &mut self,
        binary_path: impl AsRef<Path>,
        display_name: &str,
        mode: &str,
        silent_install: bool,
        args: &str,
        auto_launch_on_open: bool,
        auto_start_windows: bool,
    ) -> Result<RegisterAppResult, String> {
        let src = fs::canonicalize(binary_path.as_ref())
            .map(strip_extended_length_prefix)
            .unwrap_or_else(|_| binary_path.as_ref().to_path_buf());
        if !src.is_file() {
            return Err(format!(
                "Không tìm thấy tệp thực thi hoặc bộ cài: {}",
                src.display()
            ));
        }

        let resolved_mode = Self::detect_mode(&src, mode);
        let fallback_stem = src
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("App")
            .to_string();
        let label = if display_name.trim().is_empty() {
            fallback_stem
        } else {
            display_name.trim().to_string()
        };
        let app_id = Self::slugify(&label);
        let target_install_dir = self.installed_dir.join(&app_id);
        let _ = fs::create_dir_all(&target_install_dir);
        let env_map = self.build_isolated_env(&app_id);

        let mut registry = self.load_registry();
        let existing_idx = registry.iter().position(|r| r.app_id == app_id);
        let existing_row = existing_idx.map(|i| registry[i].clone());
        let preserved_shortcut = existing_row
            .as_ref()
            .map(|r| r.desktop_shortcut_path.clone())
            .unwrap_or_default();

        if resolved_mode == "installer" {
            let file_name = src
                .file_name()
                .ok_or_else(|| "Tên tệp bộ cài không hợp lệ.".to_string())?;
            let cached_installer = self.installers_dir.join(file_name);
            if src != cached_installer {
                fs::copy(&src, &cached_installer).map_err(|e| e.to_string())?;
            }

            let is_msi = cached_installer
                .extension()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("msi"))
                .unwrap_or(false);

            let mut cmd = if is_msi {
                let mut c = Command::new("msiexec");
                c.arg("/i")
                    .arg(&cached_installer)
                    .arg(format!("TARGETDIR={}", target_install_dir.display()))
                    .arg(format!("INSTALLDIR={}", target_install_dir.display()));
                if silent_install {
                    c.arg("/qn");
                }
                c
            } else {
                let mut c = Command::new(&cached_installer);
                if silent_install {
                    c.args(["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"])
                        .arg(format!("/DIR={}", target_install_dir.display()));
                }
                c
            };

            cmd.current_dir(&self.installers_dir)
                .env_clear()
                .envs(&env_map);

            let mut child = cmd
                .spawn()
                .map_err(|e| format!("Không thể khởi chạy bộ cài: {}", e))?;
            let mut detected_exe = String::new();
            if silent_install {
                let _ = child.wait();
                if let Some(first) = Self::scan_installed_executables(&target_install_dir).first() {
                    detected_exe = first.to_string_lossy().to_string();
                }
            }

            let record = VaultAppRecord {
                app_id: app_id.clone(),
                name: label.clone(),
                mode: "installer".into(),
                exe_path: detected_exe.clone(),
                installer_path: cached_installer.to_string_lossy().to_string(),
                install_dir: target_install_dir.to_string_lossy().to_string(),
                profile_dir: self.profiles_dir.join(&app_id).to_string_lossy().to_string(),
                args: args.trim().to_string(),
                status: if detected_exe.is_empty() {
                    "installer_started".into()
                } else {
                    "installed".into()
                },
                auto_launch_on_open: auto_launch_on_open
                    || existing_row
                        .as_ref()
                        .map(|r| r.auto_launch_on_open)
                        .unwrap_or(false),
                auto_start_windows: auto_start_windows
                    || existing_row
                        .as_ref()
                        .map(|r| r.auto_start_windows)
                        .unwrap_or(false),
                desktop_shortcut_path: preserved_shortcut,
            };

            if let Some(idx) = existing_idx {
                registry[idx] = record.clone();
            } else {
                registry.push(record.clone());
            }
            self.save_registry(&registry)?;
            if record.auto_start_windows && !record.exe_path.is_empty() {
                self.sync_windows_startup(&app_id, &record.exe_path, true);
            }

            let message = if !detected_exe.is_empty() {
                format!("Đã cài đặt xong và phát hiện tệp chạy: {}", detected_exe)
            } else {
                format!(
                    "Đã khởi chạy trình cài đặt. Hãy chọn thư mục cài đặt: {} (sau đó bấm 'Gắn .exe' để chọn tệp chạy chính).",
                    target_install_dir.display()
                )
            };
            return Ok(RegisterAppResult {
                app: record,
                message,
            });
        }

        let exe_to_run = if resolved_mode == "portable_copy" {
            let fname = src
                .file_name()
                .ok_or_else(|| "Tên tệp không hợp lệ.".to_string())?;
            let copied = target_install_dir.join(fname);
            if src != copied {
                fs::copy(&src, &copied).map_err(|e| e.to_string())?;
            }
            copied
        } else {
            src
        };

        let record = VaultAppRecord {
            app_id: app_id.clone(),
            name: label.clone(),
            mode: resolved_mode,
            exe_path: exe_to_run.to_string_lossy().to_string(),
            installer_path: String::new(),
            install_dir: exe_to_run
                .parent()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default(),
            profile_dir: self.profiles_dir.join(&app_id).to_string_lossy().to_string(),
            args: args.trim().to_string(),
            status: "ready".into(),
            auto_launch_on_open: auto_launch_on_open
                || existing_row
                    .as_ref()
                    .map(|r| r.auto_launch_on_open)
                    .unwrap_or(false),
            auto_start_windows: auto_start_windows
                || existing_row
                    .as_ref()
                    .map(|r| r.auto_start_windows)
                    .unwrap_or(false),
            desktop_shortcut_path: preserved_shortcut,
        };

        if let Some(idx) = existing_idx {
            registry[idx] = record.clone();
        } else {
            registry.push(record.clone());
        }
        self.save_registry(&registry)?;
        if record.auto_start_windows {
            self.sync_windows_startup(&app_id, &record.exe_path, true);
        }

        Ok(RegisterAppResult {
            app: record,
            message: format!("Đã thêm '{}' vào Multi Verse RS.", label),
        })
    }

    pub fn rename_app(
        &mut self,
        app_id: &str,
        new_display_name: &str,
        custom_icon_path: &str,
        icons_cache_dir: &Path,
        fallback_app_ico: Option<&Path>,
    ) -> Result<VaultAppRecord, String> {
        let cleaned = new_display_name.trim();
        if cleaned.is_empty() {
            return Err("Tên hiển thị không được để trống.".into());
        }
        let mut registry = self.load_registry();
        let Some(row) = registry.iter_mut().find(|r| r.app_id == app_id) else {
            return Err(format!("Không tìm thấy ứng dụng: {}", app_id));
        };
        row.name = cleaned.to_string();
        let had_shortcut = !row.desktop_shortcut_path.is_empty()
            && Path::new(&row.desktop_shortcut_path).is_file();
        let updated = row.clone();
        self.save_registry(&registry)?;

        if had_shortcut {
            let _ = self.create_desktop_shortcut(
                app_id,
                custom_icon_path,
                icons_cache_dir,
                fallback_app_ico,
            );
            return self
                .get_app(app_id)
                .ok_or_else(|| format!("Không tìm thấy ứng dụng: {}", app_id));
        }
        Ok(updated)
    }

    pub fn update_startup_options(
        &mut self,
        app_id: &str,
        auto_launch_on_open: Option<bool>,
        auto_start_windows: Option<bool>,
    ) -> Result<VaultAppRecord, String> {
        let mut registry = self.load_registry();
        let Some(row) = registry.iter_mut().find(|r| r.app_id == app_id) else {
            return Err(format!("Không tìm thấy ứng dụng: {}", app_id));
        };
        if let Some(v) = auto_launch_on_open {
            row.auto_launch_on_open = v;
        }
        if let Some(v) = auto_start_windows {
            if v && row.exe_path.trim().is_empty() {
                return Err("Ứng dụng chưa được gắn tệp .exe để chạy cùng Windows.".into());
            }
            row.auto_start_windows = v;
            let exe = row.exe_path.clone();
            self.sync_windows_startup(app_id, &exe, v);
        }
        let cloned = row.clone();
        self.save_registry(&registry)?;
        Ok(cloned)
    }

    pub fn launch_auto_apps_on_open(&mut self) -> Vec<LaunchResult> {
        let mut launched = Vec::new();
        for row in self.load_registry() {
            if row.auto_launch_on_open && !row.exe_path.is_empty() {
                if let Ok(res) = self.launch_app(&row.app_id) {
                    launched.push(res);
                }
            }
        }
        launched
    }

    pub fn launch_app(&mut self, app_id: &str) -> Result<LaunchResult, String> {
        let mut registry = self.load_registry();
        let Some(idx) = registry.iter().position(|r| r.app_id == app_id) else {
            return Err(format!("Không tìm thấy ứng dụng: {}", app_id));
        };

        if registry[idx].exe_path.is_empty() {
            let install_dir = PathBuf::from(&registry[idx].install_dir);
            if let Some(first) = Self::scan_installed_executables(&install_dir).first() {
                registry[idx].exe_path = first.to_string_lossy().to_string();
                registry[idx].status = "ready".into();
                let _ = self.save_registry(&registry);
            }
        }

        let entry = registry[idx].clone();
        let exe_path = PathBuf::from(&entry.exe_path);
        if entry.exe_path.is_empty() || !exe_path.is_file() {
            return Err(
                "Chưa có tệp .exe khởi chạy cho ứng dụng này. Hãy bấm 'Gắn .exe' và chọn tệp chạy chính sau khi cài đặt."
                    .into(),
            );
        }

        let env_map = self.build_isolated_env(app_id);
        let extra_args = split_windows_args(&entry.args);
        let launch_exe = if Self::is_zalo_exe(&exe_path) {
            self.prepare_zalo_shadow_exe(app_id, &exe_path)
                .unwrap_or_else(|_| exe_path.clone())
        } else {
            exe_path.clone()
        };

        let mut cmd = Command::new(&launch_exe);
        cmd.args(&extra_args).env_clear().envs(&env_map);
        if let Some(parent) = launch_exe.parent() {
            cmd.current_dir(parent);
        }

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
        }

        let child = cmd
            .spawn()
            .map_err(|e| format!("Không thể khởi chạy {}: {}", launch_exe.display(), e))?;
        let pid = child.id();
        self.active_procs.insert(app_id.to_string(), child);

        Ok(LaunchResult {
            app_id: app_id.to_string(),
            name: entry.name,
            pid,
            profile_dir: entry.profile_dir,
        })
    }

    pub fn remove_app(&mut self, app_id: &str, delete_profile: bool) -> Result<(), String> {
        self.sync_windows_startup(app_id, "", false);
        let _ = self.remove_desktop_shortcut(app_id);

        if let Some(mut child) = self.active_procs.remove(app_id) {
            let _ = child.kill();
        }

        let registry: Vec<VaultAppRecord> = self
            .load_registry()
            .into_iter()
            .filter(|r| r.app_id != app_id)
            .collect();
        self.save_registry(&registry)?;

        if delete_profile {
            let prof = self.profiles_dir.join(app_id);
            if prof.exists() {
                let _ = fs::remove_dir_all(prof);
            }
        }
        Ok(())
    }

    pub fn terminate_running_apps(&mut self) -> usize {
        let mut count = 0;
        let keys: Vec<String> = self.active_procs.keys().cloned().collect();
        for k in keys {
            if let Some(mut child) = self.active_procs.remove(&k) {
                if matches!(child.try_wait(), Ok(None)) && child.kill().is_ok() {
                    count += 1;
                }
            }
        }
        count
    }

    // =========================================================================
    // Desktop Shortcut Creation, Sync, and Removal
    // =========================================================================

    pub fn desktop_dir(&self) -> PathBuf {
        self.desktop_dir_override
            .clone()
            .unwrap_or_else(get_desktop_dir)
    }

    pub fn create_desktop_shortcut(
        &mut self,
        app_id: &str,
        custom_icon_path: &str,
        icons_cache_dir: &Path,
        fallback_app_ico: Option<&Path>,
    ) -> Result<PathBuf, String> {
        let mut registry = self.load_registry();
        let Some(idx) = registry.iter().position(|r| r.app_id == app_id) else {
            return Err(format!("Không tìm thấy ứng dụng: {}", app_id));
        };

        let entry = registry[idx].clone();
        if entry.exe_path.is_empty() || !Path::new(&entry.exe_path).is_file() {
            return Err(
                "Ứng dụng này chưa có tệp .exe hợp lệ. Hãy bấm 'Gắn .exe' trước khi tạo shortcut."
                    .into(),
            );
        }

        let desktop_dir = self.desktop_dir();
        let old_path = if entry.desktop_shortcut_path.is_empty() {
            None
        } else {
            Some(PathBuf::from(&entry.desktop_shortcut_path))
        };

        let lnk_path =
            resolve_shortcut_lnk_path(&desktop_dir, &entry.name, app_id, old_path.as_deref());
        let (target_path, arguments, working_dir) =
            resolve_launcher_command(app_id, self.runtime_dir_override.as_deref());
        let (icon_path, icon_index) = resolve_shortcut_icon(
            app_id,
            &entry.exe_path,
            custom_icon_path,
            icons_cache_dir,
            fallback_app_ico,
        );

        let spec = ShortcutSpec {
            lnk_path: lnk_path.clone(),
            target_path,
            arguments,
            working_dir,
            description: format!("{} — Multi Verse RS", entry.name),
            icon_path,
            icon_index,
        };
        create_windows_lnk(&spec)?;

        // If renamed to a new filename, delete the old `.lnk` file
        if let Some(old) = old_path {
            if !old
                .to_string_lossy()
                .eq_ignore_ascii_case(&lnk_path.to_string_lossy())
            {
                let _ = remove_windows_lnk(&old);
            }
        }

        registry[idx].desktop_shortcut_path = lnk_path.to_string_lossy().to_string();
        self.save_registry(&registry)?;
        Ok(lnk_path)
    }

    pub fn remove_desktop_shortcut(&mut self, app_id: &str) -> Result<bool, String> {
        let mut registry = self.load_registry();
        let Some(idx) = registry.iter().position(|r| r.app_id == app_id) else {
            return Ok(false);
        };
        let old = registry[idx].desktop_shortcut_path.clone();
        let mut removed = false;
        if !old.is_empty() {
            removed = remove_windows_lnk(Path::new(&old))?;
            registry[idx].desktop_shortcut_path.clear();
            self.save_registry(&registry)?;
        }
        Ok(removed)
    }

    /// Re-syncs the Desktop `.lnk` ONLY if a tracked shortcut currently exists on Desktop.
    pub fn sync_desktop_shortcut_if_exists(
        &mut self,
        app_id: &str,
        custom_icon_path: &str,
        icons_cache_dir: &Path,
        fallback_app_ico: Option<&Path>,
    ) -> Result<Option<PathBuf>, String> {
        let Some(entry) = self.get_app(app_id) else {
            return Ok(None);
        };
        if entry.desktop_shortcut_path.is_empty()
            || !Path::new(&entry.desktop_shortcut_path).is_file()
        {
            return Ok(None);
        }
        let path = self.create_desktop_shortcut(
            app_id,
            custom_icon_path,
            icons_cache_dir,
            fallback_app_ico,
        )?;
        Ok(Some(path))
    }
}

fn split_windows_args(raw: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in raw.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn build_isolated_env_has_no_case_insensitive_duplicate_overrides() {
        let tmp = tempdir().unwrap();
        let mgr = SandboxAppManager::new(tmp.path());
        let env_map = mgr.build_isolated_env("zalo_test");

        for target in [
            "APPDATA",
            "LOCALAPPDATA",
            "USERPROFILE",
            "HOME",
            "TEMP",
            "TMP",
            "SECUREVAULT_SANDBOX",
            "SECUREVAULT_APP_ID",
        ] {
            let matches: Vec<&String> = env_map
                .keys()
                .filter(|k| k.eq_ignore_ascii_case(target))
                .collect();
            assert_eq!(
                matches.len(),
                1,
                "Expected exactly one key matching {} (case-insensitive), got {:?}",
                target,
                matches
            );
            assert_eq!(matches[0], target);
        }
    }

    #[test]
    fn prepare_zalo_shadow_replaces_zalocap_and_cleans_stale_entries() {
        let tmp = tempdir().unwrap();
        let apps_root = tmp.path().join("apps");
        let zalo_dir = tmp.path().join("Zalo");
        let capture_dir = zalo_dir.join("Zalo-25.1.1").join("plugins").join("capture");
        fs::create_dir_all(&capture_dir).unwrap();

        let zalo_exe = zalo_dir.join("Zalo.exe");
        let real_zalocap = capture_dir.join("ZaloCap.exe");
        let other_dll = capture_dir.join("helper.dll");
        fs::write(&zalo_exe, b"zalo-main-binary").unwrap();
        fs::write(&real_zalocap, b"real-zalocap-binary").unwrap();
        fs::write(&other_dll, b"helper-dll-bytes").unwrap();

        let mgr = SandboxAppManager::new(&apps_root);
        assert!(SandboxAppManager::is_zalo_exe(&zalo_exe));

        let shadow_exe = mgr.prepare_zalo_shadow_exe("zalo", &zalo_exe).unwrap();
        let shadow_root = shadow_exe.parent().unwrap();
        assert_eq!(shadow_exe, shadow_root.join("Zalo.exe"));
        assert_eq!(fs::read(&shadow_exe).unwrap(), b"zalo-main-binary");
        assert_eq!(
            fs::read(shadow_root.join("Zalo-25.1.1/plugins/capture/helper.dll")).unwrap(),
            b"helper-dll-bytes"
        );

        let shadow_zalocap = shadow_root.join("Zalo-25.1.1/plugins/capture/ZaloCap.exe");
        assert!(shadow_zalocap.is_file());
        assert_ne!(fs::read(&shadow_zalocap).unwrap(), b"real-zalocap-binary");
        assert_eq!(fs::read(&real_zalocap).unwrap(), b"real-zalocap-binary");

        // Stale top-level version directory should be cleaned up on re-sync.
        let stale_dir = shadow_root.join("Zalo-24.0.0");
        fs::create_dir_all(&stale_dir).unwrap();
        fs::write(stale_dir.join("old.bin"), b"old").unwrap();
        let _ = mgr.prepare_zalo_shadow_exe("zalo", &zalo_exe).unwrap();
        assert!(!stale_dir.exists());

        // Simulate Zalo self-updating inside zalo_shadow with a brand new version folder
        // containing a real ZaloCap.exe, then verify patch_zalo_shadow_stubs_in_profiles fixes it.
        let new_ver_capture = shadow_root
            .join("Zalo-26.12.20")
            .join("plugins")
            .join("capture");
        fs::create_dir_all(&new_ver_capture).unwrap();
        let new_zalocap = new_ver_capture.join("ZaloCap.exe");
        fs::write(&new_zalocap, b"real-updated-zalocap").unwrap();
        let stub_file = tmp.path().join("stub_multiverse.exe");
        fs::write(&stub_file, b"multiverse-stub-binary-bytes").unwrap();

        let patched =
            SandboxAppManager::patch_zalo_shadow_stubs_in_profiles(&mgr.profiles_dir, &stub_file);
        assert!(patched >= 1);
        assert_eq!(
            fs::read(&new_zalocap).unwrap(),
            b"multiverse-stub-binary-bytes"
        );
    }
}
