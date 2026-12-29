use crate::auth::{AppLockMode, AppLockSummary, WindowsHelloAuthenticator, WindowsHelloStatus};
use crate::guard::VaultGuard;
use crate::i18n::Lang;
use crate::vault::backup::{BackupResult, VhdxBackupManager};
use crate::vault::crypto::{DecryptResult, EncryptResult, VaultCryptoEngine, VaultItemSummary};
use crate::vault::exe_icon::embed_icon_into_exe;
use crate::vault::exe_scanner::{InstalledAppInfo, InstalledAppsScanner};
use crate::vault::sandbox::{LaunchResult, RegisterAppResult, SandboxAppManager, VaultAppRecord, VaultAppView};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
pub struct InitialState {
    pub initialized: bool,
    pub unlocked: bool,
    pub runtime_dir: PathBuf,
    pub apps_install_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct UnlockResult {
    pub unlocked: bool,
    pub recovery_code: String,
    pub auto_launched: Vec<LaunchResult>,
}

pub struct SecureVaultController {
    pub runtime_dir: PathBuf,
    pub auth_dir: PathBuf,
    pub storage_dir: PathBuf,
    pub vault_items_dir: PathBuf,
    pub apps_root_dir: PathBuf,
    pub app_icons_dir: PathBuf,
    pub bundle_dir: PathBuf,
    unlocked: Arc<Mutex<bool>>,
    sandbox: Arc<Mutex<SandboxAppManager>>,
    auth: WindowsHelloAuthenticator,
    guard: VaultGuard,
}

impl SecureVaultController {
    pub fn new(runtime_dir: impl AsRef<Path>, bundle_dir: impl AsRef<Path>) -> Self {
        let rt = runtime_dir.as_ref().to_path_buf();
        let auth_dir = rt.join("auth");
        let storage_dir = rt.join("storage");
        let vault_items_dir = storage_dir.join("items");
        let apps_root_dir = storage_dir.join("apps");
        let app_icons_dir = rt.join("app_icons");

        for d in [&rt, &auth_dir, &storage_dir, &vault_items_dir, &apps_root_dir, &app_icons_dir] {
            let _ = fs::create_dir_all(d);
        }

        let sandbox = SandboxAppManager::new(&apps_root_dir);
        let auth = WindowsHelloAuthenticator::new(&auth_dir);
        let guard = VaultGuard::new(&rt);

        Self {
            runtime_dir: rt,
            auth_dir,
            storage_dir,
            vault_items_dir,
            apps_root_dir,
            app_icons_dir,
            bundle_dir: bundle_dir.as_ref().to_path_buf(),
            unlocked: Arc::new(Mutex::new(false)),
            sandbox: Arc::new(Mutex::new(sandbox)),
            auth,
            guard,
        }
    }

    pub fn default_runtime_dir() -> PathBuf {
        let base = env::var("LOCALAPPDATA").unwrap_or_else(|_| {
            env::var("USERPROFILE")
                .map(|p| format!(r"{}\AppData\Local", p))
                .unwrap_or_else(|_| ".".into())
        });
        let dir = PathBuf::from(base).join("SecureVault");
        let _ = fs::create_dir_all(&dir);
        dir
    }

    pub fn default_bundle_dir() -> PathBuf {
        if let Ok(exe) = env::current_exe() {
            if let Some(parent) = exe.parent() {
                if parent.join("assets").is_dir() {
                    return parent.to_path_buf();
                }
            }
        }
        env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    }

    pub fn set_desktop_dir_override(&self, dir: PathBuf) {
        if let Ok(mut sb) = self.sandbox.lock() {
            sb.desktop_dir_override = Some(dir);
        }
    }

    pub fn set_runtime_dir_override_for_shortcuts(&self, dir: PathBuf) {
        if let Ok(mut sb) = self.sandbox.lock() {
            sb.runtime_dir_override = Some(dir);
        }
    }

    pub fn fallback_app_ico(&self) -> Option<PathBuf> {
        for cand in [
            self.bundle_dir.join("assets").join("icons").join("app_icon.ico"),
            self.bundle_dir.join("assets").join("app_icon.ico"),
        ] {
            if cand.is_file() {
                return Some(cand);
            }
        }
        None
    }

    pub fn app_brand_icon_path(&self) -> Option<PathBuf> {
        for cand in [
            self.bundle_dir.join("assets").join("icons").join("app_icon.png"),
            self.bundle_dir.join("assets").join("icons").join("app_icon.ico"),
            self.bundle_dir.join("assets").join("app_icon.png"),
            self.bundle_dir.join("assets").join("app_icon.ico"),
        ] {
            if cand.is_file() {
                return Some(cand);
            }
        }
        None
    }

    pub fn is_unlocked(&self) -> bool {
        *self.unlocked.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn get_initial_state(&self) -> InitialState {
        InitialState {
            initialized: self.auth.is_initialized(),
            unlocked: self.is_unlocked(),
            runtime_dir: self.runtime_dir.clone(),
            apps_install_dir: self.apps_root_dir.join("installed"),
        }
    }

    pub fn setup_pin(&self, pin: &str) -> Result<UnlockResult, String> {
        let recovery_code = self.auth.set_pin(pin)?;
        *self.unlocked.lock().unwrap_or_else(|e| e.into_inner()) = true;
        let auto_launched = self
            .sandbox
            .lock()
            .map(|mut sb| sb.launch_auto_apps_on_open())
            .unwrap_or_default();
        Ok(UnlockResult {
            unlocked: true,
            recovery_code,
            auto_launched,
        })
    }

    pub fn unlock_with_pin(&self, pin: &str) -> Result<UnlockResult, String> {
        if !self.auth.verify_pin(pin) {
            return Err("Mã PIN không chính xác.".into());
        }
        Ok(self.unlock_after_external_auth())
    }

    /// Marks the vault unlocked after a verified Windows Hello prompt and launches auto-start clones.
    pub fn unlock_after_external_auth(&self) -> UnlockResult {
        let _ = self.auth.ensure_recovery_code();
        *self.unlocked.lock().unwrap_or_else(|e| e.into_inner()) = true;
        let auto_launched = self
            .sandbox
            .lock()
            .map(|mut sb| sb.launch_auto_apps_on_open())
            .unwrap_or_default();
        UnlockResult {
            unlocked: true,
            recovery_code: String::new(),
            auto_launched,
        }
    }

    pub fn change_pin(&self, current_pin: &str, new_pin: &str) -> Result<String, String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        self.auth.change_pin(current_pin, new_pin)
    }

    pub fn reset_pin_with_recovery(
        &self,
        recovery_code: &str,
        new_pin: &str,
    ) -> Result<UnlockResult, String> {
        let next_code = self.auth.reset_pin_with_recovery(recovery_code, new_pin)?;
        *self.unlocked.lock().unwrap_or_else(|e| e.into_inner()) = true;
        let auto_launched = self
            .sandbox
            .lock()
            .map(|mut sb| sb.launch_auto_apps_on_open())
            .unwrap_or_default();
        Ok(UnlockResult {
            unlocked: true,
            recovery_code: next_code,
            auto_launched,
        })
    }

    pub fn lock_vault(&self, close_running_apps: bool) -> usize {
        let stopped = if close_running_apps {
            self.sandbox
                .lock()
                .map(|mut sb| sb.terminate_running_apps())
                .unwrap_or(0)
        } else {
            0
        };
        *self.unlocked.lock().unwrap_or_else(|e| e.into_inner()) = false;
        stopped
    }

    // =========================================================================
    // Vault Encrypted Files & Backup
    // =========================================================================

    pub fn list_items(&self) -> Result<Vec<VaultItemSummary>, String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        let crypto = VaultCryptoEngine::new(&self.vault_items_dir, &self.auth_dir);
        Ok(crypto.list_items())
    }

    pub fn import_file(&self, source_path: &str) -> Result<EncryptResult, String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        let safe_src = self.guard.validate_existing_file(source_path)?;
        let crypto = VaultCryptoEngine::new(&self.vault_items_dir, &self.auth_dir);
        crypto.encrypt_file(safe_src)
    }

    pub fn export_item(&self, item_name: &str, dest_dir: &str) -> Result<DecryptResult, String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        let safe_dest = self.guard.validate_target_dir(dest_dir)?;
        let crypto = VaultCryptoEngine::new(&self.vault_items_dir, &self.auth_dir);
        crypto.decrypt_to_dir(item_name, safe_dest)
    }

    pub fn run_backup(&self, target_dir: &str, include_auth: bool) -> Result<BackupResult, String> {
        let safe_target = self.guard.validate_target_dir(target_dir)?;
        let backup = VhdxBackupManager::new(self.storage_dir.join("secure_folder.vhdx"), &self.auth_dir);
        backup.create_backup(safe_target, include_auth)
    }

    // =========================================================================
    // Installed Apps Scanner
    // =========================================================================

    pub fn scan_installed_apps(
        &self,
        query: &str,
        only_launchable: bool,
        include_system: bool,
        use_cache: bool,
    ) -> Result<Vec<InstalledAppInfo>, String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        let scanner = InstalledAppsScanner::new(self.storage_dir.join("installed_apps_cache.json"));
        Ok(scanner.scan_installed_apps(query, only_launchable, include_system, use_cache))
    }

    // =========================================================================
    // Clone Apps Management + Custom Icons + Desktop Shortcuts + Per-Clone Locks
    // =========================================================================

    pub fn list_vault_apps(&self) -> Result<Vec<VaultAppView>, String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        let mut sb = self.sandbox.lock().map_err(|_| "Lỗi khóa trạng thái sandbox.".to_string())?;
        let mut views = sb.list_apps();
        for v in &mut views {
            let lock = self.auth.get_app_lock(&v.record.app_id);
            v.lock_mode = lock.mode.as_str().to_string();
            v.lock_require_in_app = lock.require_in_app;
        }
        views.sort_by(|a, b| {
            let ra = if a.running { 0 } else if a.exe_exists { 1 } else { 2 };
            let rb = if b.running { 0 } else if b.exe_exists { 1 } else { 2 };
            ra.cmp(&rb).then_with(|| {
                a.record
                    .name
                    .trim()
                    .to_lowercase()
                    .cmp(&b.record.name.trim().to_lowercase())
            })
        });
        Ok(views)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn install_or_register_app(
        &self,
        binary_path: &str,
        display_name: &str,
        mode: &str,
        silent_install: bool,
        args: &str,
        auto_launch_on_open: bool,
        auto_start_windows: bool,
    ) -> Result<RegisterAppResult, String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        let safe_bin = self.guard.validate_existing_file(binary_path)?;
        let mut sb = self.sandbox.lock().map_err(|_| "Lỗi khóa trạng thái sandbox.".to_string())?;
        let res = sb.install_or_register(
            safe_bin,
            display_name,
            mode,
            silent_install,
            args,
            auto_launch_on_open,
            auto_start_windows,
        )?;
        let custom_ic = self.get_custom_icon_path(&res.app.app_id);
        let fb = self.fallback_app_ico();
        let _ = sb.sync_desktop_shortcut_if_exists(
            &res.app.app_id,
            &custom_ic,
            &self.app_icons_dir,
            fb.as_deref(),
        );
        Ok(res)
    }

    pub fn rename_vault_app(
        &self,
        app_id: &str,
        new_display_name: &str,
    ) -> Result<VaultAppRecord, String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        let custom_ic = self.get_custom_icon_path(app_id);
        let fb = self.fallback_app_ico();
        let mut sb = self.sandbox.lock().map_err(|_| "Lỗi khóa trạng thái sandbox.".to_string())?;
        sb.rename_app(
            app_id,
            new_display_name,
            &custom_ic,
            &self.app_icons_dir,
            fb.as_deref(),
        )
    }

    pub fn update_app_startup_options(
        &self,
        app_id: &str,
        auto_launch_on_open: Option<bool>,
        auto_start_windows: Option<bool>,
    ) -> Result<VaultAppRecord, String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        let mut sb = self.sandbox.lock().map_err(|_| "Lỗi khóa trạng thái sandbox.".to_string())?;
        sb.update_startup_options(app_id, auto_launch_on_open, auto_start_windows)
    }

    pub fn launch_vault_app(&self, app_id: &str) -> Result<LaunchResult, String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        let mut sb = self.sandbox.lock().map_err(|_| "Lỗi khóa trạng thái sandbox.".to_string())?;
        sb.launch_app(app_id)
    }

    pub fn remove_vault_app(&self, app_id: &str, delete_profile: bool) -> Result<(), String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        {
            let mut sb = self.sandbox.lock().map_err(|_| "Lỗi khóa trạng thái sandbox.".to_string())?;
            sb.remove_app(app_id, delete_profile)?;
        }
        self.auth.remove_app_lock(app_id);
        let cached_ico = self.app_icons_dir.join(format!("{}_shortcut.ico", app_id));
        if cached_ico.exists() {
            let _ = fs::remove_file(cached_ico);
        }
        Ok(())
    }

    // =========================================================================
    // Desktop Shortcut Operations
    // =========================================================================

    pub fn create_app_desktop_shortcut(&self, app_id: &str) -> Result<PathBuf, String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        let custom_ic = self.get_custom_icon_path(app_id);
        let fb = self.fallback_app_ico();
        let mut sb = self.sandbox.lock().map_err(|_| "Lỗi khóa trạng thái sandbox.".to_string())?;
        sb.create_desktop_shortcut(app_id, &custom_ic, &self.app_icons_dir, fb.as_deref())
    }

    pub fn remove_app_desktop_shortcut(&self, app_id: &str) -> Result<bool, String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        let mut sb = self.sandbox.lock().map_err(|_| "Lỗi khóa trạng thái sandbox.".to_string())?;
        sb.remove_desktop_shortcut(app_id)
    }

    pub fn sync_app_desktop_shortcut(&self, app_id: &str) -> Result<Option<PathBuf>, String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        let custom_ic = self.get_custom_icon_path(app_id);
        let fb = self.fallback_app_ico();
        let mut sb = self.sandbox.lock().map_err(|_| "Lỗi khóa trạng thái sandbox.".to_string())?;
        sb.sync_desktop_shortcut_if_exists(app_id, &custom_ic, &self.app_icons_dir, fb.as_deref())
    }

    // =========================================================================
    // Custom App Icons (compatible with custom_app_icons.json)
    // =========================================================================

    fn custom_icons_file(&self) -> PathBuf {
        self.runtime_dir.join("custom_app_icons.json")
    }

    pub fn load_custom_icons_map(&self) -> BTreeMap<String, String> {
        let p = self.custom_icons_file();
        if !p.is_file() {
            return BTreeMap::new();
        }
        fs::read_to_string(p)
            .ok()
            .and_then(|s| {
                serde_json::from_str::<BTreeMap<String, String>>(s.trim_start_matches('\u{feff}'))
                    .ok()
            })
            .unwrap_or_default()
    }

    pub fn get_custom_icon_path(&self, app_id: &str) -> String {
        self.load_custom_icons_map()
            .get(app_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Saves a custom icon image for `app_id`, embeds `.ico` into `.exe` if `.ico`, and syncs Desktop shortcut.
    pub fn set_custom_app_icon(
        &self,
        app_id: &str,
        icon_src_path: &Path,
        exe_path: &str,
    ) -> Result<Option<String>, String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        if !icon_src_path.is_file() {
            return Err(format!("Không tìm thấy tệp ảnh: {}", icon_src_path.display()));
        }
        let _ = fs::create_dir_all(&self.app_icons_dir);
        let ext = icon_src_path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("png")
            .to_ascii_lowercase();
        let dest = self.app_icons_dir.join(format!("{}.{}", app_id, ext));
        fs::copy(icon_src_path, &dest).map_err(|e| format!("Không thể lưu biểu tượng: {}", e))?;

        let mut map = self.load_custom_icons_map();
        map.insert(app_id.to_string(), dest.to_string_lossy().to_string());
        let json = serde_json::to_string_pretty(&map).map_err(|e| e.to_string())?;
        fs::write(self.custom_icons_file(), json).map_err(|e| e.to_string())?;

        // Sync Desktop shortcut icon automatically if it exists
        let _ = self.sync_app_desktop_shortcut(app_id);

        // If `.ico` and `.exe` exists, also embed directly into `.exe` (matching Python behavior)
        let mut embed_warning = None;
        if ext == "ico" && !exe_path.is_empty() && Path::new(exe_path).is_file() {
            if let Err(err) = embed_icon_into_exe(Path::new(exe_path), icon_src_path, 1, 0) {
                embed_warning = Some(format!(
                    "Đã lưu biểu tượng cho ứng dụng, nhưng không thể nhúng thẳng vào tệp .exe:\n{}",
                    err
                ));
            }
        }
        Ok(embed_warning)
    }

    // =========================================================================
    // Per-Clone Security Lock (PIN / Windows Hello)
    // =========================================================================

    pub fn get_windows_hello_status(&self, lang: Lang) -> WindowsHelloStatus {
        WindowsHelloAuthenticator::check_windows_hello_availability(lang)
    }

    pub fn load_saved_lang(&self) -> Lang {
        Lang::load_from_runtime(&self.runtime_dir)
    }

    pub fn save_lang(&self, lang: Lang) {
        lang.save_to_runtime(&self.runtime_dir);
    }

    pub fn get_app_lock_config(&self, app_id: &str) -> AppLockSummary {
        self.auth.get_app_lock(app_id)
    }

    pub fn set_app_lock_config(
        &self,
        app_id: &str,
        mode: AppLockMode,
        custom_pin: Option<&str>,
        use_vault_pin: bool,
        require_in_app: bool,
    ) -> Result<AppLockSummary, String> {
        self.guard.require_unlocked(self.is_unlocked())?;
        self.auth
            .set_app_lock(app_id, mode, custom_pin, use_vault_pin, require_in_app)
    }

    pub fn verify_app_pin(&self, app_id: &str, pin: &str) -> bool {
        self.auth.verify_app_pin(app_id, pin)
    }

    // =========================================================================
    // UI Theme & Windows Startup for Multi Verse RS itself
    // =========================================================================

    pub fn load_saved_theme(&self) -> String {
        let p = self.runtime_dir.join("ui_theme.txt");
        if let Ok(raw) = fs::read_to_string(p) {
            let v = raw.trim().to_ascii_lowercase();
            if matches!(v.as_str(), "light" | "dark" | "blur") {
                return v;
            }
        }
        "dark".into()
    }

    pub fn save_theme(&self, mode: &str) {
        let v = match mode {
            "light" | "dark" | "blur" => mode,
            _ => "dark",
        };
        let _ = fs::write(self.runtime_dir.join("ui_theme.txt"), v);
    }

    pub fn load_start_hidden(&self) -> bool {
        let p = self.runtime_dir.join("ui_start_hidden.txt");
        if let Ok(raw) = fs::read_to_string(p) {
            return matches!(raw.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
        false
    }

    pub fn save_start_hidden(&self, hidden: bool) {
        let _ = fs::write(
            self.runtime_dir.join("ui_start_hidden.txt"),
            if hidden { "1" } else { "0" },
        );
    }

    pub fn load_onboarding_seen(&self) -> bool {
        let p = self.runtime_dir.join("ui_onboarding_seen.txt");
        if let Ok(raw) = fs::read_to_string(p) {
            return matches!(raw.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes");
        }
        false
    }

    pub fn save_onboarding_seen(&self, seen: bool) {
        let _ = fs::write(
            self.runtime_dir.join("ui_onboarding_seen.txt"),
            if seen { "1" } else { "0" },
        );
    }

    pub fn is_windows_startup_enabled(&self) -> bool {
        #[cfg(windows)]
        {
            use windows::core::HSTRING;
            use windows::Win32::Foundation::ERROR_SUCCESS;
            use windows::Win32::System::Registry::{
                RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
            };
            let subkey = HSTRING::from(r"Software\Microsoft\Windows\CurrentVersion\Run");
            let mut hkey = HKEY::default();
            if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, &subkey, 0, KEY_READ, &mut hkey) }
                == ERROR_SUCCESS
            {
                let mut found = false;
                for name in ["MultiVerseRS", "DaVuTru"] {
                    let val_name = HSTRING::from(name);
                    let mut size = 0u32;
                    if unsafe {
                        RegQueryValueExW(hkey, &val_name, None, None, None, Some(&mut size))
                            == ERROR_SUCCESS
                            && size > 2
                    } {
                        found = true;
                        break;
                    }
                }
                let _ = unsafe { RegCloseKey(hkey) };
                return found;
            }
        }
        false
    }

    pub fn set_windows_startup_enabled(&self, enabled: bool, lang: Lang) -> Result<String, String> {
        let mut exe_cmd = env::current_exe()
            .map(|p| format!("\"{}\"", crate::guard::strip_extended_length_prefix(p).display()))
            .unwrap_or_else(|_| "\"Multi Verse RS.exe\"".into());
        if self.load_start_hidden() {
            exe_cmd.push_str(" --minimized");
        }

        #[cfg(windows)]
        {
            use windows::core::HSTRING;
            use windows::Win32::Foundation::ERROR_SUCCESS;
            use windows::Win32::System::Registry::{
                RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
                HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ,
            };
            let subkey = HSTRING::from(r"Software\Microsoft\Windows\CurrentVersion\Run");
            let val_name = HSTRING::from("MultiVerseRS");
            let legacy_name = HSTRING::from("DaVuTru");
            let mut hkey = HKEY::default();
            if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, &subkey, 0, KEY_SET_VALUE, &mut hkey) }
                != ERROR_SUCCESS
            {
                return Err(lang
                    .t(
                        "Không thể mở khóa Registry Startup của Windows.",
                        "Unable to open Windows Startup Registry key.",
                    )
                    .into());
            }
            // Clean up legacy Python/v1 key if present
            let _ = unsafe { RegDeleteValueW(hkey, &legacy_name) };
            if enabled {
                let mut wide: Vec<u16> = exe_cmd.encode_utf16().collect();
                wide.push(0);
                let bytes = unsafe {
                    std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2)
                };
                let st = unsafe { RegSetValueExW(hkey, &val_name, 0, REG_SZ, Some(bytes)) };
                let _ = unsafe { RegCloseKey(hkey) };
                if st != ERROR_SUCCESS {
                    return Err(lang
                        .t(
                            "Không thể ghi giá trị Startup vào Registry.",
                            "Failed to write Startup entry to Registry.",
                        )
                        .into());
                }
                return Ok(format!(
                    "{}: {}",
                    lang.t("Lệnh khởi động", "Startup command"),
                    exe_cmd
                ));
            } else {
                let _ = unsafe { RegDeleteValueW(hkey, &val_name) };
                let _ = unsafe { RegCloseKey(hkey) };
                return Ok(lang
                    .t(
                        "Đã xóa khỏi danh sách khởi động cùng Windows.",
                        "Removed from Windows Startup.",
                    )
                    .into());
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (enabled, lang);
            Ok(exe_cmd)
        }
    }

    /// Ensures any `ZaloCap.exe` inside `storage/apps/profiles/*/zalo_shadow` (including versions
    /// newly extracted by Zalo's background auto-updater) is replaced with the Multi Verse RS stub.
    pub fn patch_zalo_shadow_stubs(&self) -> usize {
        let Ok(stub_exe) = env::current_exe().map(crate::guard::strip_extended_length_prefix) else {
            return 0;
        };
        let profiles_dir = self
            .runtime_dir
            .join("storage")
            .join("apps")
            .join("profiles");
        SandboxAppManager::patch_zalo_shadow_stubs_in_profiles(&profiles_dir, &stub_exe)
    }
}
