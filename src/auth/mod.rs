use hmac::Hmac;
use pbkdf2::pbkdf2;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

const PBKDF2_ITERATIONS: u32 = 120_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VerifierRecord {
    salt: String,
    digest: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppLockMode {
    None,
    Pin,
    WindowsHello,
}

impl Default for AppLockMode {
    fn default() -> Self {
        Self::None
    }
}

impl AppLockMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pin => "pin",
            Self::WindowsHello => "windows_hello",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "pin" => Self::Pin,
            "windows_hello" | "hello" => Self::WindowsHello,
            _ => Self::None,
        }
    }

    pub fn label(&self, lang: crate::i18n::Lang) -> &'static str {
        match self {
            Self::None => lang.t("Không khóa", "Unlocked"),
            Self::Pin => lang.t("Khóa PIN", "PIN Lock"),
            Self::WindowsHello => "Win Hello",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoredAppLock {
    #[serde(default)]
    mode: AppLockMode,
    #[serde(default = "default_true")]
    use_vault_pin: bool,
    #[serde(default)]
    pin_salt: String,
    #[serde(default)]
    pin_digest: String,
    #[serde(default)]
    require_in_app: bool,
}

fn default_true() -> bool {
    true
}

/// Safe public summary of a clone app's lock settings (never exposes hashes/salts).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppLockSummary {
    pub mode: AppLockMode,
    pub use_vault_pin: bool,
    pub has_custom_pin: bool,
    pub require_in_app: bool,
}

impl Default for AppLockSummary {
    fn default() -> Self {
        Self {
            mode: AppLockMode::None,
            use_vault_pin: true,
            has_custom_pin: false,
            require_in_app: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsHelloStatus {
    pub available: bool,
    pub status: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowsHelloVerifyResult {
    pub verified: bool,
    pub canceled: bool,
    pub unavailable: bool,
    pub status: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct WindowsHelloAuthenticator {
    pub auth_dir: PathBuf,
    pub pin_file: PathBuf,
    pub recovery_file: PathBuf,
    pub app_locks_file: PathBuf,
}

impl WindowsHelloAuthenticator {
    pub fn new(auth_dir: impl AsRef<Path>) -> Self {
        let dir = auth_dir.as_ref().to_path_buf();
        let _ = fs::create_dir_all(&dir);
        Self {
            pin_file: dir.join("pin_verifier.json"),
            recovery_file: dir.join("recovery_verifier.json"),
            app_locks_file: dir.join("app_locks.json"),
            auth_dir: dir,
        }
    }

    pub fn is_initialized(&self) -> bool {
        self.pin_file.exists()
    }

    /// Compatible 100% with Python `hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()`
    pub fn hash_secret(secret: &str, salt: &str) -> String {
        let mut out = [0u8; 32];
        let _ = pbkdf2::<Hmac<Sha256>>(
            secret.as_bytes(),
            salt.as_bytes(),
            PBKDF2_ITERATIONS,
            &mut out,
        );
        hex::encode(out)
    }

    fn random_hex(n_bytes: usize) -> String {
        let mut buf = vec![0u8; n_bytes];
        rand::thread_rng().fill_bytes(&mut buf);
        hex::encode(buf)
    }

    fn constant_time_eq(a: &str, b: &str) -> bool {
        if a.len() != b.len() {
            return false;
        }
        bool::from(a.as_bytes().ct_eq(b.as_bytes()))
    }

    fn generate_recovery_code(&self) -> Result<String, String> {
        let p1 = Self::random_hex(2).to_uppercase();
        let p2 = Self::random_hex(2).to_uppercase();
        let p3 = Self::random_hex(2).to_uppercase();
        let code = format!("{}-{}-{}", p1, p2, p3);
        let normalized = code.replace('-', "").to_lowercase();
        let salt = Self::random_hex(16);
        let digest = Self::hash_secret(&normalized, &salt);
        let rec = VerifierRecord { salt, digest };
        let json = serde_json::to_string(&rec).map_err(|e| e.to_string())?;
        fs::write(&self.recovery_file, json).map_err(|e| e.to_string())?;
        Ok(code)
    }

    pub fn ensure_recovery_code(&self) -> Result<String, String> {
        if !self.recovery_file.exists() {
            return self.generate_recovery_code();
        }
        Ok(String::new())
    }

    pub fn set_pin(&self, pin: &str) -> Result<String, String> {
        let cleaned = pin.trim();
        if cleaned.chars().count() < 4 {
            return Err("Mã PIN phải có ít nhất 4 ký tự.".into());
        }
        let salt = Self::random_hex(16);
        let digest = Self::hash_secret(cleaned, &salt);
        let payload = VerifierRecord { salt, digest };
        let json = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
        fs::write(&self.pin_file, json).map_err(|e| e.to_string())?;
        if !self.recovery_file.exists() {
            return self.generate_recovery_code();
        }
        Ok(String::new())
    }

    pub fn verify_pin(&self, pin: &str) -> bool {
        if !self.pin_file.exists() {
            return false;
        }
        let cleaned = pin.trim();
        if cleaned.is_empty() {
            return false;
        }
        let Ok(raw) = fs::read_to_string(&self.pin_file) else {
            return false;
        };
        let Ok(data) = serde_json::from_str::<VerifierRecord>(raw.trim_start_matches('\u{feff}')) else {
            return false;
        };
        let actual = Self::hash_secret(cleaned, &data.salt);
        Self::constant_time_eq(&actual, &data.digest)
    }

    pub fn change_pin(&self, current_pin: &str, new_pin: &str) -> Result<String, String> {
        if !self.verify_pin(current_pin) {
            return Err("Mã PIN hiện tại không chính xác.".into());
        }
        let cleaned_new = new_pin.trim();
        if cleaned_new.chars().count() < 4 {
            return Err("Mã PIN mới phải có ít nhất 4 ký tự.".into());
        }
        self.set_pin(cleaned_new)?;
        Ok("Đã đổi mã PIN thành công.".into())
    }

    pub fn verify_recovery_code(&self, code: &str) -> bool {
        if !self.recovery_file.exists() {
            return false;
        }
        let normalized: String = code
            .trim()
            .to_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        if normalized.is_empty() {
            return false;
        }
        let Ok(raw) = fs::read_to_string(&self.recovery_file) else {
            return false;
        };
        let Ok(data) = serde_json::from_str::<VerifierRecord>(raw.trim_start_matches('\u{feff}')) else {
            return false;
        };
        let actual = Self::hash_secret(&normalized, &data.salt);
        Self::constant_time_eq(&actual, &data.digest)
    }

    pub fn reset_pin_with_recovery(
        &self,
        recovery_code: &str,
        new_pin: &str,
    ) -> Result<String, String> {
        if !self.verify_recovery_code(recovery_code) {
            return Err("Mã dự phòng khôi phục không hợp lệ.".into());
        }
        let cleaned_new = new_pin.trim();
        if cleaned_new.chars().count() < 4 {
            return Err("Mã PIN mới phải có ít nhất 4 ký tự.".into());
        }
        self.set_pin(cleaned_new)?;
        let next_code = self.generate_recovery_code()?;
        Ok(next_code)
    }

    // =========================================================================
    // Per-clone lock configuration (stored in auth/app_locks.json)
    // =========================================================================

    fn load_app_locks_map(&self) -> BTreeMap<String, StoredAppLock> {
        if !self.app_locks_file.exists() {
            return BTreeMap::new();
        }
        let Ok(raw) = fs::read_to_string(&self.app_locks_file) else {
            return BTreeMap::new();
        };
        serde_json::from_str(raw.trim_start_matches('\u{feff}')).unwrap_or_default()
    }

    fn save_app_locks_map(&self, map: &BTreeMap<String, StoredAppLock>) -> Result<(), String> {
        let _ = fs::create_dir_all(&self.auth_dir);
        let json = serde_json::to_string_pretty(map).map_err(|e| e.to_string())?;
        fs::write(&self.app_locks_file, json).map_err(|e| e.to_string())
    }

    pub fn get_app_lock(&self, app_id: &str) -> AppLockSummary {
        let map = self.load_app_locks_map();
        match map.get(app_id) {
            Some(rec) => AppLockSummary {
                mode: rec.mode,
                use_vault_pin: rec.use_vault_pin,
                has_custom_pin: !rec.pin_digest.is_empty() && !rec.pin_salt.is_empty(),
                require_in_app: rec.require_in_app,
            },
            None => AppLockSummary::default(),
        }
    }

    pub fn set_app_lock(
        &self,
        app_id: &str,
        mode: AppLockMode,
        custom_pin: Option<&str>,
        use_vault_pin: bool,
        require_in_app: bool,
    ) -> Result<AppLockSummary, String> {
        if app_id.trim().is_empty() {
            return Err("Thiếu mã ứng dụng (app_id).".into());
        }
        let mut map = self.load_app_locks_map();
        if mode == AppLockMode::None {
            map.remove(app_id);
            self.save_app_locks_map(&map)?;
            return Ok(AppLockSummary::default());
        }

        let existing = map.get(app_id).cloned().unwrap_or_default();
        let mut rec = StoredAppLock {
            mode,
            use_vault_pin,
            pin_salt: existing.pin_salt,
            pin_digest: existing.pin_digest,
            require_in_app,
        };

        if let Some(raw_pin) = custom_pin {
            let trimmed = raw_pin.trim();
            if !trimmed.is_empty() {
                if trimmed.chars().count() < 4 {
                    return Err("Mã PIN riêng cho ứng dụng phải có ít nhất 4 ký tự.".into());
                }
                let salt = Self::random_hex(16);
                let digest = Self::hash_secret(trimmed, &salt);
                rec.pin_salt = salt;
                rec.pin_digest = digest;
                rec.use_vault_pin = false;
            }
        }

        if mode == AppLockMode::Pin && !rec.use_vault_pin && rec.pin_digest.is_empty() {
            return Err("Hãy nhập mã PIN riêng (tối thiểu 4 ký tự) hoặc chọn dùng chung mã PIN của Multi Verse RS.".into());
        }

        if rec.use_vault_pin {
            rec.pin_salt.clear();
            rec.pin_digest.clear();
        }

        let summary = AppLockSummary {
            mode: rec.mode,
            use_vault_pin: rec.use_vault_pin,
            has_custom_pin: !rec.pin_digest.is_empty() && !rec.pin_salt.is_empty(),
            require_in_app: rec.require_in_app,
        };
        map.insert(app_id.to_string(), rec);
        self.save_app_locks_map(&map)?;
        Ok(summary)
    }

    pub fn verify_app_pin(&self, app_id: &str, pin: &str) -> bool {
        let cleaned = pin.trim();
        if cleaned.is_empty() {
            return false;
        }
        let map = self.load_app_locks_map();
        if let Some(rec) = map.get(app_id) {
            if !rec.use_vault_pin && !rec.pin_salt.is_empty() && !rec.pin_digest.is_empty() {
                let actual = Self::hash_secret(cleaned, &rec.pin_salt);
                return Self::constant_time_eq(&actual, &rec.pin_digest);
            }
        }
        // Fallback or shared vault PIN
        self.verify_pin(cleaned)
    }

    pub fn remove_app_lock(&self, app_id: &str) {
        let mut map = self.load_app_locks_map();
        if map.remove(app_id).is_some() {
            let _ = self.save_app_locks_map(&map);
        }
    }

    // =========================================================================
    // Real Native Windows Hello (WinRT UserConsentVerifier)
    // =========================================================================

    pub fn check_windows_hello_availability(lang: crate::i18n::Lang) -> WindowsHelloStatus {
        #[cfg(windows)]
        {
            use windows::Security::Credentials::UI::{
                UserConsentVerifier, UserConsentVerifierAvailability,
            };

            let result = (|| -> windows::core::Result<UserConsentVerifierAvailability> {
                let op = UserConsentVerifier::CheckAvailabilityAsync()?;
                op.get()
            })();

            match result {
                Ok(UserConsentVerifierAvailability::Available) => WindowsHelloStatus {
                    available: true,
                    status: "Available".into(),
                    reason: lang
                        .t(
                            "Windows Hello sẵn sàng (vân tay / khuôn mặt / PIN Windows).",
                            "Windows Hello is ready (fingerprint / face / Windows PIN).",
                        )
                        .into(),
                },
                Ok(UserConsentVerifierAvailability::DeviceNotPresent) => WindowsHelloStatus {
                    available: false,
                    status: "DeviceNotPresent".into(),
                    reason: lang
                        .t(
                            "Thiết bị chưa có cảm biến/phần cứng Windows Hello.",
                            "No Windows Hello biometric hardware found on this PC.",
                        )
                        .into(),
                },
                Ok(UserConsentVerifierAvailability::NotConfiguredForUser) => WindowsHelloStatus {
                    available: false,
                    status: "NotConfiguredForUser".into(),
                    reason: lang
                        .t(
                            "Tài khoản Windows chưa thiết lập Windows Hello trong Cài đặt.",
                            "Windows Hello is not set up for this Windows account.",
                        )
                        .into(),
                },
                Ok(UserConsentVerifierAvailability::DisabledByPolicy) => WindowsHelloStatus {
                    available: false,
                    status: "DisabledByPolicy".into(),
                    reason: lang
                        .t(
                            "Windows Hello đang bị tắt bởi chính sách hệ thống.",
                            "Windows Hello is disabled by system policy.",
                        )
                        .into(),
                },
                Ok(UserConsentVerifierAvailability::DeviceBusy) => WindowsHelloStatus {
                    available: false,
                    status: "DeviceBusy".into(),
                    reason: lang
                        .t(
                            "Thiết bị xác thực Windows Hello đang bận.",
                            "Windows Hello device is currently busy.",
                        )
                        .into(),
                },
                Ok(other) => WindowsHelloStatus {
                    available: false,
                    status: format!("{:?}", other),
                    reason: lang
                        .t(
                            "Windows Hello hiện không khả dụng.",
                            "Windows Hello is currently unavailable.",
                        )
                        .into(),
                },
                Err(e) => WindowsHelloStatus {
                    available: false,
                    status: "Error".into(),
                    reason: format!("{}: {}", lang.t("Lỗi kiểm tra Windows Hello", "Windows Hello check error"), e),
                },
            }
        }
        #[cfg(not(windows))]
        {
            WindowsHelloStatus {
                available: false,
                status: "Unsupported".into(),
                reason: lang
                    .t("Windows Hello chỉ hỗ trợ trên Windows.", "Windows Hello is only supported on Windows.")
                    .into(),
            }
        }
    }

    pub fn request_windows_hello_verification(
        message: &str,
        lang: crate::i18n::Lang,
    ) -> WindowsHelloVerifyResult {
        #[cfg(windows)]
        {
            use windows::core::HSTRING;
            use windows::Security::Credentials::UI::{
                UserConsentVerificationResult, UserConsentVerifier,
            };

            let prompt = HSTRING::from(message);
            let result = (|| -> windows::core::Result<UserConsentVerificationResult> {
                let op = UserConsentVerifier::RequestVerificationAsync(&prompt)?;
                op.get()
            })();

            match result {
                Ok(UserConsentVerificationResult::Verified) => WindowsHelloVerifyResult {
                    verified: true,
                    canceled: false,
                    unavailable: false,
                    status: "Verified".into(),
                    message: lang
                        .t("Xác thực Windows Hello thành công.", "Windows Hello verified.")
                        .into(),
                },
                Ok(UserConsentVerificationResult::Canceled) => WindowsHelloVerifyResult {
                    verified: false,
                    canceled: true,
                    unavailable: false,
                    status: "Canceled".into(),
                    message: lang
                        .t("Người dùng đã hủy xác thực Windows Hello.", "Windows Hello canceled.")
                        .into(),
                },
                Ok(UserConsentVerificationResult::RetriesExhausted) => WindowsHelloVerifyResult {
                    verified: false,
                    canceled: false,
                    unavailable: false,
                    status: "RetriesExhausted".into(),
                    message: lang
                        .t("Đã vượt quá số lần thử Windows Hello.", "Windows Hello retries exhausted.")
                        .into(),
                },
                Ok(UserConsentVerificationResult::DeviceNotPresent) => WindowsHelloVerifyResult {
                    verified: false,
                    canceled: false,
                    unavailable: true,
                    status: "DeviceNotPresent".into(),
                    message: lang
                        .t("Máy chưa có thiết bị Windows Hello.", "Windows Hello device not present.")
                        .into(),
                },
                Ok(UserConsentVerificationResult::NotConfiguredForUser) => {
                    WindowsHelloVerifyResult {
                        verified: false,
                        canceled: false,
                        unavailable: true,
                        status: "NotConfiguredForUser".into(),
                        message: lang
                            .t(
                                "Windows Hello chưa được thiết lập cho tài khoản này.",
                                "Windows Hello is not configured for this user.",
                            )
                            .into(),
                    }
                }
                Ok(UserConsentVerificationResult::DisabledByPolicy) => WindowsHelloVerifyResult {
                    verified: false,
                    canceled: false,
                    unavailable: true,
                    status: "DisabledByPolicy".into(),
                    message: lang
                        .t(
                            "Windows Hello đang bị vô hiệu hóa bởi chính sách.",
                            "Windows Hello is disabled by policy.",
                        )
                        .into(),
                },
                Ok(UserConsentVerificationResult::DeviceBusy) => WindowsHelloVerifyResult {
                    verified: false,
                    canceled: false,
                    unavailable: true,
                    status: "DeviceBusy".into(),
                    message: lang
                        .t("Thiết bị Windows Hello đang bận.", "Windows Hello device is busy.")
                        .into(),
                },
                Ok(other) => WindowsHelloVerifyResult {
                    verified: false,
                    canceled: false,
                    unavailable: true,
                    status: format!("{:?}", other),
                    message: lang
                        .t("Windows Hello không thể xác thực.", "Windows Hello unavailable.")
                        .into(),
                },
                Err(e) => WindowsHelloVerifyResult {
                    verified: false,
                    canceled: false,
                    unavailable: true,
                    status: "Error".into(),
                    message: format!("{}: {}", lang.t("Lỗi gọi Windows Hello", "Windows Hello error"), e),
                },
            }
        }
        #[cfg(not(windows))]
        {
            let _ = message;
            WindowsHelloVerifyResult {
                verified: false,
                canceled: false,
                unavailable: true,
                status: "Unsupported".into(),
                message: lang
                    .t("Windows Hello chỉ hỗ trợ trên Windows.", "Windows Hello is Windows-only.")
                    .into(),
            }
        }
    }
}
