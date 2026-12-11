use std::fs;
use std::path::{Component, Path, PathBuf};

/// Guards access to vault operations and validates filesystem paths.
#[derive(Debug, Clone)]
pub struct VaultGuard {
    pub runtime_dir: PathBuf,
}

impl VaultGuard {
    pub fn new(runtime_dir: impl AsRef<Path>) -> Self {
        let p = runtime_dir.as_ref();
        let resolved = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        Self {
            runtime_dir: resolved,
        }
    }

    pub fn require_unlocked(&self, unlocked: bool) -> Result<(), String> {
        if !unlocked {
            return Err("Multi Verse RS đang bị khóa / Vault is locked.".into());
        }
        Ok(())
    }

    pub fn validate_existing_file(&self, raw_path: &str) -> Result<PathBuf, String> {
        let cleaned = raw_path
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim();
        if cleaned.is_empty() {
            return Err("Đường dẫn tệp nguồn không hợp lệ.".into());
        }
        let path = Path::new(cleaned);
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err("Đường dẫn tệp nguồn không hợp lệ.".into());
        }
        if !path.exists() || !path.is_file() {
            return Err(format!("Không tìm thấy tệp: {}", path.display()));
        }
        Ok(fs::canonicalize(path)
            .map(strip_extended_length_prefix)
            .unwrap_or_else(|_| path.to_path_buf()))
    }

    pub fn validate_target_dir(&self, raw_dir: &str) -> Result<PathBuf, String> {
        let cleaned = raw_dir
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim();
        if cleaned.is_empty() {
            return Err("Đường dẫn thư mục đích không hợp lệ.".into());
        }
        let path = Path::new(cleaned);
        if path.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err("Đường dẫn thư mục đích không hợp lệ.".into());
        }
        fs::create_dir_all(path)
            .map_err(|e| format!("Không thể tạo thư mục đích {}: {}", path.display(), e))?;
        Ok(fs::canonicalize(path)
            .map(strip_extended_length_prefix)
            .unwrap_or_else(|_| path.to_path_buf()))
    }
}

/// Removes Windows `\\?\` verbatim prefix from canonicalized paths for clean display and Win32 interop.
pub fn strip_extended_length_prefix(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(s) = path.to_str() {
            if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
                return PathBuf::from(format!(r"\\{}", stripped));
            }
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                return PathBuf::from(stripped);
            }
        }
    }
    path
}
