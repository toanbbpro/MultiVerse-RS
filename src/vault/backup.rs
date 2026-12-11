use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupFileEntry {
    name: String,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupManifest {
    include_auth: bool,
    files: Vec<BackupFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupResult {
    pub backup_dir: String,
    pub manifest: String,
    pub file_count: usize,
}

#[derive(Debug, Clone)]
pub struct VhdxBackupManager {
    pub vhdx_path: PathBuf,
    pub auth_dir: PathBuf,
}

impl VhdxBackupManager {
    pub fn new(vhdx_path: impl AsRef<Path>, auth_dir: impl AsRef<Path>) -> Self {
        Self {
            vhdx_path: vhdx_path.as_ref().to_path_buf(),
            auth_dir: auth_dir.as_ref().to_path_buf(),
        }
    }

    fn file_sha256(path: &Path) -> Result<String, String> {
        let mut f = File::open(path).map_err(|e| e.to_string())?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = f.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hex::encode(hasher.finalize()))
    }

    fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
        fs::create_dir_all(dst).map_err(|e| e.to_string())?;
        for entry in fs::read_dir(src).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let ty = entry.file_type().map_err(|e| e.to_string())?;
            let dst_path = dst.join(entry.file_name());
            if ty.is_dir() {
                Self::copy_dir_recursive(&entry.path(), &dst_path)?;
            } else if ty.is_file() {
                fs::copy(entry.path(), &dst_path).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    pub fn create_backup(
        &self,
        target_dir: impl AsRef<Path>,
        include_auth: bool,
    ) -> Result<BackupResult, String> {
        let target = target_dir.as_ref();
        fs::create_dir_all(target).map_err(|e| e.to_string())?;

        let mut manifest = BackupManifest {
            include_auth,
            files: Vec::new(),
        };

        if self.vhdx_path.is_file() {
            if let Some(name) = self.vhdx_path.file_name() {
                let dst_vhdx = target.join(name);
                fs::copy(&self.vhdx_path, &dst_vhdx).map_err(|e| e.to_string())?;
                manifest.files.push(BackupFileEntry {
                    name: name.to_string_lossy().to_string(),
                    sha256: Self::file_sha256(&dst_vhdx)?,
                });
            }
        }

        if let Some(parent) = self.vhdx_path.parent() {
            let items_dir = parent.join("items");
            if items_dir.is_dir() {
                let dst_items = target.join("items");
                if dst_items.exists() {
                    let _ = fs::remove_dir_all(&dst_items);
                }
                Self::copy_dir_recursive(&items_dir, &dst_items)?;
            }
            let apps_registry = parent.join("apps").join("apps_registry.json");
            if apps_registry.is_file() {
                let dst_reg = target.join("apps_registry.json");
                fs::copy(&apps_registry, &dst_reg).map_err(|e| e.to_string())?;
                manifest.files.push(BackupFileEntry {
                    name: "apps_registry.json".into(),
                    sha256: Self::file_sha256(&dst_reg)?,
                });
            }
        }

        if include_auth && self.auth_dir.is_dir() {
            let dst_auth = target.join("auth_snapshot");
            if dst_auth.exists() {
                let _ = fs::remove_dir_all(&dst_auth);
            }
            Self::copy_dir_recursive(&self.auth_dir, &dst_auth)?;
        }

        let manifest_path = target.join("backup_manifest.json");
        let json = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
        fs::write(&manifest_path, json).map_err(|e| e.to_string())?;

        Ok(BackupResult {
            backup_dir: target.to_string_lossy().to_string(),
            manifest: manifest_path.to_string_lossy().to_string(),
            file_count: manifest.files.len(),
        })
    }
}
