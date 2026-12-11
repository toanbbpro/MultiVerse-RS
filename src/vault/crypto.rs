use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

const CHUNK_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SvPackage {
    original_name: String,
    size: u64,
    sha256: String,
    nonce: String,
    chunks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultItemSummary {
    pub item_name: String,
    pub original_name: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptResult {
    pub item: String,
    pub original_name: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecryptResult {
    pub exported_to: String,
    pub sha256: String,
}

/// 100% compatible with Python `vault/crypto_engine.py` `.svpkg` encrypted packages.
#[derive(Debug, Clone)]
pub struct VaultCryptoEngine {
    pub items_dir: PathBuf,
    pub auth_dir: PathBuf,
    pub key_file: PathBuf,
    master_key: Vec<u8>,
}

impl VaultCryptoEngine {
    pub fn new(items_dir: impl AsRef<Path>, auth_dir: impl AsRef<Path>) -> Self {
        let items = items_dir.as_ref().to_path_buf();
        let auth = auth_dir.as_ref().to_path_buf();
        let _ = fs::create_dir_all(&items);
        let _ = fs::create_dir_all(&auth);
        let key_file = auth.join("vault_master.key");
        let master_key = Self::load_or_create_key(&key_file);
        Self {
            items_dir: items,
            auth_dir: auth,
            key_file,
            master_key,
        }
    }

    fn load_or_create_key(key_file: &Path) -> Vec<u8> {
        if let Ok(raw) = fs::read(key_file) {
            if raw.len() >= 32 {
                return raw[..32].to_vec();
            }
        }
        let mut key = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        let _ = fs::write(key_file, &key);
        key
    }

    fn xor_stream(chunk: &[u8], key: &[u8], nonce: &[u8], chunk_idx: u32) -> Vec<u8> {
        let mut out = vec![0u8; chunk.len()];
        let mut offset = 0usize;
        let mut block_counter: u32 = 0;
        while offset < chunk.len() {
            let mut hasher = Sha256::new();
            hasher.update(key);
            hasher.update(nonce);
            hasher.update(chunk_idx.to_be_bytes());
            hasher.update(block_counter.to_be_bytes());
            let stream = hasher.finalize();
            let take = stream.len().min(chunk.len() - offset);
            for i in 0..take {
                out[offset + i] = chunk[offset + i] ^ stream[i];
            }
            offset += take;
            block_counter = block_counter.wrapping_add(1);
        }
        out
    }

    pub fn encrypt_file(&self, src_path: impl AsRef<Path>) -> Result<EncryptResult, String> {
        let src = src_path.as_ref();
        if !src.is_file() {
            return Err(format!("Không tìm thấy tệp: {}", src.display()));
        }
        let file_name = src
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "Tên tệp không hợp lệ.".to_string())?
            .to_string();
        let file_size = fs::metadata(src).map(|m| m.len()).unwrap_or(0);

        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);

        let mut f = File::open(src).map_err(|e| format!("Không thể mở tệp: {}", e))?;
        let mut sha256_hasher = Sha256::new();
        let mut cipher_chunks = Vec::new();
        let mut buf = vec![0u8; CHUNK_SIZE];
        let mut idx: u32 = 0;

        loop {
            let n = f.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            let part = &buf[..n];
            sha256_hasher.update(part);
            let enc = Self::xor_stream(part, &self.master_key, &nonce, idx);
            cipher_chunks.push(B64.encode(enc));
            idx += 1;
        }

        let record_name = format!("{}.svpkg", file_name);
        let dest = self.items_dir.join(&record_name);
        let package = SvPackage {
            original_name: file_name.clone(),
            size: file_size,
            sha256: hex::encode(sha256_hasher.finalize()),
            nonce: B64.encode(nonce),
            chunks: cipher_chunks,
        };
        let json = serde_json::to_string(&package).map_err(|e| e.to_string())?;
        fs::write(&dest, json).map_err(|e| e.to_string())?;

        Ok(EncryptResult {
            item: record_name,
            original_name: file_name,
            size: file_size,
        })
    }

    pub fn decrypt_to_dir(
        &self,
        item_name: &str,
        dest_dir: impl AsRef<Path>,
    ) -> Result<DecryptResult, String> {
        let pkg_path = self.items_dir.join(item_name);
        if !pkg_path.is_file() {
            return Err(format!("Không tìm thấy gói dữ liệu: {}", item_name));
        }
        let raw = fs::read_to_string(&pkg_path).map_err(|e| e.to_string())?;
        let package: SvPackage = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
        let nonce = B64
            .decode(package.nonce.as_bytes())
            .map_err(|e| format!("Nonce không hợp lệ: {}", e))?;

        let dest_root = dest_dir.as_ref();
        fs::create_dir_all(dest_root).map_err(|e| e.to_string())?;
        let dest = dest_root.join(&package.original_name);

        let mut out_f = File::create(&dest).map_err(|e| e.to_string())?;
        let mut sha256_hasher = Sha256::new();

        for (idx, b64_part) in package.chunks.iter().enumerate() {
            let enc = B64
                .decode(b64_part.as_bytes())
                .map_err(|e| format!("Dữ liệu mã hóa không hợp lệ: {}", e))?;
            let plain = Self::xor_stream(&enc, &self.master_key, &nonce, idx as u32);
            sha256_hasher.update(&plain);
            out_f.write_all(&plain).map_err(|e| e.to_string())?;
        }

        let actual_hash = hex::encode(sha256_hasher.finalize());
        if !package.sha256.is_empty() {
            let eq = actual_hash.len() == package.sha256.len()
                && bool::from(actual_hash.as_bytes().ct_eq(package.sha256.as_bytes()));
            if !eq {
                return Err("Kiểm tra toàn vẹn SHA-256 thất bại sau khi giải mã.".into());
            }
        }

        Ok(DecryptResult {
            exported_to: dest.to_string_lossy().to_string(),
            sha256: actual_hash,
        })
    }

    pub fn list_items(&self) -> Vec<VaultItemSummary> {
        let mut results = Vec::new();
        let Ok(entries) = fs::read_dir(&self.items_dir) else {
            return results;
        };
        let mut paths: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|x| x.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("svpkg"))
            .collect();
        paths.sort();

        for p in paths {
            let item_name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();
            let stem = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();
            if let Ok(raw) = fs::read_to_string(&p) {
                if let Ok(meta) = serde_json::from_str::<SvPackage>(&raw) {
                    results.push(VaultItemSummary {
                        item_name,
                        original_name: meta.original_name,
                        size: meta.size,
                    });
                    continue;
                }
            }
            let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            results.push(VaultItemSummary {
                item_name,
                original_name: stem,
                size,
            });
        }
        results
    }
}
