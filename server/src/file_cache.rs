//! Temporary two-way file relay cache:
//! - Upload (agent -> device): stores uploaded file briefly until fetched once, then deletes.
//! - Pull (device -> agent): reserves a one-time transfer slot for the device to push into,
//!   returns bytes to agent, and deletes immediately.
//! - Auto-expires items after 5 minutes if never fetched.

use crate::auth::now_secs_f64;
use crate::lock_unpoisoned;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

pub const CACHE_TTL_SECONDS: f64 = 300.0;
pub const MAX_FILE_SIZE_BYTES: usize = 50 * 1024 * 1024;

/// Canonical maximum file size enforced uniformly across all file & audio
/// upload/push/pull/call endpoints (REST + MCP). Defaults to 50 MB and can
/// be overridden with `CUSTROLL_MAX_FILE_BYTES` (minimum 1024 bytes).
pub fn max_file_size_bytes() -> usize {
    std::env::var("CUSTROLL_MAX_FILE_BYTES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n >= 1024)
        .unwrap_or(MAX_FILE_SIZE_BYTES)
}

pub fn max_file_size_label(limit_bytes: usize) -> String {
    if limit_bytes % (1024 * 1024) == 0 {
        format!("{} MB", limit_bytes / (1024 * 1024))
    } else if limit_bytes % 1024 == 0 {
        format!("{} KB", limit_bytes / 1024)
    } else {
        format!("{limit_bytes} bytes")
    }
}

pub fn remove_files_off_runtime(paths: Vec<PathBuf>) {
    if paths.is_empty() {
        return;
    }
    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::task::spawn_blocking(move || {
            for p in paths {
                let _ = fs::remove_file(&p);
            }
        });
    } else {
        for p in paths {
            let _ = fs::remove_file(&p);
        }
    }
}

#[derive(Debug, Clone)]
pub struct CachedFile {
    pub file_id: String,
    pub owner_code: String,
    pub filename: String,
    pub mime_type: String,
    pub path: PathBuf,
    pub size_bytes: usize,
    pub created_at: f64,
}

#[derive(Debug, Clone)]
struct PullReservation {
    owner_code: String,
    created_at: f64,
}

struct FileCacheInner {
    files: HashMap<String, CachedFile>,
    pull_reservations: HashMap<String, PullReservation>,
}

pub struct FileRelayCache {
    pub cache_dir: PathBuf,
    inner: Mutex<FileCacheInner>,
}

impl FileRelayCache {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().join("custroll_cache");
        let _ = fs::create_dir_all(&dir);
        Self {
            cache_dir: dir,
            inner: Mutex::new(FileCacheInner {
                files: HashMap::new(),
                pull_reservations: HashMap::new(),
            }),
        }
    }

    pub fn safe_filename(name: &str) -> String {
        let base = Path::new(name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file.bin");
        let cleaned: String = base
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .take(120)
            .collect();
        if cleaned.is_empty() {
            "file.bin".to_string()
        } else {
            cleaned
        }
    }

    fn cleanup_locked(inner: &mut FileCacheInner) -> Vec<PathBuf> {
        let now = now_secs_f64();
        let expired: Vec<String> = inner
            .files
            .iter()
            .filter(|(_, item)| now - item.created_at > CACHE_TTL_SECONDS)
            .map(|(k, _)| k.clone())
            .collect();
        let mut to_remove = Vec::with_capacity(expired.len());
        for fid in expired {
            if let Some(item) = inner.files.remove(&fid) {
                to_remove.push(item.path);
            }
        }
        inner
            .pull_reservations
            .retain(|_, r| now - r.created_at <= CACHE_TTL_SECONDS);
        to_remove
    }

    pub fn put(
        &self,
        owner_code: &str,
        filename: &str,
        content: &[u8],
        mime_type: &str,
    ) -> io::Result<CachedFile> {
        let limit = max_file_size_bytes();
        if content.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("File too large (max {})", max_file_size_label(limit)),
            ));
        }
        let _ = fs::create_dir_all(&self.cache_dir);
        let file_id = Uuid::new_v4().simple().to_string();
        let safe_name = Self::safe_filename(filename);
        let path = self.cache_dir.join(format!("{file_id}_{safe_name}"));
        // Perform disk write BEFORE acquiring the mutex so lock holders never block on I/O.
        fs::write(&path, content)?;
        let item = CachedFile {
            file_id: file_id.clone(),
            owner_code: owner_code.to_string(),
            filename: safe_name,
            mime_type: if mime_type.is_empty() {
                "application/octet-stream".to_string()
            } else {
                mime_type.to_string()
            },
            path,
            size_bytes: content.len(),
            created_at: now_secs_f64(),
        };
        let expired = {
            let mut inner = lock_unpoisoned(&self.inner);
            let exp = Self::cleanup_locked(&mut inner);
            inner.files.insert(file_id, item.clone());
            exp
        };
        for p in expired {
            let _ = fs::remove_file(&p);
        }
        Ok(item)
    }

    pub async fn put_async(
        self: &Arc<Self>,
        owner_code: String,
        filename: String,
        content: Vec<u8>,
        mime_type: String,
    ) -> io::Result<CachedFile> {
        let cache = Arc::clone(self);
        tokio::task::spawn_blocking(move || cache.put(&owner_code, &filename, &content, &mime_type))
            .await
            .map_err(|e| io::Error::other(format!("file cache task failed: {e}")))?
    }

    pub fn pop_for_owner(&self, file_id: &str, owner_code: &str) -> Option<(CachedFile, Vec<u8>)> {
        let (item_opt, expired) = {
            let mut inner = lock_unpoisoned(&self.inner);
            let exp = Self::cleanup_locked(&mut inner);
            let matches = inner
                .files
                .get(file_id)
                .map(|i| i.owner_code == owner_code)
                .unwrap_or(false);
            if !matches {
                (None, exp)
            } else {
                let item = inner.files.remove(file_id);
                inner.pull_reservations.remove(file_id);
                (item, exp)
            }
        };
        for p in expired {
            let _ = fs::remove_file(&p);
        }
        let item = item_opt?;
        let data = fs::read(&item.path).unwrap_or_default();
        let _ = fs::remove_file(&item.path);
        Some((item, data))
    }

    pub async fn pop_for_owner_async(
        self: &Arc<Self>,
        file_id: String,
        owner_code: String,
    ) -> Option<(CachedFile, Vec<u8>)> {
        let cache = Arc::clone(self);
        tokio::task::spawn_blocking(move || cache.pop_for_owner(&file_id, &owner_code))
            .await
            .ok()
            .flatten()
    }

    pub fn reserve_pull(&self, owner_code: &str) -> String {
        let (transfer_id, expired) = {
            let mut inner = lock_unpoisoned(&self.inner);
            let exp = Self::cleanup_locked(&mut inner);
            let transfer_id = Uuid::new_v4().simple().to_string();
            inner.pull_reservations.insert(
                transfer_id.clone(),
                PullReservation {
                    owner_code: owner_code.to_string(),
                    created_at: now_secs_f64(),
                },
            );
            (transfer_id, exp)
        };
        remove_files_off_runtime(expired);
        transfer_id
    }

    pub fn complete_pull(
        &self,
        transfer_id: &str,
        owner_code: &str,
        filename: &str,
        content: &[u8],
        mime_type: &str,
    ) -> Option<CachedFile> {
        if content.len() > max_file_size_bytes() {
            return None;
        }
        let (valid, expired) = {
            let mut inner = lock_unpoisoned(&self.inner);
            let exp = Self::cleanup_locked(&mut inner);
            let ok = inner
                .pull_reservations
                .get(transfer_id)
                .map(|r| r.owner_code == owner_code)
                .unwrap_or(false);
            if ok {
                inner.pull_reservations.remove(transfer_id);
            }
            (ok, exp)
        };
        for p in expired {
            let _ = fs::remove_file(&p);
        }
        if !valid {
            return None;
        }
        let _ = fs::create_dir_all(&self.cache_dir);
        let safe_name = Self::safe_filename(filename);
        let path = self.cache_dir.join(format!("pull_{transfer_id}_{safe_name}"));
        fs::write(&path, content).ok()?;
        let item = CachedFile {
            file_id: transfer_id.to_string(),
            owner_code: owner_code.to_string(),
            filename: safe_name,
            mime_type: if mime_type.is_empty() {
                "application/octet-stream".to_string()
            } else {
                mime_type.to_string()
            },
            path,
            size_bytes: content.len(),
            created_at: now_secs_f64(),
        };
        let mut inner = lock_unpoisoned(&self.inner);
        inner.files.insert(transfer_id.to_string(), item.clone());
        Some(item)
    }

    pub async fn complete_pull_async(
        self: &Arc<Self>,
        transfer_id: String,
        owner_code: String,
        filename: String,
        content: Vec<u8>,
        mime_type: String,
    ) -> Option<CachedFile> {
        let cache = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            cache.complete_pull(&transfer_id, &owner_code, &filename, &content, &mime_type)
        })
        .await
        .ok()
        .flatten()
    }

    pub fn delete(&self, file_id: &str) {
        let path_opt = {
            let mut inner = lock_unpoisoned(&self.inner);
            inner.pull_reservations.remove(file_id);
            inner.files.remove(file_id).map(|item| item.path)
        };
        if let Some(p) = path_opt {
            let _ = fs::remove_file(&p);
        }
    }

    pub async fn delete_async(self: &Arc<Self>, file_id: String) {
        let cache = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || cache.delete(&file_id)).await;
    }
}

impl Default for FileRelayCache {
    fn default() -> Self {
        Self::new()
    }
}
