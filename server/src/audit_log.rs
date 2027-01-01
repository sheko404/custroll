//! Append-only audit trail for Custroll control requests and lifecycle events.
//! - Keyed to `device_id` so agent code rotation never orphans audit history
//!   (also stores `owner_hash` for legacy fallback).
//! - Size-capped rotation keeping `audit.jsonl.1`..`audit.jsonl.N` (`0600`).
//! - Dedicated background writer thread so async HTTP/WS paths never block on disk I/O.

use crate::auth::{hash_secret, set_file_mode_0600};
use crate::lock_unpoisoned;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

enum WriterMsg {
    Line(String),
    Flush(mpsc::Sender<()>),
    Shutdown(mpsc::Sender<()>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: i64,
    pub time_iso: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_hash: Option<String>,
    pub device_id: String,
    pub client_ip: String,
    pub agent_name: String,
    pub endpoint: String,
    pub two_factor_decision: String,
    pub status_code: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<Value>,
}

pub fn hash_owner(owner_code: &str) -> String {
    let h = hash_secret(&owner_code.trim().to_uppercase());
    h[..24.min(h.len())].to_string()
}

pub struct AuditLog {
    pub path: PathBuf,
    pub max_bytes: u64,
    pub backup_count: usize,
    io_lock: Arc<Mutex<()>>,
    tx: Mutex<mpsc::Sender<WriterMsg>>,
    alive: Arc<AtomicBool>,
}

impl AuditLog {
    pub fn new(path: PathBuf, max_bytes: Option<u64>, backup_count: Option<usize>) -> Self {
        let max_b = max_bytes
            .unwrap_or_else(|| {
                std::env::var("CUSTROLL_AUDIT_MAX_BYTES")
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(5 * 1024 * 1024)
            })
            .max(256);
        let backups = backup_count
            .unwrap_or_else(|| {
                std::env::var("CUSTROLL_AUDIT_BACKUP_COUNT")
                    .ok()
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(5)
            })
            .max(1);

        let (tx, rx) = mpsc::channel::<WriterMsg>();
        let io_lock = Arc::new(Mutex::new(()));
        let alive = Arc::new(AtomicBool::new(true));

        let thread_path = path.clone();
        let thread_lock = Arc::clone(&io_lock);
        let thread_alive = Arc::clone(&alive);

        let _ = thread::Builder::new()
            .name("custroll-audit-writer".to_string())
            .spawn(move || {
                while let Ok(msg) = rx.recv() {
                    match msg {
                        WriterMsg::Line(line) => {
                            let _g = lock_unpoisoned(&thread_lock);
                            let _ = write_line_locked(&thread_path, max_b, backups, &line);
                        }
                        WriterMsg::Flush(ack) => {
                            let _ = ack.send(());
                        }
                        WriterMsg::Shutdown(ack) => {
                            let _ = ack.send(());
                            break;
                        }
                    }
                }
                thread_alive.store(false, Ordering::SeqCst);
            });

        Self {
            path,
            max_bytes: max_b,
            backup_count: backups,
            io_lock,
            tx: Mutex::new(tx),
            alive,
        }
    }

    pub fn is_alive(&self) -> bool {
        if !self.alive.load(Ordering::SeqCst) {
            return false;
        }
        // Actively verify the background writer thread is actually pumping its queue
        let (ack_tx, ack_rx) = mpsc::channel();
        let sent = lock_unpoisoned(&self.tx).send(WriterMsg::Flush(ack_tx)).is_ok();
        sent && ack_rx.recv_timeout(Duration::from_millis(500)).is_ok()
    }

    pub fn flush(&self) {
        let (ack_tx, ack_rx) = mpsc::channel();
        if lock_unpoisoned(&self.tx).send(WriterMsg::Flush(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(5));
        }
    }

    pub fn shutdown(&self) {
        let (ack_tx, ack_rx) = mpsc::channel();
        if lock_unpoisoned(&self.tx).send(WriterMsg::Shutdown(ack_tx)).is_ok() {
            let _ = ack_rx.recv_timeout(Duration::from_secs(5));
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &self,
        owner_code: &str,
        device_id: &str,
        client_ip: &str,
        endpoint: &str,
        two_factor_decision: &str,
        agent_name: &str,
        status_code: u16,
        details: Option<Value>,
    ) -> AuditEntry {
        let now_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let entry = AuditEntry {
            timestamp: now_s,
            time_iso: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            owner_hash: Some(hash_owner(owner_code)),
            device_id: if device_id.trim().is_empty() {
                "unknown".to_string()
            } else {
                device_id.trim().to_string()
            },
            client_ip: if client_ip.trim().is_empty() {
                "unknown".to_string()
            } else {
                client_ip.trim().to_string()
            },
            agent_name: if agent_name.trim().is_empty() {
                "Unidentified Agent".to_string()
            } else {
                agent_name.trim().to_string()
            },
            endpoint: if endpoint.trim().is_empty() {
                "unknown".to_string()
            } else {
                endpoint.trim().to_string()
            },
            two_factor_decision: if two_factor_decision.trim().is_empty() {
                "unknown".to_string()
            } else {
                two_factor_decision.trim().to_string()
            },
            status_code,
            details,
        };
        if let Ok(mut line) = serde_json::to_string(&entry) {
            line.push('\n');
            let _ = lock_unpoisoned(&self.tx).send(WriterMsg::Line(line));
        }
        entry
    }

    fn iter_files_newest_first(&self) -> Vec<PathBuf> {
        let mut files = Vec::new();
        if self.path.exists() {
            files.push(self.path.clone());
        }
        for idx in 1..=self.backup_count {
            let bp = backup_path(&self.path, idx);
            if bp.exists() {
                files.push(bp);
            }
        }
        files
    }

    pub fn read_recent(&self, owner_code: &str, limit: usize, device_id: &str) -> Vec<AuditEntry> {
        self.flush();
        let cap = limit.clamp(1, 200);
        let target_dev = device_id.trim();
        let target_hash = if owner_code.is_empty() {
            String::new()
        } else {
            hash_owner(owner_code)
        };
        let mut results = Vec::new();
        let _guard = lock_unpoisoned(&self.io_lock);
        for fpath in self.iter_files_newest_first() {
            if results.len() >= cap {
                break;
            }
            let Ok(content) = fs::read_to_string(&fpath) else {
                continue;
            };
            for raw_line in content.lines().rev() {
                if results.len() >= cap {
                    break;
                }
                let line = raw_line.trim();
                if line.is_empty() {
                    continue;
                }
                let Ok(mut rec) = serde_json::from_str::<AuditEntry>(line) else {
                    continue;
                };
                let matched = if !target_dev.is_empty() {
                    rec.device_id == target_dev
                } else {
                    !target_hash.is_empty() && rec.owner_hash.as_deref() == Some(target_hash.as_str())
                };
                if matched {
                    rec.owner_hash = None; // Match Python output shape (omits internal owner_hash)
                    results.push(rec);
                }
            }
        }
        results
    }

    pub async fn read_recent_async(
        self: &Arc<Self>,
        owner_code: String,
        limit: usize,
        device_id: String,
    ) -> Vec<AuditEntry> {
        let this = Arc::clone(self);
        tokio::task::spawn_blocking(move || this.read_recent(&owner_code, limit, &device_id))
            .await
            .unwrap_or_default()
    }
}

fn backup_path(base: &Path, idx: usize) -> PathBuf {
    let fname = base
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("audit.jsonl");
    base.with_file_name(format!("{fname}.{idx}"))
}

fn rotate_locked(base: &Path, backup_count: usize) {
    let oldest = backup_path(base, backup_count);
    if oldest.exists() {
        let _ = fs::remove_file(&oldest);
    }
    for idx in (1..backup_count).rev() {
        let src = backup_path(base, idx);
        let dst = backup_path(base, idx + 1);
        if src.exists() {
            let _ = fs::rename(&src, &dst);
        }
    }
    if base.exists() {
        let _ = fs::rename(base, backup_path(base, 1));
    }
}

fn write_line_locked(base: &Path, max_bytes: u64, backup_count: usize, line: &str) -> std::io::Result<()> {
    if let Some(parent) = base.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(meta) = fs::metadata(base) {
        if meta.len() + line.len() as u64 > max_bytes {
            rotate_locked(base, backup_count);
        }
    }
    let is_new = !base.exists();
    let mut fh = OpenOptions::new().create(true).append(true).open(base)?;
    fh.write_all(line.as_bytes())?;
    fh.flush()?;
    if is_new {
        set_file_mode_0600(base);
    }
    Ok(())
}
