//! Credential & pairing manager for Custroll:
//! - Agent pairing codes: 8-character alphanumeric codes (31-char alphabet -> 31^8 = 852,891,037,441)
//! - Device credentials: 256-bit random secrets (`cdev_...`) stored hashed (SHA-256)
//! - Server pairing secret (`cpair_...`) with constant-time verification and `.env` rotation
//! - Single-use short-lived WebSocket tickets (`cwt_...`)
//! - Per-IP rate limiter & per-code lockout with hard memory caps.

use crate::{read_unpoisoned, safe_prefix, write_unpoisoned};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

/// Unambiguous uppercase letters + digits (31 chars -> 31^8 = 852,891,037,441 combinations)
pub const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";
pub const CODE_LENGTH: usize = 8;
pub const DEVICE_SECRET_PREFIX: &str = "cdev_";
pub const PAIRING_SECRET_PREFIX: &str = "cpair_";
pub const WS_TICKET_PREFIX: &str = "cwt_";
pub const WS_TICKET_TTL_SECONDS: u64 = 30;
pub const MAX_FAILS_PER_MIN: usize = 25;

pub fn now_secs_f64() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn now_secs_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn normalize_code(raw: &str) -> String {
    raw.trim()
        .to_uppercase()
        .replace('-', "")
        .replace(' ', "")
}

pub fn generate_code() -> String {
    let mut rng = rand::thread_rng();
    (0..CODE_LENGTH)
        .map(|_| {
            let idx = rng.gen_range(0..ALPHABET.len());
            ALPHABET[idx] as char
        })
        .collect()
}

pub fn generate_token_urlsafe(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill(&mut buf[..]);
    URL_SAFE_NO_PAD.encode(buf)
}

pub fn generate_device_secret() -> String {
    format!("{DEVICE_SECRET_PREFIX}{}", generate_token_urlsafe(32))
}

pub fn generate_pairing_secret() -> String {
    format!("{PAIRING_SECRET_PREFIX}{}", generate_token_urlsafe(24))
}

pub fn hash_secret(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn ct_eq_str(a: &str, b: &str) -> bool {
    a.as_bytes().len() == b.as_bytes().len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub fn set_file_mode_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub fn atomic_write_string_0600(path: &Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp_name = format!(
        "{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("data"),
        uuid::Uuid::new_v4().simple()
    );
    let tmp = path.with_file_name(tmp_name);
    fs::write(&tmp, content)?;
    set_file_mode_0600(&tmp);
    fs::rename(&tmp, path)?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeRecord {
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_id: String,
    pub owner_code: String,
    pub secret_hash: String,
    pub label: String,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub struct VerifiedDevice {
    pub device_id: String,
    pub owner_code: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairedDeviceResult {
    pub code: String,
    pub device_secret: String,
    pub device_id: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RevokeDeviceResult {
    pub device_id: String,
    pub owner_code: String,
    pub code_revoked: bool,
    pub tickets_killed: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RotatePairingResult {
    pub pairing_secret: String,
    pub env_updated: bool,
    pub warning: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WsTicketResult {
    pub ticket: String,
    pub expires_in: u64,
}

#[derive(Debug, Clone)]
struct WsTicketRecord {
    device_id: String,
    owner_code: String,
    label: String,
    expires_at: f64,
}

#[derive(Debug, Serialize, Deserialize)]
struct CodesFilePayload {
    #[serde(default)]
    _pairing_secret: String,
    #[serde(default)]
    _pairing_env_seed: String,
    #[serde(default)]
    _codes: HashMap<String, CodeRecord>,
    #[serde(default)]
    _devices: HashMap<String, DeviceRecord>,
}

struct CodeStoreInner {
    codes: HashMap<String, CodeRecord>,
    devices: HashMap<String, DeviceRecord>,
    ws_tickets: HashMap<String, WsTicketRecord>,
    pairing_secret: String,
    pairing_env_seed: String,
    pairing_secret_auto_generated: bool,
    loaded_from_existing_file: bool,
}

pub struct CodeStore {
    pub path: PathBuf,
    inner: RwLock<CodeStoreInner>,
}

impl CodeStore {
    pub fn new(path: PathBuf) -> Self {
        let store = Self {
            path,
            inner: RwLock::new(CodeStoreInner {
                codes: HashMap::new(),
                devices: HashMap::new(),
                ws_tickets: HashMap::new(),
                pairing_secret: String::new(),
                pairing_env_seed: String::new(),
                pairing_secret_auto_generated: false,
                loaded_from_existing_file: false,
            }),
        };
        store.load();
        store
    }

    fn load(&self) {
        let mut inner = write_unpoisoned(&self.inner);
        if self.path.exists() {
            inner.loaded_from_existing_file = true;
            if let Ok(raw) = fs::read_to_string(&self.path) {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                    if let Some(obj) = val.as_object() {
                        if obj.contains_key("_codes") || obj.contains_key("_devices") {
                            if let Ok(parsed) = serde_json::from_value::<CodesFilePayload>(val) {
                                inner.codes = parsed._codes;
                                inner.devices = parsed._devices;
                                inner.pairing_secret = parsed._pairing_secret;
                                inner.pairing_env_seed = parsed._pairing_env_seed;
                            }
                        } else {
                            // Legacy flat format: { CODE: { label, created_at } }
                            for (k, v) in obj {
                                if !k.starts_with('_') {
                                    if let Ok(rec) = serde_json::from_value::<CodeRecord>(v.clone()) {
                                        inner.codes.insert(k.clone(), rec);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut dirty = false;
        let env_pairing = std::env::var("CUSTROLL_PAIRING_SECRET")
            .unwrap_or_default()
            .trim()
            .to_string();
        if !env_pairing.is_empty() {
            let env_hash = hash_secret(&env_pairing);
            if inner.pairing_secret.is_empty() || env_hash != inner.pairing_env_seed {
                inner.pairing_secret = env_pairing;
                inner.pairing_env_seed = env_hash;
                dirty = true;
            }
        } else if inner.pairing_secret.is_empty() {
            inner.pairing_secret = generate_pairing_secret();
            inner.pairing_secret_auto_generated = true;
            dirty = true;
            let abs_path = self.path.canonicalize().unwrap_or_else(|_| self.path.clone());
            println!(
                "\n[CUSTROLL] Auto-generated server pairing secret: {}\n[CUSTROLL] Saved in: {}\n[CUSTROLL] Enter this secret once in the Custroll app Settings to pair a device (or set CUSTROLL_PAIRING_SECRET in .env).\n",
                inner.pairing_secret,
                abs_path.display()
            );
        }

        if inner.codes.is_empty() {
            let code = Self::mint_unique_code_locked(&inner.codes);
            inner.codes.insert(
                code.clone(),
                CodeRecord {
                    label: "default".to_string(),
                    device_id: None,
                    created_at: now_secs_i64(),
                },
            );
            dirty = true;
        }

        if dirty || !self.path.exists() {
            let _ = self.save_locked(&inner);
        }
    }

    fn save_locked(&self, inner: &CodeStoreInner) -> std::io::Result<()> {
        let payload = CodesFilePayload {
            _pairing_secret: inner.pairing_secret.clone(),
            _pairing_env_seed: inner.pairing_env_seed.clone(),
            _codes: inner.codes.clone(),
            _devices: inner.devices.clone(),
        };
        let text = serde_json::to_string_pretty(&payload)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        atomic_write_string_0600(&self.path, &text)
    }

    fn mint_unique_code_locked(codes: &HashMap<String, CodeRecord>) -> String {
        for _ in 0..30 {
            let c = generate_code();
            if !codes.contains_key(&c) {
                return c;
            }
        }
        generate_code()
    }

    pub fn get_pairing_secret(&self) -> String {
        read_unpoisoned(&self.inner).pairing_secret.clone()
    }

    pub fn pairing_secret_auto_generated(&self) -> bool {
        read_unpoisoned(&self.inner).pairing_secret_auto_generated
    }

    pub fn verify_pairing_secret(&self, raw: &str) -> bool {
        let provided = raw.trim();
        let expected = self.get_pairing_secret();
        if provided.is_empty() || expected.is_empty() {
            return false;
        }
        ct_eq_str(provided, &expected)
    }

    pub fn rotate_pairing_secret(&self, env_file: Option<&Path>) -> RotatePairingResult {
        let mut inner = write_unpoisoned(&self.inner);
        let new_secret = generate_pairing_secret();
        inner.pairing_secret = new_secret.clone();

        let env_path = match env_file {
            Some(p) => p.to_path_buf(),
            None => self
                .path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(".env"),
        };

        let mut env_updated = false;
        let mut warning = String::new();
        let had_env_var = !std::env::var("CUSTROLL_PAIRING_SECRET")
            .unwrap_or_default()
            .trim()
            .is_empty();

        if env_path.exists() {
            match fs::read_to_string(&env_path) {
                Ok(content) => {
                    let mut replaced = false;
                    let mut out_lines = Vec::new();
                    for ln in content.lines() {
                        if ln.trim_start().starts_with("CUSTROLL_PAIRING_SECRET=") {
                            out_lines.push(format!("CUSTROLL_PAIRING_SECRET={new_secret}"));
                            replaced = true;
                        } else {
                            out_lines.push(ln.to_string());
                        }
                    }
                    if replaced {
                        let new_content = format!("{}\n", out_lines.join("\n"));
                        match atomic_write_string_0600(&env_path, &new_content) {
                            Ok(()) => {
                                env_updated = true;
                                if had_env_var {
                                    std::env::set_var("CUSTROLL_PAIRING_SECRET", &new_secret);
                                }
                            }
                            Err(e) => {
                                warning = format!(
                                    "Could not update {}: {e}. It may still hold the old CUSTROLL_PAIRING_SECRET.",
                                    env_path.display()
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    warning = format!(
                        "Could not update {}: {e}. It may still hold the old CUSTROLL_PAIRING_SECRET.",
                        env_path.display()
                    );
                }
            }
        }

        if had_env_var && !env_updated && warning.is_empty() {
            warning = "CUSTROLL_PAIRING_SECRET is set in the process environment (outside server/.env) and still holds the previous secret. Update your environment/systemd config to match.".to_string();
        }

        let cur_env = std::env::var("CUSTROLL_PAIRING_SECRET")
            .unwrap_or_default()
            .trim()
            .to_string();
        if !cur_env.is_empty() {
            inner.pairing_env_seed = hash_secret(&cur_env);
        }
        let _ = self.save_locked(&inner);

        RotatePairingResult {
            pairing_secret: new_secret,
            env_updated,
            warning,
        }
    }

    pub fn has_legacy_unpaired_codes(&self) -> bool {
        let inner = read_unpoisoned(&self.inner);
        inner.loaded_from_existing_file && !inner.codes.is_empty() && inner.devices.is_empty()
    }

    pub fn format_legacy_upgrade_warning(&self) -> String {
        if !self.has_legacy_unpaired_codes() {
            return String::new();
        }
        let abs = self.path.canonicalize().unwrap_or_else(|_| self.path.clone());
        format!(
            "\n========================================================================\n\
[CUSTROLL UPGRADE NOTICE] Legacy agent codes found, but 0 paired devices.\n\
Existing 8-character codes still work for REST during the transition,\n\
but devices must be paired once with the server pairing secret to attach\n\
to /ws/device.\n\
\n\
Exact re-pair steps:\n\
  1. Set CUSTROLL_PAIRING_SECRET in server/.env (or read `_pairing_secret`\n\
     from {}).\n\
  2. Open Custroll on Android or Windows -> Settings.\n\
  3. Enter your Server URL and Server Pairing Secret, then tap Save.\n\
  4. See MIGRATION.md for full details.\n\
========================================================================\n",
            abs.display()
        )
    }

    pub fn create_code(&self, label: &str, device_id: Option<&str>) -> String {
        let mut inner = write_unpoisoned(&self.inner);
        let code = Self::mint_unique_code_locked(&inner.codes);
        let lbl = if label.trim().is_empty() {
            format!("user-{}", safe_prefix(&code, 4))
        } else {
            label.trim().to_string()
        };
        inner.codes.insert(
            code.clone(),
            CodeRecord {
                label: lbl,
                device_id: device_id.map(|s| s.to_string()),
                created_at: now_secs_i64(),
            },
        );
        let _ = self.save_locked(&inner);
        code
    }

    pub fn pair_device(&self, label: &str, device_id: Option<&str>) -> PairedDeviceResult {
        let mut inner = write_unpoisoned(&self.inner);
        let dev_id = device_id
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                let mut b = [0u8; 6];
                rand::thread_rng().fill(&mut b);
                format!("dev-{}", hex::encode(b))
            });
        let code = Self::mint_unique_code_locked(&inner.codes);
        let device_secret = generate_device_secret();
        let now = now_secs_i64();
        let clean_label = if label.trim().is_empty() {
            format!("device-{}", safe_prefix(&code, 4))
        } else {
            label.trim().to_string()
        };
        inner.codes.insert(
            code.clone(),
            CodeRecord {
                label: clean_label.clone(),
                device_id: Some(dev_id.clone()),
                created_at: now,
            },
        );
        inner.devices.insert(
            dev_id.clone(),
            DeviceRecord {
                device_id: dev_id.clone(),
                owner_code: code.clone(),
                secret_hash: hash_secret(&device_secret),
                label: clean_label.clone(),
                created_at: now,
            },
        );
        let _ = self.save_locked(&inner);
        PairedDeviceResult {
            code,
            device_secret,
            device_id: dev_id,
            label: clean_label,
        }
    }

    pub fn verify_device_secret(&self, raw: &str) -> Option<VerifiedDevice> {
        let secret = raw.trim();
        if secret.is_empty() || !secret.starts_with(DEVICE_SECRET_PREFIX) {
            return None;
        }
        let candidate_hash = hash_secret(secret);
        let inner = read_unpoisoned(&self.inner);
        let mut matched: Option<&DeviceRecord> = None;
        for dev in inner.devices.values() {
            if !dev.secret_hash.is_empty() && ct_eq_str(&candidate_hash, &dev.secret_hash) {
                matched = Some(dev);
            }
        }
        let dev = matched?;
        if !inner.codes.contains_key(&dev.owner_code) {
            return None;
        }
        Some(VerifiedDevice {
            device_id: dev.device_id.clone(),
            owner_code: dev.owner_code.clone(),
            label: dev.label.clone(),
        })
    }

    pub fn mint_code_for_device(&self, device_id: &str, label: &str) -> Result<(String, String), String> {
        let mut inner = write_unpoisoned(&self.inner);
        let (old_code, new_label) = {
            let dev = inner
                .devices
                .get(device_id)
                .ok_or_else(|| format!("Unknown device '{device_id}'"))?;
            let lbl = if label.trim().is_empty() {
                dev.label.clone()
            } else {
                label.trim().to_string()
            };
            (dev.owner_code.clone(), lbl)
        };
        let new_code = Self::mint_unique_code_locked(&inner.codes);
        let rec_label = if new_label.is_empty() {
            format!("device-{}", safe_prefix(&new_code, 4))
        } else {
            new_label.clone()
        };
        inner.codes.insert(
            new_code.clone(),
            CodeRecord {
                label: rec_label,
                device_id: Some(device_id.to_string()),
                created_at: now_secs_i64(),
            },
        );
        if !old_code.is_empty() {
            inner.codes.remove(&old_code);
        }
        if let Some(dev) = inner.devices.get_mut(device_id) {
            dev.owner_code = new_code.clone();
            if !new_label.is_empty() {
                dev.label = new_label;
            }
        }
        let _ = self.save_locked(&inner);
        Ok((old_code, new_code))
    }

    pub fn is_valid(&self, raw_code: &str) -> Option<String> {
        let raw = raw_code.trim();
        if raw.starts_with(DEVICE_SECRET_PREFIX) || raw.starts_with(PAIRING_SECRET_PREFIX) {
            return None;
        }
        let code = normalize_code(raw);
        if code.len() != CODE_LENGTH {
            return None;
        }
        let inner = read_unpoisoned(&self.inner);
        if inner.codes.contains_key(&code) {
            Some(code)
        } else {
            None
        }
    }

    pub fn revoke_device(&self, device_id: &str) -> Option<RevokeDeviceResult> {
        let dev_id = device_id.trim();
        if dev_id.is_empty() {
            return None;
        }
        let mut inner = write_unpoisoned(&self.inner);
        let dev = inner.devices.remove(dev_id)?;
        let owner_code = dev.owner_code;
        let code_revoked = if !owner_code.is_empty() {
            inner.codes.remove(&owner_code).is_some()
        } else {
            false
        };
        let before = inner.ws_tickets.len();
        inner.ws_tickets.retain(|_, v| v.device_id != dev_id);
        let tickets_killed = before - inner.ws_tickets.len();
        let _ = self.save_locked(&inner);
        Some(RevokeDeviceResult {
            device_id: dev_id.to_string(),
            owner_code,
            code_revoked,
            tickets_killed,
        })
    }

    pub fn get_device(&self, device_id: &str) -> Option<DeviceRecord> {
        read_unpoisoned(&self.inner).devices.get(device_id.trim()).cloned()
    }

    pub fn get_device_id_for_code(&self, owner_code: &str) -> String {
        let norm = normalize_code(owner_code);
        read_unpoisoned(&self.inner)
            .codes
            .get(&norm)
            .and_then(|r| r.device_id.clone())
            .unwrap_or_default()
    }

    pub fn revoke(&self, raw_code: &str) -> bool {
        let code = normalize_code(raw_code);
        let mut inner = write_unpoisoned(&self.inner);
        if inner.codes.remove(&code).is_some() {
            let _ = self.save_locked(&inner);
            true
        } else {
            false
        }
    }

    pub fn issue_ws_ticket(&self, device_id: &str, ttl_seconds: u64) -> Result<WsTicketResult, String> {
        let now = now_secs_f64();
        let mut inner = write_unpoisoned(&self.inner);
        inner.ws_tickets.retain(|_, v| v.expires_at > now);
        let dev = inner
            .devices
            .get(device_id)
            .ok_or_else(|| format!("Unknown device '{device_id}'"))?
            .clone();
        let ticket = format!("{WS_TICKET_PREFIX}{}", generate_token_urlsafe(32));
        let ttl = ttl_seconds.clamp(5, 120);
        inner.ws_tickets.insert(
            ticket.clone(),
            WsTicketRecord {
                device_id: dev.device_id,
                owner_code: dev.owner_code,
                label: dev.label,
                expires_at: now + ttl as f64,
            },
        );
        Ok(WsTicketResult {
            ticket,
            expires_in: ttl,
        })
    }

    pub fn consume_ws_ticket(&self, raw_ticket: &str) -> Option<VerifiedDevice> {
        let ticket = raw_ticket.trim();
        if ticket.is_empty() || !ticket.starts_with(WS_TICKET_PREFIX) {
            return None;
        }
        let mut inner = write_unpoisoned(&self.inner);
        let rec = inner.ws_tickets.remove(ticket)?;
        if rec.expires_at <= now_secs_f64() {
            return None;
        }
        if !inner.codes.contains_key(&rec.owner_code) {
            return None;
        }
        Some(VerifiedDevice {
            device_id: rec.device_id,
            owner_code: rec.owner_code,
            label: rec.label,
        })
    }

    pub fn list_codes(&self) -> HashMap<String, CodeRecord> {
        read_unpoisoned(&self.inner).codes.clone()
    }

    pub fn check_storage_health(&self) -> (bool, String) {
        if !self.path.exists() {
            let name = self
                .path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("codes.json");
            return (false, format!("{name} does not exist"));
        }
        match fs::OpenOptions::new().read(true).write(true).open(&self.path) {
            Ok(fh) => {
                let reader = std::io::BufReader::new(fh);
                match serde_json::from_reader::<_, serde_json::Value>(reader) {
                    Ok(v) if v.is_object() => (true, "ok".to_string()),
                    Ok(_) => (false, "codes.json does not contain a JSON object".to_string()),
                    Err(e) => (false, e.to_string()),
                }
            }
            Err(e) => (false, e.to_string()),
        }
    }
}

/// Hard-capped per-IP rate limiter + per-code lockout manager.
pub struct RateLimiter {
    pub max_fails_per_min: usize,
    pub max_tracked_ips: usize,
    pub max_tracked_codes: usize,
    pub max_code_fails_lockout: usize,
    pub code_lockout_seconds: u64,
    inner: RwLock<RateLimiterInner>,
}

struct RateLimiterInner {
    failed_attempts: HashMap<String, Vec<f64>>,
    code_failures: HashMap<String, Vec<f64>>,
    code_lockouts: HashMap<String, f64>,
}

impl RateLimiter {
    pub fn from_env() -> Self {
        let max_tracked_ips = std::env::var("CUSTROLL_MAX_TRACKED_IPS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(5000)
            .max(100);
        let max_tracked_codes = std::env::var("CUSTROLL_MAX_TRACKED_CODES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(5000)
            .max(100);
        let max_code_fails_lockout = std::env::var("CUSTROLL_CODE_LOCKOUT_FAILS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(10)
            .max(3);
        let code_lockout_seconds = std::env::var("CUSTROLL_CODE_LOCKOUT_SECONDS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(300)
            .max(10);

        Self {
            max_fails_per_min: MAX_FAILS_PER_MIN,
            max_tracked_ips,
            max_tracked_codes,
            max_code_fails_lockout,
            code_lockout_seconds,
            inner: RwLock::new(RateLimiterInner {
                failed_attempts: HashMap::new(),
                code_failures: HashMap::new(),
                code_lockouts: HashMap::new(),
            }),
        }
    }

    fn lockout_key(raw: &str) -> String {
        let clean = raw.trim();
        if clean.is_empty() {
            return String::new();
        }
        let h = hash_secret(&clean.to_uppercase());
        h[..24.min(h.len())].to_string()
    }

    fn enforce_ip_cap(map: &mut HashMap<String, Vec<f64>>, max_ips: usize, now: f64) {
        if map.len() <= max_ips {
            return;
        }
        map.retain(|_, v| v.last().map(|&t| now - t < 60.0).unwrap_or(false));
        if map.len() > max_ips {
            let overflow = map.len() - max_ips;
            let mut entries: Vec<(String, f64)> = map
                .iter()
                .map(|(k, v)| (k.clone(), v.last().copied().unwrap_or(0.0)))
                .collect();
            entries.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
            for (k, _) in entries.into_iter().take(overflow) {
                map.remove(&k);
            }
        }
    }

    fn enforce_code_caps(inner: &mut RateLimiterInner, max_codes: usize, now: f64) {
        if inner.code_failures.len() > max_codes {
            inner
                .code_failures
                .retain(|_, v| v.last().map(|&t| now - t < 300.0).unwrap_or(false));
            if inner.code_failures.len() > max_codes {
                let overflow = inner.code_failures.len() - max_codes;
                let mut entries: Vec<(String, f64)> = inner
                    .code_failures
                    .iter()
                    .map(|(k, v)| (k.clone(), v.last().copied().unwrap_or(0.0)))
                    .collect();
                entries.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
                for (k, _) in entries.into_iter().take(overflow) {
                    inner.code_failures.remove(&k);
                }
            }
        }
        if inner.code_lockouts.len() > max_codes {
            inner.code_lockouts.retain(|_, &mut until| until > now);
            if inner.code_lockouts.len() > max_codes {
                let overflow = inner.code_lockouts.len() - max_codes;
                let mut entries: Vec<(String, f64)> = inner
                    .code_lockouts
                    .iter()
                    .map(|(k, &v)| (k.clone(), v))
                    .collect();
                entries.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
                for (k, _) in entries.into_iter().take(overflow) {
                    inner.code_lockouts.remove(&k);
                }
            }
        }
    }

    pub fn check_rate_limit(&self, client_ip: &str) -> bool {
        let now = now_secs_f64();
        let mut inner = write_unpoisoned(&self.inner);
        let count = if let Some(list) = inner.failed_attempts.get_mut(client_ip) {
            list.retain(|&t| now - t < 60.0);
            let len = list.len();
            if len == 0 {
                inner.failed_attempts.remove(client_ip);
            }
            len
        } else {
            0
        };
        Self::enforce_ip_cap(&mut inner.failed_attempts, self.max_tracked_ips, now);
        count < self.max_fails_per_min
    }

    pub fn record_failed_attempt(&self, client_ip: &str) {
        let now = now_secs_f64();
        let mut inner = write_unpoisoned(&self.inner);
        let entry = inner
            .failed_attempts
            .entry(client_ip.to_string())
            .or_default();
        entry.retain(|&t| now - t < 60.0);
        entry.push(now);
        Self::enforce_ip_cap(&mut inner.failed_attempts, self.max_tracked_ips, now);
    }

    pub fn tracked_ip_count(&self) -> usize {
        read_unpoisoned(&self.inner).failed_attempts.len()
    }

    pub fn get_code_lockout_remaining(&self, raw_key: &str) -> f64 {
        let key = Self::lockout_key(raw_key);
        if key.is_empty() {
            return 0.0;
        }
        let mut inner = write_unpoisoned(&self.inner);
        if let Some(&until) = inner.code_lockouts.get(&key) {
            let rem = until - now_secs_f64();
            if rem <= 0.0 {
                inner.code_lockouts.remove(&key);
                0.0
            } else {
                rem
            }
        } else {
            0.0
        }
    }

    pub fn record_code_failure(
        &self,
        raw_key: &str,
        max_fails: Option<usize>,
        lockout_seconds: Option<u64>,
    ) -> f64 {
        let key = Self::lockout_key(raw_key);
        if key.is_empty() {
            return 0.0;
        }
        let now = now_secs_f64();
        let mut inner = write_unpoisoned(&self.inner);
        let entry = inner.code_failures.entry(key.clone()).or_default();
        entry.retain(|&t| now - t < 300.0);
        entry.push(now);
        let len = entry.len();
        let limit = max_fails.unwrap_or(self.max_code_fails_lockout).max(1);
        let duration = lockout_seconds.unwrap_or(self.code_lockout_seconds).max(1);
        if len >= limit {
            inner.code_lockouts.insert(key.clone(), now + duration as f64);
            inner.code_failures.remove(&key);
            Self::enforce_code_caps(&mut inner, self.max_tracked_codes, now);
            duration as f64
        } else {
            Self::enforce_code_caps(&mut inner, self.max_tracked_codes, now);
            0.0
        }
    }

    pub fn clear_code_failures(&self, raw_key: &str) {
        let key = Self::lockout_key(raw_key);
        if !key.is_empty() {
            let mut inner = write_unpoisoned(&self.inner);
            inner.code_failures.remove(&key);
            inner.code_lockouts.remove(&key);
        }
    }
}
