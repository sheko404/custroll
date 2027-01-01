//! Two-Factor Authentication (2FA) manager for Custroll.
//! - Per-device & per-code 2FA toggle synced exclusively via device credentials
//! - Immediate push notification over persistent WebSocket (/ws/device)
//! - Cached GeoIP lookup (instant loopback/private detection)
//! - Request-scoped challenges keyed by (owner_code, device_id, method, path, nonce)
//! - 4 approval modes: allow_once, allow_always (bounded TTL), allow_for, deny
//! - Single-rule revocation (`revoke_rule`) & clear-all (`clear_rules`)
//! - Atomic JSON persistence (`two_factor.json`, `0600`).

use crate::auth::{atomic_write_string_0600, now_secs_f64, now_secs_i64};
use crate::device_hub::{DeviceHub, HubError};
use crate::lock_unpoisoned;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::oneshot;
use uuid::Uuid;

pub const MAX_DURATION_SECONDS: u64 = 365 * 86400;
pub const MAX_GEO_CACHE_ENTRIES: usize = 4096;
pub const GEO_CACHE_TTL_SECONDS: f64 = 3600.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimedGrant {
    pub mode: String,
    pub remaining_seconds: u64,
    pub remaining_human: String,
    pub expires_at: i64,
    pub expires_at_iso: String,
    pub notice: String,
}

#[derive(Debug, Clone)]
pub struct TwoFactorError {
    pub code: String,
    pub message: String,
    pub status_code: u16,
}

impl TwoFactorError {
    pub fn new(code: impl Into<String>, message: impl Into<String>, status_code: u16) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            status_code,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRule {
    pub rule_id: String,
    pub client_ip: String,
    pub mode: String, // "always" | "timed"
    pub expires_at: f64,
    #[serde(default)]
    pub duration_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_value: Option<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub duration_unit: String,
    pub created_at: i64,
    #[serde(default)]
    pub location: String,
    #[serde(default)]
    pub agent_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TwoFactorFilePayload {
    #[serde(default)]
    enabled_codes: HashMap<String, bool>,
    #[serde(default)]
    enabled_devices: HashMap<String, bool>,
    #[serde(default)]
    rules: HashMap<String, HashMap<String, ApprovalRule>>,
}

#[derive(Debug, Clone)]
pub struct ChallengeDecision {
    pub decision: String,
    pub duration_seconds: Option<u64>,
    pub duration_value: Option<i64>,
    pub duration_unit: String,
}

struct PendingChallenge {
    challenge_id: String,
    owner_code: String,
    device_id: String,
    client_ip: String,
    location: String,
    agent_name: String,
    request_key: (String, String, String, String, String),
    tx: Option<oneshot::Sender<ChallengeDecision>>,
}

#[derive(Debug, Clone)]
pub struct VerifyAccessResult {
    pub allowed: bool,
    pub reason: String,
    pub grant: Option<TimedGrant>,
}

struct TwoFactorInner {
    enabled_codes: HashMap<String, bool>,
    enabled_devices: HashMap<String, bool>,
    rules: HashMap<String, HashMap<String, ApprovalRule>>,
    challenges: HashMap<String, PendingChallenge>,
    challenges_by_request_key: HashMap<(String, String, String, String, String), String>,
    geo_cache: HashMap<String, (f64, String)>,
}

pub struct TwoFactorManager {
    pub path: PathBuf,
    pub allow_always_ttl_seconds: u64,
    pub default_timeout_sec: f64,
    pub max_geo_cache_entries: usize,
    inner: Mutex<TwoFactorInner>,
    http: reqwest::Client,
}

pub fn format_remaining_time(seconds: f64) -> String {
    let mut rem = seconds.round().max(0.0) as u64;
    let days = rem / 86400;
    rem %= 86400;
    let hours = rem / 3600;
    rem %= 3600;
    let mins = rem / 60;
    let secs = rem % 60;
    let mut parts = Vec::new();
    if days > 0 {
        parts.push(format!("{days}d"));
    }
    if hours > 0 {
        parts.push(format!("{hours}h"));
    }
    if mins > 0 {
        parts.push(format!("{mins}m"));
    }
    if secs > 0 || parts.is_empty() {
        parts.push(format!("{secs}s"));
    }
    parts.join(" ")
}

pub fn build_timed_grant(expires_at: f64) -> TimedGrant {
    let now = now_secs_f64();
    let rem_sec = (expires_at - now).max(0.0) as u64;
    let rem_human = format_remaining_time(rem_sec as f64);
    let exp_i64 = expires_at as i64;
    let iso_utc = DateTime::<Utc>::from_timestamp(exp_i64, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default();
    TimedGrant {
        mode: "timed".to_string(),
        remaining_seconds: rem_sec,
        remaining_human: rem_human.clone(),
        expires_at: exp_i64,
        expires_at_iso: iso_utc,
        notice: format!("Temporary 2FA access: {rem_human} left before disconnect."),
    }
}

pub fn attach_grant_if_timed(payload: &mut Value, grant: Option<&TimedGrant>) {
    if let (Some(g), Some(obj)) = (grant, payload.as_object_mut()) {
        if !obj.contains_key("two_factor_access") {
            if let Ok(gv) = serde_json::to_value(g) {
                obj.insert("two_factor_access".to_string(), gv);
            }
        }
    }
}

pub fn compute_duration_seconds(value: Option<i64>, unit: &str) -> Result<u64, String> {
    let num = value.ok_or_else(|| "Duration value must be a positive integer.".to_string())?;
    if num <= 0 {
        return Err("Duration value must be greater than 0.".to_string());
    }
    let key = unit.trim().to_lowercase();
    let mult: u64 = match key.as_str() {
        "s" | "sec" | "secs" | "second" | "seconds" => 1,
        "m" | "min" | "mins" | "minute" | "minutes" => 60,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3600,
        "d" | "day" | "days" => 86400,
        "w" | "wk" | "wks" | "week" | "weeks" => 7 * 86400,
        _ => {
            return Err(format!(
                "Unsupported duration unit '{unit}'. Use minutes, hours, days, or weeks."
            ));
        }
    };
    let seconds = (num as u64).saturating_mul(mult);
    if seconds > MAX_DURATION_SECONDS {
        return Err("Duration cannot exceed 365 days.".to_string());
    }
    Ok(seconds)
}

pub fn clean_user_agent(ua: &str) -> String {
    let raw = ua.trim();
    if raw.is_empty() {
        return "Unknown Client".to_string();
    }
    if raw.chars().count() > 120 {
        let mut s: String = raw.chars().take(117).collect();
        s.push_str("...");
        s
    } else {
        raw.to_string()
    }
}

pub fn clean_agent_name(name: &str) -> String {
    let raw: String = name.trim().chars().filter(|c| !c.is_control()).collect();
    if raw.is_empty() {
        return "Unidentified Agent".to_string();
    }
    if raw.chars().count() > 80 {
        let mut s: String = raw.chars().take(77).collect();
        s.push_str("...");
        s
    } else {
        raw
    }
}

fn split_method_path(endpoint: &str, method: &str, path: &str) -> (String, String) {
    let m = method.trim().to_uppercase();
    let p = path.trim().to_string();
    if !m.is_empty() && !p.is_empty() {
        return (m, p);
    }
    let parts: Vec<&str> = endpoint.split_whitespace().collect();
    if parts.len() >= 2
        && matches!(
            parts[0].to_uppercase().as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
        )
    {
        return (
            if m.is_empty() {
                parts[0].to_uppercase()
            } else {
                m
            },
            if p.is_empty() {
                parts[1].to_string()
            } else {
                p
            },
        );
    }
    if parts.len() >= 3 && parts[0].eq_ignore_ascii_case("MCP") {
        return (
            if m.is_empty() {
                parts[1].to_uppercase()
            } else {
                m
            },
            if p.is_empty() {
                parts[2].to_string()
            } else {
                p
            },
        );
    }
    (
        if m.is_empty() {
            "REQUEST".to_string()
        } else {
            m
        },
        if p.is_empty() {
            if endpoint.trim().is_empty() {
                "/".to_string()
            } else {
                endpoint.trim().to_string()
            }
        } else {
            p
        },
    )
}

impl TwoFactorManager {
    pub fn new(path: PathBuf, allow_always_ttl_seconds: Option<u64>) -> Self {
        let ttl = allow_always_ttl_seconds
            .unwrap_or_else(|| {
                std::env::var("TWO_FACTOR_ALLOW_ALWAYS_TTL_SECONDS")
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(30 * 86400)
            })
            .clamp(60, MAX_DURATION_SECONDS);
        let timeout_sec = std::env::var("TWO_FACTOR_TIMEOUT_SEC")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(60.0);
        let max_geo = std::env::var("CUSTROLL_MAX_GEO_CACHE")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n >= 1)
            .unwrap_or(MAX_GEO_CACHE_ENTRIES);
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(1500))
            .build()
            .unwrap_or_default();
        let mgr = Self {
            path,
            allow_always_ttl_seconds: ttl,
            default_timeout_sec: timeout_sec,
            max_geo_cache_entries: max_geo,
            inner: Mutex::new(TwoFactorInner {
                enabled_codes: HashMap::new(),
                enabled_devices: HashMap::new(),
                rules: HashMap::new(),
                challenges: HashMap::new(),
                challenges_by_request_key: HashMap::new(),
                geo_cache: HashMap::new(),
            }),
            http,
        };
        mgr.load();
        mgr
    }

    pub fn with_max_geo_cache_entries(mut self, cap: usize) -> Self {
        self.max_geo_cache_entries = cap.max(1);
        self
    }

    pub fn geo_cache_len(&self) -> usize {
        lock_unpoisoned(&self.inner).geo_cache.len()
    }

    pub fn geo_cache_get(&self, ip: &str) -> Option<String> {
        lock_unpoisoned(&self.inner)
            .geo_cache
            .get(ip)
            .map(|(_, loc)| loc.clone())
    }

    pub fn insert_geo_cache_entry(&self, ip: String, now: f64, location: String) {
        let mut inner = lock_unpoisoned(&self.inner);
        let cap = self.max_geo_cache_entries.max(1);
        if inner.geo_cache.len() >= cap && !inner.geo_cache.contains_key(&ip) {
            // 1. Prune expired entries first
            inner
                .geo_cache
                .retain(|_, (ts, _)| now - *ts < GEO_CACHE_TTL_SECONDS);
            // 2. If still at/over capacity, evict the oldest entries by timestamp
            if inner.geo_cache.len() >= cap {
                let mut entries: Vec<(String, f64)> = inner
                    .geo_cache
                    .iter()
                    .map(|(k, (ts, _))| (k.clone(), *ts))
                    .collect();
                entries.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
                let to_evict = inner.geo_cache.len() - cap + 1;
                for (old_ip, _) in entries.into_iter().take(to_evict) {
                    inner.geo_cache.remove(&old_ip);
                }
            }
        }
        inner.geo_cache.insert(ip, (now, location));
    }

    fn dev_key(owner_code: &str, device_id: &str) -> String {
        format!("{owner_code}::{device_id}")
    }

    fn load(&self) {
        if !self.path.exists() {
            return;
        }
        let Ok(raw) = fs::read_to_string(&self.path) else {
            return;
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            return;
        };
        let Some(obj) = val.as_object() else {
            return;
        };
        let mut inner = lock_unpoisoned(&self.inner);
        if let Some(ec) = obj.get("enabled_codes").and_then(|v| v.as_object()) {
            for (k, v) in ec {
                inner
                    .enabled_codes
                    .insert(k.clone(), v.as_bool().unwrap_or(false));
            }
        }
        if let Some(ed) = obj.get("enabled_devices").and_then(|v| v.as_object()) {
            for (k, v) in ed {
                inner
                    .enabled_devices
                    .insert(k.clone(), v.as_bool().unwrap_or(false));
            }
        }
        if let Some(rules) = obj.get("rules").and_then(|v| v.as_object()) {
            let now = now_secs_f64();
            for (code, ip_map_v) in rules {
                let Some(ip_map) = ip_map_v.as_object() else {
                    continue;
                };
                let mut cleaned = HashMap::new();
                for (ip, rv) in ip_map {
                    let Some(ro) = rv.as_object() else {
                        continue;
                    };
                    let created_at = ro
                        .get("created_at")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(now as i64);
                    let expires_at = ro
                        .get("expires_at")
                        .and_then(|v| v.as_f64())
                        .unwrap_or(created_at as f64 + self.allow_always_ttl_seconds as f64);
                    let rule = ApprovalRule {
                        rule_id: ro
                            .get("rule_id")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string())
                            .unwrap_or_else(|| Uuid::new_v4().simple().to_string()[..12].to_string()),
                        client_ip: ro
                            .get("client_ip")
                            .and_then(|v| v.as_str())
                            .unwrap_or(ip)
                            .to_string(),
                        mode: ro
                            .get("mode")
                            .and_then(|v| v.as_str())
                            .unwrap_or("always")
                            .to_string(),
                        expires_at,
                        duration_seconds: ro
                            .get("duration_seconds")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(self.allow_always_ttl_seconds),
                        duration_value: ro.get("duration_value").and_then(|v| v.as_i64()),
                        duration_unit: ro
                            .get("duration_unit")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        created_at,
                        location: ro
                            .get("location")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        agent_name: ro
                            .get("agent_name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                    };
                    cleaned.insert(ip.clone(), rule);
                }
                inner.rules.insert(code.clone(), cleaned);
            }
        }
    }

    fn save_locked(&self, inner: &TwoFactorInner) {
        let payload = TwoFactorFilePayload {
            enabled_codes: inner.enabled_codes.clone(),
            enabled_devices: inner.enabled_devices.clone(),
            rules: inner.rules.clone(),
        };
        if let Ok(txt) = serde_json::to_string_pretty(&payload) {
            let _ = atomic_write_string_0600(&self.path, &txt);
        }
    }

    fn prune_expired_locked(&self, inner: &mut TwoFactorInner, owner_code: &str) -> bool {
        let now = now_secs_f64();
        let Some(ip_map) = inner.rules.get_mut(owner_code) else {
            return false;
        };
        let before = ip_map.len();
        ip_map.retain(|_, r| r.expires_at > now);
        let changed = ip_map.len() != before;
        if ip_map.is_empty() {
            inner.rules.remove(owner_code);
        }
        if changed {
            self.save_locked(inner);
        }
        changed
    }

    pub fn set_enabled(&self, owner_code: &str, enabled: bool, device_id: Option<&str>) {
        let mut inner = lock_unpoisoned(&self.inner);
        if let Some(did) = device_id.filter(|s| !s.is_empty()) {
            inner
                .enabled_devices
                .insert(Self::dev_key(owner_code, did), enabled);
            let prefix = format!("{owner_code}::");
            let flags: Vec<bool> = inner
                .enabled_devices
                .iter()
                .filter(|(k, _)| k.starts_with(&prefix))
                .map(|(_, &v)| v)
                .collect();
            let any_on = if flags.is_empty() {
                enabled
            } else {
                flags.into_iter().any(|x| x)
            };
            inner.enabled_codes.insert(owner_code.to_string(), any_on);
        } else {
            inner.enabled_codes.insert(owner_code.to_string(), enabled);
        }
        self.save_locked(&inner);
    }

    pub fn is_enabled(&self, owner_code: &str, device_id: Option<&str>) -> bool {
        let inner = lock_unpoisoned(&self.inner);
        if let Some(did) = device_id.filter(|s| !s.is_empty()) {
            let dk = Self::dev_key(owner_code, did);
            if let Some(&v) = inner.enabled_devices.get(&dk) {
                return v;
            }
        }
        inner.enabled_codes.get(owner_code).copied().unwrap_or(false)
    }

    pub fn get_active_rule(&self, owner_code: &str, client_ip: &str) -> Option<ApprovalRule> {
        let mut inner = lock_unpoisoned(&self.inner);
        self.prune_expired_locked(&mut inner, owner_code);
        let rule = inner.rules.get(owner_code)?.get(client_ip)?.clone();
        if rule.expires_at <= now_secs_f64() {
            self.prune_expired_locked(&mut inner, owner_code);
            return None;
        }
        if rule.mode == "always" || rule.mode == "timed" {
            Some(rule)
        } else {
            None
        }
    }

    pub fn add_allow_always(
        &self,
        owner_code: &str,
        client_ip: &str,
        location: &str,
        agent_name: &str,
        ttl_seconds: Option<u64>,
    ) -> ApprovalRule {
        let now = now_secs_f64();
        let ttl = ttl_seconds
            .unwrap_or(self.allow_always_ttl_seconds)
            .clamp(1, MAX_DURATION_SECONDS);
        let rule = ApprovalRule {
            rule_id: Uuid::new_v4().simple().to_string()[..12].to_string(),
            client_ip: client_ip.to_string(),
            mode: "always".to_string(),
            expires_at: now + ttl as f64,
            duration_seconds: ttl,
            duration_value: None,
            duration_unit: String::new(),
            created_at: now_secs_i64(),
            location: location.to_string(),
            agent_name: if agent_name.is_empty() {
                String::new()
            } else {
                clean_agent_name(agent_name)
            },
        };
        let mut inner = lock_unpoisoned(&self.inner);
        inner
            .rules
            .entry(owner_code.to_string())
            .or_default()
            .insert(client_ip.to_string(), rule.clone());
        self.save_locked(&inner);
        rule
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_allow_for(
        &self,
        owner_code: &str,
        client_ip: &str,
        duration_seconds: u64,
        duration_value: Option<i64>,
        duration_unit: &str,
        location: &str,
        agent_name: &str,
    ) -> ApprovalRule {
        let now = now_secs_f64();
        let rule = ApprovalRule {
            rule_id: Uuid::new_v4().simple().to_string()[..12].to_string(),
            client_ip: client_ip.to_string(),
            mode: "timed".to_string(),
            expires_at: now + duration_seconds as f64,
            duration_seconds,
            duration_value,
            duration_unit: duration_unit.to_string(),
            created_at: now_secs_i64(),
            location: location.to_string(),
            agent_name: if agent_name.is_empty() {
                String::new()
            } else {
                clean_agent_name(agent_name)
            },
        };
        let mut inner = lock_unpoisoned(&self.inner);
        inner
            .rules
            .entry(owner_code.to_string())
            .or_default()
            .insert(client_ip.to_string(), rule.clone());
        self.save_locked(&inner);
        rule
    }

    pub fn revoke_rule(&self, owner_code: &str, rule_key: &str) -> bool {
        let mut inner = lock_unpoisoned(&self.inner);
        self.prune_expired_locked(&mut inner, owner_code);
        let target = rule_key.trim();
        if target.is_empty() {
            return false;
        }
        let mut removed = false;
        if let Some(ip_map) = inner.rules.get_mut(owner_code) {
            if ip_map.remove(target).is_some() {
                removed = true;
            } else {
                let matched_ip = ip_map
                    .iter()
                    .find(|(_, r)| r.rule_id == target)
                    .map(|(ip, _)| ip.clone());
                if let Some(ip) = matched_ip {
                    ip_map.remove(&ip);
                    removed = true;
                }
            }
            if ip_map.is_empty() {
                inner.rules.remove(owner_code);
            }
        }
        if removed {
            self.save_locked(&inner);
        }
        removed
    }

    pub fn clear_rules(&self, owner_code: &str) -> usize {
        let mut inner = lock_unpoisoned(&self.inner);
        let count = inner.rules.remove(owner_code).map(|m| m.len()).unwrap_or(0);
        self.save_locked(&inner);
        count
    }

    pub fn list_rules(&self, owner_code: &str) -> HashMap<String, ApprovalRule> {
        let mut inner = lock_unpoisoned(&self.inner);
        self.prune_expired_locked(&mut inner, owner_code);
        inner.rules.get(owner_code).cloned().unwrap_or_default()
    }

    pub fn on_code_rotated(&self, old_code: &str, new_code: &str) {
        let mut inner = lock_unpoisoned(&self.inner);
        let was_enabled = inner.enabled_codes.remove(old_code).unwrap_or(false);
        let prefix = format!("{old_code}::");
        let moved: Vec<(String, bool)> = inner
            .enabled_devices
            .keys()
            .filter(|k| k.starts_with(&prefix))
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .filter_map(|k| {
                let dev_id = k[prefix.len()..].to_string();
                inner.enabled_devices.remove(&k).map(|v| (dev_id, v))
            })
            .collect();
        inner.enabled_codes.insert(new_code.to_string(), was_enabled);
        for (dev_id, v) in moved {
            inner
                .enabled_devices
                .insert(Self::dev_key(new_code, &dev_id), v);
        }
        inner.rules.remove(old_code);
        self.save_locked(&inner);

        let ids: Vec<String> = inner
            .challenges
            .values()
            .filter(|c| c.owner_code == old_code)
            .map(|c| c.challenge_id.clone())
            .collect();
        for cid in ids {
            if let Some(mut ch) = inner.challenges.remove(&cid) {
                inner.challenges_by_request_key.remove(&ch.request_key);
                if let Some(tx) = ch.tx.take() {
                    let _ = tx.send(ChallengeDecision {
                        decision: "deny".to_string(),
                        duration_seconds: None,
                        duration_value: None,
                        duration_unit: String::new(),
                    });
                }
            }
        }
    }

    pub fn cancel_for_device(&self, owner_code: &str, device_id: &str) {
        let mut inner = lock_unpoisoned(&self.inner);
        let ids: Vec<String> = inner
            .challenges
            .values()
            .filter(|c| c.owner_code == owner_code && c.device_id == device_id)
            .map(|c| c.challenge_id.clone())
            .collect();
        for cid in ids {
            if let Some(mut ch) = inner.challenges.remove(&cid) {
                inner.challenges_by_request_key.remove(&ch.request_key);
                if let Some(tx) = ch.tx.take() {
                    let _ = tx.send(ChallengeDecision {
                        decision: "device_disconnected".to_string(),
                        duration_seconds: None,
                        duration_value: None,
                        duration_unit: String::new(),
                    });
                }
            }
        }
    }

    pub fn on_device_revoked(&self, owner_code: &str, device_id: &str) {
        let mut inner = lock_unpoisoned(&self.inner);
        if !owner_code.is_empty() {
            inner
                .enabled_devices
                .remove(&Self::dev_key(owner_code, device_id));
            let prefix = format!("{owner_code}::");
            if !inner.enabled_devices.keys().any(|k| k.starts_with(&prefix)) {
                inner.enabled_codes.remove(owner_code);
            }
            inner.rules.remove(owner_code);
            self.save_locked(&inner);
        }
        let ids: Vec<String> = inner
            .challenges
            .values()
            .filter(|c| c.device_id == device_id || (!owner_code.is_empty() && c.owner_code == owner_code))
            .map(|c| c.challenge_id.clone())
            .collect();
        for cid in ids {
            if let Some(mut ch) = inner.challenges.remove(&cid) {
                inner.challenges_by_request_key.remove(&ch.request_key);
                if let Some(tx) = ch.tx.take() {
                    let _ = tx.send(ChallengeDecision {
                        decision: "deny".to_string(),
                        duration_seconds: None,
                        duration_value: None,
                        duration_unit: String::new(),
                    });
                }
            }
        }
    }

    pub async fn resolve_ip_location(&self, client_ip: &str) -> String {
        let mut ip_str = client_ip.trim().to_string();
        if ip_str.is_empty() || ip_str == "unknown" {
            return "Unknown location".to_string();
        }
        if let Some(rest) = ip_str
            .strip_prefix("::ffff:")
            .or_else(|| ip_str.strip_prefix("::FFFF:"))
        {
            ip_str = rest.to_string();
        }
        match ip_str.parse::<IpAddr>() {
            Ok(addr) => {
                if addr.is_loopback() {
                    return "Localhost (This Server)".to_string();
                }
                let is_priv = match addr {
                    IpAddr::V4(v4) => {
                        v4.is_private()
                            || v4.is_link_local()
                            || v4.is_unspecified()
                            || v4.is_broadcast()
                            || v4.is_documentation()
                    }
                    IpAddr::V6(v6) => {
                        v6.is_unspecified()
                            || (v6.segments()[0] & 0xfe00) == 0xfc00
                            || (v6.segments()[0] & 0xffc0) == 0xfe80
                    }
                };
                if is_priv {
                    return "Local / Private Network".to_string();
                }
            }
            Err(_) => return "Unknown location".to_string(),
        }

        let now = now_secs_f64();
        {
            let inner = lock_unpoisoned(&self.inner);
            if let Some((ts, loc)) = inner.geo_cache.get(&ip_str) {
                if now - *ts < GEO_CACHE_TTL_SECONDS {
                    return loc.clone();
                }
            }
        }

        let geo_env = std::env::var("TWO_FACTOR_GEOIP_ENABLED").unwrap_or_else(|_| "1".to_string());
        if matches!(geo_env.trim().to_lowercase().as_str(), "0" | "false" | "no" | "off") {
            return "Unknown location".to_string();
        }

        let mut location = "Unknown location".to_string();
        let url = format!(
            "http://ip-api.com/json/{ip_str}?fields=status,country,regionName,city,isp,org"
        );
        if let Ok(resp) = self.http.get(&url).send().await {
            if resp.status().is_success() {
                if let Ok(data) = resp.json::<Value>().await {
                    if data.get("status").and_then(|v| v.as_str()) == Some("success") {
                        let parts: Vec<&str> = ["city", "regionName", "country"]
                            .iter()
                            .filter_map(|k| data.get(*k).and_then(|v| v.as_str()))
                            .filter(|s| !s.is_empty())
                            .collect();
                        let loc_base = if parts.is_empty() {
                            "Unknown location".to_string()
                        } else {
                            parts.join(", ")
                        };
                        let isp = data
                            .get("isp")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                data.get("org")
                                    .and_then(|v| v.as_str())
                                    .filter(|s| !s.is_empty())
                            })
                            .unwrap_or("");
                        location = if isp.is_empty() {
                            loc_base
                        } else {
                            format!("{loc_base} ({isp})")
                        };
                    }
                }
            }
        }

        self.insert_geo_cache_entry(ip_str, now, location.clone());
        location
    }

    pub fn resolve_challenge(
        &self,
        owner_code: &str,
        challenge_id: &str,
        decision: &str,
        duration_value: Option<i64>,
        duration_unit: &str,
    ) -> Value {
        let norm = decision.trim().to_lowercase();
        if !matches!(
            norm.as_str(),
            "allow_once" | "allow_always" | "allow_for" | "deny"
        ) {
            return json!({"ok": false, "error": format!("Invalid decision '{decision}'.")});
        }
        let mut duration_seconds: Option<u64> = None;
        if norm == "allow_for" {
            match compute_duration_seconds(duration_value, duration_unit) {
                Ok(secs) => duration_seconds = Some(secs),
                Err(e) => return json!({"ok": false, "error": e}),
            }
        }

        let removed = {
            let mut inner = lock_unpoisoned(&self.inner);
            let valid = inner
                .challenges
                .get(challenge_id)
                .map(|c| c.owner_code == owner_code)
                .unwrap_or(false);
            if !valid {
                return json!({"ok": false, "error": "Challenge not found or already expired."});
            }
            let Some(ch) = inner.challenges.remove(challenge_id) else {
                return json!({"ok": false, "error": "Challenge not found or already expired."});
            };
            inner.challenges_by_request_key.remove(&ch.request_key);
            ch
        };

        let norm_unit = duration_unit.trim().to_lowercase();
        if norm == "allow_always" {
            self.add_allow_always(
                owner_code,
                &removed.client_ip,
                &removed.location,
                &removed.agent_name,
                None,
            );
        } else if norm == "allow_for" {
            if let Some(secs) = duration_seconds {
                self.add_allow_for(
                    owner_code,
                    &removed.client_ip,
                    secs,
                    duration_value,
                    &norm_unit,
                    &removed.location,
                    &removed.agent_name,
                );
            }
        }

        let dec = ChallengeDecision {
            decision: norm.clone(),
            duration_seconds,
            duration_value: if norm == "allow_for" {
                duration_value
            } else {
                None
            },
            duration_unit: if norm == "allow_for" {
                norm_unit.clone()
            } else {
                String::new()
            },
        };
        if let Some(tx) = removed.tx {
            let _ = tx.send(dec);
        }

        json!({
            "ok": true,
            "challenge_id": challenge_id,
            "decision": norm,
            "duration_seconds": duration_seconds,
            "duration_value": if norm == "allow_for" { duration_value } else { None },
            "duration_unit": if norm == "allow_for" { norm_unit } else { String::new() },
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn verify_access(
        &self,
        hub: &Arc<DeviceHub>,
        owner_code: &str,
        client_ip: &str,
        user_agent: &str,
        endpoint: &str,
        device_id: Option<&str>,
        timeout_sec: Option<f64>,
        agent_name: &str,
        method: &str,
        path: &str,
    ) -> Result<VerifyAccessResult, TwoFactorError> {
        let session_opt = match hub.resolve_session_handle(owner_code, device_id).await {
            Ok(s) => Some(s),
            Err(HubError::Permission(msg)) => return Err(TwoFactorError::new("forbidden", msg, 403)),
            Err(HubError::NotFound(_)) => None,
            Err(e) => return Err(TwoFactorError::new("device_error", e.to_string(), 503)),
        };

        let target_device_id = session_opt
            .as_ref()
            .map(|s| s.device_id.as_str())
            .or(device_id);

        if !self.is_enabled(owner_code, target_device_id) {
            return Ok(VerifyAccessResult {
                allowed: true,
                reason: "2fa_disabled".to_string(),
                grant: None,
            });
        }

        if let Some(rule) = self.get_active_rule(owner_code, client_ip) {
            if rule.mode == "timed" {
                let grant = build_timed_grant(rule.expires_at);
                return Ok(VerifyAccessResult {
                    allowed: true,
                    reason: "rule_timed".to_string(),
                    grant: Some(grant),
                });
            }
            return Ok(VerifyAccessResult {
                allowed: true,
                reason: format!("rule_{}", rule.mode),
                grant: None,
            });
        }

        let Some(sess) = session_opt else {
            return Err(TwoFactorError::new(
                "2fa_device_offline",
                "Two-Factor Authentication is enabled, but your target device is offline and cannot approve this login.",
                403,
            ));
        };

        let effective_timeout = timeout_sec.unwrap_or(self.default_timeout_sec);
        let (req_method, req_path) = split_method_path(endpoint, method, path);
        let nonce = Uuid::new_v4().simple().to_string();
        let req_key = (
            owner_code.to_string(),
            sess.device_id.clone(),
            req_method.clone(),
            req_path.clone(),
            nonce.clone(),
        );
        let challenge_id = Uuid::new_v4().simple().to_string();
        let location = self.resolve_ip_location(client_ip).await;
        let clean_agent = clean_agent_name(agent_name);
        let clean_ua = clean_user_agent(user_agent);
        let created_at = now_secs_i64();

        let (tx, rx) = oneshot::channel::<ChallengeDecision>();
        let ws_payload = json!({
            "type": "two_factor_request",
            "challenge_id": challenge_id,
            "client_ip": client_ip,
            "location": location,
            "agent_name": clean_agent,
            "user_agent": clean_ua,
            "endpoint": endpoint,
            "method": req_method,
            "path": req_path,
            "nonce": nonce,
            "platform": sess.platform,
            "timestamp": created_at,
            "timeout_sec": effective_timeout as i64,
        });

        {
            let mut inner = lock_unpoisoned(&self.inner);
            inner.challenges.insert(
                challenge_id.clone(),
                PendingChallenge {
                    challenge_id: challenge_id.clone(),
                    owner_code: owner_code.to_string(),
                    device_id: sess.device_id.clone(),
                    client_ip: client_ip.to_string(),
                    location,
                    agent_name: clean_agent,
                    request_key: req_key.clone(),
                    tx: Some(tx),
                },
            );
            inner
                .challenges_by_request_key
                .insert(req_key.clone(), challenge_id.clone());
        }

        if let Err(e) = sess.send_json(&ws_payload) {
            let mut inner = lock_unpoisoned(&self.inner);
            inner.challenges.remove(&challenge_id);
            inner.challenges_by_request_key.remove(&req_key);
            return Err(TwoFactorError::new(
                "2fa_delivery_failed",
                format!("Failed to deliver Two-Factor Authentication notification to your device: {e}"),
                403,
            ));
        }

        let decision_data = match tokio::time::timeout(
            Duration::from_secs_f64(effective_timeout.max(0.05)),
            rx,
        )
        .await
        {
            Ok(Ok(dec)) => dec,
            Ok(Err(_)) => ChallengeDecision {
                decision: "device_disconnected".to_string(),
                duration_seconds: None,
                duration_value: None,
                duration_unit: String::new(),
            },
            Err(_) => {
                let existed = {
                    let mut inner = lock_unpoisoned(&self.inner);
                    inner.challenges_by_request_key.remove(&req_key);
                    inner.challenges.remove(&challenge_id).is_some()
                };
                if existed {
                    let _ = sess.send_json(&json!({
                        "type": "two_factor_cancel",
                        "challenge_id": challenge_id,
                        "reason": "timeout",
                    }));
                }
                return Err(TwoFactorError::new(
                    "2fa_timeout",
                    "Two-Factor Authentication approval timed out. Please try again and approve the notification on your device.",
                    403,
                ));
            }
        };

        match decision_data.decision.as_str() {
            "allow_once" | "allow_always" | "allow_for" => {
                let mut grant = None;
                if decision_data.decision == "allow_for" {
                    if let Some(saved) = self.get_active_rule(owner_code, client_ip) {
                        grant = Some(build_timed_grant(saved.expires_at));
                    } else if let Some(secs) = decision_data.duration_seconds {
                        grant = Some(build_timed_grant(now_secs_f64() + secs as f64));
                    }
                }
                Ok(VerifyAccessResult {
                    allowed: true,
                    reason: decision_data.decision,
                    grant,
                })
            }
            "device_disconnected" => Err(TwoFactorError::new(
                "2fa_device_offline",
                "Device disconnected before approving the Two-Factor Authentication request.",
                403,
            )),
            "timeout" => Err(TwoFactorError::new(
                "2fa_timeout",
                "Two-Factor Authentication approval timed out.",
                403,
            )),
            _ => Err(TwoFactorError::new(
                "2fa_denied",
                "Login denied by the device owner via Two-Factor Authentication.",
                403,
            )),
        }
    }
}
