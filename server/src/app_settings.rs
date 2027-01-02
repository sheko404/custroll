//! Per-device application settings (e.g. `hide_sensitive` for passwords & OTPs)
//! plus server-side defense-in-depth redaction when `hide_sensitive` is enabled.

use crate::auth::atomic_write_string_0600;
use crate::lock_unpoisoned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

pub const PASSWORD_PLACEHOLDER: &str = "[PASSWORD_REDACTED]";
pub const OTP_PLACEHOLDER: &str = "[OTP_REDACTED]";

const AUTH_APP_PACKAGES: &[&str] = &[
    "authenticator",
    "authy",
    "duomobile",
    "duosecurity",
    "aegis",
    "andotp",
    "okta",
];

const OTP_KEYWORDS: &[&str] = &[
    "otp",
    "one-time",
    "one time",
    "onetime",
    "verification code",
    "verify code",
    "security code",
    "login code",
    "sign-in code",
    "sign in code",
    "passcode",
    "auth code",
    "authentication code",
    "2fa",
    "mfa",
    "confirm code",
    "confirmation code",
    "pin code",
    "secret code",
    "رمز التحقق",
    "كود التحقق",
    "رمز التأكيد",
];

#[derive(Debug, Default, Serialize, Deserialize)]
struct AppSettingsFilePayload {
    #[serde(default)]
    hide_sensitive_by_device: HashMap<String, bool>,
}

pub struct AppSettingsStore {
    pub path: PathBuf,
    hide_sensitive_by_device: Mutex<HashMap<String, bool>>,
}

impl AppSettingsStore {
    pub fn new(path: PathBuf) -> Self {
        let mut map = HashMap::new();
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(parsed) = serde_json::from_str::<AppSettingsFilePayload>(&raw) {
                map = parsed.hide_sensitive_by_device;
            }
        }
        Self {
            path,
            hide_sensitive_by_device: Mutex::new(map),
        }
    }

    /// Returns whether passwords and OTPs should be hidden from agents for `device_id`.
    /// Defaults to `true` (on by default).
    pub fn is_hide_sensitive(&self, device_id: &str) -> bool {
        let key = device_id.trim();
        if key.is_empty() {
            return true;
        }
        lock_unpoisoned(&self.hide_sensitive_by_device)
            .get(key)
            .copied()
            .unwrap_or(true)
    }

    pub fn set_hide_sensitive(&self, device_id: &str, enabled: bool) {
        let key = device_id.trim();
        if key.is_empty() {
            return;
        }
        let snapshot = {
            let mut map = lock_unpoisoned(&self.hide_sensitive_by_device);
            map.insert(key.to_string(), enabled);
            map.clone()
        };
        self.persist(&snapshot);
    }

    pub fn on_device_revoked(&self, device_id: &str) {
        let key = device_id.trim();
        if key.is_empty() {
            return;
        }
        let snapshot = {
            let mut map = lock_unpoisoned(&self.hide_sensitive_by_device);
            if map.remove(key).is_none() {
                return;
            }
            map.clone()
        };
        self.persist(&snapshot);
    }

    fn persist(&self, map: &HashMap<String, bool>) {
        let payload = AppSettingsFilePayload {
            hide_sensitive_by_device: map.clone(),
        };
        if let Ok(txt) = serde_json::to_string_pretty(&payload) {
            let _ = atomic_write_string_0600(&self.path, &txt);
        }
    }
}

fn contains_otp_digits(text: &str) -> bool {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if chars[i].is_ascii_digit() {
            let start = i;
            while i < n && chars[i].is_ascii_digit() {
                i += 1;
            }
            let len = i - start;
            let left_boundary = start == 0 || !chars[start - 1].is_alphanumeric();
            let right_boundary = i == n || !chars[i].is_alphanumeric();
            if left_boundary && right_boundary && (4..=8).contains(&len) {
                return true;
            }
            // Also check 3-digit + space/dash + 3-digit (e.g. "123-456" or "123 456")
            if left_boundary && len == 3 && i + 4 <= n && (chars[i] == '-' || chars[i] == ' ') {
                let next_ok = chars[i + 1].is_ascii_digit()
                    && chars[i + 2].is_ascii_digit()
                    && chars[i + 3].is_ascii_digit()
                    && (i + 4 == n || !chars[i + 4].is_alphanumeric());
                if next_ok {
                    return true;
                }
            }
        } else {
            i += 1;
        }
    }
    false
}

fn contains_otp_keyword(text_lower: &str) -> bool {
    for kw in OTP_KEYWORDS {
        if kw.is_ascii() {
            // Check word boundaries around ASCII keywords
            let bytes = text_lower.as_bytes();
            let kw_bytes = kw.as_bytes();
            if kw_bytes.len() > bytes.len() {
                continue;
            }
            let mut pos = 0;
            while let Some(idx) = text_lower[pos..].find(kw) {
                let abs = pos + idx;
                let end = abs + kw_bytes.len();
                let left_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
                let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
                if left_ok && right_ok {
                    return true;
                }
                pos = abs + 1;
            }
        } else if text_lower.contains(kw) {
            return true;
        }
    }
    false
}

pub fn is_otp_like(package_name: &str, text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || !contains_otp_digits(trimmed) {
        return false;
    }
    let lower = trimmed.to_lowercase();
    if contains_otp_keyword(&lower) {
        return true;
    }
    let pkg = package_name.trim().to_lowercase();
    AUTH_APP_PACKAGES.iter().any(|p| pkg.contains(p))
}

fn sanitize_node_obj(node: &mut Value) {
    if let Some(obj) = node.as_object_mut() {
        let is_pwd = obj
            .get("is_password")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if is_pwd {
            obj.insert("text".to_string(), json!(PASSWORD_PLACEHOLDER));
            obj.insert("text_length".to_string(), json!(0));
        }
    }
}

fn sanitize_notice_obj(item: &mut Value) {
    let Some(obj) = item.as_object_mut() else {
        return;
    };
    let pkg = obj
        .get("package")
        .or_else(|| obj.get("package_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let title = obj
        .get("title")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let text = obj
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let sub_text = obj
        .get("sub_text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let combined = format!("{title} {text} {sub_text}");

    if !title.is_empty() && is_otp_like(&pkg, &title) {
        obj.insert("title".to_string(), json!(OTP_PLACEHOLDER));
    }
    if !text.is_empty() && is_otp_like(&pkg, &combined) {
        obj.insert("text".to_string(), json!(OTP_PLACEHOLDER));
    }
    if !sub_text.is_empty() && is_otp_like(&pkg, &combined) {
        obj.insert("sub_text".to_string(), json!(OTP_PLACEHOLDER));
    }
}

/// Server-side defense-in-depth redaction for device responses.
/// When `hide_sensitive` is `false`, leaves the payload completely untouched.
pub fn sanitize_device_response(command: &str, payload: &mut Value, hide_sensitive: bool) {
    if !hide_sensitive {
        return;
    }
    let Some(data) = payload.get_mut("data").and_then(|d| d.as_object_mut()) else {
        return;
    };
    match command {
        "screen" | "get_tree" | "find" | "state" | "scroll_until" => {
            for key in ["nodes", "matches"] {
                if let Some(arr) = data.get_mut(key).and_then(|v| v.as_array_mut()) {
                    for n in arr.iter_mut() {
                        sanitize_node_obj(n);
                    }
                }
            }
            for key in ["focused_node", "match"] {
                if let Some(n) = data.get_mut(key) {
                    sanitize_node_obj(n);
                }
            }
        }
        "notifications" | "toasts" => {
            for key in ["notifications", "toasts", "items"] {
                if let Some(arr) = data.get_mut(key).and_then(|v| v.as_array_mut()) {
                    for item in arr.iter_mut() {
                        sanitize_notice_obj(item);
                    }
                }
            }
        }
        "wait" => {
            for key in ["notification", "toast"] {
                if let Some(item) = data.get_mut(key) {
                    sanitize_notice_obj(item);
                }
            }
            if let Some(n) = data.get_mut("focused_node") {
                sanitize_node_obj(n);
            }
        }
        _ => {}
    }
}
