//! DeviceHub: manages persistent WebSocket connections from Android & Windows clients,
//! strictly isolated by 8-character owner_code, with JSON-RPC command correlation,
//! in-flight drain tracking, and agent control state notifications.

use crate::auth::{now_secs_f64, now_secs_i64};
use crate::lock_unpoisoned;
use crate::two_factor::{attach_grant_if_timed, TimedGrant, TwoFactorManager};
use axum::extract::ws::{CloseFrame, Message};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use tokio::task::JoinHandle;
use uuid::Uuid;

/// Maximum queued outbound WebSocket frames per connected device before treating
/// the peer as a stalled/slow consumer and disconnecting it to bound server memory.
pub const DEFAULT_WS_OUTBOUND_QUEUE_CAP: usize = 128;

pub fn ws_outbound_queue_cap() -> usize {
    std::env::var("CUSTROLL_WS_QUEUE_CAP")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(DEFAULT_WS_OUTBOUND_QUEUE_CAP)
        .clamp(8, 4096)
}

#[derive(Debug, Clone)]
pub enum HubError {
    Permission(String),
    NotFound(String),
    Timeout(String),
    Disconnected(String),
}

impl std::fmt::Display for HubError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HubError::Permission(s)
            | HubError::NotFound(s)
            | HubError::Timeout(s)
            | HubError::Disconnected(s) => write!(f, "{s}"),
        }
    }
}

pub fn infer_platform(device_id: &str, android_version: &str, explicit: &str) -> String {
    let val = explicit.trim().to_lowercase();
    if val == "windows" || val == "android" {
        return val;
    }
    if android_version.trim().to_lowercase().starts_with("windows")
        || device_id.trim().to_lowercase().starts_with("win-")
    {
        return "windows".to_string();
    }
    "android".to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceInfoView {
    pub device_id: String,
    pub device_name: String,
    pub android_version: String,
    pub platform: String,
    pub two_factor_enabled: bool,
    pub screen_width: i64,
    pub screen_height: i64,
    pub connected_at: f64,
    pub last_seen: f64,
    pub online: bool,
}

#[derive(Clone)]
pub struct SessionHandle {
    pub conn_id: u64,
    pub owner_code: String,
    pub device_id: String,
    pub platform: String,
    pub tx: mpsc::Sender<Message>,
    pub disconnect_tx: watch::Sender<bool>,
}

impl SessionHandle {
    pub fn send_json(&self, val: &Value) -> Result<(), String> {
        let text = serde_json::to_string(val).map_err(|e| e.to_string())?;
        match self.tx.try_send(Message::Text(text)) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let _ = self.disconnect_tx.send(true);
                Err("Device outbound queue full (slow or stalled reader)".to_string())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err("WebSocket channel closed".to_string())
            }
        }
    }

    pub fn send_close(&self, code: u16, reason: &str) {
        let _ = self.tx.try_send(Message::Close(Some(CloseFrame {
            code,
            reason: std::borrow::Cow::Owned(reason.to_string()),
        })));
        let _ = self.disconnect_tx.send(true);
    }
}

pub struct DeviceSession {
    pub conn_id: u64,
    pub owner_code: String,
    pub device_id: String,
    pub device_name: StdMutex<String>,
    pub android_version: StdMutex<String>,
    pub platform: StdMutex<String>,
    pub two_factor_enabled: StdMutex<bool>,
    pub screen_width: StdMutex<i64>,
    pub screen_height: StdMutex<i64>,
    pub connected_at: f64,
    pub last_seen: StdMutex<f64>,
    pub tx: mpsc::Sender<Message>,
    pub disconnect_tx: watch::Sender<bool>,
    pub pending: StdMutex<HashMap<String, oneshot::Sender<Result<Value, HubError>>>>,
    pub active_commands: AtomicUsize,
    pub idle_notify_task: StdMutex<Option<JoinHandle<()>>>,
}

impl DeviceSession {
    pub fn to_view(&self) -> DeviceInfoView {
        DeviceInfoView {
            device_id: self.device_id.clone(),
            device_name: lock_unpoisoned(&self.device_name).clone(),
            android_version: lock_unpoisoned(&self.android_version).clone(),
            platform: lock_unpoisoned(&self.platform).clone(),
            two_factor_enabled: *lock_unpoisoned(&self.two_factor_enabled),
            screen_width: *lock_unpoisoned(&self.screen_width),
            screen_height: *lock_unpoisoned(&self.screen_height),
            connected_at: self.connected_at,
            last_seen: *lock_unpoisoned(&self.last_seen),
            online: true,
        }
    }

    pub fn send_json(&self, val: &Value) -> Result<(), String> {
        let text = serde_json::to_string(val).map_err(|e| e.to_string())?;
        match self.tx.try_send(Message::Text(text)) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                let _ = self.disconnect_tx.send(true);
                Err("Device outbound queue full (slow or stalled reader)".to_string())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err("WebSocket closed".to_string()),
        }
    }

    pub fn close_with(&self, code: u16, reason: &str) {
        let _ = self.tx.try_send(Message::Close(Some(CloseFrame {
            code,
            reason: std::borrow::Cow::Owned(reason.to_string()),
        })));
        let _ = self.disconnect_tx.send(true);
    }

    fn fail_all_pending(&self, msg: &str) {
        let mut map = lock_unpoisoned(&self.pending);
        for (_, tx) in map.drain() {
            let _ = tx.send(Err(HubError::Disconnected(msg.to_string())));
        }
    }
}

pub struct DeviceHub {
    devices: Mutex<HashMap<(String, String), Arc<DeviceSession>>>,
    next_conn_id: AtomicU64,
}

impl DeviceHub {
    pub fn new() -> Self {
        Self {
            devices: Mutex::new(HashMap::new()),
            next_conn_id: AtomicU64::new(1),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn register(
        &self,
        owner_code: &str,
        device_id: &str,
        device_name: &str,
        tx: mpsc::Sender<Message>,
        disconnect_tx: watch::Sender<bool>,
        two_factor_enabled: bool,
        android_version: &str,
        screen_width: i64,
        screen_height: i64,
    ) -> Arc<DeviceSession> {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let now = now_secs_f64();
        let platform = infer_platform(device_id, android_version, "");
        let sess = Arc::new(DeviceSession {
            conn_id,
            owner_code: owner_code.to_string(),
            device_id: device_id.to_string(),
            device_name: StdMutex::new(if device_name.is_empty() {
                device_id.to_string()
            } else {
                device_name.to_string()
            }),
            android_version: StdMutex::new(if android_version.is_empty() {
                "unknown".to_string()
            } else {
                android_version.to_string()
            }),
            platform: StdMutex::new(platform),
            two_factor_enabled: StdMutex::new(two_factor_enabled),
            screen_width: StdMutex::new(screen_width),
            screen_height: StdMutex::new(screen_height),
            connected_at: now,
            last_seen: StdMutex::new(now),
            tx,
            disconnect_tx,
            pending: StdMutex::new(HashMap::new()),
            active_commands: AtomicUsize::new(0),
            idle_notify_task: StdMutex::new(None),
        });

        let key = (owner_code.to_string(), device_id.to_string());
        let old = {
            let mut map = self.devices.lock().await;
            map.insert(key, Arc::clone(&sess))
        };
        if let Some(old_sess) = old {
            old_sess.fail_all_pending("Device reconnected");
            old_sess.close_with(1000, "Replaced by new connection");
        }
        sess
    }

    pub async fn unregister(
        &self,
        owner_code: &str,
        device_id: &str,
        conn_id: u64,
        two_factor: &TwoFactorManager,
    ) {
        let key = (owner_code.to_string(), device_id.to_string());
        let removed = {
            let mut map = self.devices.lock().await;
            if let Some(existing) = map.get(&key) {
                if existing.conn_id == conn_id {
                    map.remove(&key)
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(sess) = removed {
            sess.fail_all_pending("Device disconnected");
            two_factor.cancel_for_device(owner_code, device_id);
        }
    }

    pub async fn set_device_two_factor(
        &self,
        owner_code: &str,
        enabled: bool,
        device_id: Option<&str>,
    ) {
        let map = self.devices.lock().await;
        for ((owner, did), sess) in map.iter() {
            if owner == owner_code && device_id.map(|d| d == did).unwrap_or(true) {
                *lock_unpoisoned(&sess.two_factor_enabled) = enabled;
            }
        }
    }

    pub async fn broadcast_all(&self, payload: &Value) {
        let sessions: Vec<Arc<DeviceSession>> = {
            let map = self.devices.lock().await;
            map.values().cloned().collect()
        };
        for sess in sessions {
            let _ = sess.send_json(payload);
        }
    }

    pub async fn send_to_device(&self, owner_code: &str, device_id: &str, payload: &Value) {
        let target = {
            let map = self.devices.lock().await;
            map.get(&(owner_code.to_string(), device_id.to_string()))
                .cloned()
        };
        if let Some(sess) = target {
            let _ = sess.send_json(payload);
        }
    }

    pub async fn total_connected(&self) -> usize {
        self.devices.lock().await.len()
    }

    pub async fn ping_health(&self, timeout_secs: f64) -> bool {
        tokio::time::timeout(Duration::from_secs_f64(timeout_secs.max(0.1)), async {
            let map = self.devices.lock().await;
            let _ = map.len();
        })
        .await
        .is_ok()
    }

    pub async fn in_flight_count(&self) -> usize {
        let map = self.devices.lock().await;
        map.values()
            .map(|s| {
                let act = s.active_commands.load(Ordering::SeqCst);
                let pend = lock_unpoisoned(&s.pending).len();
                act.max(pend)
            })
            .sum()
    }

    pub async fn wait_for_drain(&self, timeout_secs: f64, poll_interval_secs: f64) -> bool {
        let deadline = Instant::now() + Duration::from_secs_f64(timeout_secs.max(0.1));
        let step = Duration::from_secs_f64(poll_interval_secs.max(0.01));
        while self.in_flight_count().await > 0 {
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(step).await;
        }
        true
    }

    pub async fn broadcast_update_notice<F, M>(&self, get_notice: F, mark_delivered: M) -> usize
    where
        F: Fn(&str) -> Option<Value>,
        M: Fn(&str),
    {
        let sessions: Vec<Arc<DeviceSession>> = {
            let map = self.devices.lock().await;
            map.values().cloned().collect()
        };
        let mut delivered = 0;
        for sess in sessions {
            if let Some(notice) = get_notice(&sess.device_id) {
                if sess.send_json(&notice).is_ok() {
                    mark_delivered(&sess.device_id);
                    delivered += 1;
                }
            }
        }
        delivered
    }

    pub async fn notify_all_restarting(
        &self,
        reason: &str,
        version: &str,
        reconnect_delay_ms: u64,
    ) -> usize {
        let sessions: Vec<Arc<DeviceSession>> = {
            let map = self.devices.lock().await;
            map.values().cloned().collect()
        };
        let payload = json!({
            "type": "server_restarting",
            "reason": reason,
            "version": version,
            "reconnect_delay_ms": reconnect_delay_ms.max(500),
        });
        let mut notified = 0;
        for sess in sessions {
            sess.fail_all_pending("Server is restarting to apply an update");
            if sess.send_json(&payload).is_ok() {
                notified += 1;
            }
            sess.close_with(1012, "Server restarting for update");
        }
        notified
    }

    pub async fn close_device_sessions(&self, owner_code: &str, device_id: Option<&str>, code: u16, reason: &str) {
        let sessions: Vec<Arc<DeviceSession>> = {
            let map = self.devices.lock().await;
            map.iter()
                .filter(|((owner, did), _)| {
                    owner == owner_code && device_id.map(|d| d == did).unwrap_or(true)
                })
                .map(|(_, s)| Arc::clone(s))
                .collect()
        };
        for sess in sessions {
            sess.close_with(code, reason);
        }
    }

    pub async fn list_devices(&self, owner_code: &str) -> Vec<DeviceInfoView> {
        let map = self.devices.lock().await;
        map.iter()
            .filter(|((owner, _), _)| owner == owner_code)
            .map(|(_, s)| s.to_view())
            .collect()
    }

    async fn resolve_session(
        &self,
        owner_code: &str,
        device_id: Option<&str>,
    ) -> Result<Arc<DeviceSession>, HubError> {
        let map = self.devices.lock().await;
        if let Some(did) = device_id.filter(|s| !s.is_empty()) {
            if let Some(s) = map.get(&(owner_code.to_string(), did.to_string())) {
                return Ok(Arc::clone(s));
            }
            if map
                .keys()
                .any(|(owner, d)| d == did && owner != owner_code)
            {
                return Err(HubError::Permission(format!(
                    "Access denied to device '{did}'."
                )));
            }
            return Err(HubError::NotFound(format!(
                "Device '{did}' is not connected under your code."
            )));
        }

        let mut owned: Vec<Arc<DeviceSession>> = map
            .iter()
            .filter(|((owner, _), _)| owner == owner_code)
            .map(|(_, s)| Arc::clone(s))
            .collect();
        if owned.is_empty() {
            return Err(HubError::NotFound(
                "No Android device is currently connected under your code.".to_string(),
            ));
        }
        owned.sort_by(|a, b| {
            let la = *lock_unpoisoned(&a.last_seen);
            let lb = *lock_unpoisoned(&b.last_seen);
            lb.partial_cmp(&la).unwrap_or(std::cmp::Ordering::Equal)
        });
        Ok(owned.remove(0))
    }

    pub async fn resolve_session_handle(
        &self,
        owner_code: &str,
        device_id: Option<&str>,
    ) -> Result<SessionHandle, HubError> {
        let sess = self.resolve_session(owner_code, device_id).await?;
        let platform = lock_unpoisoned(&sess.platform).clone();
        Ok(SessionHandle {
            conn_id: sess.conn_id,
            owner_code: sess.owner_code.clone(),
            device_id: sess.device_id.clone(),
            platform,
            tx: sess.tx.clone(),
            disconnect_tx: sess.disconnect_tx.clone(),
        })
    }

    pub fn handle_incoming(
        &self,
        session: &Arc<DeviceSession>,
        payload: Value,
        two_factor: &TwoFactorManager,
    ) {
        *lock_unpoisoned(&session.last_seen) = now_secs_f64();
        let msg_type = payload.get("type").and_then(|v| v.as_str()).unwrap_or("");
        match msg_type {
            "hello" => {
                if let Some(dn) = payload.get("device_name").and_then(|v| v.as_str()) {
                    *lock_unpoisoned(&session.device_name) = dn.to_string();
                }
                if let Some(av) = payload.get("android_version") {
                    let av_s = match av {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    *lock_unpoisoned(&session.android_version) = av_s;
                }
                let av_cur = lock_unpoisoned(&session.android_version).clone();
                let explicit_plat = payload
                    .get("platform")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                *lock_unpoisoned(&session.platform) =
                    infer_platform(&session.device_id, &av_cur, explicit_plat);
                if let Some(w) = payload.get("screen_width").and_then(|v| v.as_i64()) {
                    *lock_unpoisoned(&session.screen_width) = w;
                }
                if let Some(h) = payload.get("screen_height").and_then(|v| v.as_i64()) {
                    *lock_unpoisoned(&session.screen_height) = h;
                }
                // 2FA state is strictly controlled via device-credential REST (POST /api/2fa/settings),
                // NEVER mutable over WebSocket hello or set_2fa frames.
                return;
            }
            "set_2fa" => {
                // Intentionally ignored over WebSocket.
                return;
            }
            "two_factor_response" => {
                let cid = payload
                    .get("challenge_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let dec = payload
                    .get("decision")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let dur_val = payload.get("duration_value").and_then(|v| v.as_i64());
                let dur_unit = payload
                    .get("duration_unit")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let _ = two_factor.resolve_challenge(
                    &session.owner_code,
                    cid,
                    dec,
                    dur_val,
                    dur_unit,
                );
                return;
            }
            "pong" => return,
            _ => {}
        }

        if let Some(req_id) = payload.get("id").and_then(|v| v.as_str()) {
            let tx_opt = lock_unpoisoned(&session.pending).remove(req_id);
            if let Some(tx) = tx_opt {
                let _ = tx.send(Ok(payload));
            }
        }
    }

    fn send_control_state(
        session: &DeviceSession,
        active: bool,
        command: &str,
        agent_name: &str,
    ) {
        let _ = session.send_json(&json!({
            "type": "agent_control_state",
            "active": active,
            "command": command,
            "agent_name": agent_name,
            "timestamp": now_secs_i64(),
        }));
    }

    fn schedule_idle_control_clear(session: &Arc<DeviceSession>) {
        let mut guard = lock_unpoisoned(&session.idle_notify_task);
        if let Some(prev) = guard.take() {
            prev.abort();
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let s = Arc::clone(session);
            *guard = Some(handle.spawn(async move {
                tokio::time::sleep(Duration::from_secs(4)).await;
                if s.active_commands.load(Ordering::SeqCst) == 0 {
                    Self::send_control_state(&s, false, "", "");
                }
            }));
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_command(
        &self,
        owner_code: &str,
        command: &str,
        params: Value,
        device_id: Option<&str>,
        timeout_secs: f64,
        agent_name: &str,
        timed_grant: Option<&TimedGrant>,
    ) -> Result<Value, HubError> {
        /// RAII guard that guarantees `active_commands` is decremented and `pending` is cleaned
        /// up even if the calling task/future is aborted or cancelled mid-await (e.g. a cancelled
        /// scheduled call or disconnected HTTP client), so auto-update drain can never hang.
        struct InFlightGuard {
            session: Arc<DeviceSession>,
            req_id: String,
        }
        impl Drop for InFlightGuard {
            fn drop(&mut self) {
                lock_unpoisoned(&self.session.pending).remove(&self.req_id);
                let prev = self.session.active_commands.fetch_sub(1, Ordering::SeqCst);
                if prev <= 1 {
                    DeviceHub::schedule_idle_control_clear(&self.session);
                }
            }
        }

        let session = self.resolve_session(owner_code, device_id).await?;
        let req_id = Uuid::new_v4().simple().to_string();
        let (tx, rx) = oneshot::channel();
        lock_unpoisoned(&session.pending).insert(req_id.clone(), tx);

        {
            let mut guard = lock_unpoisoned(&session.idle_notify_task);
            if let Some(prev) = guard.take() {
                prev.abort();
            }
        }
        session.active_commands.fetch_add(1, Ordering::SeqCst);
        let _in_flight_guard = InFlightGuard {
            session: Arc::clone(&session),
            req_id: req_id.clone(),
        };
        Self::send_control_state(&session, true, command, agent_name);

        let message = json!({
            "id": req_id,
            "type": "command",
            "command": command,
            "params": if params.is_null() { json!({}) } else { params },
        });

        if let Err(e) = session.send_json(&message) {
            return Err(HubError::Disconnected(e));
        }

        match tokio::time::timeout(Duration::from_secs_f64(timeout_secs.max(0.5)), rx).await {
            Ok(Ok(Ok(mut val))) => {
                attach_grant_if_timed(&mut val, timed_grant);
                Ok(val)
            }
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(HubError::Disconnected("Device disconnected".to_string())),
            Err(_) => Err(HubError::Timeout(format!(
                "Command '{command}' timed out after {timeout_secs}s"
            ))),
        }
    }
}

impl Default for DeviceHub {
    fn default() -> Self {
        Self::new()
    }
}
