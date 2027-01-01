//! CallScheduler: manages immediate and scheduled agent incoming calls,
//! strictly isolated per 8-character owner_code, with auto-deleting audio staging.

use crate::auth::now_secs_f64;
use crate::device_hub::DeviceHub;
use crate::file_cache::{max_file_size_bytes, max_file_size_label, remove_files_off_runtime, FileRelayCache};
use crate::lock_unpoisoned;
use chrono::{DateTime, NaiveDateTime};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::task::JoinHandle;
use uuid::Uuid;

pub const MAX_SCHEDULE_DELAY_S: f64 = 7.0 * 24.0 * 3600.0;
pub const MAX_HISTORY_PER_OWNER: usize = 50;
pub const MAX_SCHEDULED_PER_OWNER: usize = 50;
pub const MAX_TOTAL_CALLS: usize = 2000;

pub fn parse_schedule_delay(delay_seconds: f64, at: &str) -> Result<(f64, f64), String> {
    let now = now_secs_f64();
    let at_clean = at.trim();
    if !at_clean.is_empty() {
        let fire_at: f64 = if let Ok(epoch) = at_clean.parse::<f64>() {
            epoch
        } else if let Ok(dt) = DateTime::parse_from_rfc3339(at_clean) {
            dt.timestamp() as f64 + (dt.timestamp_subsec_nanos() as f64 / 1e9)
        } else if let Ok(ndt) = NaiveDateTime::parse_from_str(at_clean, "%Y-%m-%dT%H:%M:%S")
            .or_else(|_| NaiveDateTime::parse_from_str(at_clean, "%Y-%m-%d %H:%M:%S"))
        {
            ndt.and_utc().timestamp() as f64
        } else {
            return Err(format!(
                "Invalid 'at' timestamp '{at_clean}': use ISO-8601 or Unix epoch seconds."
            ));
        };
        let delay = fire_at - now;
        if delay < -5.0 {
            return Err("Scheduled time 'at' is in the past.".to_string());
        }
        if delay > MAX_SCHEDULE_DELAY_S {
            return Err(format!(
                "Scheduled time exceeds maximum of {} seconds (7 days).",
                MAX_SCHEDULE_DELAY_S as i64
            ));
        }
        let d = delay.max(0.0);
        return Ok((d, now + d));
    }

    if delay_seconds < 0.0 {
        return Err("'delay_seconds' must be >= 0.".to_string());
    }
    if delay_seconds > MAX_SCHEDULE_DELAY_S {
        return Err(format!(
            "'delay_seconds' exceeds maximum of {} seconds (7 days).",
            MAX_SCHEDULE_DELAY_S as i64
        ));
    }
    Ok((delay_seconds, now + delay_seconds))
}

#[derive(Debug, Clone, Serialize)]
pub struct CallEntryView {
    pub call_id: String,
    pub device_id: Option<String>,
    pub caller_name: String,
    pub playback_mode: String,
    pub status: String,
    pub created_at: f64,
    pub fire_at: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
}

struct CallEntry {
    call_id: String,
    owner_code: String,
    device_id: Option<String>,
    caller_name: String,
    playback_mode: String,
    status: String,
    created_at: f64,
    fire_at: f64,
    staged_audio_path: Option<PathBuf>,
    result: Option<Value>,
    task: Option<JoinHandle<()>>,
}

impl CallEntry {
    fn take_audio_path(&mut self) -> Option<PathBuf> {
        self.staged_audio_path.take()
    }

    fn to_view(&self) -> CallEntryView {
        CallEntryView {
            call_id: self.call_id.clone(),
            device_id: self.device_id.clone(),
            caller_name: self.caller_name.clone(),
            playback_mode: self.playback_mode.clone(),
            status: self.status.clone(),
            created_at: self.created_at,
            fire_at: self.fire_at,
            result: self.result.clone(),
        }
    }
}

pub struct ScheduleCallArgs {
    pub owner_code: String,
    pub device_id: Option<String>,
    pub public_base_url: String,
    pub caller_name: String,
    pub message: String,
    pub audio_bytes: Option<Vec<u8>>,
    pub audio_filename: String,
    pub audio_mime_type: String,
    pub audio_url: String,
    pub language: String,
    pub speech_rate: f64,
    pub ring_timeout_s: u64,
    pub auto_hang_up: bool,
    pub delay_seconds: f64,
    pub fire_at: f64,
}

pub struct CallScheduler {
    calls: Mutex<HashMap<String, CallEntry>>,
    pub max_scheduled_per_owner: usize,
    pub max_total_calls: usize,
}

impl CallScheduler {
    pub fn new() -> Self {
        let max_per_owner = std::env::var("CUSTROLL_MAX_SCHEDULED_PER_OWNER")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n >= 1)
            .unwrap_or(MAX_SCHEDULED_PER_OWNER);
        let max_total = std::env::var("CUSTROLL_MAX_TOTAL_CALLS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n >= 1)
            .unwrap_or(MAX_TOTAL_CALLS);
        Self::with_limits(max_per_owner, max_total)
    }

    pub fn with_limits(max_scheduled_per_owner: usize, max_total_calls: usize) -> Self {
        Self {
            calls: Mutex::new(HashMap::new()),
            max_scheduled_per_owner: max_scheduled_per_owner.max(1),
            max_total_calls: max_total_calls.max(1),
        }
    }

    pub fn total_calls_len(&self) -> usize {
        lock_unpoisoned(&self.calls).len()
    }

    fn trim_owner_history_locked(
        calls: &mut HashMap<String, CallEntry>,
        owner_code: &str,
    ) -> Vec<PathBuf> {
        let mut to_remove = Vec::new();
        let mut done: Vec<(String, f64)> = calls
            .values()
            .filter(|e| e.owner_code == owner_code && e.status != "scheduled" && e.status != "ringing")
            .map(|e| (e.call_id.clone(), e.created_at))
            .collect();
        if done.len() > MAX_HISTORY_PER_OWNER {
            done.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
            let excess = done.len() - MAX_HISTORY_PER_OWNER;
            for (cid, _) in done.into_iter().take(excess) {
                if let Some(mut old) = calls.remove(&cid) {
                    if let Some(p) = old.take_audio_path() {
                        to_remove.push(p);
                    }
                }
            }
        }
        to_remove
    }

    fn trim_global_history_locked(
        calls: &mut HashMap<String, CallEntry>,
        target_max: usize,
    ) -> Vec<PathBuf> {
        let mut to_remove = Vec::new();
        if calls.len() <= target_max {
            return to_remove;
        }
        let mut done: Vec<(String, f64)> = calls
            .values()
            .filter(|e| e.status != "scheduled" && e.status != "ringing")
            .map(|e| (e.call_id.clone(), e.created_at))
            .collect();
        if done.is_empty() {
            return to_remove;
        }
        done.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
        let excess = calls.len().saturating_sub(target_max);
        for (cid, _) in done.into_iter().take(excess) {
            if let Some(mut old) = calls.remove(&cid) {
                if let Some(p) = old.take_audio_path() {
                    to_remove.push(p);
                }
            }
        }
        to_remove
    }

    fn check_schedule_capacity_locked(
        &self,
        calls: &mut HashMap<String, CallEntry>,
        owner_code: &str,
    ) -> Result<Vec<PathBuf>, String> {
        let mut to_remove = Self::trim_owner_history_locked(calls, owner_code);
        let active_for_owner = calls
            .values()
            .filter(|e| {
                e.owner_code == owner_code && (e.status == "scheduled" || e.status == "ringing")
            })
            .count();
        if active_for_owner >= self.max_scheduled_per_owner {
            return Err(format!(
                "Too many scheduled calls for this pairing code (max {}). Cancel an existing call first.",
                self.max_scheduled_per_owner
            ));
        }
        if calls.len() >= self.max_total_calls {
            let target = self.max_total_calls.saturating_sub(1);
            to_remove.extend(Self::trim_global_history_locked(calls, target));
        }
        if calls.len() >= self.max_total_calls {
            return Err(format!(
                "Server scheduled-call capacity reached (max {}). Try again later.",
                self.max_total_calls
            ));
        }
        Ok(to_remove)
    }

    pub fn list_for_owner(&self, owner_code: &str) -> Vec<CallEntryView> {
        let calls = lock_unpoisoned(&self.calls);
        let mut items: Vec<CallEntryView> = calls
            .values()
            .filter(|e| e.owner_code == owner_code)
            .map(|e| e.to_view())
            .collect();
        items.sort_by(|a, b| {
            b.created_at
                .partial_cmp(&a.created_at)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        items
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_immediate(
        &self,
        call_id: &str,
        owner_code: &str,
        device_id: Option<String>,
        caller_name: &str,
        playback_mode: &str,
        status: &str,
        result: Option<Value>,
    ) -> CallEntryView {
        let now = now_secs_f64();
        let entry = CallEntry {
            call_id: call_id.to_string(),
            owner_code: owner_code.to_string(),
            device_id,
            caller_name: caller_name.to_string(),
            playback_mode: playback_mode.to_string(),
            status: status.to_string(),
            created_at: now,
            fire_at: now,
            staged_audio_path: None,
            result,
            task: None,
        };
        let view = entry.to_view();
        let stale_audio = {
            let mut calls = lock_unpoisoned(&self.calls);
            calls.insert(call_id.to_string(), entry);
            let mut rm = Self::trim_owner_history_locked(&mut calls, owner_code);
            rm.extend(Self::trim_global_history_locked(&mut calls, self.max_total_calls));
            rm
        };
        remove_files_off_runtime(stale_audio);
        view
    }

    pub async fn schedule_call(
        self: &Arc<Self>,
        hub: Arc<DeviceHub>,
        file_cache: Arc<FileRelayCache>,
        args: ScheduleCallArgs,
    ) -> Result<CallEntryView, String> {
        let limit = max_file_size_bytes();
        if let Some(bytes) = &args.audio_bytes {
            if bytes.len() > limit {
                return Err(format!(
                    "Call audio too large (max {})",
                    max_file_size_label(limit)
                ));
            }
        }
        // Fail fast before staging any audio to disk if capacity is already full.
        let pre_trim = {
            let mut calls = lock_unpoisoned(&self.calls);
            self.check_schedule_capacity_locked(&mut calls, &args.owner_code)?
        };
        remove_files_off_runtime(pre_trim);

        let call_id = Uuid::new_v4().simple().to_string()[..12].to_string();
        let mut staged_path: Option<PathBuf> = None;
        if let Some(bytes) = &args.audio_bytes {
            if !bytes.is_empty() {
                let _ = tokio::fs::create_dir_all(&file_cache.cache_dir).await;
                let p = file_cache
                    .cache_dir
                    .join(format!("sched_call_{call_id}.audio"));
                if tokio::fs::write(&p, bytes).await.is_ok() {
                    staged_path = Some(p);
                }
            }
        }

        let playback_mode = if args.audio_bytes.as_ref().map(|b| !b.is_empty()).unwrap_or(false)
            || !args.audio_url.trim().is_empty()
        {
            "audio"
        } else {
            "tts"
        };

        let now = now_secs_f64();
        let entry = CallEntry {
            call_id: call_id.clone(),
            owner_code: args.owner_code.clone(),
            device_id: args.device_id.clone(),
            caller_name: args.caller_name.clone(),
            playback_mode: playback_mode.to_string(),
            status: "scheduled".to_string(),
            created_at: now,
            fire_at: args.fire_at,
            staged_audio_path: staged_path.clone(),
            result: None,
            task: None,
        };
        let view = entry.to_view();
        let post_trim = {
            let mut calls = lock_unpoisoned(&self.calls);
            match self.check_schedule_capacity_locked(&mut calls, &args.owner_code) {
                Ok(rm) => {
                    calls.insert(call_id.clone(), entry);
                    rm
                }
                Err(err) => {
                    drop(calls);
                    if let Some(p) = staged_path {
                        remove_files_off_runtime(vec![p]);
                    }
                    return Err(err);
                }
            }
        };
        remove_files_off_runtime(post_trim);

        let sched = Arc::clone(self);
        let cid_clone = call_id.clone();
        let handle = tokio::spawn(async move {
            if args.delay_seconds > 0.0 {
                tokio::time::sleep(Duration::from_secs_f64(args.delay_seconds)).await;
            }
            {
                let mut calls = lock_unpoisoned(&sched.calls);
                if let Some(e) = calls.get_mut(&cid_clone) {
                    if e.status == "cancelled" {
                        return;
                    }
                    e.status = "ringing".to_string();
                } else {
                    return;
                }
            }

            let mut cached_id: Option<String> = None;
            let mut cmd_params = json!({
                "call_id": cid_clone,
                "caller_name": args.caller_name,
                "message": args.message,
                "language": args.language,
                "speech_rate": args.speech_rate,
                "ring_timeout_s": args.ring_timeout_s,
                "wait_for_answer": true,
                "auto_hang_up": args.auto_hang_up,
            });

            if let Some(sp) = &staged_path {
                if let Ok(raw) = tokio::fs::read(sp).await {
                    let fname = if args.audio_filename.is_empty() {
                        format!("call_{cid_clone}.mp3")
                    } else {
                        args.audio_filename.clone()
                    };
                    let mime = if args.audio_mime_type.is_empty() {
                        "audio/mpeg".to_string()
                    } else {
                        args.audio_mime_type.clone()
                    };
                    if let Ok(cached) = file_cache
                        .put_async(args.owner_code.clone(), fname, raw, mime)
                        .await
                    {
                        let fetch_url =
                            format!("{}/api/files/fetch/{}", args.public_base_url, cached.file_id);
                        cached_id = Some(cached.file_id);
                        cmd_params["audio_fetch_url"] = Value::String(fetch_url);
                    }
                }
            } else if !args.audio_url.trim().is_empty() {
                cmd_params["audio_url"] = Value::String(args.audio_url.trim().to_string());
            }

            let res = hub
                .send_command(
                    &args.owner_code,
                    "incoming_call",
                    cmd_params,
                    args.device_id.as_deref(),
                    args.ring_timeout_s as f64 + 130.0,
                    "",
                    None,
                )
                .await;

            if let Some(cid) = cached_id {
                file_cache.delete_async(cid).await;
            }

            let mut to_remove = Vec::new();
            {
                let mut calls = lock_unpoisoned(&sched.calls);
                if let Some(e) = calls.get_mut(&cid_clone) {
                    match res {
                        Ok(v) => {
                            let ok = v.get("ok").and_then(|b| b.as_bool()).unwrap_or(false);
                            if ok {
                                e.status = v
                                    .get("data")
                                    .and_then(|d| d.get("status"))
                                    .and_then(|s| s.as_str())
                                    .unwrap_or("completed")
                                    .to_string();
                            } else {
                                e.status = "error".to_string();
                            }
                            e.result = Some(v);
                        }
                        Err(err) => {
                            e.status = "error".to_string();
                            e.result = Some(json!({
                                "ok": false,
                                "error": { "code": "device_error", "message": err.to_string() }
                            }));
                        }
                    }
                    if let Some(p) = e.take_audio_path() {
                        to_remove.push(p);
                    }
                }
                to_remove.extend(Self::trim_owner_history_locked(&mut calls, &args.owner_code));
            }
            remove_files_off_runtime(to_remove);
        });

        if let Some(e) = lock_unpoisoned(&self.calls).get_mut(&call_id) {
            e.task = Some(handle);
        }
        Ok(view)
    }

    pub fn cancel_scheduled(&self, owner_code: &str, call_id: &str) -> Result<(bool, bool), String> {
        let (res, audio_path) = {
            let mut calls = lock_unpoisoned(&self.calls);
            let Some(entry) = calls.get_mut(call_id) else {
                return Ok((false, false));
            };
            if entry.owner_code != owner_code {
                return Err(format!("Access denied to call '{call_id}'."));
            }
            let was_scheduled = entry.status == "scheduled";
            if let Some(task) = entry.task.take() {
                task.abort();
            }
            entry.status = "cancelled".to_string();
            let p = entry.take_audio_path();
            ((true, was_scheduled), p)
        };
        if let Some(p) = audio_path {
            remove_files_off_runtime(vec![p]);
        }
        Ok(res)
    }
}

impl Default for CallScheduler {
    fn default() -> Self {
        Self::new()
    }
}
