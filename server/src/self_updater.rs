//! Automatic periodic self-updater for the Rust Custroll bridge server.
//!
//! - Enabled by default (`AUTO_UPDATE_ENABLED=1`; set `AUTO_UPDATE_ENABLED=0` to disable).
//! - Fast-forwards cleanly from `origin/main` without touching untracked runtime files.
//! - Refuses to run on a dirty tracked working tree and reports which files are modified.
//! - Builds the updated Rust release binary (`cargo build --release`, overridable via
//!   `AUTO_UPDATE_BUILD_CMD`) and backs up the prior binary to `custroll-server.prev`.
//! - Never restarts while a command is in flight: waits for drain; persists `pending_restart.json`
//!   and retries on the next cycle if drain times out.
//! - Restarts reliably both under systemd and standalone without a supervisor via a native
//!   detached restarter helper (`--internal-restarter`) with zero external runtime dependencies.
//! - Probes `/health` on the server's actual bound port. Unreachable probe logs a warning without
//!   rolling back; unhealthy response runs `git reset --hard <old_commit>` + restores previous binary,
//!   and ONLY clears `pending_restart.json` and records `bad_commits.json` if rollback succeeded.

use crate::audit_log::AuditLog;
use crate::auth::{atomic_write_string_0600, now_secs_f64, now_secs_i64};
use crate::boot_sentinel;
use crate::device_hub::DeviceHub;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;

pub const NOTICE_MAX_AGE_SECONDS: f64 = 7.0 * 86400.0;

fn env_bool(name: &str, default: bool) -> bool {
    match std::env::var(name) {
        Ok(v) => !matches!(
            v.trim().to_lowercase().as_str(),
            "0" | "false" | "no" | "off" | ""
        ),
        Err(_) => default,
    }
}

pub fn extract_app_version(server_dir: &Path, fallback: &str) -> String {
    let cargo_toml = server_dir.join("Cargo.toml");
    if let Ok(text) = fs::read_to_string(&cargo_toml) {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("version") {
                if let Some(eq) = rest.trim_start().strip_prefix('=') {
                    let val = eq.trim().trim_matches('"').trim_matches('\'');
                    if !val.is_empty() {
                        return val.to_string();
                    }
                }
            }
        }
    }
    fallback.to_string()
}

pub fn parse_port_from_argv(args: &[String]) -> Option<u16> {
    for (idx, arg) in args.iter().enumerate() {
        if (arg == "--port" || arg == "-p") && idx + 1 < args.len() {
            if let Ok(p) = args[idx + 1].parse::<u16>() {
                if p > 0 {
                    return Some(p);
                }
            }
        } else if let Some(rest) = arg.strip_prefix("--port=") {
            if let Ok(p) = rest.parse::<u16>() {
                if p > 0 {
                    return Some(p);
                }
            }
        }
    }
    None
}

async fn run_cmd(program: &str, args: &[&str], cwd: &Path, timeout_secs: f64) -> (i32, String, String) {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args)
        .current_dir(cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let Ok(child) = cmd.spawn() else {
        return (1, String::new(), format!("Failed to spawn '{program}'"));
    };
    match tokio::time::timeout(Duration::from_secs_f64(timeout_secs), child.wait_with_output()).await {
        Ok(Ok(out)) => (
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ),
        Ok(Err(e)) => (1, String::new(), e.to_string()),
        Err(_) => (
            124,
            String::new(),
            format!("Command timed out after {timeout_secs}s: {program}"),
        ),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthVerdict {
    Healthy,
    Unhealthy,
    Unreachable,
}

#[derive(Default)]
struct UpdaterState {
    repo_root: Option<PathBuf>,
    current_commit: String,
    last_check_at: Option<f64>,
    last_update_at: Option<f64>,
    last_status: String,
    last_error: String,
    last_update_summary: String,
    last_changed_files: Vec<String>,
    updating: bool,
    restart_pending: bool,
    restart_dispatched: bool,
}

pub struct ServerAutoUpdater {
    pub server_dir: PathBuf,
    pub notice_path: PathBuf,
    pub pending_restart_path: PathBuf,
    pub bad_commits_path: PathBuf,
    pub boot_sentinel_path: PathBuf,
    pub enabled: bool,
    pub interval_seconds: u64,
    pub remote: String,
    pub branch: String,
    pub reconnect_delay_ms: u64,
    pub drain_timeout_seconds: f64,
    pub health_check_timeout_seconds: f64,
    explicit_health_url: String,
    bound_port: AtomicU16,
    state: StdMutex<UpdaterState>,
    op_lock: AsyncMutex<()>,
    stop_notify: Notify,
    stopped: AtomicBool,
    loop_task: StdMutex<Option<JoinHandle<()>>>,
    health_task: StdMutex<Option<JoinHandle<()>>>,
    hub: StdMutex<Option<Arc<DeviceHub>>>,
    audit_log: StdMutex<Option<Arc<AuditLog>>>,
    shutdown_trigger: StdMutex<Option<Arc<Notify>>>,
    skip_build: bool,
}

impl ServerAutoUpdater {
    pub fn from_env(server_dir: PathBuf) -> Self {
        let enabled = env_bool("AUTO_UPDATE_ENABLED", true);
        let interval_seconds = std::env::var("AUTO_UPDATE_INTERVAL_SECONDS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(300)
            .max(30);
        let remote = std::env::var("AUTO_UPDATE_REMOTE")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "origin".to_string());
        let branch = std::env::var("AUTO_UPDATE_BRANCH")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "main".to_string());
        let reconnect_delay_ms = std::env::var("AUTO_UPDATE_RECONNECT_DELAY_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(1500);
        let drain_timeout_seconds = std::env::var("AUTO_UPDATE_DRAIN_TIMEOUT_SECONDS")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(60.0)
            .max(0.1);
        let health_check_timeout_seconds = std::env::var("AUTO_UPDATE_HEALTH_TIMEOUT_SECONDS")
            .ok()
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(15.0)
            .max(0.2);
        let explicit_health_url = std::env::var("AUTO_UPDATE_HEALTH_URL")
            .unwrap_or_default()
            .trim()
            .to_string();
        let skip_build = env_bool("AUTO_UPDATE_SKIP_BUILD", false);

        Self {
            notice_path: server_dir.join("last_update_notice.json"),
            pending_restart_path: server_dir.join("pending_restart.json"),
            bad_commits_path: server_dir.join("bad_commits.json"),
            boot_sentinel_path: server_dir.join("boot_sentinel.json"),
            server_dir,
            enabled,
            interval_seconds,
            remote,
            branch,
            reconnect_delay_ms,
            drain_timeout_seconds,
            health_check_timeout_seconds,
            explicit_health_url,
            bound_port: AtomicU16::new(0),
            state: StdMutex::new(UpdaterState {
                last_status: "idle".to_string(),
                ..Default::default()
            }),
            op_lock: AsyncMutex::new(()),
            stop_notify: Notify::new(),
            stopped: AtomicBool::new(false),
            loop_task: StdMutex::new(None),
            health_task: StdMutex::new(None),
            hub: StdMutex::new(None),
            audit_log: StdMutex::new(None),
            shutdown_trigger: StdMutex::new(None),
            skip_build,
        }
    }

    pub fn for_testing(
        server_dir: PathBuf,
        enabled: bool,
        drain_timeout_seconds: f64,
        health_check_timeout_seconds: f64,
        skip_build: bool,
    ) -> Self {
        let mut s = Self::from_env(server_dir);
        s.enabled = enabled;
        s.interval_seconds = 5;
        s.drain_timeout_seconds = drain_timeout_seconds.max(0.05);
        s.health_check_timeout_seconds = health_check_timeout_seconds.max(0.1);
        s.skip_build = skip_build;
        s.explicit_health_url = String::new();
        s
    }

    pub fn configure(
        &self,
        hub: Arc<DeviceHub>,
        audit_log: Arc<AuditLog>,
        shutdown_trigger: Arc<Notify>,
    ) {
        *self.hub.lock().unwrap() = Some(hub);
        *self.audit_log.lock().unwrap() = Some(audit_log);
        *self.shutdown_trigger.lock().unwrap() = Some(shutdown_trigger);
    }

    pub fn set_bound_port(&self, port: u16) {
        if port > 0 {
            self.bound_port.store(port, Ordering::SeqCst);
        }
    }

    pub fn detect_bound_port(&self) -> u16 {
        let bp = self.bound_port.load(Ordering::SeqCst);
        if bp > 0 {
            return bp;
        }
        let args: Vec<String> = std::env::args().collect();
        if let Some(p) = parse_port_from_argv(&args) {
            return p;
        }
        if let Ok(raw) = std::env::var("PORT") {
            if let Ok(p) = raw.trim().parse::<u16>() {
                if p > 0 {
                    return p;
                }
            }
        }
        8765
    }

    pub fn resolve_health_check_url(&self) -> String {
        if !self.explicit_health_url.is_empty() {
            return self.explicit_health_url.clone();
        }
        format!("http://127.0.0.1:{}/health", self.detect_bound_port())
    }

    pub fn is_healthy(&self) -> (bool, String) {
        if !self.enabled {
            return (true, "disabled".to_string());
        }
        let guard = self.loop_task.lock().unwrap();
        match guard.as_ref() {
            None => (false, "updater_task_not_started".to_string()),
            Some(h) if h.is_finished() => (false, "updater_task_exited".to_string()),
            Some(_) => (true, "running".to_string()),
        }
    }

    pub fn status(&self) -> Value {
        let st = self.state.lock().unwrap();
        let short_commit = if st.current_commit.len() > 12 {
            st.current_commit[..12].to_string()
        } else {
            st.current_commit.clone()
        };
        json!({
            "enabled": self.enabled,
            "pid": std::process::id(),
            "bound_port": self.detect_bound_port(),
            "health_check_url": self.resolve_health_check_url(),
            "interval_seconds": self.interval_seconds,
            "remote": self.remote,
            "branch": self.branch,
            "current_commit": short_commit,
            "last_check_at": st.last_check_at,
            "last_update_at": st.last_update_at,
            "last_status": st.last_status,
            "last_error": st.last_error,
            "last_update_summary": st.last_update_summary,
            "last_changed_files": st.last_changed_files,
            "pending_restart": self.load_pending_restart().is_some(),
            "bad_commits": self.load_bad_commits().into_iter().collect::<Vec<_>>(),
            "updating": st.updating,
            "restart_pending": st.restart_pending,
        })
    }

    pub fn load_pending_restart(&self) -> Option<Value> {
        let raw = fs::read_to_string(&self.pending_restart_path).ok()?;
        let val: Value = serde_json::from_str(&raw).ok()?;
        if val.get("new_commit").and_then(|v| v.as_str()).is_some() {
            Some(val)
        } else {
            None
        }
    }

    pub fn save_pending_restart(&self, payload: &Value) {
        if let Ok(txt) = serde_json::to_string_pretty(payload) {
            let _ = atomic_write_string_0600(&self.pending_restart_path, &txt);
        }
    }

    pub fn clear_pending_restart(&self) {
        let _ = fs::remove_file(&self.pending_restart_path);
    }

    pub fn load_bad_commits(&self) -> BTreeSet<String> {
        boot_sentinel::load_bad_commits(&self.bad_commits_path)
            .into_iter()
            .collect()
    }

    pub fn record_bad_commit(&self, commit: &str) {
        boot_sentinel::record_bad_commit(&self.bad_commits_path, commit);
    }

    pub fn clear_bad_commits(&self, commit: &str) -> Vec<String> {
        let existing: Vec<String> = self.load_bad_commits().into_iter().collect();
        let target = commit.trim().to_lowercase();
        if target.is_empty() {
            let _ = fs::remove_file(&self.bad_commits_path);
            return existing;
        }
        let mut removed = Vec::new();
        let mut remaining = Vec::new();
        for c in existing {
            let cl = c.to_lowercase();
            if cl == target || cl.starts_with(&target) {
                removed.push(c);
            } else {
                remaining.push(c);
            }
        }
        if remaining.is_empty() {
            let _ = fs::remove_file(&self.bad_commits_path);
        } else if let Ok(txt) = serde_json::to_string_pretty(&json!({ "commits": remaining })) {
            let _ = atomic_write_string_0600(&self.bad_commits_path, &txt);
        }
        removed
    }

    fn save_update_notice(
        &self,
        commit_short: &str,
        version: &str,
        summary: &str,
        changed_files: &[String],
    ) {
        let notice = json!({
            "update_id": commit_short,
            "version": version,
            "commit": commit_short,
            "summary": if summary.is_empty() { format!("Updated to commit {commit_short}") } else { summary.to_string() },
            "changed_files": changed_files,
            "applied_at": now_secs_i64(),
            "notified_devices": [],
        });
        if let Ok(txt) = serde_json::to_string_pretty(&notice) {
            let _ = atomic_write_string_0600(&self.notice_path, &txt);
        }
    }

    fn load_update_notice(&self) -> Option<Value> {
        let raw = fs::read_to_string(&self.notice_path).ok()?;
        let val: Value = serde_json::from_str(&raw).ok()?;
        if val.get("update_id").and_then(|v| v.as_str()).is_some() {
            Some(val)
        } else {
            None
        }
    }

    pub fn get_pending_update_notice(&self, device_id: &str, current_version: &str) -> Option<Value> {
        let dev_id = device_id.trim();
        if dev_id.is_empty() || self.load_pending_restart().is_some() {
            return None;
        }
        let notice = self.load_update_notice()?;
        let applied_at = notice.get("applied_at").and_then(|v| v.as_i64()).unwrap_or(0);
        if applied_at > 0 && (now_secs_f64() - applied_at as f64) > NOTICE_MAX_AGE_SECONDS {
            return None;
        }
        if let Some(arr) = notice.get("notified_devices").and_then(|v| v.as_array()) {
            if arr.iter().any(|x| x.as_str() == Some(dev_id)) {
                return None;
            }
        }
        let ver = notice
            .get("version")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(current_version);
        let uid = notice.get("update_id").and_then(|v| v.as_str()).unwrap_or("");
        Some(json!({
            "type": "server_updated",
            "update_id": uid,
            "version": ver,
            "commit": notice.get("commit").and_then(|v| v.as_str()).unwrap_or(uid),
            "summary": notice.get("summary").and_then(|v| v.as_str()).unwrap_or(""),
            "changed_files": notice.get("changed_files").cloned().unwrap_or_else(|| json!([])),
            "applied_at": applied_at,
        }))
    }

    pub fn mark_update_notice_delivered(&self, device_id: &str) {
        let dev_id = device_id.trim();
        if dev_id.is_empty() {
            return;
        }
        let Some(mut notice) = self.load_update_notice() else {
            return;
        };
        let mut notified: Vec<String> = notice
            .get("notified_devices")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        if !notified.iter().any(|d| d == dev_id) {
            notified.push(dev_id.to_string());
            notice["notified_devices"] = json!(notified);
            if let Ok(txt) = serde_json::to_string_pretty(&notice) {
                let _ = atomic_write_string_0600(&self.notice_path, &txt);
            }
        }
    }

    async fn detect_repo_root(&self) -> Option<PathBuf> {
        {
            let st = self.state.lock().unwrap();
            if let Some(root) = &st.repo_root {
                if root.join(".git").exists() {
                    return Some(root.clone());
                }
            }
        }
        let (rc, out, _) = run_cmd("git", &["rev-parse", "--show-toplevel"], &self.server_dir, 15.0).await;
        if rc == 0 && !out.is_empty() {
            let root = PathBuf::from(out);
            let (rc_h, head, _) = run_cmd("git", &["rev-parse", "HEAD"], &root, 10.0).await;
            let mut st = self.state.lock().unwrap();
            st.repo_root = Some(root.clone());
            if rc_h == 0 && !head.is_empty() {
                st.current_commit = head;
            }
            return Some(root);
        }
        self.state.lock().unwrap().repo_root = None;
        None
    }

    fn flush_audit(&self) {
        if let Some(al) = self.audit_log.lock().unwrap().as_ref() {
            al.flush();
        }
    }

    fn record_audit(
        &self,
        commit: &str,
        subject: &str,
        changed_files: &[String],
        version: &str,
        decision: &str,
    ) {
        if let Some(al) = self.audit_log.lock().unwrap().as_ref() {
            al.append(
                "SYSTEM",
                "server",
                "127.0.0.1",
                &format!("SYSTEM auto_update v{version}: {subject}"),
                decision,
                &format!("auto-updater ({commit})"),
                200,
                Some(json!({
                    "commit": commit,
                    "subject": subject,
                    "changed_files": changed_files,
                    "version": version,
                })),
            );
        }
    }

    fn backup_current_binary(&self) {
        let bin_name = if cfg!(windows) {
            "custroll-server.exe"
        } else {
            "custroll-server"
        };
        if let Ok(cur_exe) = std::env::current_exe() {
            if cur_exe.exists() {
                let backup = self.server_dir.join(format!("{bin_name}.prev"));
                let _ = fs::copy(&cur_exe, &backup);
            }
        }
    }

    async fn build_rust_release(&self) -> (bool, String) {
        if self.skip_build {
            return (true, String::new());
        }
        if let Ok(custom) = std::env::var("AUTO_UPDATE_BUILD_CMD") {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                let (shell, flag) = if cfg!(windows) {
                    ("cmd", "/C")
                } else {
                    ("sh", "-c")
                };
                let (rc, _, err) = run_cmd(shell, &[flag, trimmed], &self.server_dir, 600.0).await;
                return (rc == 0, err);
            }
        }
        if !self.server_dir.join("Cargo.toml").exists() {
            return (true, String::new());
        }
        self.backup_current_binary();
        let (rc, _, err) = run_cmd("cargo", &["build", "--release"], &self.server_dir, 600.0).await;
        if rc != 0 {
            return (
                false,
                if err.is_empty() {
                    "cargo build --release failed".to_string()
                } else {
                    err
                },
            );
        }
        (true, String::new())
    }

    fn spawn_detached_restarter(&self) -> Result<(), String> {
        let cur_exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let cwd = std::env::current_dir().unwrap_or_else(|_| self.server_dir.clone());
        let orig_args: Vec<String> = std::env::args().skip(1).collect();

        // Target binary to relaunch: prefer freshly compiled target/release binary if present
        let bin_name = if cfg!(windows) {
            "custroll-server.exe"
        } else {
            "custroll-server"
        };
        let release_bin = self.server_dir.join("target").join("release").join(bin_name);
        let launch_exe = if release_bin.exists() {
            release_bin
        } else {
            cur_exe.clone()
        };

        let mut helper_args = vec![
            "--internal-restarter".to_string(),
            std::process::id().to_string(),
            cwd.to_string_lossy().to_string(),
            self.boot_sentinel_path.to_string_lossy().to_string(),
            launch_exe.to_string_lossy().to_string(),
            "--".to_string(),
        ];
        helper_args.extend(orig_args);

        let mut cmd = Command::new(&cur_exe);
        cmd.args(&helper_args)
            .current_dir(&cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            cmd.creation_flags(CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                cmd.pre_exec(|| {
                    // Detach into a new session so it survives parent exit
                    if libc_setsid() == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }

        cmd.spawn().map_err(|e| e.to_string())?;
        Ok(())
    }

    fn schedule_process_restart(self: &Arc<Self>) {
        {
            let mut st = self.state.lock().unwrap();
            st.restart_pending = true;
            if st.restart_dispatched {
                return;
            }
            st.restart_dispatched = true;
        }
        self.flush_audit();

        let this = Arc::clone(self);
        tokio::spawn(async move {
            // Defer 150ms so any triggering HTTP response flushes cleanly before shutdown
            tokio::time::sleep(Duration::from_millis(150)).await;
            this.flush_audit();

            let under_systemd = std::env::var("INVOCATION_ID")
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false);
            let mode = std::env::var("AUTO_UPDATE_RESTART_MODE")
                .unwrap_or_else(|_| "auto".to_string())
                .trim()
                .to_lowercase();
            let should_spawn = mode == "exec" || (mode == "auto" && !under_systemd);

            if should_spawn {
                if let Err(e) = this.spawn_detached_restarter() {
                    tracing::error!("Failed to spawn detached restarter: {e}");
                    return;
                }
            }

            if let Some(trig) = this.shutdown_trigger.lock().unwrap().as_ref() {
                trig.notify_waiters();
            } else {
                std::process::exit(0);
            }
        });
    }

    async fn finish_drain_and_restart(
        self: &Arc<Self>,
        mut pending: Value,
        trigger_restart: bool,
        commits_applied: usize,
    ) -> Value {
        let old_commit = pending
            .get("old_commit")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let new_commit = pending
            .get("new_commit")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let commit_short = pending
            .get("commit_short")
            .and_then(|v| v.as_str())
            .unwrap_or(&new_commit[..new_commit.len().min(12)])
            .to_string();
        let subject = pending
            .get("summary")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let changed_files: Vec<String> = pending
            .get("changed_files")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let new_version = pending
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let hub_opt = self.hub.lock().unwrap().clone();
        let drained = if let Some(hub) = &hub_opt {
            hub.wait_for_drain(self.drain_timeout_seconds, 0.05).await
        } else {
            true
        };

        if !drained {
            pending["restart_triggered"] = json!(false);
            pending["last_drain_timeout_at"] = json!(now_secs_i64());
            self.save_pending_restart(&pending);
            let err_msg = format!(
                "Update {commit_short} pulled, but commands remained in flight after {}s; pending restart will retry on the next cycle.",
                self.drain_timeout_seconds
            );
            {
                let mut st = self.state.lock().unwrap();
                st.last_status = "updated_waiting_drain".to_string();
                st.last_error = err_msg;
            }
            return json!({
                "ok": true,
                "updated": true,
                "restarted": false,
                "pending_restart": true,
                "status": "updated_waiting_drain",
                "old_commit": &old_commit[..old_commit.len().min(12)],
                "new_commit": commit_short,
                "subject": subject,
                "changed_files": changed_files,
                "version": new_version,
            });
        }

        pending["restart_triggered"] = json!(true);
        pending["restarted_at"] = json!(now_secs_i64());
        self.save_pending_restart(&pending);
        self.state.lock().unwrap().last_status = "updated_restarting".to_string();

        let notified = if let Some(hub) = &hub_opt {
            hub.notify_all_restarting("server_update", &commit_short, self.reconnect_delay_ms)
                .await
        } else {
            0
        };

        self.flush_audit();
        if trigger_restart {
            tokio::time::sleep(Duration::from_millis(100)).await;
            self.schedule_process_restart();
        }

        json!({
            "ok": true,
            "updated": true,
            "restarted": trigger_restart,
            "pending_restart": true,
            "status": "updated_restarting",
            "old_commit": &old_commit[..old_commit.len().min(12)],
            "new_commit": commit_short,
            "subject": subject,
            "changed_files": changed_files,
            "version": new_version,
            "commits_applied": commits_applied,
            "clients_notified": notified,
        })
    }

    pub async fn verify_post_restart_health_with_probe<F, Fut>(
        self: &Arc<Self>,
        probe_fn: Option<F>,
        trigger_rollback_restart: bool,
    ) -> Value
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = HealthVerdict>,
    {
        let Some(pending) = self.load_pending_restart() else {
            return json!({"checked": false, "status": "no_pending_restart"});
        };
        if !pending
            .get("restart_triggered")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return json!({"checked": false, "status": "no_pending_restart"});
        }

        let old_commit = pending
            .get("old_commit")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let new_commit = pending
            .get("new_commit")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let commit_short = pending
            .get("commit_short")
            .and_then(|v| v.as_str())
            .unwrap_or(&new_commit[..new_commit.len().min(12)])
            .to_string();
        let version = pending
            .get("version")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| extract_app_version(&self.server_dir, &commit_short));
        let summary = pending
            .get("summary")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let changed_files: Vec<String> = pending
            .get("changed_files")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap_or_default();
        let deadline = Instant::now() + Duration::from_secs_f64(self.health_check_timeout_seconds);
        let mut verdict = HealthVerdict::Unreachable;
        let mut saw_unhealthy = false;

        while Instant::now() < deadline {
            verdict = if let Some(ref pf) = probe_fn {
                pf().await
            } else {
                let url = self.resolve_health_check_url();
                match http.get(&url).send().await {
                    Ok(resp) => {
                        if resp.status().as_u16() == 200 {
                            match resp.json::<Value>().await {
                                Ok(v) if v.get("status").and_then(|s| s.as_str()) == Some("ok") => {
                                    HealthVerdict::Healthy
                                }
                                _ => HealthVerdict::Unhealthy,
                            }
                        } else {
                            HealthVerdict::Unhealthy
                        }
                    }
                    Err(e) if e.is_connect() || e.is_timeout() => HealthVerdict::Unreachable,
                    Err(_) => HealthVerdict::Unhealthy,
                }
            };
            if verdict == HealthVerdict::Healthy {
                break;
            }
            if verdict == HealthVerdict::Unhealthy {
                saw_unhealthy = true;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        if verdict == HealthVerdict::Healthy {
            self.clear_pending_restart();
            boot_sentinel::clear_boot_sentinel(&self.server_dir);
            self.save_update_notice(&commit_short, &version, &summary, &changed_files);
            {
                let mut st = self.state.lock().unwrap();
                if !new_commit.is_empty() {
                    st.current_commit = new_commit.clone();
                }
                st.last_status = "updated_verified".to_string();
                st.last_update_summary = summary.clone();
                st.last_changed_files = changed_files.clone();
            }
            println!(
                "[CUSTROLL AUTO-UPDATE] Post-restart health check PASSED for {commit_short} (v{version})."
            );
            let hub_opt = self.hub.lock().unwrap().clone();
            if let Some(hub) = hub_opt {
                let _ = hub
                    .broadcast_update_notice(
                        |did| self.get_pending_update_notice(did, &version),
                        |did| self.mark_update_notice_delivered(did),
                    )
                    .await;
            }
            return json!({
                "checked": true,
                "healthy": true,
                "status": "updated_verified",
                "commit": commit_short,
            });
        }

        if !saw_unhealthy && verdict == HealthVerdict::Unreachable {
            let warn_msg = format!(
                "Post-restart health probe could not reach {} (nothing listening on probed port). Skipping rollback; check bound port or AUTO_UPDATE_HEALTH_URL.",
                self.resolve_health_check_url()
            );
            {
                let mut st = self.state.lock().unwrap();
                st.last_status = "health_probe_unreachable".to_string();
                st.last_error = warn_msg.clone();
            }
            println!("[CUSTROLL AUTO-UPDATE WARNING] {warn_msg}");
            return json!({
                "checked": true,
                "healthy": false,
                "rolled_back": false,
                "status": "health_probe_unreachable",
                "warning": warn_msg,
                "commit": commit_short,
            });
        }

        // Unhealthy -> rollback
        let repo = self.detect_repo_root().await;
        let (rolled_back, rb_err) = if let (Some(root), false) = (repo, old_commit.is_empty()) {
            let (rc, _, err) = run_cmd("git", &["reset", "--hard", &old_commit], &root, 30.0).await;
            if rc == 0 {
                boot_sentinel::restore_backup_binary(&self.server_dir);
                (true, String::new())
            } else {
                (false, err)
            }
        } else {
            (false, "missing repo or old_commit".to_string())
        };

        if !rolled_back {
            let err_msg = format!(
                "Post-restart health check failed for {commit_short}, and rollback to {} FAILED ({}). Keeping pending_restart.json for retry.",
                &old_commit[..old_commit.len().min(12)],
                if rb_err.is_empty() { "git reset failed" } else { &rb_err }
            );
            {
                let mut st = self.state.lock().unwrap();
                st.last_status = "rollback_failed".to_string();
                st.last_error = err_msg.clone();
            }
            println!("[CUSTROLL AUTO-UPDATE] {err_msg}");
            return json!({
                "checked": true,
                "healthy": false,
                "rolled_back": false,
                "status": "rollback_failed",
                "failed_commit": commit_short,
                "error": err_msg,
            });
        }

        // Rollback succeeded -> clear markers & record bad commit
        self.clear_pending_restart();
        boot_sentinel::clear_boot_sentinel(&self.server_dir);
        if !new_commit.is_empty() {
            self.record_bad_commit(&new_commit);
        }
        let msg = format!(
            "Post-restart health check failed for {commit_short}; rolled back to {}.",
            &old_commit[..old_commit.len().min(12)]
        );
        {
            let mut st = self.state.lock().unwrap();
            st.last_status = "rolled_back_unhealthy".to_string();
            st.last_error = msg.clone();
        }
        println!("[CUSTROLL AUTO-UPDATE] {msg}");
        self.record_audit(
            if old_commit.is_empty() {
                &commit_short
            } else {
                &old_commit[..old_commit.len().min(12)]
            },
            &format!("Rollback from unhealthy commit {commit_short}: {summary}"),
            &changed_files,
            &version,
            "server_update_rolled_back",
        );
        self.flush_audit();

        if trigger_rollback_restart {
            tokio::time::sleep(Duration::from_millis(100)).await;
            self.schedule_process_restart();
        }

        json!({
            "checked": true,
            "healthy": false,
            "rolled_back": true,
            "status": "rolled_back_unhealthy",
            "failed_commit": commit_short,
            "restored_commit": &old_commit[..old_commit.len().min(12)],
        })
    }

    pub async fn verify_post_restart_health(self: &Arc<Self>) -> Value {
        let none_probe: Option<fn() -> std::future::Ready<HealthVerdict>> = None;
        self.verify_post_restart_health_with_probe(none_probe, true)
            .await
    }

    pub async fn check_and_update(self: &Arc<Self>, trigger_restart: bool) -> Value {
        let _guard = self.op_lock.lock().await;
        {
            let mut st = self.state.lock().unwrap();
            st.last_check_at = Some(now_secs_f64());
            st.last_error.clear();
        }

        let Some(repo) = self.detect_repo_root().await else {
            self.state.lock().unwrap().last_status = "not_a_git_repo".to_string();
            return json!({"ok": true, "updated": false, "status": "not_a_git_repo"});
        };

        if let Some(existing_pending) = self.load_pending_restart() {
            if !existing_pending
                .get("restart_triggered")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                return self
                    .finish_drain_and_restart(existing_pending, trigger_restart, 0)
                    .await;
            }
        }

        let (rc_head, old_commit, err) = run_cmd("git", &["rev-parse", "HEAD"], &repo, 15.0).await;
        if rc_head != 0 || old_commit.is_empty() {
            let mut st = self.state.lock().unwrap();
            st.last_status = "git_error".to_string();
            st.last_error = if err.is_empty() {
                "Failed to read HEAD commit".to_string()
            } else {
                err
            };
            return json!({"ok": false, "updated": false, "status": "git_error", "error": st.last_error});
        }
        self.state.lock().unwrap().current_commit = old_commit.clone();

        let (rc_d1, _, _) = run_cmd("git", &["diff", "--quiet"], &repo, 15.0).await;
        let (rc_d2, _, _) = run_cmd("git", &["diff", "--cached", "--quiet"], &repo, 15.0).await;
        if rc_d1 != 0 || rc_d2 != 0 {
            let (_, dirty_out, _) =
                run_cmd("git", &["status", "--porcelain", "--untracked-files=no"], &repo, 15.0)
                    .await;
            let dirty_files: Vec<String> = dirty_out
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            let detail = if dirty_files.is_empty() {
                "tracked files modified".to_string()
            } else {
                dirty_files.iter().take(8).cloned().collect::<Vec<_>>().join(", ")
            };
            let msg = format!(
                "Refusing to auto-update on a dirty working tree ({detail}). Commit, stash, or revert local changes first."
            );
            {
                let mut st = self.state.lock().unwrap();
                st.last_status = "skipped_dirty_tree".to_string();
                st.last_error = msg.clone();
            }
            println!("[CUSTROLL AUTO-UPDATE] {msg}");
            return json!({
                "ok": false,
                "updated": false,
                "status": "skipped_dirty_tree",
                "error": msg,
                "dirty_files": dirty_files,
            });
        }

        let (rc_fetch, _, fetch_err) =
            run_cmd("git", &["fetch", &self.remote, &self.branch, "--quiet"], &repo, 60.0).await;
        if rc_fetch != 0 {
            let err_s = if fetch_err.is_empty() {
                "git fetch failed".to_string()
            } else {
                fetch_err
            };
            let mut st = self.state.lock().unwrap();
            st.last_status = "fetch_failed".to_string();
            st.last_error = err_s.clone();
            return json!({"ok": false, "updated": false, "status": "fetch_failed", "error": err_s});
        }

        let remote_ref = format!("{}/{}", self.remote, self.branch);
        let range = format!("HEAD..{remote_ref}");
        let (rc_cnt, cnt_out, cnt_err) =
            run_cmd("git", &["rev-list", "--count", &range], &repo, 15.0).await;
        if rc_cnt != 0 {
            let err_s = if cnt_err.is_empty() {
                format!("Could not compare {range}")
            } else {
                cnt_err
            };
            let mut st = self.state.lock().unwrap();
            st.last_status = "rev_list_failed".to_string();
            st.last_error = err_s.clone();
            return json!({"ok": false, "updated": false, "status": "rev_list_failed", "error": err_s});
        }

        let behind_count: usize = cnt_out.parse().unwrap_or(0);
        if behind_count == 0 {
            self.state.lock().unwrap().last_status = "up_to_date".to_string();
            return json!({
                "ok": true,
                "updated": false,
                "status": "up_to_date",
                "commit": &old_commit[..old_commit.len().min(12)],
            });
        }

        let (_, remote_head, _) = run_cmd("git", &["rev-parse", &remote_ref], &repo, 15.0).await;
        if !remote_head.is_empty() && self.load_bad_commits().contains(&remote_head) {
            let msg = format!(
                "Skipping remote commit {} which previously failed health/boot checks. Clear via DELETE /api/server/update/bad-commits or remove server/bad_commits.json.",
                &remote_head[..remote_head.len().min(12)]
            );
            {
                let mut st = self.state.lock().unwrap();
                st.last_status = "skipped_known_bad_commit".to_string();
                st.last_error = msg.clone();
            }
            return json!({
                "ok": true,
                "updated": false,
                "status": "skipped_known_bad_commit",
                "commit": &remote_head[..remote_head.len().min(12)],
                "error": msg,
            });
        }

        self.state.lock().unwrap().updating = true;
        let result = async {
            let (rc_pull, _, pull_err) = run_cmd(
                "git",
                &["pull", "--ff-only", &self.remote, &self.branch],
                &repo,
                90.0,
            )
            .await;
            if rc_pull != 0 {
                let err_s = if pull_err.is_empty() {
                    "git pull --ff-only failed".to_string()
                } else {
                    pull_err
                };
                let mut st = self.state.lock().unwrap();
                st.last_status = "pull_failed".to_string();
                st.last_error = err_s.clone();
                return json!({"ok": false, "updated": false, "status": "pull_failed", "error": err_s});
            }

            let (build_ok, build_err) = self.build_rust_release().await;
            if !build_ok {
                let _ = run_cmd("git", &["reset", "--hard", &old_commit], &repo, 30.0).await;
                let mut st = self.state.lock().unwrap();
                st.last_status = "rollback_build_failed".to_string();
                st.last_error = build_err.clone();
                return json!({"ok": false, "updated": false, "status": "rollback_build_failed", "error": build_err});
            }

            let (_, new_commit, _) = run_cmd("git", &["rev-parse", "HEAD"], &repo, 15.0).await;
            let (_, subject_out, _) =
                run_cmd("git", &["log", "-1", "--pretty=%s", "HEAD"], &repo, 15.0).await;
            let diff_range = format!("{old_commit}..{new_commit}");
            let (_, files_out, _) =
                run_cmd("git", &["diff", "--name-only", &diff_range], &repo, 15.0).await;

            let changed_files: Vec<String> = files_out
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            let final_commit = if new_commit.is_empty() {
                old_commit.clone()
            } else {
                new_commit
            };
            let commit_short = final_commit[..final_commit.len().min(12)].to_string();
            let subject = if subject_out.is_empty() {
                format!("Updated to {commit_short}")
            } else {
                subject_out
            };
            let new_version = extract_app_version(&self.server_dir, &commit_short);

            {
                let mut st = self.state.lock().unwrap();
                st.current_commit = final_commit.clone();
                st.last_update_at = Some(now_secs_f64());
                st.last_update_summary = subject.clone();
                st.last_changed_files = changed_files.clone();
            }

            println!(
                "[CUSTROLL AUTO-UPDATE] Pulled {commit_short} (v{new_version}): {subject} | files: {}",
                if changed_files.is_empty() {
                    "(none)".to_string()
                } else {
                    changed_files.join(", ")
                }
            );
            self.record_audit(&commit_short, &subject, &changed_files, &new_version, "server_updated");

            let pending = json!({
                "old_commit": old_commit,
                "new_commit": final_commit,
                "commit_short": commit_short,
                "version": new_version,
                "summary": subject,
                "changed_files": changed_files,
                "pulled_at": now_secs_i64(),
                "restart_triggered": false,
            });
            self.save_pending_restart(&pending);
            self.finish_drain_and_restart(pending, trigger_restart, behind_count)
                .await
        }
        .await;
        self.state.lock().unwrap().updating = false;
        result
    }

    pub fn start(self: &Arc<Self>) {
        if self.load_pending_restart().is_some() {
            let mut hguard = self.health_task.lock().unwrap();
            if hguard.as_ref().map(|h| h.is_finished()).unwrap_or(true) {
                let this = Arc::clone(self);
                *hguard = Some(tokio::spawn(async move {
                    let _ = this.verify_post_restart_health().await;
                }));
            }
        }
        if !self.enabled {
            self.state.lock().unwrap().last_status = "disabled".to_string();
            return;
        }
        let mut lguard = self.loop_task.lock().unwrap();
        if lguard.as_ref().map(|h| !h.is_finished()).unwrap_or(false) {
            return;
        }
        self.stopped.store(false, Ordering::SeqCst);
        let this = Arc::clone(self);
        *lguard = Some(tokio::spawn(async move {
            let _ = this.detect_repo_root().await;
            let initial_delay = this.interval_seconds.min(15);
            tokio::select! {
                _ = this.stop_notify.notified() => return,
                _ = tokio::time::sleep(Duration::from_secs(initial_delay)) => {}
            }
            while !this.stopped.load(Ordering::SeqCst) {
                let _ = this.check_and_update(true).await;
                if this.state.lock().unwrap().restart_pending {
                    return;
                }
                tokio::select! {
                    _ = this.stop_notify.notified() => return,
                    _ = tokio::time::sleep(Duration::from_secs(this.interval_seconds)) => {}
                }
            }
        }));
    }

    pub async fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.stop_notify.notify_waiters();
        if let Some(h) = self.loop_task.lock().unwrap().take() {
            h.abort();
        }
        if let Some(h) = self.health_task.lock().unwrap().take() {
            h.abort();
        }
        self.flush_audit();
    }
}

#[cfg(unix)]
fn libc_setsid() -> i32 {
    extern "C" {
        fn setsid() -> i32;
    }
    unsafe { setsid() }
}

/// Detached restarter entry point invoked as:
/// `custroll-server --internal-restarter <old_pid> <cwd> <sentinel_path> <launch_exe> -- [args...]`
pub fn run_internal_restarter(args: &[String]) -> ! {
    if args.len() < 7 {
        std::process::exit(1);
    }
    let old_pid: u32 = args[2].parse().unwrap_or(0);
    let cwd = PathBuf::from(&args[3]);
    let sentinel_path = PathBuf::from(&args[4]);
    let launch_exe = PathBuf::from(&args[5]);
    let launch_args: Vec<String> = args.iter().skip(7).cloned().collect();

    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline && pid_alive(old_pid) {
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_millis(250));

    let spawn_once = || {
        let mut cmd = Command::new(&launch_exe);
        cmd.args(&launch_args)
            .current_dir(&cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0000_0200 | 0x0000_0008);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            unsafe {
                cmd.pre_exec(|| {
                    if libc_setsid() == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }
        cmd.spawn()
    };

    if let Ok(mut child) = spawn_once() {
        let watch_end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < watch_end {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if !status.success() && sentinel_path.exists() {
                        std::thread::sleep(Duration::from_millis(250));
                        let _ = spawn_once();
                    }
                    break;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(200)),
                Err(_) => break,
            }
        }
    }
    std::process::exit(0);
}

#[cfg(unix)]
fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    unsafe { kill(pid as i32, 0) == 0 }
}

#[cfg(windows)]
fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut std::ffi::c_void;
        fn WaitForSingleObject(handle: *mut std::ffi::c_void, ms: u32) -> u32;
        fn CloseHandle(handle: *mut std::ffi::c_void) -> i32;
    }
    unsafe {
        let h = OpenProcess(0x0010_0000, 0, pid); // SYNCHRONIZE
        if h.is_null() {
            return false;
        }
        let res = WaitForSingleObject(h, 50);
        CloseHandle(h);
        res != 0 // WAIT_OBJECT_0 (0) means exited
    }
}
