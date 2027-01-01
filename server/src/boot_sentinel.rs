//! Crash-on-boot rollback protection for Custroll server.
//! Runs at startup before server initialization: if `boot_sentinel.json` still
//! exists from a prior auto-update boot that crashed before serving a healthy
//! `/health` response, automatically runs `git reset --hard <previous_commit>`
//! ONLY IF the tracked working tree is clean (never destroys uncommitted work).

use crate::auth::{atomic_write_string_0600, now_secs_i64};
use crate::safe_prefix;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootSentinelResult {
    pub rolled_back: bool,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub restored_commit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn read_json_obj(path: &Path) -> Option<Value> {
    let raw = fs::read_to_string(path).ok()?;
    let v: Value = serde_json::from_str(&raw).ok()?;
    if v.is_object() {
        Some(v)
    } else {
        None
    }
}

fn git_output(cwd: &Path, args: &[&str]) -> (i32, String, String) {
    match Command::new("git").args(args).current_dir(cwd).output() {
        Ok(out) => (
            out.status.code().unwrap_or(1),
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ),
        Err(e) => (1, String::new(), e.to_string()),
    }
}

/// Return any modified or staged tracked files (empty if tracked tree is clean).
/// Untracked runtime files (.env, codes.json, audit.jsonl, etc.) are excluded.
pub fn dirty_tracked_files_sync(repo_root: &Path) -> Vec<String> {
    let (rc, out, _) = git_output(
        repo_root,
        &["status", "--porcelain", "--untracked-files=no"],
    );
    if rc != 0 {
        // Conservatively treat git status failure as non-clean so we never wipe work blindly
        return vec!["(git status failed)".to_string()];
    }
    out.lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

pub fn load_bad_commits(bad_path: &Path) -> Vec<String> {
    let Some(data) = read_json_obj(bad_path) else {
        return Vec::new();
    };
    data.get("commits")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub fn record_bad_commit(bad_path: &Path, commit: &str) {
    let clean = commit.trim();
    if clean.is_empty() {
        return;
    }
    let mut commits = load_bad_commits(bad_path);
    if !commits.iter().any(|c| c == clean) {
        commits.push(clean.to_string());
    }
    if commits.len() > 20 {
        let start = commits.len() - 20;
        commits = commits[start..].to_vec();
    }
    if let Ok(txt) = serde_json::to_string_pretty(&json!({ "commits": commits })) {
        let _ = atomic_write_string_0600(bad_path, &txt);
    }
}

pub fn check_and_mark_boot(server_dir: &Path) -> BootSentinelResult {
    let sentinel_path = server_dir.join("boot_sentinel.json");
    let pending_path = server_dir.join("pending_restart.json");
    let bad_path = server_dir.join("bad_commits.json");

    let (rc_top, top_out, _) = git_output(server_dir, &["rev-parse", "--show-toplevel"]);
    let repo_root: Option<PathBuf> = if rc_top == 0 && !top_out.is_empty() {
        Some(PathBuf::from(top_out))
    } else {
        None
    };

    let mut head_commit = match &repo_root {
        Some(root) => {
            let (rc, out, _) = git_output(root, &["rev-parse", "HEAD"]);
            if rc == 0 {
                out
            } else {
                String::new()
            }
        }
        None => String::new(),
    };

    let existing_sentinel = read_json_obj(&sentinel_path);
    let pending = read_json_obj(&pending_path);

    let mut result = BootSentinelResult {
        rolled_back: false,
        status: "booting".to_string(),
        commit: Some(head_commit.clone()),
        failed_commit: None,
        restored_commit: None,
        error: None,
    };

    if let (Some(sent), Some(root)) = (&existing_sentinel, &repo_root) {
        let sent_commit = sent
            .get("commit")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let mut prev_commit = sent
            .get("previous_commit")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if prev_commit.is_empty() {
            if let Some(p) = &pending {
                if p.get("restart_triggered")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    prev_commit = p
                        .get("old_commit")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_string();
                }
            }
        }
        let bad_set: HashSet<String> = load_bad_commits(&bad_path).into_iter().collect();

        if !sent_commit.is_empty()
            && !prev_commit.is_empty()
            && prev_commit != sent_commit
            && (head_commit.is_empty() || head_commit == sent_commit)
            && !bad_set.contains(&sent_commit)
        {
            // NEVER destroy uncommitted local edits to tracked files!
            let dirty = dirty_tracked_files_sync(root);
            if !dirty.is_empty() {
                let detail = dirty.iter().take(8).cloned().collect::<Vec<_>>().join(", ");
                let err_msg = format!(
                    "Refusing automatic boot-crash rollback ({} -> {}) because tracked files have uncommitted changes ({detail}). Commit, stash, or revert your changes first.",
                    safe_prefix(&sent_commit, 12),
                    safe_prefix(&prev_commit, 12),
                );
                println!("[CUSTROLL BOOT-SENTINEL] {err_msg}");
                return BootSentinelResult {
                    rolled_back: false,
                    status: "rollback_skipped_dirty_tree".to_string(),
                    commit: Some(head_commit),
                    failed_commit: Some(sent_commit),
                    restored_commit: None,
                    error: Some(err_msg),
                };
            }

            let (rc_rb, _, rb_err) = git_output(root, &["reset", "--hard", &prev_commit]);
            if rc_rb == 0 {
                restore_backup_binary(server_dir);
                record_bad_commit(&bad_path, &sent_commit);
                let _ = fs::remove_file(&pending_path);
                let _ = fs::remove_file(&sentinel_path);
                head_commit = prev_commit.clone();
                result = BootSentinelResult {
                    rolled_back: true,
                    status: "rolled_back_boot_crash".to_string(),
                    commit: Some(head_commit.clone()),
                    failed_commit: Some(sent_commit.clone()),
                    restored_commit: Some(prev_commit.clone()),
                    error: None,
                };
                println!(
                    "[CUSTROLL BOOT-SENTINEL] Previous boot crashed before healthy /health response; automatically rolled back {} -> {}.",
                    safe_prefix(&sent_commit, 12),
                    safe_prefix(&prev_commit, 12)
                );
            } else {
                println!(
                    "[CUSTROLL BOOT-SENTINEL] Failed to roll back {} -> {}: {}",
                    safe_prefix(&sent_commit, 12),
                    safe_prefix(&prev_commit, 12),
                    rb_err
                );
                return BootSentinelResult {
                    rolled_back: false,
                    status: "rollback_failed".to_string(),
                    commit: Some(head_commit),
                    failed_commit: Some(sent_commit),
                    restored_commit: None,
                    error: Some(rb_err),
                };
            }
        }
    }

    let mut previous_for_marker = String::new();
    if let Some(p) = &pending {
        if p.get("restart_triggered")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            let cand_old = p
                .get("old_commit")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let cand_new = p
                .get("new_commit")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if !cand_old.is_empty()
                && cand_old != head_commit
                && (cand_new.is_empty() || cand_new == head_commit)
            {
                previous_for_marker = cand_old.to_string();
            }
        }
    }

    let marker = json!({
        "commit": head_commit,
        "previous_commit": previous_for_marker,
        "pid": std::process::id(),
        "started_at": now_secs_i64(),
    });
    if let Ok(txt) = serde_json::to_string_pretty(&marker) {
        let _ = atomic_write_string_0600(&sentinel_path, &txt);
    }
    result
}

pub fn restore_backup_binary(server_dir: &Path) -> bool {
    let bin_name = if cfg!(windows) {
        "custroll-server.exe"
    } else {
        "custroll-server"
    };
    let backup = server_dir.join(format!("{bin_name}.prev"));
    let release_bin = server_dir.join("target").join("release").join(bin_name);
    if backup.exists() {
        if let Some(parent) = release_bin.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::copy(&backup, &release_bin).is_ok() {
            return true;
        }
    }
    false
}

pub fn clear_boot_sentinel(server_dir: &Path) -> bool {
    let sentinel_path = server_dir.join("boot_sentinel.json");
    if !sentinel_path.exists() {
        return false;
    }
    fs::remove_file(&sentinel_path).is_ok()
}

pub fn write_stop_marker(server_dir: &Path) {
    let p = server_dir.join("stop_requested.marker");
    let _ = atomic_write_string_0600(&p, &format!("{}\n", now_secs_i64()));
}

pub fn clear_stop_marker(server_dir: &Path) {
    let _ = fs::remove_file(server_dir.join("stop_requested.marker"));
}
