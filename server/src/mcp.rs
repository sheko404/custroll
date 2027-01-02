//! Streamable HTTP MCP (Model Context Protocol) Server for Custroll.
//! Exposed at `/mcp` and `/mcp/`, stateless-compatible and session-aware,
//! strictly isolated per authenticated 8-character owner_code.

use crate::app_settings;
use crate::call_scheduler::{parse_schedule_delay, ScheduleCallArgs};
use crate::file_cache::{max_file_size_bytes, max_file_size_label};
use crate::two_factor::{attach_grant_if_timed, TimedGrant};
use crate::{AppState, APP_VERSION};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

pub const MCP_INSTRUCTIONS: &str = "Controls a connected Android 11+ device via its merged multi-window Accessibility Tree (including system dialogs, permission prompts, package installer, and notification shade), with deterministic wait conditions, clipboard/paste text fallback, batch ops, finger gestures, and WebP/scaled screenshot fallback. Always prefer get_screen_summary / get_accessibility_tree and wait_for over fixed sleeps and screenshots.";

pub fn clean_bidi(s: &str) -> String {
    s.chars()
        .filter(|&c| {
            !matches!(
                c as u32,
                0x200B..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069 | 0xFEFF
            )
        })
        .collect()
}

pub fn format_tree_text(result: &Value, timed_grant: Option<&TimedGrant>) -> String {
    if !result.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        if let Some(err) = result.get("error") {
            if let Some(eo) = err.as_object() {
                let code = eo.get("code").and_then(|v| v.as_str()).unwrap_or("error");
                let msg = eo.get("message").and_then(|v| v.as_str()).unwrap_or("");
                return format!("ERROR [{code}]: {msg}");
            }
            if let Some(s) = err.as_str() {
                return format!("ERROR: {s}");
            }
            return format!("ERROR: {err}");
        }
        return "ERROR: Unknown error".to_string();
    }

    let empty_obj = json!({});
    let data = result.get("data").unwrap_or(&empty_obj);
    let pkg = data
        .get("foreground_package")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| data.get("package").and_then(|v| v.as_str()))
        .unwrap_or("unknown");
    let w = data.get("screen_width").and_then(|v| v.as_i64()).unwrap_or(0);
    let h = data.get("screen_height").and_then(|v| v.as_i64()).unwrap_or(0);
    let rot = data.get("rotation").and_then(|v| v.as_i64()).unwrap_or(0);
    let sh = data.get("screen_hash").and_then(|v| v.as_str()).unwrap_or("");
    let sv = data.get("screen_version").and_then(|v| v.as_i64()).unwrap_or(0);
    let gen = data.get("tree_generation").and_then(|v| v.as_i64()).unwrap_or(0);
    let ime_up = data.get("ime_up").and_then(|v| v.as_bool()).unwrap_or(false);
    let nodes = data.get("nodes").and_then(|v| v.as_array());
    let windows = data.get("windows").and_then(|v| v.as_array());
    let win_len = windows.map(|a| a.len()).unwrap_or(0);
    let node_len = nodes.map(|a| a.len()).unwrap_or(0);

    let mut lines: Vec<String> = Vec::new();

    // Check timed 2FA grant on result or request context
    if let Some(tfa) = result.get("two_factor_access").and_then(|v| v.as_object()) {
        if tfa.get("mode").and_then(|v| v.as_str()) == Some("timed") {
            let rem = tfa.get("remaining_human").and_then(|v| v.as_str()).unwrap_or("");
            lines.push(format!("[2FA Session: {rem} left before disconnect]"));
        }
    } else if let Some(g) = timed_grant {
        if g.mode == "timed" {
            lines.push(format!(
                "[2FA Session: {} left before disconnect]",
                g.remaining_human
            ));
        }
    }

    let py_bool = |b: bool| if b { "True" } else { "False" };
    lines.push(format!(
        "Foreground: {pkg} | Screen: {w}x{h} rot={rot} | Hash: {sh} (v{sv}, gen={gen}) | IME: {} | Windows: {win_len} | Nodes: {node_len}",
        py_bool(ime_up)
    ));

    if let Some(kg) = data.get("keyguard_locked") {
        let kg_s = kg
            .as_bool()
            .map(py_bool)
            .map(|s| s.to_string())
            .unwrap_or_else(|| kg.to_string());
        let inter_s = match data.get("screen_interactive") {
            Some(Value::Bool(b)) => py_bool(*b).to_string(),
            Some(Value::Null) | None => "None".to_string(),
            Some(other) => other.to_string(),
        };
        lines.push(format!("KeyguardLocked: {kg_s} | Interactive: {inter_s}"));
    }

    if let Some(wins) = windows {
        if !wins.is_empty() {
            let parts: Vec<String> = wins
                .iter()
                .map(|win| {
                    let wid = win.get("window_id").map(|v| v.to_string()).unwrap_or_else(|| "None".to_string());
                    let wp = win.get("package").and_then(|v| v.as_str()).unwrap_or("None");
                    let wt = win.get("type").and_then(|v| v.as_str()).unwrap_or("None");
                    let wl = win.get("layer").map(|v| v.to_string()).unwrap_or_else(|| "None".to_string());
                    format!("win={wid}:{wp}({wt},L{wl})")
                })
                .collect();
            lines.push(format!("WindowStack: {}", parts.join(", ")));
        }
    }

    if let Some(focused) = data.get("focused_node").and_then(|v| v.as_object()) {
        let fid = focused.get("id").map(|v| v.to_string()).unwrap_or_else(|| "None".to_string());
        let fkey = focused.get("key").and_then(|v| v.as_str()).unwrap_or("");
        let fwin = focused.get("window_id").map(|v| v.to_string()).unwrap_or_else(|| "None".to_string());
        let frole = focused.get("role").and_then(|v| v.as_str()).unwrap_or("None");
        let ftext = clean_bidi(focused.get("text").and_then(|v| v.as_str()).unwrap_or(""));
        let fhint = clean_bidi(focused.get("hint").and_then(|v| v.as_str()).unwrap_or(""));
        let fedit = match focused.get("editable") {
            Some(Value::Bool(b)) => py_bool(*b).to_string(),
            _ => "None".to_string(),
        };
        lines.push(format!(
            "Focused: [{fid}] key={fkey} win={fwin} {frole} text=\"{ftext}\" hint=\"{fhint}\" editable={fedit}"
        ));
    }

    if let Some(arr) = nodes {
        for n in arr {
            let nid = n.get("id").map(|v| v.to_string()).unwrap_or_else(|| "None".to_string());
            let wid = n.get("window_id").filter(|v| !v.is_null()).map(|v| v.to_string());
            let nkey = n.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let role = n.get("role").and_then(|v| v.as_str()).unwrap_or("View");
            let raw_src = n
                .get("text")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| n.get("desc").and_then(|v| v.as_str()).filter(|s| !s.is_empty()))
                .or_else(|| n.get("hint").and_then(|v| v.as_str()).filter(|s| !s.is_empty()))
                .unwrap_or("");
            let raw_label = clean_bidi(raw_src);
            let label = raw_label.replace("\r\n", "\\n").replace('\n', "\\n");
            let raw_char_len = raw_label.chars().count();
            let text_len = n
                .get("text_length")
                .and_then(|v| v.as_u64())
                .map(|v| v as usize)
                .unwrap_or(raw_char_len);
            let len_note = if text_len > raw_char_len {
                format!(" [len={text_len}]")
            } else {
                String::new()
            };
            let cx = n.get("cx").and_then(|v| v.as_i64()).unwrap_or(0);
            let cy = n.get("cy").and_then(|v| v.as_i64()).unwrap_or(0);
            let b_str = if let Some(b) = n.get("bounds").and_then(|v| v.as_array()) {
                if b.len() == 4 {
                    format!(" [{},{},{},{}]", b[0], b[1], b[2], b[3])
                } else {
                    String::new()
                }
            } else {
                String::new()
            };

            let mut flags = Vec::new();
            if n.get("clickable").and_then(|v| v.as_bool()).unwrap_or(false) {
                flags.push("clickable".to_string());
            }
            if n.get("editable").and_then(|v| v.as_bool()).unwrap_or(false) {
                flags.push("editable".to_string());
            }
            if n.get("scrollable").and_then(|v| v.as_bool()).unwrap_or(false) {
                let mut sf = "scrollable".to_string();
                if n.get("more_below").and_then(|v| v.as_bool()).unwrap_or(false) {
                    sf.push_str(":more_below");
                }
                if n.get("more_above").and_then(|v| v.as_bool()).unwrap_or(false) {
                    sf.push_str(":more_above");
                }
                flags.push(sf);
            }
            if n.get("checked").and_then(|v| v.as_bool()).unwrap_or(false) {
                flags.push("checked".to_string());
            }
            if n.get("focused").and_then(|v| v.as_bool()).unwrap_or(false) {
                flags.push("focused".to_string());
            }
            let flag_str = if flags.is_empty() {
                String::new()
            } else {
                format!(" ({})", flags.join(", "))
            };
            let label_str = if label.is_empty() {
                String::new()
            } else {
                format!(" \"{label}\"{len_note}")
            };
            let win_tag = match wid {
                Some(w) => format!(" w={w}"),
                None => String::new(),
            };
            let key_tag = if nkey.is_empty() {
                String::new()
            } else {
                format!(" key={nkey}")
            };
            lines.push(format!(
                "[{nid}]{win_tag}{key_tag} {role}{label_str} @({cx},{cy}){b_str}{flag_str}"
            ));
        }
    }

    lines.join("\n")
}

fn tool_def(name: &str, desc: &str, props: Value, required: &[&str]) -> Value {
    json!({
        "name": name,
        "description": desc,
        "inputSchema": {
            "type": "object",
            "properties": props,
            "required": required,
        }
    })
}

pub fn list_tools_payload() -> Value {
    json!({
        "tools": [
            tool_def("list_devices", "List all Android devices currently connected under your 8-character pairing code.", json!({}), &[]),
            tool_def("get_about", "Return Custroll version, device model, Android SDK level, geometry, coordinate system, and capabilities.", json!({"device_id": {"type": "string"}}), &[]),
            tool_def("get_state", "Return foreground package, window stack, keyguard state, rotation, screen_hash, and screen_version.", json!({"device_id": {"type": "string"}}), &[]),
            tool_def("list_packages", "List installed Android packages (optionally filtered by substring q on package name or app label).", json!({"q": {"type": "string"}, "device_id": {"type": "string"}}), &[]),
            tool_def("get_screen_summary", "Text-first screen summary covering ALL windows with indexed visible nodes, stable keys, bounds, and scroll extent.", json!({"device_id": {"type": "string"}, "raw_json": {"type": "boolean"}, "full": {"type": "boolean"}, "filter": {"type": "string"}, "exclude_packages": {"type": "string"}}), &[]),
            tool_def("find_elements", "Find UI elements matching text (bidi-stripped, ranked app-first) with optional filter or package scoping.", json!({"text": {"type": "string"}, "exact": {"type": "boolean"}, "filter": {"type": "string"}, "package": {"type": "string"}, "device_id": {"type": "string"}}), &["text"]),
            tool_def("open_file", "Open a file in Downloads via Android ACTION_VIEW.", json!({"path": {"type": "string"}, "mime_type": {"type": "string"}, "device_id": {"type": "string"}}), &["path"]),
            tool_def("scroll_until", "Scroll up/down until an element matching text or key appears.", json!({"text": {"type": "string"}, "key": {"type": "string"}, "direction": {"type": "string"}, "max_scrolls": {"type": "integer"}, "device_id": {"type": "string"}}), &[]),
            tool_def("clear_clipboard", "Clear the device clipboard.", json!({"device_id": {"type": "string"}}), &[]),
            tool_def("get_accessibility_tree", "Fetch the merged, multi-window Accessibility Tree across all interactive windows.", json!({"device_id": {"type": "string"}, "raw_json": {"type": "boolean"}, "full": {"type": "boolean"}, "filter": {"type": "string"}}), &[]),
            tool_def("wait_for", "Deterministically wait for idle, text, text_gone, screen_change, package, notification, or toast.", json!({"until": {"type": "string"}, "value": {"type": "string"}, "since": {"type": "string"}, "package": {"type": "string"}, "since_ms": {"type": "integer"}, "timeout_ms": {"type": "integer"}, "idle_ms": {"type": "integer"}, "device_id": {"type": "string"}}), &[]),
            tool_def("take_screenshot", "Capture a native screenshot with optional labeled raw-pixel coordinate grid.", json!({"device_id": {"type": "string"}, "quality": {"type": "integer"}, "max_width": {"type": "integer"}, "scale": {"type": "number"}, "region": {"type": "string"}, "format": {"type": "string"}, "grid": {"type": "boolean"}}), &[]),
            tool_def("click_node", "Click (or long-click) a node by stable key, text, or node_id with optional tree_generation check.", json!({"node_id": {"type": "integer"}, "key": {"type": "string"}, "text": {"type": "string"}, "index": {"type": "integer"}, "exact": {"type": "boolean"}, "filter": {"type": "string"}, "package": {"type": "string"}, "window_id": {"type": "integer"}, "tree_generation": {"type": "integer"}, "long_click": {"type": "boolean"}, "fast": {"type": "boolean"}, "verify": {"type": "boolean"}, "thumbnail": {"type": "boolean"}, "device_id": {"type": "string"}}), &[]),
            tool_def("tap_coordinates", "Tap (or long-press) at (x, y) in raw, image, or normalized coordinate space.", json!({"x": {"type": "number"}, "y": {"type": "number"}, "coord_space": {"type": "string"}, "tree_generation": {"type": "integer"}, "long_click": {"type": "boolean"}, "fast": {"type": "boolean"}, "verify": {"type": "boolean"}, "thumbnail": {"type": "boolean"}, "device_id": {"type": "string"}}), &["x", "y"]),
            tool_def("type_text", "Type text using verified fallback chain.", json!({"text": {"type": "string"}, "node_id": {"type": "integer"}, "key": {"type": "string"}, "tree_generation": {"type": "integer"}, "clear_first": {"type": "boolean"}, "submit": {"type": "boolean"}, "clear_clipboard": {"type": "boolean"}, "fast": {"type": "boolean"}, "verify": {"type": "boolean"}, "device_id": {"type": "string"}}), &["text"]),
            tool_def("set_clipboard", "Write text directly to the device clipboard.", json!({"text": {"type": "string"}, "device_id": {"type": "string"}}), &["text"]),
            tool_def("get_clipboard", "Read the current device clipboard text.", json!({"device_id": {"type": "string"}}), &[]),
            tool_def("paste", "Paste the clipboard into the focused input or specified key/node_id.", json!({"node_id": {"type": "integer"}, "key": {"type": "string"}, "tree_generation": {"type": "integer"}, "fast": {"type": "boolean"}, "verify": {"type": "boolean"}, "device_id": {"type": "string"}}), &[]),
            tool_def("run_batch", "Execute an ordered sequence of operations on-device in a single round trip.", json!({"ops": {"type": "array"}, "stop_on_failure": {"type": "boolean"}, "tree_generation": {"type": "integer"}, "device_id": {"type": "string"}}), &["ops"]),
            tool_def("press_key", "Press a key or modifier combo with optional tree_generation check.", json!({"key": {"type": "string"}, "keys": {"type": "array"}, "tree_generation": {"type": "integer"}, "fast": {"type": "boolean"}, "verify": {"type": "boolean"}, "device_id": {"type": "string"}}), &[]),
            tool_def("reset_device", "Escape modal/system states and return to Home screen.", json!({"device_id": {"type": "string"}}), &[]),
            tool_def("force_stop_app", "Kill background processes for a package.", json!({"package": {"type": "string"}, "open_settings": {"type": "boolean"}, "device_id": {"type": "string"}}), &["package"]),
            tool_def("swipe", "Perform a swipe gesture from (start_x, start_y) to (end_x, end_y).", json!({"start_x": {"type": "integer"}, "start_y": {"type": "integer"}, "end_x": {"type": "integer"}, "end_y": {"type": "integer"}, "duration_ms": {"type": "integer"}, "tree_generation": {"type": "integer"}, "device_id": {"type": "string"}}), &["start_x", "start_y", "end_x", "end_y"]),
            tool_def("perform_action", "Perform a system or navigation action (back, home, recents, notifications, quick_settings, scroll_down, scroll_up).", json!({"action": {"type": "string"}, "tree_generation": {"type": "integer"}, "device_id": {"type": "string"}}), &["action"]),
            tool_def("launch_app", "Launch an installed app by package name or app label.", json!({"package_or_name": {"type": "string"}, "device_id": {"type": "string"}}), &["package_or_name"]),
            tool_def("send_file_to_phone", "Send a file to the device's Downloads/Custroll folder via temporary auto-deleting cache.", json!({"filename": {"type": "string"}, "content_base64": {"type": "string"}, "mime_type": {"type": "string"}, "device_id": {"type": "string"}}), &["filename", "content_base64"]),
            tool_def("hold_and_drag", "Press down, hold, and slide smoothly without lifting.", json!({"start_x": {"type": "integer"}, "start_y": {"type": "integer"}, "end_x": {"type": "integer"}, "end_y": {"type": "integer"}, "hold_ms": {"type": "integer"}, "move_ms": {"type": "integer"}, "end_hold_ms": {"type": "integer"}, "tree_generation": {"type": "integer"}, "device_id": {"type": "string"}}), &["start_x", "start_y", "end_x", "end_y"]),
            tool_def("finger_gesture", "Perform an advanced continuous path or multi-finger gesture.", json!({"points": {"type": "array"}, "strokes": {"type": "array"}, "duration_ms": {"type": "integer"}, "tree_generation": {"type": "integer"}, "device_id": {"type": "string"}}), &[]),
            tool_def("get_device_info", "Return device telemetry (battery, network, volumes, screen state, rotation).", json!({"device_id": {"type": "string"}}), &[]),
            tool_def("get_notifications", "Read recent/active notifications (OTP/verification codes redacted).", json!({"package": {"type": "string"}, "q": {"type": "string"}, "since_ms": {"type": "integer"}, "limit": {"type": "integer"}, "device_id": {"type": "string"}}), &[]),
            tool_def("get_toasts", "Read recent transient toast messages.", json!({"package": {"type": "string"}, "q": {"type": "string"}, "since_ms": {"type": "integer"}, "limit": {"type": "integer"}, "device_id": {"type": "string"}}), &[]),
            tool_def("open_url", "Open a URL or deep link via OS handler.", json!({"url": {"type": "string"}, "package": {"type": "string"}, "tree_generation": {"type": "integer"}, "fast": {"type": "boolean"}, "verify": {"type": "boolean"}, "thumbnail": {"type": "boolean"}, "device_id": {"type": "string"}}), &["url"]),
            tool_def("list_phone_files", "List files in the device's Downloads directory.", json!({"subdir": {"type": "string"}, "q": {"type": "string"}, "limit": {"type": "integer"}, "device_id": {"type": "string"}}), &[]),
            tool_def("pull_file_from_phone", "Pull a file from the device's Downloads folder via auto-deleting relay cache.", json!({"path": {"type": "string"}, "max_bytes": {"type": "integer"}, "device_id": {"type": "string"}}), &["path"]),
            tool_def("call_user", "Ring the user's device like an incoming call and play audio or TTS (immediate or scheduled).", json!({"caller_name": {"type": "string"}, "message": {"type": "string"}, "audio_base64": {"type": "string"}, "audio_mime_type": {"type": "string"}, "audio_url": {"type": "string"}, "language": {"type": "string"}, "speech_rate": {"type": "number"}, "ring_timeout_s": {"type": "integer"}, "wait_for_answer": {"type": "boolean"}, "auto_hang_up": {"type": "boolean"}, "delay_seconds": {"type": "number"}, "at": {"type": "string"}, "device_id": {"type": "string"}}), &[]),
            tool_def("list_calls", "List scheduled and recent agent incoming calls under your pairing code.", json!({}), &[]),
            tool_def("cancel_call", "Cancel a scheduled agent call or hang up an active call.", json!({"call_id": {"type": "string"}, "device_id": {"type": "string"}}), &["call_id"]),
        ]
    })
}

fn s_opt<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(|v| v.as_str())
}
fn s_def(args: &Value, key: &str, default: &str) -> String {
    s_opt(args, key).unwrap_or(default).to_string()
}
fn b_def(args: &Value, key: &str, default: bool) -> bool {
    args.get(key).and_then(|v| v.as_bool()).unwrap_or(default)
}
fn i_opt(args: &Value, key: &str) -> Option<i64> {
    args.get(key).and_then(|v| v.as_i64())
}
fn i_def(args: &Value, key: &str, default: i64) -> i64 {
    i_opt(args, key).unwrap_or(default)
}
fn f_def(args: &Value, key: &str, default: f64) -> f64 {
    args.get(key).and_then(|v| v.as_f64()).unwrap_or(default)
}

fn text_content(s: String) -> Vec<Value> {
    vec![json!({"type": "text", "text": s})]
}

pub async fn handle_jsonrpc(
    state: &Arc<AppState>,
    owner_code: &str,
    agent_name: &str,
    base_url: &str,
    timed_grant: Option<&TimedGrant>,
    body: Value,
) -> Option<Value> {
    let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let id = body.get("id").cloned();

    // JSON-RPC notifications have no `id` and expect HTTP 202 with no body
    let Some(id_val) = id else {
        return None;
    };
    if method.starts_with("notifications/") {
        return None;
    }

    match method {
        "initialize" => {
            let proto = body
                .get("params")
                .and_then(|p| p.get("protocolVersion"))
                .and_then(|v| v.as_str())
                .unwrap_or("2025-03-26");
            Some(json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "custroll",
                        "version": APP_VERSION
                    },
                    "instructions": MCP_INSTRUCTIONS
                }
            }))
        }
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": list_tools_payload()
        })),
        "tools/call" => {
            let params = body.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match call_tool(state, owner_code, agent_name, base_url, timed_grant, tool_name, &args).await {
                Ok(content) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "content": content,
                        "isError": false
                    }
                })),
                Err(err_msg) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "result": {
                        "content": text_content(err_msg),
                        "isError": true
                    }
                })),
            }
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {method}")
            }
        })),
    }
}

/// Live in-process health check for the MCP JSON-RPC dispatcher (invoked by `/health`).
pub async fn self_check(state: &Arc<AppState>) -> (bool, String) {
    if !state.is_mcp_mounted() {
        return (false, "/mcp routes not mounted".to_string());
    }
    let ping_resp = handle_jsonrpc(
        state,
        "",
        "health-check",
        &state.public_base_url,
        None,
        json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
    )
    .await;
    let ping_ok = ping_resp
        .as_ref()
        .and_then(|v| v.get("result"))
        .map(|r| r.is_object())
        .unwrap_or(false);
    if !ping_ok {
        return (false, "MCP ping check failed".to_string());
    }
    let list_resp = handle_jsonrpc(
        state,
        "",
        "health-check",
        &state.public_base_url,
        None,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    )
    .await;
    let tool_count = list_resp
        .as_ref()
        .and_then(|v| v.get("result"))
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    if tool_count == 0 {
        return (false, "MCP tools/list returned 0 tools".to_string());
    }
    (true, format!("mounted ({tool_count} tools)"))
}

async fn call_tool(
    state: &Arc<AppState>,
    owner_code: &str,
    agent_name: &str,
    base_url: &str,
    timed_grant: Option<&TimedGrant>,
    name: &str,
    args: &Value,
) -> Result<Vec<Value>, String> {
    let dev_id = s_opt(args, "device_id");
    let send = |cmd: &'static str, mut params: Value, timeout: f64| {
        let hub = Arc::clone(&state.hub);
        let code_store = Arc::clone(&state.code_store);
        let app_settings = Arc::clone(&state.app_settings);
        let owner = owner_code.to_string();
        let did = dev_id.map(|s| s.to_string());
        let ag = agent_name.to_string();
        let grant = timed_grant.cloned();
        async move {
            let sensitive_cmd = matches!(
                cmd,
                "screen"
                    | "get_tree"
                    | "find"
                    | "state"
                    | "screenshot"
                    | "notifications"
                    | "toasts"
                    | "wait"
                    | "scroll_until"
            );
            let hide_sensitive = if sensitive_cmd {
                let resolved_dev = if let Some(td) = did.as_deref().filter(|s| !s.is_empty()) {
                    td.to_string()
                } else if let Ok(s) = hub.resolve_session_handle(&owner, None).await {
                    s.device_id
                } else {
                    code_store.get_device_id_for_code(&owner)
                };
                let hs = app_settings.is_hide_sensitive(&resolved_dev);
                if let Some(obj) = params.as_object_mut() {
                    obj.insert("hide_sensitive".to_string(), json!(hs));
                }
                Some(hs)
            } else {
                None
            };
            let mut val = hub
                .send_command(&owner, cmd, params, did.as_deref(), timeout, &ag, grant.as_ref())
                .await
                .map_err(|e| e.to_string())?;
            if let Some(hs) = hide_sensitive {
                app_settings::sanitize_device_response(cmd, &mut val, hs);
            }
            Ok(val)
        }
    };

    match name {
        "list_devices" => {
            let devices = state.hub.list_devices(owner_code).await;
            let mut out = json!({"devices": devices});
            attach_grant_if_timed(&mut out, timed_grant);
            Ok(text_content(serde_json::to_string_pretty(&out).unwrap()))
        }
        "get_about" => {
            let res = send("about", json!({}), 20.0).await?;
            Ok(text_content(serde_json::to_string_pretty(&res).unwrap()))
        }
        "get_state" => {
            let res = send("state", json!({}), 20.0).await?;
            Ok(text_content(serde_json::to_string_pretty(&res).unwrap()))
        }
        "list_packages" => {
            let res = send("packages", json!({"q": s_def(args, "q", "")}), 20.0).await?;
            Ok(text_content(serde_json::to_string_pretty(&res).unwrap()))
        }
        "get_screen_summary" => {
            let raw_json = b_def(args, "raw_json", false);
            let res = send(
                "screen",
                json!({
                    "full": b_def(args, "full", false),
                    "filter": s_def(args, "filter", ""),
                    "exclude_packages": s_def(args, "exclude_packages", ""),
                }),
                20.0,
            )
            .await?;
            if raw_json {
                Ok(text_content(serde_json::to_string_pretty(&res).unwrap()))
            } else {
                Ok(text_content(format_tree_text(&res, timed_grant)))
            }
        }
        "get_accessibility_tree" => {
            let raw_json = b_def(args, "raw_json", false);
            let res = send(
                "get_tree",
                json!({
                    "full": b_def(args, "full", false),
                    "filter": s_def(args, "filter", ""),
                }),
                20.0,
            )
            .await?;
            if raw_json {
                Ok(text_content(serde_json::to_string_pretty(&res).unwrap()))
            } else {
                Ok(text_content(format_tree_text(&res, timed_grant)))
            }
        }
        "find_elements" => {
            let res = send(
                "find",
                json!({
                    "text": s_def(args, "text", ""),
                    "exact": b_def(args, "exact", false),
                    "filter": s_def(args, "filter", ""),
                    "package": s_def(args, "package", ""),
                }),
                20.0,
            )
            .await?;
            Ok(text_content(serde_json::to_string_pretty(&res).unwrap()))
        }
        "open_file" => {
            let res = send(
                "open_file",
                json!({
                    "path": s_def(args, "path", ""),
                    "mime_type": s_def(args, "mime_type", ""),
                }),
                20.0,
            )
            .await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "scroll_until" => {
            let res = send(
                "scroll_until",
                json!({
                    "text": s_def(args, "text", ""),
                    "key": s_def(args, "key", ""),
                    "direction": s_def(args, "direction", "down"),
                    "max_scrolls": i_def(args, "max_scrolls", 10),
                }),
                45.0,
            )
            .await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "clear_clipboard" => {
            let res = send("clipboard_clear", json!({}), 20.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "wait_for" => {
            let timeout_ms = i_def(args, "timeout_ms", 5000);
            let res = send(
                "wait",
                json!({
                    "until": s_def(args, "until", "idle"),
                    "value": s_def(args, "value", ""),
                    "since": s_def(args, "since", ""),
                    "package": s_def(args, "package", ""),
                    "since_ms": i_def(args, "since_ms", 0),
                    "timeout_ms": timeout_ms,
                    "idle_ms": i_def(args, "idle_ms", 500),
                }),
                (timeout_ms as f64 / 1000.0) + 10.0,
            )
            .await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "take_screenshot" => {
            let grid = b_def(args, "grid", true);
            let res = send(
                "screenshot",
                json!({
                    "quality": i_def(args, "quality", 75),
                    "max_width": i_def(args, "max_width", 1080),
                    "scale": f_def(args, "scale", 0.0),
                    "region": s_def(args, "region", ""),
                    "format": s_def(args, "format", "webp"),
                    "grid": grid,
                }),
                25.0,
            )
            .await?;
            if !res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                let err = res.get("error").cloned().unwrap_or_else(|| json!("Screenshot failed"));
                return Ok(text_content(format!("ERROR: {err}")));
            }
            let empty = json!({});
            let data = res.get("data").unwrap_or(&empty);
            let b64 = data.get("image_base64").and_then(|v| v.as_str()).unwrap_or("");
            let mime = data.get("mime_type").and_then(|v| v.as_str()).unwrap_or("image/webp");
            let w = data.get("screen_width").and_then(|v| v.as_i64()).unwrap_or(0);
            let h = data.get("screen_height").and_then(|v| v.as_i64()).unwrap_or(0);
            let img_w = data.get("image_width").and_then(|v| v.as_i64()).unwrap_or(w);
            let img_h = data.get("image_height").and_then(|v| v.as_i64()).unwrap_or(h);
            let grid_used = data.get("grid").and_then(|v| v.as_bool()).unwrap_or(grid);
            let grid_step = data.get("grid_step_px").and_then(|v| v.as_i64()).unwrap_or(0);
            let grid_note = if grid_used {
                format!(" A labeled raw-pixel coordinate grid (step={grid_step}px) is drawn directly on the image: read the printed X/Y numbers and pass them straight to tap_coordinates(x, y, coord_space='raw').")
            } else {
                " Pass coord_space='raw' for device pixels, 'image' for screenshot pixels, or 'normalized' for 0..1000 / 0..1.".to_string()
            };
            let grant_note = timed_grant
                .map(|g| format!(" {}", g.notice))
                .unwrap_or_default();
            Ok(vec![
                json!({
                    "type": "text",
                    "text": format!("Screenshot captured ({mime}). Device screen: {w}x{h} (image: {img_w}x{img_h}).{grid_note}{grant_note}")
                }),
                json!({
                    "type": "image",
                    "data": b64,
                    "mimeType": mime
                }),
            ])
        }
        "click_node" => {
            let mut p = json!({
                "long_click": b_def(args, "long_click", false),
                "exact": b_def(args, "exact", false),
                "fast": b_def(args, "fast", false),
                "verify": b_def(args, "verify", true),
            });
            if b_def(args, "thumbnail", false) { p["thumbnail"] = json!(true); }
            if let Some(v) = i_opt(args, "node_id") { p["node_id"] = json!(v); }
            if let Some(v) = s_opt(args, "key").filter(|s| !s.is_empty()) { p["key"] = json!(v); }
            if let Some(v) = s_opt(args, "text").filter(|s| !s.is_empty()) { p["text"] = json!(v); }
            if let Some(v) = s_opt(args, "filter").filter(|s| !s.is_empty()) { p["filter"] = json!(v); }
            if let Some(v) = s_opt(args, "package").filter(|s| !s.is_empty()) { p["package"] = json!(v); }
            if let Some(v) = i_opt(args, "index") { p["index"] = json!(v); }
            if let Some(v) = i_opt(args, "window_id") { p["window_id"] = json!(v); }
            if let Some(v) = i_opt(args, "tree_generation") { p["tree_generation"] = json!(v); }
            let res = send("click", p, 20.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "tap_coordinates" => {
            let mut p = json!({
                "x": f_def(args, "x", 0.0),
                "y": f_def(args, "y", 0.0),
                "coord_space": s_def(args, "coord_space", "raw"),
                "long_click": b_def(args, "long_click", false),
                "fast": b_def(args, "fast", false),
                "verify": b_def(args, "verify", true),
            });
            if b_def(args, "thumbnail", false) { p["thumbnail"] = json!(true); }
            if let Some(v) = i_opt(args, "tree_generation") { p["tree_generation"] = json!(v); }
            let res = send("tap", p, 20.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "type_text" => {
            let mut p = json!({
                "text": s_def(args, "text", ""),
                "clear_first": b_def(args, "clear_first", true),
                "submit": b_def(args, "submit", false),
                "clear_clipboard": b_def(args, "clear_clipboard", false),
                "fast": b_def(args, "fast", false),
                "verify": b_def(args, "verify", true),
            });
            if let Some(v) = i_opt(args, "node_id") { p["node_id"] = json!(v); }
            if let Some(v) = s_opt(args, "key").filter(|s| !s.is_empty()) { p["key"] = json!(v); }
            if let Some(v) = i_opt(args, "tree_generation") { p["tree_generation"] = json!(v); }
            let res = send("type", p, 20.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "set_clipboard" => {
            let res = send("clipboard_set", json!({"text": s_def(args, "text", "")}), 20.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "get_clipboard" => {
            let res = send("clipboard_get", json!({}), 20.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "paste" => {
            let mut p = json!({
                "fast": b_def(args, "fast", false),
                "verify": b_def(args, "verify", true),
            });
            if let Some(v) = i_opt(args, "node_id") { p["node_id"] = json!(v); }
            if let Some(v) = s_opt(args, "key").filter(|s| !s.is_empty()) { p["key"] = json!(v); }
            if let Some(v) = i_opt(args, "tree_generation") { p["tree_generation"] = json!(v); }
            let res = send("paste", p, 20.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "run_batch" => {
            let mut p = json!({
                "ops": args.get("ops").cloned().unwrap_or_else(|| json!([])),
                "stop_on_failure": b_def(args, "stop_on_failure", true),
            });
            if let Some(v) = i_opt(args, "tree_generation") { p["tree_generation"] = json!(v); }
            let res = send("batch", p, 60.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "press_key" => {
            let mut p = json!({
                "fast": b_def(args, "fast", false),
                "verify": b_def(args, "verify", true),
            });
            if let Some(keys) = args.get("keys").and_then(|v| v.as_array()) {
                if !keys.is_empty() {
                    p["keys"] = json!(keys);
                }
            }
            if p.get("keys").is_none() {
                if let Some(k) = s_opt(args, "key").filter(|s| !s.is_empty()) {
                    p["key"] = json!(k);
                }
            }
            if let Some(v) = i_opt(args, "tree_generation") { p["tree_generation"] = json!(v); }
            let res = send("key", p, 20.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "reset_device" => {
            let res = send("reset", json!({}), 20.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "force_stop_app" => {
            let res = send(
                "force_stop",
                json!({
                    "package": s_def(args, "package", ""),
                    "open_settings": b_def(args, "open_settings", false),
                }),
                20.0,
            )
            .await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "swipe" => {
            let mut p = json!({
                "start_x": i_def(args, "start_x", 0),
                "start_y": i_def(args, "start_y", 0),
                "end_x": i_def(args, "end_x", 0),
                "end_y": i_def(args, "end_y", 0),
                "duration_ms": i_def(args, "duration_ms", 300),
            });
            if let Some(v) = i_opt(args, "tree_generation") { p["tree_generation"] = json!(v); }
            let res = send("swipe", p, 20.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "perform_action" => {
            let mut p = json!({"action": s_def(args, "action", "")});
            if let Some(v) = i_opt(args, "tree_generation") { p["tree_generation"] = json!(v); }
            let res = send("action", p, 20.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "launch_app" => {
            let res = send("launch", json!({"package_or_name": s_def(args, "package_or_name", "")}), 20.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "send_file_to_phone" => {
            let filename = s_def(args, "filename", "file.bin");
            let b64 = s_def(args, "content_base64", "");
            let mime = s_def(args, "mime_type", "application/octet-stream");
            let limit = max_file_size_bytes();
            let max_b64_len = (limit / 3 + 2).saturating_mul(4).saturating_add(16);
            if b64.len() > max_b64_len {
                return Err(format!("File too large (max {})", max_file_size_label(limit)));
            }
            let content = B64.decode(b64.as_bytes()).map_err(|e| format!("Invalid base64: {e}"))?;
            if content.len() > limit {
                return Err(format!("File too large (max {})", max_file_size_label(limit)));
            }
            let cached = state
                .file_cache
                .put_async(owner_code.to_string(), filename, content, mime)
                .await
                .map_err(|e| e.to_string())?;
            let fetch_url = format!("{base_url}/api/files/fetch/{}", cached.file_id);
            let res = send(
                "receive_file",
                json!({
                    "file_id": cached.file_id,
                    "filename": cached.filename,
                    "mime_type": cached.mime_type,
                    "size_bytes": cached.size_bytes,
                    "fetch_url": fetch_url,
                }),
                60.0,
            )
            .await;
            state.file_cache.delete_async(cached.file_id).await;
            Ok(text_content(serde_json::to_string(&res?).unwrap()))
        }
        "hold_and_drag" => {
            let mut p = json!({
                "start_x": i_def(args, "start_x", 0),
                "start_y": i_def(args, "start_y", 0),
                "end_x": i_def(args, "end_x", 0),
                "end_y": i_def(args, "end_y", 0),
                "hold_ms": i_def(args, "hold_ms", 600),
                "move_ms": i_def(args, "move_ms", 350),
                "end_hold_ms": i_def(args, "end_hold_ms", 0),
            });
            if let Some(v) = i_opt(args, "tree_generation") { p["tree_generation"] = json!(v); }
            let res = send("hold_and_drag", p, 25.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "finger_gesture" => {
            let mut p = json!({"duration_ms": i_def(args, "duration_ms", 400)});
            if let Some(v) = args.get("points") { if !v.is_null() { p["points"] = v.clone(); } }
            if let Some(v) = args.get("strokes") { if !v.is_null() { p["strokes"] = v.clone(); } }
            if let Some(v) = i_opt(args, "tree_generation") { p["tree_generation"] = json!(v); }
            let res = send("gesture", p, 25.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "get_device_info" => {
            let res = send("device_info", json!({}), 20.0).await?;
            Ok(text_content(serde_json::to_string_pretty(&res).unwrap()))
        }
        "get_notifications" => {
            let res = send(
                "notifications",
                json!({
                    "package": s_def(args, "package", ""),
                    "q": s_def(args, "q", ""),
                    "since_ms": i_def(args, "since_ms", 0),
                    "limit": i_def(args, "limit", 50),
                }),
                20.0,
            )
            .await?;
            Ok(text_content(serde_json::to_string_pretty(&res).unwrap()))
        }
        "get_toasts" => {
            let res = send(
                "toasts",
                json!({
                    "package": s_def(args, "package", ""),
                    "q": s_def(args, "q", ""),
                    "since_ms": i_def(args, "since_ms", 0),
                    "limit": i_def(args, "limit", 50),
                }),
                20.0,
            )
            .await?;
            Ok(text_content(serde_json::to_string_pretty(&res).unwrap()))
        }
        "open_url" => {
            let mut p = json!({
                "url": s_def(args, "url", ""),
                "package": s_def(args, "package", ""),
                "fast": b_def(args, "fast", false),
                "verify": b_def(args, "verify", true),
            });
            if let Some(v) = i_opt(args, "tree_generation") { p["tree_generation"] = json!(v); }
            if b_def(args, "thumbnail", false) { p["thumbnail"] = json!(true); }
            let res = send("open_url", p, 20.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        "list_phone_files" => {
            let res = send(
                "list_files",
                json!({
                    "subdir": s_def(args, "subdir", ""),
                    "q": s_def(args, "q", ""),
                    "limit": i_def(args, "limit", 50),
                }),
                20.0,
            )
            .await?;
            Ok(text_content(serde_json::to_string_pretty(&res).unwrap()))
        }
        "pull_file_from_phone" => {
            let path = s_def(args, "path", "");
            let limit_i64 = max_file_size_bytes() as i64;
            let default_pull = 26_214_400_i64.min(limit_i64);
            let max_bytes = i_def(args, "max_bytes", default_pull).clamp(1024, limit_i64);
            let transfer_id = state.file_cache.reserve_pull(owner_code);
            let push_url = format!("{base_url}/api/files/push/{transfer_id}");
            let res = send(
                "pull_file",
                json!({"path": path, "push_url": push_url, "max_bytes": max_bytes}),
                60.0,
            )
            .await;
            let out = match res {
                Ok(v) if !v.get("ok").and_then(|b| b.as_bool()).unwrap_or(false) => {
                    state.file_cache.delete_async(transfer_id).await;
                    v
                }
                Ok(v) => {
                    let popped = state
                        .file_cache
                        .pop_for_owner_async(transfer_id.clone(), owner_code.to_string())
                        .await;
                    state.file_cache.delete_async(transfer_id).await;
                    match popped {
                        Some((item, data)) => json!({
                            "ok": true,
                            "data": {
                                "filename": item.filename,
                                "path": v.get("data").and_then(|d| d.get("path")).and_then(|p| p.as_str()).unwrap_or(&path),
                                "mime_type": item.mime_type,
                                "size_bytes": data.len(),
                                "content_base64": B64.encode(&data),
                                "auto_deleted_verified": true,
                            }
                        }),
                        None => json!({"ok": false, "error": {"code": "download_failed", "message": "Phone did not upload file to relay."}}),
                    }
                }
                Err(e) => {
                    state.file_cache.delete_async(transfer_id).await;
                    return Err(e);
                }
            };
            Ok(text_content(serde_json::to_string(&out).unwrap()))
        }
        "call_user" => {
            let caller_name = s_def(args, "caller_name", "Custroll AI Agent");
            let message = s_def(args, "message", "");
            let audio_b64 = s_def(args, "audio_base64", "");
            let audio_mime = s_def(args, "audio_mime_type", "audio/mpeg");
            let audio_url = s_def(args, "audio_url", "");
            let language = s_def(args, "language", "");
            let speech_rate = f_def(args, "speech_rate", 1.0);
            let ring_timeout_s = i_def(args, "ring_timeout_s", 35).clamp(5, 120) as u64;
            let wait_for_answer = b_def(args, "wait_for_answer", true);
            let auto_hang_up = b_def(args, "auto_hang_up", true);
            let delay_seconds = f_def(args, "delay_seconds", 0.0);
            let at = s_def(args, "at", "");
            let limit = max_file_size_bytes();
            let audio_bytes = if !audio_b64.is_empty() {
                let max_b64_len = (limit / 3 + 2).saturating_mul(4).saturating_add(16);
                if audio_b64.len() > max_b64_len {
                    return Err(format!("File too large (max {})", max_file_size_label(limit)));
                }
                let decoded = B64
                    .decode(audio_b64.as_bytes())
                    .map_err(|e| format!("Invalid audio_base64: {e}"))?;
                if decoded.len() > limit {
                    return Err(format!("File too large (max {})", max_file_size_label(limit)));
                }
                Some(decoded)
            } else {
                None
            };
            if message.trim().is_empty() && audio_bytes.is_none() && audio_url.trim().is_empty() {
                return Ok(text_content(
                    json!({"ok": false, "error": {"code": "invalid_params", "message": "Provide 'message' or audio."}}).to_string(),
                ));
            }
            let (delay_s, fire_at) = match parse_schedule_delay(delay_seconds, &at) {
                Ok(v) => v,
                Err(e) => {
                    return Ok(text_content(
                        json!({"ok": false, "error": {"code": "invalid_params", "message": e}}).to_string(),
                    ));
                }
            };
            if delay_s > 0.0 {
                let view = match state
                    .call_scheduler
                    .schedule_call(
                        Arc::clone(&state.hub),
                        Arc::clone(&state.file_cache),
                        ScheduleCallArgs {
                            owner_code: owner_code.to_string(),
                            device_id: dev_id.map(|s| s.to_string()),
                            public_base_url: base_url.to_string(),
                            caller_name,
                            message,
                            audio_bytes,
                            audio_filename: "agent_voice.mp3".to_string(),
                            audio_mime_type: audio_mime,
                            audio_url,
                            language,
                            speech_rate,
                            ring_timeout_s,
                            auto_hang_up,
                            delay_seconds: delay_s,
                            fire_at,
                        },
                    )
                    .await
                {
                    Ok(v) => v,
                    Err(e) => {
                        return Ok(text_content(
                            json!({"ok": false, "error": {"code": "too_many_scheduled_calls", "message": e}}).to_string(),
                        ));
                    }
                };
                let mut data = serde_json::to_value(view).unwrap();
                data["delay_seconds"] = json!((delay_s * 1000.0).round() / 1000.0);
                return Ok(text_content(json!({"ok": true, "data": data}).to_string()));
            }
            let call_id = Uuid::new_v4().simple().to_string()[..12].to_string();
            let playback_mode = if audio_bytes.is_some() || !audio_url.trim().is_empty() {
                "audio"
            } else {
                "tts"
            };
            let mut cached_id: Option<String> = None;
            let mut cmd_params = json!({
                "call_id": call_id,
                "caller_name": caller_name,
                "message": message,
                "language": language,
                "speech_rate": speech_rate,
                "ring_timeout_s": ring_timeout_s,
                "wait_for_answer": wait_for_answer,
                "auto_hang_up": auto_hang_up,
            });
            if let Some(ab) = audio_bytes {
                let cached = state
                    .file_cache
                    .put_async(
                        owner_code.to_string(),
                        format!("call_{call_id}.mp3"),
                        ab,
                        audio_mime,
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                cmd_params["audio_fetch_url"] = json!(format!("{base_url}/api/files/fetch/{}", cached.file_id));
                cached_id = Some(cached.file_id);
            } else if !audio_url.trim().is_empty() {
                cmd_params["audio_url"] = json!(audio_url.trim());
            }
            let timeout = if wait_for_answer {
                ring_timeout_s as f64 + 130.0
            } else {
                25.0
            };
            let res = send("incoming_call", cmd_params, timeout).await;
            if let Some(cid) = cached_id {
                state.file_cache.delete_async(cid).await;
            }
            let val = res?;
            if val.get("ok").and_then(|b| b.as_bool()).unwrap_or(false) {
                let status = val
                    .get("data")
                    .and_then(|d| d.get("status"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("ringing");
                state.call_scheduler.record_immediate(
                    &call_id,
                    owner_code,
                    dev_id.map(|s| s.to_string()),
                    &caller_name,
                    playback_mode,
                    status,
                    Some(val.clone()),
                );
            }
            Ok(text_content(serde_json::to_string(&val).unwrap()))
        }
        "list_calls" => {
            let calls = state.call_scheduler.list_for_owner(owner_code);
            let mut out = json!({"ok": true, "data": {"count": calls.len(), "calls": calls}});
            attach_grant_if_timed(&mut out, timed_grant);
            Ok(text_content(serde_json::to_string_pretty(&out).unwrap()))
        }
        "cancel_call" => {
            let call_id = s_def(args, "call_id", "");
            let (_found, was_scheduled) = state
                .call_scheduler
                .cancel_scheduled(owner_code, &call_id)?;
            if was_scheduled {
                return Ok(text_content(
                    json!({"ok": true, "data": {"call_id": call_id, "cancelled": true, "was_scheduled": true}}).to_string(),
                ));
            }
            let res = send("cancel_call", json!({"call_id": call_id}), 20.0).await?;
            Ok(text_content(serde_json::to_string(&res).unwrap()))
        }
        _ => Err(format!("Unknown MCP tool '{name}'")),
    }
}
