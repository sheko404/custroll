//! All HTTP REST, WebSocket (/ws/device), HTML UI (/, /control), /agent-guide,
//! /health, auto-update, and Streamable HTTP MCP (/mcp) routes for Custroll.

use crate::app_settings;
use crate::auth::{VerifiedDevice, WS_TICKET_TTL_SECONDS};
use crate::boot_sentinel;
use crate::call_scheduler::{parse_schedule_delay, ScheduleCallArgs};
use crate::device_hub::{ws_outbound_queue_cap, HubError};
use crate::file_cache::{max_file_size_bytes, max_file_size_label};
use crate::mcp;
use crate::two_factor::{attach_grant_if_timed, TimedGrant};
use crate::{AppState, APP_VERSION};
use axum::body::Bytes;
use axum::extract::ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Multipart, Path as AxumPath, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::mpsc;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::cors::{Any, CorsLayer};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Helpers: IP extraction, header parsing, auth & 2FA enforcement
// ---------------------------------------------------------------------------

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "::1" | "localhost")
}

pub fn client_ip_from(peer: SocketAddr, headers: &HeaderMap) -> String {
    let host = peer.ip().to_string();
    if is_loopback_host(&host) {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            let first = xff.split(',').next().unwrap_or("").trim();
            if !first.is_empty() {
                return first.to_string();
            }
        }
        if let Some(xri) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            let clean = xri.trim();
            if !clean.is_empty() {
                return clean.to_string();
            }
        }
    }
    host
}

pub fn public_base_url_from(state: &AppState, headers: &HeaderMap) -> String {
    if let Some(host_hdr) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) {
        let host = host_hdr.trim();
        if !host.is_empty() {
            let proto = headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(',').next())
                .map(|s| s.trim().to_lowercase())
                .filter(|s| s == "https" || s == "http")
                .unwrap_or_else(|| "http".to_string());
            return format!("{proto}://{host}");
        }
    }
    state.public_base_url.clone()
}

fn header_str(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .trim()
        .to_string()
}

fn extract_bearer(headers: &HeaderMap) -> String {
    let auth = header_str(headers, "authorization");
    if let Some(prefix) = auth.get(..7) {
        if prefix.eq_ignore_ascii_case("bearer ") {
            return auth.get(7..).unwrap_or("").trim().to_string();
        }
    }
    String::new()
}

fn is_loopback_host_header(host: &str) -> bool {
    let h = host.trim().to_lowercase();
    if h.is_empty() {
        return true;
    }
    if h == "localhost" || h == "127.0.0.1" || h == "[::1]" || h == "::1" {
        return true;
    }
    if let Some(rest) = h.strip_prefix("127.0.0.1:") {
        return rest.parse::<u16>().is_ok();
    }
    if let Some(rest) = h.strip_prefix("localhost:") {
        return rest.parse::<u16>().is_ok();
    }
    if let Some(rest) = h.strip_prefix("[::1]:") {
        return rest.parse::<u16>().is_ok();
    }
    false
}

/// Strict local-admin guard for `/api/server/update/*`:
/// - Must connect from loopback TCP peer (`127.0.0.1` / `::1`)
/// - Must NOT carry reverse-proxy forwarding headers (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`)
/// - Must NOT carry browser origin/fetch/referer headers (`Origin`, `Sec-Fetch-*`, `Referer`)
/// - Must carry a loopback `Host` header (blocks DNS rebinding)
/// - Mutating endpoints additionally require the server pairing secret (`X-Custroll-Pairing-Secret`
///   or `Authorization: Bearer <pairing_secret>`) so even a header-stripping browser cannot invoke them.
fn require_local_admin_request(
    state: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
    require_secret: bool,
) -> Result<(), Response> {
    if !is_loopback_host(&peer.ip().to_string()) {
        return Err(json_err(
            StatusCode::FORBIDDEN,
            json!({"detail": "Server update controls are only permitted from localhost."}),
        ));
    }
    for proxy_hdr in ["x-forwarded-for", "x-real-ip", "forwarded"] {
        if headers.contains_key(proxy_hdr) {
            return Err(json_err(
                StatusCode::FORBIDDEN,
                json!({"detail": "Server update controls cannot be accessed through a reverse proxy."}),
            ));
        }
    }
    for browser_hdr in [
        "origin",
        "referer",
        "sec-fetch-site",
        "sec-fetch-mode",
        "sec-fetch-dest",
    ] {
        if headers.contains_key(browser_hdr) {
            return Err(json_err(
                StatusCode::FORBIDDEN,
                json!({"detail": "Browser requests are not permitted to access server update controls."}),
            ));
        }
    }
    let host_hdr = header_str(headers, "host");
    if !is_loopback_host_header(&host_hdr) {
        return Err(json_err(
            StatusCode::FORBIDDEN,
            json!({"detail": "Server update controls require a loopback Host header."}),
        ));
    }
    if require_secret {
        let provided = extract_pairing_secret(headers);
        if !state.code_store.verify_pairing_secret(&provided) {
            return Err(json_err(
                StatusCode::UNAUTHORIZED,
                json!({"detail": "Server pairing secret required (X-Custroll-Pairing-Secret or Authorization: Bearer <pairing_secret>)."}),
            ));
        }
    }
    Ok(())
}

fn no_store_admin_json(val: Value) -> Response {
    let mut resp = Json(val).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Origin"));
    resp
}

fn extract_code(headers: &HeaderMap) -> String {
    let b = extract_bearer(headers);
    if !b.is_empty() {
        return b;
    }
    header_str(headers, "x-api-key")
}

fn extract_device_secret(headers: &HeaderMap) -> String {
    let d = header_str(headers, "x-custroll-device-secret");
    if !d.is_empty() {
        return d;
    }
    extract_bearer(headers)
}

fn extract_pairing_secret(headers: &HeaderMap) -> String {
    let p = header_str(headers, "x-custroll-pairing-secret");
    if !p.is_empty() {
        return p;
    }
    extract_bearer(headers)
}

fn extract_agent_name(headers: &HeaderMap) -> String {
    let a = header_str(headers, "x-custroll-agent-name");
    if !a.is_empty() {
        return a;
    }
    header_str(headers, "x-agent-name")
}

fn json_err(status: StatusCode, body: Value) -> Response {
    (status, Json(body)).into_response()
}

fn lockout_err(retry_sec: u64, detail: String) -> Response {
    let mut resp = (StatusCode::TOO_MANY_REQUESTS, Json(json!({ "detail": detail }))).into_response();
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&retry_sec.to_string()) {
        h.insert(header::RETRY_AFTER, v);
    }
    h.insert(
        HeaderName::from_static("x-custroll-lockout"),
        HeaderValue::from_static("1"),
    );
    resp
}

fn apply_2fa_headers(mut resp: Response, grant: Option<&TimedGrant>) -> Response {
    if let Some(g) = grant {
        if g.mode == "timed" {
            let h = resp.headers_mut();
            h.insert(
                HeaderName::from_static("x-custroll-2fa-mode"),
                HeaderValue::from_static("timed"),
            );
            if let Ok(v) = HeaderValue::from_str(&g.remaining_seconds.to_string()) {
                h.insert(HeaderName::from_static("x-custroll-2fa-remaining-seconds"), v);
            }
            if let Ok(v) = HeaderValue::from_str(&g.remaining_human) {
                h.insert(HeaderName::from_static("x-custroll-2fa-remaining"), v);
            }
            if let Ok(v) = HeaderValue::from_str(&g.expires_at_iso) {
                h.insert(HeaderName::from_static("x-custroll-2fa-expires-at"), v);
            }
            if let Ok(v) = HeaderValue::from_str(&g.notice) {
                h.insert(HeaderName::from_static("x-custroll-2fa-notice"), v);
            }
        }
    }
    resp
}

fn require_device_cred(
    state: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
) -> Result<VerifiedDevice, Response> {
    let ip = client_ip_from(peer, headers);
    if !state.rate_limiter.check_rate_limit(&ip) {
        return Err(lockout_err(
            60,
            "Locked out: too many invalid credential attempts. Try again in 60s.".to_string(),
        ));
    }
    let raw = extract_device_secret(headers);
    let lock_rem = state.rate_limiter.get_code_lockout_remaining(&raw);
    if lock_rem > 0.0 {
        let retry = (lock_rem as u64).max(1);
        return Err(lockout_err(
            retry,
            format!("Locked out due to repeated failed attempts. Retry in {retry}s."),
        ));
    }
    match state.code_store.verify_device_secret(&raw) {
        Some(dev) => {
            state.rate_limiter.clear_code_failures(&raw);
            Ok(dev)
        }
        None => {
            state.rate_limiter.record_failed_attempt(&ip);
            state.rate_limiter.record_code_failure(&raw, None, None);
            Err(json_err(
                StatusCode::UNAUTHORIZED,
                json!({"detail": "Invalid or missing device credential"}),
            ))
        }
    }
}

struct AgentAuth {
    owner_code: String,
    agent_name: String,
    grant: Option<TimedGrant>,
}

fn require_code_only(
    state: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
) -> Result<String, Response> {
    let ip = client_ip_from(peer, headers);
    if !state.rate_limiter.check_rate_limit(&ip) {
        return Err(lockout_err(
            60,
            "Too many invalid code attempts. Try again in 1 minute.".to_string(),
        ));
    }
    let raw = extract_code(headers);
    let lock_rem = state.rate_limiter.get_code_lockout_remaining(&raw);
    if lock_rem > 0.0 {
        let retry = (lock_rem as u64).max(1);
        return Err(lockout_err(
            retry,
            format!("Code temporarily locked due to repeated failures. Retry in {retry}s."),
        ));
    }
    match state.code_store.is_valid(&raw) {
        Some(valid) => {
            state.rate_limiter.clear_code_failures(&raw);
            Ok(valid)
        }
        None => {
            state.rate_limiter.record_failed_attempt(&ip);
            state.rate_limiter.record_code_failure(&raw, None, None);
            Err(json_err(
                StatusCode::UNAUTHORIZED,
                json!({"detail": "Invalid or missing 8-character pairing code"}),
            ))
        }
    }
}

async fn enforce_2fa(
    state: &Arc<AppState>,
    peer: SocketAddr,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    endpoint_label: &str,
    owner_code: &str,
    target_device: Option<&str>,
) -> Result<Option<TimedGrant>, Response> {
    let resolved_dev = if let Some(td) = target_device.filter(|s| !s.is_empty()) {
        td.to_string()
    } else if let Ok(s) = state.hub.resolve_session_handle(owner_code, None).await {
        s.device_id
    } else {
        let mapped = state.code_store.get_device_id_for_code(owner_code);
        if mapped.is_empty() {
            "offline".to_string()
        } else {
            mapped
        }
    };

    let ip = client_ip_from(peer, headers);
    let agent_name = extract_agent_name(headers);
    let ua = header_str(headers, "user-agent");

    match state
        .two_factor
        .verify_access(
            &state.hub,
            owner_code,
            &ip,
            &ua,
            endpoint_label,
            target_device,
            None,
            &agent_name,
            method,
            path,
        )
        .await
    {
        Ok(ver) => {
            state.audit_log.append(
                owner_code,
                &resolved_dev,
                &ip,
                endpoint_label,
                &ver.reason,
                &agent_name,
                200,
                None,
            );
            Ok(ver.grant)
        }
        Err(exc) => {
            // 2FA denials and timeouts MUST NOT count toward per-code credential lockout.
            state.audit_log.append(
                owner_code,
                &resolved_dev,
                &ip,
                endpoint_label,
                &exc.code,
                &agent_name,
                exc.status_code,
                None,
            );
            let status = StatusCode::from_u16(exc.status_code).unwrap_or(StatusCode::FORBIDDEN);
            Err(json_err(
                status,
                json!({"detail": {"code": exc.code, "message": exc.message}}),
            ))
        }
    }
}

async fn require_agent(
    state: &Arc<AppState>,
    peer: SocketAddr,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    target_device: Option<&str>,
) -> Result<AgentAuth, Response> {
    let owner_code = require_code_only(state, peer, headers)?;
    let ep = format!("{method} {path}");
    let grant = enforce_2fa(state, peer, headers, method, path, &ep, &owner_code, target_device).await?;
    Ok(AgentAuth {
        owner_code,
        agent_name: extract_agent_name(headers),
        grant,
    })
}

fn map_error_status(code: &str) -> StatusCode {
    match code {
        "stale_node" | "stale_key" | "ambiguous" | "busy" => StatusCode::CONFLICT,
        "node_gone" | "not_found" => StatusCode::NOT_FOUND,
        "clipboard_restricted" | "blocked" => StatusCode::FORBIDDEN,
        "not_editable" | "input_rejected" | "invalid_params" | "no_handler" => {
            StatusCode::UNPROCESSABLE_ENTITY
        }
        "unsupported" => StatusCode::NOT_IMPLEMENTED,
        "download_failed" => StatusCode::BAD_GATEWAY,
        "no_window" | "service_disabled" => StatusCode::SERVICE_UNAVAILABLE,
        "timeout" => StatusCode::GATEWAY_TIMEOUT,
        "clipboard_error" | "storage_error" | "screenshot_failed" | "internal_error" => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
        _ => StatusCode::BAD_REQUEST,
    }
}

pub fn structured_error_response(res: &Value) -> Response {
    let (code, err_obj) = match res.get("error") {
        Some(Value::Object(eo)) => {
            let c = eo
                .get("code")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("device_error");
            let msg = eo
                .get("message")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("Device command failed.");
            let mut out = json!({"code": c, "message": msg});
            if let Some(hint) = eo.get("hint").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                out["hint"] = json!(hint);
            }
            (c.to_string(), out)
        }
        Some(other) => {
            let msg = other
                .as_str()
                .map(|s| s.to_string())
                .unwrap_or_else(|| other.to_string());
            (
                "device_error".to_string(),
                json!({"code": "device_error", "message": if msg.is_empty() { "Device command failed.".to_string() } else { msg }}),
            )
        }
        None => (
            "device_error".to_string(),
            json!({"code": "device_error", "message": "Device command failed."}),
        ),
    };
    let status = map_error_status(&code);
    let mut body = json!({"ok": false, "error": err_obj});
    if let Some(d) = res.get("data") {
        body["data"] = d.clone();
    }
    (status, Json(body)).into_response()
}

async fn resolve_effective_hide_sensitive(
    state: &AppState,
    owner_code: &str,
    device_id: Option<&str>,
) -> bool {
    let resolved_dev = if let Some(td) = device_id.filter(|s| !s.is_empty()) {
        td.to_string()
    } else if let Ok(s) = state.hub.resolve_session_handle(owner_code, None).await {
        s.device_id
    } else {
        state.code_store.get_device_id_for_code(owner_code)
    };
    state.app_settings.is_hide_sensitive(&resolved_dev)
}

fn is_sensitive_aware_command(command: &str) -> bool {
    matches!(
        command,
        "screen"
            | "get_tree"
            | "find"
            | "state"
            | "screenshot"
            | "notifications"
            | "toasts"
            | "wait"
            | "scroll_until"
    )
}

async fn run_device_cmd(
    state: &Arc<AppState>,
    auth: &AgentAuth,
    command: &str,
    mut params: Value,
    device_id: Option<&str>,
    timeout: f64,
) -> Result<Value, Response> {
    let hide_sensitive = if is_sensitive_aware_command(command) {
        let hs = resolve_effective_hide_sensitive(state, &auth.owner_code, device_id).await;
        if let Some(obj) = params.as_object_mut() {
            obj.insert("hide_sensitive".to_string(), json!(hs));
        }
        Some(hs)
    } else {
        None
    };

    let res = state
        .hub
        .send_command(
            &auth.owner_code,
            command,
            params,
            device_id,
            timeout,
            &auth.agent_name,
            auth.grant.as_ref(),
        )
        .await;
    match res {
        Ok(mut val) => {
            if let Some(hs) = hide_sensitive {
                app_settings::sanitize_device_response(command, &mut val, hs);
            }
            if !val.get("ok").and_then(|b| b.as_bool()).unwrap_or(false) {
                Err(apply_2fa_headers(
                    structured_error_response(&val),
                    auth.grant.as_ref(),
                ))
            } else {
                Ok(val)
            }
        }
        Err(HubError::Permission(msg)) => Err(apply_2fa_headers(
            json_err(
                StatusCode::FORBIDDEN,
                json!({"ok": false, "error": {"code": "forbidden", "message": msg}}),
            ),
            auth.grant.as_ref(),
        )),
        Err(HubError::NotFound(msg)) => Err(apply_2fa_headers(
            json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"ok": false, "error": {"code": "no_device", "message": msg}}),
            ),
            auth.grant.as_ref(),
        )),
        Err(HubError::Timeout(msg)) => Err(apply_2fa_headers(
            json_err(
                StatusCode::GATEWAY_TIMEOUT,
                json!({"ok": false, "error": {"code": "timeout", "message": msg}}),
            ),
            auth.grant.as_ref(),
        )),
        Err(HubError::Disconnected(msg)) => Err(apply_2fa_headers(
            json_err(
                StatusCode::BAD_GATEWAY,
                json!({"ok": false, "error": {"code": "disconnected", "message": msg}}),
            ),
            auth.grant.as_ref(),
        )),
    }
}

fn ok_json(val: Value, grant: Option<&TimedGrant>) -> Response {
    apply_2fa_headers((StatusCode::OK, Json(val)).into_response(), grant)
}

// ---------------------------------------------------------------------------
// Router Builder
// ---------------------------------------------------------------------------

pub fn build_router(state: Arc<AppState>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any)
        .expose_headers([
            HeaderName::from_static("x-custroll-2fa-mode"),
            HeaderName::from_static("x-custroll-2fa-remaining-seconds"),
            HeaderName::from_static("x-custroll-2fa-remaining"),
            HeaderName::from_static("x-custroll-2fa-expires-at"),
            HeaderName::from_static("x-custroll-2fa-notice"),
            HeaderName::from_static("mcp-session-id"),
        ]);

    let panic_layer = CatchPanicLayer::custom(|_err: Box<dyn std::any::Any + Send + 'static>| {
        tracing::error!("Caught panic inside HTTP request handler; isolating failure to this request.");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({
                "ok": false,
                "error": {
                    "code": "internal_error",
                    "message": "Internal server error"
                }
            })),
        )
            .into_response()
    });

    // Server update control routes live OUTSIDE CorsLayer so browsers NEVER receive CORS
    // approval or preflight permission for admin update endpoints.
    let local_admin_router = Router::new()
        .route("/api/server/update/status", get(api_server_update_status))
        .route("/api/server/update/check", post(api_server_update_check))
        .route("/api/server/update/bad-commits", delete(api_server_clear_bad_commits))
        .with_state(Arc::clone(&state));

    let public_api_router = Router::new()
        // WebSocket & ticket
        .route("/api/ws/ticket", post(api_issue_ws_ticket))
        .route("/ws/device", get(ws_device))
        // Pairing, codes, device revocation
        .route("/api/devices/pair", post(api_pair_device))
        .route("/api/devices/:device_id", delete(api_revoke_device))
        .route("/api/pairing/rotate", post(api_rotate_pairing))
        .route("/api/codes/new", post(api_new_code))
        .route("/api/codes/rotate", post(api_rotate_code))
        // 2FA & App Settings (device-only) & Audit
        .route("/api/settings", get(api_get_app_settings).post(api_set_app_settings))
        .route("/api/2fa/settings", get(api_get_2fa_settings).post(api_set_2fa_settings))
        .route("/api/2fa/respond", post(api_respond_2fa))
        .route("/api/2fa/rules/*rule_key", delete(api_revoke_single_2fa_rule))
        .route("/api/2fa/clear", post(api_clear_2fa_rules))
        .route("/api/2fa/status", get(api_2fa_status))
        .route("/api/audit", get(api_get_audit_log))
        // Health
        .route("/health", get(api_health))
        // HTML UI, Guide, Downloads & Version
        .route("/", get(landing_page))
        .route("/control", get(control_ui))
        .route("/control.js", get(control_js))
        .route("/agent-guide", get(agent_guide))
        .route("/api/version", get(api_version))
        .route("/download/apk", get(download_apk))
        .route("/api/windows/version", get(api_windows_version))
        .route("/download/windows", get(download_windows))
        // MCP Streamable HTTP
        .route("/mcp", post(mcp_post).get(mcp_get).delete(mcp_delete))
        .route("/mcp/", post(mcp_post).get(mcp_get).delete(mcp_delete))
        // Observation & Discovery
        .route("/api/devices", get(api_devices))
        .route("/api/about", get(api_about))
        .route("/api/device_info", get(api_device_info))
        .route("/api/notifications", get(api_notifications))
        .route("/api/toasts", get(api_toasts))
        .route("/api/state", get(api_state))
        .route("/api/foreground", get(api_state))
        .route("/api/packages", get(api_packages))
        .route("/api/find", get(api_find))
        .route("/api/screen", get(api_screen))
        .route("/api/tree", get(api_tree))
        .route("/api/wait", get(api_wait))
        .route("/api/screenshot", get(api_screenshot))
        // Actions, Input, Gestures, Clipboard, Batch
        .route("/api/click", post(api_click))
        .route("/api/tap", post(api_tap))
        .route("/api/type", post(api_type))
        .route(
            "/api/clipboard",
            get(api_clipboard_get)
                .post(api_clipboard_set)
                .delete(api_clipboard_clear),
        )
        .route("/api/paste", post(api_paste))
        .route("/api/open", post(api_open_file))
        .route("/api/open_url", post(api_open_url))
        .route("/api/scroll_until", post(api_scroll_until))
        .route("/api/batch", post(api_batch))
        .route("/api/key", post(api_key))
        .route("/api/reset", post(api_reset))
        .route("/api/force-stop", post(api_force_stop))
        .route("/api/swipe", post(api_swipe))
        .route("/api/action", post(api_action))
        .route("/api/launch", post(api_launch))
        .route("/api/hold_and_drag", post(api_hold_and_drag))
        .route("/api/gesture", post(api_gesture))
        // Two-way file relay
        .route("/api/files/upload", post(api_upload_file))
        .route("/api/files/upload_base64", post(api_upload_file_base64))
        .route("/api/files/fetch/:file_id", get(api_fetch_cached_file))
        .route("/api/files/list", get(api_list_files))
        .route("/api/files/push/:transfer_id", post(api_push_cached_file))
        .route("/api/files/pull", post(api_pull_file))
        // Incoming & scheduled calls
        .route("/api/call", post(api_call_user))
        .route("/api/call/audio", post(api_call_audio))
        .route("/api/calls", get(api_list_calls))
        .route("/api/calls/:call_id", delete(api_cancel_call))
        .layer(cors)
        .with_state(Arc::clone(&state));

    state.set_mcp_mounted(true);

    Router::new()
        .merge(local_admin_router)
        .merge(public_api_router)
        .layer(DefaultBodyLimit::max(72 * 1024 * 1024))
        .layer(panic_layer)
}

// ---------------------------------------------------------------------------
// WebSocket & Ticket
// ---------------------------------------------------------------------------

async fn api_issue_ws_ticket(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let dev = match require_device_cred(&state, peer, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    match state
        .code_store
        .issue_ws_ticket(&dev.device_id, WS_TICKET_TTL_SECONDS)
    {
        Ok(res) => Json(res).into_response(),
        Err(e) => json_err(StatusCode::NOT_FOUND, json!({"detail": e})),
    }
}

#[derive(Deserialize, Default)]
struct WsQuery {
    #[serde(default)]
    device_name: String,
    #[serde(default)]
    ticket: String,
}

async fn ws_device(
    ws: WebSocketUpgrade,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<WsQuery>,
) -> Response {
    let ip = client_ip_from(peer, &headers);
    if !state.rate_limiter.check_rate_limit(&ip) {
        return ws.on_upgrade(|mut socket| async move {
            let payload = json!({
                "type": "auth_error",
                "code": "locked_out",
                "retry_after_seconds": 60,
                "message": "Locked out: too many failed authentication attempts. Retry in 60s.",
            });
            let _ = socket.send(Message::Text(payload.to_string())).await;
            let _ = socket
                .send(Message::Close(Some(CloseFrame {
                    code: 4029,
                    reason: "Locked out: too many failed attempts".into(),
                })))
                .await;
        });
    }

    let ticket = q.ticket.trim().to_string();
    let dev_rec = if !ticket.is_empty() {
        state.code_store.consume_ws_ticket(&ticket)
    } else {
        let provided = extract_device_secret(&headers);
        let lock_rem = state.rate_limiter.get_code_lockout_remaining(&provided);
        if lock_rem > 0.0 {
            let retry_sec = (lock_rem as u64).max(1);
            return ws.on_upgrade(move |mut socket| async move {
                let payload = json!({
                    "type": "auth_error",
                    "code": "locked_out",
                    "retry_after_seconds": retry_sec,
                    "message": format!("Locked out due to failed attempts. Retry in {retry_sec}s."),
                });
                let _ = socket.send(Message::Text(payload.to_string())).await;
                let _ = socket
                    .send(Message::Close(Some(CloseFrame {
                        code: 4029,
                        reason: format!("Locked out ({retry_sec}s)").into(),
                    })))
                    .await;
            });
        }
        let verified = state.code_store.verify_device_secret(&provided);
        if verified.is_none() {
            state.rate_limiter.record_code_failure(&provided, None, None);
        }
        verified
    };

    let Some(dev) = dev_rec else {
        state.rate_limiter.record_failed_attempt(&ip);
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"detail": "Invalid or missing device credential / ticket"})),
        )
            .into_response();
    };

    let device_name = if !q.device_name.trim().is_empty() {
        q.device_name.trim().to_string()
    } else if !dev.label.is_empty() {
        dev.label.clone()
    } else {
        dev.device_id.clone()
    };

    ws.max_message_size(64 * 1024 * 1024)
        .on_upgrade(move |socket| handle_ws_connection(socket, state, dev, device_name))
}

async fn handle_ws_connection(
    socket: WebSocket,
    state: Arc<AppState>,
    dev: VerifiedDevice,
    device_name: String,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (tx, mut rx) = mpsc::channel::<Message>(ws_outbound_queue_cap());
    let (disconnect_tx, mut disconnect_rx) = tokio::sync::watch::channel(false);
    let writer_disconnect = disconnect_tx.clone();

    let writer_task = tokio::spawn(async move {
        let write_timeout = std::time::Duration::from_secs(15);
        while let Some(msg) = rx.recv().await {
            let is_close = matches!(msg, Message::Close(_));
            match tokio::time::timeout(write_timeout, ws_tx.send(msg)).await {
                Ok(Ok(())) => {
                    if is_close {
                        break;
                    }
                }
                Ok(Err(_)) | Err(_) => {
                    // Socket failed or stalled peer stopped reading -> tear down connection
                    let _ = writer_disconnect.send(true);
                    break;
                }
            }
        }
    });

    let tf_enabled = state
        .two_factor
        .is_enabled(&dev.owner_code, Some(&dev.device_id));
    let session = state
        .hub
        .register(
            &dev.owner_code,
            &dev.device_id,
            &device_name,
            tx.clone(),
            disconnect_tx,
            tf_enabled,
            "unknown",
            0,
            0,
        )
        .await;

    if let Some(notice) = state
        .updater
        .get_pending_update_notice(&dev.device_id, APP_VERSION)
    {
        if session.send_json(&notice).is_ok() {
            state.updater.mark_update_notice_delivered(&dev.device_id);
        }
    }

    loop {
        if *disconnect_rx.borrow() {
            break;
        }
        tokio::select! {
            res = disconnect_rx.changed() => {
                if res.is_err() || *disconnect_rx.borrow() {
                    break;
                }
            }
            next_msg = ws_rx.next() => {
                match next_msg {
                    Some(Ok(Message::Text(txt))) => {
                        if let Ok(val) = serde_json::from_str::<Value>(&txt) {
                            if val.is_object() {
                                if val.get("type").and_then(|v| v.as_str()) == Some("ping") {
                                    let _ = session.send_json(&json!({"type": "pong"}));
                                } else {
                                    state.hub.handle_incoming(&session, val, &state.two_factor);
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if tx.try_send(Message::Pong(p)).is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                }
            }
        }
    }

    state
        .hub
        .unregister(&dev.owner_code, &dev.device_id, session.conn_id, &state.two_factor)
        .await;
    writer_task.abort();
}

// ---------------------------------------------------------------------------
// Pairing, Codes, Device Revocation, 2FA (Device-Only), Audit
// ---------------------------------------------------------------------------

async fn api_pair_device(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = client_ip_from(peer, &headers);
    if !state.rate_limiter.check_rate_limit(&ip) {
        return lockout_err(
            60,
            "Too many invalid pairing attempts. Try again in 1 minute.".to_string(),
        );
    }
    let provided = extract_pairing_secret(&headers);
    if !state.code_store.verify_pairing_secret(&provided) {
        state.rate_limiter.record_failed_attempt(&ip);
        return json_err(
            StatusCode::UNAUTHORIZED,
            json!({"detail": "Invalid or missing server pairing secret"}),
        );
    }

    let parsed: Value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body).unwrap_or_else(|_| json!({}))
    };
    let label = parsed.get("label").and_then(|v| v.as_str()).unwrap_or("");
    let device_id = parsed
        .get("device_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());

    let paired = state.code_store.pair_device(label, device_id);
    state
        .two_factor
        .set_enabled(&paired.code, true, Some(&paired.device_id));
    state.audit_log.append(
        &paired.code,
        &paired.device_id,
        &ip,
        "POST /api/devices/pair",
        "device_paired",
        &paired.label,
        200,
        None,
    );

    Json(json!({
        "code": paired.code,
        "device_secret": paired.device_secret,
        "device_id": paired.device_id,
        "web_ui_url": format!("{}/control", state.public_base_url),
        "agent_guide_url": format!("{}/agent-guide", state.public_base_url),
        "mcp_url": format!("{}/mcp/", state.public_base_url),
        "note": "Keep device_secret private on this device. Give only the 8-character code to your AI agent.",
    }))
    .into_response()
}

async fn api_revoke_device(
    AxumPath(device_id): AxumPath<String>,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let dev = match require_device_cred(&state, peer, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    if dev.device_id != device_id {
        return json_err(
            StatusCode::FORBIDDEN,
            json!({"detail": "A device credential may only revoke its own device record."}),
        );
    }
    let Some(revoked) = state.code_store.revoke_device(&device_id) else {
        return json_err(
            StatusCode::NOT_FOUND,
            json!({"detail": format!("Device '{device_id}' not found")}),
        );
    };
    state
        .two_factor
        .on_device_revoked(&revoked.owner_code, &device_id);
    state.app_settings.on_device_revoked(&device_id);
    if !revoked.owner_code.is_empty() {
        state
            .hub
            .close_device_sessions(&revoked.owner_code, Some(&device_id), 4003, "Device revoked")
            .await;
    }
    let ip = client_ip_from(peer, &headers);
    let audit_owner = if revoked.owner_code.is_empty() {
        &dev.owner_code
    } else {
        &revoked.owner_code
    };
    state.audit_log.append(
        audit_owner,
        &device_id,
        &ip,
        &format!("DELETE /api/devices/{device_id}"),
        "device_unpaired",
        if dev.label.is_empty() {
            &dev.device_id
        } else {
            &dev.label
        },
        200,
        None,
    );
    Json(json!({
        "ok": true,
        "revoked": true,
        "device_id": device_id,
        "code_revoked": revoked.code_revoked,
        "tickets_killed": revoked.tickets_killed,
    }))
    .into_response()
}

async fn api_rotate_pairing(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let dev = match require_device_cred(&state, peer, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let ip = client_ip_from(peer, &headers);
    let parsed: Value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body).unwrap_or_else(|_| json!({}))
    };
    let hdr_secret = header_str(&headers, "x-custroll-pairing-secret");
    let body_secret = parsed
        .get("current_pairing_secret")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let provided = if !hdr_secret.is_empty() {
        hdr_secret
    } else {
        body_secret
    };
    if !state.code_store.verify_pairing_secret(&provided) {
        state.rate_limiter.record_failed_attempt(&ip);
        return json_err(
            StatusCode::UNAUTHORIZED,
            json!({"detail": "Current server pairing secret is required (via X-Custroll-Pairing-Secret header or current_pairing_secret body field)."}),
        );
    }

    let rot = state.code_store.rotate_pairing_secret(None);
    state.audit_log.append(
        &dev.owner_code,
        &dev.device_id,
        &ip,
        "POST /api/pairing/rotate",
        "pairing_secret_rotated",
        if dev.label.is_empty() {
            &dev.device_id
        } else {
            &dev.label
        },
        200,
        Some(json!({"env_updated": rot.env_updated})),
    );
    let abs = state
        .code_store
        .path
        .canonicalize()
        .unwrap_or_else(|_| state.code_store.path.clone());
    let mut resp = json!({
        "ok": true,
        "pairing_secret": rot.pairing_secret,
        "previous_invalidated": true,
        "env_updated": rot.env_updated,
        "codes_file": abs.to_string_lossy(),
    });
    if !rot.warning.is_empty() {
        resp["warning"] = json!(rot.warning);
    }
    Json(resp).into_response()
}

async fn api_new_code(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let dev = match require_device_cred(&state, peer, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let parsed: Value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body).unwrap_or_else(|_| json!({}))
    };
    let label = parsed.get("label").and_then(|v| v.as_str()).unwrap_or("");
    let (old_code, new_code) = match state.code_store.mint_code_for_device(&dev.device_id, label) {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::NOT_FOUND, json!({"detail": e})),
    };
    if !old_code.is_empty() {
        state.two_factor.on_code_rotated(&old_code, &new_code);
        state
            .hub
            .close_device_sessions(&old_code, None, 4002, "Code rotated")
            .await;
    }
    let ip = client_ip_from(peer, &headers);
    state.audit_log.append(
        &new_code,
        &dev.device_id,
        &ip,
        "POST /api/codes/new",
        "code_rotated",
        if dev.label.is_empty() {
            &dev.device_id
        } else {
            &dev.label
        },
        200,
        None,
    );
    Json(json!({
        "code": new_code,
        "device_id": dev.device_id,
        "web_ui_url": format!("{}/control", state.public_base_url),
        "agent_guide_url": format!("{}/agent-guide", state.public_base_url),
        "mcp_url": format!("{}/mcp/", state.public_base_url),
        "note": "Give only this 8-character code to your AI agent. Devices are strictly isolated per code.",
    }))
    .into_response()
}

async fn api_rotate_code(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let dev = match require_device_cred(&state, peer, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let (old_code, new_code) = match state.code_store.mint_code_for_device(&dev.device_id, "") {
        Ok(v) => v,
        Err(e) => return json_err(StatusCode::NOT_FOUND, json!({"detail": e})),
    };
    state.two_factor.on_code_rotated(&old_code, &new_code);
    state
        .hub
        .close_device_sessions(&old_code, None, 4002, "Code rotated")
        .await;
    let ip = client_ip_from(peer, &headers);
    state.audit_log.append(
        &new_code,
        &dev.device_id,
        &ip,
        "POST /api/codes/rotate",
        "code_rotated",
        if dev.label.is_empty() {
            &dev.device_id
        } else {
            &dev.label
        },
        200,
        None,
    );
    Json(json!({"old_code": old_code, "code": new_code, "revoked": true})).into_response()
}

#[derive(Deserialize)]
struct AppSettingsReq {
    #[serde(default)]
    auto_update_enabled: Option<bool>,
    #[serde(default)]
    hide_sensitive: Option<bool>,
}

async fn api_get_app_settings(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let dev = match require_device_cred(&state, peer, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    Json(json!({
        "ok": true,
        "device_id": dev.device_id,
        "auto_update_enabled": state.updater.is_enabled(),
        "hide_sensitive": state.app_settings.is_hide_sensitive(&dev.device_id),
    }))
    .into_response()
}

async fn api_set_app_settings(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<AppSettingsReq>,
) -> Response {
    let dev = match require_device_cred(&state, peer, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let ip = client_ip_from(peer, &headers);
    let actor = if dev.label.is_empty() {
        dev.device_id.clone()
    } else {
        dev.label.clone()
    };

    if let Some(auto_upd) = req.auto_update_enabled {
        let updater = Arc::clone(&state.updater);
        let _ = tokio::task::spawn_blocking(move || updater.set_enabled(auto_upd)).await;
        state.audit_log.append(
            &dev.owner_code,
            &dev.device_id,
            &ip,
            "POST /api/settings",
            if auto_upd {
                "auto_update_enabled"
            } else {
                "auto_update_disabled"
            },
            &actor,
            200,
            Some(json!({"auto_update_enabled": auto_upd})),
        );
        state
            .hub
            .broadcast_all(&json!({
                "type": "settings_updated",
                "auto_update_enabled": auto_upd,
            }))
            .await;
    }

    if let Some(hide_sens) = req.hide_sensitive {
        let settings = Arc::clone(&state.app_settings);
        let did_clone = dev.device_id.clone();
        let _ = tokio::task::spawn_blocking(move || {
            settings.set_hide_sensitive(&did_clone, hide_sens);
        })
        .await;
        state.audit_log.append(
            &dev.owner_code,
            &dev.device_id,
            &ip,
            "POST /api/settings",
            if hide_sens {
                "hide_sensitive_enabled"
            } else {
                "hide_sensitive_disabled"
            },
            &actor,
            200,
            Some(json!({"hide_sensitive": hide_sens})),
        );
        state
            .hub
            .send_to_device(
                &dev.owner_code,
                &dev.device_id,
                &json!({
                    "type": "settings_updated",
                    "hide_sensitive": hide_sens,
                }),
            )
            .await;
    }

    Json(json!({
        "ok": true,
        "device_id": dev.device_id,
        "auto_update_enabled": state.updater.is_enabled(),
        "hide_sensitive": state.app_settings.is_hide_sensitive(&dev.device_id),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct TwoFactorSettingsReq {
    enabled: bool,
}

#[derive(Deserialize)]
struct TwoFactorRespondReq {
    challenge_id: String,
    decision: String,
    #[serde(default)]
    duration_value: Option<i64>,
    #[serde(default)]
    duration_unit: String,
}

async fn api_get_2fa_settings(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let dev = match require_device_cred(&state, peer, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let rules = state.two_factor.list_rules(&dev.owner_code);
    Json(json!({
        "ok": true,
        "enabled": state.two_factor.is_enabled(&dev.owner_code, Some(&dev.device_id)),
        "device_id": dev.device_id,
        "rules_count": rules.len(),
        "rules": rules,
    }))
    .into_response()
}

async fn api_set_2fa_settings(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<TwoFactorSettingsReq>,
) -> Response {
    let dev = match require_device_cred(&state, peer, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    state
        .two_factor
        .set_enabled(&dev.owner_code, req.enabled, Some(&dev.device_id));
    state
        .hub
        .set_device_two_factor(&dev.owner_code, req.enabled, Some(&dev.device_id))
        .await;
    Json(json!({
        "ok": true,
        "enabled": state.two_factor.is_enabled(&dev.owner_code, Some(&dev.device_id)),
        "device_id": dev.device_id,
    }))
    .into_response()
}

async fn api_respond_2fa(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<TwoFactorRespondReq>,
) -> Response {
    let dev = match require_device_cred(&state, peer, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let res = state.two_factor.resolve_challenge(
        &dev.owner_code,
        &req.challenge_id,
        &req.decision,
        req.duration_value,
        &req.duration_unit,
    );
    if !res.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        let msg = res
            .get("error")
            .and_then(|v| v.as_str())
            .unwrap_or("Invalid 2FA response");
        return json_err(StatusCode::BAD_REQUEST, json!({"detail": msg}));
    }
    Json(res).into_response()
}

async fn api_revoke_single_2fa_rule(
    AxumPath(rule_key): AxumPath<String>,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let dev = match require_device_cred(&state, peer, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    if !state.two_factor.revoke_rule(&dev.owner_code, &rule_key) {
        return json_err(StatusCode::NOT_FOUND, json!({"detail": "Approval rule not found"}));
    }
    Json(json!({"ok": true, "revoked": true, "rule_key": rule_key})).into_response()
}

async fn api_clear_2fa_rules(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let dev = match require_device_cred(&state, peer, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let cleared = state.two_factor.clear_rules(&dev.owner_code);
    Json(json!({"ok": true, "cleared": cleared})).into_response()
}

async fn api_2fa_status(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    api_get_2fa_settings(State(state), ConnectInfo(peer), headers).await
}

#[derive(Deserialize, Default)]
struct AuditQuery {
    #[serde(default = "default_50")]
    limit: usize,
}
fn default_50() -> usize {
    50
}

async fn api_get_audit_log(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Response {
    let dev = match require_device_cred(&state, peer, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let entries = state
        .audit_log
        .read_recent_async(String::new(), q.limit.clamp(1, 200), dev.device_id)
        .await;
    Json(json!({"ok": true, "count": entries.len(), "entries": entries})).into_response()
}

// ---------------------------------------------------------------------------
// Health & Auto-Updater Endpoints
// ---------------------------------------------------------------------------

pub async fn evaluate_health_checks(state: &Arc<AppState>) -> (bool, Value) {
    let code_store = Arc::clone(&state.code_store);
    let audit_log = Arc::clone(&state.audit_log);
    let (codes_ok, codes_msg, audit_ok) = tokio::task::spawn_blocking(move || {
        let (c_ok, c_msg) = code_store.check_storage_health();
        let a_ok = audit_log.is_alive();
        (c_ok, c_msg, a_ok)
    })
    .await
    .unwrap_or_else(|e| (false, format!("health probe task failed: {e}"), false));

    let (updater_ok, updater_msg) = state.updater.is_healthy();
    let hub_ok = state.hub.ping_health(1.0).await;
    let (mcp_ok, mcp_msg) = mcp::self_check(state).await;

    let all_ok = codes_ok && audit_ok && updater_ok && hub_ok && mcp_ok;
    let checks = json!({
        "codes_store": {"ok": codes_ok, "detail": codes_msg},
        "audit_writer": {"ok": audit_ok, "detail": if audit_ok { "alive" } else { "writer thread not alive or unresponsive" }},
        "updater_task": {"ok": updater_ok, "detail": updater_msg},
        "device_hub": {"ok": hub_ok, "detail": if hub_ok { "responsive" } else { "hub lock unresponsive" }},
        "mcp_mount": {"ok": mcp_ok, "detail": mcp_msg},
    });
    (all_ok, checks)
}

async fn api_health(State(state): State<Arc<AppState>>) -> Response {
    let (all_ok, checks) = evaluate_health_checks(&state).await;
    let updater = Arc::clone(&state.updater);
    let server_dir = state.server_dir.clone();
    let auto_update_status = tokio::task::spawn_blocking(move || {
        if all_ok {
            boot_sentinel::clear_boot_sentinel(&server_dir);
        }
        updater.status()
    })
    .await
    .unwrap_or_else(|_| json!({}));

    if all_ok {
        return Json(json!({
            "status": "ok",
            "version": APP_VERSION,
            "runtime": "rust",
            "connected_devices": state.hub.total_connected().await,
            "isolation": "per-8-char-code",
            "mcp_endpoint": "/mcp/",
            "rest_endpoint": "/api",
            "web_ui": "/control",
            "landing_page": "/",
            "checks": checks,
            "auto_update": auto_update_status,
        }))
        .into_response();
    }
    let failed: Vec<String> = checks
        .as_object()
        .map(|m| {
            m.iter()
                .filter(|(_, v)| !v.get("ok").and_then(|b| b.as_bool()).unwrap_or(false))
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default();
    json_err(
        StatusCode::SERVICE_UNAVAILABLE,
        json!({
            "status": "unhealthy",
            "version": APP_VERSION,
            "failed_checks": failed,
            "checks": checks,
            "auto_update": auto_update_status,
        }),
    )
}

async fn api_server_update_status(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require_local_admin_request(&state, peer, &headers, false) {
        return r;
    }
    let updater = Arc::clone(&state.updater);
    let mut st = tokio::task::spawn_blocking(move || updater.status())
        .await
        .unwrap_or_else(|_| json!({}));
    if let Some(obj) = st.as_object_mut() {
        obj.insert("ok".to_string(), json!(true));
    }
    no_store_admin_json(st)
}

async fn api_server_update_check(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = require_local_admin_request(&state, peer, &headers, true) {
        return r;
    }
    no_store_admin_json(state.updater.check_and_update(true).await)
}

#[derive(Deserialize, Default)]
struct ClearBadQuery {
    #[serde(default)]
    commit: String,
}

async fn api_server_clear_bad_commits(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<ClearBadQuery>,
) -> Response {
    if let Err(r) = require_local_admin_request(&state, peer, &headers, true) {
        return r;
    }
    let updater = Arc::clone(&state.updater);
    let commit = q.commit;
    let (cleared, remaining) = tokio::task::spawn_blocking(move || {
        let cleared = updater.clear_bad_commits(&commit);
        let remaining: Vec<String> = updater.load_bad_commits().into_iter().collect();
        (cleared, remaining)
    })
    .await
    .unwrap_or_else(|_| (Vec::new(), Vec::new()));
    no_store_admin_json(json!({"ok": true, "cleared": cleared, "remaining": remaining}))
}

// ---------------------------------------------------------------------------
// HTML UI, Guide, Downloads & Version
// ---------------------------------------------------------------------------

async fn read_version_name(state: &AppState, filename: &str) -> String {
    let p = state.server_dir.join(filename);
    if let Ok(raw) = tokio::fs::read_to_string(&p).await {
        if let Ok(v) = serde_json::from_str::<Value>(&raw) {
            if let Some(vn) = v.get("version_name").and_then(|x| x.as_str()) {
                return vn.to_string();
            }
        }
    }
    APP_VERSION.to_string()
}

async fn landing_page(State(state): State<Arc<AppState>>) -> Response {
    let p = state.static_dir.join("landing.html");
    let mut html = tokio::fs::read_to_string(&p)
        .await
        .unwrap_or_else(|_| "<h1>Custroll</h1>".to_string());
    let win_ver = read_version_name(&state, "windows_version.json").await;
    let and_ver = read_version_name(&state, "version.json").await;
    html = html.replace("{{WINDOWS_VERSION}}", &win_ver);
    html = html.replace("{{ANDROID_VERSION}}", &and_ver);
    html = html.replace("{{GITHUB_REPO}}", &state.github_repo);
    Html(html).into_response()
}

async fn control_ui(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let ip = client_ip_from(peer, &headers);
    if !state.rate_limiter.check_rate_limit(&ip) {
        return lockout_err(
            60,
            "Too many invalid code attempts. Try again in 1 minute.".to_string(),
        );
    }
    let raw = extract_code(&headers);
    let mut grant = None;
    if !raw.is_empty() {
        let lock_rem = state.rate_limiter.get_code_lockout_remaining(&raw);
        if lock_rem > 0.0 {
            let retry = (lock_rem as u64).max(1);
            return lockout_err(
                retry,
                format!("Code temporarily locked. Retry in {retry}s."),
            );
        }
        let Some(valid) = state.code_store.is_valid(&raw) else {
            state.rate_limiter.record_failed_attempt(&ip);
            state.rate_limiter.record_code_failure(&raw, None, None);
            return json_err(
                StatusCode::UNAUTHORIZED,
                json!({"detail": "Invalid 8-character pairing code"}),
            );
        };
        match enforce_2fa(&state, peer, &headers, "GET", "/control", "GET /control", &valid, None).await {
            Ok(g) => grant = g,
            Err(r) => return r,
        }
    }
    let p = state.static_dir.join("control.html");
    let html = tokio::fs::read_to_string(&p)
        .await
        .unwrap_or_else(|_| "<h1>Custroll Control</h1>".to_string());
    let mut resp = Html(html).into_response();
    let h = resp.headers_mut();
    h.insert(
        HeaderName::from_static("x-robots-tag"),
        HeaderValue::from_static("noindex, nofollow"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        ),
    );
    apply_2fa_headers(resp, grant.as_ref())
}

async fn control_js(State(state): State<Arc<AppState>>) -> Response {
    let p = state.static_dir.join("control.js");
    match tokio::fs::read_to_string(&p).await {
        Ok(js) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/javascript; charset=utf-8"),
                (header::CACHE_CONTROL, "no-store"),
                (HeaderName::from_static("x-content-type-options"), "nosniff"),
            ],
            js,
        )
            .into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn api_version(State(state): State<Arc<AppState>>) -> Response {
    let gh_apk_url = format!(
        "https://github.com/{}/releases/latest/download/custroll.apk",
        state.github_repo
    );
    let vf = state.server_dir.join("version.json");
    if let Ok(raw) = tokio::fs::read_to_string(&vf).await {
        if let Ok(mut v) = serde_json::from_str::<Value>(&raw) {
            if let Some(obj) = v.as_object_mut() {
                obj.entry("apk_url".to_string())
                    .or_insert_with(|| json!(gh_apk_url));
            }
            return Json(v).into_response();
        }
    }
    Json(json!({
        "version_code": 18,
        "version_name": APP_VERSION,
        "apk_url": gh_apk_url,
        "notes": "Custroll for Android — updates are delivered via GitHub Releases.",
    }))
    .into_response()
}

async fn download_apk(State(state): State<Arc<AppState>>) -> Response {
    let mut p = state.server_dir.join("custroll.apk");
    if !tokio::fs::try_exists(&p).await.unwrap_or(false) {
        p = state.server_dir.join("android-ai-bridge-debug.apk");
    }
    if let Ok(bytes) = tokio::fs::read(&p).await {
        return (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/vnd.android.package-archive"),
                (header::CONTENT_DISPOSITION, "attachment; filename=\"custroll.apk\""),
            ],
            bytes,
        )
            .into_response();
    }
    Redirect::temporary(&format!(
        "https://github.com/{}/releases/latest/download/custroll.apk",
        state.github_repo
    ))
    .into_response()
}

async fn api_windows_version(State(state): State<Arc<AppState>>) -> Response {
    let gh_exe_url = format!(
        "https://github.com/{}/releases/latest/download/Custroll.exe",
        state.github_repo
    );
    let vf = state.server_dir.join("windows_version.json");
    if let Ok(raw) = tokio::fs::read_to_string(&vf).await {
        if let Ok(mut v) = serde_json::from_str::<Value>(&raw) {
            if let Some(obj) = v.as_object_mut() {
                obj.entry("exe_url".to_string())
                    .or_insert_with(|| json!(gh_exe_url));
            }
            return Json(v).into_response();
        }
    }
    Json(json!({
        "version_code": 22,
        "version_name": APP_VERSION,
        "exe_url": gh_exe_url,
        "notes": "Custroll for Windows — updates are delivered via GitHub Releases.",
    }))
    .into_response()
}

async fn download_windows(State(state): State<Arc<AppState>>) -> Response {
    let p = state.server_dir.join("Custroll.exe");
    if let Ok(bytes) = tokio::fs::read(&p).await {
        return (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (header::CONTENT_DISPOSITION, "attachment; filename=\"Custroll.exe\""),
            ],
            bytes,
        )
            .into_response();
    }
    Redirect::temporary(&format!(
        "https://github.com/{}/releases/latest/download/Custroll.exe",
        state.github_repo
    ))
    .into_response()
}

async fn agent_guide(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "GET", "/agent-guide", None).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let base = public_base_url_from(&state, &headers);
    let owner_code = &auth.owner_code;
    let grant_banner = auth
        .grant
        .as_ref()
        .map(|g| format!("> {}\n\n", g.notice))
        .unwrap_or_default();
    let guide = format!(
        "{grant_banner}# Custroll v{APP_VERSION} — Agent Control Guide\n\n\
Base URL: {base}\n\
Pairing Code: {owner_code}\n\
Auth Header: Authorization: Bearer {owner_code} (never pass the code in URL query strings)\n\n\
## Coordinate & Node ID Semantics (IMPORTANT)\n\
- All coordinates (x, y) and bounds [left, top, right, bottom] are **raw device pixels**,\n  origin **(0, 0) at top-left**, in the **current screen rotation**, **unscaled**.\n\
- **Node IDs are positional per read** — always re-read `/api/screen` or `/api/tree` after an action.\n\
- Call `GET /api/about` first to learn exact screen_width, screen_height, density_dpi, rotation, and capabilities.\n\
- Prefer **text-first observation** (`GET /api/screen?format=text`) + **node clicks** (`POST /api/click`) + **deterministic waits** (`GET /api/wait`).\n\n\
## Browser Control\n\
Open: {base}/control (enter your 8-character code in the page input)\n\n\
## REST API Reference\n\
- `GET {base}/api/about`, `/api/devices`, `/api/screen?format=text`, `/api/find?text=...`, `/api/tree`, `/api/state`, `/api/packages`, `/api/device_info`, `/api/notifications`, `/api/toasts`, `/api/screenshot`, `/api/wait`\n\
- `POST {base}/api/click`, `/api/tap`, `/api/type`, `/api/clipboard`, `/api/paste`, `/api/scroll_until`, `/api/open`, `/api/open_url`, `/api/swipe`, `/api/hold_and_drag`, `/api/gesture`, `/api/action`, `/api/launch`, `/api/batch`, `/api/reset`, `/api/key`, `/api/force-stop`\n\
- `POST {base}/api/call`, `/api/call/audio`, `GET /api/calls`, `DELETE /api/calls/{{call_id}}`\n\
- `POST {base}/api/files/upload`, `/api/files/upload_base64`, `GET /api/files/list`, `POST /api/files/pull`\n\n\
## MCP Endpoint\n\
Streamable HTTP URL: {base}/mcp/\n\
Header: Authorization: Bearer {owner_code}\n"
    );
    let resp = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
        guide,
    )
        .into_response();
    apply_2fa_headers(resp, auth.grant.as_ref())
}

// ---------------------------------------------------------------------------
// Streamable HTTP MCP Endpoint (/mcp & /mcp/)
// ---------------------------------------------------------------------------

async fn mcp_auth(
    state: &Arc<AppState>,
    peer: SocketAddr,
    headers: &HeaderMap,
    method: &str,
    device_id: Option<&str>,
) -> Result<AgentAuth, Response> {
    let ip = client_ip_from(peer, headers);
    if !state.rate_limiter.check_rate_limit(&ip) {
        return Err(json_err(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"detail": "Too many invalid attempts"}),
        ));
    }
    let raw = extract_code(headers);
    let lock_rem = state.rate_limiter.get_code_lockout_remaining(&raw);
    if lock_rem > 0.0 {
        return Err(json_err(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"detail": format!("Code temporarily locked. Retry in {}s.", lock_rem as u64)}),
        ));
    }
    let Some(valid) = state.code_store.is_valid(&raw) else {
        state.rate_limiter.record_failed_attempt(&ip);
        state.rate_limiter.record_code_failure(&raw, None, None);
        return Err(json_err(
            StatusCode::UNAUTHORIZED,
            json!({"detail": "Invalid or missing 8-character pairing code for /mcp"}),
        ));
    };
    let ep = format!("MCP {method} /mcp/");
    let grant = match enforce_2fa(state, peer, headers, method, "/mcp/", &ep, &valid, device_id).await {
        Ok(g) => g,
        Err(resp) => {
            // Match Python MCP middleware response shape: {"detail": msg, "code": code}
            return Err(resp);
        }
    };
    Ok(AgentAuth {
        owner_code: valid,
        agent_name: extract_agent_name(headers),
        grant,
    })
}

#[derive(Deserialize, Default)]
struct DevQuery {
    device_id: Option<String>,
}

async fn mcp_post(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<DevQuery>,
    Json(body): Json<Value>,
) -> Response {
    let auth = match mcp_auth(&state, peer, &headers, "POST", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let base_url = public_base_url_from(&state, &headers);
    let is_init = body.get("method").and_then(|v| v.as_str()) == Some("initialize");
    let reply = mcp::handle_jsonrpc(
        &state,
        &auth.owner_code,
        &auth.agent_name,
        &base_url,
        auth.grant.as_ref(),
        body,
    )
    .await;

    let Some(rpc_val) = reply else {
        return apply_2fa_headers(StatusCode::ACCEPTED.into_response(), auth.grant.as_ref());
    };

    let accept = header_str(&headers, "accept").to_lowercase();
    let sse_only = accept.contains("text/event-stream") && !accept.contains("application/json");
    let mut resp = if sse_only {
        let sse = format!("event: message\ndata: {}\n\n", rpc_val);
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/event-stream")],
            sse,
        )
            .into_response()
    } else {
        (StatusCode::OK, Json(rpc_val)).into_response()
    };
    if is_init {
        if let Ok(v) = HeaderValue::from_str(&Uuid::new_v4().simple().to_string()) {
            resp.headers_mut()
                .insert(HeaderName::from_static("mcp-session-id"), v);
        }
    }
    apply_2fa_headers(resp, auth.grant.as_ref())
}

async fn mcp_get(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<DevQuery>,
) -> Response {
    if let Err(r) = mcp_auth(&state, peer, &headers, "GET", q.device_id.as_deref()).await {
        return r;
    }
    StatusCode::METHOD_NOT_ALLOWED.into_response()
}

async fn mcp_delete(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<DevQuery>,
) -> Response {
    if let Err(r) = mcp_auth(&state, peer, &headers, "DELETE", q.device_id.as_deref()).await {
        return r;
    }
    StatusCode::OK.into_response()
}

// ---------------------------------------------------------------------------
// Observation & Discovery REST Endpoints
// ---------------------------------------------------------------------------

async fn api_devices(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "GET", "/api/devices", None).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let devices = state.hub.list_devices(&auth.owner_code).await;
    let mut out = json!({"code": auth.owner_code, "devices": devices});
    attach_grant_if_timed(&mut out, auth.grant.as_ref());
    ok_json(out, auth.grant.as_ref())
}

async fn api_about(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<DevQuery>,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "GET", "/api/about", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match run_device_cmd(&state, &auth, "about", json!({}), q.device_id.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_device_info(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<DevQuery>,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "GET", "/api/device_info", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match run_device_cmd(&state, &auth, "device_info", json!({}), q.device_id.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

#[derive(Deserialize, Default)]
struct NotifQuery {
    #[serde(default)]
    package: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    since_ms: i64,
    #[serde(default = "default_50")]
    limit: usize,
    device_id: Option<String>,
}

async fn api_notifications(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<NotifQuery>,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "GET", "/api/notifications", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match run_device_cmd(
        &state,
        &auth,
        "notifications",
        json!({"package": q.package, "q": q.q, "since_ms": q.since_ms.max(0), "limit": q.limit.clamp(1, 100)}),
        q.device_id.as_deref(),
        20.0,
    )
    .await
    {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_toasts(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<NotifQuery>,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "GET", "/api/toasts", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match run_device_cmd(
        &state,
        &auth,
        "toasts",
        json!({"package": q.package, "q": q.q, "since_ms": q.since_ms.max(0), "limit": q.limit.clamp(1, 50)}),
        q.device_id.as_deref(),
        20.0,
    )
    .await
    {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_state(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<DevQuery>,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "GET", "/api/state", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match run_device_cmd(&state, &auth, "state", json!({}), q.device_id.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

#[derive(Deserialize, Default)]
struct PackagesQuery {
    #[serde(default)]
    q: String,
    device_id: Option<String>,
}

async fn api_packages(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<PackagesQuery>,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "GET", "/api/packages", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match run_device_cmd(&state, &auth, "packages", json!({"q": q.q}), q.device_id.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct FindQuery {
    text: String,
    #[serde(default)]
    exact: bool,
    #[serde(default)]
    filter: String,
    #[serde(default)]
    package: String,
    #[serde(default)]
    exclude_packages: String,
    device_id: Option<String>,
}

async fn api_find(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<FindQuery>,
) -> Response {
    if q.text.is_empty() {
        return json_err(StatusCode::UNPROCESSABLE_ENTITY, json!({"detail": "text must not be empty"}));
    }
    let auth = match require_agent(&state, peer, &headers, "GET", "/api/find", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match run_device_cmd(
        &state,
        &auth,
        "find",
        json!({
            "text": q.text,
            "exact": q.exact,
            "filter": q.filter,
            "package": q.package,
            "exclude_packages": q.exclude_packages,
        }),
        q.device_id.as_deref(),
        20.0,
    )
    .await
    {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

#[derive(Deserialize, Default)]
struct ScreenQuery {
    device_id: Option<String>,
    format: Option<String>,
    #[serde(default)]
    full: bool,
    #[serde(default)]
    filter: String,
    #[serde(default)]
    exclude_packages: String,
}

async fn api_screen(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<ScreenQuery>,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "GET", "/api/screen", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let fmt = q.format.as_deref().unwrap_or("text");
    let res = match run_device_cmd(
        &state,
        &auth,
        "screen",
        json!({"full": q.full, "filter": q.filter, "exclude_packages": q.exclude_packages}),
        q.device_id.as_deref(),
        20.0,
    )
    .await
    {
        Ok(v) => v,
        Err(r) => return r,
    };
    if fmt == "text" {
        let txt = mcp::format_tree_text(&res, auth.grant.as_ref());
        let resp = (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            txt,
        )
            .into_response();
        apply_2fa_headers(resp, auth.grant.as_ref())
    } else {
        ok_json(res, auth.grant.as_ref())
    }
}

async fn api_tree(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<ScreenQuery>,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "GET", "/api/tree", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let fmt = q.format.as_deref().unwrap_or("json");
    let res = match run_device_cmd(
        &state,
        &auth,
        "get_tree",
        json!({"full": q.full, "filter": q.filter, "exclude_packages": q.exclude_packages}),
        q.device_id.as_deref(),
        20.0,
    )
    .await
    {
        Ok(v) => v,
        Err(r) => return r,
    };
    if fmt == "text" {
        let txt = mcp::format_tree_text(&res, auth.grant.as_ref());
        let resp = (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            txt,
        )
            .into_response();
        apply_2fa_headers(resp, auth.grant.as_ref())
    } else {
        ok_json(res, auth.grant.as_ref())
    }
}

#[derive(Deserialize)]
struct WaitQuery {
    #[serde(default = "default_idle")]
    until: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    since: String,
    #[serde(default)]
    package: String,
    #[serde(default)]
    since_ms: i64,
    #[serde(default = "default_5000")]
    timeout_ms: i64,
    #[serde(default = "default_500")]
    idle_ms: i64,
    device_id: Option<String>,
}
fn default_idle() -> String { "idle".to_string() }
fn default_5000() -> i64 { 5000 }
fn default_500() -> i64 { 500 }

async fn api_wait(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<WaitQuery>,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "GET", "/api/wait", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let tms = q.timeout_ms.clamp(100, 30000);
    match run_device_cmd(
        &state,
        &auth,
        "wait",
        json!({
            "until": q.until,
            "value": q.value,
            "since": q.since,
            "package": q.package,
            "since_ms": q.since_ms.max(0),
            "timeout_ms": tms,
            "idle_ms": q.idle_ms.clamp(100, 5000),
        }),
        q.device_id.as_deref(),
        (tms as f64 / 1000.0) + 10.0,
    )
    .await
    {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

#[derive(Deserialize)]
struct ScreenshotQuery {
    device_id: Option<String>,
    #[serde(default = "default_75")]
    quality: i64,
    #[serde(default = "default_1080")]
    max_width: i64,
    #[serde(default)]
    scale: f64,
    #[serde(default)]
    region: String,
    #[serde(default = "default_jpeg")]
    format: String,
    #[serde(default = "default_true")]
    grid: bool,
    #[serde(default)]
    raw: bool,
}
fn default_75() -> i64 { 75 }
fn default_1080() -> i64 { 1080 }
fn default_jpeg() -> String { "jpeg".to_string() }
fn default_true() -> bool { true }

async fn api_screenshot(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<ScreenshotQuery>,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "GET", "/api/screenshot", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let res = match run_device_cmd(
        &state,
        &auth,
        "screenshot",
        json!({
            "quality": q.quality.clamp(10, 100),
            "max_width": q.max_width.clamp(160, 2160),
            "scale": q.scale.clamp(0.0, 1.0),
            "region": q.region,
            "format": q.format,
            "grid": q.grid,
        }),
        q.device_id.as_deref(),
        25.0,
    )
    .await
    {
        Ok(v) => v,
        Err(r) => return r,
    };
    if q.raw {
        let empty = json!({});
        let data = res.get("data").unwrap_or(&empty);
        let b64 = data.get("image_base64").and_then(|v| v.as_str()).unwrap_or("");
        let img_bytes = B64.decode(b64.as_bytes()).unwrap_or_default();
        let mime = data
            .get("mime_type")
            .and_then(|v| v.as_str())
            .unwrap_or("image/jpeg");
        let mut resp = (StatusCode::OK, img_bytes).into_response();
        let h = resp.headers_mut();
        if let Ok(v) = HeaderValue::from_str(mime) {
            h.insert(header::CONTENT_TYPE, v);
        }
        let pairs = [
            ("x-screen-width", data.get("screen_width").map(|v| v.to_string()).unwrap_or_else(|| "0".to_string())),
            ("x-screen-height", data.get("screen_height").map(|v| v.to_string()).unwrap_or_else(|| "0".to_string())),
            ("x-image-width", data.get("image_width").map(|v| v.to_string()).unwrap_or_else(|| "0".to_string())),
            ("x-image-height", data.get("image_height").map(|v| v.to_string()).unwrap_or_else(|| "0".to_string())),
            ("x-scale-x", data.get("scale_x").map(|v| v.to_string()).unwrap_or_else(|| "1.0".to_string())),
            ("x-scale-y", data.get("scale_y").map(|v| v.to_string()).unwrap_or_else(|| "1.0".to_string())),
        ];
        for (k, val) in pairs {
            if let (Ok(hn), Ok(hv)) = (HeaderName::from_bytes(k.as_bytes()), HeaderValue::from_str(&val)) {
                h.insert(hn, hv);
            }
        }
        return apply_2fa_headers(resp, auth.grant.as_ref());
    }
    ok_json(res, auth.grant.as_ref())
}

// ---------------------------------------------------------------------------
// Actions, Input, Gestures, Clipboard, Batch
// ---------------------------------------------------------------------------

fn attach_thumb(params: &mut Value, req: &Value) {
    if req.get("thumbnail").and_then(|v| v.as_bool()).unwrap_or(false) {
        params["thumbnail"] = json!(true);
        let scale = req.get("thumbnail_scale").and_then(|v| v.as_f64()).unwrap_or(0.35).clamp(0.1, 0.9);
        let qual = req.get("thumbnail_quality").and_then(|v| v.as_i64()).unwrap_or(55).clamp(10, 95);
        params["thumbnail_scale"] = json!(scale);
        params["thumbnail_quality"] = json!(qual);
    }
}

fn req_dev_id(v: &Value) -> Option<&str> {
    v.get("device_id").and_then(|x| x.as_str()).filter(|s| !s.is_empty())
}

async fn api_click(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/click", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let mut p = json!({
        "long_click": req.get("long_click").and_then(|v| v.as_bool()).unwrap_or(false),
        "exact": req.get("exact").and_then(|v| v.as_bool()).unwrap_or(false),
        "fast": req.get("fast").and_then(|v| v.as_bool()).unwrap_or(false),
        "verify": req.get("verify").and_then(|v| v.as_bool()).unwrap_or(true),
    });
    for k in ["node_id", "index", "window_id", "tree_generation"] {
        if let Some(v) = req.get(k).and_then(|x| x.as_i64()) { p[k] = json!(v); }
    }
    for k in ["key", "text", "filter", "package"] {
        if let Some(v) = req.get(k).and_then(|x| x.as_str()).filter(|s| !s.is_empty()) { p[k] = json!(v); }
    }
    attach_thumb(&mut p, &req);
    let timeout = req.get("timeout_ms").and_then(|v| v.as_f64()).unwrap_or(20000.0).clamp(500.0, 60000.0) / 1000.0;
    match run_device_cmd(&state, &auth, "click", p, did.as_deref(), timeout).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_tap(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/tap", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let (Some(x), Some(y)) = (req.get("x").and_then(|v| v.as_f64()), req.get("y").and_then(|v| v.as_f64())) else {
        return json_err(StatusCode::UNPROCESSABLE_ENTITY, json!({"detail": "x and y are required"}));
    };
    let mut p = json!({
        "x": x,
        "y": y,
        "coord_space": req.get("coord_space").and_then(|v| v.as_str()).unwrap_or("raw"),
        "long_click": req.get("long_click").and_then(|v| v.as_bool()).unwrap_or(false),
        "fast": req.get("fast").and_then(|v| v.as_bool()).unwrap_or(false),
        "verify": req.get("verify").and_then(|v| v.as_bool()).unwrap_or(true),
    });
    if let Some(tg) = req.get("tree_generation").and_then(|v| v.as_i64()) { p["tree_generation"] = json!(tg); }
    attach_thumb(&mut p, &req);
    match run_device_cmd(&state, &auth, "tap", p, did.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_type(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/type", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(text) = req.get("text").and_then(|v| v.as_str()) else {
        return json_err(StatusCode::UNPROCESSABLE_ENTITY, json!({"detail": "text is required"}));
    };
    let mut p = json!({
        "text": text,
        "clear_first": req.get("clear_first").and_then(|v| v.as_bool()).unwrap_or(true),
        "submit": req.get("submit").and_then(|v| v.as_bool()).unwrap_or(false),
        "clear_clipboard": req.get("clear_clipboard").and_then(|v| v.as_bool()).unwrap_or(false),
        "fast": req.get("fast").and_then(|v| v.as_bool()).unwrap_or(false),
        "verify": req.get("verify").and_then(|v| v.as_bool()).unwrap_or(true),
    });
    if let Some(v) = req.get("node_id").and_then(|x| x.as_i64()) { p["node_id"] = json!(v); }
    if let Some(v) = req.get("key").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) { p["key"] = json!(v); }
    if let Some(v) = req.get("tree_generation").and_then(|x| x.as_i64()) { p["tree_generation"] = json!(v); }
    attach_thumb(&mut p, &req);
    let timeout = req.get("timeout_ms").and_then(|v| v.as_f64()).unwrap_or(20000.0).clamp(500.0, 60000.0) / 1000.0;
    match run_device_cmd(&state, &auth, "type", p, did.as_deref(), timeout).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_clipboard_set(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/clipboard", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let p = json!({
        "text": req.get("text").and_then(|v| v.as_str()).unwrap_or(""),
        "clear": req.get("clear").and_then(|v| v.as_bool()).unwrap_or(false),
    });
    match run_device_cmd(&state, &auth, "clipboard_set", p, did.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_clipboard_get(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<DevQuery>,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "GET", "/api/clipboard", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match run_device_cmd(&state, &auth, "clipboard_get", json!({}), q.device_id.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_clipboard_clear(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<DevQuery>,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "DELETE", "/api/clipboard", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match run_device_cmd(&state, &auth, "clipboard_clear", json!({}), q.device_id.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_paste(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req: Value = if body.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&body).unwrap_or_else(|_| json!({}))
    };
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/paste", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let mut p = json!({
        "fast": req.get("fast").and_then(|v| v.as_bool()).unwrap_or(false),
        "verify": req.get("verify").and_then(|v| v.as_bool()).unwrap_or(true),
    });
    if let Some(v) = req.get("node_id").and_then(|x| x.as_i64()) { p["node_id"] = json!(v); }
    if let Some(v) = req.get("key").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) { p["key"] = json!(v); }
    if let Some(v) = req.get("tree_generation").and_then(|x| x.as_i64()) { p["tree_generation"] = json!(v); }
    attach_thumb(&mut p, &req);
    match run_device_cmd(&state, &auth, "paste", p, did.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_open_file(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/open", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let p = json!({
        "path": req.get("path").and_then(|v| v.as_str()).unwrap_or(""),
        "mime_type": req.get("mime_type").and_then(|v| v.as_str()).unwrap_or(""),
    });
    match run_device_cmd(&state, &auth, "open_file", p, did.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_open_url(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/open_url", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let mut p = json!({
        "url": req.get("url").and_then(|v| v.as_str()).unwrap_or(""),
        "package": req.get("package").and_then(|v| v.as_str()).unwrap_or(""),
        "fast": req.get("fast").and_then(|v| v.as_bool()).unwrap_or(false),
        "verify": req.get("verify").and_then(|v| v.as_bool()).unwrap_or(true),
    });
    if let Some(v) = req.get("tree_generation").and_then(|x| x.as_i64()) { p["tree_generation"] = json!(v); }
    attach_thumb(&mut p, &req);
    match run_device_cmd(&state, &auth, "open_url", p, did.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_scroll_until(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/scroll_until", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let p = json!({
        "text": req.get("text").and_then(|v| v.as_str()).unwrap_or(""),
        "key": req.get("key").and_then(|v| v.as_str()).unwrap_or(""),
        "direction": req.get("direction").and_then(|v| v.as_str()).unwrap_or("down"),
        "max_scrolls": req.get("max_scrolls").and_then(|v| v.as_i64()).unwrap_or(10).clamp(1, 30),
    });
    match run_device_cmd(&state, &auth, "scroll_until", p, did.as_deref(), 45.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_batch(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/batch", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let mut p = json!({
        "ops": req.get("ops").cloned().unwrap_or_else(|| json!([])),
        "stop_on_failure": req.get("stop_on_failure").and_then(|v| v.as_bool()).unwrap_or(true),
    });
    if let Some(v) = req.get("tree_generation").and_then(|x| x.as_i64()) { p["tree_generation"] = json!(v); }
    match run_device_cmd(&state, &auth, "batch", p, did.as_deref(), 60.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_key(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/key", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let mut p = json!({
        "fast": req.get("fast").and_then(|v| v.as_bool()).unwrap_or(false),
        "verify": req.get("verify").and_then(|v| v.as_bool()).unwrap_or(true),
    });
    if let Some(keys) = req.get("keys").and_then(|v| v.as_array()) {
        if !keys.is_empty() { p["keys"] = json!(keys); }
    }
    if p.get("keys").is_none() {
        if let Some(k) = req.get("key").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) { p["key"] = json!(k); }
    }
    if let Some(v) = req.get("tree_generation").and_then(|x| x.as_i64()) { p["tree_generation"] = json!(v); }
    attach_thumb(&mut p, &req);
    match run_device_cmd(&state, &auth, "key", p, did.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_reset(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<DevQuery>,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/reset", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match run_device_cmd(&state, &auth, "reset", json!({}), q.device_id.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_force_stop(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/force-stop", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let p = json!({
        "package": req.get("package").and_then(|v| v.as_str()).unwrap_or(""),
        "open_settings": req.get("open_settings").and_then(|v| v.as_bool()).unwrap_or(false),
    });
    match run_device_cmd(&state, &auth, "force_stop", p, did.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_swipe(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/swipe", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let mut p = json!({
        "start_x": req.get("start_x").and_then(|v| v.as_i64()).unwrap_or(0),
        "start_y": req.get("start_y").and_then(|v| v.as_i64()).unwrap_or(0),
        "end_x": req.get("end_x").and_then(|v| v.as_i64()).unwrap_or(0),
        "end_y": req.get("end_y").and_then(|v| v.as_i64()).unwrap_or(0),
        "duration_ms": req.get("duration_ms").and_then(|v| v.as_i64()).unwrap_or(300).clamp(50, 3000),
    });
    if let Some(v) = req.get("tree_generation").and_then(|x| x.as_i64()) { p["tree_generation"] = json!(v); }
    attach_thumb(&mut p, &req);
    match run_device_cmd(&state, &auth, "swipe", p, did.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_action(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/action", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let mut p = json!({"action": req.get("action").and_then(|v| v.as_str()).unwrap_or("")});
    if let Some(v) = req.get("tree_generation").and_then(|x| x.as_i64()) { p["tree_generation"] = json!(v); }
    attach_thumb(&mut p, &req);
    match run_device_cmd(&state, &auth, "action", p, did.as_deref(), 20.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_launch(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/launch", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let timeout = req.get("timeout_ms").and_then(|v| v.as_f64()).unwrap_or(20000.0).clamp(500.0, 60000.0) / 1000.0;
    let p = json!({"package_or_name": req.get("package_or_name").and_then(|v| v.as_str()).unwrap_or("")});
    match run_device_cmd(&state, &auth, "launch", p, did.as_deref(), timeout).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_hold_and_drag(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/hold_and_drag", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let mut p = json!({
        "start_x": req.get("start_x").and_then(|v| v.as_i64()).unwrap_or(0),
        "start_y": req.get("start_y").and_then(|v| v.as_i64()).unwrap_or(0),
        "end_x": req.get("end_x").and_then(|v| v.as_i64()).unwrap_or(0),
        "end_y": req.get("end_y").and_then(|v| v.as_i64()).unwrap_or(0),
        "hold_ms": req.get("hold_ms").and_then(|v| v.as_i64()).unwrap_or(600).clamp(50, 5000),
        "move_ms": req.get("move_ms").and_then(|v| v.as_i64()).unwrap_or(350).clamp(50, 5000),
        "end_hold_ms": req.get("end_hold_ms").and_then(|v| v.as_i64()).unwrap_or(0).clamp(0, 5000),
    });
    if let Some(v) = req.get("tree_generation").and_then(|x| x.as_i64()) { p["tree_generation"] = json!(v); }
    attach_thumb(&mut p, &req);
    match run_device_cmd(&state, &auth, "hold_and_drag", p, did.as_deref(), 25.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_gesture(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/gesture", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let mut p = json!({
        "duration_ms": req.get("duration_ms").and_then(|v| v.as_i64()).unwrap_or(400).clamp(50, 5000),
    });
    if let Some(v) = req.get("points") { if !v.is_null() { p["points"] = v.clone(); } }
    if let Some(v) = req.get("strokes") { if !v.is_null() { p["strokes"] = v.clone(); } }
    if let Some(v) = req.get("tree_generation").and_then(|x| x.as_i64()) { p["tree_generation"] = json!(v); }
    attach_thumb(&mut p, &req);
    match run_device_cmd(&state, &auth, "gesture", p, did.as_deref(), 25.0).await {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

// ---------------------------------------------------------------------------
// Two-Way File Relay
// ---------------------------------------------------------------------------

async fn api_upload_file(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let owner_code = match require_code_only(&state, peer, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let limit = max_file_size_bytes();
    let mut content: Option<Vec<u8>> = None;
    let mut file_too_large = false;
    let mut filename = "file.bin".to_string();
    let mut mime = "application/octet-stream".to_string();
    let mut device_id: Option<String> = None;

    while let Ok(Some(mut field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name == "file" {
            if let Some(fn_s) = field.file_name() {
                filename = fn_s.to_string();
            }
            if let Some(ct) = field.content_type() {
                mime = ct.to_string();
            }
            let mut buf = Vec::new();
            while let Ok(Some(chunk)) = field.chunk().await {
                if buf.len().saturating_add(chunk.len()) > limit {
                    file_too_large = true;
                    buf.clear();
                    break;
                }
                buf.extend_from_slice(&chunk);
            }
            if !file_too_large {
                content = Some(buf);
            }
        } else if name == "device_id" {
            if let Ok(txt) = field.text().await {
                if !txt.trim().is_empty() {
                    device_id = Some(txt.trim().to_string());
                }
            }
        }
    }

    let grant = match enforce_2fa(
        &state,
        peer,
        &headers,
        "POST",
        "/api/files/upload",
        "POST /api/files/upload",
        &owner_code,
        device_id.as_deref(),
    )
    .await
    {
        Ok(g) => g,
        Err(r) => return r,
    };
    let auth = AgentAuth {
        owner_code,
        agent_name: extract_agent_name(&headers),
        grant,
    };

    if file_too_large {
        return json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"detail": format!("File too large (max {})", max_file_size_label(limit))}),
        );
    }
    let bytes = content.unwrap_or_default();
    if bytes.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, json!({"detail": "Uploaded file is empty"}));
    }
    if bytes.len() > limit {
        return json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"detail": format!("File too large (max {})", max_file_size_label(limit))}),
        );
    }

    let cached = match state
        .file_cache
        .put_async(auth.owner_code.clone(), filename, bytes, mime)
        .await
    {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, json!({"detail": e.to_string()})),
    };
    let base = public_base_url_from(&state, &headers);
    let fetch_url = format!("{base}/api/files/fetch/{}", cached.file_id);
    let res = run_device_cmd(
        &state,
        &auth,
        "receive_file",
        json!({
            "file_id": cached.file_id,
            "filename": cached.filename,
            "mime_type": cached.mime_type,
            "size_bytes": cached.size_bytes,
            "fetch_url": fetch_url,
        }),
        device_id.as_deref(),
        60.0,
    )
    .await;
    state.file_cache.delete_async(cached.file_id).await;
    match res {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_upload_file_base64(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/files/upload_base64", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let limit = max_file_size_bytes();
    let b64 = req.get("content_base64").and_then(|v| v.as_str()).unwrap_or("");
    let max_b64_len = (limit / 3 + 2).saturating_mul(4).saturating_add(16);
    if b64.len() > max_b64_len {
        return json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"detail": format!("File too large (max {})", max_file_size_label(limit))}),
        );
    }
    let content = match B64.decode(b64.as_bytes()) {
        Ok(b) => b,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, json!({"detail": format!("Invalid base64: {e}")})),
    };
    if content.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, json!({"detail": "File content is empty"}));
    }
    if content.len() > limit {
        return json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"detail": format!("File too large (max {})", max_file_size_label(limit))}),
        );
    }
    let filename = req.get("filename").and_then(|v| v.as_str()).unwrap_or("file.bin").to_string();
    let mime = req.get("mime_type").and_then(|v| v.as_str()).unwrap_or("application/octet-stream").to_string();
    let cached = match state
        .file_cache
        .put_async(auth.owner_code.clone(), filename, content, mime)
        .await
    {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::INTERNAL_SERVER_ERROR, json!({"detail": e.to_string()})),
    };
    let base = public_base_url_from(&state, &headers);
    let fetch_url = format!("{base}/api/files/fetch/{}", cached.file_id);
    let res = run_device_cmd(
        &state,
        &auth,
        "receive_file",
        json!({
            "file_id": cached.file_id,
            "filename": cached.filename,
            "mime_type": cached.mime_type,
            "size_bytes": cached.size_bytes,
            "fetch_url": fetch_url,
        }),
        did.as_deref(),
        60.0,
    )
    .await;
    state.file_cache.delete_async(cached.file_id).await;
    match res {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_fetch_cached_file(
    AxumPath(file_id): AxumPath<String>,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let dev = match require_device_cred(&state, peer, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let Some((item, data)) = state
        .file_cache
        .pop_for_owner_async(file_id, dev.owner_code)
        .await
    else {
        return json_err(
            StatusCode::NOT_FOUND,
            json!({"detail": "Cached file not found or already deleted"}),
        );
    };
    let mut resp = (StatusCode::OK, data).into_response();
    if let Ok(v) = HeaderValue::from_str(&item.mime_type) {
        resp.headers_mut().insert(header::CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", item.filename)) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, v);
    }
    resp
}

#[derive(Deserialize, Default)]
struct ListFilesQuery {
    #[serde(default)]
    subdir: String,
    #[serde(default)]
    q: String,
    #[serde(default = "default_50")]
    limit: usize,
    device_id: Option<String>,
}

async fn api_list_files(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<ListFilesQuery>,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "GET", "/api/files/list", q.device_id.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    match run_device_cmd(
        &state,
        &auth,
        "list_files",
        json!({"subdir": q.subdir, "q": q.q, "limit": q.limit.clamp(1, 200)}),
        q.device_id.as_deref(),
        20.0,
    )
    .await
    {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => r,
    }
}

async fn api_push_cached_file(
    AxumPath(transfer_id): AxumPath<String>,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let dev = match require_device_cred(&state, peer, &headers) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let limit = max_file_size_bytes();
    if body.len() > limit {
        return json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"detail": format!("File too large (max {})", max_file_size_label(limit))}),
        );
    }
    let filename = {
        let s = header_str(&headers, "x-filename");
        if s.is_empty() { "file.bin".to_string() } else { s }
    };
    let mime = {
        let m1 = header_str(&headers, "x-mime-type");
        if !m1.is_empty() {
            m1
        } else {
            let m2 = header_str(&headers, "content-type");
            if !m2.is_empty() { m2 } else { "application/octet-stream".to_string() }
        }
    };
    match state
        .file_cache
        .complete_pull_async(transfer_id, dev.owner_code, filename, body.to_vec(), mime)
        .await
    {
        Some(item) => Json(json!({"ok": true, "size_bytes": item.size_bytes})).into_response(),
        None => json_err(StatusCode::NOT_FOUND, json!({"detail": "Transfer slot not found or expired"})),
    }
}

async fn api_pull_file(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/files/pull", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let path = req.get("path").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let limit_i64 = max_file_size_bytes() as i64;
    let default_pull = (25 * 1024 * 1024_i64).min(limit_i64);
    let max_bytes = req
        .get("max_bytes")
        .and_then(|v| v.as_i64())
        .unwrap_or(default_pull)
        .clamp(1024, limit_i64);
    let raw = req.get("raw").and_then(|v| v.as_bool()).unwrap_or(false);

    let transfer_id = state.file_cache.reserve_pull(&auth.owner_code);
    let base = public_base_url_from(&state, &headers);
    let push_url = format!("{base}/api/files/push/{transfer_id}");

    let res = run_device_cmd(
        &state,
        &auth,
        "pull_file",
        json!({"path": path, "push_url": push_url, "max_bytes": max_bytes}),
        did.as_deref(),
        60.0,
    )
    .await;

    let cmd_val = match res {
        Ok(v) => v,
        Err(r) => {
            state.file_cache.delete_async(transfer_id).await;
            return r;
        }
    };
    let popped = state
        .file_cache
        .pop_for_owner_async(transfer_id.clone(), auth.owner_code.clone())
        .await;
    state.file_cache.delete_async(transfer_id).await;
    let Some((item, data)) = popped else {
        return json_err(
            StatusCode::BAD_GATEWAY,
            json!({"ok": false, "error": {"code": "download_failed", "message": "Phone did not complete file upload to relay."}}),
        );
    };
    if raw {
        let mut resp = (StatusCode::OK, data.clone()).into_response();
        if let Ok(v) = HeaderValue::from_str(&item.mime_type) {
            resp.headers_mut().insert(header::CONTENT_TYPE, v);
        }
        if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", item.filename)) {
            resp.headers_mut().insert(header::CONTENT_DISPOSITION, v);
        }
        if let Ok(v) = HeaderValue::from_str(&data.len().to_string()) {
            resp.headers_mut().insert(HeaderName::from_static("x-file-size"), v);
        }
        return apply_2fa_headers(resp, auth.grant.as_ref());
    }
    let meta_path = cmd_val
        .get("data")
        .and_then(|d| d.get("path"))
        .and_then(|p| p.as_str())
        .unwrap_or(&path);
    ok_json(
        json!({
            "ok": true,
            "data": {
                "filename": item.filename,
                "path": meta_path,
                "mime_type": item.mime_type,
                "size_bytes": data.len(),
                "content_base64": B64.encode(&data),
                "auto_deleted_verified": true,
            }
        }),
        auth.grant.as_ref(),
    )
}

// ---------------------------------------------------------------------------
// Agent Incoming Calls (Immediate & Scheduled)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn dispatch_agent_call(
    state: &Arc<AppState>,
    auth: &AgentAuth,
    base_url: String,
    device_id: Option<String>,
    caller_name: String,
    message: String,
    audio_bytes: Option<Vec<u8>>,
    audio_filename: String,
    audio_mime_type: String,
    audio_url: String,
    language: String,
    speech_rate: f64,
    ring_timeout_s: u64,
    wait_for_answer: bool,
    auto_hang_up: bool,
    delay_seconds: f64,
    at: String,
) -> Response {
    let has_audio = audio_bytes.as_ref().map(|b| !b.is_empty()).unwrap_or(false);
    if message.trim().is_empty() && !has_audio && audio_url.trim().is_empty() {
        return json_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({
                "ok": false,
                "error": {
                    "code": "invalid_params",
                    "message": "Provide 'message' (for TTS) or audio ('audio_base64', 'audio_url', or uploaded file).",
                }
            }),
        );
    }
    let (delay_s, fire_at) = match parse_schedule_delay(delay_seconds, &at) {
        Ok(v) => v,
        Err(e) => {
            return json_err(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"ok": false, "error": {"code": "invalid_params", "message": e}}),
            );
        }
    };

    let clean_caller = if caller_name.trim().is_empty() {
        "Custroll AI Agent".to_string()
    } else {
        caller_name
    };

    let limit = max_file_size_bytes();
    if let Some(ab) = &audio_bytes {
        if ab.len() > limit {
            return json_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"detail": format!("File too large (max {})", max_file_size_label(limit))}),
            );
        }
    }

    if delay_s > 0.0 {
        let view = match state
            .call_scheduler
            .schedule_call(
                Arc::clone(&state.hub),
                Arc::clone(&state.file_cache),
                ScheduleCallArgs {
                    owner_code: auth.owner_code.clone(),
                    device_id,
                    public_base_url: base_url,
                    caller_name: clean_caller,
                    message,
                    audio_bytes,
                    audio_filename,
                    audio_mime_type,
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
            Err(msg) => {
                return apply_2fa_headers(
                    json_err(
                        StatusCode::TOO_MANY_REQUESTS,
                        json!({"ok": false, "error": {"code": "too_many_scheduled_calls", "message": msg}}),
                    ),
                    auth.grant.as_ref(),
                );
            }
        };
        let mut data = serde_json::to_value(view).unwrap();
        data["delay_seconds"] = json!((delay_s * 1000.0).round() / 1000.0);
        return ok_json(json!({"ok": true, "data": data}), auth.grant.as_ref());
    }

    let call_id = Uuid::new_v4().simple().to_string()[..12].to_string();
    let playback_mode = if has_audio || !audio_url.trim().is_empty() {
        "audio"
    } else {
        "tts"
    };
    let mut cached_id: Option<String> = None;
    let mut cmd_params = json!({
        "call_id": call_id,
        "caller_name": clean_caller,
        "message": message,
        "language": language,
        "speech_rate": speech_rate,
        "ring_timeout_s": ring_timeout_s,
        "wait_for_answer": wait_for_answer,
        "auto_hang_up": auto_hang_up,
    });
    if let Some(ab) = audio_bytes {
        if !ab.is_empty() {
            let fname = if audio_filename.is_empty() {
                format!("call_{call_id}.mp3")
            } else {
                audio_filename
            };
            let mime = if audio_mime_type.is_empty() {
                "audio/mpeg".to_string()
            } else {
                audio_mime_type
            };
            match state
                .file_cache
                .put_async(auth.owner_code.clone(), fname, ab, mime)
                .await
            {
                Ok(cached) => {
                    cmd_params["audio_fetch_url"] =
                        json!(format!("{base_url}/api/files/fetch/{}", cached.file_id));
                    cached_id = Some(cached.file_id);
                }
                Err(e) => {
                    return json_err(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({"detail": e.to_string()}),
                    );
                }
            }
        }
    } else if !audio_url.trim().is_empty() {
        cmd_params["audio_url"] = json!(audio_url.trim());
    }

    let timeout = if wait_for_answer {
        ring_timeout_s as f64 + 130.0
    } else {
        25.0
    };
    let res = run_device_cmd(state, auth, "incoming_call", cmd_params, device_id.as_deref(), timeout).await;
    if let Some(cid) = cached_id {
        state.file_cache.delete_async(cid).await;
    }
    match res {
        Ok(val) => {
            if val.get("ok").and_then(|b| b.as_bool()).unwrap_or(false) {
                let status = val
                    .get("data")
                    .and_then(|d| d.get("status"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("ringing");
                state.call_scheduler.record_immediate(
                    &call_id,
                    &auth.owner_code,
                    device_id,
                    &clean_caller,
                    playback_mode,
                    status,
                    Some(val.clone()),
                );
            }
            ok_json(val, auth.grant.as_ref())
        }
        Err(r) => r,
    }
}

async fn api_call_user(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let did = req_dev_id(&req).map(|s| s.to_string());
    let auth = match require_agent(&state, peer, &headers, "POST", "/api/call", did.as_deref()).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let limit = max_file_size_bytes();
    let audio_b64 = req.get("audio_base64").and_then(|v| v.as_str()).unwrap_or("");
    let audio_bytes = if !audio_b64.is_empty() {
        let max_b64_len = (limit / 3 + 2).saturating_mul(4).saturating_add(16);
        if audio_b64.len() > max_b64_len {
            return json_err(
                StatusCode::PAYLOAD_TOO_LARGE,
                json!({"detail": format!("File too large (max {})", max_file_size_label(limit))}),
            );
        }
        match B64.decode(audio_b64.as_bytes()) {
            Ok(b) => {
                if b.len() > limit {
                    return json_err(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        json!({"detail": format!("File too large (max {})", max_file_size_label(limit))}),
                    );
                }
                Some(b)
            }
            Err(e) => {
                return json_err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    json!({"ok": false, "error": {"code": "invalid_params", "message": format!("Invalid audio_base64: {e}")}}),
                );
            }
        }
    } else {
        None
    };

    dispatch_agent_call(
        &state,
        &auth,
        public_base_url_from(&state, &headers),
        did,
        req.get("caller_name").and_then(|v| v.as_str()).unwrap_or("Custroll AI Agent").to_string(),
        req.get("message").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        audio_bytes,
        req.get("audio_filename").and_then(|v| v.as_str()).unwrap_or("agent_voice.mp3").to_string(),
        req.get("audio_mime_type").and_then(|v| v.as_str()).unwrap_or("audio/mpeg").to_string(),
        req.get("audio_url").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        req.get("language").and_then(|v| v.as_str()).unwrap_or("").to_string(),
        req.get("speech_rate").and_then(|v| v.as_f64()).unwrap_or(1.0).clamp(0.5, 2.0),
        req.get("ring_timeout_s").and_then(|v| v.as_u64()).unwrap_or(35).clamp(5, 120),
        req.get("wait_for_answer").and_then(|v| v.as_bool()).unwrap_or(true),
        req.get("auto_hang_up").and_then(|v| v.as_bool()).unwrap_or(true),
        req.get("delay_seconds").and_then(|v| v.as_f64()).unwrap_or(0.0),
        req.get("at").and_then(|v| v.as_str()).unwrap_or("").to_string(),
    )
    .await
}

async fn api_call_audio(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let owner_code = match require_code_only(&state, peer, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let limit = max_file_size_bytes();
    let mut fields: HashMap<String, String> = HashMap::new();
    let mut audio_bytes: Option<Vec<u8>> = None;
    let mut file_too_large = false;
    let mut audio_filename = "agent_voice.mp3".to_string();
    let mut audio_mime = "audio/mpeg".to_string();

    while let Ok(Some(mut field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name == "file" {
            if let Some(fn_s) = field.file_name() {
                audio_filename = fn_s.to_string();
            }
            if let Some(ct) = field.content_type() {
                audio_mime = ct.to_string();
            }
            let mut buf = Vec::new();
            while let Ok(Some(chunk)) = field.chunk().await {
                if buf.len().saturating_add(chunk.len()) > limit {
                    file_too_large = true;
                    buf.clear();
                    break;
                }
                buf.extend_from_slice(&chunk);
            }
            if !file_too_large {
                audio_bytes = Some(buf);
            }
        } else if let Ok(txt) = field.text().await {
            fields.insert(name, txt);
        }
    }

    let device_id = fields
        .get("device_id")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let grant = match enforce_2fa(
        &state,
        peer,
        &headers,
        "POST",
        "/api/call/audio",
        "POST /api/call/audio",
        &owner_code,
        device_id.as_deref(),
    )
    .await
    {
        Ok(g) => g,
        Err(r) => return r,
    };
    let auth = AgentAuth {
        owner_code,
        agent_name: extract_agent_name(&headers),
        grant,
    };

    if file_too_large {
        return json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"detail": format!("File too large (max {})", max_file_size_label(limit))}),
        );
    }
    let bytes = audio_bytes.unwrap_or_default();
    if bytes.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, json!({"detail": "Uploaded audio file is empty"}));
    }
    if bytes.len() > limit {
        return json_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"detail": format!("File too large (max {})", max_file_size_label(limit))}),
        );
    }

    let parse_bool = |k: &str, d: bool| {
        fields
            .get(k)
            .map(|v| !matches!(v.trim().to_lowercase().as_str(), "0" | "false" | "no" | "off"))
            .unwrap_or(d)
    };

    dispatch_agent_call(
        &state,
        &auth,
        public_base_url_from(&state, &headers),
        device_id,
        fields.get("caller_name").cloned().unwrap_or_else(|| "Custroll AI Agent".to_string()),
        fields.get("message").cloned().unwrap_or_default(),
        Some(bytes),
        audio_filename,
        audio_mime,
        String::new(),
        fields.get("language").cloned().unwrap_or_default(),
        fields.get("speech_rate").and_then(|v| v.parse::<f64>().ok()).unwrap_or(1.0).clamp(0.5, 2.0),
        fields.get("ring_timeout_s").and_then(|v| v.parse::<u64>().ok()).unwrap_or(35).clamp(5, 120),
        parse_bool("wait_for_answer", true),
        parse_bool("auto_hang_up", true),
        fields.get("delay_seconds").and_then(|v| v.parse::<f64>().ok()).unwrap_or(0.0),
        fields.get("at").cloned().unwrap_or_default(),
    )
    .await
}

async fn api_list_calls(
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let auth = match require_agent(&state, peer, &headers, "GET", "/api/calls", None).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let calls = state.call_scheduler.list_for_owner(&auth.owner_code);
    let mut out = json!({"ok": true, "data": {"count": calls.len(), "calls": calls}});
    attach_grant_if_timed(&mut out, auth.grant.as_ref());
    ok_json(out, auth.grant.as_ref())
}

async fn api_cancel_call(
    AxumPath(call_id): AxumPath<String>,
    State(state): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<DevQuery>,
) -> Response {
    let auth = match require_agent(
        &state,
        peer,
        &headers,
        "DELETE",
        &format!("/api/calls/{call_id}"),
        q.device_id.as_deref(),
    )
    .await
    {
        Ok(a) => a,
        Err(r) => return r,
    };

    let (found, was_scheduled) = match state.call_scheduler.cancel_scheduled(&auth.owner_code, &call_id) {
        Ok(v) => v,
        Err(msg) => {
            return apply_2fa_headers(
                json_err(
                    StatusCode::FORBIDDEN,
                    json!({"ok": false, "error": {"code": "forbidden", "message": msg}}),
                ),
                auth.grant.as_ref(),
            );
        }
    };
    if was_scheduled {
        return ok_json(
            json!({"ok": true, "data": {"call_id": call_id, "cancelled": true, "was_scheduled": true}}),
            auth.grant.as_ref(),
        );
    }

    match run_device_cmd(
        &state,
        &auth,
        "cancel_call",
        json!({"call_id": call_id}),
        q.device_id.as_deref(),
        20.0,
    )
    .await
    {
        Ok(v) => ok_json(v, auth.grant.as_ref()),
        Err(r) => {
            if found {
                ok_json(
                    json!({"ok": true, "data": {"call_id": call_id, "cancelled": true, "was_scheduled": false}}),
                    auth.grant.as_ref(),
                )
            } else {
                r
            }
        }
    }
}
