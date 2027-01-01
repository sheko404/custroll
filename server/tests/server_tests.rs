use custroll_server::audit_log::AuditLog;
use custroll_server::auth::{CodeStore, RateLimiter};
use custroll_server::boot_sentinel;
use custroll_server::call_scheduler::parse_schedule_delay;
use custroll_server::file_cache::FileRelayCache;
use custroll_server::mcp::{clean_bidi, format_tree_text, list_tools_payload};
use custroll_server::self_updater::{parse_port_from_argv, HealthVerdict, ServerAutoUpdater};
use custroll_server::two_factor::{compute_duration_seconds, TwoFactorManager};
use custroll_server::{lock_unpoisoned, read_unpoisoned, safe_prefix, AppState};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message as WsMsg;

async fn spawn_test_server(tmp: &Path) -> (String, Arc<AppState>, tokio::task::JoinHandle<()>) {
    let static_dir = tmp.join("static");
    let _ = fs::create_dir_all(&static_dir);
    let _ = fs::write(static_dir.join("landing.html"), "<h1>Custroll {{ANDROID_VERSION}}</h1>");
    let _ = fs::write(static_dir.join("control.html"), "<h1>Control UI</h1>");

    std::env::set_var("AUTO_UPDATE_ENABLED", "0");
    std::env::set_var("TWO_FACTOR_GEOIP_ENABLED", "0");
    std::env::set_var("CUSTROLL_PAIRING_SECRET", "cpair_rust_unit_secret_12345");
    std::env::remove_var("CODES_FILE");
    std::env::remove_var("AUDIT_LOG_PATH");
    std::env::remove_var("TWO_FACTOR_FILE");

    let state = AppState::new(tmp.to_path_buf());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    state.updater.set_bound_port(addr.port());
    state.updater.start();
    let router = state.build_router();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    (format!("http://127.0.0.1:{}", addr.port()), state, handle)
}

#[test]
fn test_credential_separation_revocation_and_pairing_rotation() {
    let tmp = TempDir::new().unwrap();
    std::env::remove_var("CUSTROLL_PAIRING_SECRET");
    let codes_path = tmp.path().join("codes.json");
    let env_path = tmp.path().join(".env");
    let store = CodeStore::new(codes_path.clone());

    assert!(store.pairing_secret_auto_generated());
    let initial_pair = store.get_pairing_secret();
    assert!(initial_pair.starts_with("cpair_"));
    assert!(store.verify_pairing_secret(&initial_pair));

    fs::write(&env_path, format!("CUSTROLL_PAIRING_SECRET={initial_pair}\nPORT=8765\n")).unwrap();

    // Brand-new install must NOT fire legacy upgrade banner
    assert!(!store.has_legacy_unpaired_codes());

    // Pair device -> distinct agent code & device secret
    let paired = store.pair_device("Pixel 9", Some("dev-pixel"));
    assert_eq!(paired.code.len(), 8);
    assert!(paired.device_secret.starts_with("cdev_"));
    assert!(store.is_valid(&paired.code).is_some());
    assert!(store.is_valid(&paired.device_secret).is_none());
    assert!(store.verify_device_secret(&paired.code).is_none());
    assert!(store.verify_device_secret(&paired.device_secret).is_some());

    // Issue WS ticket -> single-use
    let t = store.issue_ws_ticket(&paired.device_id, 30).unwrap();
    assert!(store.consume_ws_ticket(&t.ticket).is_some());
    assert!(store.consume_ws_ticket(&t.ticket).is_none());

    // Rotate pairing secret updates .env
    let rot = store.rotate_pairing_secret(Some(&env_path));
    assert!(rot.env_updated);
    assert!(!store.verify_pairing_secret(&initial_pair));
    assert!(store.verify_pairing_secret(&rot.pairing_secret));
    let env_txt = fs::read_to_string(&env_path).unwrap();
    assert!(env_txt.contains(&format!("CUSTROLL_PAIRING_SECRET={}", rot.pairing_secret)));

    // Revoke device kills code, secret, and tickets
    let t2 = store.issue_ws_ticket(&paired.device_id, 30).unwrap();
    let rev = store.revoke_device(&paired.device_id).unwrap();
    assert!(rev.code_revoked);
    assert_eq!(rev.tickets_killed, 1);
    assert!(store.is_valid(&paired.code).is_none());
    assert!(store.verify_device_secret(&paired.device_secret).is_none());
    assert!(store.consume_ws_ticket(&t2.ticket).is_none());
}

#[test]
fn test_legacy_upgrade_warning_only_on_existing_file() {
    let tmp = TempDir::new().unwrap();
    let codes_path = tmp.path().join("codes.json");
    fs::write(
        &codes_path,
        r#"{"ABCD2345": {"label": "old-phone", "created_at": 1700000000}}"#,
    )
    .unwrap();
    let store = CodeStore::new(codes_path);
    assert!(store.has_legacy_unpaired_codes());
    assert!(store.is_valid("ABCD2345").is_some());
    assert!(store.format_legacy_upgrade_warning().contains("MIGRATION.md"));
}

#[test]
fn test_rate_limiter_hard_cap_and_lockout() {
    let mut rl = RateLimiter::from_env();
    rl.max_tracked_ips = 100;
    for i in 0..250 {
        rl.record_failed_attempt(&format!("10.0.{}.{}", i / 256, i % 256));
    }
    assert!(rl.tracked_ip_count() <= 100);

    for _ in 0..3 {
        rl.record_code_failure("BADCODE1", Some(3), Some(120));
    }
    assert!(rl.get_code_lockout_remaining("BADCODE1") > 0.0);
    rl.clear_code_failures("BADCODE1");
    assert_eq!(rl.get_code_lockout_remaining("BADCODE1"), 0.0);
}

#[test]
fn test_audit_log_rotation_and_device_keying() {
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("audit.jsonl");
    let log = AuditLog::new(path.clone(), Some(512), Some(2));
    assert!(log.is_alive());
    for i in 0..15 {
        log.append(
            if i < 7 { "CODEAAAA" } else { "CODEBBBB" },
            "dev-persist",
            "127.0.0.1",
            &format!("GET /api/screen?n={i}"),
            "2fa_disabled",
            "TestAgent",
            200,
            None,
        );
    }
    log.flush();
    assert!(tmp.path().join("audit.jsonl.1").exists());
    let entries = log.read_recent("", 50, "dev-persist");
    assert!(!entries.is_empty());
    assert_eq!(entries[0].device_id, "dev-persist");
    log.shutdown();
}

#[test]
fn test_file_cache_isolation_and_pull() {
    let cache = FileRelayCache::new();
    let item = cache.put("OWNERAAA", "../../evil.txt", b"secret-bytes", "text/plain").unwrap();
    assert!(!item.filename.contains(".."));
    assert!(cache.pop_for_owner(&item.file_id, "OWNERBBB").is_none());
    let (popped, data) = cache.pop_for_owner(&item.file_id, "OWNERAAA").unwrap();
    assert_eq!(data, b"secret-bytes");
    assert!(!popped.path.exists());
    assert!(cache.pop_for_owner(&item.file_id, "OWNERAAA").is_none());

    let tid = cache.reserve_pull("OWNERAAA");
    assert!(cache.complete_pull(&tid, "OWNERBBB", "a.txt", b"x", "text/plain").is_none());
    assert!(cache.complete_pull(&tid, "OWNERAAA", "a.txt", b"hello", "text/plain").is_some());
    let (_, pulled) = cache.pop_for_owner(&tid, "OWNERAAA").unwrap();
    assert_eq!(pulled, b"hello");
}

#[test]
fn test_two_factor_durations_and_single_rule_revocation() {
    assert_eq!(compute_duration_seconds(Some(10), "minutes").unwrap(), 600);
    assert_eq!(compute_duration_seconds(Some(2), "hours").unwrap(), 7200);
    assert!(compute_duration_seconds(Some(0), "minutes").is_err());
    assert!(compute_duration_seconds(Some(400), "days").is_err());

    let tmp = TempDir::new().unwrap();
    let tf = TwoFactorManager::new(tmp.path().join("two_factor.json"), Some(86400));
    let r1 = tf.add_allow_always("CODE1111", "1.2.3.4", "NYC", "AgentA", None);
    let _r2 = tf.add_allow_for("CODE1111", "5.6.7.8", 600, Some(10), "minutes", "LA", "AgentB");
    assert_eq!(tf.list_rules("CODE1111").len(), 2);
    assert!(tf.revoke_rule("CODE1111", &r1.rule_id));
    assert_eq!(tf.list_rules("CODE1111").len(), 1);
    assert!(tf.get_active_rule("CODE1111", "1.2.3.4").is_none());
    assert!(tf.get_active_rule("CODE1111", "5.6.7.8").is_some());
}

#[test]
fn test_call_scheduler_and_mcp_formatting() {
    assert!(parse_schedule_delay(-1.0, "").is_err());
    assert!(parse_schedule_delay(0.0, "2020-01-01T00:00:00Z").is_err());
    let (d, _) = parse_schedule_delay(30.0, "").unwrap();
    assert!((d - 30.0).abs() < 0.01);

    assert_eq!(clean_bidi("Hello\u{200E}World"), "HelloWorld");
    let tree = json!({
        "ok": true,
        "data": {
            "foreground_package": "com.demo",
            "screen_width": 1080,
            "screen_height": 2400,
            "tree_generation": 7,
            "nodes": [
                {"id": 1, "window_id": 2, "key": "k1", "role": "Button", "text": "Line1\nLine2\u{200E}", "cx": 10, "cy": 20, "scrollable": true, "more_below": true}
            ]
        }
    });
    let txt = format_tree_text(&tree, None);
    assert!(txt.contains("gen=7"));
    assert!(txt.contains("Line1\\nLine2"));
    assert!(!txt.contains('\u{200E}'));
    assert!(txt.contains("scrollable:more_below"));

    let tools = list_tools_payload();
    assert_eq!(tools["tools"].as_array().unwrap().len(), 37);
}

#[test]
fn test_boot_sentinel_and_port_parser() {
    assert_eq!(
        parse_port_from_argv(&["custroll-server".into(), "--port".into(), "9123".into()]),
        Some(9123)
    );
    assert_eq!(
        parse_port_from_argv(&["custroll-server".into(), "--port=9456".into()]),
        Some(9456)
    );

    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let sdir = repo.join("server");
    fs::create_dir_all(&sdir).unwrap();
    let git = |args: &[&str]| {
        let st = Command::new("git").args(args).current_dir(&repo).status().unwrap();
        assert!(st.success(), "git {:?} failed", args);
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.email", "test@custroll.local"]);
    git(&["config", "user.name", "Test"]);
    fs::write(sdir.join("Cargo.toml"), "[package]\nname=\"custroll-server\"\nversion=\"4.0.0\"\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "v4.0.0"]);
    let c1 = String::from_utf8(Command::new("git").args(["rev-parse", "HEAD"]).current_dir(&repo).output().unwrap().stdout).unwrap().trim().to_string();

    fs::write(sdir.join("Cargo.toml"), "[package]\nname=\"custroll-server\"\nversion=\"4.0.1\"\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "broken boot"]);
    let c2 = String::from_utf8(Command::new("git").args(["rev-parse", "HEAD"]).current_dir(&repo).output().unwrap().stdout).unwrap().trim().to_string();

    // Simulate crashed boot with boot_sentinel.json left behind
    fs::write(
        sdir.join("boot_sentinel.json"),
        json!({"commit": c2, "previous_commit": c1, "pid": 99999}).to_string(),
    )
    .unwrap();
    fs::write(
        sdir.join("pending_restart.json"),
        json!({"old_commit": c1, "new_commit": c2, "restart_triggered": true}).to_string(),
    )
    .unwrap();

    let res = boot_sentinel::check_and_mark_boot(&sdir);
    assert!(res.rolled_back);
    assert_eq!(res.status, "rolled_back_boot_crash");
    let head = String::from_utf8(Command::new("git").args(["rev-parse", "HEAD"]).current_dir(&repo).output().unwrap().stdout).unwrap().trim().to_string();
    assert_eq!(head, c1);
    assert!(!sdir.join("pending_restart.json").exists());
    assert!(boot_sentinel::load_bad_commits(&sdir.join("bad_commits.json")).contains(&c2));
    assert!(boot_sentinel::clear_boot_sentinel(&sdir));
    assert!(!sdir.join("boot_sentinel.json").exists());
}

#[tokio::test]
async fn test_http_health_503_device_ownership_ws_and_updater_probes() {
    let tmp = TempDir::new().unwrap();
    let (base, state, handle) = spawn_test_server(tmp.path()).await;
    let client = reqwest::Client::new();

    // 1. Healthy /health
    let h = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(h.status(), 200);
    let hj: Value = h.json().await.unwrap();
    assert_eq!(hj["status"], "ok");
    assert_eq!(hj["runtime"], "rust");
    assert_eq!(hj["checks"]["codes_store"]["ok"], true);
    assert_eq!(hj["checks"]["audit_writer"]["ok"], true);
    assert_eq!(hj["checks"]["device_hub"]["ok"], true);
    assert_eq!(hj["checks"]["mcp_mount"]["ok"], true);

    // 2. Pair two devices -> device A cannot revoke device B (403), can revoke itself (200)
    let p_a: Value = client
        .post(format!("{base}/api/devices/pair"))
        .header("X-Custroll-Pairing-Secret", "cpair_rust_unit_secret_12345")
        .json(&json!({"label": "DevA", "device_id": "dev-a"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let _p_b: Value = client
        .post(format!("{base}/api/devices/pair"))
        .header("X-Custroll-Pairing-Secret", "cpair_rust_unit_secret_12345")
        .json(&json!({"label": "DevB", "device_id": "dev-b"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let sec_a = p_a["device_secret"].as_str().unwrap();
    let code_a = p_a["code"].as_str().unwrap();

    let cross_del = client
        .delete(format!("{base}/api/devices/dev-b"))
        .header("Authorization", format!("Bearer {sec_a}"))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_del.status(), 403);

    // Agent code alone cannot disable 2FA
    let agent_2fa = client
        .post(format!("{base}/api/2fa/settings"))
        .header("Authorization", format!("Bearer {code_a}"))
        .json(&json!({"enabled": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(agent_2fa.status(), 401);

    // WS set_2fa & hello.two_factor_enabled are ignored
    let t_resp: Value = client
        .post(format!("{base}/api/ws/ticket"))
        .header("Authorization", format!("Bearer {sec_a}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ws_url = format!(
        "{}/ws/device?ticket={}",
        base.replace("http://", "ws://"),
        t_resp["ticket"].as_str().unwrap()
    );
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    ws.send(WsMsg::Text(
        json!({"type": "hello", "device_name": "DevA", "two_factor_enabled": false}).to_string(),
    ))
    .await
    .unwrap();
    ws.send(WsMsg::Text(
        json!({"type": "set_2fa", "enabled": false}).to_string(),
    ))
    .await
    .unwrap();
    ws.send(WsMsg::Text(json!({"type": "ping"}).to_string())).await.unwrap();
    let pong = ws.next().await.unwrap().unwrap();
    assert!(pong.to_text().unwrap().contains("pong"));
    assert!(state.two_factor.is_enabled(code_a, Some("dev-a")));
    let _ = ws.close(None).await;

    // 3. Unhealthy /health returns 503 when codes.json is removed
    let _ = fs::remove_file(tmp.path().join("codes.json"));
    let h_bad = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(h_bad.status(), 503);
    let hbj: Value = h_bad.json().await.unwrap();
    assert!(hbj["failed_checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x == "codes_store"));

    // 4. Updater unreachable probe logs warning & does NOT rollback/blacklist
    let upd_tmp = TempDir::new().unwrap();
    let upd = Arc::new(ServerAutoUpdater::for_testing(
        upd_tmp.path().to_path_buf(),
        true,
        0.5,
        0.3,
        true,
    ));
    upd.save_pending_restart(&json!({
        "old_commit": "111111111111",
        "new_commit": "222222222222",
        "commit_short": "222222222222",
        "version": "4.0.1",
        "summary": "test",
        "changed_files": [],
        "restart_triggered": true
    }));
    let probe_res = upd
        .verify_post_restart_health_with_probe(Some(|| async { HealthVerdict::Unreachable }), false)
        .await;
    assert_eq!(probe_res["status"], "health_probe_unreachable");
    assert_eq!(probe_res["rolled_back"], false);
    assert!(upd.load_bad_commits().is_empty());

    // Sustained failure (>= 3 consecutive Unhealthy) attempts rollback; if rollback fails,
    // preserves pending_restart.json and does NOT blacklist.
    let rb_fail = upd
        .verify_post_restart_health_with_probe(Some(|| async { HealthVerdict::Unhealthy }), false)
        .await;
    assert_eq!(rb_fail["status"], "rollback_failed");
    assert!(upd.load_pending_restart().is_some());
    assert!(upd.load_bad_commits().is_empty());

    // 5. Real /health checks: flipping mcp_mounted=false or stopping audit_writer -> 503 naming check
    fs::write(tmp.path().join("codes.json"), r#"{"_codes":{},"_devices":{}}"#).unwrap();
    let h_ok2 = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(h_ok2.status(), 200);
    let hj2: Value = h_ok2.json().await.unwrap();
    assert!(hj2["checks"]["mcp_mount"]["detail"]
        .as_str()
        .unwrap_or("")
        .contains("37 tools"));

    state.set_mcp_mounted(false);
    let h_nomcp = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(h_nomcp.status(), 503);
    let nomcp_j: Value = h_nomcp.json().await.unwrap();
    assert!(nomcp_j["failed_checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x == "mcp_mount"));
    state.set_mcp_mounted(true);

    state.audit_log.shutdown();
    let h_noaudit = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(h_noaudit.status(), 503);
    let noaudit_j: Value = h_noaudit.json().await.unwrap();
    assert!(noaudit_j["failed_checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x == "audit_writer"));

    handle.abort();
}

#[tokio::test]
async fn test_sustained_health_failure_required_and_dirty_tree_protects_work() {
    // 1. Transient single hiccup followed by Healthy -> passes with NO rollback/blacklist
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let sdir = repo.join("server");
    fs::create_dir_all(&sdir).unwrap();
    let git = |args: &[&str]| {
        let st = Command::new("git").args(args).current_dir(&repo).status().unwrap();
        assert!(st.success(), "git {:?} failed", args);
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.email", "test@custroll.local"]);
    git(&["config", "user.name", "Test"]);
    fs::write(sdir.join("Cargo.toml"), "[package]\nname=\"custroll-server\"\nversion=\"4.0.0\"\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "v4.0.0"]);
    let c1 = String::from_utf8(Command::new("git").args(["rev-parse", "HEAD"]).current_dir(&repo).output().unwrap().stdout).unwrap().trim().to_string();

    fs::write(sdir.join("Cargo.toml"), "[package]\nname=\"custroll-server\"\nversion=\"4.0.1\"\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "v4.0.1"]);
    let c2 = String::from_utf8(Command::new("git").args(["rev-parse", "HEAD"]).current_dir(&repo).output().unwrap().stdout).unwrap().trim().to_string();

    let upd = Arc::new(ServerAutoUpdater::for_testing(sdir.clone(), true, 0.5, 2.0, true));
    let pending = json!({
        "old_commit": c1,
        "new_commit": c2,
        "commit_short": safe_prefix(&c2, 12),
        "version": "4.0.1",
        "summary": "v4.0.1",
        "changed_files": ["server/Cargo.toml"],
        "restart_triggered": true
    });
    upd.save_pending_restart(&pending);

    // 2 hiccups then Healthy -> MUST pass!
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);
    let res_hiccup = upd
        .verify_post_restart_health_with_probe(
            Some(move || {
                let n = calls_c.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n < 2 {
                        HealthVerdict::Unhealthy
                    } else {
                        HealthVerdict::Healthy
                    }
                }
            }),
            false,
        )
        .await;
    assert_eq!(res_hiccup["status"], "updated_verified");
    assert!(upd.load_bad_commits().is_empty());

    // 2. Single Unhealthy probe followed by Unreachable until timeout -> NOT sustained -> NO rollback/blacklist
    upd.save_pending_restart(&pending);
    let calls2 = Arc::new(AtomicUsize::new(0));
    let calls2_c = Arc::clone(&calls2);
    let upd_short = Arc::new(ServerAutoUpdater::for_testing(sdir.clone(), true, 0.5, 0.2, true));
    let res_transient = upd_short
        .verify_post_restart_health_with_probe(
            Some(move || {
                let n = calls2_c.fetch_add(1, Ordering::SeqCst);
                async move {
                    if n == 0 {
                        HealthVerdict::Unhealthy
                    } else {
                        HealthVerdict::Unreachable
                    }
                }
            }),
            false,
        )
        .await;
    assert_eq!(res_transient["status"], "health_probe_transient_failure");
    assert_eq!(res_transient["rolled_back"], false);
    assert!(upd_short.load_bad_commits().is_empty());

    // 3. Uncommitted local edits MUST NOT be destroyed by automatic rollback (neither updater nor boot_sentinel)!
    let uncommitted_content = "[package]\nname=\"custroll-server\"\nversion=\"4.0.1-my-uncommitted-work\"\n";
    fs::write(sdir.join("Cargo.toml"), uncommitted_content).unwrap();

    // 3a. Sustained unhealthy probe in updater refuses dirty rollback
    upd.save_pending_restart(&pending);
    let res_dirty = upd
        .verify_post_restart_health_with_probe(Some(|| async { HealthVerdict::Unhealthy }), false)
        .await;
    assert_eq!(res_dirty["status"], "rollback_skipped_dirty_tree");
    assert_eq!(res_dirty["rolled_back"], false);
    assert_eq!(fs::read_to_string(sdir.join("Cargo.toml")).unwrap(), uncommitted_content);
    assert!(upd.load_bad_commits().is_empty());

    // 3b. Boot sentinel crash rollback also refuses dirty rollback and preserves uncommitted file
    fs::write(
        sdir.join("boot_sentinel.json"),
        json!({"commit": c2, "previous_commit": c1, "pid": 99999}).to_string(),
    )
    .unwrap();
    let bs_res = boot_sentinel::check_and_mark_boot(&sdir);
    assert!(!bs_res.rolled_back);
    assert_eq!(bs_res.status, "rollback_skipped_dirty_tree");
    assert_eq!(fs::read_to_string(sdir.join("Cargo.toml")).unwrap(), uncommitted_content);
    assert!(upd.load_bad_commits().is_empty());
}

#[tokio::test]
async fn test_update_controls_blocked_from_browsers_and_bad_requests_cannot_break_server() {
    let tmp = TempDir::new().unwrap();
    let (base, _state, handle) = spawn_test_server(tmp.path()).await;
    let client = reqwest::Client::new();

    // 1. Browser / website Origin, Sec-Fetch-Site, Referer, Proxy, and DNS-rebinding Host headers all blocked
    let r_origin = client
        .get(format!("{base}/api/server/update/status"))
        .header("Origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r_origin.status(), 403);
    assert!(r_origin.headers().get("access-control-allow-origin").is_none());

    let r_fetch = client
        .post(format!("{base}/api/server/update/check"))
        .header("Sec-Fetch-Site", "cross-site")
        .header("X-Custroll-Pairing-Secret", "cpair_rust_unit_secret_12345")
        .send()
        .await
        .unwrap();
    assert_eq!(r_fetch.status(), 403);
    assert!(r_fetch.headers().get("access-control-allow-origin").is_none());

    let r_ref = client
        .delete(format!("{base}/api/server/update/bad-commits"))
        .header("Referer", "https://evil.example/attack.html")
        .header("X-Custroll-Pairing-Secret", "cpair_rust_unit_secret_12345")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ref.status(), 403);

    let r_xff = client
        .post(format!("{base}/api/server/update/check"))
        .header("X-Forwarded-For", "203.0.113.55")
        .header("X-Custroll-Pairing-Secret", "cpair_rust_unit_secret_12345")
        .send()
        .await
        .unwrap();
    assert_eq!(r_xff.status(), 403);

    let r_rebind = client
        .get(format!("{base}/api/server/update/status"))
        .header("Host", "evil.example:8765")
        .send()
        .await
        .unwrap();
    assert_eq!(r_rebind.status(), 403);

    // Without pairing secret, mutating update endpoints require auth (401)
    let r_nosec = client
        .post(format!("{base}/api/server/update/check"))
        .send()
        .await
        .unwrap();
    assert_eq!(r_nosec.status(), 401);

    // Legitimate local admin CLI (loopback, no browser headers, with pairing secret) succeeds without CORS
    let r_ok = client
        .delete(format!("{base}/api/server/update/bad-commits"))
        .header("X-Custroll-Pairing-Secret", "cpair_rust_unit_secret_12345")
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), 200);
    assert!(r_ok.headers().get("access-control-allow-origin").is_none());
    assert_eq!(
        r_ok.headers().get("cache-control").and_then(|v| v.to_str().ok()),
        Some("no-store")
    );

    // 2. Malformed raw multi-byte UTF-8 Authorization header over raw TCP must NOT panic or break server
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let addr_str = base.trim_start_matches("http://");
        let mut s = tokio::net::TcpStream::connect(addr_str).await.unwrap();
        let raw_req = format!("GET /api/devices HTTP/1.1\r\nHost: {addr_str}\r\nAuthorization: 🦀🦀🦀🦀🦀\r\nConnection: close\r\n\r\n");
        s.write_all(raw_req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 512];
        let n = tokio::time::timeout(std::time::Duration::from_secs(3), s.read(&mut buf))
            .await
            .unwrap()
            .unwrap();
        let resp_head = String::from_utf8_lossy(&buf[..n]);
        assert!(
            resp_head.contains(" 401 ") || resp_head.contains(" 400 "),
            "Unexpected raw UTF-8 response: {resp_head}"
        );
    }
    assert_eq!(safe_prefix("🦀🦀🦀", 2), "🦀🦀");

    // 3. Poisoned Mutex & RwLock recover cleanly without permanently breaking callers
    let m = Arc::new(Mutex::new(42));
    let m2 = Arc::clone(&m);
    let _ = std::thread::spawn(move || {
        let _g = m2.lock().unwrap();
        panic!("simulated panic while holding mutex");
    })
    .join();
    assert!(m.is_poisoned());
    assert_eq!(*lock_unpoisoned(&m), 42);

    let rw = Arc::new(RwLock::new("ok"));
    let rw2 = Arc::clone(&rw);
    let _ = std::thread::spawn(move || {
        let _g = rw2.write().unwrap();
        panic!("simulated panic while holding rwlock");
    })
    .join();
    assert!(rw.is_poisoned());
    assert_eq!(*read_unpoisoned(&rw), "ok");

    // Server still healthy after all malformed requests
    let h = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(h.status(), 200);

    handle.abort();
}
