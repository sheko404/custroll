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

#[tokio::test]
async fn test_control_page_no_xss_and_strict_csp() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let ctrl_html = fs::read_to_string(manifest_dir.join("static").join("control.html")).unwrap();
    let ctrl_js = fs::read_to_string(manifest_dir.join("static").join("control.js")).unwrap();

    // Neither control.html nor control.js may ever use innerHTML or inline event handlers
    assert!(!ctrl_html.contains("innerHTML"), "control.html must not use innerHTML");
    assert!(!ctrl_html.contains("onclick="), "control.html must not use inline onclick=");
    assert!(!ctrl_js.contains("innerHTML"), "control.js must not use innerHTML");
    assert!(!ctrl_js.contains("outerHTML"), "control.js must not use outerHTML");
    assert!(!ctrl_js.contains("insertAdjacentHTML"), "control.js must not use insertAdjacentHTML");
    assert!(ctrl_js.contains("ALLOWED_IMG_MIMES"), "control.js must allowlist screenshot MIME types");

    let tmp = TempDir::new().unwrap();
    let (base, _state, handle) = spawn_test_server(tmp.path()).await;
    fs::write(tmp.path().join("static").join("control.html"), &ctrl_html).unwrap();
    fs::write(tmp.path().join("static").join("control.js"), &ctrl_js).unwrap();

    let client = reqwest::Client::new();
    let r_html = client.get(format!("{base}/control")).send().await.unwrap();
    assert_eq!(r_html.status(), 200);
    let csp = r_html
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(csp.contains("script-src 'self'"), "CSP must block inline scripts: {csp}");
    assert!(csp.contains("connect-src 'self'"), "CSP must block external exfiltration: {csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "CSP must block framing: {csp}");
    assert_eq!(
        r_html.headers().get("x-content-type-options").and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );

    let r_js = client.get(format!("{base}/control.js")).send().await.unwrap();
    assert_eq!(r_js.status(), 200);
    assert!(r_js.text().await.unwrap().contains("ALLOWED_IMG_MIMES"));

    handle.abort();
}

#[tokio::test]
async fn test_cancelled_command_drains_cleanly_and_stalled_reader_queue_is_bounded() {
    use custroll_server::device_hub::DeviceHub;
    use tokio::sync::{mpsc, watch};

    // 1. Aborting an in-flight command (like a cancelled scheduled call) MUST release active_commands & pending
    let hub = Arc::new(DeviceHub::new());
    let (tx, mut rx) = mpsc::channel(16);
    let (disc_tx, _disc_rx) = watch::channel(false);
    let _sess = hub
        .register("OWN11111", "dev-cancel", "Phone", tx, disc_tx, false, "15", 1080, 2400)
        .await;

    let hub_c = Arc::clone(&hub);
    let cmd_task = tokio::spawn(async move {
        let _ = hub_c
            .send_command("OWN11111", "incoming_call", json!({}), Some("dev-cancel"), 60.0, "", None)
            .await;
    });

    // Wait until the command frame arrives on the device channel
    let mut saw_cmd = false;
    for _ in 0..10 {
        if let Ok(Some(axum::extract::ws::Message::Text(t))) =
            tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv()).await
        {
            if t.contains("\"incoming_call\"") {
                saw_cmd = true;
                break;
            }
        }
    }
    assert!(saw_cmd, "Expected incoming_call command frame");
    assert_eq!(hub.in_flight_count().await, 1);

    // Abort the calling task mid-await (exactly what CallScheduler::cancel_scheduled does!)
    cmd_task.abort();
    let _ = cmd_task.await;

    // In-flight count MUST immediately drop to 0 and drain MUST succeed!
    assert_eq!(hub.in_flight_count().await, 0);
    assert!(hub.wait_for_drain(0.5, 0.02).await);

    // 2. Bounded outbound queue: a device that stops reading hits capacity and signals disconnect (level-triggered!)
    let (tx_slow, _rx_unread) = mpsc::channel(4);
    let (disc_slow_tx, disc_slow_rx) = watch::channel(false);
    let sess_slow = hub
        .register("OWN22222", "dev-slow", "SlowPhone", tx_slow, disc_slow_tx, false, "15", 1080, 2400)
        .await;

    let mut failed_full = false;
    for i in 0..16 {
        if sess_slow.send_json(&json!({"type": "ping", "seq": i})).is_err() {
            failed_full = true;
            break;
        }
    }
    assert!(failed_full, "Bounded queue must reject sends when reader stops draining");
    assert!(*disc_slow_rx.borrow(), "disconnect watch channel must be true when outbound queue overflows");
}

#[tokio::test]
async fn test_unified_file_size_limit_and_async_health() {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;

    struct EnvReset(&'static str);
    impl Drop for EnvReset {
        fn drop(&mut self) {
            std::env::remove_var(self.0);
        }
    }
    std::env::set_var("CUSTROLL_MAX_FILE_BYTES", "2048");
    let _guard = EnvReset("CUSTROLL_MAX_FILE_BYTES");

    let tmp = TempDir::new().unwrap();
    let (base, state, handle) = spawn_test_server(tmp.path()).await;
    let client = reqwest::Client::new();

    // Pair a device and disable 2FA for direct endpoint testing
    let paired: Value = client
        .post(format!("{base}/api/devices/pair"))
        .header("X-Custroll-Pairing-Secret", "cpair_rust_unit_secret_12345")
        .json(&json!({"label": "LimitPhone", "device_id": "dev-limit"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = paired["code"].as_str().unwrap().to_string();
    let secret = paired["device_secret"].as_str().unwrap().to_string();

    let r_2fa = client
        .post(format!("{base}/api/2fa/settings"))
        .header("X-Custroll-Device-Secret", &secret)
        .json(&json!({"enabled": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_2fa.status(), 200);

    let big_bytes = vec![0x42u8; 3000];
    let big_b64 = B64.encode(&big_bytes);

    // 1. /api/files/upload_base64 rejects > limit with 413
    let r_b64 = client
        .post(format!("{base}/api/files/upload_base64"))
        .header("Authorization", format!("Bearer {code}"))
        .json(&json!({"filename": "big.bin", "content_base64": big_b64}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_b64.status(), 413, "upload_base64 must enforce unified limit");

    let make_multipart_body = |filename: &str, data: &[u8]| -> (String, Vec<u8>) {
        let boundary = "custrolltestboundary999";
        let mut body = Vec::new();
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(data);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        (format!("multipart/form-data; boundary={boundary}"), body)
    };

    // 2. /api/files/upload (multipart) rejects > limit with 413
    let (ct_upload, mp_upload) = make_multipart_body("big.bin", &big_bytes);
    let r_mp = client
        .post(format!("{base}/api/files/upload"))
        .header("Authorization", format!("Bearer {code}"))
        .header("Content-Type", ct_upload)
        .body(mp_upload)
        .send()
        .await
        .unwrap();
    assert_eq!(r_mp.status(), 413, "multipart /api/files/upload must enforce unified limit");

    // 3. /api/files/push/:id rejects > limit with 413
    let tid = state.file_cache.reserve_pull(&code);
    let r_push = client
        .post(format!("{base}/api/files/push/{tid}"))
        .header("X-Custroll-Device-Secret", &secret)
        .body(big_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_push.status(), 413, "/api/files/push must enforce unified limit");

    // 4. /api/call (JSON audio_base64) rejects > limit with 413 (same limit, not 25 MB!)
    let r_call = client
        .post(format!("{base}/api/call"))
        .header("Authorization", format!("Bearer {code}"))
        .json(&json!({"audio_base64": big_b64}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_call.status(), 413, "/api/call must enforce unified limit");

    // 5. /api/call/audio (multipart) rejects > limit with 413
    let (ct_audio, mp_audio) = make_multipart_body("voice.mp3", &big_bytes);
    let r_call_audio = client
        .post(format!("{base}/api/call/audio"))
        .header("Authorization", format!("Bearer {code}"))
        .header("Content-Type", ct_audio)
        .body(mp_audio)
        .send()
        .await
        .unwrap();
    assert_eq!(r_call_audio.status(), 413, "/api/call/audio must enforce unified limit");

    // 6. MCP send_file_to_phone rejects > limit
    let r_mcp_file: Value = client
        .post(format!("{base}/mcp/"))
        .header("Authorization", format!("Bearer {code}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "send_file_to_phone",
                "arguments": {"filename": "big.bin", "content_base64": big_b64}
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_mcp_file["result"]["isError"], true, "MCP send_file_to_phone must reject oversized file: {r_mcp_file}");

    // 7. MCP call_user rejects > limit
    let r_mcp_call: Value = client
        .post(format!("{base}/mcp/"))
        .header("Authorization", format!("Bearer {code}"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "call_user",
                "arguments": {"audio_base64": big_b64}
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r_mcp_call["result"]["isError"], true, "MCP call_user must reject oversized audio: {r_mcp_call}");

    // 8. Async FileRelayCache put/pop works cleanly off Tokio worker and rejects > limit
    let err = state
        .file_cache
        .put_async(code.clone(), "too_big.bin".into(), big_bytes, "application/octet-stream".into())
        .await;
    assert!(err.is_err());
    let ok_item = state
        .file_cache
        .put_async(code.clone(), "ok.bin".into(), vec![1, 2, 3], "application/octet-stream".into())
        .await
        .unwrap();
    let (_, popped) = state
        .file_cache
        .pop_for_owner_async(ok_item.file_id, code.clone())
        .await
        .unwrap();
    assert_eq!(popped, vec![1, 2, 3]);

    // 9. /health remains healthy and responsive with offloaded checks
    let r_h = client.get(format!("{base}/health")).send().await.unwrap();
    assert_eq!(r_h.status(), 200);

    handle.abort();
}

#[tokio::test]
async fn test_scheduled_calls_and_geo_cache_caps() {
    use custroll_server::call_scheduler::{CallScheduler, ScheduleCallArgs};
    use custroll_server::device_hub::DeviceHub;

    // 1. CallScheduler enforces per-owner scheduled cap AND global cap
    let sched = Arc::new(CallScheduler::with_limits(2, 3));
    let hub = Arc::new(DeviceHub::new());
    let fcache = Arc::new(FileRelayCache::new());

    let mk_args = |owner: &str| ScheduleCallArgs {
        owner_code: owner.to_string(),
        device_id: None,
        public_base_url: "http://127.0.0.1:8000".to_string(),
        caller_name: "Bot".to_string(),
        message: "Ping".to_string(),
        audio_bytes: None,
        audio_filename: String::new(),
        audio_mime_type: String::new(),
        audio_url: String::new(),
        language: String::new(),
        speech_rate: 1.0,
        ring_timeout_s: 15,
        auto_hang_up: true,
        delay_seconds: 300.0,
        fire_at: 9999999999.0,
    };

    let c1 = sched
        .schedule_call(Arc::clone(&hub), Arc::clone(&fcache), mk_args("OWNER111"))
        .await
        .unwrap();
    let c2 = sched
        .schedule_call(Arc::clone(&hub), Arc::clone(&fcache), mk_args("OWNER111"))
        .await
        .unwrap();
    // 3rd scheduled call for same owner must be rejected (per-owner cap = 2)
    let err_owner = sched
        .schedule_call(Arc::clone(&hub), Arc::clone(&fcache), mk_args("OWNER111"))
        .await;
    assert!(err_owner.is_err(), "Per-owner scheduled call cap must reject excess calls");

    // Different owner can take the 3rd global slot, 4th must be rejected (global cap = 3)
    let c3 = sched
        .schedule_call(Arc::clone(&hub), Arc::clone(&fcache), mk_args("OWNER222"))
        .await
        .unwrap();
    let err_global = sched
        .schedule_call(Arc::clone(&hub), Arc::clone(&fcache), mk_args("OWNER333"))
        .await;
    assert!(err_global.is_err(), "Global scheduled call cap must reject when all slots active");
    assert_eq!(sched.total_calls_len(), 3);

    // Cancelling one frees a slot for OWNER111 (evicting the finished/cancelled entry if needed)
    let (found, was_sched) = sched.cancel_scheduled("OWNER111", &c1.call_id).unwrap();
    assert!(found && was_sched);
    let c4 = sched
        .schedule_call(Arc::clone(&hub), Arc::clone(&fcache), mk_args("OWNER111"))
        .await
        .unwrap();
    assert!(sched.total_calls_len() <= 3);

    // Clean up background timer tasks
    let _ = sched.cancel_scheduled("OWNER111", &c2.call_id);
    let _ = sched.cancel_scheduled("OWNER222", &c3.call_id);
    let _ = sched.cancel_scheduled("OWNER111", &c4.call_id);

    // 2. TwoFactorManager::geo_cache enforces cap: prunes expired first, then evicts oldest
    let tmp = TempDir::new().unwrap();
    let tf = TwoFactorManager::new(tmp.path().join("tf_cap.json"), Some(86400))
        .with_max_geo_cache_entries(3);
    tf.insert_geo_cache_entry("1.1.1.1".into(), 100.0, "Oldest".into());
    tf.insert_geo_cache_entry("2.2.2.2".into(), 200.0, "Middle".into());
    tf.insert_geo_cache_entry("3.3.3.3".into(), 300.0, "Newest".into());
    assert_eq!(tf.geo_cache_len(), 3);

    // Inserting a 4th fresh entry within TTL evicts "1.1.1.1" (oldest)
    tf.insert_geo_cache_entry("4.4.4.4".into(), 350.0, "Fourth".into());
    assert_eq!(tf.geo_cache_len(), 3);
    assert!(tf.geo_cache_get("1.1.1.1").is_none());
    assert_eq!(tf.geo_cache_get("4.4.4.4").as_deref(), Some("Fourth"));

    // Inserting after TTL (>3600s later) prunes all expired entries
    tf.insert_geo_cache_entry("5.5.5.5".into(), 5000.0, "Fresh".into());
    assert_eq!(tf.geo_cache_len(), 1);
    assert_eq!(tf.geo_cache_get("5.5.5.5").as_deref(), Some("Fresh"));
}

#[tokio::test]
async fn test_app_settings_auto_update_and_hide_sensitive() {
    use custroll_server::self_updater::ServerAutoUpdater;
    use tokio::sync::{mpsc, watch};

    struct EnvReset(&'static str);
    impl Drop for EnvReset {
        fn drop(&mut self) {
            std::env::remove_var(self.0);
        }
    }
    std::env::remove_var("AUTO_UPDATE_ENABLED");
    let _guard = EnvReset("AUTO_UPDATE_ENABLED");

    let tmp = TempDir::new().unwrap();
    let (base, state, handle) = spawn_test_server(tmp.path()).await;
    let client = reqwest::Client::new();

    // Pair a device
    let paired: Value = client
        .post(format!("{base}/api/devices/pair"))
        .header("X-Custroll-Pairing-Secret", "cpair_rust_unit_secret_12345")
        .json(&json!({"label": "SettingsPhone", "device_id": "dev-settings"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = paired["code"].as_str().unwrap().to_string();
    let secret = paired["device_secret"].as_str().unwrap().to_string();

    // Disable 2FA for direct agent request testing
    assert_eq!(
        client
            .post(format!("{base}/api/2fa/settings"))
            .header("X-Custroll-Device-Secret", &secret)
            .json(&json!({"enabled": false}))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 1. Agent code MUST NOT read or modify /api/settings
    assert_eq!(
        client
            .get(format!("{base}/api/settings"))
            .header("Authorization", format!("Bearer {code}"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .post(format!("{base}/api/settings"))
            .header("Authorization", format!("Bearer {code}"))
            .json(&json!({"auto_update_enabled": false, "hide_sensitive": false}))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 2. Verify fresh default (no env override): auto_update_enabled is true by default
    let fresh_dir = TempDir::new().unwrap();
    std::env::remove_var("AUTO_UPDATE_ENABLED");
    assert!(
        ServerAutoUpdater::from_env(fresh_dir.path().to_path_buf()).is_enabled(),
        "Fresh server without AUTO_UPDATE_ENABLED env must default to auto_update_enabled=true"
    );

    // spawn_test_server sets AUTO_UPDATE_ENABLED=0, while hide_sensitive defaults to true
    let def_res: Value = client
        .get(format!("{base}/api/settings"))
        .header("X-Custroll-Device-Secret", &secret)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(def_res["auto_update_enabled"], false);
    assert_eq!(def_res["hide_sensitive"], true);

    // 3. Turning auto_update_enabled ON writes AUTO_UPDATE_ENABLED=1 to .env and starts updater
    let on_res: Value = client
        .post(format!("{base}/api/settings"))
        .header("X-Custroll-Device-Secret", &secret)
        .json(&json!({"auto_update_enabled": true}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(on_res["auto_update_enabled"], true);
    assert_eq!(on_res["hide_sensitive"], true);
    let env_txt_on = fs::read_to_string(tmp.path().join(".env")).unwrap();
    assert!(env_txt_on.contains("AUTO_UPDATE_ENABLED=1"), "Expected AUTO_UPDATE_ENABLED=1 in .env, got: {env_txt_on}");
    let reloaded_on = ServerAutoUpdater::from_env(tmp.path().to_path_buf());
    assert!(reloaded_on.is_enabled(), "Reloaded updater must respect AUTO_UPDATE_ENABLED=1 from .env");

    // 4. Turning auto_update_enabled OFF writes AUTO_UPDATE_ENABLED=0 to .env and stops updater
    let off_res: Value = client
        .post(format!("{base}/api/settings"))
        .header("X-Custroll-Device-Secret", &secret)
        .json(&json!({"auto_update_enabled": false}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(off_res["auto_update_enabled"], false);
    let env_txt_off = fs::read_to_string(tmp.path().join(".env")).unwrap();
    assert!(env_txt_off.contains("AUTO_UPDATE_ENABLED=0"), "Expected AUTO_UPDATE_ENABLED=0 in .env, got: {env_txt_off}");
    let reloaded_off = ServerAutoUpdater::from_env(tmp.path().to_path_buf());
    assert!(!reloaded_off.is_enabled(), "Reloaded updater must respect AUTO_UPDATE_ENABLED=0 from .env");

    // 5. Register a mock device that returns password & OTP text and echoes hide_sensitive param
    let (tx, mut rx) = mpsc::channel(32);
    let (disc_tx, _disc_rx) = watch::channel(false);
    let sess = state
        .hub
        .register(&code, "dev-settings", "SettingsPhone", tx, disc_tx, false, "15", 1080, 2400)
        .await;
    let hub_ref = Arc::clone(&state.hub);
    let tf_ref = Arc::clone(&state.two_factor);
    let mock_dev = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if let axum::extract::ws::Message::Text(txt) = msg {
                if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                    if v.get("type").and_then(|t| t.as_str()) == Some("command") {
                        let id = v["id"].as_str().unwrap_or("").to_string();
                        let cmd = v["command"].as_str().unwrap_or("");
                        let hs = v["params"]["hide_sensitive"].as_bool().unwrap_or(true);
                        let resp = match cmd {
                            "screen" => json!({
                                "id": id,
                                "ok": true,
                                "data": {
                                    "received_hide_sensitive": hs,
                                    "nodes": [{
                                        "id": 1,
                                        "role": "EditText",
                                        "text": "MySuperSecret99",
                                        "text_length": 15,
                                        "is_password": true
                                    }]
                                }
                            }),
                            "notifications" => json!({
                                "id": id,
                                "ok": true,
                                "data": {
                                    "received_hide_sensitive": hs,
                                    "notifications": [{
                                        "package": "com.bank.sms",
                                        "title": "Bank",
                                        "text": "Your verification code is 849201"
                                    }]
                                }
                            }),
                            _ => json!({"id": id, "ok": true, "data": {}}),
                        };
                        hub_ref.handle_incoming(&sess, resp, &tf_ref);
                    }
                }
            }
        }
    });

    // With hide_sensitive ON (default): server forwards hide_sensitive=true AND redacts password + OTP
    let scr_on: Value = client
        .get(format!("{base}/api/screen?format=json"))
        .header("Authorization", format!("Bearer {code}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scr_on["data"]["received_hide_sensitive"], true);
    assert_eq!(scr_on["data"]["nodes"][0]["text"], "[PASSWORD_REDACTED]");

    let notif_on: Value = client
        .get(format!("{base}/api/notifications"))
        .header("Authorization", format!("Bearer {code}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(notif_on["data"]["received_hide_sensitive"], true);
    assert_eq!(notif_on["data"]["notifications"][0]["text"], "[OTP_REDACTED]");

    // Turn hide_sensitive OFF via /api/settings -> server forwards hide_sensitive=false AND passes real text
    let hs_off: Value = client
        .post(format!("{base}/api/settings"))
        .header("X-Custroll-Device-Secret", &secret)
        .json(&json!({"hide_sensitive": false}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hs_off["hide_sensitive"], false);

    let scr_off: Value = client
        .get(format!("{base}/api/screen?format=json"))
        .header("Authorization", format!("Bearer {code}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(scr_off["data"]["received_hide_sensitive"], false);
    assert_eq!(scr_off["data"]["nodes"][0]["text"], "MySuperSecret99");

    let notif_off: Value = client
        .get(format!("{base}/api/notifications"))
        .header("Authorization", format!("Bearer {code}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(notif_off["data"]["received_hide_sensitive"], false);
    assert_eq!(notif_off["data"]["notifications"][0]["text"], "Your verification code is 849201");

    mock_dev.abort();
    handle.abort();
}
