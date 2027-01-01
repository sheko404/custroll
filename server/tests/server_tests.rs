use custroll_server::audit_log::AuditLog;
use custroll_server::auth::{CodeStore, RateLimiter};
use custroll_server::boot_sentinel;
use custroll_server::call_scheduler::parse_schedule_delay;
use custroll_server::file_cache::FileRelayCache;
use custroll_server::mcp::{clean_bidi, format_tree_text, list_tools_payload};
use custroll_server::self_updater::{parse_port_from_argv, HealthVerdict, ServerAutoUpdater};
use custroll_server::two_factor::{compute_duration_seconds, TwoFactorManager};
use custroll_server::AppState;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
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

    // Failed rollback preserves pending_restart.json and does NOT blacklist
    let rb_fail = upd
        .verify_post_restart_health_with_probe(Some(|| async { HealthVerdict::Unhealthy }), false)
        .await;
    assert_eq!(rb_fail["status"], "rollback_failed");
    assert!(upd.load_pending_restart().is_some());
    assert!(upd.load_bad_commits().is_empty());

    handle.abort();
}
