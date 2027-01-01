use serde_json::Value;
use std::fs;
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn find_free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn test_standalone_real_server_restart_without_supervisor() {
    let bin = env!("CARGO_BIN_EXE_custroll-server");
    let tmp = TempDir::new().unwrap();
    let remote = tmp.path().join("remote.git");
    let clone = tmp.path().join("clone");
    let sdir = clone.join("server");

    let git = |dir: &std::path::Path, args: &[&str]| {
        let out = Command::new("git").args(args).current_dir(dir).output().unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    git(tmp.path(), &["init", "--bare", "-b", "main", remote.to_str().unwrap()]);
    git(tmp.path(), &["clone", remote.to_str().unwrap(), clone.to_str().unwrap()]);
    git(&clone, &["checkout", "-b", "main"]);
    git(&clone, &["config", "user.email", "test@custroll.local"]);
    git(&clone, &["config", "user.name", "Test"]);

    fs::create_dir_all(sdir.join("static")).unwrap();
    fs::write(sdir.join("static").join("landing.html"), "<h1>Custroll</h1>").unwrap();
    fs::write(sdir.join("static").join("control.html"), "<h1>Control</h1>").unwrap();
    fs::write(
        sdir.join("Cargo.toml"),
        "[package]\nname = \"custroll-server\"\nversion = \"4.0.0\"\n",
    )
    .unwrap();
    git(&clone, &["add", "."]);
    git(&clone, &["commit", "-m", "initial 4.0.0"]);
    git(&clone, &["push", "-u", "origin", "main"]);

    let port = find_free_port();
    let base = format!("http://127.0.0.1:{port}");

    // Launch real standalone binary (no systemd, wrong PORT=9999 env var to prove real bound-port detection)
    let mut child = Command::new(bin)
        .args(["--host", "127.0.0.1", "--port", &port.to_string(), "--server-dir", sdir.to_str().unwrap()])
        .current_dir(&sdir)
        .env("PORT", "9999")
        .env("PUBLIC_BASE_URL", &base)
        .env("AUTO_UPDATE_ENABLED", "1")
        .env("AUTO_UPDATE_INTERVAL_SECONDS", "3600")
        .env("AUTO_UPDATE_SKIP_BUILD", "1")
        .env("AUTO_UPDATE_RESTART_MODE", "exec")
        .env("SHUTDOWN_GRACE_SECONDS", "2")
        .env("TWO_FACTOR_GEOIP_ENABLED", "0")
        .env("CUSTROLL_PAIRING_SECRET", "cpair_restart_test_12345")
        .env_remove("INVOCATION_ID")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn custroll-server");

    let old_pid = child.id();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    // Wait for initial server to become healthy
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut initial_health: Option<Value> = None;
    while Instant::now() < deadline {
        if let Ok(r) = client.get(format!("{base}/health")).send().await {
            if r.status() == 200 {
                initial_health = r.json().await.ok();
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let h0 = initial_health.expect("initial server failed to become healthy");
    assert_eq!(h0["auto_update"]["pid"], old_pid);
    assert_eq!(h0["auto_update"]["bound_port"], port);

    // Push a new commit to origin/main from a second clone
    let pusher = tmp.path().join("pusher");
    git(tmp.path(), &["clone", remote.to_str().unwrap(), pusher.to_str().unwrap()]);
    git(&pusher, &["config", "user.email", "test@custroll.local"]);
    git(&pusher, &["config", "user.name", "Test"]);
    fs::write(
        pusher.join("server").join("Cargo.toml"),
        "[package]\nname = \"custroll-server\"\nversion = \"4.0.99\"\n",
    )
    .unwrap();
    git(&pusher, &["add", "."]);
    git(&pusher, &["commit", "-m", "Bump to 4.0.99"]);
    git(&pusher, &["push", "origin", "main"]);
    let new_commit = git(&pusher, &["rev-parse", "HEAD"]);

    // Trigger immediate update check (authenticated with server pairing secret)
    let upd_resp: Value = client
        .post(format!("{base}/api/server/update/check"))
        .header("X-Custroll-Pairing-Secret", "cpair_restart_test_12345")
        .send()
        .await
        .expect("update check request failed")
        .json()
        .await
        .unwrap();
    assert_eq!(upd_resp["updated"], true, "upd_resp={upd_resp}");
    assert_eq!(upd_resp["restarted"], true, "upd_resp={upd_resp}");

    // Verify original PID actually exits
    let exit_deadline = Instant::now() + Duration::from_secs(10);
    let mut exited = false;
    while Instant::now() < exit_deadline {
        if let Ok(Some(_)) = child.try_wait() {
            exited = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(exited, "Original server process {old_pid} did not exit!");

    // Wait for restarted server with a NEW PID to come back up on the same port
    let restart_deadline = Instant::now() + Duration::from_secs(20);
    let mut new_pid: u64 = 0;
    let mut verified_notice = false;
    while Instant::now() < restart_deadline {
        if let Ok(r) = client.get(format!("{base}/health")).send().await {
            if r.status() == 200 {
                if let Ok(v) = r.json::<Value>().await {
                    let pid_now = v["auto_update"]["pid"].as_u64().unwrap_or(0);
                    if pid_now > 0 && pid_now != old_pid as u64 {
                        new_pid = pid_now;
                        if sdir.join("last_update_notice.json").exists()
                            && !sdir.join("pending_restart.json").exists()
                            && !sdir.join("boot_sentinel.json").exists()
                        {
                            verified_notice = true;
                            break;
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }

    // Clean up restarted process before asserting
    if new_pid > 0 {
        #[cfg(windows)]
        {
            let _ = Command::new("taskkill")
                .args(["/PID", &new_pid.to_string(), "/F"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(unix)]
        {
            let _ = Command::new("kill")
                .args(["-TERM", &new_pid.to_string()])
                .status();
        }
    }

    assert!(new_pid > 0 && new_pid != old_pid as u64, "Restarted server never came back with a new PID!");
    assert!(verified_notice, "Post-restart verification did not complete cleanly!");
    let clone_head = git(&clone, &["rev-parse", "HEAD"]);
    assert_eq!(clone_head, new_commit);
}

#[test]
fn test_deliberate_stop_marker_prevents_restarter_resurrection() {
    let bin = env!("CARGO_BIN_EXE_custroll-server");
    let tmp = TempDir::new().unwrap();
    let sentinel = tmp.path().join("boot_sentinel.json");
    let stop_marker = tmp.path().join("stop_requested.marker");
    let port = find_free_port();

    // Write stop_requested.marker BEFORE restarter runs (simulating deliberate user stop)
    fs::write(&stop_marker, "1700000000\n").unwrap();
    fs::write(&sentinel, r#"{"commit":"abc","previous_commit":"def"}"#).unwrap();

    let st = Command::new(bin)
        .args([
            "--internal-restarter",
            "0",
            tmp.path().to_str().unwrap(),
            sentinel.to_str().unwrap(),
            stop_marker.to_str().unwrap(),
            bin,
            "--",
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
        ])
        .status()
        .expect("run internal restarter");
    assert!(st.success());
    // Stop marker should be consumed and NO server should be listening on `port`
    assert!(!stop_marker.exists());
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", port)).is_err(),
        "Restarter resurrected server despite deliberate stop marker!"
    );
}
