use custroll_server::auth::CodeStore;
use custroll_server::self_updater::SYSTEMD_RESTART_EXIT_CODE;
use custroll_server::{boot_sentinel, self_updater, AppState, APP_VERSION};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn resolve_server_dir(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    if let Ok(env_dir) = std::env::var("CUSTROLL_SERVER_DIR") {
        if !env_dir.trim().is_empty() {
            return PathBuf::from(env_dir.trim());
        }
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if cwd.join("Cargo.toml").exists() || cwd.join("static").exists() {
        return cwd;
    }
    if cwd.join("server").join("Cargo.toml").exists() {
        return cwd.join("server");
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(p) = exe.parent().and_then(|p| p.parent()).and_then(|p| p.parent()) {
            if p.join("Cargo.toml").exists() || p.join("static").exists() {
                return p.to_path_buf();
            }
        }
    }
    cwd
}

fn handle_codes_cli(server_dir: &PathBuf, sub_args: &[String]) {
    let codes_path = server_dir.join("codes.json");
    let store = CodeStore::new(codes_path);
    match sub_args.first().map(|s| s.as_str()) {
        Some("new") => {
            let label = sub_args.get(1).map(|s| s.as_str()).unwrap_or("my-device");
            let code = store.create_code(label, None);
            println!("New code: {code}");
        }
        Some("list") => {
            let codes = store.list_codes();
            println!(
                "{}",
                serde_json::to_string_pretty(&codes).unwrap_or_else(|_| "{}".to_string())
            );
        }
        Some("revoke") => {
            if let Some(c) = sub_args.get(1) {
                if store.revoke(c) {
                    println!("Revoked.");
                } else {
                    println!("Code not found.");
                    std::process::exit(1);
                }
            } else {
                eprintln!("Usage: custroll-server codes revoke <8-CHAR-CODE>");
                std::process::exit(2);
            }
        }
        _ => {
            eprintln!("Usage: custroll-server codes <new [label]|list|revoke <code>>");
            std::process::exit(2);
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.get(1).map(|s| s.as_str()) == Some("--internal-restarter") {
        self_updater::run_internal_restarter(&args);
    }

    let mut cli_host: Option<String> = None;
    let mut cli_port: Option<u16> = None;
    let mut cli_server_dir: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--version" | "-V" => {
                println!("custroll-server {APP_VERSION}");
                return;
            }
            "codes" => {
                let sdir = resolve_server_dir(cli_server_dir);
                let _ = dotenvy::from_path(sdir.join(".env"));
                handle_codes_cli(&sdir, &args[i + 1..]);
                return;
            }
            "--host" if i + 1 < args.len() => {
                cli_host = Some(args[i + 1].clone());
                i += 2;
            }
            "--port" | "-p" if i + 1 < args.len() => {
                if let Ok(p) = args[i + 1].parse::<u16>() {
                    cli_port = Some(p);
                }
                i += 2;
            }
            "--server-dir" if i + 1 < args.len() => {
                cli_server_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => {
                if let Some(rest) = other.strip_prefix("--port=") {
                    if let Ok(p) = rest.parse::<u16>() {
                        cli_port = Some(p);
                    }
                } else if let Some(rest) = other.strip_prefix("--host=") {
                    cli_host = Some(rest.to_string());
                } else if let Some(rest) = other.strip_prefix("--server-dir=") {
                    cli_server_dir = Some(PathBuf::from(rest));
                }
                i += 1;
            }
        }
    }

    let server_dir = resolve_server_dir(cli_server_dir);

    // Clear any prior deliberate-stop marker on fresh startup
    boot_sentinel::clear_stop_marker(&server_dir);

    // Boot sentinel runs FIRST before loading config/state so crash-on-boot rolls back safely
    let _sentinel_res = boot_sentinel::check_and_mark_boot(&server_dir);

    let _ = dotenvy::from_path(server_dir.join(".env"));

    let log_filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "custroll_server=info".to_string());
    let _ = tracing_subscriber::fmt()
        .with_env_filter(log_filter)
        .try_init();

    let host = cli_host
        .or_else(|| std::env::var("HOST").ok())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let port = cli_port
        .or_else(|| std::env::var("PORT").ok().and_then(|v| v.trim().parse().ok()))
        .unwrap_or(8765);

    let state = AppState::new(server_dir.clone());

    let legacy_warn = state.code_store.format_legacy_upgrade_warning();
    if !legacy_warn.is_empty() {
        println!("{legacy_warn}");
    }

    let bind_addr: SocketAddr = format!("{host}:{port}")
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], port)));
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .unwrap_or_else(|e| {
            eprintln!("Failed to bind to {bind_addr}: {e}");
            std::process::exit(1);
        });

    if let Ok(local_addr) = listener.local_addr() {
        state.updater.set_bound_port(local_addr.port());
        tracing::info!("Custroll Rust server v{APP_VERSION} listening on http://{local_addr}");
    }

    state.updater.start();

    let router = state.build_router();
    let shutdown_state = Arc::clone(&state);
    let deliberate_stop = Arc::new(AtomicBool::new(false));
    let deliberate_stop_sig = Arc::clone(&deliberate_stop);
    let grace_started = Arc::new(tokio::sync::Notify::new());
    let grace_started_sig = Arc::clone(&grace_started);
    let sdir_for_sig = server_dir.clone();

    let shutdown_future = async move {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        #[cfg(unix)]
        let terminate = async {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                sig.recv().await;
            }
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        let updater_shutdown = shutdown_state.shutdown_notify.notified();

        tokio::select! {
            _ = ctrl_c => {
                deliberate_stop_sig.store(true, Ordering::SeqCst);
                boot_sentinel::write_stop_marker(&sdir_for_sig);
                boot_sentinel::clear_boot_sentinel(&sdir_for_sig);
            },
            _ = terminate => {
                deliberate_stop_sig.store(true, Ordering::SeqCst);
                boot_sentinel::write_stop_marker(&sdir_for_sig);
                boot_sentinel::clear_boot_sentinel(&sdir_for_sig);
            },
            _ = updater_shutdown => {},
        }
        grace_started_sig.notify_one();
    };

    // Bounded graceful shutdown: if idle keep-alive sockets hold axum::serve open after
    // shutdown signal, force-exit after SHUTDOWN_GRACE_SECONDS (default 10s) so restarts
    // never stall and leave the user with no server.
    let grace_secs: u64 = std::env::var("SHUTDOWN_GRACE_SECONDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10)
        .clamp(1, 60);

    let serve_fut = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_future);

    let server_res = tokio::select! {
        res = serve_fut => Some(res),
        _ = async {
            grace_started.notified().await;
            tokio::time::sleep(Duration::from_secs(grace_secs)).await;
        } => {
            tracing::warn!("Graceful shutdown exceeded {grace_secs}s (open keep-alive connections); forcing clean exit.");
            None
        }
    };

    state.updater.stop().await;
    state.audit_log.shutdown();

    if let Some(Err(e)) = server_res {
        eprintln!("Server error: {e}");
        std::process::exit(1);
    }

    // Under systemd, exit with non-zero code 75 ONLY on an auto-update restart (so both
    // Restart=always and Restart=on-failure trigger a clean restart), while deliberate stops
    // always exit 0.
    if !deliberate_stop.load(Ordering::SeqCst)
        && state.restart_requested.load(Ordering::SeqCst)
        && self_updater::is_running_under_systemd()
    {
        std::process::exit(SYSTEMD_RESTART_EXIT_CODE);
    }
}
