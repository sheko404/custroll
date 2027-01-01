pub mod audit_log;
pub mod auth;
pub mod boot_sentinel;
pub mod call_scheduler;
pub mod device_hub;
pub mod file_cache;
pub mod mcp;
pub mod routes;
pub mod self_updater;
pub mod two_factor;

use crate::audit_log::AuditLog;
use crate::auth::{CodeStore, RateLimiter};
use crate::call_scheduler::CallScheduler;
use crate::device_hub::DeviceHub;
use crate::file_cache::FileRelayCache;
use crate::self_updater::ServerAutoUpdater;
use crate::two_factor::TwoFactorManager;
use axum::Router;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::Notify;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

pub struct AppState {
    pub server_dir: PathBuf,
    pub static_dir: PathBuf,
    pub public_base_url: String,
    pub github_repo: String,
    pub code_store: Arc<CodeStore>,
    pub rate_limiter: Arc<RateLimiter>,
    pub audit_log: Arc<AuditLog>,
    pub two_factor: Arc<TwoFactorManager>,
    pub hub: Arc<DeviceHub>,
    pub file_cache: Arc<FileRelayCache>,
    pub call_scheduler: Arc<CallScheduler>,
    pub updater: Arc<ServerAutoUpdater>,
    pub shutdown_notify: Arc<Notify>,
}

impl AppState {
    pub fn new(server_dir: PathBuf) -> Arc<Self> {
        let public_base_url = std::env::var("PUBLIC_BASE_URL")
            .unwrap_or_else(|_| "http://localhost:8765".to_string())
            .trim()
            .trim_end_matches('/')
            .to_string();
        let github_repo = std::env::var("GITHUB_REPO")
            .unwrap_or_else(|_| "sheko404/custroll".to_string())
            .trim()
            .to_string();

        let codes_path = std::env::var("CODES_FILE")
            .ok()
            .map(PathBuf::from)
            .unwrap_or_else(|| server_dir.join("codes.json"));
        let audit_path = std::env::var("AUDIT_LOG_PATH")
            .ok()
            .map(PathBuf::from)
            .unwrap_or_else(|| server_dir.join("audit.jsonl"));
        let tf_path = std::env::var("TWO_FACTOR_FILE")
            .ok()
            .map(PathBuf::from)
            .unwrap_or_else(|| server_dir.join("two_factor.json"));
        let static_dir = server_dir.join("static");

        let code_store = Arc::new(CodeStore::new(codes_path));
        let rate_limiter = Arc::new(RateLimiter::from_env());
        let audit_log = Arc::new(AuditLog::new(audit_path, None, None));
        let two_factor = Arc::new(TwoFactorManager::new(tf_path, None));
        let hub = Arc::new(DeviceHub::new());
        let file_cache = Arc::new(FileRelayCache::new());
        let call_scheduler = Arc::new(CallScheduler::new());
        let updater = Arc::new(ServerAutoUpdater::from_env(server_dir.clone()));
        let shutdown_notify = Arc::new(Notify::new());

        updater.configure(
            Arc::clone(&hub),
            Arc::clone(&audit_log),
            Arc::clone(&shutdown_notify),
        );

        Arc::new(Self {
            server_dir,
            static_dir,
            public_base_url,
            github_repo,
            code_store,
            rate_limiter,
            audit_log,
            two_factor,
            hub,
            file_cache,
            call_scheduler,
            updater,
            shutdown_notify,
        })
    }

    pub fn build_router(self: &Arc<Self>) -> Router {
        routes::build_router(Arc::clone(self))
    }
}
