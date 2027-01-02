pub mod app_settings;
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

use crate::app_settings::AppSettingsStore;
use crate::audit_log::AuditLog;
use crate::auth::{CodeStore, RateLimiter};
use crate::call_scheduler::CallScheduler;
use crate::device_hub::DeviceHub;
use crate::file_cache::FileRelayCache;
use crate::self_updater::ServerAutoUpdater;
use crate::two_factor::TwoFactorManager;
use axum::Router;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use tokio::sync::Notify;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Acquire a `std::sync::Mutex` without propagating poison from any earlier panic.
/// One panicking request must never permanently brick a subsystem until restart.
#[inline]
pub fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Acquire a `std::sync::RwLock` read guard without propagating poison.
#[inline]
pub fn read_unpoisoned<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|e| e.into_inner())
}

/// Acquire a `std::sync::RwLock` write guard without propagating poison.
#[inline]
pub fn write_unpoisoned<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|e| e.into_inner())
}

/// UTF-8 char-boundary-safe prefix slice (never panics on multi-byte characters).
#[inline]
pub fn safe_prefix(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

pub struct AppState {
    pub server_dir: PathBuf,
    pub static_dir: PathBuf,
    pub public_base_url: String,
    pub github_repo: String,
    pub code_store: Arc<CodeStore>,
    pub rate_limiter: Arc<RateLimiter>,
    pub audit_log: Arc<AuditLog>,
    pub app_settings: Arc<AppSettingsStore>,
    pub two_factor: Arc<TwoFactorManager>,
    pub hub: Arc<DeviceHub>,
    pub file_cache: Arc<FileRelayCache>,
    pub call_scheduler: Arc<CallScheduler>,
    pub updater: Arc<ServerAutoUpdater>,
    pub shutdown_notify: Arc<Notify>,
    pub restart_requested: Arc<AtomicBool>,
    mcp_mounted: AtomicBool,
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
        let app_settings_path = server_dir.join("app_settings.json");
        let static_dir = server_dir.join("static");

        let code_store = Arc::new(CodeStore::new(codes_path));
        let rate_limiter = Arc::new(RateLimiter::from_env());
        let audit_log = Arc::new(AuditLog::new(audit_path, None, None));
        let app_settings = Arc::new(AppSettingsStore::new(app_settings_path));
        let two_factor = Arc::new(TwoFactorManager::new(tf_path, None));
        let hub = Arc::new(DeviceHub::new());
        let file_cache = Arc::new(FileRelayCache::new());
        let call_scheduler = Arc::new(CallScheduler::new());
        let updater = Arc::new(ServerAutoUpdater::from_env(server_dir.clone()));
        let shutdown_notify = Arc::new(Notify::new());
        let restart_requested = Arc::new(AtomicBool::new(false));

        updater.configure(
            Arc::clone(&hub),
            Arc::clone(&audit_log),
            Arc::clone(&shutdown_notify),
            Arc::clone(&restart_requested),
        );

        Arc::new(Self {
            server_dir,
            static_dir,
            public_base_url,
            github_repo,
            code_store,
            rate_limiter,
            audit_log,
            app_settings,
            two_factor,
            hub,
            file_cache,
            call_scheduler,
            updater,
            shutdown_notify,
            restart_requested,
            mcp_mounted: AtomicBool::new(false),
        })
    }

    pub fn set_mcp_mounted(&self, mounted: bool) {
        self.mcp_mounted.store(mounted, Ordering::SeqCst);
    }

    pub fn is_mcp_mounted(&self) -> bool {
        self.mcp_mounted.load(Ordering::SeqCst)
    }

    pub fn build_router(self: &Arc<Self>) -> Router {
        routes::build_router(Arc::clone(self))
    }
}
