//! Application service wiring, daemon lifecycle, graceful shutdown.

mod body_cache;
pub use body_cache::{BodyCache, PreparedBody};

use crate::browser::BrowserService;
use crate::config::Config;
use crate::crawler::CrawlerService;
use crate::domain::*;
use crate::fuzzer::FuzzerService;
use crate::reply::{PlaceholderKey, ReplyService};
use crate::storage::Db;
use crate::transport::{SemanticTransport, WreqTransport};
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Serialize)]
pub struct AppEvent {
    pub project_id: i64,
    pub kind: String,
    pub payload: serde_json::Value,
}

pub struct AppState {
    pub db: Arc<Db>,
    pub config: Config,
    pub transport: Arc<dyn SemanticTransport>,
    pub transport_status: TransportStatus,
    pub reply: Arc<ReplyService>,
    pub fuzzer: Arc<FuzzerService>,
    pub browser: Arc<BrowserService>,
    pub crawler: Arc<CrawlerService>,
    pub plugins: Arc<crate::plugins::PluginService>,
    pub websocket: crate::websocket::SharedWebSocketService,
    pub events: broadcast::Sender<AppEvent>,
    pub shutdown: CancellationToken,
    pub activity: ActivityTracker,
    pub body_cache: BodyCache,
}

impl AppState {
    pub async fn create_project(
        &self,
        req: CreateProjectRequest,
        noise_policy: Option<String>,
    ) -> DomainResult<Project> {
        self.db
            .create_project_with_defaults(req, self.config.default_project_disk_bytes, noise_policy)
            .await
    }

    pub async fn project_detail(&self, project_id: ProjectId) -> DomainResult<serde_json::Value> {
        let project = self.db.get_project(project_id).await?;
        let mut detail = serde_json::json!(project);
        // The routing summary is informational; never let it hide the project.
        match self
            .db
            .project_upstream_proxy_setting(&project, &self.config.upstream_proxies)
            .await
        {
            Ok(setting) => detail["upstream_proxy"] = serde_json::json!(setting),
            Err(error) => tracing::warn!(%error, "could not summarize project upstream proxy"),
        }
        Ok(detail)
    }

    pub async fn upstream_proxy_setting(
        &self,
        project_id: ProjectId,
    ) -> DomainResult<crate::storage::ProjectUpstreamProxySetting> {
        let project = self.db.get_project(project_id).await?;
        self.db
            .project_upstream_proxy_setting(&project, &self.config.upstream_proxies)
            .await
    }
}

/// The configured emulation is an approximation, not proof of a wire-identical
/// browser handshake. Keep a custom browser's version mismatch visible.
#[derive(Clone, Debug, Serialize)]
pub struct TransportStatus {
    pub profile: String,
    pub chrome_major: u32,
    pub browser_major: Option<u32>,
    pub browser_major_matches_profile: bool,
    pub warning: Option<String>,
}

impl TransportStatus {
    pub fn for_browser_version(version: Option<&str>) -> Self {
        let browser_major = version
            .and_then(|version| version.split('.').next())
            .and_then(|major| major.parse::<u32>().ok());
        let chrome_major = match browser_major {
            Some(146) => 146,
            Some(149) => 149,
            Some(153) => 153,
            _ => 153,
        };
        let browser_major_matches_profile = browser_major == Some(chrome_major);
        let warning = if browser_major_matches_profile {
            None
        } else {
            Some(match browser_major {
                Some(major) => format!(
                    "Chromium {major} has no tested transport profile; using Chrome153. Configure Chromium 146, 149, or 153 for a matching profile."
                ),
                None => "Browser version unavailable; using the Chrome153 transport profile.".into(),
            })
        };
        Self {
            profile: format!("wreq_chrome{chrome_major}_protocol_profile"),
            chrome_major,
            browser_major,
            browser_major_matches_profile,
            warning,
        }
    }
}

#[derive(Clone)]
pub struct ActivityTracker {
    last_control_activity: Arc<parking_lot::Mutex<Instant>>,
}

impl ActivityTracker {
    pub fn new() -> Self {
        Self {
            last_control_activity: Arc::new(parking_lot::Mutex::new(Instant::now())),
        }
    }

    pub fn touch(&self) {
        *self.last_control_activity.lock() = Instant::now();
    }

    pub fn idle_for(&self) -> Duration {
        self.last_control_activity.lock().elapsed()
    }
}

impl Default for ActivityTracker {
    fn default() -> Self {
        Self::new()
    }
}

pub async fn run_daemon(mut config: Config) -> DomainResult<()> {
    config.ensure_layout()?;
    // A managed child runs under its parent's maintenance lock. Manual starts
    // join the same lock, so they cannot open a database during an update.
    let startup_lock = if std::env::var_os("HUNTPROXY_DAEMONIZED").is_some() {
        None
    } else {
        Some(acquire_bootstrap_lock(&config).await?)
    };
    if startup_lock.is_some() {
        recover_installation(&config, true).await?;
    }
    let _daemon_lock = acquire_daemon_lock(&config)?;
    prepare_release_runtime(&mut config).await?;

    // Bind every public/private listener before spawning any server. This makes
    // readiness atomic: a port/socket conflict fails startup and is never
    // reported as a ready daemon.
    let api_listener = crate::api::bind_api(config.api_listen).await?;
    config.api_listen = api_listener
        .local_addr()
        .map_err(|error| DomainError::new(ErrorCode::Unavailable, error.to_string()))?;
    let state = bootstrap_state(config.clone()).await?;
    let shutdown = state.shutdown.clone();
    let proxy_listener = crate::proxy::bind_proxy(config.proxy_listen).await?;
    #[cfg(unix)]
    let uds_listener = crate::api::bind_uds(&config.socket_path())?;

    let mut servers = tokio::task::JoinSet::new();

    let idle_monitor = if config.idle_timeout_seconds == 0 {
        None
    } else {
        let state = state.clone();
        let timeout = Duration::from_secs(config.idle_timeout_seconds);
        Some(tokio::spawn(async move {
            loop {
                let idle_for = state.activity.idle_for();
                if idle_for >= timeout {
                    if state.fuzzer.has_active_jobs() || state.plugins.has_active_jobs() {
                        tokio::select! {
                            _ = state.shutdown.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_secs(30)) => continue,
                        }
                    }
                    tracing::info!(
                        idle_seconds = idle_for.as_secs(),
                        "control-plane inactivity timeout reached; shutting down"
                    );
                    state.shutdown.cancel();
                    break;
                }
                tokio::select! {
                    _ = state.shutdown.cancelled() => break,
                    _ = tokio::time::sleep(timeout - idle_for) => {}
                }
            }
        }))
    };

    // A project's browsers stop once it has been idle for
    // `BROWSER_IDLE_TIMEOUT`, unless one of its jobs is still running.
    let browser_idle_monitor = {
        let state = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = state.shutdown.cancelled() => break,
                    _ = tokio::time::sleep(crate::browser::BROWSER_IDLE_CHECK_INTERVAL) => {}
                }
                state
                    .browser
                    .stop_idle_projects(|project_id| {
                        state.fuzzer.has_active_jobs_for(project_id)
                            || state.plugins.has_active_jobs_for(project_id)
                    })
                    .await;
            }
        })
    };

    // API
    {
        let st = state.clone();
        let token = shutdown.clone();
        servers.spawn(async move {
            crate::api::serve_api_listener(st, api_listener, token)
                .await
                .map_err(|error| ("api", error))
        });
    }

    // Proxy
    {
        let st = state.clone();
        let token = shutdown.clone();
        servers.spawn(async move {
            crate::proxy::serve_proxy_listener(st, proxy_listener, token)
                .await
                .map_err(|error| ("proxy", error))
        });
    }

    // Private UDS
    #[cfg(unix)]
    {
        let st = state.clone();
        let token = shutdown.clone();
        servers.spawn(async move {
            crate::api::serve_uds_listener(st, uds_listener, token)
                .await
                .map_err(|error| ("private socket", error))
        });
    }

    tracing::info!(
        api = %config.api_listen,
        proxy = %config.proxy_listen,
        "daemon ready"
    );
    drop(startup_lock);

    // Bodies stored uncompressed by earlier versions are compressed once, in
    // the background. A stopped pass resumes on the next start.
    {
        let db = state.db.clone();
        let token = shutdown.clone();
        tokio::spawn(async move {
            match db.compress_stored_bodies(&token).await {
                Ok(Some(done)) if done.compressed > 0 => tracing::info!(
                    bodies = done.compressed,
                    saved_mib = done.saved_bytes >> 20,
                    "compressed stored bodies"
                ),
                Ok(_) => {}
                Err(error) => tracing::warn!(
                    %error,
                    "compressing stored bodies stopped; it resumes on the next start"
                ),
            }
        });
    }

    let server_error = tokio::select! {
        _ = shutdown.cancelled() => None,
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("ctrl-c received, shutting down");
            state.shutdown.cancel();
            None
        }
        _ = termination_signal() => {
            tracing::info!("termination signal received, shutting down");
            state.shutdown.cancel();
            None
        }
        result = servers.join_next() => {
            if shutdown.is_cancelled() {
                None
            } else {
                state.shutdown.cancel();
                match result {
                    Some(Ok(Err((name, error)))) => Some(DomainError::new(
                        ErrorCode::Unavailable,
                        format!("{name} server exited: {error}"),
                    )),
                    Some(Err(error)) => Some(DomainError::new(
                        ErrorCode::Unavailable,
                        format!("server task failed: {error}"),
                    )),
                    Some(Ok(Ok(()))) => Some(DomainError::new(
                        ErrorCode::Unavailable,
                        "server exited unexpectedly",
                    )),
                    None => Some(DomainError::new(ErrorCode::Unavailable, "no server tasks")),
                }
            }
        }
    };
    state.shutdown.cancel();
    match tokio::time::timeout(Duration::from_secs(5), state.browser.stop_all()).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => tracing::warn!(%error, "failed to stop every browser during shutdown"),
        Err(_) => {
            tracing::warn!("browser shutdown timed out; terminating the worker");
            state.browser.force_stop_all().await;
        }
    }
    if tokio::time::timeout(Duration::from_secs(5), async {
        while servers.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        tracing::warn!("server shutdown timed out; closing remaining connections");
        servers.abort_all();
        while servers.join_next().await.is_some() {}
    }
    if let Some(idle_monitor) = idle_monitor {
        let _ = idle_monitor.await;
    }
    let _ = browser_idle_monitor.await;
    cleanup_daemon_files(&config);
    match server_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

async fn termination_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = signal.recv().await;
            return;
        }
    }
    std::future::pending::<()>().await;
}

pub async fn bootstrap_state(config: Config) -> DomainResult<Arc<AppState>> {
    let db = Arc::new(Db::open(&config).await?);
    let interrupted = db.mark_browser_sessions_interrupted().await.unwrap_or(0);
    if interrupted > 0 {
        tracing::warn!(count = interrupted, "marked browser sessions interrupted");
    }
    let interrupted_fuzz = db.mark_fuzz_jobs_interrupted().await.unwrap_or(0);
    if interrupted_fuzz > 0 {
        tracing::warn!(count = interrupted_fuzz, "marked fuzz jobs interrupted");
    }

    let managed_worker = config.browser_worker_path.clone().or_else(|| {
        crate::browser::prepare_browser_worker_installation(&config.data_dir)
            .ok()
            .map(|directory| directory.join("index.js"))
    });
    let browser = Arc::new(
        BrowserService::new_with_proxy_and_ca(
            db.clone(),
            config.node_path.clone(),
            managed_worker,
            format!("http://{}", config.proxy_listen),
            Some(config.ca_cert_path()),
            config.browser_profiles_dir(),
        )
        .with_runtime_paths(
            config.browser_playwright_core_path.clone(),
            config.browser_chromium_path.clone(),
        ),
    );
    let transport_status =
        TransportStatus::for_browser_version(browser.status().chromium_version.as_deref());
    if let Some(warning) = &transport_status.warning {
        tracing::warn!(%warning, "browser and upstream transport profile differ");
    }
    let transport: Arc<dyn SemanticTransport> =
        Arc::new(WreqTransport::with_chrome_major_and_tls_verification(
            transport_status.chrome_major,
            config.verify_upstream_tls,
        )?);
    // A key that cannot be loaded or persisted must fail startup: a throwaway
    // key would make everything minted this session unreadable after restart.
    let placeholder_key = PlaceholderKey::load_or_create(&config.placeholder_key_path())?;

    let reply = Arc::new(ReplyService {
        db: db.clone(),
        transport: transport.clone(),
        placeholder_key: placeholder_key.clone(),
        upstream_proxies: config.upstream_proxies.clone(),
        verify_upstream_tls: config.verify_upstream_tls,
        request_limiter: Default::default(),
    });
    let fuzzer = Arc::new(FuzzerService::new(
        db.clone(),
        reply.clone(),
        placeholder_key,
    ));
    let plugins = Arc::new(crate::plugins::PluginService::load_with_browser(
        config.plugin_dir.clone(),
        db.clone(),
        reply.clone(),
        Some(browser.clone()),
    )?);
    let (events, _) = broadcast::channel(256);
    let crawler = Arc::new(CrawlerService::new(
        db.clone(),
        reply.clone(),
        browser.clone(),
        events.clone(),
    ));
    let websocket = Arc::new(crate::websocket::WebSocketService::new());
    Ok(Arc::new(AppState {
        db,
        config,
        transport,
        transport_status,
        reply,
        fuzzer,
        browser,
        crawler,
        plugins,
        websocket,
        events,
        shutdown: CancellationToken::new(),
        activity: ActivityTracker::new(),
        body_cache: BodyCache::default(),
    }))
}

#[derive(Debug)]
pub struct DaemonLock {
    #[cfg(unix)]
    _file: nix::fcntl::Flock<File>,
    #[cfg(not(unix))]
    _file: File,
}

fn acquire_daemon_lock(config: &Config) -> DomainResult<DaemonLock> {
    let lock_path = config.daemon_lock_path();
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("daemon lock: {e}")))?;
    #[cfg(unix)]
    let mut file = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
        .map_err(|_| DomainError::new(ErrorCode::DaemonAlreadyRunning, "daemon already running"))?;
    #[cfg(not(unix))]
    let mut file = file;
    file.set_len(0)
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("daemon lock: {e}")))?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("daemon lock: {e}")))?;
    writeln!(file, "{}", std::process::id())
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("daemon lock: {e}")))?;
    file.sync_data()
        .map_err(|e| DomainError::new(ErrorCode::StorageError, format!("daemon lock: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(DaemonLock { _file: file })
}

fn cleanup_daemon_files(config: &Config) {
    let _ = std::fs::remove_file(config.socket_path());
    // Keep the advisory-lock inode stable across daemon replacements.
    #[cfg(not(unix))]
    let _ = std::fs::remove_file(config.daemon_lock_path());
}

/// Ensure the configured daemon is ready before a new operation is dispatched.
pub async fn ensure_daemon(config: &Config) -> DomainResult<()> {
    if daemon_health(config).await.is_ok() {
        return Ok(());
    }
    if !config.auto_start_daemon {
        return Err(DomainError::new(
            ErrorCode::DaemonNotRunning,
            "daemon not running; call huntproxy_restart or start with HuntProxy serve",
        ));
    }
    let _bootstrap_lock = acquire_bootstrap_lock(config).await?;
    recover_installation(config, true).await?;
    start_daemon_locked(config).await
}

/// Explicit restart also works after a crash, idle shutdown, or explicit stop.
/// Serializing the whole stop/start sequence prevents another bridge from
/// creating a replacement daemon while this operation is still stopping it.
pub async fn restart_daemon(config: &Config) -> DomainResult<()> {
    let _bootstrap_lock = acquire_bootstrap_lock(config).await?;
    match stop_daemon(config).await {
        Ok(()) => {}
        Err(error) if error.code() == ErrorCode::DaemonNotRunning => {}
        Err(error) => return Err(error),
    }
    recover_installation(config, true).await?;
    start_daemon_locked(config).await
}

pub async fn acquire_bootstrap_lock(config: &Config) -> DomainResult<DaemonLock> {
    config.ensure_layout()?;
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(config.bootstrap_lock_path())
        .map_err(|error| DomainError::new(ErrorCode::StorageError, error.to_string()))?;
    #[cfg(unix)]
    let file = tokio::task::spawn_blocking(move || {
        nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusive)
            .map_err(|(_, error)| error)
    })
    .await
    .map_err(|error| {
        DomainError::new(ErrorCode::Internal, format!("bootstrap lock task: {error}"))
    })?
    .map_err(|error| {
        DomainError::new(ErrorCode::StorageError, format!("bootstrap lock: {error}"))
    })?;
    Ok(DaemonLock { _file: file })
}

/// Complete an interrupted update before opening a project database.
/// Auto-start parents recover before spawning a child under their lock.
pub async fn recover_installation(config: &Config, bootstrap_lock_held: bool) -> DomainResult<()> {
    if !config.runtime_dir.join("update-journal.json").exists() {
        return Ok(());
    }
    let _lock = if bootstrap_lock_held {
        None
    } else {
        Some(acquire_bootstrap_lock(config).await?)
    };
    crate::update_journal::recover(config).await
}

pub async fn prepare_release_runtime(config: &mut Config) -> DomainResult<()> {
    let prepared = crate::installation::prepare(config).await?;
    config.node_path = Some(prepared.node_path);
    config.browser_worker_path = Some(prepared.worker_path);
    config.browser_playwright_core_path = Some(prepared.playwright_core_path);
    config.browser_chromium_path = Some(prepared.chromium_path);
    if !prepared.preserved_plugins.is_empty() {
        tracing::warn!(plugins = ?prepared.preserved_plugins, "preserved customized first-party plugin packages");
    }
    Ok(())
}

async fn start_daemon_locked(config: &Config) -> DomainResult<()> {
    let binary = installed_executable()?;
    start_daemon_binary(config, &binary).await
}

/// Start the installed executable while the caller holds the bootstrap lock.
pub(crate) async fn start_daemon_binary(
    config: &Config,
    binary: &std::path::Path,
) -> DomainResult<()> {
    if daemon_health(config).await.is_ok() {
        return Ok(());
    }
    let startup_log_path = config.daemon_startup_log_path();
    let mut options = OpenOptions::new();
    options.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let startup_stdout = options.open(&startup_log_path).map_err(|error| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("startup log {}: {error}", startup_log_path.display()),
        )
    })?;
    let startup_stderr = startup_stdout.try_clone().map_err(|error| {
        DomainError::new(ErrorCode::StorageError, format!("startup log: {error}"))
    })?;
    let mut command = std::process::Command::new(binary);
    command
        .arg("serve")
        .arg("--data-dir")
        .arg(&config.data_dir)
        .env("HUNTPROXY_DAEMONIZED", "1")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(startup_stdout))
        .stderr(std::process::Stdio::from(startup_stderr));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let exec_deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let mut child = loop {
        match command.spawn() {
            Ok(child) => break child,
            Err(error)
                if error.raw_os_error() == Some(libc::ETXTBSY)
                    && tokio::time::Instant::now() < exec_deadline =>
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Err(error) => {
                return Err(DomainError::new(
                    ErrorCode::Unavailable,
                    format!("auto-start failed: {error}"),
                ));
            }
        }
    };
    let child_pid = child.id();
    let (finished, mut completion) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = finished.send(child.wait());
    });
    // First startup may provision a private browser runtime or upgrade a
    // large database; the wait lasts while a database upgrade reports
    // progress. Exit failures still return immediately.
    let wait = crate::storage::UpgradeWait::new(config);
    let mut exited = false;
    while !wait.expired() {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(100)) => {},
            _ = &mut completion => {
                exited = true;
                break;
            }
        }
        if daemon_health(config).await.is_ok() {
            return Ok(());
        }
    }
    #[cfg(unix)]
    if !exited {
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(child_pid as i32),
            nix::sys::signal::Signal::SIGTERM,
        );
        let _ = tokio::time::timeout(Duration::from_secs(15), completion).await;
    }
    let detail = std::fs::read(&startup_log_path)
        .ok()
        .map(|bytes| {
            let start = bytes.len().saturating_sub(4096);
            String::from_utf8_lossy(&bytes[start..]).into_owned()
        })
        .filter(|output| !output.trim().is_empty())
        .map(|output| format!("\nlast startup output:\n{}", output.trim_end()))
        .unwrap_or_default();
    Err(DomainError::new(
        ErrorCode::Unavailable,
        format!(
            "daemon did not become ready; check {}{detail}",
            startup_log_path.display()
        ),
    ))
}

fn installed_executable() -> DomainResult<std::path::PathBuf> {
    let path = std::env::current_exe()
        .map_err(|error| DomainError::new(ErrorCode::Internal, error.to_string()))?;
    if path.is_file() {
        return Ok(path);
    }
    // Linux retains the old process after an atomic update. Resolve its
    // original installation path so an existing MCP bridge can recover the
    // newly installed daemon instead of trying to execute a deleted inode.
    #[cfg(target_os = "linux")]
    if let Some(name) = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(" (deleted)"))
    {
        let installed = path.with_file_name(name);
        if installed.is_file() {
            return Ok(installed);
        }
    }
    Err(DomainError::new(
        ErrorCode::Unavailable,
        "the installed HuntProxy executable is unavailable",
    ))
}

async fn daemon_health(config: &Config) -> DomainResult<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let health = async {
        #[cfg(unix)]
        let mut stream = tokio::net::UnixStream::connect(config.socket_path()).await?;
        #[cfg(not(unix))]
        let mut stream = tokio::net::TcpStream::connect(config.api_listen).await?;
        // Only the TCP listener checks credentials; a non-loopback bind needs
        // the token even from this machine.
        #[cfg(unix)]
        let auth = String::new();
        #[cfg(not(unix))]
        let auth = config
            .auth_token()
            .map(|token| format!("Authorization: Bearer {token}\r\n"))
            .unwrap_or_default();
        stream
            .write_all(
                format!(
                    "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\n{auth}Connection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await?;
        let mut response = Vec::new();
        (&mut stream).take(4096).read_to_end(&mut response).await?;
        if response.starts_with(b"HTTP/1.1 2") || response.starts_with(b"HTTP/1.0 2") {
            Ok(())
        } else {
            Err(std::io::Error::other("daemon health check failed"))
        }
    };
    tokio::time::timeout(Duration::from_secs(1), health)
        .await
        .map_err(|_| DomainError::new(ErrorCode::Timeout, "daemon health check timed out"))?
        .map_err(|error| DomainError::new(ErrorCode::DaemonNotRunning, error.to_string()))
}

pub async fn stop_daemon(config: &Config) -> DomainResult<()> {
    #[cfg(unix)]
    if request_private_shutdown(config).await.is_ok() {
        for _ in 0..150 {
            if !daemon_is_active(config)? {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    #[cfg(unix)]
    if daemon_lock_is_stale(config)? {
        cleanup_daemon_files(config);
        return Err(DomainError::new(
            ErrorCode::DaemonNotRunning,
            "daemon not running; removed stale runtime files",
        ));
    }

    if let Ok(pid_str) = std::fs::read_to_string(config.daemon_lock_path()) {
        if let Ok(pid) = pid_str.trim().parse::<i32>() {
            #[cfg(unix)]
            {
                if !process_is_huntproxy(pid) {
                    return Err(DomainError::new(
                        ErrorCode::DaemonNotRunning,
                        "daemon lock does not identify a HuntProxy process; refusing to signal it",
                    ));
                }
                let _ = nix::sys::signal::kill(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGTERM,
                );
                for _ in 0..150 {
                    if !daemon_is_active(config)? {
                        cleanup_daemon_files(config);
                        return Ok(());
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                return Err(DomainError::new(
                    ErrorCode::Timeout,
                    "daemon did not stop in time",
                ));
            }
        }
    }
    Err(DomainError::new(
        ErrorCode::DaemonNotRunning,
        "daemon not running",
    ))
}

#[cfg(unix)]
async fn request_private_shutdown(config: &Config) -> DomainResult<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::UnixStream::connect(config.socket_path())
        .await
        .map_err(|error| DomainError::new(ErrorCode::DaemonNotRunning, error.to_string()))?;
    stream
        .write_all(
            b"POST /internal/shutdown HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .map_err(|error| DomainError::new(ErrorCode::ProtocolError, error.to_string()))?;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
        .await
        .map_err(|_| DomainError::new(ErrorCode::Timeout, "private shutdown timed out"))?
        .map_err(|error| DomainError::new(ErrorCode::ProtocolError, error.to_string()))?;
    if response.starts_with(b"HTTP/1.1 2") || response.starts_with(b"HTTP/1.0 2") {
        Ok(())
    } else {
        Err(DomainError::new(
            ErrorCode::ProtocolError,
            "private shutdown request failed",
        ))
    }
}

#[cfg(unix)]
fn daemon_lock_is_stale(config: &Config) -> DomainResult<bool> {
    let path = config.daemon_lock_path();
    let file = match OpenOptions::new().read(true).write(true).open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(error) => {
            return Err(DomainError::new(
                ErrorCode::StorageError,
                format!("daemon lock: {error}"),
            ))
        }
    };
    match nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock) {
        Ok(_) => Ok(true),
        Err((_file, nix::errno::Errno::EWOULDBLOCK)) => Ok(false),
        Err((_file, error)) => Err(DomainError::new(
            ErrorCode::StorageError,
            format!("daemon lock: {error}"),
        )),
    }
}

/// Check the daemon's advisory lock without creating or cleaning runtime files.
pub fn daemon_is_active(config: &Config) -> DomainResult<bool> {
    #[cfg(unix)]
    {
        Ok(!daemon_lock_is_stale(config)?)
    }
    #[cfg(not(unix))]
    {
        Ok(config.daemon_lock_path().exists())
    }
}

#[cfg(target_os = "linux")]
fn process_is_huntproxy(pid: i32) -> bool {
    let Ok(executable) = std::fs::read_link(format!("/proc/{pid}/exe")) else {
        return false;
    };
    executable
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("HuntProxy"))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_is_huntproxy(pid: i32) -> bool {
    std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|path| {
            std::path::Path::new(path.trim())
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
        })
        .is_some_and(|name| name.eq_ignore_ascii_case("HuntProxy"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_profile_tracks_supported_browser_and_reports_fallbacks() {
        let bundled = TransportStatus::for_browser_version(Some("153.0.8010.12"));
        assert_eq!(bundled.chrome_major, 153);
        assert!(bundled.browser_major_matches_profile);
        assert!(bundled.warning.is_none());
        for major in [146, 149, 153] {
            let status = TransportStatus::for_browser_version(Some(&format!("{major}.0.1.2")));
            assert_eq!(status.chrome_major, major);
            assert!(status.browser_major_matches_profile);
            assert!(status.warning.is_none());
            assert!(WreqTransport::with_chrome_major(status.chrome_major).is_ok());
        }
        for version in [
            None,
            Some("unavailable"),
            Some("154.0.1.2"),
            Some("156.0.1.2"),
        ] {
            let status = TransportStatus::for_browser_version(version);
            assert_eq!(status.chrome_major, 153);
            assert!(!status.browser_major_matches_profile);
            assert!(status.warning.is_some());
        }
        let warning = TransportStatus::for_browser_version(Some("156.0.1.2"))
            .warning
            .unwrap();
        assert!(warning.contains("using Chrome153"));
        assert!(warning.contains("146, 149, or 153"));
    }

    #[test]
    fn daemon_lock_is_exclusive_and_reusable() {
        let temp = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: temp.path().to_path_buf(),
            plugin_dir: temp.path().join("plugins"),
            ..Config::default()
        };
        config.ensure_layout().unwrap();

        let first = acquire_daemon_lock(&config).unwrap();
        let second = acquire_daemon_lock(&config).unwrap_err();
        assert_eq!(second.code(), ErrorCode::DaemonAlreadyRunning);
        drop(first);
        acquire_daemon_lock(&config).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_removes_stale_runtime_files_without_signaling_pid() {
        let temp = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: temp.path().to_path_buf(),
            runtime_dir: temp.path().join("runtime"),
            plugin_dir: temp.path().join("plugins"),
            ..Config::default()
        };
        config.ensure_layout().unwrap();
        std::fs::write(config.daemon_lock_path(), std::process::id().to_string()).unwrap();
        std::fs::write(config.socket_path(), b"stale").unwrap();

        let error = stop_daemon(&config).await.unwrap_err();

        assert_eq!(error.code(), ErrorCode::DaemonNotRunning);
        assert!(config.daemon_lock_path().exists());
        assert!(!daemon_is_active(&config).unwrap());
        assert!(!config.socket_path().exists());
    }
}
