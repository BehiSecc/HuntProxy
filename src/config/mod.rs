//! Configuration, data paths, and validation.

use crate::domain::{
    DomainError, DomainResult, ErrorCode, DEFAULT_PROJECT_DISK_BYTES, MAX_PROJECT_DISK_BYTES,
    MIN_PROJECT_DISK_BYTES,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const DEFAULT_API_ADDR: &str = "127.0.0.1:17890";
pub const DEFAULT_PROXY_ADDR: &str = "127.0.0.1:17891";
pub const DAEMON_SOCKET_NAME: &str = "daemon.sock";
pub const DAEMON_LOCK_NAME: &str = "daemon.lock";
pub const BOOTSTRAP_LOCK_NAME: &str = "bootstrap.lock";
pub const CONFIG_FILE_NAME: &str = "config.toml";
pub const DB_FILE_NAME: &str = "huntproxy.db";
pub const CA_CERT_NAME: &str = "ca.crt";
pub const CA_KEY_NAME: &str = "ca.key";
pub const PLACEHOLDER_KEY_NAME: &str = "placeholder.key";
pub const DAEMON_LOG_NAME: &str = "daemon.log";
pub const DAEMON_STARTUP_LOG_NAME: &str = "daemon-startup.log";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub data_dir: PathBuf,
    pub api_listen: SocketAddr,
    pub proxy_listen: SocketAddr,
    pub log_level: String,
    /// Required when binding non-loopback. Read it through `auth_token`.
    pub remote_auth_token: Option<String>,
    pub mcp_listen: Option<SocketAddr>,
    pub sqlite_synchronous: String,
    pub busy_timeout_ms: u64,
    pub max_body_bytes: u64,
    /// Default capture disk quota assigned to newly created projects.
    #[serde(default = "default_project_disk_bytes")]
    pub default_project_disk_bytes: u64,
    pub spool_dir: PathBuf,
    pub export_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub node_path: Option<PathBuf>,
    pub browser_worker_path: Option<PathBuf>,
    /// Resolved release runtime paths; these are not user configuration.
    #[serde(skip)]
    pub browser_playwright_core_path: Option<PathBuf>,
    #[serde(skip)]
    pub browser_chromium_path: Option<PathBuf>,
    /// Installed HuntProxy extensions. Each immediate child may contain one
    /// integrity-pinned `plugin.json` package.
    pub plugin_dir: PathBuf,
    pub auto_start_daemon: bool,
    /// Stop an inactive auto-started daemon and its browsers. The MCP bridge
    /// stays connected and can recover the daemon. Zero disables idle shutdown.
    pub idle_timeout_seconds: u64,
    /// Verify target server certificates. Read at startup; restart to apply changes.
    pub verify_upstream_tls: bool,
    /// Optional default and host-specific upstream proxies for outbound requests.
    pub upstream_proxies: UpstreamProxyConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UpstreamProxyConfig {
    /// Fallback proxy used when no host rule matches.
    pub default: Option<String>,
    /// Project-wide proxies. These take precedence over host rules and the
    /// default, while an explicit per-request override remains authoritative.
    pub project_rules: Vec<ProjectUpstreamProxyRule>,
    /// Exact hosts and `*.example.com` suffix rules. Exact matches win.
    pub rules: Vec<UpstreamProxyRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectUpstreamProxyRule {
    pub project_id: i64,
    pub proxy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamProxyRule {
    pub host: String,
    pub proxy: String,
}

impl UpstreamProxyConfig {
    pub fn proxy_for_project(
        &self,
        project_id: i64,
        host: &str,
        request_override: Option<&str>,
    ) -> DomainResult<Option<String>> {
        if let Some(proxy) = request_override {
            validate_upstream_proxy_url(proxy)?;
            return Ok(Some(proxy.to_string()));
        }
        if let Some(rule) = self
            .project_rules
            .iter()
            .find(|rule| rule.project_id == project_id)
        {
            return Ok(Some(rule.proxy.clone()));
        }
        self.proxy_for(host, None)
    }

    pub fn proxy_for(
        &self,
        host: &str,
        request_override: Option<&str>,
    ) -> DomainResult<Option<String>> {
        if let Some(proxy) = request_override {
            validate_upstream_proxy_url(proxy)?;
            return Ok(Some(proxy.to_string()));
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let exact = self.rules.iter().find(|rule| {
            !rule.host.starts_with("*.")
                && rule.host.trim_end_matches('.').eq_ignore_ascii_case(&host)
        });
        let wildcard = self
            .rules
            .iter()
            .filter(|rule| rule.host.starts_with("*."))
            .filter(|rule| host_matches(&host, &rule.host.to_ascii_lowercase()))
            .max_by_key(|rule| rule.host.len());
        Ok(exact
            .or(wildcard)
            .map(|rule| rule.proxy.clone())
            .or_else(|| self.default.clone()))
    }

    fn validate(&self) -> DomainResult<()> {
        if let Some(proxy) = &self.default {
            validate_upstream_proxy_url(proxy)?;
        }
        let mut project_ids = std::collections::HashSet::new();
        for rule in &self.project_rules {
            if rule.project_id <= 0 {
                return Err(DomainError::new(
                    ErrorCode::ConfigInvalid,
                    "upstream proxy project_id must be positive",
                ));
            }
            if !project_ids.insert(rule.project_id) {
                return Err(DomainError::new(
                    ErrorCode::ConfigInvalid,
                    "upstream proxy project_id must be unique",
                ));
            }
            validate_upstream_proxy_url(&rule.proxy)?;
        }
        for rule in &self.rules {
            validate_host_pattern(&rule.host)?;
            validate_upstream_proxy_url(&rule.proxy)?;
        }
        Ok(())
    }
}

fn host_matches(host: &str, pattern: &str) -> bool {
    let suffix = pattern.strip_prefix("*.").unwrap_or(pattern);
    if pattern.starts_with("*.") {
        host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
    } else {
        host.eq_ignore_ascii_case(suffix)
    }
}

fn validate_host_pattern(pattern: &str) -> DomainResult<()> {
    let host = pattern.strip_prefix("*.").unwrap_or(pattern);
    if host.is_empty() || host.contains('*') || host.contains('/') || host.contains(':') {
        return Err(DomainError::new(
            ErrorCode::ConfigInvalid,
            "upstream proxy host must be an exact hostname or *.example.com",
        ));
    }
    Ok(())
}

pub fn validate_upstream_proxy_url(proxy: &str) -> DomainResult<()> {
    let parsed = url::Url::parse(proxy)
        .map_err(|_| DomainError::new(ErrorCode::ConfigInvalid, "invalid upstream proxy URL"))?;
    if !matches!(parsed.scheme(), "http" | "socks5" | "socks5h") {
        return Err(DomainError::new(
            ErrorCode::ConfigInvalid,
            "upstream proxy scheme must be http, socks5, or socks5h",
        ));
    }
    if parsed.host_str().is_none() || parsed.port_or_known_default().is_none() {
        return Err(DomainError::new(
            ErrorCode::ConfigInvalid,
            "upstream proxy URL requires a host and port",
        ));
    }
    if (!parsed.path().is_empty() && parsed.path() != "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(DomainError::new(
            ErrorCode::ConfigInvalid,
            "upstream proxy URL cannot contain a path, query, or fragment",
        ));
    }
    Ok(())
}

fn default_project_disk_bytes() -> u64 {
    DEFAULT_PROJECT_DISK_BYTES
}

impl Default for Config {
    fn default() -> Self {
        let data_dir = default_data_dir();
        Self {
            data_dir: data_dir.clone(),
            api_listen: DEFAULT_API_ADDR.parse().unwrap(),
            proxy_listen: DEFAULT_PROXY_ADDR.parse().unwrap(),
            log_level: "info".into(),
            remote_auth_token: None,
            mcp_listen: None,
            sqlite_synchronous: "NORMAL".into(),
            busy_timeout_ms: 5_000,
            max_body_bytes: 25 * 1024 * 1024,
            default_project_disk_bytes: DEFAULT_PROJECT_DISK_BYTES,
            spool_dir: data_dir.join("spool"),
            export_dir: data_dir.join("exports"),
            runtime_dir: data_dir.join("runtime"),
            node_path: which_path("node"),
            browser_worker_path: None,
            browser_playwright_core_path: None,
            browser_chromium_path: None,
            plugin_dir: data_dir.join("plugins"),
            auto_start_daemon: true,
            idle_timeout_seconds: 60 * 60,
            verify_upstream_tls: true,
            upstream_proxies: UpstreamProxyConfig::default(),
        }
    }
}

impl Config {
    pub fn load(data_dir: Option<PathBuf>) -> DomainResult<Self> {
        let mut cfg = Self::default();
        if let Some(dir) = data_dir {
            cfg.data_dir = dir;
            cfg.spool_dir = cfg.data_dir.join("spool");
            cfg.export_dir = cfg.data_dir.join("exports");
            cfg.runtime_dir = cfg.data_dir.join("runtime");
            cfg.plugin_dir = cfg.data_dir.join("plugins");
        }
        create_private_dir(&cfg.data_dir)?;
        let path = cfg.data_dir.join(CONFIG_FILE_NAME);
        if path.exists() {
            let text = fs::read_to_string(&path).map_err(|e| {
                DomainError::new(ErrorCode::ConfigInvalid, format!("read config: {e}"))
            })?;
            let file: ConfigFile = toml::from_str(&text).map_err(|e| {
                DomainError::new(ErrorCode::ConfigInvalid, format!("parse config: {e}"))
            })?;
            cfg.apply_file(file);
        }
        if let Some(path) = std::env::var_os("HUNTPROXY_BROWSER_WORKER_PATH") {
            cfg.browser_worker_path = Some(PathBuf::from(path));
        }
        cfg.node_path = select_browser_node(cfg.node_path, which_path("node"), &cfg.runtime_dir);
        cfg.validate()?;
        cfg.ensure_layout()?;
        cfg.write_default_config()?;
        Ok(cfg)
    }

    fn apply_file(&mut self, f: ConfigFile) {
        if let Some(v) = f.api_listen {
            if let Ok(a) = v.parse() {
                self.api_listen = a;
            }
        }
        if let Some(v) = f.proxy_listen {
            if let Ok(a) = v.parse() {
                self.proxy_listen = a;
            }
        }
        if let Some(v) = f.log_level {
            self.log_level = v;
        }
        if let Some(v) = f.remote_auth_token {
            self.remote_auth_token = Some(v);
        }
        if let Some(v) = f.mcp_listen {
            self.mcp_listen = v.parse().ok();
        }
        if let Some(v) = f.sqlite_synchronous {
            self.sqlite_synchronous = v;
        }
        if let Some(v) = f.busy_timeout_ms {
            self.busy_timeout_ms = v;
        }
        if let Some(v) = f.max_body_bytes {
            self.max_body_bytes = v;
        }
        if let Some(v) = f.default_project_disk_bytes {
            self.default_project_disk_bytes = v;
        }
        if let Some(v) = f.auto_start_daemon {
            self.auto_start_daemon = v;
        }
        if let Some(v) = f.idle_timeout_seconds {
            self.idle_timeout_seconds = v;
        }
        if let Some(v) = f.verify_upstream_tls {
            self.verify_upstream_tls = v;
        }
        if let Some(v) = f.node_path {
            self.node_path = Some(PathBuf::from(v));
        }
        if let Some(v) = f.plugin_dir {
            self.plugin_dir = PathBuf::from(v);
        }
        if let Some(v) = f.browser_worker_path {
            self.browser_worker_path = Some(PathBuf::from(v));
        }
        if let Some(v) = f.upstream_proxies {
            self.upstream_proxies = v;
        }
    }

    /// The token that authenticates TCP API clients. An empty value counts as
    /// unset, so it can never match an empty credential.
    pub fn auth_token(&self) -> Option<&str> {
        self.remote_auth_token
            .as_deref()
            .filter(|token| !token.is_empty())
    }

    pub fn validate(&self) -> DomainResult<()> {
        if !self.api_listen.ip().is_loopback() && self.auth_token().is_none() {
            return Err(DomainError::new(
                ErrorCode::ConfigInvalid,
                "non-loopback API listen requires remote_auth_token",
            ));
        }
        if let Some(addr) = self.mcp_listen {
            if !addr.ip().is_loopback() && self.auth_token().is_none() {
                return Err(DomainError::new(
                    ErrorCode::ConfigInvalid,
                    "non-loopback MCP listen requires remote_auth_token",
                ));
            }
        }
        let sync = self.sqlite_synchronous.to_uppercase();
        if sync != "NORMAL" && sync != "FULL" {
            return Err(DomainError::new(
                ErrorCode::ConfigInvalid,
                "sqlite_synchronous must be NORMAL or FULL",
            ));
        }
        if !(MIN_PROJECT_DISK_BYTES..=MAX_PROJECT_DISK_BYTES)
            .contains(&self.default_project_disk_bytes)
        {
            return Err(DomainError::new(
                ErrorCode::ConfigInvalid,
                format!(
                    "default_project_disk_bytes must be between {MIN_PROJECT_DISK_BYTES} and {MAX_PROJECT_DISK_BYTES}"
                ),
            ));
        }
        self.upstream_proxies.validate()?;
        Ok(())
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join(DB_FILE_NAME)
    }

    pub fn socket_path(&self) -> PathBuf {
        self.data_dir.join(DAEMON_SOCKET_NAME)
    }

    pub fn daemon_lock_path(&self) -> PathBuf {
        self.data_dir.join(DAEMON_LOCK_NAME)
    }

    pub fn bootstrap_lock_path(&self) -> PathBuf {
        self.data_dir.join(BOOTSTRAP_LOCK_NAME)
    }

    pub fn ca_cert_path(&self) -> PathBuf {
        self.data_dir.join("ca").join(CA_CERT_NAME)
    }

    pub fn ca_key_path(&self) -> PathBuf {
        self.data_dir.join("ca").join(CA_KEY_NAME)
    }

    pub fn placeholder_key_path(&self) -> PathBuf {
        self.data_dir.join(PLACEHOLDER_KEY_NAME)
    }

    pub fn daemon_log_path(&self) -> PathBuf {
        self.runtime_dir.join(DAEMON_LOG_NAME)
    }

    pub fn daemon_startup_log_path(&self) -> PathBuf {
        self.runtime_dir.join(DAEMON_STARTUP_LOG_NAME)
    }

    pub fn browser_profiles_dir(&self) -> PathBuf {
        self.data_dir.join("browser-profiles")
    }

    pub fn ensure_layout(&self) -> DomainResult<()> {
        create_private_dir(&self.data_dir)?;
        create_private_dir(&self.data_dir.join("ca"))?;
        create_private_dir(&self.spool_dir)?;
        create_private_dir(&self.export_dir)?;
        create_private_dir(&self.runtime_dir)?;
        create_private_dir(&self.browser_profiles_dir())?;
        create_private_dir(&self.plugin_dir)?;
        Ok(())
    }

    pub fn write_default_config(&self) -> DomainResult<()> {
        let path = self.data_dir.join(CONFIG_FILE_NAME);
        if path.exists() {
            return Ok(());
        }
        let file = ConfigFile {
            api_listen: Some(self.api_listen.to_string()),
            proxy_listen: Some(self.proxy_listen.to_string()),
            log_level: Some(self.log_level.clone()),
            remote_auth_token: None,
            mcp_listen: None,
            sqlite_synchronous: Some(self.sqlite_synchronous.clone()),
            busy_timeout_ms: Some(self.busy_timeout_ms),
            max_body_bytes: Some(self.max_body_bytes),
            default_project_disk_bytes: Some(self.default_project_disk_bytes),
            auto_start_daemon: Some(self.auto_start_daemon),
            idle_timeout_seconds: Some(self.idle_timeout_seconds),
            verify_upstream_tls: Some(self.verify_upstream_tls),
            node_path: self.node_path.as_ref().map(|p| p.display().to_string()),
            browser_worker_path: self
                .browser_worker_path
                .as_ref()
                .map(|p| p.display().to_string()),
            plugin_dir: Some(self.plugin_dir.display().to_string()),
            upstream_proxies: Some(self.upstream_proxies.clone()),
        };
        let text = toml::to_string_pretty(&file).map_err(|e| {
            DomainError::new(ErrorCode::ConfigInvalid, format!("serialize config: {e}"))
        })?;
        write_private_file(&path, text.as_bytes())?;
        Ok(())
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ConfigFile {
    api_listen: Option<String>,
    proxy_listen: Option<String>,
    log_level: Option<String>,
    remote_auth_token: Option<String>,
    mcp_listen: Option<String>,
    sqlite_synchronous: Option<String>,
    busy_timeout_ms: Option<u64>,
    max_body_bytes: Option<u64>,
    default_project_disk_bytes: Option<u64>,
    auto_start_daemon: Option<bool>,
    idle_timeout_seconds: Option<u64>,
    verify_upstream_tls: Option<bool>,
    node_path: Option<String>,
    browser_worker_path: Option<String>,
    plugin_dir: Option<String>,
    upstream_proxies: Option<UpstreamProxyConfig>,
}

pub fn default_data_dir() -> PathBuf {
    data_dir_from(
        std::env::var_os("HUNTPROXY_DATA_DIR"),
        std::env::var_os("HOME"),
    )
}

fn data_dir_from(
    override_dir: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> PathBuf {
    override_dir
        .filter(|directory| !directory.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            home.filter(|directory| !directory.is_empty())
                .map(PathBuf::from)
                .map(|directory| directory.join(".huntproxy"))
        })
        .unwrap_or_else(|| PathBuf::from(".huntproxy"))
}

pub fn create_private_dir(path: &Path) -> DomainResult<()> {
    fs::create_dir_all(path).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("create dir {}: {e}", path.display()),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub fn write_private_file(path: &Path, data: &[u8]) -> DomainResult<()> {
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    fs::write(path, data).map_err(|e| {
        DomainError::new(
            ErrorCode::StorageError,
            format!("write {}: {e}", path.display()),
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn which_path(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths).find_map(|dir| {
            let p = dir.join(name);
            if p.is_file() {
                Some(p)
            } else {
                None
            }
        })
    })
}

fn select_browser_node(
    configured: Option<PathBuf>,
    system: Option<PathBuf>,
    runtime_dir: &Path,
) -> Option<PathBuf> {
    configured
        .into_iter()
        .chain(system)
        .chain([crate::installation::managed_node_path(runtime_dir)])
        .find(|node| browser_node_supported(node))
}

/// Playwright's minimum applies to every browser mode. Keep an older system
/// Node usable for other software; use the installer's private runtime instead.
pub fn browser_node_supported(node: &Path) -> bool {
    let Ok(mut child) = Command::new(node)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => {
                return child.wait_with_output().ok().is_some_and(|output| {
                    std::str::from_utf8(&output.stdout)
                        .ok()
                        .and_then(|version| version.trim().strip_prefix('v'))
                        .and_then(|version| version.split('.').next())
                        .and_then(|major| major.parse::<u32>().ok())
                        .is_some_and(|major| major >= 20)
                });
            }
            Ok(Some(_)) => return false,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_directory_is_dot_huntproxy_under_home() {
        assert_eq!(
            data_dir_from(None, Some("/users/alice".into())),
            PathBuf::from("/users/alice/.huntproxy")
        );
        assert_eq!(
            data_dir_from(Some("/custom".into()), Some("/users/alice".into())),
            PathBuf::from("/custom")
        );
    }

    #[test]
    fn load_creates_a_complete_explicit_data_directory() {
        let parent = tempfile::tempdir().unwrap();
        let data_dir = parent.path().join("custom-data");
        let config = Config::load(Some(data_dir.clone())).unwrap();

        assert_eq!(config.data_dir, data_dir);
        for relative in ["ca", "spool", "exports", "runtime", "browser-profiles"] {
            assert!(config.data_dir.join(relative).is_dir());
        }
        assert!(config.data_dir.join(CONFIG_FILE_NAME).is_file());
        assert_eq!(config.idle_timeout_seconds, 60 * 60);
        assert!(config.verify_upstream_tls);
        let encoded = fs::read_to_string(config.data_dir.join(CONFIG_FILE_NAME)).unwrap();
        assert_eq!(
            toml::from_str::<ConfigFile>(&encoded)
                .unwrap()
                .verify_upstream_tls,
            Some(true)
        );
    }

    #[test]
    fn upstream_tls_setting_is_written_and_rejects_non_boolean_values() {
        let directory = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: directory.path().to_owned(),
            verify_upstream_tls: false,
            ..Config::default()
        };
        config.write_default_config().unwrap();
        assert!(
            !Config::load(Some(directory.path().to_owned()))
                .unwrap()
                .verify_upstream_tls
        );
        fs::write(
            directory.path().join(CONFIG_FILE_NAME),
            "verify_upstream_tls = 'false'\n",
        )
        .unwrap();
        assert!(Config::load(Some(directory.path().to_owned())).is_err());
    }

    #[test]
    fn the_database_is_always_huntproxy_db() {
        let parent = tempfile::tempdir().unwrap();
        let data_dir = parent.path().join("data");
        let config = Config::load(Some(data_dir.clone())).unwrap();

        assert_eq!(config.db_path(), data_dir.join("huntproxy.db"));

        // The database of pre-0.1.0 development builds is not adopted.
        std::fs::write(data_dir.join("bb.db"), b"old").unwrap();
        assert_eq!(config.db_path(), data_dir.join(DB_FILE_NAME));

        std::fs::write(data_dir.join(DB_FILE_NAME), b"current").unwrap();
        assert_eq!(config.db_path(), data_dir.join(DB_FILE_NAME));
    }

    #[cfg(unix)]
    #[test]
    fn load_falls_back_to_the_managed_node_runtime() {
        use std::os::unix::fs::PermissionsExt;
        let parent = tempfile::tempdir().unwrap();
        let data_dir = parent.path().join("data");
        let node = crate::installation::managed_node_path(&data_dir.join("runtime"));
        std::fs::create_dir_all(node.parent().unwrap()).unwrap();
        std::fs::write(&node, b"#!/bin/sh\nprintf 'v22.23.2\\n'\n").unwrap();
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(
            data_dir.join(CONFIG_FILE_NAME),
            "node_path = '/missing/node'\n",
        )
        .unwrap();

        let config = Config::load(Some(data_dir)).unwrap();
        let expected = which_path("node")
            .filter(|path| browser_node_supported(path))
            .unwrap_or(node);
        assert_eq!(config.node_path.as_deref(), Some(expected.as_path()));
    }

    #[cfg(unix)]
    #[test]
    fn managed_node_selection_uses_only_the_versioned_runtime() {
        use std::os::unix::fs::PermissionsExt;

        let manifest: serde_json::Value =
            serde_json::from_str(include_str!("../../resources/release/node-runtimes.json"))
                .unwrap();
        let version = manifest["version"].as_str().unwrap();
        for (versioned_exists, unversioned_exists) in
            [(true, false), (false, true), (true, true), (false, false)]
        {
            let parent = tempfile::tempdir().unwrap();
            let runtime = parent.path().join("runtime");
            let versioned = runtime.join(format!("node-{version}/bin/node"));
            // The unversioned runtime of releases before 0.2.0 is never selected.
            let unversioned = runtime.join("node/bin/node");
            for (path, exists) in [
                (&versioned, versioned_exists),
                (&unversioned, unversioned_exists),
            ] {
                if exists {
                    fs::create_dir_all(path.parent().unwrap()).unwrap();
                    fs::write(path, b"#!/bin/sh\nprintf 'v22.23.2\\n'\n").unwrap();
                    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
                }
            }
            let expected = versioned_exists.then_some(versioned);
            assert_eq!(select_browser_node(None, None, &runtime), expected);
        }
    }

    #[cfg(unix)]
    #[test]
    fn node_selection_prefers_configured_then_system_then_supported_managed() {
        use std::os::unix::fs::PermissionsExt;

        let parent = tempfile::tempdir().unwrap();
        let runtime = parent.path().join("runtime");
        let configured = parent.path().join("configured");
        let system = parent.path().join("system");
        let versioned = crate::installation::managed_node_path(&runtime);
        for path in [&configured, &system, &versioned] {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"#!/bin/sh\nprintf 'v22.23.2\\n'\n").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert_eq!(
            select_browser_node(Some(configured.clone()), Some(system.clone()), &runtime),
            Some(configured.clone())
        );
        fs::write(&configured, b"#!/bin/sh\nprintf 'v18.0.0\\n'\n").unwrap();
        assert_eq!(
            select_browser_node(Some(configured), Some(system.clone()), &runtime),
            Some(system)
        );
        fs::write(&versioned, b"#!/bin/sh\nprintf 'v18.0.0\\n'\n").unwrap();
        assert_eq!(select_browser_node(None, None, &runtime), None);
    }

    #[test]
    fn missing_configured_node_uses_the_same_path_selection_for_install_and_runtime() {
        let parent = tempfile::tempdir().unwrap();
        std::fs::write(
            parent.path().join(CONFIG_FILE_NAME),
            "node_path = '/missing/node'\n",
        )
        .unwrap();
        let config = Config::load(Some(parent.path().to_path_buf())).unwrap();
        assert_eq!(
            config.node_path,
            which_path("node").filter(|node| browser_node_supported(node))
        );
    }

    #[cfg(unix)]
    #[test]
    fn managed_node_replaces_an_unsupported_node_but_preserves_supported_selection() {
        use std::os::unix::fs::PermissionsExt;
        let parent = tempfile::tempdir().unwrap();
        let data = parent.path().join("data");
        let managed = crate::installation::managed_node_path(&data.join("runtime"));
        std::fs::create_dir_all(managed.parent().unwrap()).unwrap();
        let selected = parent.path().join("selected-node");
        let system = which_path("node").filter(|node| browser_node_supported(node));
        for (selected_version, managed_version, expected) in [
            (
                "18.19.1",
                "22.23.2",
                system.clone().or_else(|| Some(managed.clone())),
            ),
            ("20.20.0", "22.23.2", Some(selected.clone())),
            ("18.19.1", "18.19.1", system.clone()),
        ] {
            for (node, version) in [(&selected, selected_version), (&managed, managed_version)] {
                std::fs::write(node, format!("#!/bin/sh\nprintf 'v{version}\\n'\n")).unwrap();
                std::fs::set_permissions(node, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            std::fs::write(
                data.join(CONFIG_FILE_NAME),
                format!("node_path = '{}'\n", selected.display()),
            )
            .unwrap();
            let config = Config::load(Some(data.clone())).unwrap();
            assert_eq!(config.node_path, expected);
        }
    }

    #[test]
    fn configured_browser_worker_survives_serialization_and_loading() {
        let directory = tempfile::tempdir().unwrap();
        let config = Config {
            data_dir: directory.path().to_owned(),
            browser_worker_path: Some(directory.path().join("custom-worker/index.js")),
            ..Config::default()
        };
        config.write_default_config().unwrap();
        let encoded = std::fs::read_to_string(directory.path().join(CONFIG_FILE_NAME)).unwrap();
        let file: ConfigFile = toml::from_str(&encoded).unwrap();
        let mut loaded = Config::default();
        loaded.apply_file(file);
        assert_eq!(loaded.browser_worker_path, config.browser_worker_path);
    }

    #[test]
    fn upstream_proxy_selection_prefers_exact_and_longest_wildcard() {
        let config = UpstreamProxyConfig {
            default: Some("http://default.test:8080".into()),
            project_rules: vec![ProjectUpstreamProxyRule {
                project_id: 41,
                proxy: "socks5h://project.test:1080".into(),
            }],
            rules: vec![
                UpstreamProxyRule {
                    host: "*.example.com".into(),
                    proxy: "socks5h://broad.test:1080".into(),
                },
                UpstreamProxyRule {
                    host: "*.api.example.com".into(),
                    proxy: "http://narrow.test:8080".into(),
                },
                UpstreamProxyRule {
                    host: "one.api.example.com".into(),
                    proxy: "socks5://exact.test:1080".into(),
                },
            ],
        };
        assert_eq!(
            config
                .proxy_for_project(41, "one.api.example.com", None)
                .unwrap()
                .as_deref(),
            Some("socks5h://project.test:1080")
        );
        assert_eq!(
            config
                .proxy_for_project(41, "one.api.example.com", Some("http://override.test:8080"))
                .unwrap()
                .as_deref(),
            Some("http://override.test:8080")
        );
        assert_eq!(
            config
                .proxy_for("one.api.example.com", None)
                .unwrap()
                .as_deref(),
            Some("socks5://exact.test:1080")
        );
        assert_eq!(
            config
                .proxy_for("two.api.example.com", None)
                .unwrap()
                .as_deref(),
            Some("http://narrow.test:8080")
        );
        assert_eq!(
            config.proxy_for("example.com", None).unwrap().as_deref(),
            Some("http://default.test:8080")
        );
        assert_eq!(
            config
                .proxy_for("elsewhere.test", Some("socks5h://override.test:1080"))
                .unwrap()
                .as_deref(),
            Some("socks5h://override.test:1080")
        );

        let isolated = UpstreamProxyConfig {
            project_rules: vec![ProjectUpstreamProxyRule {
                project_id: 41,
                proxy: "socks5h://project.test:1080".into(),
            }],
            ..Default::default()
        };
        assert_eq!(
            isolated
                .proxy_for_project(42, "one.api.example.com", None)
                .unwrap(),
            None
        );
    }

    #[test]
    fn upstream_proxy_validation_rejects_ambiguous_or_unsupported_values() {
        assert!(validate_upstream_proxy_url("https://proxy.test:443").is_err());
        assert!(validate_upstream_proxy_url("http://proxy.test:8080/path").is_err());
        assert!(validate_host_pattern("foo.*.example.com").is_err());
        assert!(UpstreamProxyConfig {
            project_rules: vec![ProjectUpstreamProxyRule {
                project_id: 0,
                proxy: "http://proxy.test:8080".into(),
            }],
            ..Default::default()
        }
        .validate()
        .is_err());
        assert!(UpstreamProxyConfig {
            project_rules: vec![
                ProjectUpstreamProxyRule {
                    project_id: 41,
                    proxy: "http://one.test:8080".into(),
                },
                ProjectUpstreamProxyRule {
                    project_id: 41,
                    proxy: "http://two.test:8080".into(),
                },
            ],
            ..Default::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn an_empty_auth_token_counts_as_unset() {
        let lan = Config {
            api_listen: "10.0.0.5:17890".parse().unwrap(),
            remote_auth_token: Some(String::new()),
            ..Config::default()
        };
        assert_eq!(lan.auth_token(), None);
        assert!(lan.validate().is_err());
        let lan = Config {
            remote_auth_token: Some("secret".into()),
            ..lan
        };
        assert_eq!(lan.auth_token(), Some("secret"));
        assert!(lan.validate().is_ok());
    }

    #[test]
    fn default_project_disk_bytes_defaults_loads_and_validates_bounds() {
        // Existing config.toml without default_project_disk_bytes loads unchanged as 2 GiB.
        let legacy_dir = tempfile::tempdir().unwrap();
        fs::write(
            legacy_dir.path().join(CONFIG_FILE_NAME),
            "log_level = 'info'\nmax_body_bytes = 26214400\n",
        )
        .unwrap();
        let legacy = Config::load(Some(legacy_dir.path().to_path_buf())).unwrap();
        assert_eq!(
            legacy.default_project_disk_bytes,
            DEFAULT_PROJECT_DISK_BYTES
        );

        // Config struct serde default also populates 2 GiB when omitted.
        let mut raw = serde_json::to_value(&legacy).unwrap();
        raw.as_object_mut()
            .unwrap()
            .remove("default_project_disk_bytes");
        let deserialized: Config = serde_json::from_value(raw).unwrap();
        assert_eq!(
            deserialized.default_project_disk_bytes,
            DEFAULT_PROJECT_DISK_BYTES
        );

        // Explicit valid value in config.toml is honored and written on default config creation.
        let custom_dir = tempfile::tempdir().unwrap();
        let ten_gib = 10 * 1024 * 1024 * 1024_u64;
        fs::write(
            custom_dir.path().join(CONFIG_FILE_NAME),
            format!("default_project_disk_bytes = {ten_gib}\n"),
        )
        .unwrap();
        let custom = Config::load(Some(custom_dir.path().to_path_buf())).unwrap();
        assert_eq!(custom.default_project_disk_bytes, ten_gib);

        let fresh_dir = tempfile::tempdir().unwrap();
        let fresh = Config::load(Some(fresh_dir.path().to_path_buf())).unwrap();
        let encoded = fs::read_to_string(fresh.data_dir.join(CONFIG_FILE_NAME)).unwrap();
        assert_eq!(
            toml::from_str::<ConfigFile>(&encoded)
                .unwrap()
                .default_project_disk_bytes,
            Some(DEFAULT_PROJECT_DISK_BYTES)
        );

        // Invalid bounds are rejected with ConfigInvalid.
        for bad in [0, 1, MIN_PROJECT_DISK_BYTES - 1, MAX_PROJECT_DISK_BYTES + 1] {
            let dir = tempfile::tempdir().unwrap();
            fs::write(
                dir.path().join(CONFIG_FILE_NAME),
                format!("default_project_disk_bytes = {bad}\n"),
            )
            .unwrap();
            let err = Config::load(Some(dir.path().to_path_buf())).unwrap_err();
            assert_eq!(err.code(), ErrorCode::ConfigInvalid, "bad={bad}: {err}");
        }
    }
}
