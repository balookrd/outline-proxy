use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tauri::Emitter;

use crate::config_generator::ConfigGenerator;
use crate::profile_store::{AppSettings, ProfileStore, ServerProfile};
use crate::proxy_manager::SystemProxyManager;

#[cfg(all(test, windows))]
#[path = "tests/process_controller_tun.rs"]
mod tun_tests;

/// Maximum number of log lines retained in memory.
pub const MAX_LOG_LINES: usize = 1000;

/// Process state for the background `outline-client` child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "camelCase")]
pub enum ProcessState {
    Stopped,
    Starting,
    Running { pid: u32 },
    Stopping,
    Error(String),
}

/// Comprehensive connection status returned to frontend and tray.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionStatusResponse {
    pub state: ProcessState,
    pub active_profile_id: Option<String>,
    pub active_profile_name: Option<String>,
    pub mode: String, // "socks5" | "tun"
    pub tcp_only: bool,
    pub uptime_secs: Option<u64>,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

/// Representation of an active background process.
enum RunningChild {
    Tokio(tokio::process::Child),
}

/// Locates the `outline-client` binary across environment variables, adjacent folders,
/// build directories and system PATH.
pub fn find_outline_client_binary() -> Result<PathBuf> {
    // 1. Explicit override via OUTLINE_CLIENT_BIN env var
    if let Ok(path_str) = std::env::var("OUTLINE_CLIENT_BIN") {
        let path = PathBuf::from(path_str);
        if path.is_file() {
            return Ok(path);
        }
    }

    #[cfg(windows)]
    let bin_name = "outline-client.exe";
    #[cfg(not(windows))]
    let bin_name = "outline-client";

    // 2. Adjacent to current executable
    if let Ok(current_exe) = std::env::current_exe()
        && let Some(parent) = current_exe.parent()
    {
        let candidate = parent.join(bin_name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    // 3. Search in workspace target directories (target/debug, target/release)
    let search_roots = [
        PathBuf::from("."),
        PathBuf::from(".."),
        PathBuf::from("../.."),
        PathBuf::from("../../.."),
    ];

    for root in &search_roots {
        let release_candidate = root.join("target").join("release").join(bin_name);
        if release_candidate.is_file() {
            return Ok(release_candidate);
        }
        let debug_candidate = root.join("target").join("debug").join(bin_name);
        if debug_candidate.is_file() {
            return Ok(debug_candidate);
        }
    }

    // 4. Search in PATH
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join(bin_name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }

    bail!(
        "outline-client binary not found. Set OUTLINE_CLIENT_BIN or place {bin_name} in target directory or PATH"
    );
}

/// Controller managing the background `outline-client` process, system proxy toggling,
/// and log ring buffer.
pub struct ProcessController {
    state: Arc<RwLock<ProcessState>>,
    logs: Arc<RwLock<VecDeque<String>>>,
    active_config_path: Arc<RwLock<Option<PathBuf>>>,
    child_handle: Arc<tokio::sync::Mutex<Option<RunningChild>>>,
    /// Serializes start/stop transitions so a double `start` cannot spawn two
    /// clients and `stop` cannot return while `start` is still bringing one up.
    lifecycle: tokio::sync::Mutex<()>,
    /// Set by `stop` when it arrives while `start` is still in flight; the
    /// in-flight start checks it and rolls back instead of enabling the proxy.
    cancel_start: Arc<AtomicBool>,
    started_at: Arc<RwLock<Option<Instant>>>,
    pub traffic_monitor: Arc<crate::traffic_monitor::TrafficMonitor>,
    session_generation: Arc<AtomicU64>,
    #[cfg(windows)]
    service_mode: std::sync::atomic::AtomicBool,
    #[cfg(windows)]
    service_monitor: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl Default for ProcessController {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessController {
    /// Creates a new `ProcessController` in `Stopped` state.
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(ProcessState::Stopped)),
            logs: Arc::new(RwLock::new(VecDeque::with_capacity(MAX_LOG_LINES))),
            active_config_path: Arc::new(RwLock::new(None)),
            child_handle: Arc::new(tokio::sync::Mutex::new(None)),
            lifecycle: tokio::sync::Mutex::new(()),
            cancel_start: Arc::new(AtomicBool::new(false)),
            started_at: Arc::new(RwLock::new(None)),
            traffic_monitor: Arc::new(crate::traffic_monitor::TrafficMonitor::new()),
            session_generation: Arc::new(AtomicU64::new(0)),
            #[cfg(windows)]
            service_mode: std::sync::atomic::AtomicBool::new(false),
            #[cfg(windows)]
            service_monitor: tokio::sync::Mutex::new(None),
        }
    }

    /// Returns the current state of the process.
    pub fn state(&self) -> ProcessState {
        self.state.read().unwrap().clone()
    }

    /// Returns true if the process is currently in running state.
    pub fn is_running(&self) -> bool {
        matches!(self.state(), ProcessState::Running { .. })
    }

    /// Returns elapsed uptime seconds if running.
    pub fn uptime_secs(&self) -> Option<u64> {
        let lock = self.started_at.read().unwrap();
        lock.map(|instant| instant.elapsed().as_secs())
    }

    /// Returns snapshot of all logs currently stored in the ring buffer.
    pub fn logs(&self) -> Vec<String> {
        let lock = self.logs.read().unwrap();
        lock.iter().cloned().collect()
    }

    /// Appends a log line to the ring buffer and emits an event to Tauri.
    pub fn push_log(&self, line: String, app_handle: Option<&tauri::AppHandle>) {
        Self::append_log(&self.logs, line, app_handle);
    }

    fn append_log(
        logs: &Arc<RwLock<VecDeque<String>>>,
        line: String,
        app_handle: Option<&tauri::AppHandle>,
    ) {
        {
            let mut lock = logs.write().unwrap();
            if lock.len() >= MAX_LOG_LINES {
                lock.pop_front();
            }
            lock.push_back(line.clone());
        }

        if let Some(app) = app_handle {
            let _ = app.emit("log-message", &line);
        }
    }

    /// Returns a full status response struct.
    pub fn status_response(&self, store: &ProfileStore) -> ConnectionStatusResponse {
        let active_profile = store.active_profile();
        let settings = store.settings();
        let (tx_bytes, rx_bytes) = self.traffic_monitor.current_bytes();

        ConnectionStatusResponse {
            state: self.state(),
            active_profile_id: active_profile.as_ref().map(|p| p.id.clone()),
            active_profile_name: active_profile.as_ref().map(|p| p.display_name()),
            mode: settings.proxy_mode,
            tcp_only: settings.tcp_only,
            uptime_secs: self.uptime_secs(),
            tx_bytes,
            rx_bytes,
        }
    }

    /// Starts `outline-client` with the given profile and settings.
    pub async fn start(
        &self,
        profile: &ServerProfile,
        settings: &AppSettings,
        app_handle: Option<&tauri::AppHandle>,
    ) -> Result<()> {
        let _lifecycle = self.lifecycle.lock().await;
        self.cancel_start.store(false, Ordering::SeqCst);
        let current_state = self.state();
        if matches!(
            current_state,
            ProcessState::Running { .. } | ProcessState::Starting | ProcessState::Stopping
        ) {
            bail!("Process is already starting, running, or stopping");
        }
        #[cfg(windows)]
        if matches!(current_state, ProcessState::Error(_))
            && self.service_mode.load(Ordering::SeqCst)
        {
            self.stop_locked(app_handle).await?;
        }

        {
            let mut state_lock = self.state.write().unwrap();
            *state_lock = ProcessState::Starting;
        }
        self.emit_status_change(app_handle);

        let tun_enabled = settings.proxy_mode.eq_ignore_ascii_case("tun");
        let toml_content = match ConfigGenerator::generate(
            profile,
            settings.tcp_only,
            settings.socks_port,
            tun_enabled,
        ) {
            Ok(toml) => toml,
            Err(e) => {
                let err_msg = format!("Failed to generate client config: {e:#}");
                self.set_error(&err_msg, app_handle);
                bail!(err_msg);
            },
        };

        #[cfg(windows)]
        if tun_enabled {
            return self.start_tun_service(toml_content, app_handle).await;
        }

        let binary_path = match find_outline_client_binary() {
            Ok(p) => p,
            Err(e) => {
                let err_msg = format!("Failed to locate outline-client binary: {e}");
                self.set_error(&err_msg, app_handle);
                bail!(err_msg);
            },
        };

        // Write configuration to temporary file
        let temp_filename = format!("outline_client_{:016x}.toml", rand::random::<u64>());
        let temp_path = std::env::temp_dir().join(temp_filename);
        if let Err(e) = std::fs::write(&temp_path, &toml_content) {
            let err_msg = format!("Failed to write temporary config: {e}");
            self.set_error(&err_msg, app_handle);
            bail!(err_msg);
        }

        {
            let mut cfg_lock = self.active_config_path.write().unwrap();
            *cfg_lock = Some(temp_path.clone());
        }

        self.push_log(
            format!(
                "Starting outline-client (mode: {}, binary: {})",
                if tun_enabled { "TUN" } else { "SOCKS5" },
                binary_path.display()
            ),
            app_handle,
        );

        if self.cancel_start.load(Ordering::SeqCst) {
            self.mark_start_cancelled(app_handle);
            return Ok(());
        }

        // Spawn process
        let spawn_result = self.spawn_process(&binary_path, &temp_path, app_handle).await;

        match spawn_result {
            Ok((mut child, pid)) => {
                if self.cancel_start.load(Ordering::SeqCst) {
                    match &mut child {
                        RunningChild::Tokio(tokio_child) => {
                            let _ = tokio_child.kill().await;
                            let _ = tokio_child.wait().await;
                        },
                    }
                    self.mark_start_cancelled(app_handle);
                    return Ok(());
                }
                {
                    let mut lock = self.child_handle.lock().await;
                    *lock = Some(child);
                }
                {
                    let mut state_lock = self.state.write().unwrap();
                    *state_lock = ProcessState::Running { pid };
                }
                {
                    let mut start_lock = self.started_at.write().unwrap();
                    *start_lock = Some(Instant::now());
                }
                self.traffic_monitor.start(tun_enabled);
                Self::spawn_process_watcher(
                    pid,
                    self.state.clone(),
                    self.logs.clone(),
                    self.traffic_monitor.clone(),
                    app_handle.cloned(),
                );

                // If SOCKS5 mode, enable system proxy
                if !tun_enabled {
                    if let Err(e) =
                        SystemProxyManager::enable_socks5("127.0.0.1", settings.socks_port)
                    {
                        tracing::warn!("Failed to enable system SOCKS5 proxy: {e}");
                        self.push_log(
                            format!("Warning: failed to enable system proxy: {e}"),
                            app_handle,
                        );
                    } else {
                        self.push_log(
                            format!(
                                "System SOCKS5 proxy enabled on 127.0.0.1:{}",
                                settings.socks_port
                            ),
                            app_handle,
                        );
                    }
                }

                self.push_log(
                    format!("outline-client started successfully (PID {pid})"),
                    app_handle,
                );
                self.emit_status_change(app_handle);
                Ok(())
            },
            Err(e) => {
                if self.cancel_start.load(Ordering::SeqCst) {
                    self.mark_start_cancelled(app_handle);
                    return Ok(());
                }
                let err_msg = format!("Failed to spawn process: {e}");
                self.set_error(&err_msg, app_handle);
                self.cleanup_temp_config();
                bail!(err_msg);
            },
        }
    }

    #[cfg(windows)]
    async fn ensure_tun_service(
        &self,
        app_handle: Option<&tauri::AppHandle>,
    ) -> Result<(), String> {
        let app_ver = crate::version::AppVersion::current();
        let ping = tokio::task::spawn_blocking(|| {
            crate::tun_service::ping(crate::tun_service::PING_TIMEOUT)
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));

        let needs_install = match &ping {
            Ok(resp) if resp.ok => crate::tun_service::service_needs_sync(
                resp.service_version.as_deref(),
                resp.service_commit.as_deref(),
                &app_ver.version,
                &app_ver.commit,
            ),
            _ => true,
        };
        if !needs_install {
            return Ok(());
        }

        self.push_log(
            "Установка или обновление службы OutlineProxyTun (потребуется UAC)...".to_string(),
            app_handle,
        );
        tokio::task::spawn_blocking(crate::tun_service::install_service_elevated)
            .await
            .map_err(|e| format!("install task join error: {e}"))??;

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            let ping = tokio::task::spawn_blocking(|| {
                crate::tun_service::ping(std::time::Duration::from_millis(500))
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
            if let Ok(resp) = ping
                && resp.ok
                && !crate::tun_service::service_needs_sync(
                    resp.service_version.as_deref(),
                    resp.service_commit.as_deref(),
                    &app_ver.version,
                    &app_ver.commit,
                )
            {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(
                    "Служба OutlineProxyTun установлена, но не отвечает по именованному каналу"
                        .to_string(),
                );
            }
        }
    }

    #[cfg(windows)]
    async fn start_tun_service(
        &self,
        toml_content: String,
        app_handle: Option<&tauri::AppHandle>,
    ) -> Result<()> {
        if let Err(err) = self.ensure_tun_service(app_handle).await {
            if self.cancel_start.load(Ordering::SeqCst) {
                self.mark_start_cancelled(app_handle);
                return Ok(());
            }
            self.set_error(&err, app_handle);
            bail!(err);
        }
        if self.cancel_start.load(Ordering::SeqCst) {
            self.mark_start_cancelled(app_handle);
            return Ok(());
        }

        self.push_log("Подключение через службу OutlineProxyTun...".to_string(), app_handle);
        // The service can accept Connect even if its response is lost.
        self.service_mode.store(true, Ordering::SeqCst);
        let connect_result =
            tokio::task::spawn_blocking(move || crate::tun_service::connect_tunnel(&toml_content))
                .await
                .map_err(|e| format!("connect task join error: {e}"))
                .and_then(|r| r);

        if self.cancel_start.load(Ordering::SeqCst) {
            let stop_result = Self::request_tun_stop().await;
            return self.finish_cancelled_tun_start(stop_result, app_handle);
        }

        let resp = match connect_result {
            Ok(resp) if resp.ok => resp,
            Ok(resp) => {
                let msg = resp.error.unwrap_or_else(|| "TUN service rejected connect".into());
                self.set_error(&msg, app_handle);
                bail!(msg);
            },
            Err(err) => {
                self.set_error(&err, app_handle);
                bail!(err);
            },
        };

        let new_state = resp
            .state
            .as_ref()
            .map(crate::tun_service::convert_state)
            .unwrap_or(ProcessState::Stopped);
        if !matches!(new_state, ProcessState::Running { .. }) {
            let msg = format!("TUN service did not start outline-client: {new_state:?}");
            self.set_error(&msg, app_handle);
            bail!(msg);
        }

        {
            let mut state_lock = self.state.write().unwrap();
            *state_lock = new_state.clone();
        }
        {
            let mut start_lock = self.started_at.write().unwrap();
            *start_lock = Some(Instant::now());
        }
        self.traffic_monitor.start(true);
        if let Some(handle) = self.service_monitor.lock().await.take() {
            handle.abort();
        }
        let generation = self.session_generation.fetch_add(1, Ordering::SeqCst) + 1;
        let state = self.state.clone();
        let logs = self.logs.clone();
        let traffic = self.traffic_monitor.clone();
        let generation_counter = self.session_generation.clone();
        let app = app_handle.cloned();
        // The service clears its log ring on every new session; start from 0 so
        // the start line and any reader-thread lines are not missed.
        let after_seq = 0u64;
        let handle = tokio::spawn(async move {
            const MAX_CONSECUTIVE_STATUS_ERRORS: u32 = 3;
            let mut after_seq = after_seq;
            let mut consecutive_errors = 0u32;
            loop {
                tokio::time::sleep(std::time::Duration::from_millis(1000)).await;
                if generation_counter.load(Ordering::SeqCst) != generation {
                    break;
                }
                let seq = after_seq;
                let result = tokio::task::spawn_blocking(move || crate::tun_service::status(seq))
                    .await
                    .unwrap_or_else(|e| Err(e.to_string()));
                if generation_counter.load(Ordering::SeqCst) != generation {
                    break;
                }
                let resp = match result {
                    Ok(resp) if resp.ok => {
                        consecutive_errors = 0;
                        resp
                    },
                    Ok(resp) => {
                        consecutive_errors += 1;
                        let msg = format!(
                            "TUN service status failed ({consecutive_errors}/{MAX_CONSECUTIVE_STATUS_ERRORS}): {}",
                            resp.error.unwrap_or_else(|| "unknown error".into())
                        );
                        ProcessController::append_log(
                            &logs,
                            format!("Warning: {msg}"),
                            app.as_ref(),
                        );
                        if consecutive_errors < MAX_CONSECUTIVE_STATUS_ERRORS {
                            continue;
                        }
                        let err_state = ProcessState::Error(msg);
                        *state.write().unwrap() = err_state.clone();
                        traffic.stop();
                        if let Some(app) = app.as_ref() {
                            let _ = app.emit("status-changed", &err_state);
                        }
                        break;
                    },
                    Err(err) => {
                        consecutive_errors += 1;
                        let msg = format!(
                            "TUN service is unavailable ({consecutive_errors}/{MAX_CONSECUTIVE_STATUS_ERRORS}): {err}"
                        );
                        ProcessController::append_log(
                            &logs,
                            format!("Warning: {msg}"),
                            app.as_ref(),
                        );
                        if consecutive_errors < MAX_CONSECUTIVE_STATUS_ERRORS {
                            continue;
                        }
                        let err_state = ProcessState::Error(msg);
                        *state.write().unwrap() = err_state.clone();
                        traffic.stop();
                        if let Some(app) = app.as_ref() {
                            let _ = app.emit("status-changed", &err_state);
                        }
                        break;
                    },
                };
                after_seq = resp.next_log_seq;
                for entry in resp.logs {
                    ProcessController::append_log(&logs, entry.line, app.as_ref());
                }
                if let Some(svc_state) = &resp.state {
                    let new_state = crate::tun_service::convert_state(svc_state);
                    let changed = {
                        let mut lock = state.write().unwrap();
                        if *lock != new_state {
                            *lock = new_state.clone();
                            true
                        } else {
                            false
                        }
                    };
                    if changed {
                        if matches!(new_state, ProcessState::Error(_) | ProcessState::Stopped) {
                            traffic.stop();
                            if let Some(app) = app.as_ref() {
                                let _ = app.emit("status-changed", &new_state);
                            }
                            break;
                        }
                        if let Some(app) = app.as_ref() {
                            let _ = app.emit("status-changed", &new_state);
                        }
                    }
                }
            }
        });
        *self.service_monitor.lock().await = Some(handle);

        self.push_log(
            format!("outline-client started via OutlineProxyTun (PID {})", resp.pid.unwrap_or(0)),
            app_handle,
        );
        self.emit_status_change(app_handle);
        Ok(())
    }

    async fn spawn_process(
        &self,
        binary_path: &Path,
        config_path: &Path,
        app_handle: Option<&tauri::AppHandle>,
    ) -> Result<(RunningChild, u32)> {
        // Standard Tokio async command spawn
        let mut cmd = tokio::process::Command::new(binary_path);
        cmd.arg("--config").arg(config_path);
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to execute binary at {}", binary_path.display()))?;

        let pid = child.id().unwrap_or(0);

        // Pipe stdout
        if let Some(stdout) = child.stdout.take() {
            let logs = self.logs.clone();
            let app = app_handle.cloned();
            tokio::spawn(async move {
                use tokio::io::AsyncBufReadExt;
                let reader = tokio::io::BufReader::new(stdout);
                let mut lines = reader.lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    Self::append_log(&logs, line, app.as_ref());
                }
            });
        }

        // Pipe stderr
        if let Some(stderr) = child.stderr.take() {
            let logs = self.logs.clone();
            let app = app_handle.cloned();
            tokio::spawn(async move {
                use tokio::io::AsyncBufReadExt;
                let reader = tokio::io::BufReader::new(stderr);
                let mut lines = reader.lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    Self::append_log(&logs, line, app.as_ref());
                }
            });
        }

        Ok((RunningChild::Tokio(child), pid))
    }

    /// Stops the running background process, resets system proxy, and deletes temp files.
    pub async fn stop(&self, app_handle: Option<&tauri::AppHandle>) -> Result<()> {
        if matches!(self.state(), ProcessState::Starting) {
            self.cancel_start.store(true, Ordering::SeqCst);
        }
        let _lifecycle = self.lifecycle.lock().await;
        self.stop_locked(app_handle).await
    }

    /// Stops the process with the lifecycle lock held by the caller.
    async fn stop_locked(&self, app_handle: Option<&tauri::AppHandle>) -> Result<()> {
        let current_state = self.state();
        if current_state == ProcessState::Stopped {
            return Ok(());
        }

        {
            let mut state_lock = self.state.write().unwrap();
            *state_lock = ProcessState::Stopping;
        }
        self.emit_status_change(app_handle);
        self.push_log("Stopping outline-client...".to_string(), app_handle);

        #[cfg(windows)]
        let was_tun_service = self.service_mode.load(Ordering::SeqCst);
        #[cfg(not(windows))]
        let was_tun_service = false;

        if was_tun_service {
            #[cfg(windows)]
            {
                self.session_generation.fetch_add(1, Ordering::SeqCst);
                if let Some(handle) = self.service_monitor.lock().await.take() {
                    handle.abort();
                }
                if let Err(err) = Self::request_tun_stop().await {
                    let msg = format!("Failed to stop TUN service: {err}");
                    self.set_error(&msg, app_handle);
                    bail!(msg);
                }
                self.service_mode.store(false, Ordering::SeqCst);
            }
        } else {
            // Terminate local child (SOCKS5 on Windows, any mode on Unix)
            {
                let mut child_lock = self.child_handle.lock().await;
                if let Some(child) = child_lock.take() {
                    match child {
                        RunningChild::Tokio(mut tokio_child) => {
                            let _ = tokio_child.kill().await;
                            let _ = tokio_child.wait().await;
                        },
                    }
                }
            }
            self.session_generation.fetch_add(1, Ordering::SeqCst);
        }

        // Disable system proxy
        if let Err(e) = SystemProxyManager::disable() {
            tracing::warn!("Failed to disable system proxy upon stop: {e}");
        }

        // Stop network traffic monitoring
        self.traffic_monitor.stop();

        // Remove temporary config
        self.cleanup_temp_config();

        {
            let mut start_lock = self.started_at.write().unwrap();
            *start_lock = None;
        }
        {
            let mut state_lock = self.state.write().unwrap();
            *state_lock = ProcessState::Stopped;
        }

        self.push_log("outline-client stopped".to_string(), app_handle);
        self.emit_status_change(app_handle);
        Ok(())
    }

    #[cfg(windows)]
    async fn request_tun_stop() -> std::result::Result<(), String> {
        let response = tokio::task::spawn_blocking(crate::tun_service::stop_tunnel)
            .await
            .map_err(|err| format!("TUN service stop task join failed: {err}"))??;
        if response.ok {
            Ok(())
        } else {
            Err(response.error.unwrap_or_else(|| "TUN service rejected stop".into()))
        }
    }

    #[cfg(windows)]
    fn finish_cancelled_tun_start(
        &self,
        stop_result: std::result::Result<(), String>,
        app_handle: Option<&tauri::AppHandle>,
    ) -> Result<()> {
        if let Err(err) = stop_result {
            // Connect can reach the service even if its response is lost.
            // Keep routing subsequent Stop calls to the service until it acknowledges one.
            self.service_mode.store(true, Ordering::SeqCst);
            let msg = format!("Failed to stop TUN service after cancelled start: {err}");
            self.set_error(&msg, app_handle);
            bail!(msg);
        }
        self.service_mode.store(false, Ordering::SeqCst);
        self.mark_start_cancelled(app_handle);
        Ok(())
    }

    fn mark_start_cancelled(&self, app_handle: Option<&tauri::AppHandle>) {
        {
            let mut state_lock = self.state.write().unwrap();
            *state_lock = ProcessState::Stopped;
        }
        self.cleanup_temp_config();
        self.push_log("outline-client start cancelled by stop".to_string(), app_handle);
        self.emit_status_change(app_handle);
    }

    fn cleanup_temp_config(&self) {
        let mut cfg_lock = self.active_config_path.write().unwrap();
        if let Some(path) = cfg_lock.take() {
            let _ = std::fs::remove_file(path);
        }
    }

    fn set_error(&self, message: &str, app_handle: Option<&tauri::AppHandle>) {
        {
            let mut state_lock = self.state.write().unwrap();
            *state_lock = ProcessState::Error(message.to_string());
        }
        self.push_log(format!("Error: {message}"), app_handle);
        self.emit_status_change(app_handle);
    }

    fn emit_status_change(&self, app_handle: Option<&tauri::AppHandle>) {
        if let Some(app) = app_handle {
            let state = self.state();
            let _ = app.emit("status-changed", &state);
        }
    }
    fn spawn_process_watcher(
        pid: u32,
        state: Arc<RwLock<ProcessState>>,
        logs: Arc<RwLock<VecDeque<String>>>,
        traffic_monitor: Arc<crate::traffic_monitor::TrafficMonitor>,
        app_handle: Option<tauri::AppHandle>,
    ) {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Threading::{
                GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
                PROCESS_SYNCHRONIZE, WaitForSingleObject,
            };

            tokio::task::spawn_blocking(move || {
                // SAFETY: OpenProcess returns a new handle owned locally; pid is
                // from our own child and access is limited to query/synchronize.
                let h_proc = unsafe {
                    OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
                };
                if h_proc.is_null() {
                    return;
                }

                // SAFETY: h_proc is a valid process handle; waiting and closing
                // it exactly once are valid kernel handle operations.
                unsafe {
                    WaitForSingleObject(h_proc, windows_sys::Win32::System::Threading::INFINITE);
                    let mut exit_code: u32 = 0;
                    GetExitCodeProcess(h_proc, &mut exit_code);
                    CloseHandle(h_proc);

                    let was_running = {
                        let lock = state.read().unwrap();
                        matches!(*lock, ProcessState::Running { pid: cur_pid } if cur_pid == pid)
                    };

                    if was_running {
                        tracing::warn!(pid, exit_code, "outline-client exited unexpectedly");
                        let err_msg =
                            format!("Процесс прокси неожиданно завершился (код {exit_code})");
                        {
                            let mut lock = state.write().unwrap();
                            *lock = ProcessState::Error(err_msg.clone());
                        }
                        traffic_monitor.stop();
                        Self::append_log(
                            &logs,
                            format!(
                                "Error: outline-client (PID {pid}) exited unexpectedly with code {exit_code}"
                            ),
                            app_handle.as_ref(),
                        );
                        if let Some(app) = app_handle.as_ref() {
                            let _ = app.emit("status-changed", &ProcessState::Error(err_msg));
                        }
                    }
                }
            });
        }
        #[cfg(not(windows))]
        {
            let _ = (pid, state, logs, traffic_monitor, app_handle);
        }
    }
}
