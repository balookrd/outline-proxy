//! Privileged TUN service engine: owns the single `outline-client.exe` child,
//! its log ring-buffer and the TOML config file passed over the named pipe.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::os::windows::io::{AsHandle, AsRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, TerminateProcess, WaitForSingleObject,
};

use super::protocol::{
    CLIENT_BINARY_NAME, CLIENT_IDLE_STOP, MAX_LOGS_PER_RESPONSE, MAX_SERVICE_LOG_LINES,
    ServiceLogLine, ServiceRequest, ServiceResponse, ServiceState, validate_connect_config,
    validate_request_protocol,
};

#[cfg(test)]
#[path = "tests/engine.rs"]
mod tests;

struct SafeHandle(HANDLE);
// SAFETY: Win32 HANDLE values are opaque kernel object identifiers; ownership
// is exclusive to this wrapper and the job handle is only used under a mutex.
unsafe impl Send for SafeHandle {}

impl Drop for SafeHandle {
    fn drop(&mut self) {
        // SAFETY: handle is owned by this wrapper and closed exactly once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

#[derive(Debug, Clone)]
pub struct EnginePaths {
    pub install_dir: PathBuf,
    pub run_dir: PathBuf,
    pub client_exe: PathBuf,
}

impl EnginePaths {
    pub fn production() -> Self {
        let program_files = std::env::var_os("ProgramFiles")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let install_dir = program_files.join(super::protocol::INSTALL_DIR_NAME);
        let program_data = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        let run_dir = program_data.join(super::protocol::INSTALL_DIR_NAME).join("run");
        let client_exe = install_dir.join(CLIENT_BINARY_NAME);
        Self { install_dir, run_dir, client_exe }
    }

    #[cfg(test)]
    pub fn for_tests(root: &Path) -> Self {
        let install_dir = root.join("install");
        Self {
            run_dir: root.join("run"),
            client_exe: install_dir.join(CLIENT_BINARY_NAME),
            install_dir,
        }
    }
}

struct Inner {
    state: ServiceState,
    pid: Option<u32>,
    process: Option<Arc<OwnedHandle>>,
    started_at: Option<Instant>,
    exit_code: Option<u32>,
    config_path: Option<PathBuf>,
    logs: VecDeque<ServiceLogLine>,
    next_seq: u64,
    last_seen: Instant,
    last_idle_check: Instant,
    job: Option<SafeHandle>,
    /// Monotonic session generation; reader/wait threads capture it and may
    /// only append logs/cleanup their own session.
    generation: u64,
}

pub struct ServiceEngine {
    paths: EnginePaths,
    lifecycle: Mutex<()>,
    inner: Mutex<Inner>,
}

impl ServiceEngine {
    pub fn new(paths: EnginePaths) -> Arc<Self> {
        let job = create_kill_on_close_job();
        Arc::new(Self {
            paths,
            lifecycle: Mutex::new(()),
            inner: Mutex::new(Inner {
                state: ServiceState::Stopped,
                pid: None,
                process: None,
                started_at: None,
                exit_code: None,
                config_path: None,
                logs: VecDeque::with_capacity(MAX_SERVICE_LOG_LINES),
                next_seq: 1,
                last_seen: Instant::now(),
                last_idle_check: Instant::now(),
                job,
                generation: 0,
            }),
        })
    }

    pub fn handle_request(self: &Arc<Self>, request: ServiceRequest) -> ServiceResponse {
        {
            let mut inner = self.inner.lock().unwrap();
            inner.last_seen = Instant::now();
        }
        match request {
            ServiceRequest::Ping { protocol } => {
                if let Err(err) = validate_request_protocol(protocol) {
                    return ServiceResponse::error(err);
                }
                let version = crate::version::AppVersion::current();
                let mut resp = ServiceResponse::ok();
                resp.service_version = Some(version.version);
                resp.service_commit = Some(version.commit);
                resp.next_log_seq = self.next_log_seq();
                resp
            },
            ServiceRequest::Connect { protocol, config_toml } => {
                if let Err(err) = validate_request_protocol(protocol) {
                    return ServiceResponse::error(err);
                }
                match self.connect(&config_toml) {
                    Ok(resp) => resp,
                    Err(err) => ServiceResponse::error(err),
                }
            },
            ServiceRequest::Stop { protocol } => {
                if let Err(err) = validate_request_protocol(protocol) {
                    return ServiceResponse::error(err);
                }
                match self.stop() {
                    Ok(()) => {
                        let mut resp = self.status(0);
                        resp.logs.clear();
                        resp
                    },
                    Err(err) => ServiceResponse::error(err),
                }
            },
            ServiceRequest::Status { protocol, after_log_seq } => {
                if let Err(err) = validate_request_protocol(protocol) {
                    return ServiceResponse::error(err);
                }
                self.status(after_log_seq)
            },
        }
    }

    fn next_log_seq(&self) -> u64 {
        self.inner.lock().unwrap().next_seq
    }

    fn push_log(&self, line: String) {
        let generation = self.inner.lock().unwrap().generation;
        self.push_log_for_generation(Some(generation), line);
    }

    fn push_log_for_generation(&self, generation: Option<u64>, line: String) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(expected) = generation
            && inner.generation != expected
        {
            return;
        }
        let seq = inner.next_seq;
        inner.next_seq = seq + 1;
        if inner.logs.len() >= MAX_SERVICE_LOG_LINES {
            inner.logs.pop_front();
        }
        inner.logs.push_back(ServiceLogLine { seq, line });
    }

    fn job_handle(&self) -> Option<HANDLE> {
        let inner = self.inner.lock().unwrap();
        inner.job.as_ref().map(|h| h.0)
    }

    fn prepare_config_file(&self, config_toml: &str) -> Result<PathBuf, String> {
        std::fs::create_dir_all(&self.paths.run_dir)
            .map_err(|e| format!("create run dir {}: {e}", self.paths.run_dir.display()))?;
        harden_acl(&self.paths.run_dir, true)?;
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        let nonce: u64 = rand::random();
        let path = self
            .paths
            .run_dir
            .join(format!("config-{stamp}-{}-{nonce:016x}.toml", std::process::id()));
        std::fs::write(&path, config_toml)
            .map_err(|e| format!("write config {}: {e}", path.display()))?;
        if let Err(err) = harden_acl(&path, false) {
            let _ = std::fs::remove_file(&path);
            return Err(err);
        }
        Ok(path)
    }

    fn connect(self: &Arc<Self>, config_toml: &str) -> Result<ServiceResponse, String> {
        validate_connect_config(config_toml)?;
        let _lifecycle = self.lifecycle.lock().unwrap();
        {
            let inner = self.inner.lock().unwrap();
            if inner.process.is_some() {
                return Err("the previous TUN process must be stopped before connecting".into());
            }
            match &inner.state {
                ServiceState::Stopped | ServiceState::Error(_) => {},
                ServiceState::Running { .. } | ServiceState::Starting => {
                    return Err("TUN tunnel is already running".to_string());
                },
                ServiceState::Stopping => {
                    return Err("TUN tunnel is stopping; retry in a moment".to_string());
                },
            }
        }

        let config_path = self.prepare_config_file(config_toml)?;
        let generation = {
            let mut inner = self.inner.lock().unwrap();
            inner.state = ServiceState::Starting;
            inner.config_path = Some(config_path.clone());
            inner.exit_code = None;
            inner.pid = None;
            inner.generation = inner.generation.wrapping_add(1);
            inner.generation
        };

        let job = self.job_handle();
        let (mut child, process) = match spawn_client(&self.paths, &config_path, job) {
            Ok(v) => v,
            Err(err) => {
                let _ = std::fs::remove_file(&config_path);
                {
                    let mut inner = self.inner.lock().unwrap();
                    inner.state = ServiceState::Error(err.clone());
                    inner.config_path = None;
                }
                self.push_log(format!("Error: {err}"));
                return Err(err);
            },
        };

        let pid = child.id();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        {
            let mut inner = self.inner.lock().unwrap();
            inner.state = ServiceState::Running { pid };
            inner.pid = Some(pid);
            inner.process = Some(Arc::new(process));
            inner.started_at = Some(Instant::now());
            inner.logs.clear();
            inner.next_seq = 1;
        }
        self.push_log(format!("outline-client started successfully (PID {pid})"));

        if let Some(stdout) = stdout {
            let engine = Arc::clone(self);
            std::thread::spawn(move || {
                for line in BufReader::new(stdout).lines() {
                    match line {
                        Ok(line) => engine.push_log_for_generation(Some(generation), line),
                        Err(_) => break,
                    }
                }
            });
        }
        if let Some(stderr) = stderr {
            let engine = Arc::clone(self);
            std::thread::spawn(move || {
                for line in BufReader::new(stderr).lines() {
                    match line {
                        Ok(line) => engine.push_log_for_generation(Some(generation), line),
                        Err(_) => break,
                    }
                }
            });
        }

        let engine = Arc::clone(self);
        let session_config = config_path.clone();
        std::thread::spawn(move || {
            let status = child.wait();
            let exit_code = status.as_ref().ok().and_then(|s| s.code());
            let mut inner = engine.inner.lock().unwrap();
            let was_running =
                matches!(inner.state, ServiceState::Running { pid: cur } if cur == pid);
            if was_running && inner.generation == generation {
                let code_text =
                    exit_code.map(|c| c.to_string()).unwrap_or_else(|| "unknown".into());
                let err_msg = format!("Процесс прокси неожиданно завершился (код {code_text})");
                inner.state = ServiceState::Error(err_msg);
                inner.exit_code = exit_code.map(|c| c as u32);
                if status.is_ok() {
                    inner.pid = None;
                    inner.process = None;
                    inner.started_at = None;
                }
                let seq = inner.next_seq;
                inner.next_seq = seq + 1;
                if inner.logs.len() >= MAX_SERVICE_LOG_LINES {
                    inner.logs.pop_front();
                }
                inner.logs.push_back(ServiceLogLine {
                    seq,
                    line: format!(
                        "Error: outline-client (PID {pid}) exited unexpectedly with code {code_text}"
                    ),
                });
            }
            // Remove only this session's config, never a newer session's
            // `inner.config_path` that replaced it during stop -> connect.
            let config = if status.is_err() {
                None
            } else if inner.config_path.as_ref() == Some(&session_config) {
                inner.config_path.take()
            } else {
                Some(session_config)
            };
            drop(inner);
            if let Some(path) = config {
                cleanup_session_files(&path);
            }
        });

        let mut resp = ServiceResponse::ok();
        resp.state = Some(ServiceState::Running { pid });
        resp.pid = Some(pid);
        resp.next_log_seq = 0;
        Ok(resp)
    }

    pub fn stop(&self) -> Result<(), String> {
        let _lifecycle = self.lifecycle.lock().unwrap();
        self.stop_locked()
    }

    fn stop_locked(&self) -> Result<(), String> {
        let process = {
            let mut inner = self.inner.lock().unwrap();
            if matches!(inner.state, ServiceState::Stopped) {
                return Ok(());
            }
            inner.state = ServiceState::Stopping;
            match (&inner.process, inner.pid) {
                (Some(process), _) => Some(Arc::clone(process)),
                (None, Some(_)) => {
                    return Err("missing process handle for TUN service child".into());
                },
                (None, None) => None,
            }
        };

        if let Some(process) = process {
            terminate_process(&process)?;
        }

        let config_path = {
            let mut inner = self.inner.lock().unwrap();
            let config = inner.config_path.take();
            inner.state = ServiceState::Stopped;
            inner.pid = None;
            inner.process = None;
            inner.started_at = None;
            inner.exit_code = None;
            inner.config_path = None;
            inner.generation = inner.generation.wrapping_add(1);
            config
        };
        if let Some(path) = config_path {
            cleanup_session_files(&path);
        }
        self.push_log("outline-client stopped".to_string());
        Ok(())
    }

    pub fn status(&self, after_log_seq: u64) -> ServiceResponse {
        let inner = self.inner.lock().unwrap();
        let mut resp = ServiceResponse::ok();
        resp.state = Some(inner.state.clone());
        resp.pid = inner.pid;
        resp.exit_code = inner.exit_code;
        resp.uptime_secs = inner.started_at.map(|t| t.elapsed().as_secs());
        resp.next_log_seq = after_log_seq;
        if let ServiceState::Error(message) = &inner.state {
            resp.error = Some(message.clone());
        }
        resp.logs = inner
            .logs
            .iter()
            .filter(|entry| entry.seq > after_log_seq)
            .take(MAX_LOGS_PER_RESPONSE)
            .cloned()
            .collect();
        if let Some(last) = resp.logs.last() {
            resp.next_log_seq = last.seq;
        }
        resp
    }

    pub fn check_idle(&self) {
        let _lifecycle = self.lifecycle.lock().unwrap();
        let should_stop = {
            let mut inner = self.inner.lock().unwrap();
            let now = Instant::now();
            if now.duration_since(inner.last_idle_check) > CLIENT_IDLE_STOP {
                // Allow the GUI a fresh poll window after suspension or a long
                // service scheduling delay.
                inner.last_seen = now;
            }
            inner.last_idle_check = now;
            matches!(inner.state, ServiceState::Running { .. })
                && now.duration_since(inner.last_seen) > CLIENT_IDLE_STOP
        };
        if should_stop {
            self.push_log("GUI stopped polling the service for 5s; stopping tunnel".to_string());
            if let Err(err) = self.stop_locked() {
                self.push_log(format!("Failed to stop idle TUN tunnel: {err}"));
            }
        }
    }
}

/// Removes the generated config and the persisted state sidecars created by
/// `outline-client` next to it (`config-*.state.toml`, `config-*.state.pmtu`).
fn cleanup_session_files(config_path: &Path) {
    let state_toml = config_path.with_extension("state.toml");
    let state_pmtu = state_toml.with_extension("pmtu");
    for path in [config_path, state_toml.as_path(), state_pmtu.as_path()] {
        let _ = std::fs::remove_file(path);
    }
}

fn create_kill_on_close_job() -> Option<SafeHandle> {
    // SAFETY: null attributes/name create an unnamed job object; the returned
    // handle is owned by SafeHandle and closed on drop.
    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return None;
    }
    // SAFETY: the struct is a plain C layout zeroed and only LimitFlags is set;
    // the byte length matches the API contract.
    unsafe {
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            CloseHandle(job);
            return None;
        }
    }
    Some(SafeHandle(job))
}

fn spawn_client(
    paths: &EnginePaths,
    config_path: &Path,
    job: Option<HANDLE>,
) -> Result<(Child, OwnedHandle), String> {
    let Some(job) = job else {
        return Err("refusing to start outline-client without a kill-on-close job object".into());
    };
    let mut cmd = Command::new(&paths.client_exe);
    cmd.arg("--config")
        .arg(config_path)
        .current_dir(&paths.install_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {}: {e}", paths.client_exe.display()))?;
    let process = child.as_handle().try_clone_to_owned().map_err(|err| {
        let _ = child.kill();
        let _ = child.wait();
        format!("failed to retain outline-client process handle: {err}")
    })?;
    // SAFETY: job is an owned job handle; child.as_raw_handle() is valid
    // while Child is alive and not yet waited.
    let ok = unsafe { AssignProcessToJobObject(job, child.as_raw_handle() as HANDLE) };
    if ok == 0 {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!(
            "failed to assign outline-client to job object: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok((child, process))
}

fn terminate_process(process: &OwnedHandle) -> Result<(), String> {
    let handle = process.as_raw_handle() as HANDLE;
    // SAFETY: this is a borrowed handle to the exact child process, valid
    // for the wait and termination calls below.
    match unsafe { WaitForSingleObject(handle, 0) } {
        WAIT_OBJECT_0 => return Ok(()),
        WAIT_TIMEOUT => {},
        _ => {
            return Err(format!(
                "checking outline-client exit: {}",
                std::io::Error::last_os_error()
            ));
        },
    }
    // SAFETY: the retained process handle has the child's terminate access.
    let terminated = unsafe { TerminateProcess(handle, 1) };
    let terminate_error = (terminated == 0).then(std::io::Error::last_os_error);
    // SAFETY: the borrowed process handle remains valid during the bounded wait.
    match unsafe { WaitForSingleObject(handle, 3000) } {
        WAIT_OBJECT_0 => Ok(()),
        WAIT_FAILED => {
            Err(format!("waiting for outline-client exit: {}", std::io::Error::last_os_error()))
        },
        _ => match terminate_error {
            Some(err) => Err(format!("terminating outline-client: {err}")),
            None => Err("outline-client did not exit within 3 seconds".into()),
        },
    }
}

pub(super) fn harden_acl(path: &Path, is_dir: bool) -> Result<(), String> {
    let mut cmd = Command::new("icacls.exe");
    cmd.arg(path).arg("/inheritance:r");
    if is_dir {
        cmd.arg("/grant:r")
            .arg("*S-1-5-18:(OI)(CI)F")
            .arg("*S-1-5-32-544:(OI)(CI)F");
    } else {
        cmd.arg("/grant:r").arg("*S-1-5-18:F").arg("*S-1-5-32-544:F");
    }
    cmd.creation_flags(CREATE_NO_WINDOW);
    let output = cmd
        .output()
        .map_err(|e| format!("failed to run icacls for {}: {e}", path.display()))?;
    if !output.status.success() {
        return Err(format!(
            "icacls failed for {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}
