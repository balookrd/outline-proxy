use serde::{Deserialize, Serialize};

/// Version of the local named-pipe protocol between GUI and TUN service.
pub const PROTOCOL_VERSION: u32 = 1;

pub const SERVICE_NAME: &str = "OutlineProxyTun";
pub const SERVICE_DISPLAY_NAME: &str = "Outline Proxy TUN";
pub const SERVICE_DESCRIPTION: &str =
    "Privileged helper for Outline Proxy TUN mode (Wintun adapter and routes).";
pub const PIPE_NAME: &str = r"\\.\pipe\OutlineProxyTun-v1";

pub const INSTALL_DIR_NAME: &str = "OutlineProxy";
pub const SERVICE_BINARY_NAME: &str = "outline-proxy-service.exe";
pub const CLIENT_BINARY_NAME: &str = "outline-client.exe";
pub const WINTUN_DLL_NAME: &str = "wintun.dll";
pub const SYSTEM_SID: &str = "S-1-5-18";
pub const ADMINISTRATORS_SID: &str = "S-1-5-32-544";
pub const PIPE_USER_SID_FILE: &str = "pipe_user.sid";

pub const MAX_CONFIG_TOML_BYTES: usize = 512 * 1024;
pub const MAX_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_SERVICE_LOG_LINES: usize = 1000;
pub const MAX_LOGS_PER_RESPONSE: usize = 200;
pub const CLIENT_IDLE_STOP: std::time::Duration = std::time::Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ServiceRequest {
    Ping { protocol: u32 },
    Connect { protocol: u32, config_toml: String },
    Stop { protocol: u32 },
    Status { protocol: u32, after_log_seq: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "data", rename_all = "camelCase")]
pub enum ServiceState {
    Stopped,
    Starting,
    Running { pid: u32 },
    Stopping,
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceLogLine {
    pub seq: u64,
    pub line: String,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceResponse {
    #[serde(default = "default_true")]
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<ServiceState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uptime_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub logs: Vec<ServiceLogLine>,
    #[serde(default)]
    pub next_log_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_commit: Option<String>,
}

impl ServiceResponse {
    pub fn ok() -> Self {
        Self {
            ok: true,
            error: None,
            state: None,
            pid: None,
            uptime_secs: None,
            exit_code: None,
            logs: Vec::new(),
            next_log_seq: 0,
            service_version: None,
            service_commit: None,
        }
    }

    pub fn error(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(message.into()),
            ..Self::ok()
        }
    }
}

pub fn validate_connect_config(toml: &str) -> Result<(), String> {
    if toml.trim().is_empty() {
        return Err("config_toml is empty".to_string());
    }
    if toml.len() > MAX_CONFIG_TOML_BYTES {
        return Err(format!("config_toml exceeds {} KiB limit", MAX_CONFIG_TOML_BYTES / 1024));
    }
    Ok(())
}

pub fn validate_request_protocol(protocol: u32) -> Result<(), String> {
    if protocol != PROTOCOL_VERSION {
        return Err(format!(
            "unsupported service protocol version {protocol} (expected {PROTOCOL_VERSION})"
        ));
    }
    Ok(())
}

pub fn encode_message<T: Serialize>(message: &T) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec(message).map_err(|e| format!("encode message: {e}"))?;
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(format!("message exceeds {} MiB limit", MAX_MESSAGE_BYTES / (1024 * 1024)));
    }
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn decode_request_line(line: &str) -> Result<ServiceRequest, String> {
    if line.len() > MAX_MESSAGE_BYTES {
        return Err("request exceeds message size limit".to_string());
    }
    serde_json::from_str(line.trim_end()).map_err(|e| format!("decode request: {e}"))
}

pub fn decode_response_line(line: &str) -> Result<ServiceResponse, String> {
    if line.len() > MAX_MESSAGE_BYTES {
        return Err("response exceeds message size limit".to_string());
    }
    serde_json::from_str(line.trim_end()).map_err(|e| format!("decode response: {e}"))
}

/// Returns true when the installed service payload does not match the GUI
/// build and must be refreshed through an elevated `--install-service` run.
pub fn service_needs_sync(
    service_version: Option<&str>,
    service_commit: Option<&str>,
    app_version: &str,
    app_commit: &str,
) -> bool {
    let Some(service_version) = service_version else {
        return true;
    };
    if service_version != app_version {
        return true;
    }
    let service_commit = service_commit.unwrap_or("").trim();
    let app_commit = app_commit.trim();
    if service_commit.is_empty() || app_commit.is_empty() {
        return service_commit != app_commit;
    }
    !crate::version::AppVersion::same_commit(service_commit, app_commit)
}

/// Validates that a path is one of the fixed payload files inside the service
/// install directory (used by install/sync logic).
pub fn payload_files() -> [&'static str; 3] {
    [SERVICE_BINARY_NAME, CLIENT_BINARY_NAME, WINTUN_DLL_NAME]
}

/// Validates a Windows string SID (e.g. `S-1-5-21-...`).
pub fn is_valid_windows_sid(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return false;
    };
    !rest.is_empty()
        && rest
            .split('-')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

/// Authorizes a connected named-pipe client matching the pipe SDDL
/// (`SY`, enabled `BA`, or the configured installing user SID).
pub fn authorize_pipe_client(
    client_sid: &str,
    is_admin_enabled: bool,
    allowed_user_sid: Option<&str>,
) -> Result<(), String> {
    let sid = client_sid.trim();
    if sid.eq_ignore_ascii_case(SYSTEM_SID) || is_admin_enabled {
        return Ok(());
    }
    if let Some(allowed) = allowed_user_sid.map(str::trim)
        && sid.eq_ignore_ascii_case(allowed)
    {
        return Ok(());
    }
    Err(format!("unauthorized TUN service pipe client SID: {sid}"))
}

/// Builds the named-pipe SDDL granting full access to SYSTEM and Administrators
/// and read/write only to the installing user's SID (never broad `IU`).
pub fn pipe_sddl_for_user(allowed_user_sid: Option<&str>) -> String {
    match allowed_user_sid.map(str::trim).filter(|s| is_valid_windows_sid(s)) {
        Some(sid) => format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})"),
        None => "D:P(A;;GA;;;SY)(A;;GA;;;BA)".to_string(),
    }
}

fn normalize_windows_path(path: &str) -> String {
    path.trim()
        .strip_prefix(r"\\?\")
        .unwrap_or_else(|| path.trim())
        .replace('/', "\\")
        .to_ascii_lowercase()
}

/// Checks whether a running pipe server executable path matches the expected
/// protected install path under `%ProgramFiles%\OutlineProxy\`.
pub fn is_expected_service_image_path(actual_path: &str, expected_path: &str) -> bool {
    normalize_windows_path(actual_path) == normalize_windows_path(expected_path)
}

/// Validates the named-pipe server's token SID and executable path before the
/// GUI sends `config_toml`.
pub fn verify_server_identity_fields(
    user_sid: &str,
    image_path: &str,
    expected_image_path: &str,
) -> Result<(), String> {
    if user_sid.trim() != SYSTEM_SID {
        return Err(format!(
            "TUN service pipe server is not running as LocalSystem ({SYSTEM_SID}); got {}",
            user_sid.trim()
        ));
    }
    if !is_expected_service_image_path(image_path, expected_image_path) {
        return Err(format!(
            "TUN service pipe server image mismatch: got {image_path:?}, expected {expected_image_path:?}"
        ));
    }
    Ok(())
}

#[cfg(test)]
#[path = "tests/protocol.rs"]
mod tests;
