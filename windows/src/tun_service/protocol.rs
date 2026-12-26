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
