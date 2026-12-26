//! Privileged TUN service protocol, IPC client and (on Windows) the service
//! engine, installer and SCM dispatcher.

use std::time::Duration;

pub mod protocol;
pub use protocol::*;

#[cfg(windows)]
mod engine;
#[cfg(windows)]
mod install;
mod ipc;

#[cfg(windows)]
pub use install::{
    install_dir, install_service, install_service_elevated, run_service_dispatcher,
    uninstall_service,
};

use ipc::send_request;

pub const PING_TIMEOUT: Duration = Duration::from_millis(250);
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

pub fn ping(timeout: Duration) -> Result<ServiceResponse, String> {
    send_request(&ServiceRequest::Ping { protocol: PROTOCOL_VERSION }, timeout)
}

pub fn connect_tunnel(config_toml: &str) -> Result<ServiceResponse, String> {
    send_request(
        &ServiceRequest::Connect {
            protocol: PROTOCOL_VERSION,
            config_toml: config_toml.to_string(),
        },
        REQUEST_TIMEOUT,
    )
}

pub fn stop_tunnel() -> Result<ServiceResponse, String> {
    send_request(&ServiceRequest::Stop { protocol: PROTOCOL_VERSION }, REQUEST_TIMEOUT)
}

pub fn status(after_log_seq: u64) -> Result<ServiceResponse, String> {
    send_request(
        &ServiceRequest::Status {
            protocol: PROTOCOL_VERSION,
            after_log_seq,
        },
        REQUEST_TIMEOUT,
    )
}

pub fn convert_state(state: &ServiceState) -> crate::process_controller::ProcessState {
    use crate::process_controller::ProcessState;
    match state {
        ServiceState::Stopped => ProcessState::Stopped,
        ServiceState::Starting => ProcessState::Starting,
        ServiceState::Running { pid } => ProcessState::Running { pid: *pid },
        ServiceState::Stopping => ProcessState::Stopping,
        ServiceState::Error(message) => ProcessState::Error(message.clone()),
    }
}
