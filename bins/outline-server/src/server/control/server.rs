//! Control server: axum listener guarded by a bearer token.
//!
//! Bound on a separate socket from the data plane and metrics listeners so
//! that exposing read-only observability does not imply authority to mutate
//! runtime state.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::{
    Router,
    body::Body,
    extract::{DefaultBodyLimit, State},
    http::{HeaderValue, Request, StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{any, get, post},
};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tracing::{info, warn};

use crate::config::{ControlConfig, TuningProfile};
use crate::metrics::DeviceTracker;

use super::super::bootstrap::serve_plain_listener;
use super::super::shutdown::ShutdownSignal;
use super::super::topology::Registry;
use super::access_keys::{AccessKeysRunnerConfig, get_user_access_keys, regenerate};
use super::handlers::{
    ControlState, block_user, create_user, delete_user, get_config, get_defaults, get_user,
    list_devices, list_topology, list_users, patch_config, unblock_user, update_user,
};
use super::manager::UserManager;

pub(in crate::server) fn spawn_control_server(
    config: ControlConfig,
    server_config: Arc<crate::config::Config>,
    manager: Arc<UserManager>,
    device_tracker: Arc<DeviceTracker>,
    topology: Option<Arc<Registry>>,
    shutdown: ShutdownSignal,
) {
    tokio::spawn(async move {
        if let Err(error) =
            run(config, server_config, manager, device_tracker, topology, shutdown).await
        {
            warn!(error = %format!("{error:#}"), "control server stopped");
        }
    });
}

async fn run(
    config: ControlConfig,
    server_config: Arc<crate::config::Config>,
    manager: Arc<UserManager>,
    device_tracker: Arc<DeviceTracker>,
    topology: Option<Arc<Registry>>,
    shutdown: ShutdownSignal,
) -> Result<()> {
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("failed to bind control listener {}", config.listen))?;
    info!(listen = %config.listen, "control server started");

    let access_keys = config.access_keys_generator.map(|generator| AccessKeysRunnerConfig {
        generator,
        python: config.access_keys_python,
        timeout: Duration::from_secs(config.access_keys_timeout_secs),
    });

    let state = ControlState {
        manager,
        config: server_config,
        token: Arc::from(config.token),
        access_keys,
        device_tracker,
        topology,
    };
    let router = build_control_router(state);
    serve_control_router(listener, router, shutdown).await
}

const CONTROL_BODY_LIMIT_BYTES: usize = 1024 * 1024;

fn build_control_router(state: ControlState) -> Router {
    Router::new()
        .route("/control/users", get(list_users).post(create_user))
        .route("/control/devices", get(list_devices))
        .route("/control/topology", get(list_topology))
        .route("/control/users/{id}", get(get_user).patch(update_user).delete(delete_user))
        .route("/control/users/{id}/block", post(block_user))
        .route("/control/users/{id}/unblock", post(unblock_user))
        .route("/control/users/{id}/access-keys", get(get_user_access_keys))
        .route("/control/access-keys/regenerate", post(regenerate))
        .route("/control/defaults", get(get_defaults))
        .route("/control/config", get(get_config).patch(patch_config))
        .fallback(any(not_found))
        .layer(DefaultBodyLimit::max(CONTROL_BODY_LIMIT_BYTES))
        .layer(middleware::from_fn_with_state(state.clone(), require_bearer_token))
        .with_state(state)
}

/// Serve the control API router under the shared plain-HTTP accept loop, giving
/// the control listener the same pre-auth slowloris bounds as the data-plane
/// listeners (connection cap + first-byte / header-read timeout) instead of the
/// unbounded `axum::serve` it used to run on. The bearer-token middleware is an
/// application-layer gate that only runs *after* headers are read, so it does
/// not bound an unauthenticated peer that connects and dribbles. Split out from
/// `run` so a regression test can drive it with an arbitrary listener/router.
async fn serve_control_router(
    listener: TcpListener,
    router: Router,
    shutdown: ShutdownSignal,
) -> Result<()> {
    serve_plain_listener(listener, router, TuningProfile::default(), "control", shutdown).await
}

async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "not found\n").into_response()
}

async fn require_bearer_token(
    State(state): State<ControlState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    match request.headers().get(AUTHORIZATION) {
        Some(header) if bearer_token_matches(header, &state.token) => next.run(request).await,
        _ => {
            let mut response = (StatusCode::UNAUTHORIZED, "unauthorized\n").into_response();
            response
                .headers_mut()
                .insert("WWW-Authenticate", HeaderValue::from_static("Bearer"));
            response
        },
    }
}

fn bearer_token_matches(header: &HeaderValue, expected: &str) -> bool {
    let Ok(value) = header.to_str() else { return false };
    let Some(presented) = value.strip_prefix("Bearer ").map(str::trim) else {
        return false;
    };
    presented.as_bytes().ct_eq(expected.as_bytes()).into()
}

#[cfg(test)]
#[path = "tests/server.rs"]
mod tests;
