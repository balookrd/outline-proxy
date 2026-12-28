//! Android (JNI/UniFFI) wrapper around the `outline-client` client.
//!
//! Exposes a tiny lifecycle API (`start` / `stop` / `is_running`) that the
//! Kotlin `VpnService` drives. `start` writes the supplied TOML to the app's
//! working directory and boots the full `outline-client` — the native
//! `outline-tun` engine attached to the `VpnService` TUN fd, plus the
//! WS/TLS/VLESS/SS uplink stack with padding and failover. No SOCKS5 listener
//! and no tun2proxy bridge: the TUN fd is driven natively via
//! `RunOptions.tun_fd`.
//!
//! Loop avoidance: the uplink sockets `outline-client` opens must NOT re-enter the
//! tunnel. The Kotlin side excludes this app's own package from the VPN
//! (`addDisallowedApplication`), so every socket this process creates bypasses
//! the TUN automatically — no per-socket `VpnService.protect` needed.

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use clap::Parser;
use outline_client::RunOptions;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use tracing::{error, info};

uniffi::setup_scaffolding!("outline_android");

/// Errors surfaced across the FFI boundary to Kotlin.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum VpnError {
    #[error("client is already running")]
    AlreadyRunning,
    #[error("client is not running")]
    NotRunning,
    #[error("configuration error: {msg}")]
    Config { msg: String },
    #[error("runtime error: {msg}")]
    Runtime { msg: String },
}

/// A running client instance: the dedicated runtime and the join handle of the
/// `outline-client` task (SOCKS5 is off — the native TUN engine carries traffic).
struct Engine {
    runtime: Runtime,
    client_task: JoinHandle<()>,
    config_path: PathBuf,
}

static ENGINE: Mutex<Option<Engine>> = Mutex::new(None);

/// Reason the most recent client task exited with an error, if any. Cleared
/// when a new [`start`] begins and set by the task on a startup/runtime failure
/// (a bad config, a bind error, …), so the UI can tell the user *why* a connect
/// attempt did not come up rather than failing silently.
static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);

fn acquire_engine() -> std::sync::MutexGuard<'static, Option<Engine>> {
    ENGINE.lock().unwrap_or_else(|poisoned| {
        tracing::warn!("ENGINE mutex was poisoned; recovering inner state");
        poisoned.into_inner()
    })
}

fn acquire_last_error() -> std::sync::MutexGuard<'static, Option<String>> {
    LAST_ERROR.lock().unwrap_or_else(|poisoned| {
        tracing::warn!("LAST_ERROR mutex was poisoned; recovering inner state");
        poisoned.into_inner()
    })
}

/// Best-effort one-time logging setup. On Android, `tracing` is routed into
/// logcat (tag `OutlineProxy`) via paranoid-android; elsewhere it goes to the
/// plain fmt subscriber. Failures here are non-fatal.
#[cfg(target_os = "android")]
fn init_logging() {
    use std::sync::Once;
    use tracing_subscriber::prelude::*;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let layer = paranoid_android::layer("OutlineProxy")
            .with_filter(tracing_subscriber::filter::LevelFilter::INFO);
        let _ = tracing_subscriber::registry().with(layer).try_init();
    });
}

#[cfg(not(target_os = "android"))]
fn init_logging() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .try_init();
    });
}

/// Start the client with the native TUN engine bound to `tun_fd`.
///
/// * `config_toml` — full `outline-client` config. MUST contain a `[tun]` section
///   with a placeholder `path` (e.g. `path = "vpn"`) so the loader activates
///   TUN; the fd itself is injected here, not via the TOML.
/// * `work_dir` — an app-private writable directory (e.g. `Context.filesDir`).
/// * `tun_fd` — the TUN fd from `VpnService.establish()`. We `dup` it inside
///   the engine; the Kotlin side keeps owning the `ParcelFileDescriptor`.
#[uniffi::export]
pub fn start(config_toml: String, work_dir: String, tun_fd: i32) -> Result<(), VpnError> {
    init_logging();

    let mut guard = acquire_engine();
    match guard.as_ref() {
        // A live client task is genuinely already running — refuse.
        Some(engine) if !engine.client_task.is_finished() => {
            return Err(VpnError::AlreadyRunning);
        },
        // The previous task already exited (e.g. it failed at startup with a bad
        // config). Reap the dead engine so this fresh start can proceed instead
        // of tripping `AlreadyRunning` forever. `shutdown_background` does not
        // block the caller.
        Some(_) => {
            if let Some(dead) = guard.take() {
                dead.runtime
                    .block_on(outline_client::clear_transport_pools_and_caches());
                dead.runtime.shutdown_background();
            }
            outline_client::clear_active_registry();
        },
        None => {},
    }

    // A fresh attempt starts with a clean slate — any earlier failure reason is
    // stale now.
    *acquire_last_error() = None;

    outline_client::init_rustls_crypto_provider()
        .map_err(|e| VpnError::Runtime { msg: format!("crypto provider: {e:#}") })?;

    let cfg_path = PathBuf::from(&work_dir).join("config.toml");
    if let Err(e) = std::fs::write(&cfg_path, config_toml) {
        return Err(VpnError::Config {
            msg: format!("write {}: {e}", cfg_path.display()),
        });
    }

    let cfg_arg = cfg_path.to_string_lossy().into_owned();
    let client_args = match outline_client::config::Args::try_parse_from([
        "outline-client",
        "--config",
        &cfg_arg,
    ]) {
        Ok(args) => args,
        Err(e) => {
            return Err(VpnError::Config { msg: format!("args: {e}") });
        },
    };

    // Sized for mobile battery efficiency: 2 worker threads comfortably handle the
    // native TUN read/write loop and transport crypto without spinning up 8 threads
    // across all CPU clusters on modern octa-core mobile SoCs.
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            return Err(VpnError::Runtime { msg: format!("tokio runtime: {e}") });
        },
    };

    info!(
        tun_fd,
        %cfg_arg,
        "starting outline-client with native TUN"
    );

    let opts = RunOptions { tun_fd: Some(tun_fd) };
    let client_task = runtime.spawn(async move {
        if let Err(e) = outline_client::run_with_options(client_args, opts).await {
            let msg = format!("{e:#}");
            error!("client exited with error: {msg}");
            // Record the reason so the UI can surface it; the task ending is
            // what flips `is_running` to false.
            *acquire_last_error() = Some(msg);
        }
    });

    *guard = Some(Engine {
        runtime,
        client_task,
        config_path: cfg_path,
    });
    Ok(())
}

/// Stop the client and tear down the runtime. Returns `NotRunning` if nothing
/// is active.
#[uniffi::export]
pub fn stop() -> Result<(), VpnError> {
    let mut guard = acquire_engine();
    match guard.take() {
        Some(engine) => {
            // Aborting the task skips `run_with_config`'s own cleanup, so drop
            // the published registry handle and evict all process-wide H2/H3
            // connection pools and caches before tearing down the runtime —
            // otherwise the next `start()` in this same Android process would
            // inherit zombie connections bound to the dead Tokio runtime.
            outline_client::clear_active_registry();
            engine.client_task.abort();
            engine
                .runtime
                .block_on(outline_client::clear_transport_pools_and_caches());
            engine.runtime.shutdown_timeout(Duration::from_secs(2));
            info!("client stopped");
            Ok(())
        },
        None => Err(VpnError::NotRunning),
    }
}

/// Whether a client instance is currently running. A finished client task —
/// e.g. one that exited at startup on a bad config — reads as *not* running,
/// so the UI shows "disconnected" and the keep-alive watchdog can react, rather
/// than a phantom "connected" backed by a dead task.
#[uniffi::export]
pub fn is_running() -> bool {
    acquire_engine()
        .as_ref()
        .is_some_and(|engine| !engine.client_task.is_finished())
}

/// Re-size the carrier-dial budget for the link now underneath the tunnel.
///
/// The right budget is a property of the network, not of the process: a phone
/// that connects on Wi-Fi and walks into a 2G cell needs the wider bound, and
/// only the platform-facing side can see that happen. `None` restores the
/// engine default — "this link needs nothing special", which matters when
/// walking the other way, since leaving a 60 s bound on a fast link would slow
/// every failover down.
///
/// Takes effect on the next dial; handshakes already in flight keep the
/// deadline they started with. Safe to call when nothing is running — the value
/// is process-wide and the next engine picks it up. Values outside 2..=120 s are
/// clamped.
#[uniffi::export]
pub fn set_dial_timeout_secs(secs: Option<u32>) {
    outline_client::set_dial_timeout(secs.map(|s| Duration::from_secs(u64::from(s))));
}

/// Notify the running core that the OS switched the underlying network (e.g.
/// cellular ⇄ Wi-Fi handover). Evicts pooled H2/H3 connections bound to the old
/// network, clears stale DNS and mode-downgrade state, and drops warm-standby
/// sockets so subsequent dials immediately adapt to the new network.
#[uniffi::export]
pub fn on_network_changed() {
    let handle = {
        let guard = acquire_engine();
        let Some(engine) = guard.as_ref() else {
            return;
        };
        if engine.client_task.is_finished() {
            return;
        }
        engine.runtime.handle().clone()
    };
    handle.block_on(outline_client::notify_network_changed());
    info!("network changed: evicted transport pools and reset downgrade/DNS state");
}

/// The reason the most recent connect attempt failed, or `None` if the last
/// attempt is still running or succeeded. Set when the client task exits with
/// an error and cleared when a new [`start`] begins, so the UI can tell the
/// user why a connect did not come up.
#[uniffi::export]
pub fn last_error() -> Option<String> {
    acquire_last_error().clone()
}

/// The tunnel's currently active carriers, one per transport. `*_family` is the
/// uplink family (`ss` / `vless`) and `*_carrier` the wire's effective mode
/// (`xhttp_h1`, `xhttp_h2`, `xhttp_h3`) — independent axes, since either family
/// can ride either carrier. `None` means that transport has no active wire.
///
/// Byte counters are deliberately absent: the slim Android build compiles out
/// the Prometheus `metrics` feature, so throughput is measured on the Kotlin
/// side from the TUN interface instead.
#[derive(uniffi::Record)]
pub struct TunnelStatus {
    pub tcp_family: Option<String>,
    pub tcp_carrier: Option<String>,
    pub udp_family: Option<String>,
    pub udp_carrier: Option<String>,
    /// `true` when at least one uplink is healthy on TCP or UDP — the tunnel has
    /// a live path. `false` means the engine is up but no link is alive.
    pub has_live_link: bool,
    /// Round-trip of the path each transport is riding, in milliseconds, as the
    /// carrier's own transport measures it — not what a dial cost, which also
    /// contains the handshakes and any budget a failed carrier attempt burned.
    /// A live link says nothing about whether it is usable: on an edge-class
    /// network the tunnel is up while the round-trip runs into seconds, so the
    /// UI needs the number to qualify its own green. `None` where the transport
    /// has no active uplink, nothing has measured it recently, or the carrier
    /// family cannot report a path RTT (`xhttp_h1`, VLESS-UDP).
    pub tcp_latency_ms: Option<u32>,
    pub udp_latency_ms: Option<u32>,
}

/// Read the active carriers, or `None` if the client is not running. Drives the
/// home-screen "traffic" readout. Cheap enough for the UI's ~2s poll.
#[uniffi::export]
pub fn tunnel_status() -> Option<TunnelStatus> {
    let handle = {
        let guard = acquire_engine();
        let engine = guard.as_ref()?;
        if engine.client_task.is_finished() {
            return None;
        }
        engine.runtime.handle().clone()
    };
    // The FFI thread is not a Tokio worker, so `block_on` is legal here.
    // The ENGINE lock is deliberately released before `block_on` to avoid
    // blocking lifecycle operations (such as `stop` or `is_running`).
    let status = handle.block_on(outline_client::active_carriers())?;
    // Saturating: a latency past u32::MAX ms is a broken measurement, and the
    // UI only ever compares it against a "this is slow" threshold anyway.
    let to_millis = |d: Option<std::time::Duration>| {
        d.map(|d| u32::try_from(d.as_millis()).unwrap_or(u32::MAX))
    };
    Some(TunnelStatus {
        tcp_family: status.tcp.as_ref().map(|c| c.family.clone()),
        tcp_carrier: status.tcp.map(|c| c.mode),
        udp_family: status.udp.as_ref().map(|c| c.family.clone()),
        udp_carrier: status.udp.map(|c| c.mode),
        has_live_link: status.has_live_link,
        tcp_latency_ms: to_millis(status.tcp_latency),
        udp_latency_ms: to_millis(status.udp_latency),
    })
}

// Diagnostic events contain only fixed transport labels and stage names.
#[uniffi::export]
pub fn set_diagnostics_enabled(enabled: bool) {
    outline_metrics::diagnostics::DIAGNOSTICS.set_enabled(enabled);
}

#[uniffi::export]
pub fn drain_diagnostics() -> Vec<String> {
    outline_metrics::diagnostics::DIAGNOSTICS
        .drain_timed()
        .into_iter()
        .map(|(carrier, stage, time)| format!("{carrier}\t{stage}\t{time}"))
        .collect()
}

/// Delivers one immutable batch while the tunnel observation generation remains active.
#[uniffi::export]
pub fn send_diagnostics(batch_id: String, events: Vec<String>) -> bool {
    use outline_wire::owf::diagnostics::DiagnosticBatch;

    let Some(generation) = outline_metrics::diagnostics::DIAGNOSTICS.generation() else {
        return false;
    };
    let compact_id = batch_id.replace('-', "");
    if compact_id.len() != 32 || !compact_id.is_ascii() {
        return false;
    }
    let Ok(id) = u128::from_str_radix(&compact_id, 16) else {
        return false;
    };
    let parsed: Option<Vec<_>> = events
        .iter()
        .map(|event| {
            let mut fields = event.split('\t');
            let family = fields.next()?;
            let stage = fields.next()?;
            let timestamp = fields.next()?.parse::<u32>().ok()?;
            if fields.next().is_some() {
                return None;
            }
            Some(((family, stage), timestamp))
        })
        .collect();
    let Some(parsed) = parsed else {
        return false;
    };
    let labels: Vec<_> = parsed.iter().map(|(label, _)| *label).collect();
    let Some(batch) = DiagnosticBatch::from_labels(id.to_be_bytes(), &labels)
        .and_then(|batch| batch.with_timestamps(parsed.iter().map(|(_, time)| *time).collect()))
    else {
        return false;
    };
    let (handle, config_path) = {
        let guard = acquire_engine();
        let Some(engine) = guard.as_ref() else {
            return false;
        };
        if engine.client_task.is_finished() {
            return false;
        }
        (engine.runtime.handle().clone(), engine.config_path.clone())
    };
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    handle.spawn(async move {
        let delivery = async {
            let path = config_path.to_string_lossy().into_owned();
            let Ok(args) =
                outline_client::config::Args::try_parse_from(["outline-client", "--config", &path])
            else {
                return false;
            };
            let Ok(config) = outline_client::config::load_config(&args.config, &args).await else {
                return false;
            };
            for uplink in config.groups.iter().flat_map(|group| &group.uplinks).take(3) {
                if outline_uplink::send_diagnostic_batch(uplink, batch.clone())
                    .await
                    .is_ok()
                {
                    return true;
                }
            }
            false
        };
        let delivery = tokio::time::timeout(Duration::from_secs(40), delivery);
        tokio::pin!(delivery);
        let result = loop {
            tokio::select! {
                result = &mut delivery => break result.unwrap_or(false),
                _ = tokio::time::sleep(Duration::from_millis(100)) => {
                    if outline_metrics::diagnostics::DIAGNOSTICS.generation() != Some(generation) {
                        break false;
                    }
                }
            }
        };
        let _ = tx.send(result);
    });
    rx.recv_timeout(Duration::from_secs(45)).unwrap_or(false)
}
