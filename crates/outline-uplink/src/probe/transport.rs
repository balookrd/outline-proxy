//! Shared TCP transport setup for probes that need a real Shadowsocks stream
//! (HTTP probe, TCP-tunnel probe).
//!
//! Both probe kinds dial the uplink the same way — through the configured
//! carrier — wrap the resulting byte stream in Shadowsocks AEAD
//! reader/writer halves, and return them to the caller for the probe-specific
//! request/response exchange.  Keeping this in one place lets the two
//! probe modules focus on their protocol instead of repeating ~60 lines of
//! transport plumbing each.

use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use futures_util::StreamExt;
use tokio::sync::Semaphore;
use tracing::debug;

use outline_transport::{
    DnsCache, TcpReader, TcpShadowsocksReader, TcpShadowsocksWriter, TcpWriter,
    TransportDialOptions, TransportOperation, UpstreamTransportGuard, connect_transport,
    owf::{OwfDialOptions, connect_owf_tcp, global_cookie_cache},
};
use outline_wire::owf::OwfAuthKey;

use crate::config::{SsPathKind, TargetAddr, TransportMode, UplinkConfig, UplinkTransport};

/// Connects a probe's Shadowsocks TCP stream through the carrier and
/// returns the framed writer/reader halves plus a downgrade marker.  `source`
/// is the connect-source tag that propagates into transport metrics and trace
/// spans; `probe_label` is used only to build human-readable error contexts.
///
/// The third tuple element is `Some(requested_mode)` iff the underlying
/// `connect_transport` returned a stream at a lower mode than
/// asked for (host-level `ws_mode_cache` clamp or inline H3→H2/H1 fallback).
/// The probe orchestrator surfaces this through `ProbeOutcome` so the
/// uplink-manager can mirror the downgrade into its per-uplink window even
/// though the probe itself succeeded.
pub(super) async fn connect_probe_tcp(
    cache: &DnsCache,
    uplink: &UplinkConfig,
    target: &TargetAddr,
    source: &'static str,
    probe_label: &str,
    effective_tcp_mode: TransportMode,
    dial_limit: Arc<Semaphore>,
) -> Result<(TcpWriter, TcpReader, Option<TransportMode>)> {
    // Scope the per-uplink padding override over the whole probe dial + build:
    // the probe transport reads `effective_carrier_padding` when it splits and
    // builds the reader/writer (after `dial_in_uplink_scope` hands back the
    // stream), so the build must run inside the override too — otherwise a
    // probe to a padded per-uplink path would dial plain, get rejected, and
    // flap the uplink unhealthy.
    crate::dial::with_uplink_padding_scope(
        uplink,
        connect_probe_tcp_inner(
            cache,
            uplink,
            target,
            source,
            probe_label,
            effective_tcp_mode,
            dial_limit,
        ),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn connect_probe_tcp_inner(
    cache: &DnsCache,
    uplink: &UplinkConfig,
    target: &TargetAddr,
    source: &'static str,
    probe_label: &str,
    effective_tcp_mode: TransportMode,
    dial_limit: Arc<Semaphore>,
) -> Result<(TcpWriter, TcpReader, Option<TransportMode>)> {
    let lifetime = UpstreamTransportGuard::new(source, "tcp");
    let _permit = dial_limit.acquire_owned().await.expect("probe dial semaphore closed");

    match uplink.transport {
        UplinkTransport::Ss => {
            let master_key = uplink.cipher.derive_master_key(&uplink.password)?;
            let carrier_stream = crate::dial::dial_in_uplink_scope(
                uplink,
                connect_transport(
                    TransportDialOptions::new(
                        cache,
                        uplink.tcp_dial_url().ok_or_else(|| {
                            anyhow!("uplink {} missing tcp dial URL", uplink.name)
                        })?,
                        effective_tcp_mode,
                        source,
                    )
                    .with_network(uplink.dial_network())
                    .with_combined_ss_kind(uplink.combined_ss_kind(SsPathKind::Tcp)),
                ),
            )
            .await
            .with_context(|| TransportOperation::Connect {
                target: format!("{probe_label} carrier for uplink {}", uplink.name),
            })?;
            let downgraded_from = carrier_stream.downgraded_from();
            // Capture the authoritative H3 flag before `split()` consumes the
            // stream; the read-idle watchdog gates on `diag.is_h3`.
            let is_h3 = carrier_stream.is_h3();
            let is_h2 = carrier_stream.is_h2();
            let shape = carrier_stream.shapes_client_start();
            let h2_uplink = carrier_stream.caps_h2_uplink();
            let (carrier_sink, carrier_stream) = carrier_stream.split();
            // No SS2022 header hold here: the probe sends only the target and
            // times the reply, so a 50 ms hold would skew SS uplinks' measured
            // latency against VLESS ones.
            let (writer, ctrl_tx) = TcpShadowsocksWriter::connect(
                carrier_sink,
                uplink.cipher,
                &master_key,
                Arc::clone(&lifetime),
                shape,
                false,
            )
            .await?;
            let writer = writer.with_h2_uplink_cap(h2_uplink);
            let request_salt = writer.request_salt();
            let diag = outline_transport::CarrierReadDiag {
                // `conn_id` used to come from `TransportStream::shared_connection_info()`,
                // removed with the WS carrier. The XHTTP stream no longer exposes a
                // shared connection id, so EOF logs lose the per-connection correlation;
                // `is_h3` below keeps the read-idle watchdog gate intact.
                conn_id: None,
                mode: if is_h3 {
                    "h3"
                } else if is_h2 {
                    "h2"
                } else {
                    "h1"
                },
                is_h3,
                uplink: uplink.name.clone(),
                target: target.to_string(),
            };
            let reader = TcpShadowsocksReader::new(
                carrier_stream,
                uplink.cipher,
                &master_key,
                lifetime,
                ctrl_tx,
            )
            .with_request_salt(request_salt)
            .with_diag(diag);
            Ok((
                TcpWriter::Carrier(writer),
                TcpReader::Carrier(Box::new(reader)),
                downgraded_from,
            ))
        },
        UplinkTransport::Vless => {
            let carrier_stream = crate::dial::dial_in_uplink_scope(
                uplink,
                connect_transport(
                    TransportDialOptions::new(
                        cache,
                        uplink.tcp_dial_url().ok_or_else(|| {
                            anyhow!("uplink {} missing vless dial URL", uplink.name)
                        })?,
                        effective_tcp_mode,
                        source,
                    )
                    .with_network(uplink.dial_network()),
                ),
            )
            .await
            .with_context(|| TransportOperation::Connect {
                target: format!("{probe_label} vless transport for uplink {}", uplink.name),
            })?;
            let downgraded_from = carrier_stream.downgraded_from();
            let is_h3 = carrier_stream.is_h3();
            let is_h2 = carrier_stream.is_h2();
            let uuid = uplink
                .vless_id
                .as_ref()
                .ok_or_else(|| anyhow!("uplink {} missing vless_id", uplink.name))?;
            let diag = outline_transport::CarrierReadDiag {
                // No shared connection id on the XHTTP stream (see the SS branch);
                // `is_h3` below keeps the read-idle watchdog gate intact.
                conn_id: None,
                mode: if is_h3 {
                    "h3"
                } else if is_h2 {
                    "h2"
                } else {
                    "h1"
                },
                is_h3,
                uplink: uplink.name.clone(),
                target: target.to_string(),
            };
            let (writer, reader) = outline_transport::vless::vless_tcp_pair_from_ws(
                carrier_stream,
                uuid,
                target,
                lifetime,
                diag,
                None,
            )?;
            Ok((TcpWriter::Vless(writer), TcpReader::Vless(reader), downgraded_from))
        },
        UplinkTransport::Owf => {
            let owf_url = uplink
                .owf_url
                .as_ref()
                .ok_or_else(|| anyhow!("uplink {} missing owf_url", uplink.name))?;
            let secret = uplink
                .owf_secret
                .as_ref()
                .ok_or_else(|| anyhow!("uplink {} missing owf_secret", uplink.name))?;
            let auth_key = OwfAuthKey::derive(secret);
            let connected = crate::dial::dial_in_uplink_scope(
                uplink,
                Box::pin(connect_owf_tcp(OwfDialOptions {
                    cache,
                    url: owf_url,
                    mode: effective_tcp_mode,
                    source: outline_transport::owf::DialSource::Probe,
                    network: uplink.dial_network(),
                    target: target.clone(),
                    auth_key: &auth_key,
                    cookie_name: &uplink.owf_cookie_name,
                    cookie_cache: Some(global_cookie_cache()),
                    resume_capable: false,
                    home_affinity: None,
                    device_id: None,
                    resume: None,
                    on_session_id: None,
                })),
            )
            .await
            .with_context(|| TransportOperation::Connect {
                target: format!("{probe_label} owf transport for uplink {}", uplink.name),
            })?;
            let writer = connected.writer.with_lifetime(Arc::clone(&lifetime));
            let reader = connected.reader.with_lifetime(lifetime);
            Ok((TcpWriter::Owf(writer), TcpReader::Owf(reader), connected.downgraded_from))
        },
    }
}

async fn drain_owf_probe_reader(reader: &mut TcpReader) {
    const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(250);
    const MAX_DRAIN_BYTES: usize = 64 * 1024;
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, async {
        let mut drained = 0usize;
        while drained < MAX_DRAIN_BYTES {
            match reader.read_chunk().await {
                Ok(chunk) if chunk.is_empty() => break,
                Ok(chunk) => drained = drained.saturating_add(chunk.len()),
                Err(_) => break,
            }
        }
    })
    .await;
}

/// Best-effort teardown for a TCP probe transport. Close failures are logged
/// at debug level rather than surfaced to the caller — by the time we get here
/// the probe result has already been decided and the interesting error is
/// whatever led us to tear down in the first place.
///
/// For OWF transports, draining the reader briefly after `writer.close()` lets
/// the server's reciprocal `OwfFrame::Fin` arrive before `RecvStream` is
/// dropped, preventing QUIC `STOP_SENDING` and false `carrier_broken` counts.
pub(super) async fn close_probe_tcp_transport(
    uplink_name: &str,
    probe: &'static str,
    writer: &mut TcpWriter,
    reader: &mut TcpReader,
) {
    if let Err(error) = writer.close().await {
        debug!(
            uplink = %uplink_name,
            transport = "tcp",
            probe,
            error = %format!("{error:#}"),
            "probe transport close returned error during teardown"
        );
    }
    // Even when writer.close() failed (typically because the carrier is
    // already gone), poll the OWF reader so its terminal cause reflects the
    // transport failure instead of being dropped as `cause="dropped"`.
    if matches!(reader, TcpReader::Owf(_)) {
        drain_owf_probe_reader(reader).await;
        // We sent FIN; if no reciprocal server FIN arrived inside the drain
        // window, the close is still a clean caller-initiated FIN, not an
        // unexplained reader drop. Existing causes (carrier_broken, reset,
        // clean_fin) are preserved by `try_set`.
        reader.mark_clean_fin_if_unset();
    }
}

/// Cancels a TCP probe transport on timeout/error/cancellation. For OWF this
/// sends `Reset(Abort)` (`client_cancel` / server `client_reset`) before the
/// reader is drained and dropped; other transports get the normal close path.
pub(crate) async fn cancel_probe_tcp_transport(
    uplink_name: &str,
    probe: &'static str,
    writer: &mut TcpWriter,
    reader: &mut TcpReader,
) {
    if let Err(error) = writer.cancel_local_close().await {
        debug!(
            uplink = %uplink_name,
            transport = "tcp",
            probe,
            error = %format!("{error:#}"),
            "probe transport cancel returned error during teardown"
        );
    }
    if matches!(reader, TcpReader::Owf(_)) {
        drain_owf_probe_reader(reader).await;
    }
}

/// Cancellation-safe owner of a probe's TCP `(writer, reader)` pair.
///
/// Probe stages run under `run_stage`'s timeout. Dropping the stage future
/// drops its locals without reaching the explicit teardown line; for OWF that
/// left the reader with no terminal cause (`dropped`) and closed the carrier
/// without `Reset`/`FIN` (server `carrier_broken`). This guard owns the pair
/// between dial and explicit close/cancel and spawns the cancellation teardown
/// on an unexpected drop.
pub(super) struct ProbeTcpTransport {
    writer: Option<TcpWriter>,
    reader: Option<TcpReader>,
    uplink_name: String,
    probe: &'static str,
}

impl ProbeTcpTransport {
    pub(super) fn new(
        uplink_name: &str,
        probe: &'static str,
        writer: TcpWriter,
        reader: TcpReader,
    ) -> Self {
        Self {
            writer: Some(writer),
            reader: Some(reader),
            uplink_name: uplink_name.to_owned(),
            probe,
        }
    }

    pub(super) fn parts_mut(&mut self) -> (&mut TcpWriter, &mut TcpReader) {
        (
            self.writer.as_mut().expect("probe writer taken"),
            self.reader.as_mut().expect("probe reader taken"),
        )
    }

    pub(super) fn into_parts(mut self) -> (TcpWriter, TcpReader) {
        (
            self.writer.take().expect("probe writer taken"),
            self.reader.take().expect("probe reader taken"),
        )
    }

    pub(super) async fn close(mut self) {
        if let (Some(mut writer), Some(mut reader)) = (self.writer.take(), self.reader.take()) {
            close_probe_tcp_transport(&self.uplink_name, self.probe, &mut writer, &mut reader)
                .await;
        }
    }

    pub(super) async fn cancel(mut self) {
        if let (Some(mut writer), Some(mut reader)) = (self.writer.take(), self.reader.take()) {
            cancel_probe_tcp_transport(&self.uplink_name, self.probe, &mut writer, &mut reader)
                .await;
        }
    }
}

impl Drop for ProbeTcpTransport {
    fn drop(&mut self) {
        let (Some(mut writer), Some(mut reader)) = (self.writer.take(), self.reader.take()) else {
            return;
        };
        let uplink_name = self.uplink_name.clone();
        let probe = self.probe;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                cancel_probe_tcp_transport(&uplink_name, probe, &mut writer, &mut reader).await;
            });
        }
    }
}
