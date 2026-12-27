//! TCP-tunnel data-path probe.  Dials a target host:port through the
//! Shadowsocks tunnel and succeeds as long as the remote sends *any* byte (or
//! closes cleanly).  Useful when the target speaks a server-first protocol
//! (SMTP, SSH, TLS) where the probe does not need to craft a request.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use tokio::sync::Semaphore;
use tracing::debug;

use outline_transport::{DnsCache, TcpReader, TcpWriter};

use crate::config::{TargetAddr, TcpProbeConfig, TransportMode, UplinkConfig, UplinkTransport};

use super::metrics::BytesRecorder;
use super::transport::{ProbeTcpTransport, connect_probe_tcp};

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_tcp_tunnel_probe(
    cache: &DnsCache,
    group: &str,
    uplink: &UplinkConfig,
    probe: &TcpProbeConfig,
    dial_limit: Arc<Semaphore>,
    effective_tcp_mode: TransportMode,
    owf_carrier_confirmed: Option<Arc<AtomicBool>>,
    owf_downgraded: Option<Arc<std::sync::Mutex<Option<TransportMode>>>>,
) -> Result<(bool, Option<TransportMode>)> {
    let target = if let Ok(ip) = probe.host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => TargetAddr::IpV4(v4, probe.port),
            IpAddr::V6(v6) => TargetAddr::IpV6(v6, probe.port),
        }
    } else {
        TargetAddr::Domain(probe.host.clone(), probe.port)
    };

    // VLESS and OWF encode the target in their request header/frame — sending
    // the SOCKS5 wire form as the first application chunk would leak as garbage
    // into the upstream stream. SS-AEAD requires it.
    let needs_socks5_target = uplink.transport == UplinkTransport::Ss;
    let target_wire = target.to_wire_bytes()?;
    let (writer, reader, downgraded_from) = connect_probe_tcp(
        cache,
        uplink,
        &target,
        "probe_tcp_tunnel",
        "TCP-tunnel probe",
        effective_tcp_mode,
        dial_limit,
    )
    .await?;
    let mut transport = ProbeTcpTransport::new(&uplink.name, "tcp", writer, reader);
    if let Some(flag) = owf_carrier_confirmed.as_ref() {
        flag.store(true, Ordering::Release);
    }
    if let Some(slot) = owf_downgraded.as_ref()
        && let Some(mode) = downgraded_from
    {
        *slot.lock().unwrap() = Some(mode);
    }

    let bytes = BytesRecorder {
        group,
        uplink: &uplink.name,
        transport: "tcp",
        probe: "tcp",
    };
    let (writer, reader) = transport.parts_mut();
    let result = exchange_tcp_tunnel_probe(
        writer,
        reader,
        &uplink.name,
        &probe.host,
        probe.port,
        &target_wire,
        needs_socks5_target,
        &bytes,
    )
    .await;

    transport.close().await;
    result.map(|ok| (ok, downgraded_from))
}

/// I/O half of the TCP-tunnel probe: drives the connected (writer, reader)
/// pair through the SOCKS5 prefix (or VLESS header flush) and the
/// any-byte-or-clean-close acceptance check. Split out from
/// [`run_tcp_tunnel_probe`] so unit tests can drive it over an in-memory
/// transport.
#[allow(clippy::too_many_arguments)]
async fn exchange_tcp_tunnel_probe(
    writer: &mut TcpWriter,
    reader: &mut TcpReader,
    uplink_name: &str,
    target_host: &str,
    target_port: u16,
    target_wire: &[u8],
    needs_socks5_target: bool,
    bytes: &BytesRecorder<'_>,
) -> Result<bool> {
    if needs_socks5_target {
        writer
            .send_chunk(target_wire)
            .await
            .context("failed to send TCP tunnel probe target address")?;
        bytes.outgoing(target_wire.len());
    } else {
        // VLESS: flush the request header (which carries the target) by
        // sending an empty chunk; without this, server-first protocols
        // would have nothing to trigger the upstream dial and the probe
        // would hang waiting for a reply that never comes.
        writer
            .send_chunk(&[])
            .await
            .context("failed to flush VLESS request header for TCP tunnel probe")?;
    }

    match reader.read_chunk().await {
        Ok(chunk) => {
            bytes.incoming(chunk.len());
            debug!(
                uplink = %uplink_name,
                target = %format!("{target_host}:{target_port}"),
                bytes = chunk.len(),
                "TCP tunnel probe received data from target"
            );
        },
        Err(ref e) if reader.closed_cleanly() => {
            debug!(
                uplink = %uplink_name,
                target = %format!("{target_host}:{target_port}"),
                error = %format!("{e:#}"),
                "TCP tunnel probe: remote closed cleanly"
            );
        },
        Err(e) => {
            return Err(e)
                .context(format!("TCP tunnel probe to {target_host}:{target_port} failed"));
        },
    }

    Ok(true)
}

#[cfg(test)]
#[path = "tests/tcp_tunnel.rs"]
mod tests;
