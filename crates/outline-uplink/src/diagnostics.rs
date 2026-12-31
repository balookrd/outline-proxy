use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use outline_transport::{
    DnsCache, TargetAddr,
    owf::{DialSource, OwfDialOptions, connect_owf_tcp, global_cookie_cache},
};
use outline_wire::owf::{OwfAuthKey, diagnostics::DiagnosticBatch};
use tokio::time::{Instant, timeout, timeout_at};

use crate::{UplinkConfig, WireSpec, dial::dial_in_wire_scope};

struct CancelOwfOnDrop {
    writer: Option<outline_transport::owf::OwfTcpWriter>,
    reader: Option<outline_transport::owf::OwfTcpReader>,
}

impl CancelOwfOnDrop {
    fn new(
        writer: outline_transport::owf::OwfTcpWriter,
        reader: outline_transport::owf::OwfTcpReader,
    ) -> Self {
        Self {
            writer: Some(writer),
            reader: Some(reader),
        }
    }

    fn disarm(&mut self) {
        self.writer.take();
        self.reader.take();
    }
}

impl Drop for CancelOwfOnDrop {
    fn drop(&mut self) {
        let Some(mut writer) = self.writer.take() else { return };
        let _reader = self.reader.take();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ =
                    tokio::time::timeout(Duration::from_secs(2), writer.cancel_local_close()).await;
            });
        }
    }
}

/// Sends a bounded batch through one authenticated OWF wire (`spec`).
async fn send_owf_diagnostic_batch(
    uplink: &UplinkConfig,
    spec: WireSpec<'_>,
    batch: DiagnosticBatch,
) -> Result<()> {
    let url = spec
        .owf_url
        .ok_or_else(|| anyhow!("OWF URL is missing on wire {}", spec.wire))?;
    let secret = spec
        .owf_secret
        .ok_or_else(|| anyhow!("OWF secret is missing on wire {}", spec.wire))?;
    let auth_key = OwfAuthKey::derive(secret);
    let cache = DnsCache::default();
    dial_in_wire_scope(uplink, spec.fingerprint_profile, async {
        let connection = connect_owf_tcp(OwfDialOptions {
            cache: &cache,
            url,
            mode: spec.owf_mode,
            source: DialSource::Traffic,
            network: spec.dial_network(),
            target: TargetAddr::Domain("diagnostics.invalid".into(), 443),
            auth_key: &auth_key,
            cookie_name: spec.owf_cookie_name,
            cookie_cache: Some(global_cookie_cache()),
            resume_capable: false,
            home_affinity: None,
            device_id: None,
            resume: None,
            on_session_id: None,
        })
        .await?;
        let mut guard = CancelOwfOnDrop::new(connection.writer, connection.reader);
        let result = guard
            .writer
            .as_mut()
            .unwrap()
            .send_diagnostics(guard.reader.as_mut().unwrap(), batch)
            .await;
        match result {
            Ok(()) => {
                guard.reader.as_mut().unwrap().mark_clean_fin_if_unset();
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    guard.writer.as_mut().unwrap().finish(),
                )
                .await;
                guard.disarm();
                Ok(())
            },
            Err(error) => {
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    guard.writer.as_mut().unwrap().cancel_local_close(),
                )
                .await;
                guard.disarm();
                Err(error)
            },
        }
    })
    .await
}

/// Try every configured wire in order (primary then fallbacks), preferring
/// whatever order the uplink declares. Both OWF and legacy SS/VLESS wires are
/// attempted within one shared deadline; a failure never removes the queued
/// batch. The caller retries after connectivity returns.
pub async fn send_diagnostic_batch(uplink: &UplinkConfig, batch: DiagnosticBatch) -> Result<()> {
    send_diagnostic_batch_with_budget(uplink, batch, Duration::from_secs(32)).await
}

pub(crate) async fn send_diagnostic_batch_with_budget(
    uplink: &UplinkConfig,
    batch: DiagnosticBatch,
    total_budget: Duration,
) -> Result<()> {
    use crate::{Plane, UplinkTransport};
    let deadline = Instant::now() + total_budget;
    let max_wire = uplink.fallbacks.len().min(usize::from(u8::MAX)) as u8;
    let wires: Vec<_> = (0..=max_wire)
        .filter_map(|wire| WireSpec::of(uplink, wire))
        .filter(|spec| {
            spec.transport == UplinkTransport::Owf || spec.dial_url(Plane::Tcp).is_some()
        })
        .collect();
    let wire_count = wires.len();
    let delivery = async {
        let mut last_error = anyhow!("no diagnostic carrier available");
        for (index, spec) in wires.into_iter().enumerate() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(last_error.context("diagnostic delivery timed out"));
            }
            let owf = spec.transport == UplinkTransport::Owf;
            let wire_cap = Duration::from_secs(if owf { 12 } else { 8 });
            // Share the remaining time so sequential stalls cannot exhaust it
            // before a later wire gets to dial.
            let attempt_budget = (remaining / (wire_count - index) as u32).min(wire_cap);
            let attempt = async {
                if owf {
                    send_owf_diagnostic_batch(uplink, spec, batch.clone()).await
                } else {
                    send_legacy_diagnostic_batch(uplink, spec, batch.clone()).await
                }
            };
            match timeout(attempt_budget, attempt)
                .await
                .context("diagnostic delivery timed out")
            {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(error)) | Err(error) => last_error = error,
            }
        }
        Err(last_error)
    };
    timeout_at(deadline, delivery)
        .await
        .context("diagnostic delivery timed out")?
}

async fn send_legacy_diagnostic_batch(
    uplink: &UplinkConfig,
    spec: crate::WireSpec<'_>,
    batch: DiagnosticBatch,
) -> Result<()> {
    use crate::{Plane, UplinkTransport, dial::dial_in_wire_scope};
    use bytes::BytesMut;
    use futures_util::StreamExt;
    use outline_transport::{
        CarrierReadDiag, TcpReader, TcpShadowsocksReader, TcpShadowsocksWriter, TcpWriter,
        TransportDialOptions, UpstreamTransportGuard, connect_transport,
    };
    use outline_wire::owf::{OwfFrame, OwfOpenMode, try_encode_frame_into};
    use outline_wire::xhttp::SsPathKind;

    let cache = DnsCache::default();
    let url = spec.dial_url(Plane::Tcp).context("missing TCP carrier")?;
    let target = TargetAddr::Domain("diagnostics.invalid".into(), 443);
    dial_in_wire_scope(uplink, spec.fingerprint_profile, async {
        let ws = connect_transport(
            TransportDialOptions::new(&cache, url, spec.dial_mode(Plane::Tcp), "diagnostics")
                .with_network(spec.dial_network())
                .with_combined_ss_kind(spec.combined_ss_kind(SsPathKind::Tcp)),
        )
        .await?;
        let lifetime = UpstreamTransportGuard::new("diagnostics", "tcp");
        let (mut writer, mut reader) = if spec.transport == UplinkTransport::Vless {
            let id = spec.vless_id.as_ref().context("missing VLESS identity")?;
            let (writer, reader) = outline_transport::vless::vless_tcp_pair_from_ws(
                ws,
                id,
                &target,
                lifetime,
                CarrierReadDiag::default(),
                None,
            )?;
            (TcpWriter::Vless(writer), TcpReader::Vless(reader))
        } else {
            let shape = ws.shapes_client_start();
            let hold = ws.holds_client_header();
            let cap = ws.caps_h2_uplink();
            let (sink, stream) = ws.split();
            let key = spec.cipher.derive_master_key(spec.password)?;
            let (writer, ctrl) = TcpShadowsocksWriter::connect(
                sink,
                spec.cipher,
                &key,
                std::sync::Arc::clone(&lifetime),
                shape,
                hold,
            )
            .await?;
            let reader = TcpShadowsocksReader::new(stream, spec.cipher, &key, lifetime, ctrl);
            let writer = TcpWriter::Carrier(writer.with_h2_uplink_cap(cap));
            let reader =
                TcpReader::Carrier(Box::new(reader)).with_request_salt(writer.request_salt());
            (writer, reader)
        };
        if spec.transport == UplinkTransport::Ss {
            writer.send_chunk(&target.to_wire_bytes()?).await?;
        }
        let mut frame = BytesMut::new();
        try_encode_frame_into(&OwfFrame::Open(OwfOpenMode::Diagnostics(batch)), &mut frame)?;
        let len = u16::try_from(frame.len()).context("diagnostic frame too large")?;
        let mut message = Vec::with_capacity(frame.len() + 2);
        message.extend_from_slice(&len.to_be_bytes());
        message.extend_from_slice(&frame);
        writer.send_chunk(&message).await?;
        anyhow::ensure!(reader.read_chunk().await?.as_ref() == [1], "diagnostics rejected");
        Ok(())
    })
    .await
}
