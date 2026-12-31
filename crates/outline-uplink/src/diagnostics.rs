use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow};
use outline_transport::{
    DnsCache, TargetAddr,
    owf::{DialSource, OwfDialOptions, connect_owf_tcp, global_cookie_cache},
};
use outline_wire::owf::{OwfAuthKey, diagnostics::DiagnosticBatch};

use crate::{UplinkConfig, dial::dial_in_uplink_scope};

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

    fn take(
        &mut self,
    ) -> (outline_transport::owf::OwfTcpWriter, outline_transport::owf::OwfTcpReader) {
        (self.writer.take().unwrap(), self.reader.take().unwrap())
    }
}

impl Drop for CancelOwfOnDrop {
    fn drop(&mut self) {
        let Some(mut writer) = self.writer.take() else { return };
        let _reader = self.reader.take();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = writer.cancel_local_close().await;
            });
        }
    }
}

/// Sends a bounded batch through a dedicated authenticated OWF carrier.
async fn send_owf_diagnostic_batch(
    uplink: &UplinkConfig,
    batch: DiagnosticBatch,
    budget: Duration,
) -> Result<()> {
    let url = uplink.owf_url.as_ref().ok_or_else(|| anyhow!("OWF URL is missing"))?;
    let secret = uplink
        .owf_secret
        .as_ref()
        .ok_or_else(|| anyhow!("OWF secret is missing"))?;
    let auth_key = OwfAuthKey::derive(secret);
    let cache = DnsCache::default();
    let exchange = async {
        let connection = dial_in_uplink_scope(
            uplink,
            Box::pin(connect_owf_tcp(OwfDialOptions {
                cache: &cache,
                url,
                mode: uplink.owf_mode,
                source: DialSource::Traffic,
                network: uplink.dial_network(),
                target: TargetAddr::Domain("diagnostics.invalid".into(), 443),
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
        .await?;
        let mut guard = CancelOwfOnDrop::new(connection.writer, connection.reader);
        let result = guard
            .writer
            .as_mut()
            .unwrap()
            .send_diagnostics(guard.reader.as_mut().unwrap(), batch)
            .await;
        let (mut writer, reader) = guard.take();
        if result.is_ok() {
            reader.mark_clean_fin_if_unset();
            let _ = writer.finish().await;
        } else {
            let _ = writer.cancel_local_close().await;
        }
        result
    };
    tokio::time::timeout(budget.min(Duration::from_secs(12)), exchange)
        .await
        .context("diagnostic delivery timed out")?
}

/// Prefer OWF, then try configured authenticated SS/VLESS TCP wires. A failure
/// never removes the queued batch; the caller retries after connectivity returns.
pub async fn send_diagnostic_batch(uplink: &UplinkConfig, batch: DiagnosticBatch) -> Result<()> {
    use crate::{Plane, UplinkTransport, WireSpec};
    let total_budget = Duration::from_secs(32);
    let deadline = Instant::now() + total_budget;
    let delivery = async {
        let mut last_error = anyhow!("no diagnostic carrier available");
        if uplink.owf_url.is_some() && uplink.owf_secret.is_some() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(anyhow!("diagnostic delivery timed out"));
            }
            match send_owf_diagnostic_batch(uplink, batch.clone(), remaining).await {
                Ok(()) => return Ok(()),
                Err(error) => last_error = error,
            }
        }
        let max_wire = uplink.fallbacks.len().min(usize::from(u8::MAX));
        for wire in 0..=max_wire {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(anyhow!("diagnostic delivery timed out").context(last_error));
            }
            let Some(spec) = WireSpec::of(uplink, wire as u8) else { break };
            if spec.transport == UplinkTransport::Owf || spec.dial_url(Plane::Tcp).is_none() {
                continue;
            }
            let attempt_budget = remaining.min(Duration::from_secs(8));
            match tokio::time::timeout(
                attempt_budget,
                send_legacy_diagnostic_batch(uplink, spec, batch.clone()),
            )
            .await
            {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(error)) => last_error = error,
                Err(error) => last_error = error.into(),
            }
        }
        Err(last_error)
    };
    tokio::time::timeout(total_budget, delivery)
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
