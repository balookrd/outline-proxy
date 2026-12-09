//! Client-side OWF multi-target UDP transport over HTTP/3 `DATAGRAM` (RFC 9297) and
//! stream `0x06 UDP` frames (H3 fallback / H2 `stream-one` / H1 `packet-up`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, bail};
use bytes::Bytes;
use outline_wire::owf::OwfAuthKey;
#[cfg(feature = "h3")]
use outline_wire::owf::{decode_owf_h3_datagram_body, encode_owf_h3_datagram};
use parking_lot::Mutex as SyncMutex;
use socks5_proto::TargetAddr;
use tokio::sync::{Mutex, mpsc};
use url::Url;

use crate::config::TransportMode;
use crate::dial_plan::DialNetworkOptions;
use crate::guards::AbortOnDrop;
use crate::resumption::SessionId;
use crate::vless::{VlessUdpCarrierNotifier, VlessUdpDowngradeNotifier};
use crate::{DnsCache, UplinkConnectionBinding, UpstreamTransportGuard, WsClosed};

use super::cookie_cache::OwfCookieCache;
#[cfg(feature = "h3")]
use super::tcp::OwfH3ClientDatagram;
use super::tcp::{DialSource, OwfDialOptions, OwfTcpReader, OwfTcpWriter, connect_owf_udp_stream};

const OWF_UDP_DOWNLINK_CAPACITY: usize = 256;
#[cfg(feature = "h3")]
const OWF_CLIENT_DGRAM_PAD_MAX: usize = 64;

fn socks5_udp_pack(target: &TargetAddr, payload: &[u8]) -> Result<Bytes> {
    let mut out = target
        .to_wire_bytes()
        .context("failed to encode OWF UDP target address")?;
    out.extend_from_slice(payload);
    Ok(Bytes::from(out))
}

struct ActiveOwfUdp {
    writer: OwfTcpWriter,
    default_target: TargetAddr,
    #[cfg(feature = "h3")]
    h3_dgram: Option<(quinn::Connection, u64)>,
    _reader_task: AbortOnDrop,
}

/// Client-side OWF multi-target UDP transport (`UdpSessionTransport::Owf`).
///
/// Opens one OWF UDP session lazily on the first [`Self::send_packet`] call using the
/// packet's destination as `default_target`. On HTTP/3 when both sides negotiate
/// `DGRAM_CAPABLE` + `DGRAM_OK`, datagrams ride RFC 9297 H3 `DATAGRAM` frames and fall
/// back to stream `0x06 UDP` frames whenever a packet exceeds `max_datagram_size` or
/// uses a non-default `Domain` destination; on H2/H1 all packets use stream `0x06 UDP`.
pub struct OwfUdpTransport {
    dns_cache: Arc<DnsCache>,
    url: Url,
    mode: TransportMode,
    network: DialNetworkOptions,
    auth_key: OwfAuthKey,
    cookie_name: String,
    cookie_cache: Option<OwfCookieCache>,
    source: DialSource,
    resume_capable: bool,
    home_affinity_fn: Option<Arc<dyn Fn() -> Option<SessionId> + Send + Sync>>,
    on_session_id_fn: Option<Arc<dyn Fn(Option<SessionId>, Option<SessionId>) + Send + Sync>>,
    on_downgrade: Option<VlessUdpDowngradeNotifier>,
    on_carrier: Option<VlessUdpCarrierNotifier>,
    uplink_binding: Option<UplinkConnectionBinding>,

    session: Mutex<Option<ActiveOwfUdp>>,
    down_tx: SyncMutex<Option<mpsc::Sender<Result<Bytes>>>>,
    down_rx: Mutex<mpsc::Receiver<Result<Bytes>>>,
    closed: AtomicBool,
}

impl OwfUdpTransport {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        dns_cache: Arc<DnsCache>,
        url: Url,
        mode: TransportMode,
        network: DialNetworkOptions,
        auth_key: OwfAuthKey,
        cookie_name: String,
        cookie_cache: Option<OwfCookieCache>,
        source: DialSource,
    ) -> Self {
        let (tx, rx) = mpsc::channel(OWF_UDP_DOWNLINK_CAPACITY);
        Self {
            dns_cache,
            url,
            mode,
            network,
            auth_key,
            cookie_name,
            cookie_cache,
            source,
            resume_capable: false,
            home_affinity_fn: None,
            on_session_id_fn: None,
            on_downgrade: None,
            on_carrier: None,
            uplink_binding: None,
            session: Mutex::new(None),
            down_tx: SyncMutex::new(Some(tx)),
            down_rx: Mutex::new(rx),
            closed: AtomicBool::new(false),
        }
    }

    pub fn with_resume_capable(mut self, resume_capable: bool) -> Self {
        self.resume_capable = resume_capable;
        self
    }

    pub fn with_home_affinity_fn(
        mut self,
        f: Option<Arc<dyn Fn() -> Option<SessionId> + Send + Sync>>,
    ) -> Self {
        self.home_affinity_fn = f;
        self
    }

    pub fn with_on_session_id_fn(
        mut self,
        f: Option<Arc<dyn Fn(Option<SessionId>, Option<SessionId>) + Send + Sync>>,
    ) -> Self {
        self.on_session_id_fn = f;
        self
    }

    pub fn with_on_downgrade(mut self, hook: Option<VlessUdpDowngradeNotifier>) -> Self {
        self.on_downgrade = hook;
        self
    }

    pub fn with_on_carrier(mut self, hook: Option<VlessUdpCarrierNotifier>) -> Self {
        self.on_carrier = hook;
        self
    }

    pub fn with_uplink_binding(mut self, binding: UplinkConnectionBinding) -> Self {
        self.uplink_binding = Some(binding);
        self
    }

    async fn open_and_send_first(
        &self,
        default_target: TargetAddr,
        first_payload: &[u8],
    ) -> Result<ActiveOwfUdp> {
        let home_affinity = self.home_affinity_fn.as_ref().and_then(|f| f());
        let connected = connect_owf_udp_stream(OwfDialOptions {
            cache: &self.dns_cache,
            url: &self.url,
            mode: self.mode,
            source: self.source,
            network: self.network,
            target: default_target.clone(),
            auth_key: &self.auth_key,
            cookie_name: &self.cookie_name,
            cookie_cache: self.cookie_cache.as_ref(),
            resume_capable: self.resume_capable,
            home_affinity,
        })
        .await?;

        if let Some(downgraded_from) = connected.downgraded_from
            && let Some(hook) = self.on_downgrade.as_ref()
        {
            hook(downgraded_from);
        }
        if let Some(hook) = self.on_carrier.as_ref() {
            hook(connected.loss_probe);
        }

        let mut lifetime = UpstreamTransportGuard::new("owf", "udp");
        if let Some(binding) = self.uplink_binding.clone() {
            UpstreamTransportGuard::attach_uplink_binding(&mut lifetime, binding);
        }

        let mut writer = connected.writer.with_lifetime(Arc::clone(&lifetime));
        let mut reader = connected.reader.with_lifetime(lifetime);

        writer
            .send_udp_frame(None, Bytes::copy_from_slice(first_payload))
            .await?;

        let open_ok = reader.read_open_ok_udp().await?;
        if let Some(cb) = self.on_session_id_fn.as_ref() {
            cb(home_affinity, open_ok.issued_session);
        }

        #[cfg(feature = "h3")]
        let h3_datagram = if open_ok.dgram_ok { connected.h3_datagram } else { None };
        #[cfg(feature = "h3")]
        let h3_dgram = h3_datagram
            .as_ref()
            .map(|d| (d.connection.clone(), d.quarter_stream_id));

        let Some(down_tx) = self.down_tx.lock().as_ref().cloned() else {
            let _ = writer.finish().await;
            bail!(WsClosed);
        };

        let reader_task = spawn_owf_udp_reader(
            reader,
            #[cfg(feature = "h3")]
            h3_datagram,
            default_target.clone(),
            down_tx,
        );

        Ok(ActiveOwfUdp {
            writer,
            default_target,
            #[cfg(feature = "h3")]
            h3_dgram,
            _reader_task: reader_task,
        })
    }

    /// Sends a SOCKS5-framed UDP packet (`atyp || addr || port || payload`).
    pub async fn send_packet(&self, socks5_payload: &[u8]) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            bail!(WsClosed);
        }
        let (pkt_target, consumed) = TargetAddr::from_wire_bytes(socks5_payload)
            .with_context(|| "invalid SOCKS5 UDP TargetAddr in OWF send_packet")?;
        let payload = &socks5_payload[consumed..];

        let mut guard = self.session.lock().await;
        if self.closed.load(Ordering::Acquire) {
            bail!(WsClosed);
        }

        let Some(active) = guard.as_mut() else {
            let opened = self.open_and_send_first(pkt_target, payload).await?;
            *guard = Some(opened);
            return Ok(());
        };

        let wire_target = (pkt_target != active.default_target).then_some(pkt_target);

        #[cfg(feature = "h3")]
        if let Some((ref conn, qsid)) = active.h3_dgram
            && !matches!(wire_target, Some(TargetAddr::Domain(..)))
            && let Some(max_dgram) = conn.max_datagram_size()
        {
            let mut out = Vec::with_capacity(64 + payload.len());
            if encode_owf_h3_datagram(
                qsid,
                wire_target.as_ref(),
                payload,
                (0, OWF_CLIENT_DGRAM_PAD_MAX),
                max_dgram,
                &mut out,
            )
            .is_ok()
                && conn.send_datagram(Bytes::from(out)).is_ok()
            {
                return Ok(());
            }
        }

        active
            .writer
            .send_udp_frame(wire_target, Bytes::copy_from_slice(payload))
            .await
    }

    /// Reads the next downlink datagram as `atyp || addr || port || payload`.
    pub async fn read_packet(&self) -> Result<Bytes> {
        let mut rx = self.down_rx.lock().await;
        match rx.recv().await {
            Some(Ok(pkt)) => Ok(pkt),
            Some(Err(err)) => Err(err),
            None => Err(anyhow::Error::from(WsClosed)),
        }
    }

    /// Reads the next buffered downlink datagram without waiting.
    pub fn try_read_packet(&self) -> Result<Option<Bytes>> {
        let Ok(mut rx) = self.down_rx.try_lock() else {
            return Ok(None);
        };
        match rx.try_recv() {
            Ok(Ok(pkt)) => Ok(Some(pkt)),
            Ok(Err(err)) => Err(err),
            Err(mpsc::error::TryRecvError::Empty) => {
                if self.closed.load(Ordering::Acquire) {
                    Err(anyhow::Error::from(WsClosed))
                } else {
                    Ok(None)
                }
            },
            Err(mpsc::error::TryRecvError::Disconnected) => Err(anyhow::Error::from(WsClosed)),
        }
    }

    /// Closes the OWF UDP session cleanly, sending `OwfFrame::Fin` if open and
    /// unblocking any pending readers.
    pub async fn close(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        drop(self.down_tx.lock().take());
        let active = self.session.lock().await.take();
        if let Some(mut active) = active {
            let _ = active.writer.finish().await;
        }
        Ok(())
    }
}

#[cfg(feature = "h3")]
async fn recv_client_h3_datagram(dgram: &mut Option<OwfH3ClientDatagram>) -> Option<Bytes> {
    match dgram.as_mut() {
        Some(d) => d.registration.recv().await,
        None => std::future::pending().await,
    }
}

fn spawn_owf_udp_reader(
    mut reader: OwfTcpReader,
    #[cfg(feature = "h3")] mut h3_dgram: Option<OwfH3ClientDatagram>,
    default_target: TargetAddr,
    down_tx: mpsc::Sender<Result<Bytes>>,
) -> AbortOnDrop {
    AbortOnDrop::new(tokio::spawn(async move {
        loop {
            #[cfg(feature = "h3")]
            let next_pkt: Result<Option<(Option<TargetAddr>, Bytes)>> = tokio::select! {
                stream_res = reader.read_next_udp_frame() => stream_res,
                dgram_opt = recv_client_h3_datagram(&mut h3_dgram), if h3_dgram.is_some() => {
                    let Some(raw) = dgram_opt else {
                        h3_dgram = None;
                        continue;
                    };
                    let qsid = h3_dgram.as_ref().map(|d| d.quarter_stream_id).unwrap_or(0);
                    match decode_owf_h3_datagram_body(qsid, &raw) {
                        Ok(dec) => Ok(Some((dec.target, dec.payload))),
                        Err(_) => continue,
                    }
                }
            };
            #[cfg(not(feature = "h3"))]
            let next_pkt = reader.read_next_udp_frame().await;

            match next_pkt {
                Ok(Some((target_opt, payload))) => {
                    let target = target_opt.as_ref().unwrap_or(&default_target);
                    match socks5_udp_pack(target, &payload) {
                        Ok(pkt) => {
                            if down_tx.send(Ok(pkt)).await.is_err() {
                                return;
                            }
                        },
                        Err(err) => {
                            let _ = down_tx.send(Err(err)).await;
                            return;
                        },
                    }
                },
                Ok(None) => {
                    let _ = down_tx.send(Err(anyhow::Error::from(WsClosed))).await;
                    return;
                },
                Err(err) => {
                    let _ = down_tx.send(Err(err.context(WsClosed))).await;
                    return;
                },
            }
        }
    }))
}
