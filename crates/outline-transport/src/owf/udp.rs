//! Client-side OWF multi-target UDP transport over HTTP/3 `DATAGRAM` (RFC 9297) and
//! stream `0x06 UDP` frames (H3 fallback / H2 `stream-one` / H1 `packet-up`).

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use outline_wire::owf::{OwfAuthKey, OwfDeviceId, OwfOpenStatus, OwfResumeHit};
#[cfg(feature = "h3")]
use outline_wire::owf::{decode_owf_h3_datagram_body, encode_owf_h3_datagram_bytes};
use parking_lot::Mutex as SyncMutex;
use socks5_proto::TargetAddr;
use tokio::sync::{Mutex, Notify, mpsc};
use url::Url;

use crate::OwfResumeMiss;
use crate::config::TransportMode;
use crate::dial_plan::DialNetworkOptions;
use crate::guards::AbortOnDrop;
use crate::resumption::{OwfUdpResumeEntry, SessionId};
use crate::vless::{VlessUdpCarrierNotifier, VlessUdpDowngradeNotifier};
use crate::{
    CarrierClosed, DnsCache, OwfCarrierBroken, OwfConfigRejected, TargetConnectRejected,
    UdpResumeStore, UplinkConnectionBinding, UpstreamTransportGuard, find_typed,
};

use super::cookie_cache::OwfCookieCache;
#[cfg(feature = "h3")]
use super::error::OwfUdpReadError;
#[cfg(feature = "h3")]
use super::tcp::OwfH3ClientDatagram;
use super::tcp::{DialSource, OwfDialOptions, OwfTcpReader, OwfTcpWriter, connect_owf_udp_stream};

#[cfg(feature = "h3")]
const OWF_CLIENT_DGRAM_PAD_MAX: usize = 64;

fn socks5_udp_pack(target: &TargetAddr, payload: &[u8]) -> Result<Bytes> {
    let addr_bytes = target
        .to_wire_bytes()
        .context("failed to encode OWF UDP target address")?;
    let mut out = bytes::BytesMut::with_capacity(addr_bytes.len() + payload.len());
    out.extend_from_slice(&addr_bytes);
    out.extend_from_slice(payload);
    Ok(out.freeze())
}

/// Dial parameters for [`connect_owf_udp`].
#[derive(Clone)]
pub struct OwfUdpDialOptions<'a> {
    pub cache: &'a DnsCache,
    pub url: &'a Url,
    pub mode: TransportMode,
    pub source: DialSource,
    pub network: DialNetworkOptions,
    pub auth_key: &'a OwfAuthKey,
    pub cookie_name: &'a str,
    pub cookie_cache: Option<&'a OwfCookieCache>,
    pub resume_capable: bool,
    pub home_affinity: Option<SessionId>,
    pub device_id: Option<OwfDeviceId>,
    pub on_session_id_fn: Option<Arc<dyn Fn(Option<SessionId>, Option<SessionId>) + Send + Sync>>,
    pub uplink_binding: Option<UplinkConnectionBinding>,
    pub resume_store: UdpResumeStore,
    pub resume_key: Option<String>,
}

/// Eagerly opened OWF UDP stream (`200 OK` + `accept_tag` verified, `OPEN` deferred until first packet).
pub struct ConnectedOwfUdp {
    pub transport: OwfUdpTransport,
    /// Set when the dial fell back from the requested `TransportMode`.
    pub downgraded_from: Option<TransportMode>,
    /// `true` when `downgraded_from` was caused by an L4 UDP blackhole on H3
    /// while the TCP fallback succeeded.
    pub downgraded_by_udp_block: bool,
    /// Live carrier loss probe for the underlying QUIC or TCP socket.
    pub loss_probe: Option<crate::CarrierLossProbe>,
}

struct ActiveOwfUdp {
    writer: Mutex<OwfTcpWriter>,
    mode: TransportMode,
    terminal: Arc<super::error::OwfTerminalState>,
    default_target: Arc<OnceLock<TargetAddr>>,
    open_notify: Arc<Notify>,
    #[cfg(feature = "h3")]
    dgram_gate: Arc<AtomicBool>,
    #[cfg(feature = "h3")]
    h3_dgram: Option<(quinn::Connection, u64)>,
    issued_session: Arc<OnceLock<SessionId>>,
    resume_store: UdpResumeStore,
    resume_key: Option<String>,
    reader_task: SyncMutex<Option<AbortOnDrop>>,
}

#[derive(Clone)]
struct LazyDialConfig {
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
    device_id: Option<OwfDeviceId>,
    on_session_id_fn: Option<Arc<dyn Fn(Option<SessionId>, Option<SessionId>) + Send + Sync>>,
    on_downgrade: Option<VlessUdpDowngradeNotifier>,
    on_carrier: Option<VlessUdpCarrierNotifier>,
    uplink_binding: Option<UplinkConnectionBinding>,
    resume_store: UdpResumeStore,
    resume_key: Option<String>,
}

/// Client-side OWF multi-target UDP transport (`UdpSessionTransport::Owf`).
///
/// Opens the HTTP stream eagerly via [`connect_owf_udp`] (or lazily on first
/// [`Self::send_packet`] when constructed with [`Self::new`]), writes `OPEN` together with
/// the first packet without blocking on `OPEN_OK`, and verifies `OPEN_OK` in the background
/// reader task. On HTTP/3 when both sides negotiate `DGRAM_CAPABLE` + `DGRAM_OK`, subsequent
/// datagrams ride RFC 9297 H3 `DATAGRAM` frames and fall back to stream `0x06 UDP` whenever a
/// packet arrives before `OPEN_OK`, exceeds `max_datagram_size`, or uses a non-default `Domain`
/// destination; on H2/H1 all packets use stream `0x06 UDP`.
pub struct OwfUdpTransport {
    lazy: Option<Box<LazyDialConfig>>,
    session: SyncMutex<Option<Arc<ActiveOwfUdp>>>,
    dial_lock: Mutex<()>,
    down_tx: SyncMutex<Option<crate::carrier_queue::BudgetedSender<Result<Bytes>>>>,
    down_rx: Mutex<mpsc::Receiver<crate::carrier_queue::Queued<Result<Bytes>>>>,
    pending_err: SyncMutex<Option<anyhow::Error>>,
    closed: AtomicBool,
    cancelled: AtomicBool,
    retired: AtomicBool,
}

impl OwfUdpTransport {
    /// Creates a lazily-dialed OWF UDP transport (primarily for direct unit/integration tests).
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
        let (tx, rx) = crate::carrier_queue::channel::<Result<Bytes>>();
        Self {
            lazy: Some(Box::new(LazyDialConfig {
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
                device_id: None,
                on_session_id_fn: None,
                on_downgrade: None,
                on_carrier: None,
                uplink_binding: None,
                resume_store: UdpResumeStore::default(),
                resume_key: None,
            })),
            session: SyncMutex::new(None),
            dial_lock: Mutex::new(()),
            down_tx: SyncMutex::new(Some(tx)),
            down_rx: Mutex::new(rx),
            pending_err: SyncMutex::new(None),
            closed: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
            retired: AtomicBool::new(false),
        }
    }

    /// Actual carrier mode of the active OWF UDP session, or `None` before
    /// the session has been dialed.
    pub fn carrier_mode(&self) -> Option<TransportMode> {
        self.session.lock().as_ref().map(|active| active.mode)
    }

    pub fn with_resume_capable(mut self, resume_capable: bool) -> Self {
        if let Some(lazy) = self.lazy.as_mut() {
            lazy.resume_capable = resume_capable;
        }
        self
    }

    pub fn with_home_affinity_fn(
        mut self,
        f: Option<Arc<dyn Fn() -> Option<SessionId> + Send + Sync>>,
    ) -> Self {
        if let Some(lazy) = self.lazy.as_mut() {
            lazy.home_affinity_fn = f;
        }
        self
    }

    pub fn with_device_id(mut self, device_id: Option<OwfDeviceId>) -> Self {
        if let Some(lazy) = self.lazy.as_mut() {
            lazy.device_id = device_id;
        }
        self
    }

    pub fn with_on_session_id_fn(
        mut self,
        f: Option<Arc<dyn Fn(Option<SessionId>, Option<SessionId>) + Send + Sync>>,
    ) -> Self {
        if let Some(lazy) = self.lazy.as_mut() {
            lazy.on_session_id_fn = f;
        }
        self
    }

    pub fn with_on_downgrade(mut self, hook: Option<VlessUdpDowngradeNotifier>) -> Self {
        if let Some(lazy) = self.lazy.as_mut() {
            lazy.on_downgrade = hook;
        }
        self
    }

    pub fn with_on_carrier(mut self, hook: Option<VlessUdpCarrierNotifier>) -> Self {
        if let Some(lazy) = self.lazy.as_mut() {
            lazy.on_carrier = hook;
        }
        self
    }

    pub fn with_uplink_binding(mut self, binding: UplinkConnectionBinding) -> Self {
        if let Some(lazy) = self.lazy.as_mut() {
            lazy.uplink_binding = Some(binding);
        }
        self
    }

    async fn dial_lazy(&self, cfg: &LazyDialConfig) -> Result<ActiveOwfUdp> {
        let home_affinity = cfg.home_affinity_fn.as_ref().and_then(|f| f());
        let Some(down_tx) = self.down_tx.lock().as_ref().cloned() else {
            bail!(CarrierClosed);
        };
        let opened = open_active_owf_udp(
            OwfUdpDialOptions {
                cache: &cfg.dns_cache,
                url: &cfg.url,
                mode: cfg.mode,
                source: cfg.source,
                network: cfg.network,
                auth_key: &cfg.auth_key,
                cookie_name: &cfg.cookie_name,
                cookie_cache: cfg.cookie_cache.as_ref(),
                resume_capable: cfg.resume_capable,
                home_affinity,
                device_id: cfg.device_id,
                on_session_id_fn: cfg.on_session_id_fn.clone(),
                uplink_binding: cfg.uplink_binding.clone(),
                resume_store: cfg.resume_store.clone(),
                resume_key: cfg.resume_key.clone(),
            },
            down_tx,
            false,
        )
        .await?;
        *self.down_tx.lock() = None;

        if let Some(downgraded_from) = opened.downgraded_from
            && let Some(hook) = cfg.on_downgrade.as_ref()
        {
            hook(downgraded_from);
        }
        if let Some(hook) = cfg.on_carrier.as_ref() {
            hook(opened.loss_probe);
        }
        Ok(opened.active)
    }

    fn clear_session_if_same(&self, expected: &Arc<ActiveOwfUdp>) {
        let mut slot = self.session.lock();
        if slot.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, expected)) {
            *slot = None;
        }
    }

    async fn get_or_dial_session(&self) -> Result<Arc<ActiveOwfUdp>> {
        if let Some(active) = self.session.lock().clone() {
            return Ok(active);
        }
        let _dial_guard = self.dial_lock.lock().await;
        if self.closed.load(Ordering::Acquire) {
            bail!(CarrierClosed);
        }
        if let Some(active) = self.session.lock().clone() {
            return Ok(active);
        }
        let Some(cfg) = self.lazy.as_ref() else {
            bail!(CarrierClosed);
        };
        let active = Arc::new(self.dial_lazy(cfg).await?);
        let raced_close = {
            let mut slot = self.session.lock();
            if self.closed.load(Ordering::Acquire) {
                true
            } else {
                *slot = Some(Arc::clone(&active));
                false
            }
        };
        if raced_close {
            if self.cancelled.load(Ordering::Acquire) {
                let _ = tokio::time::timeout(
                    Duration::from_millis(250),
                    active.writer.lock().await.cancel_local_close(),
                )
                .await;
                if let (Some(key), Some(sid)) =
                    (active.resume_key.as_deref(), active.issued_session.get().copied())
                {
                    active.resume_store.owf().forget_owf_udp_if_id(key, sid);
                }
                let task = active.reader_task.lock().take();
                if let Some(task) = task {
                    let mut reader_handle = task.into_inner();
                    if tokio::time::timeout(Duration::from_millis(250), &mut reader_handle)
                        .await
                        .is_err()
                    {
                        reader_handle.abort();
                        let _ = reader_handle.await;
                    }
                }
                bail!(CarrierClosed);
            }
            if self.retired.load(Ordering::Acquire) {
                let _ = active.writer.lock().await.retire_for_migration().await;
                let task = active.reader_task.lock().take();
                if let Some(task) = task {
                    let reader_handle = task.into_inner();
                    reader_handle.abort();
                    let _ = reader_handle.await;
                }
                bail!(CarrierClosed);
            }
            let sent_fin = active.default_target.get().is_some();
            let finish_ok = if sent_fin {
                let res = tokio::time::timeout(Duration::from_secs(2), async {
                    active.writer.lock().await.finish().await
                })
                .await;
                if let (Some(key), Some(sid)) =
                    (active.resume_key.as_deref(), active.issued_session.get().copied())
                {
                    active.resume_store.owf().forget_owf_udp_if_id(key, sid);
                }
                matches!(res, Ok(Ok(())))
            } else {
                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                    active.writer.lock().await.cancel_local_close().await
                })
                .await;
                false
            };
            let task = active.reader_task.lock().take();
            if let Some(task) = task {
                let mut handle = task.into_inner();
                // Wait briefly for the server's reciprocal `OwfFrame::Fin` so the
                // underlying H3/H2 stream closes cleanly without `STOP_SENDING`.
                if finish_ok {
                    if tokio::time::timeout(Duration::from_millis(250), &mut handle)
                        .await
                        .is_err()
                    {
                        handle.abort();
                    }
                } else {
                    handle.abort();
                }
            }
            bail!(CarrierClosed);
        }
        Ok(active)
    }

    /// Sends a SOCKS5-framed UDP packet (`atyp || addr || port || payload`).
    pub async fn send_packet(&self, socks5_payload: &[u8]) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            bail!(CarrierClosed);
        }
        let (pkt_target, consumed) = TargetAddr::from_wire_bytes(socks5_payload)
            .with_context(|| "invalid SOCKS5 UDP TargetAddr in OWF send_packet")?;
        let payload = &socks5_payload[consumed..];

        let active = self.get_or_dial_session().await?;
        if self.closed.load(Ordering::Acquire) {
            bail!(CarrierClosed);
        }

        if active.terminal.get().is_some() {
            let err = active
                .terminal
                .writer_error("OWF UDP send after stream termination", None);
            self.clear_session_if_same(&active);
            drop(self.down_tx.lock().take());
            return Err(err);
        }

        // First packet fixes `default_target`, writes `OPEN + UDP + PAD` without waiting for
        // `OPEN_OK`, and wakes the background reader task to enforce `OPEN_OK_TIMEOUT`.
        if active.default_target.get().is_none() {
            let mut writer = active.writer.lock().await;
            if self.closed.load(Ordering::Acquire) {
                bail!(CarrierClosed);
            }
            if active.default_target.get().is_none() {
                if outline_wire::owf::udp_frame_body_len(None, payload.len())
                    > outline_wire::owf::MAX_FRAME_LEN
                {
                    anyhow::bail!(crate::OversizedUdpDatagram {
                        transport: "owf-udp",
                        payload_len: payload.len(),
                        limit: outline_wire::owf::MAX_FRAME_LEN,
                    });
                }
                writer.set_open_target(pkt_target.clone());
                let _ = active.default_target.set(pkt_target);
                active.open_notify.notify_waiters();
                let res = writer.send_udp_frame(None, Bytes::copy_from_slice(payload)).await;
                return match res {
                    Ok(()) => Ok(()),
                    Err(err) if crate::is_dropped_oversized_udp_error(&err) => Err(err),
                    Err(err) => {
                        self.clear_session_if_same(&active);
                        drop(self.down_tx.lock().take());
                        Err(err)
                    },
                };
            }
        }

        let default_target = active.default_target.get().expect("default_target initialized above");
        let wire_target = (pkt_target != *default_target).then_some(pkt_target);
        if self.closed.load(Ordering::Acquire) {
            bail!(CarrierClosed);
        }

        #[cfg(feature = "h3")]
        if let Some((conn, qsid, dgram_armed)) = active
            .h3_dgram
            .as_ref()
            .map(|(conn, qsid)| (conn.clone(), *qsid, active.dgram_gate.load(Ordering::Acquire)))
        {
            const H3_TRANSPORT: &str = outline_metrics::H3_ENDPOINT_KIND_OWF;
            if !dgram_armed {
                outline_metrics::record_udp_h3_datagram_fallback(
                    "up",
                    H3_TRANSPORT,
                    "owf",
                    "unarmed",
                );
            } else if matches!(wire_target, Some(TargetAddr::Domain(..))) {
                outline_metrics::record_udp_h3_datagram_fallback(
                    "up",
                    H3_TRANSPORT,
                    "owf",
                    "domain",
                );
            } else if let Some(max_dgram) = conn.max_datagram_size() {
                match encode_owf_h3_datagram_bytes(
                    qsid,
                    wire_target.as_ref(),
                    payload,
                    (0, OWF_CLIENT_DGRAM_PAD_MAX),
                    max_dgram,
                    &mut rand::rng(),
                ) {
                    Ok(encoded) => match conn.send_datagram(encoded) {
                        Ok(()) => {
                            outline_metrics::record_udp_h3_datagram("up", H3_TRANSPORT, "owf");
                            return Ok(());
                        },
                        Err(err) => {
                            let reason = match err {
                                quinn::SendDatagramError::TooLarge => "too_large",
                                _ => "send_failed",
                            };
                            outline_metrics::record_udp_h3_datagram_fallback(
                                "up",
                                H3_TRANSPORT,
                                "owf",
                                reason,
                            );
                        },
                    },
                    Err(_) => {
                        outline_metrics::record_udp_h3_datagram_fallback(
                            "up",
                            H3_TRANSPORT,
                            "owf",
                            "too_large",
                        );
                    },
                }
            } else {
                outline_metrics::record_udp_h3_datagram_fallback(
                    "up",
                    H3_TRANSPORT,
                    "owf",
                    "too_large",
                );
            }
        }

        let mut writer = active.writer.lock().await;
        if self.closed.load(Ordering::Acquire) {
            bail!(CarrierClosed);
        }
        let res = writer
            .send_udp_frame(wire_target, Bytes::copy_from_slice(payload))
            .await;
        if let Err(err) = res {
            if !crate::is_dropped_oversized_udp_error(&err) {
                self.clear_session_if_same(&active);
                drop(self.down_tx.lock().take());
            }
            return Err(err);
        }
        Ok(())
    }

    /// Reads the next downlink datagram as `atyp || addr || port || payload`.
    pub async fn read_packet(&self) -> Result<Bytes> {
        if let Some(err) = self.pending_err.lock().take() {
            return Err(err);
        }
        let mut rx = self.down_rx.lock().await;
        if let Some(err) = self.pending_err.lock().take() {
            return Err(err);
        }
        match rx.recv().await {
            Some(queued) => match queued.into_parts().0 {
                Ok(pkt) => Ok(pkt),
                Err(err) => Err(err),
            },
            None => Err(anyhow::Error::from(CarrierClosed)),
        }
    }

    /// Reads the next buffered downlink datagram without waiting.
    ///
    /// Terminal errors (`CarrierClosed` or carrier errors) dequeued here are stashed in
    /// [`Self::pending_err`] and `Ok(None)` is returned so an already-collected USO/GSO
    /// batch is flushed before [`Self::read_packet`] surfaces the error.
    pub fn try_read_packet(&self) -> Result<Option<Bytes>> {
        if self.pending_err.lock().is_some() {
            return Ok(None);
        }
        let Ok(mut rx) = self.down_rx.try_lock() else {
            return Ok(None);
        };
        match rx.try_recv() {
            Ok(queued) => match queued.into_parts().0 {
                Ok(pkt) => Ok(Some(pkt)),
                Err(err) => {
                    let mut slot = self.pending_err.lock();
                    if slot.is_none() {
                        *slot = Some(err);
                    }
                    Ok(None)
                },
            },
            Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected) => {
                Ok(None)
            },
        }
    }

    #[cfg(test)]
    pub(crate) fn test_clone_down_tx(
        &self,
    ) -> Option<crate::carrier_queue::BudgetedSender<Result<Bytes>>> {
        self.down_tx.lock().clone()
    }

    #[cfg(test)]
    pub(crate) fn test_has_active_session(&self) -> bool {
        self.session.lock().is_some()
    }

    #[cfg(test)]
    pub(crate) async fn test_set_terminal_and_stop_reader(&self) {
        let active = self.session.lock().clone();
        if let Some(active) = active {
            active.terminal.set(super::error::OwfTerminalCause::CleanFin);
            let task = active.reader_task.lock().take();
            if let Some(task) = task {
                let handle = task.into_inner();
                handle.abort();
                let _ = handle.await;
            }
        }
    }

    /// Closes the OWF UDP session cleanly, sending `OwfFrame::Fin` if `OPEN` was sent
    /// and unblocking any pending readers.
    pub async fn close(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        drop(self.down_tx.lock().take());
        let active = self.session.lock().take();
        if let Some(active) = active {
            let sent_fin = active.default_target.get().is_some();
            let finish_ok = if sent_fin {
                let res = tokio::time::timeout(Duration::from_secs(2), async {
                    active.writer.lock().await.finish().await
                })
                .await;
                if let (Some(key), Some(sid)) =
                    (active.resume_key.as_deref(), active.issued_session.get().copied())
                {
                    active.resume_store.owf().forget_owf_udp_if_id(key, sid);
                }
                matches!(res, Ok(Ok(())))
            } else {
                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                    active.writer.lock().await.cancel_local_close().await
                })
                .await;
                false
            };
            let task = active.reader_task.lock().take();
            if let Some(task) = task {
                let mut handle = task.into_inner();
                // Wait briefly for the server's reciprocal `OwfFrame::Fin` so the
                // underlying H3/H2 stream closes cleanly without `STOP_SENDING`.
                if finish_ok {
                    if tokio::time::timeout(Duration::from_millis(250), &mut handle)
                        .await
                        .is_err()
                    {
                        let _ = active.terminal.try_set(super::error::OwfTerminalCause::CleanFin);
                        handle.abort();
                        let _ = handle.await;
                    }
                } else {
                    let _ = active
                        .terminal
                        .try_set(super::error::OwfTerminalCause::ClientCancelled);
                    handle.abort();
                    let _ = handle.await;
                }
            }
        }
        Ok(())
    }

    /// Cancels the OWF UDP session on a local (client/gateway) teardown.
    ///
    /// Sends `OwfFrame::Reset(Abort)` and records [`OwfTerminalCause::ClientCancelled`]
    /// before aborting the reader task, so the server classifies the close as
    /// `client_reset` instead of `carrier_broken` and the client counts
    /// `client_cancel` instead of `dropped`. If a terminal cause is already
    /// recorded, `OwfTcpWriter::cancel_local_close` falls back to its normal
    /// `finish` path without overwriting it.
    pub async fn cancel_local_close(&self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        self.cancelled.store(true, Ordering::Release);
        drop(self.down_tx.lock().take());
        let active = self.session.lock().take();
        if let Some(active) = active {
            return cancel_active_owf_udp(active).await;
        }
        Ok(())
    }

    /// Closes the OWF UDP session for migration without sending `OwfFrame::Fin`,
    /// aborting and awaiting the background reader task so H2 `frame_tx` is
    /// dropped across both halves and the server observes `END_STREAM` immediately.
    pub async fn retire_for_migration(&self) -> Result<()> {
        self.retired.store(true, Ordering::Release);
        self.closed.store(true, Ordering::Release);
        drop(self.down_tx.lock().take());
        let active = self.session.lock().take();
        if let Some(active) = active {
            let res = active.writer.lock().await.retire_for_migration().await;
            let task = active.reader_task.lock().take();
            if let Some(task) = task {
                let reader_handle = task.into_inner();
                reader_handle.abort();
                let _ = reader_handle.await;
            }
            res?;
        }
        Ok(())
    }
}

impl Drop for OwfUdpTransport {
    fn drop(&mut self) {
        let active = self.session.lock().take();
        let Some(active) = active else {
            return;
        };
        if active.terminal.get().is_some() {
            // The stream already has a terminal classification (carrier
            // failure, server reset, clean FIN, ...); preserve it.
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            // An owner dropped the transport without close()/cancel_local_close()
            // (for example a warm probe slot cleared on a mode change). Treat
            // that as a local cancellation so the reader records client_cancel
            // and the server sees Reset(Abort) instead of carrier_broken.
            handle.spawn(async move {
                let _ = cancel_active_owf_udp(active).await;
            });
        } else {
            let _ = active
                .terminal
                .try_set(super::error::OwfTerminalCause::ClientCancelled);
        }
    }
}

async fn cancel_active_owf_udp(active: Arc<ActiveOwfUdp>) -> Result<()> {
    let res = active.writer.lock().await.cancel_local_close().await;
    if let (Some(key), Some(sid)) =
        (active.resume_key.as_deref(), active.issued_session.get().copied())
    {
        active.resume_store.owf().forget_owf_udp_if_id(key, sid);
    }
    let task = active.reader_task.lock().take();
    if let Some(task) = task {
        let mut handle = task.into_inner();
        // Give hyper/h3 a brief window to flush Reset and read the
        // server's reply; aborting the reader first would RST_STREAM
        // (H2) or STOP_SENDING (H3) and discard the just-queued Reset.
        if tokio::time::timeout(Duration::from_millis(250), &mut handle)
            .await
            .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
    }
    res
}

/// Eagerly opens an OWF UDP stream (`200 OK` + `accept_tag`, plus `DatagramDemux` on H3)
/// without sending `OPEN` until the first [`OwfUdpTransport::send_packet`] call.
pub async fn connect_owf_udp(options: OwfUdpDialOptions<'_>) -> Result<ConnectedOwfUdp> {
    connect_owf_udp_with_mode(options, false).await
}

/// Like [`connect_owf_udp`], but fails with [`OwfResumeMiss`] instead of
/// falling back to a fresh stream when the cached resume entry misses, and
/// restores the cached entry. Used by H1 offload to keep a failed target
/// attempt from overwriting the parked session id needed for a source fallback.
pub async fn connect_owf_udp_resume_only(
    options: OwfUdpDialOptions<'_>,
) -> Result<ConnectedOwfUdp> {
    connect_owf_udp_with_mode(options, true).await
}

async fn connect_owf_udp_with_mode(
    options: OwfUdpDialOptions<'_>,
    resume_only: bool,
) -> Result<ConnectedOwfUdp> {
    let (tx, rx) = crate::carrier_queue::channel::<Result<Bytes>>();
    let opened = open_active_owf_udp(options, tx, resume_only).await?;
    let transport = OwfUdpTransport {
        lazy: None,
        session: SyncMutex::new(Some(Arc::new(opened.active))),
        dial_lock: Mutex::new(()),
        down_tx: SyncMutex::new(None),
        down_rx: Mutex::new(rx),
        pending_err: SyncMutex::new(None),
        closed: AtomicBool::new(false),
        cancelled: AtomicBool::new(false),
        retired: AtomicBool::new(false),
    };
    Ok(ConnectedOwfUdp {
        transport,
        downgraded_from: opened.downgraded_from,
        downgraded_by_udp_block: opened.downgraded_by_udp_block,
        loss_probe: opened.loss_probe,
    })
}

struct OpenedActiveOwfUdp {
    active: ActiveOwfUdp,
    downgraded_from: Option<TransportMode>,
    downgraded_by_udp_block: bool,
    loss_probe: Option<crate::CarrierLossProbe>,
}

async fn connect_owf_udp_fresh_stream(
    options: &OwfUdpDialOptions<'_>,
) -> Result<super::tcp::ConnectedOwfTcp> {
    connect_owf_udp_stream(OwfDialOptions {
        cache: options.cache,
        url: options.url,
        mode: options.mode,
        source: options.source,
        network: options.network,
        target: TargetAddr::IpV4(Ipv4Addr::UNSPECIFIED, 0),
        auth_key: options.auth_key,
        cookie_name: options.cookie_name,
        cookie_cache: options.cookie_cache,
        resume_capable: options.resume_capable,
        home_affinity: options.home_affinity,
        device_id: options.device_id,
        resume: None,
        on_session_id: None,
    })
    .await
}

async fn connect_owf_udp_resume_stream(
    options: &OwfUdpDialOptions<'_>,
    entry: &OwfUdpResumeEntry,
) -> Result<super::tcp::ConnectedOwfTcp> {
    connect_owf_udp_stream(OwfDialOptions {
        cache: options.cache,
        url: options.url,
        mode: options.mode,
        source: options.source,
        network: options.network,
        target: entry.default_target.clone(),
        auth_key: options.auth_key,
        cookie_name: options.cookie_name,
        cookie_cache: options.cookie_cache,
        resume_capable: options.resume_capable,
        home_affinity: None,
        device_id: options.device_id,
        resume: Some((entry.session_id, 0)),
        on_session_id: None,
    })
    .await
}

async fn open_active_owf_udp(
    options: OwfUdpDialOptions<'_>,
    down_tx: crate::carrier_queue::BudgetedSender<Result<Bytes>>,
    resume_only: bool,
) -> Result<OpenedActiveOwfUdp> {
    enum DialState {
        Resumed {
            connected: super::tcp::ConnectedOwfTcp,
            default_target: TargetAddr,
            dgram_ok: bool,
        },
        Fresh(super::tcp::ConnectedOwfTcp),
    }

    let cached = options
        .resume_key
        .as_deref()
        .and_then(|k| options.resume_store.owf().take_owf_udp(k));

    let dial_state = if let Some(entry) = cached {
        struct ResumeRestoreGuard {
            store: UdpResumeStore,
            key: Option<String>,
            entry: Option<OwfUdpResumeEntry>,
        }
        impl Drop for ResumeRestoreGuard {
            fn drop(&mut self) {
                if let (Some(k), Some(e)) = (self.key.as_deref(), self.entry.take()) {
                    self.store.owf().restore_owf_udp_if_absent(k, e);
                }
            }
        }
        let mut restore_guard = ResumeRestoreGuard {
            store: options.resume_store.clone(),
            key: options.resume_key.clone(),
            entry: Some(entry.clone()),
        };

        let mut connected = match connect_owf_udp_resume_stream(&options, &entry).await {
            Ok(c) => c,
            Err(err) => {
                if find_typed::<OwfConfigRejected>(&err).is_some() {
                    restore_guard.entry = None;
                }
                return Err(err);
            },
        };
        let resume_res = tokio::time::timeout(Duration::from_secs(4), async {
            connected.writer.flush_pending_open().await?;
            connected.reader.await_udp_open_ok().await
        })
        .await
        .unwrap_or_else(|_| {
            Err(anyhow!("OWF UDP resume OPEN_OK timed out").context(OwfCarrierBroken))
        });
        match resume_res {
            Ok(open_ok)
                if open_ok.status == OwfOpenStatus::Ok
                    && open_ok.resume_hit == Some(OwfResumeHit::Udp) =>
            {
                restore_guard.entry = None;
                if let Some(k) = options.resume_key.as_deref() {
                    let session_id = open_ok.issued_session.unwrap_or(entry.session_id);
                    options.resume_store.owf().store_owf_udp(
                        k,
                        OwfUdpResumeEntry {
                            session_id,
                            default_target: entry.default_target.clone(),
                        },
                    );
                }
                if let Some(cb) = options.on_session_id_fn.as_ref() {
                    cb(None, open_ok.issued_session);
                }
                DialState::Resumed {
                    connected,
                    default_target: entry.default_target,
                    dgram_ok: open_ok.dgram_ok,
                }
            },
            Ok(open_ok) if open_ok.status == OwfOpenStatus::Ok && open_ok.resume_hit.is_none() => {
                if resume_only {
                    drop(connected);
                    return Err(anyhow!("OWF UDP resume missed").context(OwfResumeMiss));
                }
                restore_guard.entry = None;
                drop(connected);
                DialState::Fresh(connect_owf_udp_fresh_stream(&options).await?)
            },
            Ok(open_ok) => {
                restore_guard.entry = None;
                bail!("OWF UDP resume returned unexpected OPEN_OK state: {:?}", open_ok);
            },
            Err(err)
                if find_typed::<TargetConnectRejected>(&err)
                    .is_some_and(|r| r.0 == OwfOpenStatus::ResumeMiss) =>
            {
                if resume_only {
                    drop(connected);
                    return Err(anyhow!("OWF UDP resume missed").context(OwfResumeMiss));
                }
                restore_guard.entry = None;
                drop(connected);
                DialState::Fresh(connect_owf_udp_fresh_stream(&options).await?)
            },
            Err(err) => {
                let is_transient = find_typed::<OwfCarrierBroken>(&err).is_some()
                    || find_typed::<crate::L4ConnectError>(&err).is_some();
                if !is_transient {
                    restore_guard.entry = None;
                }
                return Err(err);
            },
        }
    } else {
        if resume_only {
            return Err(anyhow!("OWF UDP resume missed: no cached entry").context(OwfResumeMiss));
        }
        DialState::Fresh(connect_owf_udp_fresh_stream(&options).await?)
    };

    let (connected, resumed_state) = match dial_state {
        DialState::Resumed { connected, default_target, dgram_ok } => {
            (connected, Some((default_target, dgram_ok)))
        },
        DialState::Fresh(connected) => (connected, None),
    };

    let source_label = match options.source {
        DialSource::Traffic => "traffic",
        DialSource::Probe => "probe_dns",
    };
    let mut lifetime = UpstreamTransportGuard::new(source_label, "udp");
    if let Some(binding) = options.uplink_binding {
        UpstreamTransportGuard::attach_uplink_binding(&mut lifetime, binding);
    }

    let writer = connected.writer.with_lifetime(Arc::clone(&lifetime));
    let reader = connected.reader.with_lifetime(lifetime);

    let default_target = Arc::new(OnceLock::new());
    let open_notify = Arc::new(Notify::new());
    #[cfg(feature = "h3")]
    let dgram_gate = Arc::new(AtomicBool::new(false));
    #[cfg(feature = "h3")]
    let mut reader_h3_datagram = connected.h3_datagram;
    #[cfg(feature = "h3")]
    let h3_dgram = match resumed_state {
        Some((_, false)) => {
            if reader_h3_datagram.is_some() {
                outline_metrics::record_udp_h3_datagram_session(
                    outline_metrics::H3_ENDPOINT_KIND_OWF,
                    "declined",
                );
            }
            reader_h3_datagram = None;
            None
        },
        Some((_, true)) => {
            if let Some(dgram) = reader_h3_datagram.as_ref() {
                dgram_gate.store(true, Ordering::Release);
                outline_metrics::record_udp_h3_datagram_session(
                    outline_metrics::H3_ENDPOINT_KIND_OWF,
                    "negotiated",
                );
                let _ = dgram;
            }
            reader_h3_datagram
                .as_ref()
                .map(|d| (d.connection.clone(), d.quarter_stream_id))
        },
        None => reader_h3_datagram
            .as_ref()
            .map(|d| (d.connection.clone(), d.quarter_stream_id)),
    };

    let resumed_dgram_ok = match resumed_state {
        Some((resumed_target, dgram_ok)) => {
            let _ = default_target.set(resumed_target);
            Some(dgram_ok)
        },
        None => None,
    };

    let issued_session = reader.shared_issued_session();
    let resume_store = options.resume_store;
    let resume_key = options.resume_key;

    let reader_task = spawn_owf_udp_reader(
        reader,
        #[cfg(feature = "h3")]
        reader_h3_datagram,
        Arc::clone(&default_target),
        Arc::clone(&open_notify),
        #[cfg(feature = "h3")]
        Arc::clone(&dgram_gate),
        options.home_affinity,
        options.on_session_id_fn,
        resume_store.clone(),
        resume_key.clone(),
        resumed_dgram_ok,
        down_tx,
    );

    let terminal = writer.shared_terminal();
    let carrier_mode = writer.carrier_mode();
    Ok(OpenedActiveOwfUdp {
        active: ActiveOwfUdp {
            writer: Mutex::new(writer),
            mode: carrier_mode,
            terminal,
            default_target,
            open_notify,
            #[cfg(feature = "h3")]
            dgram_gate,
            #[cfg(feature = "h3")]
            h3_dgram,
            issued_session,
            resume_store,
            resume_key,
            reader_task: SyncMutex::new(Some(reader_task)),
        },
        downgraded_from: connected.downgraded_from,
        downgraded_by_udp_block: connected.downgraded_by_udp_block,
        loss_probe: connected.loss_probe,
    })
}

#[cfg(feature = "h3")]
async fn recv_client_h3_datagram(dgram: &mut Option<OwfH3ClientDatagram>) -> Option<Bytes> {
    match dgram.as_mut() {
        Some(d) => d.registration.recv().await,
        None => std::future::pending().await,
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_owf_udp_reader(
    mut reader: OwfTcpReader,
    #[cfg(feature = "h3")] mut h3_dgram: Option<OwfH3ClientDatagram>,
    default_target_cell: Arc<OnceLock<TargetAddr>>,
    open_notify: Arc<Notify>,
    #[cfg(feature = "h3")] dgram_gate: Arc<AtomicBool>,
    home_affinity: Option<SessionId>,
    on_session_id_fn: Option<Arc<dyn Fn(Option<SessionId>, Option<SessionId>) + Send + Sync>>,
    resume_store: UdpResumeStore,
    resume_key: Option<String>,
    resumed_dgram_ok: Option<bool>,
    down_tx: crate::carrier_queue::BudgetedSender<Result<Bytes>>,
) -> AbortOnDrop {
    AbortOnDrop::new(tokio::spawn(async move {
        #[cfg(feature = "h3")]
        let dgram_negotiated: bool;
        let default_target = if let Some(_dgram_ok) = resumed_dgram_ok {
            let target = default_target_cell
                .get()
                .expect("resumed OWF UDP default_target initialized")
                .clone();
            #[cfg(feature = "h3")]
            {
                dgram_negotiated = if _dgram_ok && h3_dgram.is_some() {
                    true
                } else {
                    h3_dgram = None;
                    false
                };
            }
            target
        } else {
            // Phase 1: wait for the first send_packet() to fix default_target and write OPEN.
            let default_target = loop {
                if let Some(t) = default_target_cell.get() {
                    break t.clone();
                }
                let notified = open_notify.notified();
                if let Some(t) = default_target_cell.get() {
                    break t.clone();
                }
                tokio::select! {
                    _ = notified => {},
                    _ = down_tx.closed() => return,
                }
            };

            // Phase 2: wait for OPEN_OK (14s OPEN_OK_TIMEOUT starts after OPEN was written).
            // Any early H3 datagrams remain queued in `DatagramRegistration` until Phase 3.
            let open_ok_res = reader.await_udp_open_ok().await;

            let open_ok = match open_ok_res {
                Ok(ok) => ok,
                Err(err) => {
                    let _ = down_tx.send_control(Err(err)).await;
                    return;
                },
            };

            if let Some(ref key) = resume_key
                && let Some(new_id) = open_ok.issued_session
            {
                resume_store.owf().store_owf_udp(
                    key,
                    OwfUdpResumeEntry {
                        session_id: new_id,
                        default_target: default_target.clone(),
                    },
                );
            }
            if let Some(cb) = on_session_id_fn.as_ref() {
                cb(home_affinity, open_ok.issued_session);
            }

            #[cfg(feature = "h3")]
            {
                let h3_offered = h3_dgram.is_some();
                dgram_negotiated = if open_ok.dgram_ok && h3_offered {
                    dgram_gate.store(true, Ordering::Release);
                    true
                } else {
                    h3_dgram = None;
                    false
                };
                if h3_offered {
                    outline_metrics::record_udp_h3_datagram_session(
                        outline_metrics::H3_ENDPOINT_KIND_OWF,
                        if dgram_negotiated { "negotiated" } else { "declined" },
                    );
                }
            }

            default_target
        };

        // Phase 3: read downlink stream 0x06 UDP frames and RFC 9297 H3 datagrams.
        loop {
            #[cfg(feature = "h3")]
            enum Inbound {
                Stream(std::result::Result<Option<(Option<TargetAddr>, Bytes)>, OwfUdpReadError>),
                Datagram(Option<Bytes>),
            }

            #[cfg(feature = "h3")]
            let next_pkt: Result<Option<(Option<TargetAddr>, Bytes)>> = {
                let inbound = tokio::select! {
                    stream_res = reader.read_next_udp_frame_no_abort() => Inbound::Stream(stream_res),
                    dgram_opt = recv_client_h3_datagram(&mut h3_dgram), if h3_dgram.is_some() => {
                        Inbound::Datagram(dgram_opt)
                    }
                };
                match inbound {
                    Inbound::Stream(Ok(pkt)) => {
                        if pkt.is_some() && dgram_negotiated {
                            outline_metrics::record_udp_h3_datagram_fallback(
                                "down",
                                outline_metrics::H3_ENDPOINT_KIND_OWF,
                                "owf",
                                "stream",
                            );
                        }
                        Ok(pkt)
                    },
                    Inbound::Stream(Err(action)) => Err(reader.finish_udp_read_error(action).await),
                    Inbound::Datagram(None) => {
                        h3_dgram = None;
                        continue;
                    },
                    Inbound::Datagram(Some(raw)) => {
                        let qsid = h3_dgram.as_ref().map(|d| d.quarter_stream_id).unwrap_or(0);
                        match decode_owf_h3_datagram_body(qsid, raw) {
                            Ok(dec) => {
                                outline_metrics::record_udp_h3_datagram(
                                    "down",
                                    outline_metrics::H3_ENDPOINT_KIND_OWF,
                                    "owf",
                                );
                                Ok(Some((dec.target, dec.payload)))
                            },
                            Err(_) => {
                                outline_metrics::record_udp_h3_datagram_dropped("malformed");
                                continue;
                            },
                        }
                    },
                }
            };
            #[cfg(not(feature = "h3"))]
            let next_pkt = reader.read_next_udp_frame().await;

            match next_pkt {
                Ok(Some((target_opt, payload))) => {
                    let target = target_opt.as_ref().unwrap_or(&default_target);
                    match socks5_udp_pack(target, &payload) {
                        Ok(pkt) => {
                            let len = pkt.len();
                            if down_tx.send(Ok(pkt), len).await.is_err() {
                                return;
                            }
                        },
                        Err(err) => {
                            let _ = down_tx.send_control(Err(err)).await;
                            return;
                        },
                    }
                },
                Ok(None) => {
                    if let (Some(key), Some(sid)) =
                        (resume_key.as_deref(), reader.issued_session_id())
                    {
                        resume_store.owf().forget_owf_udp_if_id(key, sid);
                    }
                    let _ = down_tx.send_control(Err(anyhow::Error::from(CarrierClosed))).await;
                    return;
                },
                Err(err) => {
                    if (crate::is_owf_server_reset(&err)
                        || crate::is_owf_upstream_reset(&err)
                        || crate::is_owf_protocol_reset(&err))
                        && let (Some(key), Some(sid)) =
                            (resume_key.as_deref(), reader.issued_session_id())
                    {
                        resume_store.owf().forget_owf_udp_if_id(key, sid);
                    }
                    let _ = down_tx.send_control(Err(err)).await;
                    return;
                },
            }
        }
    }))
}
