//! Shared slotted HTTP/3 connection pool engine parameterised per protocol
//! (`xhttp_h3`, `owf_h3`).
//!
//! Each caller module (`xhttp::h3_pool`, `owf::h3_pool`) instantiates its own
//! `static H3SessionPool` with an independent registry, slot limits (`min`,
//! `cap`, `max`), `conn_life` mode label, and metrics kind, so protocols never
//! share QUIC connections or blast radii while avoiding duplicated pool code.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, Weak};

use anyhow::{Context, Result, anyhow};
use bytes::Bytes;
use h3::client::SendRequest;
use rustls::pki_types::ServerName;
use tokio::time::timeout;
use tracing::debug;

use outline_metrics as metrics;
use outline_wire::h3_datagram::{DatagramDemux, PathSample};

use crate::AbortOnDrop;
use crate::dial_timeouts::fresh_connect_timeout;
use crate::fingerprint_profile::TlsFingerprint;
use crate::h3::{
    H3ConnectionGuard, TrackedEndpoint, choose_slot, classify_h3_close, is_expected_h3_close,
    record_datagram_drop,
};
use crate::shared_cache::{
    CachedEntry, CarrierIdleState, ConnLife, ConnLifeGuard, ConnectionKey,
    SharedConnectionRegistry, carriers_to_reap,
};

/// Tuning, telemetry labels, and slot bounds for one HTTP/3 session pool.
#[derive(Clone, Copy)]
pub(crate) struct H3PoolPolicy {
    pub(crate) min: u8,
    pub(crate) cap: u64,
    pub(crate) max: u8,
    pub(crate) reap_after_sweeps: u32,
    pub(crate) reap_keep_warm: u8,
    pub(crate) endpoint_kind: &'static str,
    pub(crate) dial_label: &'static str,
    pub(crate) conn_life_mode: &'static str,
}

/// Cache key: the logical server plus browser TLS family and slot index.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct H3SessionKey {
    base: ConnectionKey,
    slot: u8,
    /// Browser TLS family (no profile = Chromium): fixes the QUIC ClientHello
    /// and transport parameters, so each family owns its own slots.
    tls: TlsFingerprint,
}

impl H3SessionKey {
    pub(crate) fn new(
        server_name: &str,
        server_port: u16,
        is_ipv6: bool,
        mark: crate::SocketMark,
        disable_udp_gso: bool,
        slot: u8,
        tls: TlsFingerprint,
    ) -> Self {
        Self {
            base: ConnectionKey::new(server_name, server_port, mark, disable_udp_gso)
                .with_ipv6(is_ipv6),
            slot,
            tls,
        }
    }

    /// Logical pool grouping for slot selection and idle reaping.
    pub(crate) fn pool(&self) -> (ConnectionKey, TlsFingerprint) {
        (self.base.clone(), self.tls)
    }
}

/// One pooled QUIC connection carrying multiplexed HTTP/3 request streams.
struct SharedH3SessionConnection {
    id: u64,
    /// Held so the UDP socket and its ~2.87 MiB receive buffer outlive every
    /// session riding this connection.
    #[allow(dead_code)]
    endpoint: TrackedEndpoint,
    connection: quinn::Connection,
    datagrams: Option<Arc<DatagramDemux>>,
    send_request: SendRequest<h3_quinn::OpenStreams, Bytes>,
    kind: &'static str,
    active_sessions: Arc<AtomicU64>,
    sessions_opened: Arc<AtomicU64>,
    peak_sessions: AtomicU64,
    idle_sweeps: AtomicU32,
    closed: Arc<AtomicBool>,
    /// Soft-retirement deadline for source-port rotation: once reached,
    /// `is_open()` turns `false` so new sessions dial a fresh QUIC endpoint
    /// while existing sessions keep draining undisturbed.
    retire_at: tokio::time::Instant,
    _connection_guard: H3ConnectionGuard,
    _driver_task: AbortOnDrop,
    _pmtu_recorder: AbortOnDrop,
    _conn_life: ConnLifeGuard,
}

impl SharedH3SessionConnection {
    fn is_open(&self) -> bool {
        self.is_open_at(tokio::time::Instant::now())
    }

    fn is_open_at(&self, now: tokio::time::Instant) -> bool {
        !self.closed.load(Ordering::Relaxed)
            && self.connection.close_reason().is_none()
            && now < self.retire_at
    }

    fn active(&self) -> u64 {
        self.active_sessions.load(Ordering::Relaxed)
    }
}

impl Drop for SharedH3SessionConnection {
    fn drop(&mut self) {
        metrics::record_h3_carrier_streams(
            self.kind,
            self.sessions_opened.load(Ordering::Relaxed),
            self.peak_sessions.load(Ordering::Relaxed),
        );
    }
}

impl CachedEntry for SharedH3SessionConnection {
    fn conn_id(&self) -> u64 {
        self.id
    }

    fn is_open(&self) -> bool {
        self.is_open()
    }
}

struct PooledSession {
    carrier: Arc<SharedH3SessionConnection>,
}

impl PooledSession {
    fn new(carrier: Arc<SharedH3SessionConnection>) -> Self {
        carrier.sessions_opened.fetch_add(1, Ordering::Relaxed);
        let active = carrier.active_sessions.fetch_add(1, Ordering::Relaxed) + 1;
        carrier.peak_sessions.fetch_max(active, Ordering::Relaxed);
        Self { carrier }
    }
}

impl Drop for PooledSession {
    fn drop(&mut self) {
        self.carrier.active_sessions.fetch_sub(1, Ordering::Relaxed);
    }
}

impl crate::CarrierLossCounters for PooledSession {
    fn loss_counters(&self) -> Option<crate::CarrierLossSample> {
        let path = self.carrier.connection.stats().path;
        Some(crate::CarrierLossSample {
            sent: path.sent_packets,
            lost: path.lost_packets,
            data_progress: path.sent_packets,
            alive: self.carrier.connection.close_reason().is_none(),
            rtt: (!path.rtt.is_zero()).then_some(path.rtt),
        })
    }
}

/// What one session needs from the pooled H3 carrier it rides.
pub(crate) struct PooledCarrier {
    pub(crate) send_request: SendRequest<h3_quinn::OpenStreams, Bytes>,
    pub(crate) carrier_id: u64,
    pub(crate) loss_probe: Option<crate::CarrierLossProbe>,
    pub(crate) carrier: Option<Arc<dyn crate::CarrierLossCounters>>,
    pub(crate) connection: quinn::Connection,
    pub(crate) datagrams: Option<Arc<DatagramDemux>>,
}

impl PooledCarrier {
    pub(crate) fn id(&self) -> u64 {
        self.carrier_id
    }
}

fn session_on(carrier: Arc<SharedH3SessionConnection>) -> PooledCarrier {
    let carrier_id = carrier.id;
    let send_request = carrier.send_request.clone();
    let connection = carrier.connection.clone();
    let datagrams = carrier.datagrams.clone();
    let identity = carrier.connection.stable_id() as u64;
    let session: Arc<dyn crate::CarrierLossCounters> = Arc::new(PooledSession::new(carrier));
    let counters: Weak<dyn crate::CarrierLossCounters> = Arc::downgrade(&session);
    PooledCarrier {
        carrier_id,
        send_request,
        loss_probe: Some(crate::CarrierLossProbe::Quic { counters, identity }),
        carrier: Some(session),
        connection,
        datagrams,
    }
}

/// Handle to a reused carrier, enabling bounded fast redial on stale pools.
pub(crate) struct ReusedCarrier {
    key: H3SessionKey,
    carrier: Arc<SharedH3SessionConnection>,
}

impl ReusedCarrier {
    pub(crate) fn id(&self) -> u64 {
        self.carrier.id
    }

    pub(crate) fn rtt(&self) -> std::time::Duration {
        self.carrier.connection.rtt()
    }

    pub(crate) fn connection_alive(&self) -> bool {
        !self.carrier.closed.load(Ordering::Acquire)
            && self.carrier.connection.close_reason().is_none()
    }
}

/// Outcome of [`H3SessionPool::acquire`].
pub(crate) struct Acquired {
    pub(crate) carrier: PooledCarrier,
    pub(crate) reused: Option<ReusedCarrier>,
}

fn reused(key: H3SessionKey, carrier: Arc<SharedH3SessionConnection>) -> Acquired {
    Acquired {
        carrier: session_on(Arc::clone(&carrier)),
        reused: Some(ReusedCarrier { key, carrier }),
    }
}

/// Independent slotted HTTP/3 connection pool instance.
pub(crate) struct H3SessionPool {
    policy: H3PoolPolicy,
    registry: OnceLock<Arc<SharedConnectionRegistry<H3SessionKey, SharedH3SessionConnection>>>,
}

impl H3SessionPool {
    pub(crate) const fn new(policy: H3PoolPolicy) -> Self {
        Self { policy, registry: OnceLock::new() }
    }

    fn registry(&self) -> &Arc<SharedConnectionRegistry<H3SessionKey, SharedH3SessionConnection>> {
        self.registry
            .get_or_init(|| Arc::new(SharedConnectionRegistry::new()))
    }

    async fn pick_slot(
        &self,
        server_name: &str,
        server_port: u16,
        is_ipv6: bool,
        mark: crate::SocketMark,
        disable_udp_gso: bool,
        tls: TlsFingerprint,
    ) -> u8 {
        let mut loads: Vec<Option<u64>> = Vec::with_capacity(self.policy.max as usize);
        for slot in 0..self.policy.max {
            let key = H3SessionKey::new(
                server_name,
                server_port,
                is_ipv6,
                mark,
                disable_udp_gso,
                slot,
                tls,
            );
            let load = match self.registry().peek(&key).await {
                Some(conn) if conn.is_open() => Some(conn.active()),
                _ => None,
            };
            loads.push(load);
        }
        choose_slot(&loads, self.policy.min, self.policy.cap)
    }

    pub(crate) async fn acquire(
        &self,
        server_addr: SocketAddr,
        host: &str,
        port: u16,
        mark: crate::SocketMark,
        disable_udp_gso: bool,
    ) -> Result<Acquired> {
        let is_ipv6 = server_addr.is_ipv6();
        let tls = crate::fingerprint_profile::dial_tls_family();
        for attempt in 0..=usize::from(self.policy.max) {
            let slot = self.pick_slot(host, port, is_ipv6, mark, disable_udp_gso, tls).await;
            let key = H3SessionKey::new(host, port, is_ipv6, mark, disable_udp_gso, slot, tls);

            if let Some(carrier) = self.registry().cached(&key).await {
                return Ok(reused(key, carrier));
            }

            let lock = self.registry().connect_lock(&key);
            let guard = lock.lock().await;
            if let Some(carrier) = self.registry().cached(&key).await {
                let better = self.pick_slot(host, port, is_ipv6, mark, disable_udp_gso, tls).await;
                if (carrier.active() >= self.policy.cap || better != slot)
                    && attempt < usize::from(self.policy.max)
                {
                    drop(guard);
                    continue;
                }
                return Ok(reused(key, carrier));
            }

            let carrier = self.dial_into(&key, server_addr, host, mark, disable_udp_gso).await?;
            return Ok(Acquired {
                carrier: session_on(carrier),
                reused: None,
            });
        }
        unreachable!("loop returns within policy.max + 1 attempts")
    }

    pub(crate) async fn redial(
        &self,
        stale: ReusedCarrier,
        server_addr: SocketAddr,
        host: &str,
        mark: crate::SocketMark,
        disable_udp_gso: bool,
    ) -> Result<PooledCarrier> {
        let ReusedCarrier { key, carrier } = stale;
        carrier.closed.store(true, Ordering::Relaxed);
        self.registry().invalidate_if_current(&key, carrier.id).await;
        drop(carrier);

        let lock = self.registry().connect_lock(&key);
        let _guard = lock.lock().await;
        if let Some(carrier) = self.registry().cached(&key).await {
            return Ok(session_on(carrier));
        }
        let carrier = self.dial_into(&key, server_addr, host, mark, disable_udp_gso).await?;
        Ok(session_on(carrier))
    }

    async fn dial_into(
        &self,
        key: &H3SessionKey,
        server_addr: SocketAddr,
        host: &str,
        mark: crate::SocketMark,
        disable_udp_gso: bool,
    ) -> Result<Arc<SharedH3SessionConnection>> {
        let carrier = Arc::new(
            self.dial(server_addr, host, mark, disable_udp_gso, key.clone())
                .await?,
        );
        metrics::record_h3_carrier_dialed(self.policy.endpoint_kind);
        self.registry().insert(key.clone(), Arc::clone(&carrier)).await;
        Ok(carrier)
    }

    async fn dial(
        &self,
        server_addr: SocketAddr,
        host: &str,
        mark: crate::SocketMark,
        disable_udp_gso: bool,
        cache_key: H3SessionKey,
    ) -> Result<SharedH3SessionConnection> {
        let server_name = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            ServerName::IpAddress(ip.into())
        } else {
            ServerName::try_from(host.to_string()).map_err(|_| {
                anyhow!("invalid TLS server name for {}: {host}", self.policy.conn_life_mode)
            })?
        };
        let server_name_str = match &server_name {
            ServerName::DnsName(name) => name.as_ref().to_owned(),
            _ => host.to_string(),
        };

        let pmtu_key = crate::quic::pmtu_cache::PmtuKey::for_dial(host, server_addr, mark);
        let first_probe = crate::quic::pmtu_cache::first_probe_for(&pmtu_key);
        let offers_datagrams = crate::quic::h3_dial_offers_udp_datagrams();
        let (endpoint, connection, mut driver, send_request) =
            timeout(fresh_connect_timeout(), async {
                let (endpoint, connection) = crate::quic::dial_race::connect_hedged(
                    self.policy.endpoint_kind,
                    self.policy.dial_label,
                    server_addr,
                    &server_name_str,
                    mark,
                    disable_udp_gso,
                    first_probe,
                    true,
                )
                .await?;
                crate::quic::raise_h3_receive_window(&connection);
                let (driver, send_request) =
                    crate::h3::vendored::h3_client_builder(offers_datagrams)
                        .build(h3_quinn::Connection::new(connection.clone()))
                        .await
                        .with_context(|| {
                            format!("{} HTTP/3 handshake failed", self.policy.conn_life_mode)
                        })?;
                Ok::<_, anyhow::Error>((endpoint, connection, driver, send_request))
            })
            .await
            .map_err(|_| {
                anyhow!(
                    "{} fresh connect timed out after {}s to {server_addr}",
                    self.policy.conn_life_mode,
                    fresh_connect_timeout().as_secs()
                )
                .context(crate::L4ConnectError)
            })??;

        let path_transport = self.policy.endpoint_kind;
        let datagrams = (offers_datagrams && connection.max_datagram_size().is_some()).then(|| {
            DatagramDemux::spawn_watched(
                connection.clone(),
                Arc::new(record_datagram_drop),
                Arc::new(move |s: PathSample| {
                    metrics::record_quic_path_sample(
                        path_transport,
                        s.current_mtu,
                        s.black_holes,
                        s.lost_probes,
                    )
                }),
            )
        });
        let pmtu_recorder =
            crate::quic::pmtu_cache::spawn_recorder(connection.clone(), pmtu_key, first_probe);

        let id = self.registry().next_id();
        let sessions_opened = Arc::new(AtomicU64::new(0));
        let conn_life = ConnLife::open(
            id,
            server_addr.to_string(),
            self.policy.conn_life_mode,
            Arc::clone(&sessions_opened),
        );
        let conn_life_driver = Arc::clone(&conn_life);
        let registry_ref = Arc::clone(self.registry());
        let conn_life_mode = self.policy.conn_life_mode;
        let closed = Arc::new(AtomicBool::new(false));
        let closed_driver = Arc::clone(&closed);
        let driver_task = AbortOnDrop::new(tokio::spawn(async move {
            let err = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
            closed_driver.store(true, Ordering::Release);
            // Drop the entry as soon as the connection dies, so the next session
            // dials instead of waiting for the 15 s sweep to notice.
            registry_ref.invalidate_if_current(&cache_key, id).await;
            let err_text = err.to_string();
            debug!(mode = conn_life_mode, close = %err_text, "pooled H3 carrier closed");
            conn_life_driver.close(
                Some(&err_text),
                classify_h3_close(&err_text),
                is_expected_h3_close(&err_text),
            );
        }));

        Ok(SharedH3SessionConnection {
            id,
            endpoint,
            connection: connection.clone(),
            datagrams,
            send_request,
            kind: self.policy.endpoint_kind,
            active_sessions: Arc::new(AtomicU64::new(0)),
            sessions_opened,
            peak_sessions: AtomicU64::new(0),
            idle_sweeps: AtomicU32::new(0),
            closed,
            retire_at: tokio::time::Instant::now()
                + crate::shared_cache::sample_pooled_carrier_max_age(),
            _connection_guard: H3ConnectionGuard(connection),
            _driver_task: driver_task,
            _pmtu_recorder: pmtu_recorder,
            _conn_life: ConnLifeGuard::new(conn_life),
        })
    }

    pub(crate) async fn clear(&self) {
        if let Some(reg) = self.registry.get() {
            reg.clear().await;
        }
        metrics::set_h3_pool_carriers(self.policy.endpoint_kind, 0, 0);
        metrics::set_h3_pool_active_streams(self.policy.endpoint_kind, 0);
    }

    pub(crate) async fn reset_stalled_carriers(
        &self,
        server_name: &str,
        server_port: u16,
    ) -> usize {
        let Some(reg) = self.registry.get() else {
            return 0;
        };
        let mut removed = 0usize;
        for (key, _) in reg.entries().await {
            if key.base.server_name.as_ref() == server_name
                && key.base.server_port == server_port
                && reg.remove_if(&key, |_| true).await
            {
                removed += 1;
            }
        }
        removed
    }

    pub(crate) async fn gc(&self) {
        self.registry().gc().await;

        let mut by_server: HashMap<
            (ConnectionKey, TlsFingerprint),
            Vec<(H3SessionKey, Arc<SharedH3SessionConnection>)>,
        > = HashMap::new();
        let (mut idle, mut busy, mut active_streams) = (0usize, 0usize, 0u64);
        for (key, carrier) in self.registry().entries().await {
            let active = carrier.active();
            active_streams = active_streams.saturating_add(active);
            if active == 0 {
                carrier.idle_sweeps.fetch_add(1, Ordering::Relaxed);
                idle += 1;
            } else {
                carrier.idle_sweeps.store(0, Ordering::Relaxed);
                busy += 1;
            }
            by_server.entry(key.pool()).or_default().push((key, carrier));
        }
        metrics::set_h3_pool_carriers(self.policy.endpoint_kind, idle, busy);
        metrics::set_h3_pool_active_streams(self.policy.endpoint_kind, active_streams);

        for (_, carriers) in by_server {
            let census: Vec<CarrierIdleState> = carriers
                .iter()
                .map(|(key, carrier)| CarrierIdleState {
                    slot: key.slot,
                    active: carrier.active(),
                    idle_sweeps: carrier.idle_sweeps.load(Ordering::Relaxed),
                })
                .collect();
            for slot in
                carriers_to_reap(&census, self.policy.reap_keep_warm, self.policy.reap_after_sweeps)
            {
                let Some((key, _)) = carriers.iter().find(|(key, _)| key.slot == slot) else {
                    continue;
                };
                if self.registry().remove_if(key, |carrier| carrier.active() == 0).await {
                    metrics::record_h3_carrier_reaped(self.policy.endpoint_kind);
                }
            }
        }
    }
}
