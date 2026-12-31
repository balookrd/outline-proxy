//! Multiplexed HTTP/2 carrier pool for `owf_h2` (`stream-one`).
//!
//! Mirrors `xhttp::h3_pool`: up to [`OWF_H2_CARRIER_MAX`] slotted HTTP/2
//! connections per `(host, port, use_tls, mark, tls_family)`, spreading streams
//! across at least [`OWF_H2_CARRIER_MIN`] connections once traffic arrives and
//! soft-capping at [`OWF_H2_CARRIER_CAP`] concurrent streams per carrier.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use anyhow::Result;
use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use hyper::client::conn::http2;
use tokio::time::timeout;
use tracing::debug;

use crate::AbortOnDrop;
use crate::dial_timeouts::fresh_connect_timeout;
use crate::fingerprint_profile::TlsFingerprint;
use crate::shared_cache::{
    CachedEntry, CarrierIdleState, ConnLife, ConnLifeGuard, ConnectionKey,
    SharedConnectionRegistry, carriers_to_reap, choose_slot,
};
use crate::xhttp::h2::h2_handshake_conn;

const OWF_H2_CARRIER_MIN: u8 = 2;
const OWF_H2_CARRIER_CAP: u64 = 32;
const OWF_H2_CARRIER_MAX: u8 = 8;

const REAP_AFTER_SWEEPS: u32 = 24;
const REAP_KEEP_WARM: u8 = 1;

const _: () = assert!(OWF_H2_CARRIER_MIN >= 2);
const _: () = assert!(OWF_H2_CARRIER_MIN < OWF_H2_CARRIER_MAX);
const _: () = assert!(OWF_H2_CARRIER_CAP > 0);

pub(crate) type OwfH2Body = BoxBody<Bytes, std::io::Error>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct OwfH2Key {
    base: ConnectionKey,
    use_tls: bool,
    slot: u8,
    tls: TlsFingerprint,
}

impl OwfH2Key {
    fn new(
        server_name: &str,
        server_port: u16,
        is_ipv6: bool,
        use_tls: bool,
        mark: crate::SocketMark,
        slot: u8,
        tls: TlsFingerprint,
    ) -> Self {
        Self {
            base: ConnectionKey::new(server_name, server_port, mark, false).with_ipv6(is_ipv6),
            use_tls,
            slot,
            tls,
        }
    }

    fn pool(&self) -> (ConnectionKey, bool, TlsFingerprint) {
        (self.base.clone(), self.use_tls, self.tls)
    }
}

pub(crate) struct SharedOwfH2Connection {
    id: u64,
    send_request: http2::SendRequest<OwfH2Body>,
    active_sessions: Arc<AtomicU64>,
    sessions_opened: Arc<AtomicU64>,
    idle_sweeps: AtomicU32,
    closed: Arc<AtomicBool>,
    retire_at: tokio::time::Instant,
    loss_probe: Option<crate::CarrierLossProbe>,
    loss_owner: Arc<()>,
    _driver_task: AbortOnDrop,
    _conn_life: ConnLifeGuard,
}

impl SharedOwfH2Connection {
    fn is_open(&self) -> bool {
        self.is_open_at(tokio::time::Instant::now())
    }

    fn is_open_at(&self, now: tokio::time::Instant) -> bool {
        !self.closed.load(Ordering::Acquire)
            && !self.send_request.is_closed()
            && now < self.retire_at
    }

    fn active(&self) -> u64 {
        self.active_sessions.load(Ordering::Relaxed)
    }
}

impl CachedEntry for SharedOwfH2Connection {
    fn conn_id(&self) -> u64 {
        self.id
    }

    fn is_open(&self) -> bool {
        self.is_open()
    }
}

pub(crate) struct PooledH2Session {
    carrier: Arc<SharedOwfH2Connection>,
}

impl PooledH2Session {
    fn new(carrier: Arc<SharedOwfH2Connection>) -> Self {
        carrier.sessions_opened.fetch_add(1, Ordering::Relaxed);
        carrier.active_sessions.fetch_add(1, Ordering::Relaxed);
        Self { carrier }
    }
}

impl Drop for PooledH2Session {
    fn drop(&mut self) {
        self.carrier.active_sessions.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct PooledOwfH2Carrier {
    pub(crate) send_request: http2::SendRequest<OwfH2Body>,
    pub(crate) loss_probe: Option<crate::CarrierLossProbe>,
    pub(crate) _session: Arc<PooledH2Session>,
    carrier_id: u64,
}

impl PooledOwfH2Carrier {
    pub(crate) fn id(&self) -> u64 {
        self.carrier_id
    }
}

pub(crate) struct ReusedOwfH2Carrier {
    key: OwfH2Key,
    carrier: Arc<SharedOwfH2Connection>,
}

impl ReusedOwfH2Carrier {
    pub(crate) fn id(&self) -> u64 {
        self.carrier.id
    }

    pub(crate) fn is_alive(&self) -> bool {
        self.carrier.is_open()
    }
}

pub(crate) struct AcquiredOwfH2 {
    pub(crate) carrier: PooledOwfH2Carrier,
    pub(crate) reused: Option<ReusedOwfH2Carrier>,
}

fn session_on(carrier: Arc<SharedOwfH2Connection>) -> PooledOwfH2Carrier {
    let carrier_id = carrier.id;
    let send_request = carrier.send_request.clone();
    let loss_probe = carrier
        .loss_probe
        .as_ref()
        .and_then(|p| p.try_clone())
        .map(|p| p.with_owner(Arc::downgrade(&carrier.loss_owner)));
    let _session = Arc::new(PooledH2Session::new(carrier));
    PooledOwfH2Carrier {
        send_request,
        loss_probe,
        _session,
        carrier_id,
    }
}

fn reused(key: OwfH2Key, carrier: Arc<SharedOwfH2Connection>) -> AcquiredOwfH2 {
    AcquiredOwfH2 {
        carrier: session_on(Arc::clone(&carrier)),
        reused: Some(ReusedOwfH2Carrier { key, carrier }),
    }
}

static REGISTRY: OnceLock<SharedConnectionRegistry<OwfH2Key, SharedOwfH2Connection>> =
    OnceLock::new();

fn registry() -> &'static SharedConnectionRegistry<OwfH2Key, SharedOwfH2Connection> {
    REGISTRY.get_or_init(SharedConnectionRegistry::new)
}

async fn pick_slot(
    server_name: &str,
    server_port: u16,
    is_ipv6: bool,
    use_tls: bool,
    mark: crate::SocketMark,
    tls: TlsFingerprint,
) -> u8 {
    let mut loads: Vec<Option<u64>> = Vec::with_capacity(OWF_H2_CARRIER_MAX as usize);
    for slot in 0..OWF_H2_CARRIER_MAX {
        let key = OwfH2Key::new(server_name, server_port, is_ipv6, use_tls, mark, slot, tls);
        let load = match registry().peek(&key).await {
            Some(conn) if conn.is_open() => Some(conn.active()),
            _ => None,
        };
        loads.push(load);
    }
    choose_slot(&loads, OWF_H2_CARRIER_MIN, OWF_H2_CARRIER_CAP)
}

/// Reuse a pooled OWF H2 carrier or dial a new one in the chosen slot.
pub(crate) async fn acquire(
    server_addr: SocketAddr,
    host: &str,
    port: u16,
    use_tls: bool,
    mark: crate::SocketMark,
) -> Result<AcquiredOwfH2> {
    let is_ipv6 = server_addr.is_ipv6();
    let tls = crate::fingerprint_profile::dial_tls_family();
    for attempt in 0..=usize::from(OWF_H2_CARRIER_MAX) {
        let slot = pick_slot(host, port, is_ipv6, use_tls, mark, tls).await;
        let key = OwfH2Key::new(host, port, is_ipv6, use_tls, mark, slot, tls);

        if let Some(carrier) = registry().cached(&key).await {
            return Ok(reused(key, carrier));
        }

        let lock = registry().connect_lock(&key);
        let guard = lock.lock().await;
        if let Some(carrier) = registry().cached(&key).await {
            let better = pick_slot(host, port, is_ipv6, use_tls, mark, tls).await;
            if (carrier.active() >= OWF_H2_CARRIER_CAP || better != slot)
                && attempt < usize::from(OWF_H2_CARRIER_MAX)
            {
                drop(guard);
                continue;
            }
            return Ok(reused(key, carrier));
        }

        let carrier = dial_into(&key, server_addr, host, use_tls, mark).await?;
        return Ok(AcquiredOwfH2 {
            carrier: session_on(carrier),
            reused: None,
        });
    }
    unreachable!("loop returns within OWF_H2_CARRIER_MAX + 1 attempts")
}

/// Soft-retire `stale` and dial a fresh OWF H2 carrier in the same slot.
pub(crate) async fn redial(
    stale: ReusedOwfH2Carrier,
    server_addr: SocketAddr,
    host: &str,
    mark: crate::SocketMark,
) -> Result<PooledOwfH2Carrier> {
    let ReusedOwfH2Carrier { key, carrier } = stale;
    carrier.closed.store(true, Ordering::Release);
    registry().invalidate_if_current(&key, carrier.id).await;
    let use_tls = key.use_tls;
    drop(carrier);

    let lock = registry().connect_lock(&key);
    let _guard = lock.lock().await;
    if let Some(carrier) = registry().cached(&key).await {
        return Ok(session_on(carrier));
    }
    let carrier = dial_into(&key, server_addr, host, use_tls, mark).await?;
    Ok(session_on(carrier))
}

async fn dial_into(
    key: &OwfH2Key,
    server_addr: SocketAddr,
    host: &str,
    use_tls: bool,
    mark: crate::SocketMark,
) -> Result<Arc<SharedOwfH2Connection>> {
    let carrier = Arc::new(dial(server_addr, host, use_tls, mark, key.clone()).await?);
    registry().insert(key.clone(), Arc::clone(&carrier)).await;
    Ok(carrier)
}

async fn dial(
    server_addr: SocketAddr,
    host: &str,
    use_tls: bool,
    mark: crate::SocketMark,
    cache_key: OwfH2Key,
) -> Result<SharedOwfH2Connection> {
    let (send_request, conn, loss_probe) = match timeout(
        fresh_connect_timeout(),
        h2_handshake_conn::<OwfH2Body>(server_addr, host, use_tls, mark),
    )
    .await
    {
        Ok(Ok(parts)) => {
            outline_metrics::record_owf_h2_carrier_dialed("ok");
            parts
        },
        Ok(Err(err)) => {
            outline_metrics::record_owf_h2_carrier_dialed("error");
            return Err(err);
        },
        Err(_) => {
            outline_metrics::record_owf_h2_carrier_dialed("timeout");
            return Err(anyhow::anyhow!(
                "OWF h2 fresh connect timed out after {}s to {server_addr}",
                fresh_connect_timeout().as_secs()
            )
            .context(crate::L4ConnectError));
        },
    };

    let id = registry().next_id();
    let closed = Arc::new(AtomicBool::new(false));
    let closed_flag = Arc::clone(&closed);
    let sessions_opened = Arc::new(AtomicU64::new(0));
    let mode = if use_tls { "owf_h2s" } else { "owf_h2c" };
    let conn_life = ConnLife::open(id, server_addr.to_string(), mode, Arc::clone(&sessions_opened));
    let conn_life_driver = Arc::clone(&conn_life);
    let driver_task = AbortOnDrop::new(tokio::spawn(async move {
        let res = conn.await;
        closed_flag.store(true, Ordering::Release);
        registry().invalidate_if_current(&cache_key, id).await;
        match res {
            Ok(()) => conn_life_driver.close(None, "normal", true),
            Err(err) => {
                let text = err.to_string();
                debug!(close = %text, "owf/h2 pooled carrier closed");
                conn_life_driver.close(Some(&text), "error", text.contains("connection closed"))
            },
        };
    }));

    Ok(SharedOwfH2Connection {
        id,
        send_request,
        active_sessions: Arc::new(AtomicU64::new(0)),
        sessions_opened,
        idle_sweeps: AtomicU32::new(0),
        closed,
        retire_at: tokio::time::Instant::now()
            + crate::shared_cache::sample_pooled_carrier_max_age(),
        loss_probe,
        loss_owner: Arc::new(()),
        _driver_task: driver_task,
        _conn_life: ConnLifeGuard::new(conn_life),
    })
}

/// Drop closed carriers and reap surplus idle carriers.
pub(crate) async fn gc() {
    registry().gc().await;

    let mut by_server: HashMap<
        (ConnectionKey, bool, TlsFingerprint),
        Vec<(OwfH2Key, Arc<SharedOwfH2Connection>)>,
    > = HashMap::new();
    for (key, carrier) in registry().entries().await {
        if carrier.active() == 0 {
            carrier.idle_sweeps.fetch_add(1, Ordering::Relaxed);
        } else {
            carrier.idle_sweeps.store(0, Ordering::Relaxed);
        }
        by_server.entry(key.pool()).or_default().push((key, carrier));
    }

    for (_, carriers) in by_server {
        let census: Vec<CarrierIdleState> = carriers
            .iter()
            .map(|(key, carrier)| CarrierIdleState {
                slot: key.slot,
                active: carrier.active(),
                idle_sweeps: carrier.idle_sweeps.load(Ordering::Relaxed),
            })
            .collect();
        for slot in carriers_to_reap(&census, REAP_KEEP_WARM, REAP_AFTER_SWEEPS) {
            let Some((key, _)) = carriers.iter().find(|(key, _)| key.slot == slot) else {
                continue;
            };
            let _ = registry().remove_if(key, |carrier| carrier.active() == 0).await;
        }
    }

    let mut active = 0usize;
    let mut idle = 0usize;
    for (_, carrier) in registry().entries().await {
        if carrier.is_open() {
            if carrier.active() > 0 {
                active += 1;
            } else {
                idle += 1;
            }
        }
    }
    outline_metrics::set_owf_h2_pool_carriers(active, idle);
}

pub(crate) async fn clear() {
    if let Some(reg) = REGISTRY.get() {
        reg.clear().await;
    }
    outline_metrics::set_owf_h2_pool_carriers(0, 0);
}

/// Evicts all pooled H2 carriers matching `(server_name, server_port)` so stalled
/// connections are torn down and redialled in-place without dropping `utun`.
pub(crate) async fn reset_stalled_carriers(server_name: &str, server_port: u16) -> usize {
    let Some(reg) = REGISTRY.get() else {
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

#[cfg(test)]
pub(crate) async fn cached_tls_families(host: &str, port: u16) -> Vec<TlsFingerprint> {
    let entries = registry().entries().await;
    entries
        .into_iter()
        .filter(|(k, c)| {
            k.base.server_name.as_ref() == host && k.base.server_port == port && c.is_open()
        })
        .map(|(k, _)| k.tls)
        .collect()
}
