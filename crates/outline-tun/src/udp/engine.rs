use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use bytes::Bytes;
use tokio::sync::{Mutex, RwLock, mpsc};
use tracing::debug;

use std::net::SocketAddr;

use anyhow::Context;
use tokio::net::UdpSocket;
use tracing::{info, warn};

use super::drop_cache::{DROP_ROUTE_CACHE_CAP, DROP_ROUTE_CACHE_TTL, DropRouteCache};
use super::eviction::{FlowEvictionIndex, evict_oldest_flow, record_flow_activity};
use super::lifecycle::CloseWork;
use super::sni_cache::{SNI_ROUTE_CACHE_CAP, SNI_ROUTE_CACHE_TTL, SniRouteCache};
use super::types::{
    DirectFlowTable, DirectUdpFlowState, FlowTable, UDP_OUTBOUND_QUEUE_CAP, UdpFlowKey,
    bump_last_seen_if_current,
};
use super::wire::{IpVersion, ParsedUdpPacket, build_ipv4_udp_packet, build_ipv6_udp_packet};
use crate::atomic_counter::CounterU64;
use crate::icmp::{
    IPV4_MIN_PATH_MTU, IPV6_MIN_PATH_MTU, build_icmpv4_frag_needed, build_icmpv6_packet_too_big,
};
use crate::{SharedTunWriter, TunRoute, TunRouting};
use outline_metrics as metrics;
use outline_transport::{AbortOnDrop, OversizedUdpDatagram};
use socks5_proto::TargetAddr;

/// Upper bound for a single received UDP datagram (max UDP payload is 65 507
/// bytes; the extra slack keeps the ceiling at the IPv4 total-length limit).
/// Used to size the direct reader's receive buffer.
const MAX_UDP_DATAGRAM: usize = 65_535;

#[derive(Clone)]
pub struct TunUdpEngine {
    pub(super) inner: Arc<TunUdpEngineInner>,
}

pub(super) struct TunUdpEngineInner {
    pub(super) writer: SharedTunWriter,
    /// Dispatch resolves a flow's destination to a group manager at
    /// creation time; engine code that needs a "default" (cleanup loops,
    /// strict checks without flow context) reads `dispatch.default_group()`.
    pub(super) dispatch: TunRouting,
    pub(super) flows: FlowTable,
    /// Direct-routed flows: per-flow UDP socket + reader task.
    pub(super) direct_flows: DirectFlowTable,
    /// LRU order over `flows`, maintained incrementally so overflow eviction
    /// picks its victim in O(log n) without scanning the table or taking any
    /// other flow's lock — see [`super::eviction`].
    pub(super) eviction_index: Arc<FlowEvictionIndex<UdpFlowKey>>,
    /// The same, for `direct_flows`.
    pub(super) direct_eviction_index: Arc<FlowEvictionIndex<UdpFlowKey>>,
    pub(super) next_flow_id: CounterU64,
    pub(super) max_flows: usize,
    /// Ceiling on `flows` (the tunnelled table) alone — one carrier each, and a
    /// carrier is ~28× a direct flow in RSS. See
    /// [`crate::config::TunConfig::max_carrier_flows`]. `0` disables it, in
    /// which case only `max_flows` applies.
    pub(super) max_carrier_flows: usize,
    pub(super) idle_timeout: Duration,
    /// Async cleanup pool: flows removed from the table are sent here so
    /// `transport.close()` runs off the hot path without holding any map lock.
    pub(super) close_tx: mpsc::Sender<CloseWork>,
    /// Bounds concurrent H1 offload migrations.
    pub(super) h1_offload: Arc<tokio::sync::Semaphore>,
    /// When `false` (default), the PMTUD path refuses to advertise a path
    /// MTU below the QUIC v1 Initial-datagram minimum (1200 v4 / 1280 v6,
    /// RFC 9000 §14.1) — sending such a PTB would tell compliant QUIC
    /// stacks the destination cannot carry QUIC and silently evict them
    /// onto TCP. Operators running pure VoWiFi / IKEv2 concentrators
    /// with no QUIC clients to protect can set
    /// [`TunConfig::pmtud_emit_below_quic_initial`](crate::TunConfig)
    /// to `true` to restore the unconditional PTB emission and surface
    /// explicit PMTUD signals on every sub-1200/1280 drop.
    pub(super) pmtud_emit_below_quic_initial: bool,
    /// QUIC connection sniffing for the UDP path. See
    /// [`TunConfig::sniff_quic`](crate::TunConfig).
    pub(super) sniff_quic: bool,
    /// Route a new flow by its sniffed QUIC SNI (domain rules first, then the
    /// literal IP) instead of by IP alone. See
    /// [`TunConfig::route_by_sni`](crate::TunConfig). Implies `sniff_quic`
    /// (enforced at config load).
    pub(super) route_by_sni: bool,
    /// Domain suffixes included for QUIC sniff destination-override. See
    /// [`TunConfig::sniff_override_include`](crate::TunConfig).
    pub(super) sniff_override_include: std::sync::Arc<arc_swap::ArcSwap<Vec<Box<str>>>>,
    /// Domain suffixes excluded from QUIC sniff destination-override. See
    /// [`TunConfig::sniff_override_exclude`](crate::TunConfig).
    pub(super) sniff_override_exclude: std::sync::Arc<arc_swap::ArcSwap<Vec<Box<str>>>>,
    /// Domain sniffed per `(client, destination)` pair, consulted when a new
    /// flow's first datagram carries no ClientHello — see [`SniRouteCache`].
    /// `None` unless `route_by_sni` is on, so the feature-off path allocates
    /// nothing and never takes the lock.
    pub(super) sni_route_cache: Option<parking_lot::Mutex<SniRouteCache>>,
    /// Flows the routing table said to drop, remembered for a few seconds — see
    /// [`DropRouteCache`]. A dropped flow leaves no state behind, so without
    /// this every one of the client's follow-up datagrams re-runs the whole
    /// decision (under `route_by_sni`, a full QUIC Initial decrypt included).
    pub(super) drop_route_cache: parking_lot::Mutex<DropRouteCache>,
    /// `TUN_F_USO` accepted at attach — coalesce equal-sized downlink UDP
    /// datagrams of one flow into a `GSO_UDP_L4` super-segment on write. See
    /// [`TunConfig::uso`](crate::TunConfig).
    pub(super) udp_gso: bool,
    /// Admission gate for upstream dials (`[tun] max_concurrent_upstream_dials`),
    /// shared with the TCP engine — see `TunTcpEngineInner::dial_admission`.
    /// The uplink task keeps buffering the client's datagrams (handshake
    /// preface) while it queues for a permit. Unset = no limit.
    pub(super) dial_admission: std::sync::OnceLock<Arc<tokio::sync::Semaphore>>,
    /// Process-wide budget of live carriers (`[tun] max_carrier_flows`), shared
    /// with the TCP engine — see `TunTcpEngineInner::carrier_slots`. Before it
    /// existed the cap bound this table alone, so the two paths could add up to
    /// twice the configured ceiling. Unset (`OnceLock` empty) = no accounting.
    pub(super) carrier_slots: std::sync::OnceLock<Arc<crate::carrier_slots::CarrierSlots>>,
    /// UDP port treated as IPsec NAT-T (default 4500, overridable in tests).
    pub(super) ipsec_nat_t_port: u16,
    /// Interval after which an idle direct IPsec NAT-T flow emits RFC 3948 §2.3
    /// NAT-keepalive (`0xff`). Zero disables keepalive emission.
    pub(super) ipsec_nat_keepalive_interval: Duration,
    /// Idle timeout applied to direct `ipsec_bypass` (UDP 500/4500) flows so
    /// long modem Doze gaps survive without inflating the general UDP timeout.
    pub(super) ipsec_idle_timeout: Duration,
}

/// RFC 3948 §2.3 NAT-keepalive payload sent on idle IPsec NAT-T (UDP 4500)
/// direct flows so intermediate NAT/conntrack tables keep the outer port
/// mapping alive even when the handset modem pauses DPD in Doze mode.
const IPSEC_NAT_KEEPALIVE_PAYLOAD: [u8; 1] = [0xff];
const DEFAULT_IPSEC_NAT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(20);
const DEFAULT_IPSEC_IDLE_TIMEOUT: Duration = Duration::from_secs(3600);

/// RAII gauge guard for direct IPsec NAT-T flows that emulate RFC 3948
/// keepalive (`0xff`). Lives inside the flow's `AbortOnDrop` sender task so
/// `outline_ws_tun_ipsec_nat_keepalive_flows_active` stays balanced on every
/// teardown path (idle timeout, eviction, engine drop).
struct IpsecNatKeepaliveGuard {
    label: std::sync::Arc<str>,
}

impl IpsecNatKeepaliveGuard {
    fn new(client_ip: std::net::IpAddr) -> Self {
        Self {
            label: metrics::acquire_tun_ipsec_nat_keepalive_slot(client_ip),
        }
    }
}

impl Drop for IpsecNatKeepaliveGuard {
    fn drop(&mut self) {
        metrics::release_tun_ipsec_nat_keepalive_slot(&self.label);
    }
}

// The ceiling that used to live here as `tunnelled_flow_cap` now belongs to the
// budget shared with the TCP engine — `crate::carrier_slots::carrier_flow_cap`,
// resolved once in `spawn_tun_loop`. Keeping a second copy of the rule here
// would let the two paths disagree about what the cap means, which is the bug
// this replaced: the cap bound this table alone while tunnelled TCP flows went
// uncounted.

impl TunUdpEngine {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        writer: SharedTunWriter,
        dispatch: TunRouting,
        max_flows: usize,
        max_carrier_flows: usize,
        idle_timeout: Duration,
        pmtud_emit_below_quic_initial: bool,
        sniff_quic: bool,
        route_by_sni: bool,
        sniff_override_include: std::sync::Arc<arc_swap::ArcSwap<Vec<Box<str>>>>,
        sniff_override_exclude: std::sync::Arc<arc_swap::ArcSwap<Vec<Box<str>>>>,
        udp_gso: bool,
    ) -> Self {
        Self::new_inner(
            writer,
            dispatch,
            max_flows,
            max_carrier_flows,
            idle_timeout,
            pmtud_emit_below_quic_initial,
            sniff_quic,
            route_by_sni,
            sniff_override_include,
            sniff_override_exclude,
            udp_gso,
            crate::routing::IPSEC_NAT_T_PORT,
            DEFAULT_IPSEC_NAT_KEEPALIVE_INTERVAL,
            DEFAULT_IPSEC_IDLE_TIMEOUT,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_ipsec_params_for_tests(
        writer: SharedTunWriter,
        dispatch: TunRouting,
        max_flows: usize,
        max_carrier_flows: usize,
        idle_timeout: Duration,
        pmtud_emit_below_quic_initial: bool,
        sniff_quic: bool,
        route_by_sni: bool,
        sniff_override_include: std::sync::Arc<arc_swap::ArcSwap<Vec<Box<str>>>>,
        sniff_override_exclude: std::sync::Arc<arc_swap::ArcSwap<Vec<Box<str>>>>,
        udp_gso: bool,
        ipsec_nat_t_port: u16,
        ipsec_nat_keepalive_interval: Duration,
        ipsec_idle_timeout: Duration,
    ) -> Self {
        Self::new_inner(
            writer,
            dispatch,
            max_flows,
            max_carrier_flows,
            idle_timeout,
            pmtud_emit_below_quic_initial,
            sniff_quic,
            route_by_sni,
            sniff_override_include,
            sniff_override_exclude,
            udp_gso,
            ipsec_nat_t_port,
            ipsec_nat_keepalive_interval,
            ipsec_idle_timeout,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_inner(
        writer: SharedTunWriter,
        dispatch: TunRouting,
        max_flows: usize,
        max_carrier_flows: usize,
        idle_timeout: Duration,
        pmtud_emit_below_quic_initial: bool,
        sniff_quic: bool,
        route_by_sni: bool,
        sniff_override_include: std::sync::Arc<arc_swap::ArcSwap<Vec<Box<str>>>>,
        sniff_override_exclude: std::sync::Arc<arc_swap::ArcSwap<Vec<Box<str>>>>,
        udp_gso: bool,
        ipsec_nat_t_port: u16,
        ipsec_nat_keepalive_interval: Duration,
        ipsec_idle_timeout: Duration,
    ) -> Self {
        let close_queue_cap = max_flows.saturating_add(max_carrier_flows).max(1024);
        let (close_tx, close_rx) = mpsc::channel(close_queue_cap);
        let engine = Self {
            inner: Arc::new(TunUdpEngineInner {
                writer,
                dispatch,
                flows: Arc::new(RwLock::new(HashMap::new())),
                direct_flows: Arc::new(RwLock::new(HashMap::new())),
                eviction_index: Arc::new(FlowEvictionIndex::new()),
                direct_eviction_index: Arc::new(FlowEvictionIndex::new()),
                next_flow_id: CounterU64::new(1),
                max_flows,
                max_carrier_flows,
                idle_timeout,
                close_tx,
                h1_offload: Arc::new(tokio::sync::Semaphore::new(
                    crate::h1_offload::H1_OFFLOAD_MAX_IN_FLIGHT,
                )),
                pmtud_emit_below_quic_initial,
                sniff_quic,
                route_by_sni,
                sniff_override_include,
                sniff_override_exclude,
                sni_route_cache: route_by_sni.then(|| {
                    parking_lot::Mutex::new(SniRouteCache::new(
                        SNI_ROUTE_CACHE_CAP,
                        SNI_ROUTE_CACHE_TTL,
                    ))
                }),
                drop_route_cache: parking_lot::Mutex::new(DropRouteCache::new(
                    DROP_ROUTE_CACHE_CAP,
                    DROP_ROUTE_CACHE_TTL,
                )),
                udp_gso,
                dial_admission: std::sync::OnceLock::new(),
                carrier_slots: std::sync::OnceLock::new(),
                ipsec_nat_t_port,
                ipsec_nat_keepalive_interval,
                ipsec_idle_timeout,
            }),
        };
        engine.spawn_cleanup_loop();
        engine.spawn_cleanup_pool(close_rx);
        engine
    }

    /// Install the process-wide upstream-dial admission semaphore (shared with
    /// the TCP engine). Called once at engine wiring, before any traffic;
    /// never called when the limit is disabled.
    pub(crate) fn set_dial_admission(&self, semaphore: Arc<tokio::sync::Semaphore>) {
        let _ = self.inner.dial_admission.set(semaphore);
    }

    /// Install the process-wide carrier-slot budget (shared with the TCP
    /// engine). Called once at engine wiring, before any traffic.
    pub(crate) fn set_carrier_slots(&self, slots: Arc<crate::carrier_slots::CarrierSlots>) {
        let _ = self.inner.carrier_slots.set(slots);
    }

    pub(crate) async fn handle_packet(&self, packet: ParsedUdpPacket) -> Result<()> {
        let remote_target = super::ip_to_target(packet.destination_ip, packet.destination_port);
        let key = UdpFlowKey {
            version: packet.version,
            local_ip: packet.source_ip,
            local_port: packet.source_port,
            remote_ip: packet.destination_ip,
            remote_port: packet.destination_port,
        };

        // Check if this is an existing direct flow first. Clone the Arc
        // under a short read-lock, then operate on the per-flow Mutex so
        // concurrent packets on other flows are not serialised.
        let direct_flow = {
            let guard = self.inner.direct_flows.read().await;
            guard.get(&key).map(Arc::clone)
        };
        if let Some(flow_handle) = direct_flow {
            let outbound_tx = {
                let mut flow = flow_handle.lock().await;
                flow.last_seen = Instant::now();
                record_flow_activity(&self.inner.direct_eviction_index, &key, &mut *flow);
                flow.outbound_tx.clone()
            };
            // Hand the datagram to the flow's queue and return: the send itself
            // is awaited by the flow's sender task. A direct flow has no
            // carrier to push back — its only back-pressure is the kernel's,
            // and `send_to` parks on a full `SO_SNDBUF` / congested qdisc for
            // however long a slow egress needs. Awaited here, that parked every
            // other flow's packets behind this one, which is exactly what the
            // tunnelled path's queue exists to prevent. Ordering within the
            // flow is preserved (single queue, single sender).
            super::lifecycle::queue_client_datagram(&outbound_tx, Bytes::from(packet.payload));
            return Ok(());
        }

        // Existing tunnelled flow: hand the raw datagram to its outbound queue
        // and return immediately. The per-flow uplink task drains the queue and
        // awaits the carrier send on its own task, so carrier back-pressure
        // never reaches this shared read-loop — the decoupling point that stops
        // a slow/parked carrier from head-of-line-blocking every other flow.
        // Strict-active migration is handled by the uplink task and the
        // downlink reader, not on this hot path.
        if let Some(handle) = self.inner.flows.read().await.get(&key).map(Arc::clone) {
            let outbound_tx = {
                let mut flow = handle.lock().await;
                flow.last_seen = Instant::now();
                record_flow_activity(&self.inner.eviction_index, &key, &mut *flow);
                flow.outbound_tx.clone()
            };
            super::lifecycle::queue_client_datagram(&outbound_tx, Bytes::from(packet.payload));
            return Ok(());
        }

        // Neither table knows this 5-tuple. Before paying for a fresh decision,
        // check whether we already took one and it was "drop": that outcome
        // stores no flow state, so the client (which is never told) keeps
        // sending and every datagram would otherwise re-run the full resolve —
        // and, under SNI-routing, a complete QUIC Initial decrypt per datagram,
        // which a blocked client's PTO retransmissions repeat for seconds.
        if self.drop_route_is_remembered(&key) {
            return Ok(());
        }

        // New flow. When SNI-routing is on we sniff the QUIC Initial up-front
        // so the recovered domain can steer the route (domain rules first, IP
        // fallback); that same sniff result also drives destination-override
        // framing, so a flow is sniffed at most once. A datagram with no
        // ClientHello falls back to the domain remembered for this
        // `(client, destination)` pair, which keeps a QUIC connection whose
        // flow was torn down mid-session on its original route. When off we
        // keep the legacy order: route purely by IP, and sniff only inside the
        // Group arm for framing — so a flow that resolves to Direct/Drop never
        // pays the QUIC-decrypt cost.
        let presniffed: Option<Option<TargetAddr>> = if self.inner.route_by_sni {
            Some(self.sniffed_or_remembered_domain(&key, &packet.payload))
        } else {
            None
        };
        let route = match presniffed.as_ref() {
            Some(override_target) => {
                let sni_host = override_target.as_ref().and_then(|t| match t {
                    TargetAddr::Domain(host, _) => Some(host.as_str()),
                    _ => None,
                });
                self.inner.dispatch.resolve_udp_sni(sni_host, &remote_target).await
            },
            None => self.inner.dispatch.resolve_udp(&remote_target).await,
        };
        match route {
            TunRoute::Direct { fwmark, dscp } => {
                self.handle_direct_packet(
                    key,
                    &remote_target,
                    Bytes::from(packet.payload),
                    outline_net::SocketMark::new(fwmark, dscp),
                )
                .await
            },
            TunRoute::Drop { reason } => {
                self.remember_dropped_route(&key);
                debug!(target = %remote_target, reason, "TUN UDP route: dropping flow");
                Ok(())
            },
            TunRoute::Group { manager, .. } => {
                // Connection sniffing for destination-override framing: pin the
                // flow to the sniffed domain so the exit resolves it. Reuse the
                // up-front sniff when SNI-routing already ran it; otherwise sniff
                // now (legacy path). Then register the flow and hand off to its
                // uplink task, which dials the carrier off this read-loop
                // (buffering datagrams meanwhile) instead of dialling inline.
                let override_target = match presniffed {
                    Some(sniffed) => sniffed,
                    None => self.sniff_quic_override(&packet.payload, key.remote_port),
                };
                self.spawn_tunnel_flow(key, &manager, override_target, Bytes::from(packet.payload))
                    .await;
                Ok(())
            },
        }
    }

    /// Whether this 5-tuple was resolved to `Drop` recently enough — and under
    /// the routing rules still in force — for the verdict to stand without
    /// re-deciding. See [`DropRouteCache`] for why the memory is short-lived
    /// and version-tagged.
    fn drop_route_is_remembered(&self, key: &UdpFlowKey) -> bool {
        self.inner.drop_route_cache.lock().is_dropped(
            key,
            self.inner.dispatch.routing_version(),
            Instant::now(),
        )
    }

    /// Remember that this 5-tuple resolves to `Drop`, so the client's follow-up
    /// datagrams are discarded without re-running sniff + resolve.
    fn remember_dropped_route(&self, key: &UdpFlowKey) {
        self.inner.drop_route_cache.lock().remember(
            key,
            self.inner.dispatch.routing_version(),
            Instant::now(),
        );
    }

    /// Destination domain for a new SNI-routed flow: the SNI carried by this
    /// datagram's QUIC Initial, or — when there is none to sniff — the domain
    /// remembered for the same `(client, destination)` pair.
    ///
    /// Only a QUIC Initial carries a ClientHello, so a flow torn down while
    /// its connection is still live (idle eviction, carrier read error,
    /// `max_flows` eviction) is recreated from a Short Header and has nothing
    /// to sniff. Resolving that by literal IP would hand a live QUIC
    /// connection to a different exit — or drop it — mid-session, because the
    /// domain rule that picked the original route no longer applies. The
    /// recalled domain drives both the route and the destination-override
    /// framing, exactly as the original sniff did.
    ///
    /// Only called with `route_by_sni` on; the memory is bounded and
    /// invalidated by routing-table version (see [`SniRouteCache`]).
    fn sniffed_or_remembered_domain(&self, key: &UdpFlowKey, payload: &[u8]) -> Option<TargetAddr> {
        let table_version = self.inner.dispatch.routing_version();
        let now = Instant::now();
        let cache = self.inner.sni_route_cache.as_ref();
        match self.sniff_quic_override(payload, key.remote_port) {
            Some(TargetAddr::Domain(host, port)) => {
                if let Some(cache) = cache {
                    cache.lock().remember(key, &host, table_version, now);
                }
                Some(TargetAddr::Domain(host, port))
            },
            // `sniff_quic_override` only ever yields a domain; anything else
            // is passed through untouched rather than assumed unreachable.
            Some(other) => Some(other),
            None => {
                let host = cache?.lock().recall(key, table_version, now)?;
                metrics::record_tun_udp_sniff("recalled");
                debug!(
                    host = %host,
                    port = key.remote_port,
                    "TUN UDP sniff: reusing domain remembered for this client/destination pair"
                );
                Some(TargetAddr::Domain(host.to_string(), key.remote_port))
            },
        }
    }

    /// Connection sniffing for the UDP path: if QUIC sniffing is enabled and
    /// `payload` is a QUIC Initial whose ClientHello carries an SNI, return a
    /// `TargetAddr::Domain` for `remote_port`. Returns `None` otherwise — most
    /// first datagrams (DNS, STUN, plain UDP) are not QUIC Initials, so
    /// `NotMatched` stays uncounted to keep the metric low-cardinality.
    ///
    /// `Incomplete` *is* counted, under its own label: it means the datagram
    /// decrypted as an Initial but its ClientHello spans several datagrams
    /// (post-quantum key shares — ML-KEM — routinely push it past one), which
    /// no amount of retrying recovers here because only the first datagram is
    /// ever inspected. Such a flow silently routes by literal IP instead of by
    /// SNI, so the share of clients that path affects has to be observable
    /// rather than folded into the (uncounted) not-a-QUIC-Initial case.
    fn sniff_quic_override(&self, payload: &[u8], remote_port: u16) -> Option<TargetAddr> {
        if !self.inner.sniff_quic {
            return None;
        }
        match crate::quic_sniff::sniff_quic_sni(payload) {
            crate::sniff::SniffOutcome::Found(host) => {
                let include = self.inner.sniff_override_include.load();
                let exclude = self.inner.sniff_override_exclude.load();
                if !crate::sniff::should_override_host(&host, &include, &exclude) {
                    metrics::record_tun_udp_sniff("excluded");
                    debug!(host, "TUN UDP sniff: QUIC host excluded from override, framing by IP");
                    return None;
                }
                metrics::record_tun_udp_sniff("override");
                debug!(
                    host,
                    port = remote_port,
                    "TUN UDP sniff: QUIC destination overridden to domain"
                );
                Some(TargetAddr::Domain(host, remote_port))
            },
            crate::sniff::SniffOutcome::Incomplete => {
                metrics::record_tun_udp_sniff("incomplete");
                debug!(
                    port = remote_port,
                    "TUN UDP sniff: QUIC ClientHello spans multiple datagrams, framing by IP"
                );
                None
            },
            crate::sniff::SniffOutcome::NotMatched => None,
        }
    }

    /// Send an ICMP "Fragmentation Needed" (IPv4) or ICMPv6 "Packet Too
    /// Big" reply to the sender of a UDP datagram that was just dropped by
    /// the transport for being too large. Without this the client has no
    /// way to learn the effective tunnel MTU and keeps retransmitting the
    /// same oversize payload (real-world breakage: VoWiFi IKE_AUTH with
    /// certificates, first seen over the since-removed raw-QUIC uplink).
    ///
    /// Throttled per-flow to one PTB every [`Self::PTB_THROTTLE`] — RFC
    /// 4443 §2.4(f) makes this mandatory for ICMPv6 and RFC 1812 §4.3.2.8
    /// strongly recommends it for IPv4. Bursts of oversize sends (e.g.
    /// IKE retransmits) thus produce one PTB per second per flow, which is
    /// enough for the sender's PMTUD logic to react.
    ///
    /// Suppressed entirely when the transport's reported limit sits below
    /// QUIC v1's minimum Initial-datagram floor (1200 v4 / 1280 v6, RFC
    /// 9000 §14.1). A PTB advertising a path MTU below that floor tells
    /// well-behaved QUIC clients that the destination cannot carry QUIC at
    /// all; they comply by disabling QUIC for the destination and falling
    /// back to TCP — the opposite of what an operator carrying real QUIC
    /// traffic (YouTube, Google services, …) wants. The PMTUD machinery
    /// stays useful for legitimate path-MTU drops higher up (VoWiFi
    /// IKE_AUTH with certificates, GRE / IPsec encapsulation overhead,
    /// ~1300–1450 byte budgets); only the sub-QUIC-floor range is muted.
    ///
    /// The suppression is operator-overridable via
    /// [`TunConfig::pmtud_emit_below_quic_initial`](crate::TunConfig);
    /// setting it to `true` restores the unconditional PTB emission for
    /// deployments that prefer explicit PMTUD signalling on every
    /// sub-1200/1280 drop (e.g. pure VoWiFi / IKE concentrators with no
    /// QUIC traffic to protect).
    ///
    /// Best-effort: any failure (writer error, malformed parsed packet) is
    /// logged at `debug!` and swallowed — the drop is already classified
    /// by the caller, the metric is already incremented at the transport
    /// boundary, and we must not turn an oversize drop into a hard error.
    pub(super) async fn emit_pmtud_after_oversize_drop(
        &self,
        key: &UdpFlowKey,
        error: &anyhow::Error,
    ) {
        let limit = error
            .chain()
            .find_map(|e| e.downcast_ref::<OversizedUdpDatagram>().map(|o| o.limit));
        if !should_emit_ptb_for_limit(limit, key.version, self.inner.pmtud_emit_below_quic_initial)
        {
            return;
        }
        if !self.claim_ptb_emission_slot(key).await {
            return;
        }
        if let Err(err) = self.write_pmtud_packet(key, limit).await {
            debug!(
                error = %format!("{err:#}"),
                "failed to emit ICMP PTB after TUN UDP oversize drop"
            );
        }
    }

    /// Minimum interval between PTBs synthesised for the same flow. Aligned
    /// with the Linux `net.ipv4.icmp_ratelimit` default (1000 ms).
    const PTB_THROTTLE: Duration = Duration::from_secs(1);

    /// Returns `true` if the caller is allowed to synthesise a PTB for the
    /// flow at `key` right now, and atomically records the new emission
    /// timestamp on the flow. Returns `false` if the previous PTB was sent
    /// within [`Self::PTB_THROTTLE`], or if the flow no longer exists.
    ///
    /// Returning `false` on a missing flow is deliberate: with no flow
    /// state we have no place to keep the throttle, and a flow that just
    /// disappeared from the table is racing against the cleanup path
    /// anyway — letting the PTB go unthrottled there would defeat the
    /// rate-limit during teardown bursts.
    async fn claim_ptb_emission_slot(&self, key: &UdpFlowKey) -> bool {
        let handle = self.inner.flows.read().await.get(key).map(Arc::clone);
        let Some(handle) = handle else {
            return false;
        };
        let mut flow = handle.lock().await;
        let now = Instant::now();
        if !should_emit_ptb_now(flow.last_ptb_sent, now, Self::PTB_THROTTLE) {
            return false;
        }
        flow.last_ptb_sent = Some(now);
        true
    }

    async fn write_pmtud_packet(&self, key: &UdpFlowKey, limit: Option<usize>) -> Result<()> {
        // The offending datagram's 5-tuple lives entirely in the flow key
        // (local = client source, remote = destination), so the PTB is rebuilt
        // from the key — the pump no longer holds the parsed packet.
        let icmp = match (key.version, key.local_ip, key.remote_ip) {
            (IpVersion::V4, std::net::IpAddr::V4(client_ip), std::net::IpAddr::V4(remote_ip)) => {
                // Re-synthesise just the IP+UDP header of the offending
                // packet (no payload bytes are needed for socket matching:
                // RFC 1812 only requires the 8-byte UDP header).
                let original = build_ipv4_udp_packet(
                    client_ip,
                    remote_ip,
                    key.local_port,
                    key.remote_port,
                    &[],
                )?;
                let mtu = limit
                    .map(|l| u16::try_from(l).unwrap_or(u16::MAX))
                    .unwrap_or(IPV4_MIN_PATH_MTU);
                build_icmpv4_frag_needed(mtu, &original)?
            },
            (IpVersion::V6, std::net::IpAddr::V6(client_ip), std::net::IpAddr::V6(remote_ip)) => {
                let original = build_ipv6_udp_packet(
                    client_ip,
                    remote_ip,
                    key.local_port,
                    key.remote_port,
                    &[],
                )?;
                let mtu = limit
                    .map(|l| u32::try_from(l).unwrap_or(u32::MAX))
                    .unwrap_or(IPV6_MIN_PATH_MTU as u32);
                build_icmpv6_packet_too_big(mtu, &original)?
            },
            _ => return Ok(()),
        };
        self.inner
            .writer
            .write_packet_or_report(icmp, |error| {
                debug!(
                    error = %format!("{error:#}"),
                    "failed to emit ICMP PTB after TUN UDP oversize drop"
                );
            })
            .await
    }

    /// Handle the first packet of a flow that resolved to `via = "direct"`:
    /// open a plain UDP socket, spawn the flow's sender task (which owns every
    /// `send_to` for this flow) and a response reader that writes synthetic
    /// IP+UDP packets back into the TUN device, then queue `first_payload`.
    ///
    /// Nothing here awaits the socket: the send runs on the flow's own task,
    /// mirroring the tunnelled path, so a slow egress cannot park the shared
    /// TUN read-loop.
    async fn handle_direct_packet(
        &self,
        key: UdpFlowKey,
        remote_target: &TargetAddr,
        first_payload: Bytes,
        mark: outline_net::SocketMark,
    ) -> Result<()> {
        let target_addr = SocketAddr::new(key.remote_ip, key.remote_port);
        let bind_addr = match key.remote_ip {
            std::net::IpAddr::V4(_) => {
                SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
            },
            std::net::IpAddr::V6(_) => {
                SocketAddr::new(std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
            },
        };
        let std_sock = outline_net::bind_udp_socket_direct(bind_addr, mark).with_context(|| {
            format!("failed to bind direct UDP socket for TUN flow to {remote_target}")
        })?;
        let sock = Arc::new(UdpSocket::from_std(std_sock)?);

        let flow_id = self
            .inner
            .next_flow_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let now = Instant::now();

        // Sender task: the sole owner of this flow's `send_to`. It drains the
        // bounded outbound queue the read-loop feeds, so kernel back-pressure
        // parks this task instead of the shared read-loop. A send error is the
        // flow's own problem (an unroutable destination, a firewall rejection)
        // and is counted here rather than reported back to the read-loop as if
        // the loop had failed — the tunnelled path treats its carrier errors
        // the same way.
        let src_ip = key.local_ip;
        let ipsec_bypass = self.inner.dispatch.ipsec_bypass();
        let is_nat_t = ipsec_bypass && key.remote_port == self.inner.ipsec_nat_t_port;
        let is_ipsec = is_nat_t || (ipsec_bypass && crate::routing::is_ipsec_port(key.remote_port));
        let nat_keepalive = (is_nat_t && !self.inner.ipsec_nat_keepalive_interval.is_zero())
            .then_some(self.inner.ipsec_nat_keepalive_interval);
        let flow_idle_timeout =
            is_ipsec.then(|| self.inner.ipsec_idle_timeout.max(self.inner.idle_timeout));

        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Bytes>(UDP_OUTBOUND_QUEUE_CAP);
        let sender_sock = Arc::clone(&sock);
        // Direct flows carry constant `(direct, direct)` labels; resolve the
        // uplink datagram+byte counters once for the sender's lifetime.
        let up_counters = metrics::direct_udp_counters("up");
        let keepalive_guard = nat_keepalive.map(|_| IpsecNatKeepaliveGuard::new(key.local_ip));
        let sender = AbortOnDrop::new(tokio::spawn(async move {
            let keepalive_label = keepalive_guard.as_ref().map(|g| std::sync::Arc::clone(&g.label));
            let _keepalive_guard = keepalive_guard;
            loop {
                let payload = match nat_keepalive {
                    Some(interval) => {
                        match tokio::time::timeout(interval, outbound_rx.recv()).await {
                            Ok(Some(payload)) => payload,
                            Ok(None) => break,
                            Err(_) => {
                                match sender_sock
                                    .send_to(&IPSEC_NAT_KEEPALIVE_PAYLOAD, target_addr)
                                    .await
                                {
                                    Ok(_) => {
                                        if let Some(ref label) = keepalive_label {
                                            metrics::record_tun_ipsec_nat_keepalive_packet(label);
                                        }
                                    },
                                    Err(error) => {
                                        debug!(
                                            error = %error,
                                            target = %target_addr,
                                            "direct TUN UDP IPsec NAT-keepalive send failed"
                                        );
                                    },
                                }
                                continue;
                            },
                        }
                    },
                    None => match outbound_rx.recv().await {
                        Some(payload) => payload,
                        None => break,
                    },
                };
                match sender_sock.send_to(&payload, target_addr).await {
                    Ok(sent) => up_counters.record(sent),
                    Err(error) => {
                        metrics::record_tun_udp_forward_error("direct_send_error");
                        debug!(
                            error = %error,
                            target = %target_addr,
                            "direct TUN UDP send failed"
                        );
                    },
                }
            }
        }));

        // Spawn a reader task that receives responses on this socket and writes
        // them as synthetic IP+UDP packets back into the TUN device.
        let reader_sock = Arc::clone(&sock);
        let writer = self.inner.writer.clone();
        let reader_key = key.clone();
        let direct_flows = Arc::clone(&self.inner.direct_flows);
        let direct_eviction_index = Arc::clone(&self.inner.direct_eviction_index);
        // Direct flows carry constant `(direct, direct)` labels; resolve the
        // downlink datagram+byte counters once for the reader's lifetime.
        let down_counters = metrics::direct_udp_counters("down");
        let reader = AbortOnDrop::new(tokio::spawn(async move {
            // One receive buffer for the reader's lifetime, allocated lazily on
            // the first datagram: a flow that never receives anything still
            // costs nothing, and a flow that does stops paying a 64 KiB
            // allocation per datagram (`clear` keeps the capacity, so only the
            // first datagram allocates). The datagram is copied straight into
            // the response packet, so nothing outlives the iteration and
            // steady-state memory is one buffer per *receiving* flow rather
            // than one per in-flight datagram. Sized for the largest possible
            // UDP datagram because a short receive buffer would silently
            // truncate a big one.
            let mut buf: Vec<u8> = Vec::new();
            loop {
                // Park on readiness first — `try_recv_buf_from` fills the spare
                // capacity without zeroing it, avoiding a 64 KiB memset per
                // datagram.
                if reader_sock.readable().await.is_err() {
                    break;
                }
                buf.clear();
                buf.reserve(MAX_UDP_DATAGRAM);
                let (len, src_addr) = match reader_sock.try_recv_buf_from(&mut buf) {
                    Ok(v) => v,
                    Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(_) => break,
                };
                let src_target = socks5_proto::socket_addr_to_target(src_addr);
                let response_packet = match super::wire::build_response_packet(
                    reader_key.version,
                    &src_target,
                    reader_key.local_ip,
                    reader_key.local_port,
                    &buf[..len],
                ) {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                down_counters.record(len);
                if writer.write_packet(&response_packet).await.is_err() {
                    break;
                }
                metrics::record_tun_packet(
                    "down",
                    super::ip_family_from_version(reader_key.version),
                    "accepted",
                );
                // Update last_seen on the flow. Read-lock to clone the Arc,
                // then per-flow Mutex — does not block other flows' I/O.
                bump_last_seen_if_current(
                    &direct_flows,
                    &direct_eviction_index,
                    &reader_key,
                    flow_id,
                )
                .await;
            }
        }));

        // Ship the first datagram through the same queue as every later one, so
        // ordering holds from the very first packet and the read-loop never
        // awaits a send even while opening the flow.
        super::lifecycle::queue_client_datagram(&outbound_tx, first_payload);

        let state = Arc::new(Mutex::new(DirectUdpFlowState {
            id: flow_id,
            outbound_tx,
            _sender: sender,
            _reader: reader,
            created_at: now,
            last_seen: now,
            eviction_indexed_at: now,
            idle_timeout: flow_idle_timeout,
        }));
        // Bound the direct flow table the same way `spawn_tunnel_flow` bounds
        // the tunnelled `flows` table: on overflow, evict the least-recently-seen
        // flow so a UDP storm to direct-routed destinations cannot grow the
        // table (and its per-flow sockets and reader tasks) without limit. The
        // victim comes from the LRU index, so the write-lock is held for an
        // O(log n) pop instead of a full scan that locks every live flow.
        let mut evicted_flow = None;
        {
            let mut guard = self.inner.direct_flows.write().await;
            if guard.len() >= self.inner.max_flows
                && let Some((_, evicted)) =
                    evict_oldest_flow(&mut guard, &self.inner.direct_eviction_index)
            {
                evicted_flow = Some(evicted);
            }
            guard.insert(key.clone(), state);
            self.inner.direct_eviction_index.upsert(key, flow_id, now);
        }
        if let Some(flow) = evicted_flow {
            // Logged after the write-lock is released: the victim's own lock may
            // be held by its reader task mid-write.
            {
                let snapshot = flow.lock().await;
                warn!(
                    evicted_flow_id = snapshot.id,
                    max_flows = self.inner.max_flows,
                    "evicted oldest direct TUN UDP flow due to flow table limit"
                );
            }
            self.enqueue_close_direct(flow, "evicted");
        }

        // The uplink datagram+byte counters are recorded by the sender task
        // once the datagram is actually on the wire.
        metrics::record_tun_flow_created(metrics::DIRECT_GROUP_LABEL, metrics::DIRECT_UPLINK_LABEL);
        info!(
            flow_id,
            src = %src_ip,
            target = %remote_target,
            "created direct TUN UDP flow"
        );
        Ok(())
    }
}

/// Decide whether a PTB may be emitted at `now`, given the previous emission
/// timestamp (`None` ⇒ this is the first PTB for the flow) and the configured
/// throttle interval. Extracted so the rate-limit policy can be unit-tested
/// independently of the async flow-table machinery.
pub(crate) fn should_emit_ptb_now(
    previous: Option<Instant>,
    now: Instant,
    throttle: Duration,
) -> bool {
    match previous {
        None => true,
        Some(prev) => now.saturating_duration_since(prev) >= throttle,
    }
}

/// Smallest UDP-payload size a QUIC v1 endpoint is willing to use for an
/// Initial datagram (RFC 9000 §14.1). A PTB that advertises a path MTU
/// below this floor signals "the path cannot carry QUIC" to a compliant
/// stack — yielding the QUIC-disabled TCP fallback we want to avoid.
const QUIC_MIN_INITIAL_PAYLOAD_V4: usize = 1200;
/// IPv6 endpoints follow the IPv6 minimum link MTU (RFC 9000 §14.1
/// references RFC 8200): 1280 bytes for the IP packet as a whole.
const QUIC_MIN_INITIAL_PAYLOAD_V6: usize = 1280;

/// Decide whether a PTB may be synthesised for an oversize-dropped UDP flow
/// given the transport's reported size `limit`, the flow's IP version, and
/// the operator's `emit_below_quic_initial` preference.
///
/// With `emit_below_quic_initial = false` (the default, mirroring
/// [`TunConfig::pmtud_emit_below_quic_initial`](crate::TunConfig)) the
/// function returns `false` for limits below the QUIC v1
/// Initial-datagram minimum for that family — a PTB advertising
/// sub-minimum MTU would push compliant QUIC clients off UDP onto TCP,
/// the opposite of what an operator carrying real QUIC traffic wants.
///
/// With `emit_below_quic_initial = true` the suppression is disabled
/// and every drop with a known limit becomes eligible for a PTB — the
/// pre-suppression behaviour, suitable for VoWiFi / IKE-only
/// deployments that have no QUIC clients to protect.
///
/// `limit == None` is permissive regardless of the flag: without an
/// explicit transport budget we cannot prove the minimum is violated,
/// and suppressing all PTBs in that case would hide legitimate PMTUD
/// signals on transports that do not surface a size.
pub(crate) fn should_emit_ptb_for_limit(
    limit: Option<usize>,
    version: IpVersion,
    emit_below_quic_initial: bool,
) -> bool {
    let Some(limit) = limit else {
        return true;
    };
    if emit_below_quic_initial {
        return true;
    }
    let minimum = match version {
        IpVersion::V4 => QUIC_MIN_INITIAL_PAYLOAD_V4,
        IpVersion::V6 => QUIC_MIN_INITIAL_PAYLOAD_V6,
    };
    limit >= minimum
}
