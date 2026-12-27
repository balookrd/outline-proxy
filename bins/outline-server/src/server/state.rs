//! Shared application state used by the XHTTP/OWF server.

use std::{collections::BTreeMap, sync::Arc};

use arc_swap::ArcSwap;
use tokio::sync::Semaphore;

use crate::{
    crypto::{SessionKeyCache, UserKey},
    metrics::Metrics,
    outbound::OutboundIpv6,
    protocol::vless::VlessUser,
};

use super::auth::RootAuthRateLimiter;
use super::cluster::ClusterCtx;
use super::dns_cache::DnsCache;
use super::nat::NatTable;
use super::outbound_filter::OutboundFilter;
use super::peer_user_cache::PeerUserCache;
use super::replay::ReplayStore;
use super::resumption::OrphanRegistry;
use super::salt_replay::SaltReplayStore;
use super::transport::{
    HttpFallbackContext, OwfH1Registry, OwfRoute, UdpServerCtx, VlessWsServerCtx, WsTcpServerCtx,
    XhttpRegistry, XhttpRegistryLimits,
};

/// Per-path XHTTP/OWF route tables.
pub(super) struct RouteRegistry {
    /// XHTTP-VLESS routes, keyed by base path (the `{id}` capture
    /// is appended at axum/h3 routing time).
    pub(super) xhttp_vless: Arc<BTreeMap<String, Arc<VlessTransportRoute>>>,
    /// XHTTP-Shadowsocks routes, keyed by base path.
    pub(super) xhttp_ss: Arc<BTreeMap<String, Arc<TransportRoute>>>,
    /// XHTTP-Shadowsocks UDP routes, keyed by base path. Separate from
    /// `xhttp_ss` (the TCP path).
    pub(super) xhttp_ss_udp: Arc<BTreeMap<String, Arc<TransportRoute>>>,
    /// OWF (`Outline Wire Format`) `stream-one` routes, keyed by path.
    pub(super) owf: Arc<BTreeMap<String, Arc<OwfRoute>>>,
}

/// Snapshot of live routing state that control-plane mutations swap atomically.
///
/// Handlers do `state.routes.load_full()` once per request to obtain an
/// `Arc<RouteRegistry>`, then look up the path inside. Updates publish a new
/// `RouteRegistry` via `store`, so in-flight requests keep seeing the prior
/// snapshot — no reader ever sees a torn view.
pub(super) type RoutesSnapshot = Arc<ArcSwap<RouteRegistry>>;

/// Snapshot of the HTTP Basic Auth user set. Same atomic-swap pattern as
/// [`RoutesSnapshot`]; mutations rebuild the slice and publish it.
pub(super) type AuthUsersSnapshot = Arc<ArcSwap<UserKeySlice>>;

/// Newtype wrapper so `ArcSwap` can hold what logically is `Arc<[UserKey]>`.
pub(super) struct UserKeySlice(pub Arc<[UserKey]>);

/// UDP-only services. Not touched by the TCP path.
pub(super) struct UdpServices {
    pub(super) nat_table: Arc<NatTable>,
    pub(super) replay_store: Arc<ReplayStore>,
    /// Process-wide semaphore limiting concurrent UDP relay tasks across all
    /// sessions. `None` means no global cap is enforced.
    pub(super) relay_semaphore: Option<Arc<Semaphore>>,
}

/// Process-wide services shared by every transport handler.
///
/// The shared `metrics` / `dns_cache` / `outbound_ipv6` / `orphan_registry`
/// / `outbound_filter` / `salt_replay_store` live here directly, so XHTTP and
/// OWF reach them without the WebSocket `*ServerCtx` wrappers. The relay
/// engines still take a concrete `*ServerCtx`, built on demand from these
/// fields via [`Services::tcp_server_ctx`] / [`Services::udp_server_ctx`] /
/// [`Services::vless_server_ctx`].
pub(super) struct Services {
    pub(super) metrics: Arc<Metrics>,
    pub(super) dns_cache: Arc<DnsCache>,
    pub(super) prefer_ipv4_upstream: bool,
    pub(super) outbound_ipv6: Option<Arc<OutboundIpv6>>,
    pub(super) outbound_filter: Arc<OutboundFilter>,
    /// Process-wide anti-replay filter for Shadowsocks TCP handshakes. Shared
    /// across every carrier so a handshake captured on one is rejected when
    /// replayed on any of them.
    pub(super) salt_replay_store: Arc<SaltReplayStore>,
    /// UDP-only services (NAT table, replay store, relay semaphore).
    pub(super) udp: UdpServices,
    /// Per-session bounded mpsc capacity for the writer fan-in, resolved from
    /// `tuning.ws_data_channel_capacity`.
    pub(super) ws_data_channel_capacity: usize,
    /// Cross-transport session-resumption registry. Always present; if
    /// resumption is disabled the registry is a no-op (see
    /// [`OrphanRegistry::enabled`]). Keeping the field unconditional avoids
    /// `Option` plumbing through every relay path.
    pub(super) orphan_registry: Arc<OrphanRegistry>,
    /// Per-process XHTTP session registry. Shared between the axum
    /// (h1/h2) and h3 entry points so a session opened over one
    /// transport version is not split-brain with the other.
    pub(super) xhttp_registry: Arc<XhttpRegistry>,
    /// Per-process OWF HTTP/1.1 `packet-up` session registry.
    pub(super) owf_h1_registry: Arc<OwfH1Registry>,
    /// Snapshot of live routing state, populated once at server startup so
    /// the mesh home handler can look up user `fwmark` / `VlessUser` for
    /// `x-outline-home-affinity` brand-new sessions.
    pub(super) routes: std::sync::OnceLock<RoutesSnapshot>,
    /// Cooperative process shutdown signal, populated once at server startup
    /// so active OWF relays can park live sessions on graceful shutdown/drain.
    shutdown: std::sync::OnceLock<super::shutdown::ShutdownSignal>,
    /// Mesh cluster runtime, populated once at startup when `[cluster]` is
    /// configured so OWF relays can route `Resume` and `home_affinity` streams
    /// over the cluster mesh.
    cluster: std::sync::OnceLock<Arc<ClusterCtx>>,
}

impl Services {
    /// Constructs the shared services bundle with default outbound filter.
    #[cfg_attr(not(test), allow(dead_code))]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        metrics: Arc<Metrics>,
        dns_cache: Arc<DnsCache>,
        prefer_ipv4_upstream: bool,
        outbound_ipv6: Option<Arc<OutboundIpv6>>,
        udp: UdpServices,
        orphan_registry: Option<Arc<OrphanRegistry>>,
        ws_data_channel_capacity: usize,
        xhttp_limits: XhttpRegistryLimits,
        salt_replay_store: Arc<SaltReplayStore>,
    ) -> Self {
        Self::with_outbound_filter(
            metrics,
            dns_cache,
            prefer_ipv4_upstream,
            outbound_ipv6,
            udp,
            orphan_registry,
            ws_data_channel_capacity,
            xhttp_limits,
            salt_replay_store,
            Arc::new(super::outbound_filter::OutboundFilter::default()),
        )
    }

    /// Constructs the shared services bundle with a custom outbound filter.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn with_outbound_filter(
        metrics: Arc<Metrics>,
        dns_cache: Arc<DnsCache>,
        prefer_ipv4_upstream: bool,
        outbound_ipv6: Option<Arc<OutboundIpv6>>,
        udp: UdpServices,
        orphan_registry: Option<Arc<OrphanRegistry>>,
        ws_data_channel_capacity: usize,
        xhttp_limits: XhttpRegistryLimits,
        salt_replay_store: Arc<SaltReplayStore>,
        outbound_filter: Arc<OutboundFilter>,
    ) -> Self {
        let orphan_registry = orphan_registry
            .unwrap_or_else(|| Arc::new(OrphanRegistry::new_disabled(Arc::clone(&metrics))));
        Self {
            metrics,
            dns_cache,
            prefer_ipv4_upstream,
            outbound_ipv6,
            outbound_filter,
            salt_replay_store,
            udp,
            ws_data_channel_capacity,
            orphan_registry,
            xhttp_registry: XhttpRegistry::with_limits(xhttp_limits),
            owf_h1_registry: OwfH1Registry::with_limits(xhttp_limits),
            routes: std::sync::OnceLock::new(),
            shutdown: std::sync::OnceLock::new(),
            cluster: std::sync::OnceLock::new(),
        }
    }

    /// Builds the TCP relay's server context from the shared fields.
    pub(super) fn tcp_server_ctx(&self) -> Arc<WsTcpServerCtx> {
        Arc::new(WsTcpServerCtx {
            metrics: Arc::clone(&self.metrics),
            dns_cache: Arc::clone(&self.dns_cache),
            prefer_ipv4_upstream: self.prefer_ipv4_upstream,
            outbound_ipv6: self.outbound_ipv6.clone(),
            orphan_registry: Arc::clone(&self.orphan_registry),
            ws_data_channel_capacity: self.ws_data_channel_capacity,
            outbound_filter: Arc::clone(&self.outbound_filter),
            salt_replay_store: Arc::clone(&self.salt_replay_store),
        })
    }

    /// Builds the UDP relay's server context from the shared fields.
    pub(super) fn udp_server_ctx(&self) -> Arc<UdpServerCtx> {
        Arc::new(UdpServerCtx {
            metrics: Arc::clone(&self.metrics),
            nat_table: Arc::clone(&self.udp.nat_table),
            replay_store: Arc::clone(&self.udp.replay_store),
            dns_cache: Arc::clone(&self.dns_cache),
            prefer_ipv4_upstream: self.prefer_ipv4_upstream,
            relay_semaphore: self.udp.relay_semaphore.clone(),
            orphan_registry: Arc::clone(&self.orphan_registry),
            ws_data_channel_capacity: self.ws_data_channel_capacity,
            outbound_filter: Arc::clone(&self.outbound_filter),
        })
    }

    /// Builds the VLESS relay's server context from the shared fields.
    pub(super) fn vless_server_ctx(&self) -> Arc<VlessWsServerCtx> {
        Arc::new(VlessWsServerCtx {
            metrics: Arc::clone(&self.metrics),
            dns_cache: Arc::clone(&self.dns_cache),
            prefer_ipv4_upstream: self.prefer_ipv4_upstream,
            outbound_ipv6: self.outbound_ipv6.clone(),
            orphan_registry: Arc::clone(&self.orphan_registry),
            ws_data_channel_capacity: self.ws_data_channel_capacity,
            outbound_filter: Arc::clone(&self.outbound_filter),
        })
    }

    pub(crate) fn set_cluster(&self, cluster: Arc<ClusterCtx>) {
        let _ = self.cluster.set(cluster);
    }

    pub(crate) fn cluster(&self) -> Option<&Arc<ClusterCtx>> {
        self.cluster.get()
    }

    pub(crate) fn set_shutdown_signal(&self, signal: super::shutdown::ShutdownSignal) {
        let _ = self.shutdown.set(signal);
    }

    pub(crate) fn shutdown_signal(&self) -> super::shutdown::ShutdownSignal {
        self.shutdown
            .get()
            .cloned()
            .unwrap_or_else(super::shutdown::ShutdownSignal::never)
    }
}

/// Credentials and HTTP front-door auth policy.
pub(super) struct AuthPolicy {
    pub(super) users: AuthUsersSnapshot,
    pub(super) http_root_auth: bool,
    pub(super) http_root_realm: Arc<str>,
    pub(super) rate_limiter: Arc<RootAuthRateLimiter>,
}

impl AuthPolicy {
    pub(super) fn new(
        users: AuthUsersSnapshot,
        http_root_auth: bool,
        http_root_realm: Arc<str>,
    ) -> Self {
        Self {
            users,
            http_root_auth,
            http_root_realm,
            rate_limiter: Arc::new(RootAuthRateLimiter::default()),
        }
    }
}

#[derive(Clone)]
pub(super) struct AppState {
    pub(super) routes: RoutesSnapshot,
    pub(super) services: Arc<Services>,
    pub(super) auth: Arc<AuthPolicy>,
    /// Reverse-proxy context for the HTTP fallback handler. `None`
    /// keeps the legacy 404 behaviour for unmatched paths.
    pub(super) http_fallback: Option<Arc<HttpFallbackContext>>,
    /// Mesh-cluster runtime. `Some` only when `[cluster]` is configured;
    /// the accept path reads it to relay a foreign-shard resume to its home
    /// over the mesh instead of serving it locally. `None` on a standalone
    /// server, keeping the accept path unchanged.
    pub(super) cluster: Option<Arc<ClusterCtx>>,
}

#[derive(Clone)]
pub(super) struct TransportRoute {
    pub(super) users: Arc<[UserKey]>,
    pub(super) candidate_users: Arc<[Arc<str>]>,
    /// Per-route LRU mapping `peer_addr -> user_index` to skip the O(N)
    /// AEAD-decryption probe at handshake time. Lives with the route because
    /// `user_index` is meaningful only against `users`; on any control-plane
    /// route rebuild the cache is replaced together with `users`.
    pub(super) peer_user_cache: Arc<PeerUserCache>,
    /// Per-route session key cache. Rebuilt on user mutations to prevent
    /// stale derived session keys from decrypting packets after revocation.
    pub(super) session_key_cache: Arc<SessionKeyCache>,
}

#[derive(Clone)]
pub(super) struct VlessTransportRoute {
    pub(super) users: Arc<[VlessUser]>,
    pub(super) candidate_users: Arc<[Arc<str>]>,
}

impl Services {
    pub(in crate::server) fn is_active_owf_user(&self, user: &str) -> bool {
        let Some(routes_swap) = self.routes.get() else {
            return true;
        };
        let routes = routes_swap.load_full();
        routes
            .owf
            .values()
            .any(|route| route.users.iter().any(|u| u.id.as_ref() == user))
    }
}
