mod device_tracker;
mod frame_counters;
mod guards;
mod labels;
mod process_memory;
mod registry;
mod render;
mod sampler;
mod user_counters;

#[cfg(any(feature = "control", test))]
pub use device_tracker::UserDevicesSnapshot;
pub use device_tracker::{DeviceEntry, DeviceTracker};
pub use guards::{MeshRelayGuard, TcpUpstreamGuard, WebSocketSessionGuard};
pub use labels::{AppProtocol, DisconnectReason, Protocol, Transport};
pub use process_memory::ProcessMemorySnapshot;
#[cfg(all(unix, feature = "jemalloc"))]
pub(crate) use process_memory::log_allocator_page_size;
pub use user_counters::PerUserCounters;

use std::{
    sync::{
        Arc,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use dashmap::DashMap;
use metrics::{Counter, counter, gauge, histogram, with_local_recorder};
use metrics_exporter_prometheus::{PrometheusHandle, PrometheusRecorder};
use outline_wire::owf::OwfDeviceId;
use parking_lot::{Mutex, RwLock};

use crate::config::Config;
use crate::server::topology::{Registry as TopologyRegistry, SessionGuard, SessionKey, Traffic};

/// Maximum number of distinct SNI label values kept on
/// `outline_ss_tls_handshake_no_cert_chain_total`. A scanner can cycle
/// through arbitrary `*.example` names and each one would otherwise add
/// a new Prometheus time-series — at the storage layer that cost is
/// permanent for the retention window. Cap at 64; everything above
/// folds into the `<overflow>` bucket and the operator gets a single
/// signal to either widen the cap or harden `match_sni`.
const TLS_NO_CERT_CHAIN_SNI_CAP: usize = 64;
/// TTL for the per-account diagnostic batch deduplication cache.
const DIAGNOSTIC_BATCH_TTL: Duration = Duration::from_secs(86_400);
/// Hard cap on accounts tracked by the diagnostic deduplication cache.
/// Fresh entries are evicted oldest-first when a new account would exceed it.
const DIAGNOSTIC_ACCOUNT_CAP: usize = 1024;

pub struct Metrics {
    pub(super) started_at: Instant,
    method: String,
    tcp_tls_enabled: bool,
    h3_enabled: bool,
    pub(super) client_active_ttl_secs: u64,
    pub(super) process_memory_snapshot: RwLock<Option<ProcessMemorySnapshot>>,
    pub(super) client_last_seen: DashMap<Arc<str>, AtomicI64>,
    pub(super) user_counters_cache: DashMap<Arc<str>, Arc<PerUserCounters>>,
    diagnostic_batches: DashMap<Arc<str>, std::collections::VecDeque<([u8; 16], Instant)>>,
    diagnostic_batches_lock: Mutex<()>,
    /// Set of distinct SNIs already observed for the
    /// `outline_ss_tls_handshake_no_cert_chain_total` metric. We cache
    /// the `Arc<str>` so repeat hits on the same SNI reuse the same
    /// label value (no allocation per record), and we bound the set
    /// at [`TLS_NO_CERT_CHAIN_SNI_CAP`] so a flood of attacker-chosen
    /// SNIs cannot blow up Prometheus cardinality. Once full, every
    /// new SNI is folded into a single `<overflow>` bucket.
    pub(super) tls_no_cert_chain_snis: DashMap<Arc<str>, ()>,
    /// Lazily-resolved binary-frame counter handles keyed by the bounded label
    /// product, so the per-frame hot path skips the `counter!` registry lookup.
    /// See [`frame_counters`] for why only counters (not the frame-size
    /// histogram) are cached here.
    frame_counters: frame_counters::FrameCounterMatrix,
    device_tracker: Arc<DeviceTracker>,
    pub(crate) topology: Option<Arc<TopologyRegistry>>,
    orphan_udp_dropped_count: AtomicU64,
    pub(super) recorder: PrometheusRecorder,
    pub(super) handle: PrometheusHandle,
}

impl Metrics {
    pub fn new(config: &Config) -> Arc<Self> {
        let idle_timeout = Duration::from_secs(config.tuning.client_active_ttl_secs);
        let (recorder, handle) = registry::build_recorder(idle_timeout);
        let metrics = Arc::new(Self {
            started_at: Instant::now(),
            method: config.method.as_str().to_owned(),
            tcp_tls_enabled: config.tcp_tls_enabled(),
            h3_enabled: config.h3_enabled(),
            client_active_ttl_secs: config.tuning.client_active_ttl_secs,
            process_memory_snapshot: RwLock::new(process_memory::sample()),
            client_last_seen: DashMap::new(),
            user_counters_cache: DashMap::new(),
            diagnostic_batches: DashMap::new(),
            diagnostic_batches_lock: Mutex::new(()),
            tls_no_cert_chain_snis: DashMap::new(),
            frame_counters: frame_counters::FrameCounterMatrix::new(),
            device_tracker: Arc::new(DeviceTracker::new()),
            #[cfg(feature = "control")]
            topology: config.control.as_ref().map(|_| Arc::new(TopologyRegistry::default())),
            #[cfg(not(feature = "control"))]
            topology: None,
            orphan_udp_dropped_count: AtomicU64::new(0),
            recorder,
            handle,
        });

        with_local_recorder(&metrics.recorder, || {
            registry::register_descriptions();
        });
        metrics.touch_static_info();

        metrics
    }

    pub(crate) fn track_session(
        &self,
        user: Arc<str>,
        protocol: AppProtocol,
        carrier: Protocol,
        transport: impl Into<Traffic>,
        device_id: Option<OwfDeviceId>,
    ) -> Option<SessionGuard> {
        let topology = self.topology.as_ref()?;
        Some(topology.open_current(
            SessionKey::new(user, protocol, carrier, transport).with_device_id(device_id),
        ))
    }

    /// Re-asserts the static `build_info` and `config_info` gauges so that
    /// the recorder's idle-timeout cannot evict them. Called from `Metrics::new`
    /// at startup and from `render_prometheus` on every scrape — both write
    /// the same constant value, so the only effect of repeated calls is
    /// keeping the time-series alive past `client_active_ttl_secs`.
    pub(super) fn touch_static_info(&self) {
        with_local_recorder(&self.recorder, || {
            gauge!("outline_ss_build_info", "version" => env!("CARGO_PKG_VERSION")).set(1.0);
            gauge!(
                "outline_ss_config_info",
                "method"   => self.method.clone(),
                "tcp_tls"  => bool_label(self.tcp_tls_enabled),
                "http3"    => bool_label(self.h3_enabled)
            )
            .set(1.0);
        });
    }

    // ── Session guards ─────────────────────────────────────────────────────────

    pub fn open_websocket_session(
        self: &Arc<Self>,
        transport: Transport,
        protocol: Protocol,
        app_protocol: AppProtocol,
    ) -> WebSocketSessionGuard {
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_websocket_upgrades_total",
                "transport"    => transport.as_str(),
                "protocol"     => protocol.as_str(),
                "app_protocol" => app_protocol.as_str()
            )
            .increment(1);
            gauge!(
                "outline_ss_active_websocket_sessions",
                "transport"    => transport.as_str(),
                "protocol"     => protocol.as_str(),
                "app_protocol" => app_protocol.as_str()
            )
            .increment(1.0);
        });
        WebSocketSessionGuard {
            metrics: self.clone(),
            transport,
            protocol,
            app_protocol,
            started_at: Instant::now(),
            finished: false,
        }
    }

    pub fn open_tcp_upstream_connection(
        self: &Arc<Self>,
        user: impl Into<Arc<str>>,
        protocol: Protocol,
        app_protocol: AppProtocol,
    ) -> TcpUpstreamGuard {
        let user_id: Arc<str> = user.into();
        with_local_recorder(&self.recorder, || {
            gauge!(
                "outline_ss_active_tcp_upstream_connections",
                "user"         => Arc::clone(&user_id),
                "protocol"     => protocol.as_str(),
                "app_protocol" => app_protocol.as_str()
            )
            .increment(1.0);
        });
        TcpUpstreamGuard {
            metrics: self.clone(),
            user_id,
            protocol,
            app_protocol,
            finished: false,
        }
    }

    // ── Recording methods ──────────────────────────────────────────────────────

    pub fn start_process_memory_sampler(self: &Arc<Self>) {
        sampler::spawn(Arc::clone(self));
    }

    pub fn record_maintenance_task_panic(&self, task: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!("outline_ss_maintenance_task_panics_total", "task" => task).increment(1);
        });
    }

    /// Observes the current depth of the upstream→writer mpsc
    /// channel. Sampled at every `tx.send` call-site so a reader that
    /// stalls behind the frame writer shows up as a saturated histogram
    /// rather than as opaque throughput loss. `used` is
    /// `tx.max_capacity() - tx.capacity()`.
    pub fn observe_ws_data_channel_fill(
        &self,
        transport: Transport,
        app_protocol: AppProtocol,
        used: usize,
    ) {
        with_local_recorder(&self.recorder, || {
            histogram!(
                "outline_ss_websocket_data_channel_fill",
                "transport"    => transport.as_str(),
                "app_protocol" => app_protocol.as_str()
            )
            .record(used as f64);
        });
    }

    pub fn record_websocket_binary_frame(
        &self,
        transport: Transport,
        protocol: Protocol,
        app_protocol: AppProtocol,
        direction: &'static str,
        bytes: usize,
    ) {
        // Counters are pre-resolved once per label combination and never
        // idle-evicted, so the hot path is a plain atomic add with no label
        // hashing. The frame-size histogram is the only idle-evicted kind here,
        // so it must keep resolving through `histogram!` (a stale cached handle
        // would lose samples after an eviction) — see `frame_counters`.
        self.frame_counters
            .get(&self.recorder, transport, protocol, app_protocol, direction)
            .record(bytes);
        with_local_recorder(&self.recorder, || {
            histogram!(
                "outline_ss_websocket_frame_size_bytes",
                "transport"    => transport.as_str(),
                "protocol"     => protocol.as_str(),
                "app_protocol" => app_protocol.as_str(),
                "direction"    => direction
            )
            .record(bytes as f64);
        });
    }

    pub fn record_tcp_authenticated_session(
        &self,
        user: impl Into<Arc<str>>,
        protocol: Protocol,
        app_protocol: AppProtocol,
    ) {
        let user: Arc<str> = user.into();
        self.record_client_session(Arc::clone(&user), protocol, Transport::Tcp, app_protocol);
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_tcp_authenticated_sessions_total",
                "user"         => user,
                "protocol"     => protocol.as_str(),
                "app_protocol" => app_protocol.as_str()
            )
            .increment(1);
        });
    }

    pub fn record_client_session(
        &self,
        user: impl Into<Arc<str>>,
        protocol: Protocol,
        transport: Transport,
        app_protocol: AppProtocol,
    ) {
        let user: Arc<str> = user.into();
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_client_sessions_total",
                "user"         => Arc::clone(&user),
                "protocol"     => protocol.as_str(),
                "transport"    => transport.as_str(),
                "app_protocol" => app_protocol.as_str()
            )
            .increment(1);
        });
        self.record_client_last_seen(user);
    }

    pub(crate) fn open_client_session(
        &self,
        user: Arc<str>,
        app_protocol: AppProtocol,
    ) -> guards::ClientSessionGuard {
        let gauge = with_local_recorder(&self.recorder, || {
            gauge!(
                "outline_ss_client_open_sessions",
                "user" => user,
                "app_protocol" => app_protocol.as_str(),
            )
        });
        guards::ClientSessionGuard::new(gauge)
    }

    pub(crate) fn record_client_keepalive(&self, user: Arc<str>) {
        let ts = render::unix_timestamp_seconds();
        with_local_recorder(&self.recorder, || {
            gauge!("outline_ss_client_last_keepalive_seconds", "user" => user).set(ts as f64);
        });
    }

    pub fn record_client_last_seen(&self, user: impl Into<Arc<str>>) {
        let user: Arc<str> = user.into();
        let ts = render::unix_timestamp_seconds();
        if let Some(cell) = self.client_last_seen.get(&user) {
            cell.store(ts, Ordering::Relaxed);
        } else {
            self.client_last_seen
                .entry(Arc::clone(&user))
                .or_insert_with(|| AtomicI64::new(0))
                .store(ts, Ordering::Relaxed);
        }
        with_local_recorder(&self.recorder, || {
            gauge!("outline_ss_client_last_seen_seconds", "user" => user).set(ts as f64);
        });
    }

    pub fn record_tcp_connect(
        &self,
        user: impl Into<Arc<str>>,
        protocol: Protocol,
        app_protocol: AppProtocol,
        result: &'static str,
        duration_seconds: f64,
    ) {
        let user: Arc<str> = user.into();
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_tcp_upstream_connects_total",
                "user"         => Arc::clone(&user),
                "protocol"     => protocol.as_str(),
                "app_protocol" => app_protocol.as_str(),
                "result"       => result
            )
            .increment(1);
            histogram!(
                "outline_ss_tcp_upstream_connect_duration_seconds",
                "user"         => user,
                "protocol"     => protocol.as_str(),
                "app_protocol" => app_protocol.as_str(),
                "result"       => result
            )
            .record(duration_seconds);
        });
    }

    /// Returns pre-resolved per-user counter handles, creating them on first
    /// access.  Use this to avoid `counter!()` lookups and `Arc::clone(&user)`
    /// in hot relay loops — resolve once per session, then call
    /// `.tcp_out(protocol).increment(n)` in the loop.
    pub fn user_counters(&self, user: &Arc<str>) -> Arc<PerUserCounters> {
        if let Some(existing) = self.user_counters_cache.get(user) {
            return Arc::clone(existing.value());
        }
        let counters = self
            .user_counters_cache
            .entry(Arc::clone(user))
            .or_insert_with(|| Arc::new(PerUserCounters::new(&self.recorder, Arc::clone(user))));
        Arc::clone(counters.value())
    }

    #[cfg(any(feature = "control", test))]
    pub fn device_tracker(&self) -> &Arc<DeviceTracker> {
        &self.device_tracker
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn record_device(
        &self,
        user: &Arc<str>,
        device_id: outline_wire::owf::OwfDeviceId,
        protocol: Protocol,
    ) -> Arc<DeviceEntry> {
        self.device_tracker.record_or_get(user, device_id, protocol)
    }

    pub fn record_device_if_active(
        &self,
        user: &Arc<str>,
        device_id: outline_wire::owf::OwfDeviceId,
        protocol: Protocol,
        is_active: impl FnOnce() -> bool,
    ) -> Option<Arc<DeviceEntry>> {
        self.device_tracker
            .record_or_get_if_active(user, device_id, protocol, is_active)
    }

    pub fn record_udp_request(
        &self,
        user: impl Into<Arc<str>>,
        protocol: Protocol,
        app_protocol: AppProtocol,
        result: &'static str,
        duration_seconds: f64,
    ) {
        let user: Arc<str> = user.into();
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_udp_requests_total",
                "user"         => Arc::clone(&user),
                "protocol"     => protocol.as_str(),
                "app_protocol" => app_protocol.as_str(),
                "result"       => result
            )
            .increment(1);
            histogram!(
                "outline_ss_udp_relay_duration_seconds",
                "user"         => user,
                "protocol"     => protocol.as_str(),
                "app_protocol" => app_protocol.as_str(),
                "result"       => result
            )
            .record(duration_seconds);
        });
    }

    pub fn record_udp_response_datagrams(
        &self,
        user: impl Into<Arc<str>>,
        protocol: Protocol,
        app_protocol: AppProtocol,
        count: usize,
    ) {
        let user: Arc<str> = user.into();
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_udp_response_datagrams_total",
                "user"         => user,
                "protocol"     => protocol.as_str(),
                "app_protocol" => app_protocol.as_str()
            )
            .increment(count as u64);
        });
    }

    /// One UDP packet carried as an HTTP/3 datagram. `direction` is `"up"` /
    /// `"down"`, `transport` the carrier (`"xhttp_h3"`), `proto`
    /// the app protocol label (`"ss"` / `"vless"` / `"owf"`).
    pub fn record_udp_h3_datagram(
        &self,
        direction: &'static str,
        transport: &'static str,
        proto: &'static str,
    ) {
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_udp_h3_datagrams_total",
                "direction" => direction,
                "transport" => transport,
                "proto"     => proto
            )
            .increment(1);
        });
    }

    /// One UDP packet that rode the stream on a datagram-agreed session.
    /// `reason`: `"too_large"` (did not fit the route's datagram size),
    /// `"send_failed"` (quinn refused it), `"unarmed"` (VLESS before the first
    /// uplink datagram) for `"down"`; `"stream"` for `"up"` (the client sent it
    /// on the stream).
    pub fn record_udp_h3_datagram_fallback(
        &self,
        direction: &'static str,
        transport: &'static str,
        proto: &'static str,
        reason: &'static str,
    ) {
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_udp_h3_datagram_fallback_total",
                "direction" => direction,
                "transport" => transport,
                "proto"     => proto,
                "reason"    => reason
            )
            .increment(1);
        });
    }

    /// One received HTTP/3 datagram dropped (`"unknown_stream"` / `"closed_stream"` /
    /// `"malformed"` / `"queue_full"` / `"queue_stalled"`).
    pub fn record_udp_h3_datagram_dropped(&self, reason: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!("outline_ss_udp_h3_datagram_dropped_total", "reason" => reason).increment(1);
        });
    }

    /// One request stream that offered HTTP/3 datagrams, by carrier
    /// (`"xhttp_h3"`) and state (`"negotiated"` / `"declined"`).
    pub fn record_udp_h3_datagram_session(&self, transport: &'static str, state: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_udp_h3_datagram_sessions_total",
                "transport" => transport,
                "state"     => state
            )
            .increment(1);
        });
    }

    /// One path sample of an HTTP/3 connection that may carry UDP datagrams;
    /// `black_holes` is 0 or 1 (capped per sample), `lost_probes` a delta since
    /// its previous sample;
    /// `current_mtu` is `None` on the close-time sample (no histogram point).
    pub fn record_quic_path_sample(
        &self,
        current_mtu: Option<u16>,
        black_holes: u64,
        lost_probes: u64,
    ) {
        with_local_recorder(&self.recorder, || {
            if let Some(mtu) = current_mtu {
                histogram!("outline_ss_quic_path_mtu_bytes").record(f64::from(mtu));
            }
            counter!("outline_ss_quic_black_holes_total").increment(black_holes);
            counter!("outline_ss_quic_mtu_probes_lost_total").increment(lost_probes);
        });
    }

    pub fn record_udp_relay_drop(
        &self,
        transport: Transport,
        protocol: Protocol,
        app_protocol: AppProtocol,
        reason: &'static str,
    ) {
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_udp_relay_drops_total",
                "transport"    => transport.as_str(),
                "protocol"     => protocol.as_str(),
                "app_protocol" => app_protocol.as_str(),
                "reason"       => reason
            )
            .increment(1);
        });
    }

    /// Count an XHTTP session-creating request rejected by a cap. `reason` is a
    /// low-cardinality static label (`"max_sessions"`, `"max_sessions_per_ip"`
    /// or `"max_relay_tasks"`); no session id or client-supplied path is
    /// recorded.
    pub fn record_xhttp_session_rejected(&self, protocol: Protocol, reason: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_xhttp_sessions_rejected_total",
                "protocol" => protocol.as_str(),
                "reason"   => reason
            )
            .increment(1);
        });
    }

    pub fn record_udp_oversized_datagram_dropped(
        &self,
        user: impl Into<Arc<str>>,
        protocol: Protocol,
        app_protocol: AppProtocol,
        direction: &'static str,
    ) {
        let user: Arc<str> = user.into();
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_udp_oversized_datagrams_dropped_total",
                "user"         => user,
                "protocol"     => protocol.as_str(),
                "app_protocol" => app_protocol.as_str(),
                "direction"    => direction
            )
            .increment(1);
        });
    }

    pub fn record_udp_nat_entry_created(&self) {
        with_local_recorder(&self.recorder, || {
            gauge!("outline_ss_udp_nat_active_entries").increment(1.0);
            counter!("outline_ss_udp_nat_entries_created_total").increment(1);
        });
    }

    pub fn record_udp_nat_entries_evicted(&self, count: usize) {
        with_local_recorder(&self.recorder, || {
            gauge!("outline_ss_udp_nat_active_entries").decrement(count as f64);
            counter!("outline_ss_udp_nat_entries_evicted_total").increment(count as u64);
        });
    }

    /// SS-2022 anti-replay drop. Replay protection is Shadowsocks-only,
    /// so the metric is always tagged `app_protocol="shadowsocks"`. The
    /// label is added anyway for query symmetry with the rest of the
    /// payload-level metrics.
    pub fn record_udp_replay_dropped(&self, user: impl Into<Arc<str>>, protocol: Protocol) {
        let user: Arc<str> = user.into();
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_udp_replay_dropped_total",
                "user"         => user,
                "protocol"     => protocol.as_str(),
                "app_protocol" => AppProtocol::Shadowsocks.as_str()
            )
            .increment(1);
        });
    }

    /// A UDP datagram dropped because the anti-replay store could not admit a
    /// new session id / salt. `reason` distinguishes the process-wide
    /// `max_sessions` cap from a single tenant hitting its
    /// `max_sessions_per_user` share (the others keep flowing).
    pub fn record_udp_replay_store_full_dropped(
        &self,
        user: impl Into<Arc<str>>,
        protocol: Protocol,
        reason: &'static str,
    ) {
        let user: Arc<str> = user.into();
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_udp_replay_store_full_dropped_total",
                "user"         => user,
                "protocol"     => protocol.as_str(),
                "app_protocol" => AppProtocol::Shadowsocks.as_str(),
                "reason"       => reason
            )
            .increment(1);
        });
    }

    /// TCP-handshake anti-replay drop: a captured Shadowsocks handshake was
    /// re-presented and rejected. Shadowsocks-only, tagged
    /// `app_protocol="shadowsocks"` for query symmetry with the rest of the
    /// payload-level metrics.
    pub fn record_tcp_handshake_replay_dropped(
        &self,
        user: impl Into<Arc<str>>,
        protocol: Protocol,
    ) {
        let user: Arc<str> = user.into();
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_tcp_handshake_replay_dropped_total",
                "user"         => user,
                "protocol"     => protocol.as_str(),
                "app_protocol" => AppProtocol::Shadowsocks.as_str()
            )
            .increment(1);
        });
    }

    /// A TCP handshake whose salt could not be recorded because the anti-replay
    /// store was at capacity. The handshake is allowed through (fail-open), so
    /// this counter surfaces the capacity pressure that a fail-open decision
    /// hides.
    pub fn record_tcp_handshake_replay_store_full(
        &self,
        user: impl Into<Arc<str>>,
        protocol: Protocol,
    ) {
        let user: Arc<str> = user.into();
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_tcp_handshake_replay_store_full_total",
                "user"         => user,
                "protocol"     => protocol.as_str(),
                "app_protocol" => AppProtocol::Shadowsocks.as_str()
            )
            .increment(1);
        });
    }

    pub fn record_udp_nat_response_dropped(&self) {
        with_local_recorder(&self.recorder, || {
            counter!("outline_ss_udp_nat_responses_dropped_total").increment(1);
        });
    }

    /// A datagram to a *new* `(user, fwmark, target)` was dropped because the
    /// NAT table already held `udp_nat_max_entries` live entries, or the user
    /// was already at its `udp_nat_max_entries_per_user` share. Existing
    /// entries are never evicted by this path, so the drop protects the
    /// file-descriptor / task budget without disturbing live sessions.
    pub fn record_udp_nat_capacity_dropped(&self) {
        with_local_recorder(&self.recorder, || {
            counter!("outline_ss_udp_nat_capacity_dropped_total").increment(1);
        });
    }

    // ── Session-resumption metrics ─────────────────────────────────────────────

    /// Counts a session that was just moved into the orphan registry. The
    /// `kind` label matches `Parked::kind()` (`tcp`, `udp_single`, etc.).
    pub fn record_orphan_parked(&self, kind: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!("outline_ss_orphan_park_total", "kind" => kind).increment(1);
        });
    }

    /// Counts a successful resume. `kind` is the orphan's payload kind.
    pub fn record_orphan_resume_hit(&self, kind: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!("outline_ss_orphan_resume_hit_total", "kind" => kind).increment(1);
        });
    }

    /// Counts a resume hit that crossed the proxy-protocol boundary: a park
    /// minted under `parked` (`ss` / `vless`) handed to a carrier of `resumed`.
    /// A subset of `record_orphan_resume_hit`, not a separate outcome — the
    /// same session is counted on both. Fed by the two direct resume paths and
    /// by the mesh splice, so one series answers "how much of this fleet's
    /// continuity crosses protocols" wherever the park lives.
    pub fn record_orphan_resume_cross_protocol(&self, parked: &'static str, resumed: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_orphan_resume_cross_protocol_total",
                "parked"  => parked,
                "resumed" => resumed,
            )
            .increment(1);
        });
    }

    /// Counts a failed resume attempt by reason (`unknown`, `disabled`).
    pub fn record_orphan_resume_miss(&self, reason: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!("outline_ss_orphan_resume_miss_total", "reason" => reason).increment(1);
        });
    }

    /// Counts an eviction from the orphan registry by reason
    /// (`ttl_expired`, `per_user_cap`, `global_cap`).
    pub fn record_orphan_evicted(&self, kind: &'static str, reason: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_orphan_evicted_total",
                "kind"   => kind,
                "reason" => reason
            )
            .increment(1);
        });
    }

    /// Sets the gauge tracking the current count of parked entries by kind.
    pub fn set_orphan_current(&self, kind: &'static str, count: f64) {
        with_local_recorder(&self.recorder, || {
            gauge!("outline_ss_orphan_current", "kind" => kind).set(count);
        });
    }

    // ── Cluster mesh metrics ───────────────────────────────────────────────────

    /// Counts an edge's attempt to open a mesh relay to a home shard. `outcome`
    /// is `ok` when the relay stream was established and acknowledged, `fail`
    /// when the OPEN never reached a home at all (no peer configured for that
    /// shard, the dial failed, or this edge is at its own outbound
    /// relay-stream cap), or `refused` when the OPEN reached a home that
    /// answered nothing usable. Either failure degrades to a fresh local
    /// session. The `fail` rate is the direct signal that a cluster peer is
    /// unreachable (mesh port blocked, peer down, PSK mismatch).
    ///
    /// `refused` is the ordinary answer for a home holding no park under the
    /// relayed resume id — an expired session — so only a rate near 100% is a
    /// symptom. It also covers a home at its inbound relayed-session cap and a
    /// peer on a wire version this cluster has moved past: both reset the
    /// stream before any ack, so version skew during a rolling upgrade lands
    /// here rather than on `fail`. The home counts the same events apart on
    /// [`Self::record_mesh_relay_rejected`].
    pub fn record_mesh_relay_opened(&self, outcome: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!("outline_ss_mesh_relay_opened_total", "outcome" => outcome).increment(1);
        });
    }

    /// Counts a relay stream this home refused before serving it. `reason` is
    /// `capacity` when the node is already at its relayed-session cap — a rising
    /// rate means edges are being pushed back to local sessions and the cap (or
    /// the node's share of the cluster) needs review — `no_session` (nothing
    /// parked under the relayed resume id), `unknown_user` (the park belongs to
    /// someone else), `park_shape`, `protocol_mismatch` (a datagram or mux park
    /// claimed under the other proxy protocol — those hold framing state the
    /// other protocol cannot express, unlike a byte-stream park, which crosses
    /// freely), `park_identity` (an
    /// SS-UDP park holds no NAT key for the attested user), `park_incomplete` (a
    /// VLESS-mux park holds no sub-connection left to re-attach, so the bundle
    /// is refused whole), `framing_mismatch` or `bad_setup` (the setup was
    /// unusable — an OPEN naming no park shape, or an acked peer whose USER
    /// frame was malformed or never arrived). Low cardinality: a fixed set of
    /// static labels.
    pub fn record_mesh_relay_rejected(&self, reason: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!("outline_ss_mesh_relay_rejected_total", "reason" => reason).increment(1);
        });
    }

    /// Outcome of a relayed session as the home decided it. `hit` means the
    /// park was found and spliced; `miss` means the edge fell back to a fresh
    /// local session; `error` means setup failed before any park could be
    /// resolved. Every relay stream reaching the handler records exactly one
    /// outcome, so the series reconciles against relays actually served.
    ///
    /// `close` says how a `hit`'s splice ended — `client_done` when the edge
    /// signalled that its client is finished with the session, `carrier_ended`
    /// when it only switched carriers. Their ratio is the one number that shows
    /// whether edges emit the close intent at all. `none` everywhere the
    /// question does not arise: a `miss` or an `error` never spliced, and a
    /// `hit` whose setup prologue failed never reached a close. Low
    /// cardinality: three outcomes by three closes, most combinations
    /// unreachable.
    ///
    /// Exists because a never-working relay went unnoticed in production —
    /// success was only inferrable from byte counters.
    pub fn record_mesh_relay_outcome(&self, outcome: &'static str, close: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!("outline_ss_mesh_relay_outcome_total", "outcome" => outcome, "close" => close)
                .increment(1);
        });
    }

    /// Opens a home-side mesh relay guard. While held, `outline_ss_mesh_relay_active`
    /// counts this node as serving one more relayed session over the mesh; the
    /// gauge decrements when the guard drops (relay end or teardown).
    pub fn open_mesh_relay(self: &Arc<Self>) -> MeshRelayGuard {
        MeshRelayGuard::new(self.clone())
    }

    /// Pre-resolves the `outline_ss_mesh_bytes_total` counter handle for one
    /// `(role, direction, transport)` triple. Resolve once when a relay starts,
    /// then `.increment(n)` per chunk in the splice loop — avoids the `counter!`
    /// label hash on every chunk on the mesh hot path (mirrors [`PerUserCounters`]).
    /// `role` ∈ {`edge`, `home`}, `direction` ∈ {`up`, `down`}, `transport` ∈
    /// {`tcp`, `udp`}; all are `&'static` so the label set stays low-cardinality.
    pub fn mesh_bytes_counter(
        &self,
        role: &'static str,
        direction: &'static str,
        transport: &'static str,
    ) -> Counter {
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_mesh_bytes_total",
                "role"      => role,
                "direction" => direction,
                "transport" => transport
            )
        })
    }

    /// Pre-resolves the `outline_ss_mesh_datagrams_total` counter handle for one
    /// `(role, direction)` pair. Fed by the datagram-framed relays — SS-UDP and
    /// single-target VLESS-UDP — on both the edge and the home; a byte-stream
    /// relay leaves it untouched. Same hot-path contract as
    /// [`Self::mesh_bytes_counter`].
    pub fn mesh_datagrams_counter(&self, role: &'static str, direction: &'static str) -> Counter {
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_mesh_datagrams_total",
                "role"      => role,
                "direction" => direction
            )
        })
    }

    /// Counts plaintext bytes the server replayed in a v2 Symmetric
    /// Downlink Replay frame (`ORDR`) on a resume hit. Called once per
    /// emitted frame with the payload length; `bytes == 0` is a no-op
    /// so callers can wire this unconditionally on every emit including
    /// `Truncated` cases (which carry an empty payload).
    pub fn record_orphan_downlink_replay_bytes(&self, transport: &'static str, bytes: u64) {
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_orphan_downlink_replay_bytes_total",
                "transport" => transport
            )
            .increment(bytes);
        });
    }

    /// Counts a resume hit on which the v2 downlink replay frame had
    /// the REPLAY_TRUNCATED flag set — eviction rolled past the
    /// requested offset, the ring was absent (operator enabled v2
    /// mid-session), or the client claimed bytes the server never
    /// emitted (`OffsetAhead`).
    /// Counts a v2 downlink replay the server could not honour, by `reason`:
    /// `no_ring` (the park carries no ring at all — the session never had one,
    /// or lost it on the way), `evicted` (the client's offset is older than the
    /// ring's oldest retained byte) or `client_ahead` (the client claims bytes
    /// the server never emitted).
    ///
    /// Split because "the ring is missing" and "the ring is too small" call for
    /// opposite fixes and were indistinguishable on one series: a production run
    /// that raised the ring 16x and moved nothing could not say whether the size
    /// was irrelevant or the ring was absent all along.
    ///
    /// `path` says who the replay was for: `direct` — the client resumed on
    /// this node and was sent `REPLAY_TRUNCATED`; `mesh` — this node is the
    /// home of a session relayed from an edge, which gets no such flag to pass
    /// on, so the client runs on with the gap unannounced. Kept apart because
    /// only the second case argues for carrying the flag across the mesh, and
    /// one series could not say how often it happens.
    pub fn record_orphan_downlink_replay_truncated(
        &self,
        transport: &'static str,
        reason: &'static str,
        path: &'static str,
    ) {
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_orphan_downlink_replay_truncated_total",
                "transport" => transport,
                "reason" => reason,
                "path" => path,
            )
            .increment(1);
        });
    }

    /// Sets the gauge tracking the total bytes currently retained in
    /// v2 downlink ring buffers across all parked TCP orphan sessions.
    /// Refreshed by [`OrphanRegistry`] on every park / resume hit /
    /// eviction so it tracks the dominant memory cost of the v2
    /// feature in near-real-time.
    pub fn set_orphan_downlink_buf_bytes(&self, value: f64) {
        with_local_recorder(&self.recorder, || {
            gauge!("outline_ss_orphan_downlink_buf_bytes").set(value);
        });
    }

    /// Counts packets evicted or dropped from a parked OWF UDP session's
    /// bounded buffer (`32 packets / 64 KiB`).
    pub(crate) fn record_orphan_udp_dropped(&self, count: u64) {
        if count > 0 {
            self.orphan_udp_dropped_count.fetch_add(count, Ordering::Relaxed);
            with_local_recorder(&self.recorder, || {
                counter!("outline_ss_orphan_udp_dropped_total").increment(count);
            });
        }
    }

    // ── OWF DPI diagnostics ──────────────────────────────────────────────────

    /// Counts an OWF request rejected prior to session start (and routed to fallback).
    pub(crate) fn record_owf_auth_reject(&self, carrier: &'static str, reason: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_owf_auth_reject_total",
                "carrier" => carrier,
                "reason" => reason,
            )
            .increment(1);
        });
    }

    /// Drop expired diagnostic batches and remove empty per-user entries.
    /// Called periodically from maintenance so accounts that stop sending
    /// diagnostics do not leave bookkeeping entries behind forever.
    pub(crate) fn prune_diagnostic_batches(&self) {
        let _guard = self.diagnostic_batches_lock.lock();
        self.prune_diagnostic_batches_at(Instant::now());
    }

    fn prune_diagnostic_batches_at(&self, now: Instant) {
        self.diagnostic_batches.retain(|_, q| {
            while q
                .front()
                .is_some_and(|(_, at)| now.duration_since(*at) >= DIAGNOSTIC_BATCH_TTL)
            {
                q.pop_front();
            }
            !q.is_empty()
        });
    }

    fn evict_oldest_diagnostic_account(&self, keeping: &str) -> bool {
        let oldest = self
            .diagnostic_batches
            .iter()
            .filter(|entry| entry.key().as_ref() != keeping)
            .min_by_key(|entry| entry.value().back().map(|(_, at)| *at))
            .map(|entry| Arc::clone(entry.key()));
        let Some(oldest) = oldest else {
            return false;
        };
        self.diagnostic_batches.remove(&oldest);
        true
    }

    /// Accept at most one new batch per second per authenticated account.
    /// Recent retries are acknowledged without recounting. The cache is bounded per account.
    pub(crate) fn record_client_diagnostics(
        &self,
        user: &Arc<str>,
        batch: &outline_wire::owf::diagnostics::DiagnosticBatch,
    ) -> bool {
        let now = Instant::now();
        let _guard = self.diagnostic_batches_lock.lock();
        if !self.diagnostic_batches.contains_key(user) {
            if self.diagnostic_batches.len() >= DIAGNOSTIC_ACCOUNT_CAP {
                self.prune_diagnostic_batches_at(now);
            }
            while self.diagnostic_batches.len() >= DIAGNOSTIC_ACCOUNT_CAP
                && !self.diagnostic_batches.contains_key(user)
            {
                if !self.evict_oldest_diagnostic_account(user) {
                    break;
                }
            }
        }
        let mut batches = self.diagnostic_batches.entry(Arc::clone(user)).or_default();
        while batches
            .front()
            .is_some_and(|(_, at)| now.duration_since(*at) >= DIAGNOSTIC_BATCH_TTL)
        {
            batches.pop_front();
        }
        if batches.iter().any(|(id, _)| *id == batch.id) {
            return true;
        }
        if batches
            .back()
            .is_some_and(|(_, at)| now.duration_since(*at) < Duration::from_secs(1))
        {
            return false;
        }
        if batches.len() >= 128 {
            batches.pop_front();
        }
        batches.push_back((batch.id, now));
        drop(batches);
        drop(_guard);
        let unix_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        with_local_recorder(&self.recorder, || {
            for (index, (family, stage)) in batch.labels().enumerate() {
                counter!(
                    "outline_ss_client_diagnostic_events_total",
                    "user" => Arc::clone(user),
                    "family" => family,
                    "stage" => stage,
                )
                .increment(1);
                let recent = batch.timestamps().is_none_or(|times| {
                    let event = u64::from(times[index]);
                    event <= unix_now.saturating_add(300) && unix_now.saturating_sub(event) <= 900
                });
                if recent {
                    counter!(
                        "outline_ss_client_diagnostic_recent_events_total",
                        "user" => Arc::clone(user), "family" => family, "stage" => stage,
                    )
                    .increment(1);
                }
            }
        });
        true
    }

    /// Counts an authenticated OWF session close and attributes reported cutoffs to the account.
    pub(crate) fn record_owf_session_close(
        &self,
        carrier: &'static str,
        cause: &'static str,
        user: &Arc<str>,
        transport: &'static str,
    ) {
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_owf_session_close_total",
                "carrier" => carrier,
                "cause" => cause,
                "transport" => transport,
            )
            .increment(1);
            if matches!(cause, "silent_eof" | "protocol_error" | "carrier_broken") {
                counter!(
                    "outline_ss_owf_user_session_close_total",
                    "carrier" => carrier,
                    "cause" => cause,
                    "transport" => transport,
                    "user" => Arc::clone(user),
                )
                .increment(1);
            }
        });
    }

    /// Counts TCP carrier exits by the branch that ended the relay.
    pub(crate) fn record_owf_tcp_carrier_break(&self, carrier: &'static str, reason: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_owf_tcp_carrier_break_total",
                "carrier" => carrier,
                "reason" => reason,
            )
            .increment(1);
        });
    }

    /// Records byte volume and lifetime histograms for an abnormally terminated OWF session.
    pub(crate) fn record_owf_broken_session(
        &self,
        carrier: &'static str,
        bytes_up: u64,
        bytes_down: u64,
        duration: Duration,
        transport: &'static str,
    ) {
        with_local_recorder(&self.recorder, || {
            histogram!(
                "outline_ss_owf_broken_session_bytes",
                "carrier" => carrier,
                "direction" => "up",
                "transport" => transport,
            )
            .record(bytes_up as f64);
            histogram!(
                "outline_ss_owf_broken_session_bytes",
                "carrier" => carrier,
                "direction" => "down",
                "transport" => transport,
            )
            .record(bytes_down as f64);
            histogram!(
                "outline_ss_owf_broken_session_duration_seconds",
                "carrier" => carrier,
                "transport" => transport,
            )
            .record(duration.as_secs_f64());
        });
    }

    /// Adds OWF frame bytes by carrier, direction (`up` / `down`), and kind (`payload` / `pad` / `cover`).
    pub(crate) fn add_owf_frame_bytes(
        &self,
        carrier: &'static str,
        direction: &'static str,
        kind: &'static str,
        bytes: u64,
    ) {
        if bytes == 0 {
            return;
        }
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_owf_frame_bytes_total",
                "carrier" => carrier,
                "direction" => direction,
                "kind" => kind,
            )
            .increment(bytes);
        });
    }

    /// Observes the wire size of one OWF record/chunk on the server by carrier and direction.
    pub(crate) fn record_owf_record_size(
        &self,
        carrier: &'static str,
        direction: &'static str,
        bytes: usize,
    ) {
        if bytes == 0 {
            return;
        }
        with_local_recorder(&self.recorder, || {
            histogram!(
                "outline_ss_owf_record_size_bytes",
                "carrier" => carrier,
                "direction" => direction,
            )
            .record(bytes as f64);
        });
    }

    #[cfg(test)]
    pub(crate) fn orphan_udp_dropped(&self) -> u64 {
        self.orphan_udp_dropped_count.load(Ordering::Relaxed)
    }

    // ── TLS handshake failures ────────────────────────────────────────────────

    /// Counts a TLS handshake that failed before the application got a
    /// usable stream. `reason` is one of:
    /// - `no_cert_chain` — `ResolvesServerCert::resolve()` returned
    ///   `None` (SNI without a registered cert and no default).
    /// - `closed_early` — the peer aborted the connection before we
    ///   could complete the handshake (RST/FIN/EOF).
    /// - `protocol_error` — rustls rejected the ClientHello / record
    ///   stream (malformed TLS, unsupported version, bad MAC, …).
    /// - `io_error` — anything else surfaced as `io::Error` from the
    ///   acceptor (filesystem-style errors are not expected here, but
    ///   we keep the bucket so unknown variants still get counted).
    /// - `timeout` — the peer did not finish the handshake within the
    ///   pre-auth budget (`TLS_HANDSHAKE_TIMEOUT_SECS`); the connection
    ///   was dropped to free its concurrency permit (slowloris defence).
    pub fn record_tls_handshake_failed(&self, reason: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!("outline_ss_tls_handshake_failed_total", "reason" => reason).increment(1);
        });
    }

    /// Counts an inbound stream the `[sni_fallback]` peek could not turn
    /// into a ClientHello. `reason` is one of:
    /// - `peer_closed` — the peer went away (FIN/EOF/RST) before sending
    ///   one. Routine on a public port: TCP liveness probes, scanners,
    ///   clients that changed their mind. Logged at `debug`, so this
    ///   counter is the way to see the volume.
    /// - `read_failed` — the inbound read failed for some other reason.
    /// - `oversized` — bytes kept arriving without forming a ClientHello
    ///   within `max_client_hello_bytes`.
    /// - `malformed` — rustls rejected the bytes as a TLS handshake.
    /// - `timeout` — no complete ClientHello arrived within the pre-auth
    ///   budget (`TLS_HANDSHAKE_TIMEOUT_SECS`); the connection was dropped
    ///   to free its concurrency permit (slowloris defence).
    ///
    /// A rising `peer_closed` rate is noise-shaped and usually means a
    /// prober somewhere got more frequent; a rising `malformed` rate is
    /// the one worth chasing.
    pub fn record_sni_peek_failed(&self, reason: &'static str) {
        with_local_recorder(&self.recorder, || {
            counter!("outline_ss_sni_peek_failed_total", "reason" => reason).increment(1);
        });
    }

    /// Counts a `no_cert_chain` failure broken down by the rejected
    /// SNI. Companion to [`Self::record_tls_handshake_failed`] —
    /// `failed_total{reason="no_cert_chain"}` always equals the sum of
    /// this counter, but this one carries the actual hostname so the
    /// operator can see *which* SNI is missing a cert.
    ///
    /// SNI input is normalised before it ever becomes a label value:
    /// - `None` → `<none>` (no `server_name` extension).
    /// - non-ASCII / control bytes → `<invalid>` (rustls already
    ///   accepted it, but we still don't trust attacker-controlled
    ///   bytes in metric labels).
    /// - longer than 253 chars (RFC 1035 hostname cap) → `<long>`.
    /// - over [`TLS_NO_CERT_CHAIN_SNI_CAP`] distinct SNIs → fold into
    ///   `<overflow>` so cardinality stays bounded.
    pub fn record_tls_handshake_no_cert_chain(&self, sni: Option<&str>) {
        let sni_label = self.intern_no_cert_chain_sni(sni);
        with_local_recorder(&self.recorder, || {
            counter!(
                "outline_ss_tls_handshake_no_cert_chain_total",
                "sni" => sni_label
            )
            .increment(1);
        });
    }

    fn intern_no_cert_chain_sni(&self, sni: Option<&str>) -> Arc<str> {
        let Some(raw) = sni else {
            return Arc::from("<none>");
        };
        // Hostnames are ASCII (with IDN already punycode-encoded by
        // the client). Anything else here is either a buggy peer or an
        // attempt to inject log/label noise — fold to a static bucket.
        if !raw.bytes().all(is_safe_sni_byte) {
            return Arc::from("<invalid>");
        }
        if raw.len() > 253 {
            return Arc::from("<long>");
        }
        let normalized = raw.to_ascii_lowercase();

        if let Some(existing) = self.tls_no_cert_chain_snis.get(normalized.as_str()) {
            return Arc::clone(existing.key());
        }

        // Bound the cardinality: if the table is already at the cap,
        // skip the insert and return the static `<overflow>` label.
        // The size check races with concurrent inserts, so the table
        // can briefly grow a few entries past the cap — that's fine,
        // the goal is preventing unbounded growth, not a hard ceiling.
        if self.tls_no_cert_chain_snis.len() >= TLS_NO_CERT_CHAIN_SNI_CAP {
            return Arc::from("<overflow>");
        }

        let arc: Arc<str> = Arc::from(normalized);
        self.tls_no_cert_chain_snis.insert(Arc::clone(&arc), ());
        arc
    }

    // ── Rendering ──────────────────────────────────────────────────────────────

    pub fn render_prometheus(&self) -> String {
        render::render_prometheus(self)
    }
}

fn bool_label(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

/// ASCII bytes accepted in a hostname-like SNI metric label without
/// triggering the `<invalid>` fallback. Allows the chars actually
/// present in real-world SNIs (DNS names plus the `:port`/`%zone`
/// forms TLS sometimes sees) and rejects everything else.
fn is_safe_sni_byte(b: u8) -> bool {
    matches!(
        b,
        b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b':'
    )
}

// ── Tests ──────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests;
