use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;
use url::Url;

use outline_transport::TransportMode;
use outline_uplink::{LoadBalancingMode, RoutingScope, UplinkTransport};
use shadowsocks_crypto::CipherKind;

fn deserialize_opt_owf_url<'de, D>(deserializer: D) -> std::result::Result<Option<Url>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let Some(raw) = Option::<String>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if let Some((_, after_scheme)) = trimmed.split_once("://") {
        let before_qf = after_scheme.split(['?', '#']).next().unwrap_or("");
        if let Some((_, raw_path)) = before_qf.split_once('/') {
            for seg in raw_path.split('/') {
                let low = seg.to_ascii_lowercase();
                if matches!(seg, "." | "..")
                    || matches!(low.as_str(), "%2e" | "%2e%2e" | ".%2e" | "%2e.")
                {
                    return Err(serde::de::Error::custom(format!(
                        "`owf_url` path must not contain dot-segments ({seg:?})"
                    )));
                }
            }
        }
    }
    Url::parse(trimmed).map(Some).map_err(serde::de::Error::custom)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ConfigFile {
    pub(super) socks5: Option<Socks5Section>,
    pub(super) transport: Option<UplinkTransport>,
    pub(super) tcp_ws_url: Option<Url>,
    /// `transport = "ss"` only. Base URL for SS-over-XHTTP; dialed instead
    /// of `tcp_ws_url` when `tcp_mode` is `xhttp_h1` / `xhttp_h2` /
    /// `xhttp_h3`. Mirrors `vless_xhttp_url` for the SS payload.
    pub(super) tcp_xhttp_url: Option<Url>,
    pub(super) tcp_mode: Option<TransportMode>,
    pub(super) udp_ws_url: Option<Url>,
    pub(super) udp_xhttp_url: Option<Url>,
    pub(super) udp_mode: Option<TransportMode>,
    pub(super) vless_ws_url: Option<Url>,
    /// Base URL for VLESS-over-XHTTP packet-up. The session id is
    /// appended at dial time (one path segment after the base path).
    /// Required when `vless_mode` is `xhttp_h1` / `xhttp_h2` / `xhttp_h3`.
    pub(super) vless_xhttp_url: Option<Url>,
    pub(super) vless_mode: Option<TransportMode>,
    /// `transport = "ss"` only. Combined-path mode: ONE URL for both TCP and
    /// UDP legs (server splits them by a hidden session-id / token bit).
    /// `ss_xhttp_url` = XHTTP carrier, `ss_ws_url` = WS carrier; `ss_mode` is
    /// the single carrier mode. Mutually exclusive with split `tcp_*`/`udp_*`.
    pub(super) ss_ws_url: Option<Url>,
    pub(super) ss_xhttp_url: Option<Url>,
    pub(super) ss_mode: Option<TransportMode>,
    #[serde(default, deserialize_with = "deserialize_opt_owf_url")]
    pub(super) owf_url: Option<Url>,
    pub(super) owf_mode: Option<TransportMode>,
    pub(super) owf_secret: Option<String>,
    pub(super) owf_cookie_name: Option<String>,
    pub(super) device_id: Option<String>,
    /// Share-link URI. An `owf://<base64url(owf_secret)>@HOST:PORT/BASE_PATH?...#NAME`
    /// link expands into `owf_url` / `owf_secret` / `owf_mode` /
    /// `owf_cookie_name` (`transport = "owf"`); a `vless://UUID@HOST:PORT?...#NAME`
    /// link expands into the matching `vless_id` / dial URL / `vless_mode`
    /// (`transport = "vless"`); an `ss://BASE64(method:password)@HOST:PORT?...#NAME`
    /// link expands into the combined-path `ss_*_url` / `ss_mode` / `method` /
    /// `password` (`transport = "ss"`). The scheme selects which. Mutually
    /// exclusive with the explicit fields of the matching transport. See
    /// docs/UPLINK-CONFIGURATIONS.md "OWF share-link URIs" /
    /// "VLESS share-link URIs" / "SS share-link URIs".
    pub(super) link: Option<String>,
    pub(super) method: Option<CipherKind>,
    pub(super) password: Option<String>,
    pub(super) fwmark: Option<u32>,
    pub(super) dscp: Option<u8>,
    pub(super) ipv6_first: Option<bool>,
    pub(super) ipv4_only: Option<bool>,
    pub(super) uplinks: Option<Vec<UplinkSection>>,
    pub(super) probe: Option<ProbeSection>,
    pub(super) load_balancing: Option<LoadBalancingSection>,
    pub(super) outline: Option<OutlineSection>,
    pub(super) metrics: Option<MetricsSection>,
    pub(super) control: Option<ControlSection>,
    #[cfg(feature = "tun")]
    pub(super) tun: Option<TunSection>,
    /// Accepted-and-ignored in builds without the `tun` feature: keeps the
    /// `[tun]` key "known" to `deny_unknown_fields`, so one config file
    /// keeps loading with or without `tun`.
    #[cfg(not(feature = "tun"))]
    #[allow(dead_code)]
    pub(super) tun: Option<toml::Value>,
    pub(super) h2: Option<H2Section>,
    pub(super) quic: Option<QuicSection>,
    pub(super) udp_recv_buf_bytes: Option<usize>,
    pub(super) udp_send_buf_bytes: Option<usize>,
    /// Prefer a stable public IPv6 source over privacy-extension temporary
    /// addresses (RFC 5014 `IPV6_PREFER_SRC_PUBLIC`) for outbound sockets.
    /// Default `true`; set `false` to let privacy-extension rotation pick the
    /// source. Linux only.
    pub(super) prefer_public_ipv6_src: Option<bool>,
    /// SO_MARK for direct-route sockets. Linux only. Needs `CAP_NET_ADMIN`
    /// **and**, under systemd, `PrivateUsers=no`: `setsockopt(SO_MARK)` is
    /// authorized against the network stack's owning (init) user namespace, so
    /// with `PrivateUsers=true` the capability applies only inside the private
    /// userns and every direct dial fails `EPERM`.
    pub(super) direct_fwmark: Option<u32>,
    /// Optional 6-bit DSCP value (`0..=63`, RFC 2474) applied to direct
    /// (`via = "direct"`, `bypass_when_down`, `ipsec_bypass`) outbound TCP/UDP
    /// sockets via `IP_TOS` / `IPV6_TCLASS` (`dscp << 2`). Works on all Unix
    /// targets without `CAP_NET_ADMIN` (for policy routing via nftables/tc).
    pub(super) direct_dscp: Option<u8>,
    /// Interface whose current global /64 seeds random source addresses for
    /// direct-route IPv6 dials (rotates the source across the prefix; follows
    /// a dynamic prefix). Requires the /64 routed back via NDP proxy / ndppd.
    /// Linux only. Client mirror of the server's `outbound_ipv6_prefix_interface`.
    pub(super) direct_ipv6_prefix_interface: Option<String>,
    /// Explicit uplink groups with per-group LB + probe config.
    pub(super) uplink_group: Option<Vec<UplinkGroupSection>>,
    /// Policy routes mapping CIDR prefixes to groups or `direct`/`drop`.
    pub(super) route: Option<Vec<RouteSection>>,
    /// Override the path where active-uplink state is persisted.
    /// Defaults to the config file path with extension replaced by
    /// `.state.toml` (e.g. `config.toml` → `config.state.toml`).
    /// Set to a writable location when the config directory is read-only
    /// (e.g. `/var/lib/outline-client/state.toml`).
    pub(super) state_path: Option<PathBuf>,
    /// TCP session timeouts applied to SOCKS CONNECT and direct sessions.
    /// All fields optional; unset ones inherit compile-time defaults.
    pub(super) tcp_timeouts: Option<TcpTimeoutsSection>,
    /// Carrier-dial budget shared by every wire family. Unset keeps the
    /// compile-time default; raise it on links where a TLS/QUIC handshake
    /// cannot finish inside it (2G/EDGE).
    pub(super) dial: Option<DialSection>,
    /// Browser fingerprint diversification strategy applied to WS / XHTTP
    /// dials. Accepts `"off"` / `"none"` / `"disabled"` / `""` (default —
    /// wire shape unchanged), `"stable"` / `"process"` / `"process_stable"` /
    /// `"process-stable"` (one identity for the whole process),
    /// `"per_host_stable"` / `"per-host-stable"` / `"per-host"` /
    /// `"per_host"` (one identity per `(host, port)` for the lifetime of the
    /// process), or `"random"` (fresh profile per dial). See docs for the
    /// trade-offs.
    pub(super) fingerprint_profile: Option<outline_transport::FingerprintProfileStrategy>,
    /// Browser `process_stable` must use on this node instead of the
    /// hostname-seeded weighted pick: `"chrome"`, `"firefox"` or `"safari"`,
    /// without a version, so a profile refresh never invalidates the config.
    /// The browser must be in the pool of the OS the client runs on.
    /// Ignored by other strategies.
    pub(super) fingerprint_profile_pin: Option<String>,
    /// Adaptive carrier padding applied to WS / XHTTP dials (record-size
    /// obfuscation + optional cover traffic). Absent / `enabled = false`
    /// keeps the wire byte-identical. Config-synchronised: the server must
    /// run the matching `[padding]` block. See docs for the trade-offs.
    pub(super) padding: Option<PaddingSection>,
}

/// `[padding]` block (client side). Mirrors the server's `[padding]`; both
/// ends must agree since there is no on-wire capability bit.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PaddingSection {
    /// Master switch. Default `false`.
    pub(super) enabled: Option<bool>,
    /// Minimum pad bytes per frame. Default 0.
    pub(super) min_bytes: Option<u16>,
    /// Maximum pad bytes per frame (clamped up to `min_bytes`). Default 256.
    pub(super) max_bytes: Option<u16>,
    /// Emit pad-only cover frames while idle. Default `false`.
    pub(super) cover: Option<bool>,
    /// Idle gap before a cover frame, randomised in this range (ms).
    /// Defaults 250 / 1500.
    pub(super) cover_jitter_min_ms: Option<u64>,
    pub(super) cover_jitter_max_ms: Option<u64>,
    /// Active cover window after the last real write (seconds). `0` = unlimited. Default 10.
    pub(super) cover_window_secs: Option<u64>,
    /// Maximum cover frames emitted per idle spell. `0` = unlimited. Default 4.
    pub(super) cover_max_frames: Option<u32>,
    /// Per-frame interval backoff in percent (`150` = 1.5x per step; `100` = flat). Default 150.
    pub(super) cover_backoff_percent: Option<u32>,
    /// React to a server downstream-throttle signal by penalising the current
    /// uplink and migrating away. Default `false`.
    pub(super) react_to_throttle: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DialSection {
    /// Upper bound on a fresh carrier dial: TCP + TLS + HTTP upgrade, or the
    /// QUIC + HTTP/3 handshake. Default 10 s, which fits broadband and LTE.
    /// On an edge-class link a handshake needs far longer than that, and a
    /// budget that expires mid-handshake scores every attempt as a failure
    /// while the retries eat the bandwidth the handshake needed. Clamped to
    /// 2..=120 s. Raising it costs worst-case failover latency, since this is
    /// also what bounds a dial into a network black hole.
    pub(super) timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TcpTimeoutsSection {
    pub(super) post_client_eof_downstream_secs: Option<u64>,
    pub(super) upstream_response_secs: Option<u64>,
    pub(super) socks_upstream_idle_secs: Option<u64>,
    pub(super) direct_idle_secs: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Socks5Section {
    pub(super) listen: Option<SocketAddr>,
    pub(super) username: Option<String>,
    pub(super) password: Option<String>,
    pub(super) users: Option<Vec<Socks5UserSection>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Socks5UserSection {
    pub(super) username: Option<String>,
    pub(super) password: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct OutlineSection {
    pub(super) transport: Option<UplinkTransport>,
    pub(super) tcp_ws_url: Option<Url>,
    /// `transport = "ss"` only. Base URL for SS-over-XHTTP; dialed instead
    /// of `tcp_ws_url` when `tcp_mode` is `xhttp_h1` / `xhttp_h2` /
    /// `xhttp_h3`. Mirrors `vless_xhttp_url` for the SS payload.
    pub(super) tcp_xhttp_url: Option<Url>,
    pub(super) tcp_mode: Option<TransportMode>,
    pub(super) udp_ws_url: Option<Url>,
    pub(super) udp_xhttp_url: Option<Url>,
    pub(super) udp_mode: Option<TransportMode>,
    pub(super) vless_ws_url: Option<Url>,
    /// Base URL for VLESS-over-XHTTP packet-up. The session id is
    /// appended at dial time (one path segment after the base path).
    /// Required when `vless_mode` is `xhttp_h1` / `xhttp_h2` / `xhttp_h3`.
    pub(super) vless_xhttp_url: Option<Url>,
    pub(super) vless_mode: Option<TransportMode>,
    /// `transport = "ss"` combined-path mode — see `ConfigFile::ss_xhttp_url`.
    pub(super) ss_ws_url: Option<Url>,
    pub(super) ss_xhttp_url: Option<Url>,
    pub(super) ss_mode: Option<TransportMode>,
    #[serde(default, deserialize_with = "deserialize_opt_owf_url")]
    pub(super) owf_url: Option<Url>,
    pub(super) owf_mode: Option<TransportMode>,
    pub(super) owf_secret: Option<String>,
    pub(super) owf_cookie_name: Option<String>,
    pub(super) device_id: Option<String>,
    /// Share-link URI (`owf://…`, `vless://…`, or `ss://…`). Same semantics as
    /// `ConfigFile::link`; provided here so the inline-uplink shape can carry
    /// a one-line OWF, VLESS, or SS config.
    pub(super) link: Option<String>,
    pub(super) method: Option<CipherKind>,
    pub(super) password: Option<String>,
    pub(super) fwmark: Option<u32>,
    pub(super) dscp: Option<u8>,
    pub(super) ipv6_first: Option<bool>,
    pub(super) ipv4_only: Option<bool>,
    pub(super) uplinks: Option<Vec<UplinkSection>>,
    pub(super) probe: Option<ProbeSection>,
    pub(super) load_balancing: Option<LoadBalancingSection>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct MetricsSection {
    pub(super) listen: Option<SocketAddr>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ControlSection {
    pub(super) listen: Option<SocketAddr>,
    pub(super) token: Option<String>,
    pub(super) token_file: Option<PathBuf>,
}

#[cfg(feature = "tun")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TunSection {
    pub(super) path: Option<PathBuf>,
    pub(super) name: Option<String>,
    pub(super) mtu: Option<usize>,
    pub(super) max_flows: Option<usize>,
    /// Cap on concurrent *tunnelled* UDP flows — those that each own a carrier.
    /// A carrier costs ~28× a direct flow's socket in RSS, so `max_flows`
    /// (which prices both alike) is reached long after the memory is gone: on
    /// 2026-08-08 a `.102` flow burst held ~1155 flows against a 4096 limit
    /// while its 419 carriers drove RSS into the cgroup's `MemoryHigh` and
    /// froze the runtime. Overflow evicts the least-recently-seen tunnelled
    /// flow, as `max_flows` does; direct flows are never charged against it.
    /// Default `0` (only `max_flows` applies); set it on memory-capped hosts.
    pub(super) max_carrier_flows: Option<usize>,
    pub(super) idle_timeout_secs: Option<u64>,
    /// Process-wide cap on concurrent upstream dials, shared by the TCP and
    /// UDP TUN engines. A flow burst dials one carrier handshake per flow;
    /// over the cap, connect tasks queue for a permit (held for the dial
    /// only) and the burst handshakes in waves instead of all at once.
    /// Default `32`; `0` disables the gate.
    pub(super) max_concurrent_upstream_dials: Option<usize>,
    pub(super) tcp: Option<TunTcpSection>,
    pub(super) defrag_max_fragment_sets: Option<usize>,
    pub(super) defrag_max_fragments_per_set: Option<usize>,
    pub(super) defrag_max_total_bytes: Option<usize>,
    pub(super) defrag_max_bytes_per_set: Option<usize>,
    /// Built-in bypass for IKE / IPsec NAT-T traffic (UDP/500, UDP/4500).
    /// When `true`, those flows skip policy routing and use the direct path
    /// (same as `via = "direct"`), which lets VoWiFi / IKEv2 clients work
    /// without ESP transit through the proxy. Default `false`.
    pub(super) ipsec_bypass: Option<bool>,
    /// Whether the TUN UDP path may emit ICMP PTBs advertising a path
    /// MTU below QUIC v1's Initial-datagram minimum (1200 v4 / 1280 v6).
    /// Default `false` — sub-minimum PTBs would push compliant QUIC
    /// clients onto a TCP fallback. Set `true` to restore unconditional
    /// emission for VoWiFi / IKE-only setups. See `docs/TUN-PMTUD.md`.
    pub(super) pmtud_emit_below_quic_initial: Option<bool>,
    /// QUIC connection sniffing for the UDP path: recover the SNI from a QUIC
    /// Initial's ClientHello and send the domain (not the IP) upstream so the
    /// exit node resolves it. Default `true`. Mirrors `[tun.tcp] sniffing`.
    pub(super) sniff_quic: Option<bool>,
    /// Route UDP flows by the sniffed QUIC SNI (domain rules first, IP
    /// fallback), not just by the literal destination IP. Requires
    /// `sniff_quic`. Default `false`.
    pub(super) route_by_sni: Option<bool>,
    /// Domain suffixes included for sniff destination-override (TCP + QUIC):
    /// when set and non-empty, only a sniffed host matching at least one suffix
    /// is rewritten to a domain target (so the exit node resolves it); all other
    /// hosts keep the literal IP the client dialled. Default empty (all hosts
    /// eligible for override).
    pub(super) sniff_override_include: Option<Vec<String>>,
    /// File containing domain suffixes to include for destination-override (one per line).
    pub(super) sniff_override_include_file: Option<PathBuf>,
    /// Multiple files containing domain suffixes to include for destination-override.
    pub(super) sniff_override_include_files: Option<Vec<PathBuf>>,
    /// Domain suffixes excluded from sniff destination-override (TCP + QUIC):
    /// a sniffed host matching any suffix keeps the literal IP instead of being
    /// rewritten to a domain. Suffix match (`strava.com` covers
    /// `graphql.strava.com`). Use for sites where the client's own DNS beats
    /// the exit re-resolving (geo-wrong CDN edge). Default empty.
    pub(super) sniff_override_exclude: Option<Vec<String>>,
    /// File containing domain suffixes to exclude from destination-override (one per line).
    pub(super) sniff_override_exclude_file: Option<PathBuf>,
    /// Multiple files containing domain suffixes to exclude from destination-override.
    pub(super) sniff_override_exclude_files: Option<Vec<PathBuf>>,
    /// Poll interval in seconds for destination-override domain files on mtime change. Default `60`.
    pub(super) file_poll_secs: Option<u64>,
    /// Open the TUN device with `IFF_VNET_HDR` and write downlink data as TSO
    /// super-segments the kernel splits per MSS (Linux). Default `true`. Cuts
    /// the per-packet routing / nftables / conntrack / WireGuard cost on the
    /// write-heavy downlink. See `docs/TUN-GSO.md`.
    pub(super) gso: Option<bool>,
    /// Enable RX GRO (`TUNSETOFFLOAD`, `TUN_F_CSUM|TSO4|TSO6`) so the kernel
    /// coalesces inbound TCP into >MSS super-packets on read (Linux). Requires
    /// `gso`. Defaults to the value of `gso`. The uplink mirror of the downlink
    /// `gso` win; UDP stays per-datagram (no `USO`). See `docs/TUN-GSO.md`.
    pub(super) gro: Option<bool>,
    /// Enable UDP USO (`TUNSETOFFLOAD`, `TUN_F_CSUM|USO4|USO6`) so the writer
    /// coalesces equal-sized downlink UDP datagrams of one flow into a
    /// `GSO_UDP_L4` super-segment the kernel splits per datagram (Linux).
    /// Requires `gso`. Defaults to the value of `gso`: with the vnet header the
    /// kernel frames local UDP-GSO (QUIC/HTTP3 egress) as `GSO_UDP_L4`, only
    /// delivered intact when `TUN_F_USO` is requested, so `gso`/`gro` without USO
    /// breaks all UDP. Set to `false` explicitly to force it off (a diagnostic
    /// escape hatch). The UDP mirror of the downlink TCP TSO win. See
    /// `docs/TUN-GSO.md`.
    pub(super) uso: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct H2Section {
    pub(super) initial_stream_window_size: Option<u32>,
    pub(super) initial_connection_window_size: Option<u32>,
    pub(super) keepalive_interval_secs: Option<u64>,
    pub(super) keepalive_timeout_secs: Option<u64>,
}

/// QUIC carrier flow-control windows (HTTP/3 carriers) and keepalive. Larger
/// windows lift the single-stream `window / RTT` throughput ceiling on
/// long-RTT tunnels; reduce on memory-tight hosts.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct QuicSection {
    /// Per-stream receive window in bytes (default 8 MiB).
    pub(super) stream_receive_window: Option<u32>,
    /// Per-connection receive window in bytes (default 64 MiB).
    pub(super) receive_window: Option<u32>,
    /// Outbound QUIC PING keepalive interval in seconds (default: jittered 8..=12s).
    pub(super) keepalive_secs: Option<u64>,
    /// QUIC idle timeout in seconds (default: 30s from the browser profile, no jitter).
    pub(super) idle_timeout_secs: Option<u64>,
    /// Offer client UDP over HTTP/3 DATAGRAM on h3 carriers (default true).
    pub(super) udp_datagrams: Option<bool>,
}

#[cfg(feature = "tun")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TunTcpSection {
    pub(super) connect_timeout_secs: Option<u64>,
    pub(super) handshake_timeout_secs: Option<u64>,
    pub(super) half_close_timeout_secs: Option<u64>,
    pub(super) max_pending_server_bytes: Option<usize>,
    /// Engine-wide ceiling on the *sum* of all flows' pending downlink bytes.
    /// `max_pending_server_bytes` bounds one flow; a burst of concurrent bulk
    /// downloads legally holds N× that, which can run a low-RAM host out of
    /// memory. Over the budget every upstream reader parks (no aborts) until
    /// client ACKs drain the queues. Default `0` — disabled. Size it to what
    /// the host can spare, e.g. `67108864` (64 MiB) on a 1 GiB box.
    pub(super) pending_server_budget_bytes: Option<usize>,
    pub(super) backlog_abort_grace_secs: Option<u64>,
    pub(super) backlog_hard_limit_multiplier: Option<usize>,
    pub(super) backlog_no_progress_abort_secs: Option<u64>,
    /// Initial per-flow uplink receive window (bytes). A new flow advertises
    /// this much in the SYN-ACK and earns the rest of
    /// `max_buffered_client_bytes` as its bytes actually drain upstream, so a
    /// burst of dialling flows holds `N × this` instead of `N × 2 MiB`.
    /// Default `65536`; `0` starts every flow at the full window (pre-tuning
    /// behaviour).
    pub(super) initial_receive_window_bytes: Option<usize>,
    pub(super) max_buffered_client_segments: Option<usize>,
    pub(super) max_buffered_client_bytes: Option<usize>,
    pub(super) max_retransmits: Option<u32>,
    /// Hard ceiling on the per-flow downlink send rate, in Mbit/s. Caps the BBR
    /// pacing rate (including the STARTUP overshoot) so the stack never offers
    /// the last hop more than it can drain — set it a bit under the client's
    /// link speed (e.g. 90 for a 100 Mbit port) to stop line-rate bursts from
    /// overrunning the port buffer. `None`/0 disables the cap.
    pub(super) downlink_max_mbit: Option<u64>,
    pub(super) keepalive_idle_secs: Option<u64>,
    pub(super) keepalive_interval_secs: Option<u64>,
    pub(super) keepalive_max_probes: Option<u32>,
    /// Connection sniffing: extract the destination host from the first client
    /// bytes (TLS SNI / HTTP Host) and send the domain (not the IP) upstream,
    /// to be resolved by the exit node. Default `true`.
    pub(super) sniffing: Option<bool>,
    /// Max wait, in milliseconds, for the first sniffable client chunk before
    /// dialling by IP. Default 300.
    pub(super) sniff_timeout_ms: Option<u64>,
    /// SNI bypass for direct flows: re-resolve a sniffed domain through this
    /// node's local resolver and dial that IP instead of the client's literal
    /// IP. Fixes bypassed domains the client resolved (via a tunnelled / foreign
    /// resolver) to a dead/unreachable IP. Requires `sniffing`. Default false.
    pub(super) sniff_direct_reresolve: Option<bool>,
    /// Keep a tunnelled flow alive when its shared carrier dies: re-dial, have
    /// the server re-attach the upstream it parked, replay the byte gap both
    /// ways, and carry on instead of resetting the application's connection.
    /// Engages only on a **confirmed** server-side resume hit, so it is inert
    /// against a server with resumption disabled (the default server-side).
    /// Default true.
    pub(super) carrier_migration: Option<bool>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct UplinkSection {
    pub(crate) name: Option<String>,
    pub(crate) transport: Option<UplinkTransport>,
    pub(crate) tcp_ws_url: Option<Url>,
    /// `transport = "ss"` only. Base URL for SS-over-XHTTP; dialed instead
    /// of `tcp_ws_url` when `tcp_mode` is `xhttp_h1` / `xhttp_h2` /
    /// `xhttp_h3`. Mirrors `vless_xhttp_url` for the SS payload.
    pub(crate) tcp_xhttp_url: Option<Url>,
    pub(crate) tcp_mode: Option<TransportMode>,
    pub(crate) udp_ws_url: Option<Url>,
    pub(crate) udp_xhttp_url: Option<Url>,
    pub(crate) udp_mode: Option<TransportMode>,
    pub(crate) vless_ws_url: Option<Url>,
    /// Base URL for VLESS-over-XHTTP packet-up. See top-level field
    /// of the same name on `ConfigFile` for semantics.
    pub(crate) vless_xhttp_url: Option<Url>,
    pub(crate) vless_mode: Option<TransportMode>,
    /// `transport = "ss"` only. Combined-path mode: ONE URL carries both the
    /// TCP and UDP legs (the server splits them by a hidden discriminator in
    /// the session-id / WS token). `ss_xhttp_url` picks the XHTTP carrier,
    /// `ss_ws_url` the WS carrier; `ss_mode` is the single carrier mode for
    /// both legs. Mutually exclusive with the split `tcp_*` / `udp_*` fields.
    pub(crate) ss_ws_url: Option<Url>,
    pub(crate) ss_xhttp_url: Option<Url>,
    pub(crate) ss_mode: Option<TransportMode>,
    #[serde(default, deserialize_with = "deserialize_opt_owf_url")]
    pub(crate) owf_url: Option<Url>,
    pub(crate) owf_mode: Option<TransportMode>,
    pub(crate) owf_secret: Option<String>,
    pub(crate) owf_cookie_name: Option<String>,
    /// Share-link URI. An `owf://<base64url(owf_secret)>@HOST:PORT/BASE_PATH?...#NAME`
    /// link expands into `owf_url` / `owf_secret` / `owf_mode` /
    /// `owf_cookie_name` (`transport = "owf"`); a `vless://UUID@HOST:PORT?...#NAME`
    /// link expands into the matching `vless_id` / dial URL / `vless_mode`
    /// (`transport = "vless"`); an `ss://BASE64(method:password)@HOST:PORT?...#NAME`
    /// link expands into the combined-path `ss_*_url` / `ss_mode` / `method` /
    /// `password` (`transport = "ss"`). Mutually exclusive with the matching
    /// transport's explicit fields. See docs/UPLINK-CONFIGURATIONS.md
    /// "OWF share-link URIs" / "VLESS share-link URIs" / "SS share-link URIs".
    pub(crate) link: Option<String>,
    pub(crate) method: Option<CipherKind>,
    pub(crate) password: Option<String>,
    pub(crate) weight: Option<f64>,
    pub(crate) fwmark: Option<u32>,
    /// Optional 6-bit DSCP value (`0..=63`, RFC 2474) applied to outbound
    /// sockets for this uplink via `IP_TOS` / `IPV6_TCLASS` (`dscp << 2`).
    /// Inherited from `[outline].dscp` and inherited by fallbacks that omit it.
    pub(crate) dscp: Option<u8>,
    /// Keep this uplink's QUIC (`ws_h3` / `xhttp_h3`) sockets off UDP GSO.
    /// For an egress device that rejects segmented sends with `EIO` (no TX
    /// checksum offload — e.g. a VLAN on a NIC whose driver exposes no
    /// `vlan_features`), typically the one an `fwmark` routes to. Default
    /// `false`. Inherited by fallbacks that omit it.
    pub(crate) disable_udp_gso: Option<bool>,
    pub(crate) ipv6_first: Option<bool>,
    pub(crate) ipv4_only: Option<bool>,
    /// VLESS user id (hex/dashed), required when `transport = "vless"`.
    pub(crate) vless_id: Option<String>,
    /// New: group this uplink belongs to. Required when `[[uplink_group]]` is
    /// declared; optional in legacy config (all uplinks land in `default`).
    pub(crate) group: Option<String>,
    /// Per-uplink override for the browser fingerprint diversification
    /// strategy. Same accepted aliases as the top-level
    /// `fingerprint_profile` key (`"off"`, `"stable"`, `"random"`, …);
    /// omitted means inherit the top-level value. Useful for an uplink
    /// that must keep a byte-identical xray-style wire shape while
    /// siblings on the same `host:port` opt into per-host-stable.
    pub(crate) fingerprint_profile: Option<outline_transport::FingerprintProfileStrategy>,
    /// Optional list of fallback transports tried when the primary
    /// transport on this uplink fails to dial / chunk-0 in a single
    /// session. Each entry carries its own wire-shape fields; identity
    /// (name / weight / group) stays with the parent uplink. See
    /// [`FallbackSection`] for the accepted fields and
    /// `docs/UPLINK-CONFIGURATIONS.md` for the rationale.
    pub(crate) fallbacks: Option<Vec<FallbackSection>>,
    /// Random forward-only wire rotation. When `true`:
    ///   * the wire chain `[primary, fallbacks[0], fallbacks[1], …]` is
    ///     reshuffled once at config load (every process restart picks a
    ///     different ordering — primary may end up at any position),
    ///   * the active-wire state machine still advances forward through
    ///     the chain on consecutive dial failures (wrapping at the end),
    ///   * once the active wire has advanced through **every** wire of
    ///     the chain without a single successful dial in between, the
    ///     uplink is reported as runtime-failed on that transport so the
    ///     load balancer fails over to another uplink,
    ///   * any successful wire dial clears the "round" counter — traffic
    ///     stabilising on any wire restarts the round, and rotation
    ///     continues forward from the wire that just worked on the next
    ///     failure.
    ///
    /// Default `false` preserves the legacy operator-ordered chain and
    /// the existing sticky / wrap-forever wire state machine.
    pub(crate) shuffle_wires: Option<bool>,
    /// Per-wire carrier-downgrade switch. When omitted or `true`, the
    /// proxy keeps the legacy `h3 → h2 → h1` (and `xhttp_h3 →
    /// xhttp_h2 → xhttp_h1`) descent inside each WS / VLESS-XHTTP wire:
    /// after a carrier failure the wire is capped one rank lower for
    /// `mode_downgrade_secs`, and only when it has reached the family's
    /// floor (`ws_h1` / `xhttp_h1`) does the next failure roll over to
    /// the next wire (under `shuffle_wires`) or the next uplink.
    ///
    /// Set to `false` to skip the vertical cascade entirely on this
    /// uplink: `extend_mode_downgrade` is a no-op, no `mode_downgrade_*`
    /// state ever installs, and `wire_is_at_carrier_floor` reports
    /// every wire as "at floor" — failures move straight to the next
    /// wire (with `shuffle_wires = true`) or trigger the same legacy
    /// `record_wire_outcome` advance (without `shuffle_wires`). Useful
    /// when an operator knows the intermediate carriers (h2, h1) are
    /// also useless on the same wire — e.g. DPI drops the whole
    /// upstream regardless of HTTP version — so spending one
    /// `mode_downgrade_secs` window per rank before rotating is pure
    /// latency and wasted dial attempts.
    pub(crate) carrier_downgrade: Option<bool>,
    /// Per-uplink carrier-padding override. `None` (default) inherits the
    /// global `[padding] enabled`; `Some(true)` pads every dial on this uplink
    /// — even when the global default is off — using the scheme parameters
    /// (range / cover / jitter) from the global `[padding]` block; `Some(false)`
    /// keeps this uplink's wire plain even when the global default is on. Lets
    /// an operator pad their own servers while leaving a VLESS uplink to a
    /// third-party server (xray / sing-box) unpadded. TOML-only.
    pub(crate) padding: Option<bool>,
    /// Periodic active-wire reroll interval. Accepts human-readable
    /// duration strings: `"30s"`, `"5m"`, `"1h"`, `"1h30m"`, `"2d"`.
    /// When set, a background tokio task rerolls `active_wire` on TCP
    /// and UDP independently every interval to a random wire of the
    /// chain — picked collision-free against the other rotated uplinks
    /// in the same group on the same tick where possible. Per-wire
    /// failure counters (`active_wire_streak`,
    /// `wires_failed_in_round`, `consecutive_failures`,
    /// `consecutive_runtime_failures`) and any active downgrade-window
    /// pin are reset so the new wire starts with a clean budget.
    ///
    /// Useful as a defence against time-based DPI heuristics: even an
    /// uplink that has been working steadily on one wire will pivot
    /// to a fresh wire on every tick, refusing to look like a
    /// long-lived stable flow on any specific carrier shape.
    /// Independent of `shuffle_wires` (which only controls the
    /// initial chain order at config load) — the two can be combined
    /// or set independently.
    pub(crate) shuffle_timer: Option<String>,
    /// Whether this uplink is eligible to be selected as the cluster exit
    /// node in `single_exit` mode (`active_active` + `shared_resume`).
    /// Defaults to `true`. When `false`, the uplink still carries ingress
    /// traffic and relays sessions to the chosen exit over the mesh, and is
    /// only used as an emergency fallback exit if every `allow_exit = true`
    /// uplink is unhealthy (automatically failing back once any preferred
    /// exit recovers).
    pub(crate) allow_exit: Option<bool>,
}

/// One `[[outline.uplinks.fallbacks]]` entry. Mirrors the wire-shape
/// subset of [`UplinkSection`] — no `name` / `weight` / `group` (those are
/// parent-level) and `transport` is required unless a `link` supplies it
/// (no implicit default; the whole point of a fallback is to switch the
/// wire family). `cipher` / `password` / `fwmark` / `dscp` / `disable_udp_gso` /
/// `ipv6_first` / `fingerprint_profile` are optional and inherited from the
/// parent uplink at validation time.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct FallbackSection {
    /// `ss` / `vless`. Required unless `link` supplies the transport through
    /// its URI scheme (`ss://` → `ss`, `vless://` → `vless`); a value written
    /// next to a `link` must agree with the scheme.
    pub(crate) transport: Option<UplinkTransport>,
    pub(crate) tcp_ws_url: Option<Url>,
    /// `transport = "ss"` only. Base URL for SS-over-XHTTP; dialed instead
    /// of `tcp_ws_url` when `tcp_mode` is `xhttp_h1` / `xhttp_h2` /
    /// `xhttp_h3`. Mirrors `vless_xhttp_url` for the SS payload.
    pub(crate) tcp_xhttp_url: Option<Url>,
    pub(crate) tcp_mode: Option<TransportMode>,
    pub(crate) udp_ws_url: Option<Url>,
    pub(crate) udp_xhttp_url: Option<Url>,
    pub(crate) udp_mode: Option<TransportMode>,
    pub(crate) vless_ws_url: Option<Url>,
    pub(crate) vless_xhttp_url: Option<Url>,
    pub(crate) vless_mode: Option<TransportMode>,
    /// `transport = "ss"` combined-path mode — see `ConfigFile::ss_xhttp_url`.
    pub(crate) ss_ws_url: Option<Url>,
    pub(crate) ss_xhttp_url: Option<Url>,
    pub(crate) ss_mode: Option<TransportMode>,
    #[serde(default, deserialize_with = "deserialize_opt_owf_url")]
    pub(crate) owf_url: Option<Url>,
    pub(crate) owf_mode: Option<TransportMode>,
    pub(crate) owf_secret: Option<String>,
    pub(crate) owf_cookie_name: Option<String>,
    /// Share-link URI for this wire. An `owf://<base64url(owf_secret)>@HOST:PORT/BASE_PATH?...`
    /// link expands into `owf_url` / `owf_secret` / `owf_mode` / `owf_cookie_name`;
    /// a `vless://UUID@HOST:PORT?...` link expands into `vless_id` / `vless_*_url` /
    /// `vless_mode`; an `ss://BASE64(method:password)@HOST:PORT?...` link expands
    /// into the combined-path `ss_*_url` / `ss_mode` plus `method` / `password`.
    /// The scheme also supplies `transport`. Mutually exclusive with the explicit
    /// wire fields; `#NAME` is ignored (identity belongs to the parent uplink).
    /// See `docs/UPLINK-CONFIGURATIONS.md` "Per-uplink fallback transports".
    pub(crate) link: Option<String>,
    pub(crate) method: Option<CipherKind>,
    pub(crate) password: Option<String>,
    pub(crate) fwmark: Option<u32>,
    pub(crate) dscp: Option<u8>,
    pub(crate) disable_udp_gso: Option<bool>,
    pub(crate) ipv6_first: Option<bool>,
    pub(crate) ipv4_only: Option<bool>,
    pub(crate) vless_id: Option<String>,
    pub(crate) fingerprint_profile: Option<outline_transport::FingerprintProfileStrategy>,
}

/// New: explicit uplink group with its own LB config and probe override.
///
/// Top-level `[probe]` acts as a template; unspecified fields in
/// `[uplink_group.probe]` are inherited from it.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct UplinkGroupSection {
    pub(super) name: Option<String>,
    pub(super) mode: Option<LoadBalancingMode>,
    pub(super) routing_scope: Option<RoutingScope>,
    /// Share one resumption id across all uplinks in this group (scoped to the
    /// group name) so a mesh-cluster session survives an edge switch. Default
    /// `false` — only enable for a group whose uplinks are edges of one
    /// server-side `[cluster]`. See `docs/CLUSTER-DEPLOY.md`.
    pub(super) shared_resume: Option<bool>,
    /// Pin all sessions in an `active_active` cluster group (`shared_resume = true`)
    /// to a single exit host via `X-Outline-Home-Affinity` while entering over
    /// all healthy uplinks. Defaults to `true` when `mode = "active_active"` and
    /// `shared_resume = true`; set `false` to disable.
    pub(super) single_exit: Option<bool>,
    pub(super) sticky_ttl_secs: Option<u64>,
    pub(super) hysteresis_ms: Option<u64>,
    pub(super) failure_cooldown_secs: Option<u64>,
    pub(super) tcp_chunk0_failover_timeout_secs: Option<u64>,
    pub(super) warm_standby_tcp: Option<usize>,
    pub(super) warm_standby_udp: Option<usize>,
    pub(super) rtt_ewma_alpha: Option<f64>,
    /// Half-life, in seconds, of an RTT measurement's influence on ranking.
    /// A per-wire RTT slot keeps weight `0.5^(age / halflife)` and stops
    /// counting as measured after four half-lives, so an uplink held down by a
    /// measurement taken while its carrier was broken can recover on its own
    /// instead of being starved of the traffic that would re-measure it.
    /// Default: `300`. `0` disables decay (pre-1.6 ranking behaviour).
    pub(super) rtt_ewma_halflife_secs: Option<u64>,
    /// Strength of the carrier-loss latency inflation applied at scoring
    /// time: `1 + k · loss`. `0.0` (default) observes without acting — the
    /// loss ratio is measured and published, but selection is unchanged.
    pub(super) loss_latency_penalty_k: Option<f64>,
    /// Ceiling on the carrier-loss latency multiplier. Default: `4.0`, valid
    /// range `[1.0, 100.0]` (values outside it are rejected at load time).
    pub(super) loss_latency_inflation_max: Option<f64>,
    /// Sampling grid, in seconds, for carrier loss counters. Default: `10`.
    pub(super) loss_sample_interval_secs: Option<u64>,
    /// Minimum packets a wire must send within one sampling window for that
    /// window's loss ratio to count. Default: `200`.
    pub(super) loss_sample_min_packets: Option<u64>,
    /// Smoothing factor for the per-wire loss EWMA. Default: `0.2`.
    pub(super) loss_ewma_alpha: Option<f64>,
    pub(super) failure_penalty_ms: Option<u64>,
    pub(super) failure_penalty_max_ms: Option<u64>,
    pub(super) failure_penalty_halflife_secs: Option<u64>,
    /// Cooldown before retrying the configured "advanced" dial mode (H3)
    /// after a failure forced a fall-back to H2. The legacy
    /// alias `h3_downgrade_secs` (from when the cooldown only covered
    /// H3 → H2) is still accepted. Default: 60.
    #[serde(alias = "h3_downgrade_secs")]
    pub(super) mode_downgrade_secs: Option<u64>,
    /// Upper bound for exponential backoff of loss-driven H3→H2 downgrade
    /// windows (`base → 2× → 4× → … → max`). Default: `15 * mode_downgrade_secs`.
    pub(super) mode_downgrade_max_secs: Option<u64>,
    /// Loss-driven H3→H2 carrier downgrade: loss ratio (in `[0, 1]`) above
    /// which an active QUIC/H3 carrier counts as loss-degraded for downgrade.
    /// `0.0` (default) disables the check independently of `loss_downgrade_secs`.
    pub(super) loss_downgrade_ratio: Option<f64>,
    /// How long `loss_downgrade_ratio` must be exceeded **continuously** on an
    /// active H3 wire before all H3 wires of that uplink (for that transport)
    /// are capped to H2 with exponential backoff. Unset or `0` disables.
    pub(super) loss_downgrade_secs: Option<u64>,
    /// Strict-mode carrier-quality failover: switch the active uplink away
    /// once it has been continuously carrier-degraded (dialing below its
    /// configured carrier, e.g. capped `ws_h3 -> ws_h2`) for this many
    /// seconds while an equal-or-higher-weight, non-degraded, probe-stable
    /// candidate exists. `0` disables. Default: `3 * mode_downgrade_secs`.
    pub(super) carrier_degraded_failover_secs: Option<u64>,
    /// Loss-driven strict-mode failover: loss ratio (in `[0, 1]`) above
    /// which the active uplink's active-wire carrier counts as degraded for
    /// this check. `0.0` (default) disables the check entirely — this is
    /// the one part of the carrier-loss feature that moves traffic without
    /// an operator setting it explicitly, so it ships inert like the rest.
    /// See `docs/UPLINK-CONFIGURATIONS.md` "Carrier loss in uplink
    /// selection".
    pub(super) loss_failover_ratio: Option<f64>,
    /// How long `loss_failover_ratio` must be exceeded **continuously**
    /// (one tick back at or below it restarts the clock) before the strict
    /// active uplink yields to a clean, equal-or-higher-weight sibling.
    /// Unset (default) disables the check independently of
    /// `loss_failover_ratio`.
    pub(super) loss_failover_secs: Option<u64>,
    pub(super) latency_failover_delta_ms: Option<u64>,
    pub(super) latency_failover_ratio: Option<f64>,
    pub(super) latency_failover_secs: Option<u64>,
    /// Window over which consecutive runtime (data-plane) failures are
    /// counted toward the health-flip escalation. A new failure arriving
    /// later than this window after the previous one resets the streak to
    /// 1 instead of incrementing. `0` disables decay (legacy behaviour).
    /// Default: 60.
    pub(super) runtime_failure_window_secs: Option<u64>,
    /// Window over which consecutive **chunk-0 timeouts** on a single
    /// uplink/transport are counted toward the same `probe.min_failures`
    /// health-flip escalation. Independent of `runtime_failure_window` and
    /// typically much wider so sparse chunk-0 timeouts (silent upstream
    /// pattern) still accumulate and trigger an active-uplink switch.
    /// `0` disables the dedicated counter. Default: 300 (5 min).
    pub(super) chunk0_failure_window_secs: Option<u64>,
    /// In `routing_scope = "global"`, gate the active uplink on UDP health
    /// alongside TCP health. Default: `false` — UDP failures are
    /// informational and do not kick the active. `true` restores pre-1.4.x
    /// strict behaviour.
    pub(super) global_udp_strict_health: Option<bool>,
    pub(super) udp_ws_keepalive_secs: Option<u64>,
    pub(super) tcp_ws_keepalive_secs: Option<u64>,
    pub(super) tcp_ws_standby_keepalive_secs: Option<u64>,
    pub(super) tcp_active_keepalive_secs: Option<u64>,
    pub(super) warm_probe_keepalive_secs: Option<u64>,
    pub(super) auto_failback: Option<bool>,
    /// Rank wire / carrier-family selection by liveness (weighted-random with
    /// a decaying penalty). Default: `true`. Set to `false` to restore the
    /// legacy fixed cyclic wire order + binary carrier downgrade cap.
    pub(super) health_weighted_selection: Option<bool>,
    /// Let the TUN ingress walk the fallback-wire chain. Default: `false`.
    pub(super) tun_wire_dial: Option<bool>,
    /// Floor on the per-candidate selection weight, in `[0, 1]`, when
    /// `health_weighted_selection` is on. Default: `0.05`.
    pub(super) health_weight_floor: Option<f64>,
    pub(super) vless_udp_max_sessions: Option<usize>,
    pub(super) vless_udp_session_idle_secs: Option<u64>,
    pub(super) vless_udp_janitor_interval_secs: Option<u64>,
    /// Maximum bytes of recently-sent uplink payload kept buffered for
    /// the Ack-Prefix Protocol mid-session retry path. On a mid-session
    /// transport reset the client re-dials with the capability bit, the
    /// server reports its `up_acked` offset on the new stream's first
    /// SS-AEAD chunk, and the client replays the buffered tail from
    /// that offset. `0` disables retry (and stops buffering). Default:
    /// 256 KiB. See `docs/UPLINK-CONFIGURATIONS.md` for guidance.
    pub(super) tcp_mid_session_retry_buffer_bytes: Option<usize>,
    /// Maximum number of mid-session redial attempts per pinned SOCKS
    /// TCP session. `0` disables retry entirely (equivalent to
    /// `tcp_mid_session_retry_buffer_bytes = 0`); higher values
    /// allow successive redials when each previous one also fails.
    /// Default: `1`.
    pub(super) tcp_mid_session_retry_budget: Option<u8>,
    /// Behaviour on a chunk larger than the mid-session retry
    /// buffer cap. `"soft"` (default) keeps the session alive and
    /// surfaces `failed_replay` on future retries; `"hard"` drops
    /// the session immediately to guarantee retryability for the
    /// rest. See the same-named field on `LoadBalancingConfig` for
    /// full semantics.
    pub(super) tcp_mid_session_retry_overflow_policy: Option<outline_uplink::OverflowPolicy>,
    /// Hard upper bound on how long the orchestrator waits for the
    /// v1 Ack-Prefix control frame on a successful resume hit.
    /// Default: 5 seconds. See the same-named field on
    /// `LoadBalancingConfig` for full semantics.
    pub(super) tcp_mid_session_retry_consume_timeout_secs: Option<u64>,
    /// Per-group override of `tcp_symmetric_replay_enabled`. Default
    /// inherits the top-level value (`true`).
    pub(super) tcp_symmetric_replay_enabled: Option<bool>,
    /// Per-group override of `tcp_symmetric_replay_max_bytes`. Default
    /// inherits the top-level value (`1_048_576`).
    pub(super) tcp_symmetric_replay_max_bytes: Option<usize>,
    /// Suppress local ICMP echo replies on the TUN interface for
    /// destinations routed to this group while every uplink in the group
    /// is down — lets external watchdogs detect a dead tunnel by pinging
    /// through it. Default: `false` (always reply).
    pub(super) tun_suppress_icmp_reply_when_down: Option<bool>,
    /// How fresh the group's health verdict must be for that echo reply to
    /// still count as a liveness signal, in seconds. `healthy` is sticky, so
    /// a daemon whose probe loop died would otherwise answer `ping` forever
    /// off a verdict nobody revisited. Unset derives the window from the
    /// probe schedule (`max(3 x interval, liveness_interval + 60s, 60s)`);
    /// `0` drops the freshness requirement. Ignored without probes.
    pub(super) tun_icmp_liveness_window_secs: Option<u64>,
    /// Dispatch traffic routed to this group `direct` (bypassing the
    /// tunnel) while the group has no healthy uplink. Group-level analogue
    /// of a `fallback_direct = true` route fallback; explicit `[[route]]`
    /// fallbacks take precedence. Default: `false`.
    pub(super) bypass_when_down: Option<bool>,
    /// Wall-clock times (`"HH:MM"`, system local time) at which the strict
    /// active uplink is re-selected (weighted-random, forced move; soft switch
    /// when the group has `shared_resume`). Mutually exclusive with
    /// `reselect_interval`. Requires `mode = "active_passive"`.
    pub(super) reselect_at: Option<Vec<String>>,
    /// Period between automatic re-selections ("10h", "1h30m", bare seconds).
    /// Mutually exclusive with `reselect_at`. Requires `mode = "active_passive"`.
    pub(super) reselect_interval: Option<String>,
    /// Derive the scheduled re-selection order deterministically so that nodes
    /// sharing this group config pick the same uplink without coordinating.
    /// Requires `reselect_at`. Default: `false`.
    pub(super) reselect_sync: Option<bool>,
    /// Per-group override of top-level `[probe]`; unspecified fields inherit.
    pub(crate) probe: Option<ProbeSection>,
}

/// New: policy routing rule.
///
/// Exactly one of `default = true` or non-empty `prefixes`/`file`/`files`
/// must be set.
/// `via` picks the target: either a group name or the reserved `"direct"`.
/// At most one of `fallback_via` / `fallback_direct` / `fallback_drop` is allowed.
///
/// Prefix sources are merged: inline `prefixes`, a single `file`, and any
/// additional paths in `files` all contribute to the same CIDR set.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct RouteSection {
    pub(super) prefixes: Option<Vec<String>>,
    pub(super) file: Option<PathBuf>,
    pub(super) files: Option<Vec<PathBuf>>,
    /// Domain suffixes matched against domain targets (e.g. SOCKS5h
    /// hostnames), which CIDR prefixes can never see. `"example.com"`
    /// matches the domain and all its subdomains; `"*"` matches every
    /// domain. Sources are merged like the prefix sources.
    pub(super) domains: Option<Vec<String>>,
    pub(super) domain_file: Option<PathBuf>,
    pub(super) domain_files: Option<Vec<PathBuf>>,
    pub(super) file_poll_secs: Option<u64>,
    pub(super) default: Option<bool>,
    pub(super) via: Option<String>,
    pub(super) fallback_via: Option<String>,
    pub(super) fallback_direct: Option<bool>,
    pub(super) fallback_drop: Option<bool>,
    /// If true, the rule matches addresses NOT in the prefix list.
    /// Useful for "tunnel only listed prefixes, everything else goes direct".
    /// Applies to CIDR prefixes only; combining with `domains` is rejected.
    pub(super) invert: Option<bool>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProbeSection {
    pub(super) interval_secs: Option<u64>,
    pub(super) timeout_secs: Option<u64>,
    pub(super) max_concurrent: Option<usize>,
    pub(super) max_dials: Option<usize>,
    pub(super) min_failures: Option<usize>,
    pub(super) attempts: Option<usize>,
    pub(super) ws: Option<WsProbeSection>,
    pub(super) http: Option<HttpProbeSection>,
    pub(super) dns: Option<DnsProbeSection>,
    pub(super) tcp: Option<TcpProbeSection>,
    pub(crate) tls: Option<TlsProbeSection>,
    /// When false, disables the "skip probe when uplink already carries
    /// healthy traffic" optimisation. Default true (skip enabled).
    pub(super) skip_when_active: Option<bool>,
    /// Liveness-probe interval in seconds. Even when the activity-based
    /// skip would otherwise hold, force a probe cycle to run after this
    /// many seconds without one. `0` disables the override; defaults to
    /// 300 (5 minutes).
    pub(super) liveness_interval_secs: Option<u64>,
    /// Standby-probe backoff interval in seconds for healthy, idle uplinks.
    /// Each uplink gets an independent ±30% jittered deadline so backup paths
    /// do not pulse in lockstep every `interval_secs`. `0` disables standby
    /// backoff; defaults to 120.
    pub(super) standby_interval_secs: Option<u64>,
    /// Bare-TCP reachability pre-check on every endpoint of an uplink,
    /// ahead of the carrier/application probes. After `min_failures`
    /// cycles in which no endpoint accepts a connect, the uplink is marked
    /// down immediately — no carrier descent, no wire-by-wire walk, which
    /// is what turns "host switched off" from a multi-minute discovery
    /// into a couple of cycles. Default false: a closed TCP port is read
    /// as "server gone", which misjudges an endpoint that serves QUIC/H3
    /// on UDP with the matching TCP port shut.
    pub(super) endpoint_check: Option<bool>,
    /// Per-endpoint deadline for `endpoint_check`, in milliseconds. Keep it
    /// well under `timeout_secs`: a dead host costs the full deadline every
    /// cycle (a blackholed SYN never draws an RST). Defaults to 2000.
    pub(super) endpoint_check_timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct WsProbeSection {
    pub(super) enabled: Option<bool>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct HttpProbeSection {
    /// Single URL form (legacy / convenience). Either `url` or `urls` must
    /// be set; if both are set, `urls` wins.
    pub(super) url: Option<Url>,
    /// Rotation list. The probe advances through this list one entry per
    /// cycle so each cycle hits a different endpoint, surfacing per-site
    /// outages and spreading load.
    pub(super) urls: Option<Vec<Url>>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct DnsProbeSection {
    pub(super) server: String,
    pub(super) port: Option<u16>,
    pub(super) name: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(super) struct TcpProbeSection {
    pub(super) host: String,
    pub(super) port: Option<u16>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct TlsProbeSection {
    /// Single target form (legacy / convenience). Either `target` or
    /// `targets` must be set; if both are set, `targets` wins.
    /// Accepts `"host:port"` or just `"host"` (port defaults to 443).
    pub(super) target: Option<String>,
    /// Rotation list. Each entry is `"host:port"` (or `"host"` for port 443);
    /// the probe advances through the list one entry per cycle, surfacing
    /// per-SNI filtering instead of masking it behind one still-reachable target.
    pub(crate) targets: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct LoadBalancingSection {
    pub(super) mode: Option<LoadBalancingMode>,
    pub(super) routing_scope: Option<RoutingScope>,
    /// Share one resumption id across all uplinks in this group (scoped to the
    /// group name) so a mesh-cluster session survives an edge switch. Default
    /// `false` — only enable for a group whose uplinks are edges of one
    /// server-side `[cluster]`. See `docs/CLUSTER-DEPLOY.md`.
    pub(super) shared_resume: Option<bool>,
    /// Pin all sessions in an `active_active` cluster group (`shared_resume = true`)
    /// to a single exit host via `X-Outline-Home-Affinity` while entering over
    /// all healthy uplinks. Defaults to `true` when `mode = "active_active"` and
    /// `shared_resume = true`; set `false` to disable.
    pub(super) single_exit: Option<bool>,
    pub(super) sticky_ttl_secs: Option<u64>,
    pub(super) hysteresis_ms: Option<u64>,
    pub(super) failure_cooldown_secs: Option<u64>,
    pub(super) tcp_chunk0_failover_timeout_secs: Option<u64>,
    pub(super) warm_standby_tcp: Option<usize>,
    pub(super) warm_standby_udp: Option<usize>,
    pub(super) rtt_ewma_alpha: Option<f64>,
    /// Half-life, in seconds, of an RTT measurement's influence on ranking.
    /// A per-wire RTT slot keeps weight `0.5^(age / halflife)` and stops
    /// counting as measured after four half-lives, so an uplink held down by a
    /// measurement taken while its carrier was broken can recover on its own
    /// instead of being starved of the traffic that would re-measure it.
    /// Default: `300`. `0` disables decay (pre-1.6 ranking behaviour).
    pub(super) rtt_ewma_halflife_secs: Option<u64>,
    /// Strength of the carrier-loss latency inflation applied at scoring
    /// time: `1 + k · loss`. `0.0` (default) observes without acting — the
    /// loss ratio is measured and published, but selection is unchanged.
    pub(super) loss_latency_penalty_k: Option<f64>,
    /// Ceiling on the carrier-loss latency multiplier. Default: `4.0`, valid
    /// range `[1.0, 100.0]` (values outside it are rejected at load time).
    pub(super) loss_latency_inflation_max: Option<f64>,
    /// Sampling grid, in seconds, for carrier loss counters. Default: `10`.
    pub(super) loss_sample_interval_secs: Option<u64>,
    /// Minimum packets a wire must send within one sampling window for that
    /// window's loss ratio to count. Default: `200`.
    pub(super) loss_sample_min_packets: Option<u64>,
    /// Smoothing factor for the per-wire loss EWMA. Default: `0.2`.
    pub(super) loss_ewma_alpha: Option<f64>,
    pub(super) failure_penalty_ms: Option<u64>,
    pub(super) failure_penalty_max_ms: Option<u64>,
    pub(super) failure_penalty_halflife_secs: Option<u64>,
    /// Cooldown before retrying the configured "advanced" dial mode (H3)
    /// after a failure forced a fall-back to H2. The legacy
    /// alias `h3_downgrade_secs` (from when the cooldown only covered
    /// H3 → H2) is still accepted. Default: 60.
    #[serde(alias = "h3_downgrade_secs")]
    pub(super) mode_downgrade_secs: Option<u64>,
    /// Upper bound for exponential backoff of loss-driven H3→H2 downgrade
    /// windows (`base → 2× → 4× → … → max`). Default: `15 * mode_downgrade_secs`.
    pub(super) mode_downgrade_max_secs: Option<u64>,
    /// Loss-driven H3→H2 carrier downgrade: loss ratio (in `[0, 1]`) above
    /// which an active QUIC/H3 carrier counts as loss-degraded for downgrade.
    /// `0.0` (default) disables the check independently of `loss_downgrade_secs`.
    pub(super) loss_downgrade_ratio: Option<f64>,
    /// How long `loss_downgrade_ratio` must be exceeded **continuously** on an
    /// active H3 wire before all H3 wires of that uplink (for that transport)
    /// are capped to H2 with exponential backoff. Unset or `0` disables.
    pub(super) loss_downgrade_secs: Option<u64>,
    /// Strict-mode carrier-quality failover: switch the active uplink away
    /// once it has been continuously carrier-degraded (dialing below its
    /// configured carrier, e.g. capped `ws_h3 -> ws_h2`) for this many
    /// seconds while an equal-or-higher-weight, non-degraded, probe-stable
    /// candidate exists. `0` disables. Default: `3 * mode_downgrade_secs`.
    pub(super) carrier_degraded_failover_secs: Option<u64>,
    /// Loss-driven strict-mode failover: loss ratio (in `[0, 1]`) above
    /// which the active uplink's active-wire carrier counts as degraded for
    /// this check. `0.0` (default) disables the check entirely — this is
    /// the one part of the carrier-loss feature that moves traffic without
    /// an operator setting it explicitly, so it ships inert like the rest.
    /// See `docs/UPLINK-CONFIGURATIONS.md` "Carrier loss in uplink
    /// selection".
    pub(super) loss_failover_ratio: Option<f64>,
    /// How long `loss_failover_ratio` must be exceeded **continuously**
    /// (one tick back at or below it restarts the clock) before the strict
    /// active uplink yields to a clean, equal-or-higher-weight sibling.
    /// Unset (default) disables the check independently of
    /// `loss_failover_ratio`.
    pub(super) loss_failover_secs: Option<u64>,
    pub(super) latency_failover_delta_ms: Option<u64>,
    pub(super) latency_failover_ratio: Option<f64>,
    pub(super) latency_failover_secs: Option<u64>,
    /// Window over which consecutive runtime (data-plane) failures are
    /// counted toward the health-flip escalation. A new failure arriving
    /// later than this window after the previous one resets the streak to
    /// 1 instead of incrementing. `0` disables decay (legacy behaviour).
    /// Default: 60.
    pub(super) runtime_failure_window_secs: Option<u64>,
    /// Window over which consecutive **chunk-0 timeouts** on a single
    /// uplink/transport are counted toward the same `probe.min_failures`
    /// health-flip escalation. Independent of `runtime_failure_window` and
    /// typically much wider so sparse chunk-0 timeouts (silent upstream
    /// pattern) still accumulate and trigger an active-uplink switch.
    /// `0` disables the dedicated counter. Default: 300 (5 min).
    pub(super) chunk0_failure_window_secs: Option<u64>,
    /// In `routing_scope = "global"`, gate the active uplink on UDP health
    /// alongside TCP health. Default: `false` — UDP failures are
    /// informational and do not kick the active. `true` restores pre-1.4.x
    /// strict behaviour.
    pub(super) global_udp_strict_health: Option<bool>,
    pub(super) udp_ws_keepalive_secs: Option<u64>,
    pub(super) tcp_ws_keepalive_secs: Option<u64>,
    pub(super) tcp_ws_standby_keepalive_secs: Option<u64>,
    pub(super) tcp_active_keepalive_secs: Option<u64>,
    pub(super) warm_probe_keepalive_secs: Option<u64>,
    pub(super) auto_failback: Option<bool>,
    /// Rank wire / carrier-family selection by liveness (weighted-random with
    /// a decaying penalty). Default: `true`. Set to `false` to restore the
    /// legacy fixed cyclic wire order + binary carrier downgrade cap.
    pub(super) health_weighted_selection: Option<bool>,
    /// Let the TUN ingress walk the fallback-wire chain. Default: `false`.
    pub(super) tun_wire_dial: Option<bool>,
    /// Floor on the per-candidate selection weight, in `[0, 1]`, when
    /// `health_weighted_selection` is on. Default: `0.05`.
    pub(super) health_weight_floor: Option<f64>,
    pub(super) vless_udp_max_sessions: Option<usize>,
    pub(super) vless_udp_session_idle_secs: Option<u64>,
    pub(super) vless_udp_janitor_interval_secs: Option<u64>,
    /// Mid-session retry buffer cap (bytes). See the same-named field on
    /// `UplinkGroupSection` for full semantics; this top-level entry is
    /// the global default applied to every group that does not override
    /// it. Default: 256 KiB. `0` disables retry and the buffer.
    pub(super) tcp_mid_session_retry_buffer_bytes: Option<usize>,
    /// Mid-session retry budget per session. See the same-named field
    /// on `UplinkGroupSection` for full semantics. Default: `1`.
    pub(super) tcp_mid_session_retry_budget: Option<u8>,
    /// Mid-session retry overflow policy (`"soft"` / `"hard"`). See
    /// the same-named field on `UplinkGroupSection` for full
    /// semantics. Default: `"soft"`.
    pub(super) tcp_mid_session_retry_overflow_policy: Option<outline_uplink::OverflowPolicy>,
    /// Hard upper bound on how long the orchestrator waits for the
    /// v1 Ack-Prefix control frame on a successful resume hit. See
    /// the same-named field on `UplinkGroupSection` for full
    /// semantics. Default: `5`.
    pub(super) tcp_mid_session_retry_consume_timeout_secs: Option<u64>,
    /// Whether to opt into the v2 Symmetric Downlink Replay protocol
    /// on mid-session retry redials. Default: `true`. Setting `false`
    /// suppresses the v2 advertise without disabling v1.x retry. See
    /// `docs/SESSION-RESUMPTION.md` (server repo) § Symmetric
    /// Downlink Replay (v2).
    pub(super) tcp_symmetric_replay_enabled: Option<bool>,
    /// Hard cap on the v2 `replay_len` the client will accept from
    /// the server. Default: `1_048_576` (1 MiB). Replies above this
    /// drop the session — protection against a malicious server
    /// inducing unbounded memory pressure on the client.
    pub(super) tcp_symmetric_replay_max_bytes: Option<usize>,
    /// Suppress local ICMP echo replies on the TUN interface while
    /// every uplink in the (implicit) group is down. See the
    /// same-named field on `UplinkGroupSection`. Default: `false`.
    pub(super) tun_suppress_icmp_reply_when_down: Option<bool>,
    /// Freshness window for the health verdict behind that echo reply, in
    /// seconds. See the same-named field on `UplinkGroupSection`.
    pub(super) tun_icmp_liveness_window_secs: Option<u64>,
    /// Dispatch traffic `direct` (bypassing the tunnel) while the
    /// (implicit) group has no healthy uplink. See the same-named
    /// field on `UplinkGroupSection`. Default: `false`.
    pub(super) bypass_when_down: Option<bool>,
    /// Wall-clock times (`"HH:MM"`, system local time) at which the strict
    /// active uplink is re-selected (weighted-random, forced move; soft switch
    /// when the group has `shared_resume`). Mutually exclusive with
    /// `reselect_interval`. Requires `mode = "active_passive"`.
    pub(super) reselect_at: Option<Vec<String>>,
    /// Period between automatic re-selections ("10h", "1h30m", bare seconds).
    /// Mutually exclusive with `reselect_at`. Requires `mode = "active_passive"`.
    pub(super) reselect_interval: Option<String>,
    /// Derive the scheduled re-selection order deterministically so that nodes
    /// sharing this group config pick the same uplink. See the same-named
    /// field on `UplinkGroupSection`. Requires `reselect_at`. Default: `false`.
    pub(super) reselect_sync: Option<bool>,
}
