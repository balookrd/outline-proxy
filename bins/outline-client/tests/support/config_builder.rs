#![allow(dead_code)]
//! Programmatic TOML generation for the server (`outline-server`) and the
//! grouped client (`outline-client`). Field names are taken verbatim from the
//! serde schemas (`bins/outline-server/src/config/file.rs` +
//! `user_entry.rs`, and `bins/outline-client/src/config/schema.rs`); every
//! section is `deny_unknown_fields`, so a typo here is a parse error at start.
//!
//! Conventions shared by all e2e tests:
//! * SS1 cipher (`chacha20-ietf-poly1305`) — plain string password, no PSK.
//! * One server (with [`ServerConfig::all_paths`]) multiplexes SS / VLESS over
//!   WS / XHTTP on a single TCP port (+ an optional H3 UDP port).
//! * A single client group named `"default"`, so no `[[route]]` is needed.
//! * Host `127.0.0.1` for both cleartext and TLS — the test leaf cert carries
//!   `127.0.0.1` as an IP SAN alongside `localhost`.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::Path;

pub const TEST_METHOD: &str = "chacha20-ietf-poly1305";
pub const TEST_PASSWORD: &str = "e2e-test-password";
pub const TEST_VLESS_ID: &str = "11111111-2222-3333-4444-555555555555";

pub const PATH_SS_TCP: &str = "/tcp";
pub const PATH_SS_UDP: &str = "/udp";
pub const PATH_SS_XHTTP: &str = "/ssx";
pub const PATH_VLESS_WS: &str = "/vlessws";
pub const PATH_VLESS_XHTTP: &str = "/vlessx";
/// Combined SS-over-WS base path: TCP and UDP legs share it, the server splits
/// them by a hidden token bit. Distinct from every split / vless path so it can
/// coexist with `all_paths()`.
pub const PATH_SS_WS_COMBINED: &str = "/sscomb";
pub const PATH_SS_XHTTP_COMBINED: &str = "/ssxcomb";

// ── Server config ────────────────────────────────────────────────────────────

/// One `[[endpoint]]` entry the generated config exposes: a dial path, its
/// `EndpointKind` (as the on-wire snake_case string —
/// `bins/outline-server/src/config/endpoint.rs`), and whether the wire
/// frames it with the padding scheme.
struct EndpointEntry {
    path: String,
    kind: &'static str,
    padded: bool,
}

struct ServerClusterSpec {
    shard_id: u8,
    psk_b64: String,
    mesh_listen: SocketAddr,
    peers: Vec<(u8, SocketAddr)>,
}

pub struct ServerConfig {
    listen: SocketAddr,
    method: String,
    endpoints: Vec<EndpointEntry>,
    user_password: Option<String>,
    user_vless_id: Option<String>,
    session_resumption: bool,
    downlink_buffer_bytes: Option<usize>,
    /// `cover` toggle for the `[padding]` block. `None` until
    /// [`Self::with_padding`] is called, in which case no `[padding]` block
    /// is emitted at all.
    padding_cover: Option<bool>,
    tls: Option<(String, String)>,
    h3: Option<(SocketAddr, Vec<String>)>,
    metrics: Option<SocketAddr>,
    cluster: Option<ServerClusterSpec>,
}

impl ServerConfig {
    pub fn new(listen: SocketAddr) -> Self {
        Self {
            listen,
            method: TEST_METHOD.to_string(),
            endpoints: Vec::new(),
            user_password: None,
            user_vless_id: None,
            session_resumption: false,
            downlink_buffer_bytes: None,
            padding_cover: None,
            tls: None,
            h3: None,
            metrics: None,
            cluster: None,
        }
    }

    fn push_endpoint(&mut self, path: &str, kind: &'static str) {
        self.endpoints.push(EndpointEntry {
            path: path.to_string(),
            kind,
            padded: false,
        });
    }

    /// Enable every cleartext path + a user that carries both an SS password
    /// and a VLESS id, so one server serves all four protocol×carrier shapes.
    pub fn all_paths(mut self) -> Self {
        self.push_endpoint(PATH_SS_TCP, "ws_ss_tcp");
        self.push_endpoint(PATH_SS_UDP, "ws_ss_udp");
        self.push_endpoint(PATH_VLESS_WS, "ws_vless");
        self.push_endpoint(PATH_SS_XHTTP, "xhttp_ss_tcp");
        self.push_endpoint(PATH_VLESS_XHTTP, "xhttp_vless");
        self.user_password = Some(TEST_PASSWORD.into());
        self.user_vless_id = Some(TEST_VLESS_ID.into());
        self
    }

    pub fn with_tls(mut self, cert_path: &Path, key_path: &Path) -> Self {
        self.tls = Some((path_str(cert_path), path_str(key_path)));
        self
    }

    /// Add an H3/QUIC listener. ALPN typically `["h3", "vless", "ss"]`
    /// (HTTP/3+WS, raw-VLESS-over-QUIC, raw-SS-over-QUIC). Requires TLS.
    pub fn with_h3(mut self, listen: SocketAddr, alpn: &[&str]) -> Self {
        self.h3 = Some((listen, alpn.iter().map(|s| s.to_string()).collect()));
        self
    }

    pub fn with_session_resumption(mut self, downlink_buffer_bytes: usize) -> Self {
        self.session_resumption = true;
        self.downlink_buffer_bytes = Some(downlink_buffer_bytes);
        self
    }

    pub fn with_metrics(mut self, listen: SocketAddr) -> Self {
        self.metrics = Some(listen);
        self
    }

    pub fn with_cluster(
        mut self,
        shard_id: u8,
        psk_b64: &str,
        mesh_listen: SocketAddr,
        peers: Vec<(u8, SocketAddr)>,
    ) -> Self {
        self.cluster = Some(ServerClusterSpec {
            shard_id,
            psk_b64: psk_b64.to_string(),
            mesh_listen,
            peers,
        });
        self
    }

    /// Add a combined SS-over-WS base path ([`PATH_SS_WS_COMBINED`]): TCP and
    /// UDP legs share it, the server splits them by a hidden token bit. Distinct
    /// from every `all_paths()` path so the two coexist (validation only
    /// requires the combined path differ from the split / vless ones). Pad both
    /// legs by listing the combined path in [`Self::with_padding`].
    pub fn with_combined_ss_ws_path(mut self) -> Self {
        self.push_endpoint(PATH_SS_WS_COMBINED, "ws_ss");
        self
    }

    /// Add a combined SS-over-XHTTP base path ([`PATH_SS_XHTTP_COMBINED`]): the
    /// TCP and UDP legs share it (the server's `xhttp_ss` kind registers both
    /// the TCP and the UDP route on one path).
    pub fn with_combined_ss_xhttp_path(mut self) -> Self {
        self.push_endpoint(PATH_SS_XHTTP_COMBINED, "xhttp_ss");
        self
    }

    /// Enable carrier padding on the given carrier paths: flips `padded = true`
    /// on the matching endpoints and emits a `[padding]` block carrying the
    /// framing parameters only (`max_bytes`, plus `cover` when idle cover
    /// frames are wanted) — the server derives *which* paths pad from
    /// `[[endpoint]] padded`, not from a list in `[padding]` itself.
    ///
    /// Every `path` must already be a registered endpoint (added by
    /// [`Self::all_paths`] / [`Self::with_combined_ss_ws_path`]) — panics
    /// otherwise, since a stray path here would silently render a `[padding]`
    /// block that ends up padding nothing.
    pub fn with_padding(mut self, paths: &[&str], cover: bool) -> Self {
        for path in paths {
            let ep = self
                .endpoints
                .iter_mut()
                .find(|e| e.path == *path)
                .unwrap_or_else(|| {
                    panic!(
                        "with_padding: {path:?} is not a registered endpoint — call \
                         all_paths()/with_combined_ss_ws_path() first"
                    )
                });
            ep.padded = true;
        }
        self.padding_cover = Some(cover);
        self
    }

    pub fn render(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "[server]");
        let _ = writeln!(s, "listen = \"{}\"", self.listen);
        if let Some((cert, key)) = &self.tls {
            let _ = writeln!(s, "cert_path = \"{cert}\"");
            let _ = writeln!(s, "key_path = \"{key}\"");
        }
        if let Some((h3_listen, alpn)) = &self.h3 {
            let _ = writeln!(s, "\n[server.h3]");
            let _ = writeln!(s, "listen = \"{h3_listen}\"");
            let alpn_list = alpn.iter().map(|a| format!("\"{a}\"")).collect::<Vec<_>>().join(", ");
            let _ = writeln!(s, "alpn = [{alpn_list}]");
        }

        for ep in &self.endpoints {
            let _ = writeln!(s, "\n[[endpoint]]");
            let _ = writeln!(s, "path = \"{}\"", ep.path);
            let _ = writeln!(s, "kind = \"{}\"", ep.kind);
            if ep.padded {
                let _ = writeln!(s, "padded = true");
            }
        }

        let _ = writeln!(s, "\n[shadowsocks]");
        let _ = writeln!(s, "method = \"{}\"", self.method);

        if self.session_resumption {
            let _ = writeln!(s, "\n[session_resumption]");
            let _ = writeln!(s, "enabled = true");
            if let Some(n) = self.downlink_buffer_bytes {
                let _ = writeln!(s, "downlink_buffer_bytes = {n}");
            }
        }

        if let Some(cover) = self.padding_cover
            && self.endpoints.iter().any(|e| e.padded)
        {
            let _ = writeln!(s, "\n[padding]");
            let _ = writeln!(s, "max_bytes = 256");
            if cover {
                let _ = writeln!(s, "cover = true");
            }
        }

        let _ = writeln!(s, "\n[[users]]");
        let _ = writeln!(s, "id = \"e2e-user\"");
        if let Some(pw) = &self.user_password {
            let _ = writeln!(s, "password = \"{pw}\"");
        }
        if let Some(id) = &self.user_vless_id {
            let _ = writeln!(s, "vless_id = \"{id}\"");
        }
        if let Some(m) = &self.metrics {
            let _ = writeln!(s, "\n[metrics]");
            let _ = writeln!(s, "listen = \"{m}\"");
        }
        if let Some(cluster) = &self.cluster {
            let _ = writeln!(s, "\n[cluster]");
            let _ = writeln!(s, "enabled = true");
            let _ = writeln!(s, "shard_id = {}", cluster.shard_id);
            let _ = writeln!(s, "cluster_psk = \"{}\"", cluster.psk_b64);
            let _ = writeln!(s, "mesh_listen = \"{}\"", cluster.mesh_listen);
            let _ = writeln!(s, "peers = [");
            for (shard, addr) in &cluster.peers {
                let _ = writeln!(s, "  {{ shard = {shard}, addr = \"{addr}\" }},");
            }
            let _ = writeln!(s, "]");
        }
        s
    }
}

// ── Wire shapes ──────────────────────────────────────────────────────────────

/// One carrier shape: dial URL(s) + `*_mode`. `transport()` and the rendered
/// keys follow the client validator's gating (`wire_shape.rs`): SS-WS uses
/// `tcp_ws_url`, SS-XHTTP uses `tcp_xhttp_url`, VLESS uses a single
/// `vless_ws_url` / `vless_xhttp_url`.
#[derive(Clone)]
pub enum Wire {
    SsWs {
        tcp_url: String,
        udp_url: Option<String>,
        mode: String,
    },
    SsXhttp {
        tcp_url: String,
        mode: String,
    },
    /// Combined SS-over-WS: ONE URL carries both the TCP and UDP legs (the
    /// client encodes the leg in a hidden token bit; the server splits them).
    /// Renders `ss_ws_url` + `ss_mode`; mutually exclusive with the split
    /// `tcp_*` / `udp_*` fields.
    SsWsCombined {
        url: String,
        mode: String,
    },
    /// Combined SS-over-XHTTP: one URL carries both legs. Renders
    /// `ss_xhttp_url` + `ss_mode`.
    SsXhttpCombined {
        url: String,
        mode: String,
    },
    VlessWs {
        url: String,
        mode: String,
    },
    VlessXhttp {
        url: String,
        mode: String,
    },
}

impl Wire {
    pub fn transport(&self) -> &'static str {
        match self {
            Wire::SsWs { .. }
            | Wire::SsXhttp { .. }
            | Wire::SsWsCombined { .. }
            | Wire::SsXhttpCombined { .. } => "ss",
            Wire::VlessWs { .. } | Wire::VlessXhttp { .. } => "vless",
        }
    }

    fn render_fields(&self, out: &mut String) {
        match self {
            Wire::SsWs { tcp_url, udp_url, mode } => {
                let _ = writeln!(out, "tcp_ws_url = \"{tcp_url}\"");
                let _ = writeln!(out, "tcp_mode = \"{mode}\"");
                if let Some(u) = udp_url {
                    let _ = writeln!(out, "udp_ws_url = \"{u}\"");
                    let _ = writeln!(out, "udp_mode = \"{mode}\"");
                }
            },
            Wire::SsXhttp { tcp_url, mode } => {
                let _ = writeln!(out, "tcp_xhttp_url = \"{tcp_url}\"");
                let _ = writeln!(out, "tcp_mode = \"{mode}\"");
            },
            Wire::SsWsCombined { url, mode } => {
                let _ = writeln!(out, "ss_ws_url = \"{url}\"");
                let _ = writeln!(out, "ss_mode = \"{mode}\"");
            },
            Wire::SsXhttpCombined { url, mode } => {
                let _ = writeln!(out, "ss_xhttp_url = \"{url}\"");
                let _ = writeln!(out, "ss_mode = \"{mode}\"");
            },
            Wire::VlessWs { url, mode } => {
                let _ = writeln!(out, "vless_ws_url = \"{url}\"");
                let _ = writeln!(out, "vless_mode = \"{mode}\"");
            },
            Wire::VlessXhttp { url, mode } => {
                let _ = writeln!(out, "vless_xhttp_url = \"{url}\"");
                let _ = writeln!(out, "vless_mode = \"{mode}\"");
            },
        }
    }
}

/// Per-wire credentials. Must match the wire's transport. For cross-protocol
/// fallbacks these are rendered explicitly (a VLESS fallback's id is never
/// inherited; an SS fallback under a VLESS parent needs its own password).
#[derive(Clone)]
pub enum Creds {
    Ss { method: String, password: String },
    Vless { id: String },
}

impl Creds {
    pub fn ss() -> Self {
        Creds::Ss {
            method: TEST_METHOD.into(),
            password: TEST_PASSWORD.into(),
        }
    }

    pub fn vless() -> Self {
        Creds::Vless { id: TEST_VLESS_ID.into() }
    }

    fn render_fields(&self, out: &mut String) {
        match self {
            Creds::Ss { method, password } => {
                let _ = writeln!(out, "method = \"{method}\"");
                let _ = writeln!(out, "password = \"{password}\"");
            },
            Creds::Vless { id } => {
                let _ = writeln!(out, "vless_id = \"{id}\"");
            },
        }
    }
}

// ── Client uplink / group ────────────────────────────────────────────────────

pub struct UplinkSpec {
    pub name: String,
    pub primary: Wire,
    pub creds: Creds,
    pub fallbacks: Vec<(Wire, Creds)>,
    pub weight: f64,
    pub shuffle_wires: Option<bool>,
    pub carrier_downgrade: Option<bool>,
    pub padding: Option<bool>,
    pub ipv4_only: Option<bool>,
}

impl UplinkSpec {
    pub fn new(name: &str, primary: Wire, creds: Creds) -> Self {
        Self {
            name: name.to_string(),
            primary,
            creds,
            fallbacks: Vec::new(),
            weight: 1.0,
            shuffle_wires: None,
            carrier_downgrade: None,
            padding: None,
            ipv4_only: None,
        }
    }

    pub fn with_fallback(mut self, wire: Wire, creds: Creds) -> Self {
        self.fallbacks.push((wire, creds));
        self
    }

    /// Per-uplink carrier-padding override (`[[outline.uplinks]] padding`).
    pub fn padding(mut self, on: bool) -> Self {
        self.padding = Some(on);
        self
    }

    pub fn with_ipv4_only(mut self, on: bool) -> Self {
        self.ipv4_only = Some(on);
        self
    }

    fn render(&self, out: &mut String, group: &str) {
        let _ = writeln!(out, "\n[[outline.uplinks]]");
        let _ = writeln!(out, "name = \"{}\"", self.name);
        let _ = writeln!(out, "group = \"{group}\"");
        let _ = writeln!(out, "transport = \"{}\"", self.primary.transport());
        self.primary.render_fields(out);
        self.creds.render_fields(out);
        let _ = writeln!(out, "weight = {:?}", self.weight);
        if let Some(b) = self.shuffle_wires {
            let _ = writeln!(out, "shuffle_wires = {b}");
        }
        if let Some(b) = self.carrier_downgrade {
            let _ = writeln!(out, "carrier_downgrade = {b}");
        }
        if let Some(b) = self.padding {
            let _ = writeln!(out, "padding = {b}");
        }
        if let Some(b) = self.ipv4_only {
            let _ = writeln!(out, "ipv4_only = {b}");
        }
        for (wire, creds) in &self.fallbacks {
            let _ = writeln!(out, "\n[[outline.uplinks.fallbacks]]");
            let _ = writeln!(out, "transport = \"{}\"", wire.transport());
            wire.render_fields(out);
            creds.render_fields(out);
        }
    }
}

pub struct GroupSpec {
    pub name: String,
    pub mode: String,
    pub routing_scope: String,
    pub shared_resume: bool,
    pub sticky_ttl_secs: Option<u64>,
    pub warm_standby_udp: Option<usize>,
    pub failure_cooldown_secs: u64,
    pub tcp_chunk0_failover_timeout_secs: u64,
    pub mode_downgrade_secs: u64,
    pub hysteresis_ms: u64,
    pub auto_failback: bool,
    pub mid_session_retry_buffer_bytes: Option<usize>,
    pub mid_session_retry_budget: Option<u8>,
    pub uplinks: Vec<UplinkSpec>,
}

impl GroupSpec {
    /// Defaults tuned for fast, deterministic failover tests: 1 s chunk-0
    /// timeout, 1 s cooldown / downgrade pin, no auto-failback (so an advanced
    /// active wire/uplink stays put for the assertion).
    pub fn new(mode: &str, routing_scope: &str) -> Self {
        Self {
            name: "default".to_string(),
            mode: mode.to_string(),
            routing_scope: routing_scope.to_string(),
            shared_resume: false,
            sticky_ttl_secs: None,
            warm_standby_udp: None,
            failure_cooldown_secs: 1,
            tcp_chunk0_failover_timeout_secs: 1,
            mode_downgrade_secs: 1,
            hysteresis_ms: 50,
            auto_failback: false,
            mid_session_retry_buffer_bytes: None,
            mid_session_retry_budget: None,
            uplinks: Vec::new(),
        }
    }

    pub fn with_shared_resume(mut self, enabled: bool) -> Self {
        self.shared_resume = enabled;
        self
    }

    pub fn with_sticky_ttl_secs(mut self, secs: u64) -> Self {
        self.sticky_ttl_secs = Some(secs);
        self
    }

    pub fn with_warm_standby_udp(mut self, count: usize) -> Self {
        self.warm_standby_udp = Some(count);
        self
    }

    pub fn uplink(mut self, u: UplinkSpec) -> Self {
        self.uplinks.push(u);
        self
    }

    pub fn with_mid_session_retry(mut self, buffer_bytes: usize, budget: u8) -> Self {
        self.mid_session_retry_buffer_bytes = Some(buffer_bytes);
        self.mid_session_retry_budget = Some(budget);
        self
    }

    fn render(&self, out: &mut String) {
        let _ = writeln!(out, "\n[[uplink_group]]");
        let _ = writeln!(out, "name = \"{}\"", self.name);
        let _ = writeln!(out, "mode = \"{}\"", self.mode);
        let _ = writeln!(out, "routing_scope = \"{}\"", self.routing_scope);
        if self.shared_resume {
            let _ = writeln!(out, "shared_resume = true");
        }
        if let Some(ttl) = self.sticky_ttl_secs {
            let _ = writeln!(out, "sticky_ttl_secs = {ttl}");
        }
        if let Some(n) = self.warm_standby_udp {
            let _ = writeln!(out, "warm_standby_udp = {n}");
        }
        let _ = writeln!(out, "failure_cooldown_secs = {}", self.failure_cooldown_secs);
        let _ = writeln!(
            out,
            "tcp_chunk0_failover_timeout_secs = {}",
            self.tcp_chunk0_failover_timeout_secs
        );
        let _ = writeln!(out, "mode_downgrade_secs = {}", self.mode_downgrade_secs);
        let _ = writeln!(out, "hysteresis_ms = {}", self.hysteresis_ms);
        let _ = writeln!(out, "auto_failback = {}", self.auto_failback);
        if let Some(n) = self.mid_session_retry_buffer_bytes {
            let _ = writeln!(out, "tcp_mid_session_retry_buffer_bytes = {n}");
        }
        if let Some(n) = self.mid_session_retry_budget {
            let _ = writeln!(out, "tcp_mid_session_retry_budget = {n}");
        }
        for u in &self.uplinks {
            u.render(out, &self.name);
        }
    }
}

pub struct ProbeSpec {
    pub enabled: bool,
    pub interval_secs: u64,
    pub timeout_secs: u64,
    pub min_failures: usize,
    /// `[outline.probe.dns]` target (`None` = no DNS data-path probe). The
    /// harness's UDP echo upstream works as a target: it returns the query
    /// verbatim, which passes the probe's txid / rcode check.
    pub dns: Option<SocketAddr>,
    /// `liveness_interval_secs` (`None` = the client default): how often a
    /// probe still runs on an uplink whose cycles are skipped for live traffic.
    pub liveness_interval_secs: Option<u64>,
}

impl ProbeSpec {
    /// Probe enabled with a fast cycle (1 s interval / 2 s timeout / 1 failure
    /// to flip), so inter-uplink health flips quickly in the global tests.
    pub fn fast() -> Self {
        Self {
            enabled: true,
            interval_secs: 1,
            timeout_secs: 2,
            min_failures: 1,
            dns: None,
            liveness_interval_secs: None,
        }
    }

    /// Probe disabled — wire / uplink advance is driven purely by dial outcomes
    /// of new SOCKS sessions (used by the wire-failover tests).
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            interval_secs: 120,
            timeout_secs: 10,
            min_failures: 1,
            dns: None,
            liveness_interval_secs: None,
        }
    }

    /// Add a DNS data-path probe aimed at `target` (an IP:port reached through
    /// the uplink's UDP tunnel).
    pub fn with_dns(mut self, target: SocketAddr) -> Self {
        self.dns = Some(target);
        self
    }

    /// Set `liveness_interval_secs`.
    pub fn with_liveness_interval(mut self, secs: u64) -> Self {
        self.liveness_interval_secs = Some(secs);
        self
    }
}

pub struct ClientConfig {
    socks5: SocketAddr,
    control: Option<(SocketAddr, String)>,
    metrics: Option<SocketAddr>,
    state_path: String,
    probe: ProbeSpec,
    /// `Some((enabled, cover))` when the global `[padding]` block is emitted.
    /// `enabled` is the global default on/off; scheme params are always written
    /// so a per-uplink `padding = true` override has a scheme even when the
    /// global default is off.
    padding: Option<(bool, bool)>,
    /// Top-level `fingerprint_profile` strategy (`None` = key absent, the
    /// default: no browser headers).
    fingerprint_profile: Option<String>,
    groups: Vec<GroupSpec>,
}

impl ClientConfig {
    pub fn new(socks5: SocketAddr, state_path: &Path, probe: ProbeSpec) -> Self {
        Self {
            socks5,
            control: None,
            metrics: None,
            state_path: path_str(state_path),
            probe,
            padding: None,
            fingerprint_profile: None,
            groups: Vec::new(),
        }
    }

    /// Set the top-level `fingerprint_profile` strategy (`"random"`, ...).
    pub fn with_fingerprint_profile(mut self, strategy: &str) -> Self {
        self.fingerprint_profile = Some(strategy.to_string());
        self
    }

    /// Enable carrier padding (global). `cover` toggles idle cover frames with
    /// a fast 50–100 ms jitter to keep tests quick.
    pub fn with_padding(mut self, cover: bool) -> Self {
        self.padding = Some((true, cover));
        self
    }

    /// Emit the global `[padding]` block with an explicit `enabled` default.
    /// Used to test the per-uplink override path: `enabled = false` globally
    /// (scheme params still present) while a specific uplink sets
    /// `padding = true`.
    pub fn with_padding_default(mut self, enabled: bool, cover: bool) -> Self {
        self.padding = Some((enabled, cover));
        self
    }

    pub fn with_control(mut self, listen: SocketAddr, token: &str) -> Self {
        self.control = Some((listen, token.to_string()));
        self
    }

    pub fn with_metrics(mut self, listen: SocketAddr) -> Self {
        self.metrics = Some(listen);
        self
    }

    pub fn group(mut self, g: GroupSpec) -> Self {
        self.groups.push(g);
        self
    }

    pub fn render(&self) -> String {
        let mut s = String::new();
        // Top-level keys must precede every [table] header in TOML.
        let _ = writeln!(s, "state_path = \"{}\"", self.state_path);
        if let Some(strategy) = &self.fingerprint_profile {
            let _ = writeln!(s, "fingerprint_profile = \"{strategy}\"");
        }

        if let Some((enabled, cover)) = self.padding {
            let _ = writeln!(s, "\n[padding]");
            let _ = writeln!(s, "enabled = {enabled}");
            let _ = writeln!(s, "min_bytes = 16");
            let _ = writeln!(s, "max_bytes = 256");
            let _ = writeln!(s, "cover = {cover}");
            let _ = writeln!(s, "cover_jitter_min_ms = 50");
            let _ = writeln!(s, "cover_jitter_max_ms = 100");
        }

        let _ = writeln!(s, "\n[socks5]");
        let _ = writeln!(s, "listen = \"{}\"", self.socks5);

        if let Some(m) = &self.metrics {
            let _ = writeln!(s, "\n[metrics]");
            let _ = writeln!(s, "listen = \"{m}\"");
        }
        if let Some((listen, token)) = &self.control {
            let _ = writeln!(s, "\n[control]");
            let _ = writeln!(s, "listen = \"{listen}\"");
            let _ = writeln!(s, "token = \"{token}\"");
        }

        // Top-level probe template; groups inherit it.
        let _ = writeln!(s, "\n[outline.probe]");
        let _ = writeln!(s, "interval_secs = {}", self.probe.interval_secs);
        let _ = writeln!(s, "timeout_secs = {}", self.probe.timeout_secs);
        let _ = writeln!(s, "min_failures = {}", self.probe.min_failures);
        if let Some(secs) = self.probe.liveness_interval_secs {
            let _ = writeln!(s, "liveness_interval_secs = {secs}");
        }
        let _ = writeln!(s, "\n[outline.probe.ws]");
        let _ = writeln!(s, "enabled = {}", self.probe.enabled);
        if let Some(dns) = self.probe.dns {
            let _ = writeln!(s, "\n[outline.probe.dns]");
            let _ = writeln!(s, "server = \"{}\"", dns.ip());
            let _ = writeln!(s, "port = {}", dns.port());
            let _ = writeln!(s, "name = \"probe.test\"");
        }

        for g in &self.groups {
            g.render(&mut s);
        }
        s
    }
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}
