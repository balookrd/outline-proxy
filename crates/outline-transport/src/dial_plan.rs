use anyhow::{Result, anyhow};
use tokio::time::timeout;
use tracing::{debug, warn};
use url::Url;

use crate::{DnsCache, TransportMode, TransportStream, xhttp_mode_cache};

/// Socket-level knobs shared by every HTTP-family dial branch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DialNetworkOptions {
    pub fwmark: Option<u32>,
    pub dscp: Option<u8>,
    pub ipv6_first: bool,
    pub ipv4_only: bool,
    /// Keep QUIC (`xhttp_h3`) sockets of this dial off UDP GSO:
    /// quinn then hands the kernel one datagram per `sendmsg`. Needed on
    /// egress devices without TX checksum offload (e.g. a VLAN on a NIC whose
    /// driver exposes no `vlan_features`), where the kernel rejects every
    /// `UDP_SEGMENT` send with `EIO` and the first flight of each handshake
    /// is lost. TCP-based carriers ignore it.
    pub disable_udp_gso: bool,
}

impl DialNetworkOptions {
    /// Outbound socket mark (`fwmark` + `dscp`) applied to TCP/UDP sockets of this dial.
    pub const fn socket_mark(&self) -> crate::SocketMark {
        crate::SocketMark::new(self.fwmark, self.dscp)
    }
}

/// Cross-transport resumption and retry-negotiation headers for a dial.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DialResumeOptions {
    pub resume_request: Option<crate::resumption::SessionId>,
    pub ack_prefix_requested: bool,
    pub symmetric_replay_requested: bool,
    pub client_acked_offset: u64,
    /// Offer to carry this dial's UDP as HTTP/3 datagrams (RFC 9297). Read
    /// only by the HTTP/3 carrier (`xhttp_h3`), and only when its QUIC
    /// connection can carry datagrams; every other carrier (including an
    /// h3 -> h2 / h1 fallback of the same dial) ignores it, so the wire there
    /// stays as before.
    pub udp_datagram_requested: bool,
    /// Optional template [`SessionId`] identifying the pinned home exit shard
    /// for brand-new sessions after an automatic cluster failover. Ignored
    /// when `resume_request` is `Some`.
    pub home_affinity: Option<crate::resumption::SessionId>,
}

impl DialResumeOptions {
    /// What a dial that starts a **new session** advertises: no id to present,
    /// and both replay capabilities.
    ///
    /// The capability bits do two jobs, and only one of them is about frames.
    /// Server-side, the v2 advertisement is also what makes the session retain a
    /// downlink replay ring — and a ring only asked for at migration time is
    /// empty exactly when it is needed, so the migration is answered
    /// `REPLAY_TRUNCATED` and the flow tears down instead of continuing.
    ///
    /// Advertising is safe precisely because no id is presented: the server
    /// emits its control frames only after a resume hit, which an id-less dial
    /// cannot produce. A dial that *does* present an id must decide for itself —
    /// the wire-handover redial presents one and asks for nothing, because it
    /// owns no offset to replay from.
    pub fn new_session() -> Self {
        Self {
            resume_request: None,
            ack_prefix_requested: true,
            symmetric_replay_requested: true,
            client_acked_offset: 0,
            udp_datagram_requested: false,
            home_affinity: None,
        }
    }
}

/// Complete input to the HTTP-family transport dial planner.
#[derive(Clone, Copy)]
pub struct TransportDialOptions<'a> {
    pub cache: &'a DnsCache,
    pub url: &'a Url,
    pub mode: TransportMode,
    pub source: &'static str,
    pub network: DialNetworkOptions,
    pub resume: DialResumeOptions,
    /// Set on a *combined* Shadowsocks dial (TCP and UDP share one base
    /// path). The XHTTP carriers encode this into the session-id's first
    /// character so the server can recover TCP-vs-UDP on the shared path.
    /// `None` for split-path SS and for VLESS, which keeps the historical
    /// wire shape.
    pub combined_ss_kind: Option<outline_wire::xhttp::SsPathKind>,
    /// Set when this dial carries datagrams (SS-UDP). The XHTTP carriers then
    /// negotiate record framing with the server, because an HTTP body is a
    /// byte stream and does not preserve datagram boundaries on its own — see
    /// [`outline_wire::udp_records`]. `false` for TCP dials and for VLESS,
    /// which frames its own `len || payload` records.
    pub datagram_records: bool,
}

impl<'a> TransportDialOptions<'a> {
    /// The resume and framing requests of this dial, as the XHTTP carriers
    /// take them.
    fn xhttp_session_open(&self) -> crate::xhttp::SessionOpen {
        crate::xhttp::SessionOpen {
            resume_request: self.resume.resume_request,
            ack_prefix_requested: self.resume.ack_prefix_requested,
            symmetric_replay_requested: self.resume.symmetric_replay_requested,
            client_acked_offset: self.resume.client_acked_offset,
            datagram_records: self.datagram_records,
            home_affinity: self.resume.home_affinity,
        }
    }

    pub fn new(
        cache: &'a DnsCache,
        url: &'a Url,
        mode: TransportMode,
        source: &'static str,
    ) -> Self {
        Self {
            cache,
            url,
            mode,
            source,
            network: DialNetworkOptions::default(),
            resume: DialResumeOptions::default(),
            combined_ss_kind: None,
            datagram_records: false,
        }
    }

    pub fn with_network(mut self, network: DialNetworkOptions) -> Self {
        self.network = network;
        self
    }

    pub fn with_resume(mut self, resume: DialResumeOptions) -> Self {
        self.resume = resume;
        self
    }

    /// Marks this dial as the TCP or UDP leg of a combined Shadowsocks path
    /// (TCP and UDP sharing one base path / URL). The carriers carry the
    /// hidden discriminator accordingly; leave unset for split paths.
    pub fn with_combined_ss_kind(mut self, kind: Option<outline_wire::xhttp::SsPathKind>) -> Self {
        self.combined_ss_kind = kind;
        self
    }

    /// Marks this dial as carrying datagrams, so an XHTTP carrier asks the
    /// server for record framing (SS-UDP only; see the field docs).
    pub fn with_datagram_records(mut self, datagram_records: bool) -> Self {
        self.datagram_records = datagram_records;
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DialPlan {
    requested: TransportMode,
    selected: TransportMode,
}

impl DialPlan {
    async fn resolve(options: &TransportDialOptions<'_>) -> Self {
        let requested = options.mode;
        // The per-host XHTTP cache governs `XhttpH3 -> XhttpH2 -> XhttpH1`.
        let selected = xhttp_mode_cache::effective_mode(options.url, requested).await;
        if selected != requested {
            debug!(
                url = %options.url,
                requested_mode = %requested,
                selected_mode = %selected,
                "transport mode clamped by per-host downgrade cache"
            );
        }
        Self { requested, selected }
    }

    fn downgrade_marker(self, actual: TransportMode) -> Option<TransportMode> {
        (actual != self.requested).then_some(self.requested)
    }

    async fn connect(self, options: TransportDialOptions<'_>) -> Result<TransportStream> {
        // Pick the dial's browser profile once and pin it here so every
        // carrier's TLS-config build, HTTP/2 shape and header lookup below
        // follow the same browser (one pick even under `random`). One scope
        // at the dispatch root covers all modes (h1/h2/h3), so the
        // per-carrier connect functions need no wrapper of their own. `Box::pin`
        // the inner future: this `match` inlines every carrier's connect future
        // (each with its own fallback chain), so leaving the scope wrapper
        // un-boxed would grow an already-large state machine past tokio's 2 MiB
        // test-thread stack.
        let url = options.url;
        crate::fingerprint_profile::with_dial_profile(
            url,
            Box::pin(async move {
                match self.selected {
                    TransportMode::XhttpH3 => self.connect_xhttp_h3_with_fallback(options).await,
                    TransportMode::XhttpH2 => {
                        self.connect_xhttp_h2_with_h1_fallback(options, true).await
                    },
                    TransportMode::XhttpH1 => self.connect_xhttp_h1(options).await,
                }
            }),
        )
        .await
    }

    async fn connect_xhttp_h3_with_fallback(
        self,
        options: TransportDialOptions<'_>,
    ) -> Result<TransportStream> {
        // h3 carrier first; on dial / handshake failure fall back to h2 (and
        // then h1) carrying the same `resume_request` so the server reattaches
        // the parked upstream instead of creating a fresh session.
        let h3_budget = crate::dial_timeouts::h3_attempt_budget();
        let h3_res = match timeout(
            h3_budget,
            crate::xhttp::connect_xhttp(
                options.cache,
                options.url,
                self.selected,
                options.network,
                options.xhttp_session_open(),
                options.combined_ss_kind,
                options.resume.udp_datagram_requested,
            ),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                Err(anyhow!("xhttp/h3 dial to {} timed out after {h3_budget:?}", options.url)
                    .context(crate::L4ConnectError))
            },
        };
        match h3_res {
            Ok(crate::xhttp::ConnectedXhttp {
                stream,
                issued,
                ack_prefix_echo: ack_prefix_advertised,
                symmetric_replay_echo: symmetric_replay_advertised,
            }) => {
                debug!(url = %options.url, selected_mode = "xhttp_h3", ?issued, "xhttp h3 connected");
                xhttp_mode_cache::record_success(options.url, self.selected).await;
                Ok(TransportStream::new_xhttp(stream, issued)
                    .with_downgraded_from(self.downgrade_marker(self.selected))
                    .with_ack_prefix_advertised(ack_prefix_advertised)
                    .with_symmetric_replay_advertised(symmetric_replay_advertised))
            },
            Err(h3_error) => {
                let udp_l4_blocked =
                    crate::find_typed::<crate::L4ConnectError>(&h3_error).is_some();
                warn!(
                    url = %options.url,
                    error = %format!("{h3_error:#}"),
                    fallback = "xhttp_h2",
                    udp_l4_blocked,
                    "xhttp h3 dial failed, falling back"
                );
                xhttp_mode_cache::record_failure(options.url, TransportMode::XhttpH3).await;
                let stream = self.connect_xhttp_h2_with_h1_fallback(options, false).await?;
                if udp_l4_blocked {
                    xhttp_mode_cache::record_h3_udp_blocked_for_mark(
                        xhttp_mode_cache::ModeNamespace::Xhttp,
                        options.url,
                        options.network.socket_mark(),
                    )
                    .await;
                }
                Ok(stream.with_downgraded_by_udp_block(udp_l4_blocked))
            },
        }
    }

    async fn connect_xhttp_h2_with_h1_fallback(
        self,
        options: TransportDialOptions<'_>,
        record_h2_success: bool,
    ) -> Result<TransportStream> {
        match crate::xhttp::connect_xhttp(
            options.cache,
            options.url,
            TransportMode::XhttpH2,
            options.network,
            options.xhttp_session_open(),
            options.combined_ss_kind,
            false,
        )
        .await
        {
            Ok(crate::xhttp::ConnectedXhttp {
                stream,
                issued,
                ack_prefix_echo: ack_prefix_advertised,
                symmetric_replay_echo: symmetric_replay_advertised,
            }) => {
                debug!(
                    url = %options.url,
                    selected_mode = "xhttp_h2",
                    requested_mode = %self.requested,
                    ?issued,
                    "xhttp h2 connected"
                );
                if record_h2_success {
                    xhttp_mode_cache::record_success(options.url, TransportMode::XhttpH2).await;
                }
                Ok(TransportStream::new_xhttp(stream, issued)
                    .with_downgraded_from(self.downgrade_marker(TransportMode::XhttpH2))
                    .with_ack_prefix_advertised(ack_prefix_advertised)
                    .with_symmetric_replay_advertised(symmetric_replay_advertised))
            },
            Err(h2_error) => {
                if crate::find_typed::<crate::DownstreamThrottle>(&h2_error).is_some() {
                    return Err(h2_error);
                }
                if crate::find_typed::<crate::L4ConnectError>(&h2_error).is_some() {
                    return Err(tag_endpoint_unreachable_if_l4(h2_error));
                }
                warn!(
                    url = %options.url,
                    error = %format!("{h2_error:#}"),
                    fallback = "xhttp_h1",
                    requested_mode = %self.requested,
                    "xhttp h2 dial failed, falling back"
                );
                xhttp_mode_cache::record_failure(options.url, TransportMode::XhttpH2).await;
                let crate::xhttp::ConnectedXhttp {
                    stream,
                    issued,
                    ack_prefix_echo: ack_prefix_advertised,
                    symmetric_replay_echo: symmetric_replay_advertised,
                } = crate::xhttp::connect_xhttp(
                    options.cache,
                    options.url,
                    TransportMode::XhttpH1,
                    options.network,
                    options.xhttp_session_open(),
                    options.combined_ss_kind,
                    false,
                )
                .await
                .map_err(tag_endpoint_unreachable_if_l4)?;
                debug!(
                    url = %options.url,
                    selected_mode = "xhttp_h1",
                    requested_mode = %self.requested,
                    ?issued,
                    "xhttp packet-up transport connected via h1 fallback"
                );
                Ok(TransportStream::new_xhttp(stream, issued)
                    .with_downgraded_from(self.downgrade_marker(TransportMode::XhttpH1))
                    .with_ack_prefix_advertised(ack_prefix_advertised)
                    .with_symmetric_replay_advertised(symmetric_replay_advertised))
            },
        }
    }

    async fn connect_xhttp_h1(self, options: TransportDialOptions<'_>) -> Result<TransportStream> {
        let crate::xhttp::ConnectedXhttp {
            stream,
            issued,
            ack_prefix_echo: ack_prefix_advertised,
            symmetric_replay_echo: symmetric_replay_advertised,
        } = crate::xhttp::connect_xhttp(
            options.cache,
            options.url,
            self.selected,
            options.network,
            options.xhttp_session_open(),
            options.combined_ss_kind,
            false,
        )
        .await
        .map_err(tag_endpoint_unreachable_if_l4)?;
        debug!(url = %options.url, selected_mode = "xhttp_h1", ?issued, "xhttp h1 connected");
        xhttp_mode_cache::record_success(options.url, self.selected).await;
        Ok(TransportStream::new_xhttp(stream, issued)
            .with_downgraded_from(self.downgrade_marker(self.selected))
            .with_ack_prefix_advertised(ack_prefix_advertised)
            .with_symmetric_replay_advertised(symmetric_replay_advertised))
    }
}

fn tag_endpoint_unreachable_if_l4(err: anyhow::Error) -> anyhow::Error {
    if crate::find_typed::<crate::L4ConnectError>(&err).is_some()
        && crate::find_typed::<crate::EndpointUnreachable>(&err).is_none()
    {
        err.context(crate::EndpointUnreachable)
    } else {
        err
    }
}

/// Dial the requested HTTP-family transport, applying per-host downgrade
/// caches and inline fallback chains before returning a unified stream.
pub async fn connect_transport(options: TransportDialOptions<'_>) -> Result<TransportStream> {
    DialPlan::resolve(&options).await.connect(options).await
}

#[cfg(test)]
#[path = "tests/dial_plan.rs"]
mod tests;
