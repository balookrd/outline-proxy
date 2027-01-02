//! Test-only in-memory VLESS loopback transport.
//!
//! Used by the HTTP and TCP-tunnel probe regression tests to exercise the
//! probe I/O without standing up a real WebSocket / QUIC endpoint. A pair
//! of `tokio::sync::mpsc` channels stand in for the network: the client
//! `VlessTcpWriter` writes frames into the client→server channel, and the
//! fake server task parses the VLESS request header off the first frame,
//! captures everything that follows as the "application stream", and
//! replies with a synthetic VLESS response (`[VERSION, addons_len=0]`) plus
//! whatever payload bytes the test supplies.

#![cfg(test)]

use std::sync::Arc;

use anyhow::{Result, anyhow};
use async_trait::async_trait;
use bytes::Bytes;
use tokio::sync::{Mutex, mpsc};

use outline_transport::frame_io::{FrameSink, FrameSource};
use outline_transport::{
    TcpReader, TcpWriter, UpstreamTransportGuard, VlessTcpReader, VlessTcpWriter,
};

use crate::config::TargetAddr;

const VLESS_VERSION: u8 = 0x00;
const VLESS_ATYP_IPV4: u8 = 0x01;
const VLESS_ATYP_DOMAIN: u8 = 0x02;
const VLESS_ATYP_IPV6: u8 = 0x03;

/// Sender half of the in-memory pipe.
struct ChanSink {
    tx: mpsc::UnboundedSender<Bytes>,
}

#[async_trait]
impl FrameSink for ChanSink {
    async fn send_frame(&mut self, data: Bytes) -> Result<()> {
        self.tx.send(data).map_err(|_| anyhow!("loopback sink: peer dropped"))
    }

    async fn close(&mut self) -> Result<()> {
        Ok(())
    }
}

/// Receiver half of the in-memory pipe.
struct ChanSource {
    rx: Mutex<mpsc::UnboundedReceiver<Bytes>>,
}

#[async_trait]
impl FrameSource for ChanSource {
    async fn recv_frame(&mut self) -> Result<Option<Bytes>> {
        Ok(self.rx.lock().await.recv().await)
    }

    fn closed_cleanly(&self) -> bool {
        true
    }
}

/// Captured server-side view of one fake-VLESS conversation.
pub(crate) struct VlessServerCapture {
    /// Target carried in the VLESS request header. Currently unused by the
    /// regression tests but exposed for future cases that want to assert
    /// the probe dialed the right host:port.
    #[allow(dead_code)]
    pub target: TargetAddr,
    /// Concatenation of every application byte the client wrote after the
    /// VLESS request header. For the probe regression tests the assertion
    /// is "this contains the HTTP request and nothing else" — i.e., no
    /// SOCKS5 atyp/addr/port leak from a stray `target_wire` send.
    pub app_stream: Vec<u8>,
}

/// Decode a VLESS TCP request header off the first client-to-server frame
/// and return the target plus any leftover application bytes that were
/// concatenated after the header in that same frame.
fn parse_request_header(frame: &[u8]) -> Result<(TargetAddr, Vec<u8>)> {
    if frame.len() < 1 + 16 + 1 + 1 + 2 + 1 {
        return Err(anyhow!("vless request frame too short: {} bytes", frame.len()));
    }
    if frame[0] != VLESS_VERSION {
        return Err(anyhow!("bad vless version {:#x}", frame[0]));
    }
    let mut idx = 1 + 16; // skip version + uuid
    let addons_len = frame[idx] as usize;
    idx += 1;
    if frame.len() < idx + addons_len + 1 + 2 + 1 {
        return Err(anyhow!("vless request frame truncated in addons"));
    }
    idx += addons_len;
    let _cmd = frame[idx];
    idx += 1;
    let port = u16::from_be_bytes([frame[idx], frame[idx + 1]]);
    idx += 2;
    let atyp = frame[idx];
    idx += 1;
    let target = match atyp {
        VLESS_ATYP_IPV4 => {
            if frame.len() < idx + 4 {
                return Err(anyhow!("vless request: short ipv4 addr"));
            }
            let octets = [frame[idx], frame[idx + 1], frame[idx + 2], frame[idx + 3]];
            idx += 4;
            TargetAddr::IpV4(std::net::Ipv4Addr::from(octets), port)
        },
        VLESS_ATYP_IPV6 => {
            if frame.len() < idx + 16 {
                return Err(anyhow!("vless request: short ipv6 addr"));
            }
            let mut o = [0u8; 16];
            o.copy_from_slice(&frame[idx..idx + 16]);
            idx += 16;
            TargetAddr::IpV6(std::net::Ipv6Addr::from(o), port)
        },
        VLESS_ATYP_DOMAIN => {
            if frame.len() < idx + 1 {
                return Err(anyhow!("vless request: missing domain length"));
            }
            let dlen = frame[idx] as usize;
            idx += 1;
            if frame.len() < idx + dlen {
                return Err(anyhow!("vless request: short domain bytes"));
            }
            let host = std::str::from_utf8(&frame[idx..idx + dlen])?.to_owned();
            idx += dlen;
            TargetAddr::Domain(host, port)
        },
        other => return Err(anyhow!("vless request: bad atyp {other:#x}")),
    };
    Ok((target, frame[idx..].to_vec()))
}

/// Build a (`TcpWriter::Vless`, `TcpReader::Vless`) pair backed by an
/// in-memory loopback against a fake VLESS server task. The server reads
/// frames from the client, captures the application stream, and replies
/// with a single frame `[VERSION, 0x00] || server_payload`. The capture
/// handle resolves once the client closes the writer.
pub(crate) fn spawn_vless_loopback(
    server_payload: &'static [u8],
) -> (TcpWriter, TcpReader, tokio::task::JoinHandle<Result<VlessServerCapture>>) {
    let (c2s_tx, c2s_rx_init) = mpsc::unbounded_channel::<Bytes>();
    let (s2c_tx, s2c_rx) = mpsc::unbounded_channel::<Bytes>();
    let mut c2s_rx: mpsc::UnboundedReceiver<Bytes> = c2s_rx_init;

    // Probe code only ever calls `to_wire_bytes()` against the target it
    // supplies to `connect_probe_tcp`, never reads it back; the uuid is
    // similarly opaque on the test side. Use any fixed values.
    let uuid = [0x42u8; 16];
    let target = TargetAddr::Domain("example.com".to_string(), 80);

    let lifetime = UpstreamTransportGuard::new("probe_test", "tcp");

    let sink = ChanSink { tx: c2s_tx };
    let source = ChanSource { rx: Mutex::new(s2c_rx) };
    let writer = VlessTcpWriter::with_sink(Box::new(sink), &uuid, &target, Arc::clone(&lifetime))
        .expect("test target fits the vless header");
    let reader = VlessTcpReader::with_source(Box::new(source), lifetime);

    let server = tokio::spawn(async move {
        let first = c2s_rx
            .recv()
            .await
            .ok_or_else(|| anyhow!("loopback: client closed before sending request header"))?;
        let (target, leftover) = parse_request_header(&first)?;
        let mut app_stream = leftover;
        // VLESS response header: version + zero-length addons. Bundling the
        // synthetic upstream payload into the same frame keeps the reader
        // path simple — `VlessTcpReader::read_chunk` strips the header and
        // returns the trailing bytes.
        let mut response = Vec::with_capacity(2 + server_payload.len());
        response.push(VLESS_VERSION);
        response.push(0x00);
        response.extend_from_slice(server_payload);
        s2c_tx
            .send(Bytes::from(response))
            .map_err(|_| anyhow!("loopback: client dropped before reading response"))?;

        // Drain anything the client writes after the request header — the
        // probe code path may follow up with more frames (HTTP body, etc.).
        while let Some(frame) = c2s_rx.recv().await {
            app_stream.extend_from_slice(&frame);
        }
        Ok(VlessServerCapture { target, app_stream })
    });

    (TcpWriter::Vless(writer), TcpReader::Vless(reader), server)
}

#[tokio::test]
async fn owf_probe_with_ws_only_checks_reachability_and_fails_on_dead_port() {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dead_port = listener.local_addr().unwrap().port();
    drop(listener);

    let uplink = crate::config::UplinkConfig {
        name: "owf-probe-test".to_string(),
        transport: crate::config::UplinkTransport::Owf,
        tcp_xhttp_url: None,
        tcp_mode: crate::config::TransportMode::XhttpH1,
        udp_xhttp_url: None,
        udp_mode: crate::config::TransportMode::XhttpH1,
        vless_xhttp_url: None,
        vless_mode: crate::config::TransportMode::XhttpH1,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: Some(outline_wire::owf::OwfSecret::from_bytes([0x5a; 32])),
        owf_url: Some(url::Url::parse(&format!("http://127.0.0.1:{dead_port}/owf")).unwrap()),
        owf_mode: crate::config::TransportMode::XhttpH2,
        owf_cookie_name: "sid".to_string(),
        cipher: crate::config::CipherKind::Chacha20IetfPoly1305,
        password: String::new(),
        weight: 1.0,
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        vless_id: None,
        fingerprint_profile: None,
        fallbacks: Vec::new(),
        shuffle_wires: false,
        carrier_downgrade: true,
        padding: None,
        shuffle_timer: None,
        allow_exit: true,
    };
    let probe = crate::config::ProbeConfig {
        interval: std::time::Duration::from_secs(30),
        timeout: std::time::Duration::from_secs(2),
        max_concurrent: 1,
        max_dials: 1,
        min_failures: 1,
        attempts: 1,
        skip_when_active: false,
        liveness_interval: std::time::Duration::from_secs(300),
        standby_interval: std::time::Duration::ZERO,
        endpoint_check: false,
        endpoint_check_timeout: std::time::Duration::from_secs(1),
        ws: crate::config::WsProbeConfig { enabled: true },
        http: None,
        dns: None,
        tcp: None,
        tls: None,
    };
    let cache = Arc::new(outline_transport::DnsCache::default());
    let sem = Arc::new(tokio::sync::Semaphore::new(1));
    let outcome = crate::probe::probe_uplink(
        &cache,
        "main",
        &uplink,
        &probe,
        sem,
        crate::config::TransportMode::XhttpH2,
        crate::config::TransportMode::XhttpH2,
        None,
        None,
    )
    .await
    .expect("probe_uplink");
    assert!(!outcome.tcp_ok, "OWF probe must fail on unreachable port");
    assert!(!outcome.tcp_carrier_ok, "OWF probe must report carrier failure on dead port");
}

#[test]
fn non_carrier_owf_probe_errors_do_not_demote_carrier() {
    use outline_transport::{
        OwfConfigRejected, OwfH1FlowCapReached, OwfServerReset, OwfUpstreamReset,
        TargetConnectRejected,
    };
    use outline_wire::owf::{OwfOpenStatus, OwfResetCode};

    for err in [
        anyhow!("bad cookie").context(OwfConfigRejected),
        anyhow!("h1 cap").context(OwfH1FlowCapReached),
        anyhow!("upstream reset").context(OwfUpstreamReset),
        anyhow!("server abort").context(OwfServerReset(OwfResetCode::Abort)),
        anyhow!("connect refused").context(TargetConnectRejected(OwfOpenStatus::ConnectRefused)),
    ] {
        assert!(
            crate::probe::is_non_carrier_owf_probe_error(&err),
            "must not demote carrier: {err:#}"
        );
    }
    assert!(
        !crate::probe::is_non_carrier_owf_probe_error(&anyhow!("L4 connection timed out")),
        "plain L4/carrier error must still fail carrier_ok"
    );
}

#[test]
fn owf_probe_carrier_failure_after_dial_demotes_carrier() {
    use outline_transport::{OwfCarrierBroken, OwfCarrierFailure, OwfUpstreamReset, TransportMode};

    let carrier_broken = anyhow!("OWF carrier stream interrupted before FIN")
        .context(OwfCarrierFailure { mode: TransportMode::XhttpH3 })
        .context(OwfCarrierBroken);
    assert!(
        !crate::probe::owf_probe_carrier_ok(Some(false), true, Some(&carrier_broken)),
        "a mid-probe OWF carrier failure must demote the carrier even though the dial completed"
    );

    let dial_carrier_error = anyhow!("connection lost").context(OwfCarrierBroken);
    assert!(
        !crate::probe::owf_probe_carrier_ok(Some(false), false, Some(&dial_carrier_error)),
        "a carrier failure during the dial must demote the carrier"
    );

    let upstream_reset = anyhow!("upstream reset").context(OwfUpstreamReset);
    assert!(
        crate::probe::owf_probe_carrier_ok(Some(false), true, Some(&upstream_reset)),
        "an upstream reset delivered over a healthy carrier must not demote it"
    );

    let app_timeout = anyhow!("probe stage 'tls' timed out after 10s");
    assert!(
        crate::probe::owf_probe_carrier_ok(Some(false), true, Some(&app_timeout)),
        "a target/exit-leg timeout after a confirmed carrier must keep carrier_ok"
    );

    assert!(crate::probe::owf_probe_carrier_ok(Some(true), false, None));
    assert!(!crate::probe::owf_probe_carrier_ok(Some(false), false, None));
}

#[test]
fn non_carrier_owf_error_keeps_carrier_ok_without_ws_carrier_probe() {
    use outline_transport::{
        OwfCarrierBroken, OwfCarrierFailure, OwfServerReset, OwfUpstreamReset,
        TargetConnectRejected, TransportMode,
    };
    use outline_wire::owf::{OwfOpenStatus, OwfResetCode};

    for err in [
        anyhow!("failed to read TLS records from upstream").context(OwfUpstreamReset),
        anyhow!("server abort").context(OwfServerReset(OwfResetCode::Abort)),
        anyhow!("connect refused").context(TargetConnectRejected(OwfOpenStatus::ConnectRefused)),
    ] {
        assert!(
            crate::probe::resolve_plane_carrier_ok(false, true, false, Some(&err)),
            "non-carrier OWF error must not demote carrier even when probe.ws is disabled: {err:#}"
        );
    }

    let mixed_carrier_failure = anyhow!("OWF stream reset before OPEN_OK")
        .context(OwfUpstreamReset)
        .context(OwfCarrierFailure { mode: TransportMode::XhttpH3 })
        .context(OwfCarrierBroken);
    assert!(
        !crate::probe::resolve_plane_carrier_ok(false, true, false, Some(&mixed_carrier_failure)),
        "carrier failure must still demote carrier when probe.ws is disabled"
    );

    let plain_err = anyhow!("L4 connection timed out");
    assert!(
        !crate::probe::resolve_plane_carrier_ok(false, true, false, Some(&plain_err)),
        "plain L4 error must still demote carrier when probe.ws is disabled"
    );
}

#[test]
fn split_health_report_reports_dns_failure_only_from_an_actual_dns_probe() {
    use crate::manager::probe::outcome::{ProbeOutcome, split_health_report};

    let failed_dns = ProbeOutcome {
        tcp_ok: true,
        tcp_carrier_ok: true,
        udp_ok: false,
        udp_carrier_ok: true,
        udp_applicable: true,
        dns_probe_ok: Some(false),
        tcp_latency: None,
        udp_latency: None,
        tcp_downgraded_from: None,
        udp_downgraded_from: None,
    };
    let dns_report = split_health_report(true, &failed_dns);
    assert!(!dns_report.dns_ok);
    assert_eq!(dns_report.diagnosis_label(), "dns_failed");

    let no_dns_report = split_health_report(false, &failed_dns);
    assert!(no_dns_report.dns_ok);
    assert_eq!(no_dns_report.diagnosis_label(), "healthy");

    // The app stage failed before the DNS round-trip could run (dead carrier,
    // OWF flow cap, or a TCP-only uplink): absence of a DNS verdict must not
    // be reported as `dns_failed`.
    let dns_not_attempted = ProbeOutcome {
        udp_ok: false,
        dns_probe_ok: None,
        ..failed_dns
    };
    let not_attempted_report = split_health_report(true, &dns_not_attempted);
    assert!(
        not_attempted_report.dns_ok,
        "a probe that never reached DNS must not be reported as dns_failed"
    );
    assert_eq!(not_attempted_report.diagnosis_label(), "healthy");

    let tcp_only = ProbeOutcome {
        udp_applicable: false,
        dns_probe_ok: None,
        ..failed_dns
    };
    let tcp_only_report = split_health_report(true, &tcp_only);
    assert!(
        tcp_only_report.dns_ok,
        "a TCP-only uplink has no UDP/DNS probe result to mark failed"
    );
    assert_eq!(tcp_only_report.diagnosis_label(), "healthy");
}

#[tokio::test]
async fn dns_probe_timeout_before_sending_does_not_report_dns_failure() {
    use std::time::Duration;

    use crate::config::{DnsProbeConfig, TransportMode};
    use crate::tests::{make_uplink, probe_disabled};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/ss", listener.local_addr().unwrap());
    let mut uplink = make_uplink("dns-stall", &url);
    uplink.udp_xhttp_url = Some(url.parse().unwrap());
    let probe = crate::config::ProbeConfig {
        timeout: Duration::from_millis(200),
        dns: Some(DnsProbeConfig {
            server: "192.0.2.1".to_owned(),
            port: 53,
            name: "example.com".to_owned(),
        }),
        ..probe_disabled()
    };
    let cache = Arc::new(outline_transport::DnsCache::default());
    for dial_permits in [0, 1] {
        let outcome = super::run_udp_probe(
            &cache,
            "main",
            &uplink,
            &probe,
            Arc::new(tokio::sync::Semaphore::new(dial_permits)),
            TransportMode::XhttpH1,
            None,
        )
        .await;
        assert!(outcome.applicable);
        assert!(!outcome.transport_ok);
        assert_eq!(
            outcome.dns_probe_ok, None,
            "no DNS packet was sent with {dial_permits} permits"
        );
    }
}

#[test]
fn split_health_report_distinguishes_dns_tcp_and_owf_carrier() {
    use crate::manager::probe::outcome::ProbeOutcome;
    use crate::probe::SplitHealthReport;

    let tcp_only_fail = ProbeOutcome {
        tcp_ok: false,
        tcp_carrier_ok: true,
        udp_ok: true,
        udp_carrier_ok: true,
        udp_applicable: true,
        dns_probe_ok: None,
        tcp_latency: None,
        udp_latency: None,
        tcp_downgraded_from: None,
        udp_downgraded_from: None,
    };
    let report = SplitHealthReport::from_probe_outcome(true, &tcp_only_fail);
    assert!(report.dns_ok);
    assert!(!report.tcp_stream_ok);
    assert!(report.owf_carrier_ok);
    assert!(!report.needs_carrier_reset());
    assert_eq!(report.diagnosis_label(), "tcp_stream_failed");

    let carrier_stalled = ProbeOutcome { tcp_carrier_ok: false, ..tcp_only_fail };
    let stalled_report = SplitHealthReport::from_probe_outcome(true, &carrier_stalled);
    assert!(!stalled_report.owf_carrier_ok);
    assert!(stalled_report.needs_carrier_reset());
    assert_eq!(stalled_report.diagnosis_label(), "owf_carrier_stalled");

    let dns_failed = SplitHealthReport::from_probe_outcome(
        false,
        &ProbeOutcome {
            tcp_ok: true,
            tcp_carrier_ok: true,
            ..carrier_stalled
        },
    );
    assert!(!dns_failed.dns_ok);
    assert!(!dns_failed.needs_carrier_reset());
    assert_eq!(dns_failed.diagnosis_label(), "dns_failed");

    let dns_failed_with_carrier_flag =
        SplitHealthReport::from_probe_outcome(false, &carrier_stalled);
    assert!(!dns_failed_with_carrier_flag.dns_ok);
    assert!(
        !dns_failed_with_carrier_flag.needs_carrier_reset(),
        "a DNS failure must not be counted as a stalled OWF carrier"
    );
}

#[test]
fn split_health_emit_gate_deduplicates_unchanged_reports() {
    use crate::manager::probe::outcome::SplitHealthEmitCache;
    use crate::probe::SplitHealthReport;

    let mut cache = SplitHealthEmitCache::default();
    let healthy = SplitHealthReport {
        dns_ok: true,
        tcp_stream_ok: true,
        owf_carrier_ok: true,
    };
    let stalled = SplitHealthReport {
        dns_ok: true,
        tcp_stream_ok: false,
        owf_carrier_ok: false,
    };

    assert!(cache.should_emit("cloud1", healthy));
    assert!(!cache.should_emit("cloud1", healthy));
    assert!(cache.should_emit("cloud1", stalled));
    assert!(!cache.should_emit("cloud1", stalled));
    assert!(cache.should_emit("cloud2", healthy));
}
