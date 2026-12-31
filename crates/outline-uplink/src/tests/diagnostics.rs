//! Shared-deadline and failover tests for authenticated diagnostic delivery.

use std::time::{Duration, Instant};

use tokio::net::TcpListener;
use tokio::sync::mpsc;
use url::Url;

use super::make_uplink;
use crate::config::{CipherKind, FallbackTransport, TransportMode, UplinkTransport};
use crate::diagnostics::send_diagnostic_batch_with_budget;
use outline_wire::owf::diagnostics::DiagnosticBatch;

/// Accepts TCP connections and never answers, so the diagnostic carrier hangs
/// until its per-wire budget expires.
async fn spawn_hanging_listener() -> std::net::SocketAddr {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = mpsc::unbounded_channel::<tokio::net::TcpStream>();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let _ = tx.send(socket);
        }
        // Keep accepted sockets alive for the duration of the test runtime.
        while rx.recv().await.is_some() {}
    });
    addr
}

fn ss_fallback(addr: std::net::SocketAddr) -> FallbackTransport {
    FallbackTransport {
        transport: UplinkTransport::Ss,
        tcp_xhttp_url: Some(Url::parse(&format!("http://{addr}/x")).unwrap()),
        tcp_mode: TransportMode::XhttpH1,
        udp_xhttp_url: None,
        udp_mode: TransportMode::XhttpH1,
        vless_xhttp_url: None,
        vless_mode: TransportMode::XhttpH1,
        ss_xhttp_url: None,
        ss_mode: None,
        owf_secret: None,
        owf_url: None,
        owf_mode: TransportMode::XhttpH3,
        owf_cookie_name: String::new(),
        vless_id: None,
        cipher: CipherKind::Chacha20IetfPoly1305,
        password: "Secret0".to_string(),
        fwmark: None,
        dscp: None,
        disable_udp_gso: false,
        ipv6_first: false,
        ipv4_only: false,
        fingerprint_profile: None,
    }
}

#[tokio::test]
async fn diagnostic_delivery_shares_one_deadline_across_all_wires() {
    let mut addrs = Vec::new();
    for _ in 0..3 {
        addrs.push(spawn_hanging_listener().await);
    }
    let last = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    addrs.push(last.local_addr().unwrap());
    let mut uplink = make_uplink("up", &format!("http://{}/x", addrs[0]));
    uplink.fallbacks = addrs[1..].iter().map(|addr| ss_fallback(*addr)).collect();
    let batch = DiagnosticBatch::from_labels([1; 16], &[("h3", "timeout")]).unwrap();

    let started = Instant::now();
    let delivery = send_diagnostic_batch_with_budget(&uplink, batch, Duration::from_millis(600));
    tokio::pin!(delivery);
    let _last_socket = tokio::select! {
        accepted = last.accept() => accepted.unwrap().0,
        result = &mut delivery => panic!("last wire was not attempted: {result:?}"),
    };
    let error = delivery
        .await
        .expect_err("four hanging wires must not deliver a batch");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(2),
        "one wire must not get its own timeout budget after the shared deadline expires (took {elapsed:?})"
    );
    assert!(
        format!("{error:#}").contains("timed out"),
        "deadline exhaustion must be reported as a timeout: {error:#}"
    );
}
