#![cfg(feature = "test-tls")]
//! End-to-end tests for `UplinkTransport::Owf` UDP over HTTP/3 (`H3 DATAGRAM`),
//! HTTP/2 (`0x06 UDP` stream frames), and HTTP/1.1 (`packet-up`) using real
//! `outline-server` and `outline-client` binaries.
//!
//! Run with:
//! `RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test e2e_owf_udp -- --test-threads=1`

#[path = "support/failover_harness.rs"]
mod harness;

use std::net::SocketAddr;
use std::time::Duration;

use harness::proxy_test_utils::{build_udp_packet, parse_udp_packet, socks5_udp_associate};
use harness::tls_fixture::TlsFixture;
use harness::*;
use tokio::net::TcpListener as TokioTcpListener;
use tokio::runtime::Builder as RuntimeBuilder;

type BoxError = Box<dyn std::error::Error>;

const OWF_PATH: &str = "/api/v1/sync";
const OWF_SECRET_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

struct LocalHttpFallback {
    addr: SocketAddr,
    _rt: tokio::runtime::Runtime,
}

impl LocalHttpFallback {
    fn start() -> std::io::Result<Self> {
        let rt = RuntimeBuilder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let (listener, addr) = rt.block_on(async {
            let l = TokioTcpListener::bind(("127.0.0.1", 0)).await?;
            let a = l.local_addr()?;
            std::io::Result::Ok((l, a))
        })?;
        rt.spawn(async move { while let Ok((_s, _)) = listener.accept().await {} });
        Ok(Self { addr, _rt: rt })
    }
}

fn render_owf_server_config(
    tcp_addr: SocketAddr,
    h3_addr: Option<SocketAddr>,
    tls: &TlsFixture,
    fallback_addr: SocketAddr,
) -> String {
    let mut s = format!(
        r#"[server]
listen = "{tcp_addr}"
cert_path = "{cert}"
key_path = "{key}"
"#,
        cert = tls.leaf_pem.to_string_lossy(),
        key = tls.key_pem.to_string_lossy(),
    );
    if let Some(h3) = h3_addr {
        s.push_str(&format!(
            r#"
[server.h3]
listen = "{h3}"
alpn = ["h3"]
udp_datagrams = true
"#
        ));
    }
    s.push_str(&format!(
        r#"
[http_fallback]
backend = "http://{fallback_addr}"
apply_to_h1 = true
apply_to_h3 = true

[[endpoint]]
path = "{OWF_PATH}"
kind = "owf"

[[users]]
id = "owf-user"
owf_secret = "{OWF_SECRET_A}"
"#
    ));
    s
}

fn render_owf_client_config(
    socks: SocketAddr,
    control: SocketAddr,
    state_path: &std::path::Path,
    owf_url: &str,
    owf_mode: &str,
) -> String {
    format!(
        r#"state_path = "{state}"

[socks5]
listen = "{socks}"

[control]
listen = "{control}"
token = "{CONTROL_TOKEN}"

[outline.probe]
interval_secs = 3600

[outline.probe.ws]
enabled = false

[[uplink_group]]
name = "{GROUP}"
mode = "active_passive"
routing_scope = "global"

[[outline.uplinks]]
name = "up-owf"
group = "{GROUP}"
transport = "owf"
owf_url = "{owf_url}"
owf_mode = "{owf_mode}"
owf_secret = "{OWF_SECRET_A}"
"#,
        state = state_path.to_string_lossy(),
    )
}

fn assert_multi_target_and_oversize_udp(
    proxy_port: u16,
    echo_a: &EchoUpstream,
    echo_b: &EchoUpstream,
) -> Result<(), BoxError> {
    let target_a = echo_a.udp_addr();
    let target_b = echo_b.udp_addr();
    let (_ctrl, relay_addr) = socks5_udp_associate(proxy_port)?;
    let sock = std::net::UdpSocket::bind(("127.0.0.1", 0))?;
    sock.set_read_timeout(Some(Duration::from_secs(10)))?;
    sock.set_write_timeout(Some(Duration::from_secs(10)))?;

    let mut recv_buf = vec![0u8; 65_535];

    // 1. First target (default_target)
    let pkt1 = build_udp_packet(&target_a.ip().to_string(), target_a.port(), b"owf-udp-a")?;
    sock.send_to(&pkt1, relay_addr)?;
    let (n1, _) = sock.recv_from(&mut recv_buf)?;
    let parsed1 = parse_udp_packet(&recv_buf[..n1])?;
    assert_eq!(parsed1.payload, b"owf-udp-a");

    // 2. Second target within the SAME OWF UDP session
    let pkt2 = build_udp_packet(&target_b.ip().to_string(), target_b.port(), b"owf-udp-b")?;
    sock.send_to(&pkt2, relay_addr)?;
    let (n2, _) = sock.recv_from(&mut recv_buf)?;
    let parsed2 = parse_udp_packet(&recv_buf[..n2])?;
    assert_eq!(parsed2.payload, b"owf-udp-b");

    // Both targets in the same UDP ASSOCIATE session must see the same server outbound UDP port.
    let sources_a = echo_a.udp_sources();
    let sources_b = echo_b.udp_sources();
    assert!(!sources_a.is_empty(), "echo_a saw no UDP packets");
    assert!(!sources_b.is_empty(), "echo_b saw no UDP packets");
    assert_eq!(
        sources_a[0], sources_b[0],
        "both targets within one OWF UDP session must share the same server source port"
    );

    // 3. Oversized UDP datagram (> QUIC max_datagram_size) -> stream 0x06 UDP fallback
    let big = vec![0x5cu8; 2800];
    let pkt3 = build_udp_packet(&target_a.ip().to_string(), target_a.port(), &big)?;
    sock.send_to(&pkt3, relay_addr)?;
    let (n3, _) = sock.recv_from(&mut recv_buf)?;
    let parsed3 = parse_udp_packet(&recv_buf[..n3])?;
    assert_eq!(parsed3.payload, big.as_slice());

    Ok(())
}

#[test]
fn owf_h3_udp_datagram_multi_target_and_oversize_fallback() -> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("owf_h3_udp_datagram_multi_target_and_oversize_fallback");
        return Ok(());
    }

    let dir = TestDir::new()?;
    let echo_a = EchoUpstream::start()?;
    let echo_b = EchoUpstream::start()?;
    let fallback = LocalHttpFallback::start()?;
    let tls = TlsFixture::generate_into(dir.path())?;

    let tcp_addr = reserve_addr()?;
    let h3_addr = SocketAddr::from(([127, 0, 0, 1], tcp_addr.port()));
    let server_cfg = render_owf_server_config(tcp_addr, Some(h3_addr), &tls, fallback.addr);
    let server_cfg_path = write_file(dir.path(), "server.toml", &server_cfg)?;
    let mut server =
        ServerProcess::start(&server_cfg_path, &dir.path().join("server.log"), tcp_addr)?;
    server.wait_ready(Duration::from_secs(15))?;

    let socks = reserve_addr()?;
    let control = reserve_addr()?;
    let owf_url = format!("https://127.0.0.1:{}{OWF_PATH}", tcp_addr.port());
    let client_cfg = render_owf_client_config(
        socks,
        control,
        &dir.path().join("c.state.toml"),
        &owf_url,
        "xhttp_h3",
    );
    let client_cfg_path = write_file(dir.path(), "client.toml", &client_cfg)?;
    let ca = tls.ca_der.to_string_lossy().to_string();
    let mut client = ProxyProcess::start_with_env(
        &client_cfg_path,
        &dir.path().join("client.log"),
        &[("OUTLINE_WS_TEST_TLS_CA_DER", &ca), ("RUST_LOG", "info")],
    )?;
    client
        .wait_ready(socks.port(), Duration::from_secs(15))
        .map_err(|e| format!("{e}\nclient log:\n{}", client.logs().unwrap_or_default()))?;

    assert_multi_target_and_oversize_udp(socks.port(), &echo_a, &echo_b)?;

    client.stop()?;
    server.kill()?;
    Ok(())
}

#[test]
fn owf_h2_and_h1_udp_multi_target_roundtrip() -> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("owf_h2_and_h1_udp_multi_target_roundtrip");
        return Ok(());
    }

    for mode in ["xhttp_h2", "xhttp_h1"] {
        let dir = TestDir::new()?;
        let echo_a = EchoUpstream::start()?;
        let echo_b = EchoUpstream::start()?;
        let fallback = LocalHttpFallback::start()?;
        let tls = TlsFixture::generate_into(dir.path())?;

        let tcp_addr = reserve_addr()?;
        let h3_addr = SocketAddr::from(([127, 0, 0, 1], tcp_addr.port()));
        let server_cfg = render_owf_server_config(tcp_addr, Some(h3_addr), &tls, fallback.addr);
        let server_cfg_path = write_file(dir.path(), "server.toml", &server_cfg)?;
        let mut server =
            ServerProcess::start(&server_cfg_path, &dir.path().join("server.log"), tcp_addr)?;
        server.wait_ready(Duration::from_secs(15))?;

        let socks = reserve_addr()?;
        let control = reserve_addr()?;
        let owf_url = format!("https://127.0.0.1:{}{OWF_PATH}", tcp_addr.port());
        let client_cfg = render_owf_client_config(
            socks,
            control,
            &dir.path().join("c.state.toml"),
            &owf_url,
            mode,
        );
        let client_cfg_path = write_file(dir.path(), "client.toml", &client_cfg)?;
        let ca = tls.ca_der.to_string_lossy().to_string();
        let mut client = ProxyProcess::start_with_env(
            &client_cfg_path,
            &dir.path().join("client.log"),
            &[("OUTLINE_WS_TEST_TLS_CA_DER", &ca), ("RUST_LOG", "info")],
        )?;
        client
            .wait_ready(socks.port(), Duration::from_secs(15))
            .map_err(|e| format!("{e}\nclient log:\n{}", client.logs().unwrap_or_default()))?;

        assert_multi_target_and_oversize_udp(socks.port(), &echo_a, &echo_b)?;

        client.stop()?;
        server.kill()?;
    }
    Ok(())
}

fn spawn_local_dns_responder()
-> Result<(SocketAddr, std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>), BoxError> {
    let sock = std::net::UdpSocket::bind(("127.0.0.1", 0))?;
    let addr = sock.local_addr()?;
    sock.set_read_timeout(Some(Duration::from_millis(50)))?;
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            if stop_rx.try_recv().is_ok() {
                break;
            }
            match sock.recv_from(&mut buf) {
                Ok((n, peer)) if n >= 2 => {
                    let mut reply = vec![0u8; 12];
                    reply[0] = buf[0];
                    reply[1] = buf[1];
                    reply[2] = 0x81;
                    reply[3] = 0x80;
                    let _ = sock.send_to(&reply, peer);
                },
                Ok(_) => {},
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {},
                Err(_) => break,
            }
        }
    });
    Ok((addr, stop_tx, handle))
}

fn udp_health_effective(topo: &Topology, group: &str, uplink: &str) -> Option<bool> {
    topo.raw()
        .get("groups")?
        .as_array()?
        .iter()
        .find(|g| g.get("name").and_then(|n| n.as_str()) == Some(group))?
        .get("uplinks")?
        .as_array()?
        .iter()
        .find(|u| u.get("name").and_then(|n| n.as_str()) == Some(uplink))?
        .get("udp_health_effective")?
        .as_bool()
}

#[test]
fn owf_udp_h3_to_h2_fallback_and_dns_probe_succeeds() -> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("owf_udp_h3_to_h2_fallback_and_dns_probe_succeeds");
        return Ok(());
    }

    let dir = TestDir::new()?;
    let echo_a = EchoUpstream::start()?;
    let echo_b = EchoUpstream::start()?;
    let (dns_addr, dns_stop, dns_handle) = spawn_local_dns_responder()?;
    let fallback = LocalHttpFallback::start()?;
    let tls = TlsFixture::generate_into(dir.path())?;

    // Server listens TCP/H2 on `tcp_addr`, while its H3 listener binds a different UDP port so
    // `owf_h3` UDP dials to `tcp_addr.port()` time out / fail and descend to `owf_h2`.
    let tcp_addr = reserve_addr()?;
    let mut blocked_h3_addr = reserve_udp_addr()?;
    while blocked_h3_addr.port() == tcp_addr.port() {
        blocked_h3_addr = reserve_udp_addr()?;
    }
    let server_cfg = render_owf_server_config(tcp_addr, Some(blocked_h3_addr), &tls, fallback.addr);
    let server_cfg_path = write_file(dir.path(), "server.toml", &server_cfg)?;
    let mut server =
        ServerProcess::start(&server_cfg_path, &dir.path().join("server.log"), tcp_addr)?;
    server.wait_ready(Duration::from_secs(15))?;

    let socks = reserve_addr()?;
    let control = reserve_addr()?;
    let owf_url = format!("https://127.0.0.1:{}{OWF_PATH}", tcp_addr.port());
    let client_cfg = format!(
        r#"state_path = "{state}"

[socks5]
listen = "{socks}"

[control]
listen = "{control}"
token = "{CONTROL_TOKEN}"

[outline.probe]
interval_secs = 1
timeout_secs = 3

[outline.probe.ws]
enabled = false

[outline.probe.dns]
server = "127.0.0.1"
port = {dns_port}
name = "probe.example"

[[uplink_group]]
name = "{GROUP}"
mode = "active_passive"
routing_scope = "global"

[[outline.uplinks]]
name = "up-owf"
group = "{GROUP}"
transport = "owf"
owf_url = "{owf_url}"
owf_mode = "xhttp_h3"
owf_secret = "{OWF_SECRET_A}"
"#,
        state = dir.path().join("c.state.toml").to_string_lossy(),
        dns_port = dns_addr.port(),
    );
    let client_cfg_path = write_file(dir.path(), "client.toml", &client_cfg)?;
    let ca = tls.ca_der.to_string_lossy().to_string();
    let mut client = ProxyProcess::start_with_env(
        &client_cfg_path,
        &dir.path().join("client.log"),
        &[("OUTLINE_WS_TEST_TLS_CA_DER", &ca), ("RUST_LOG", "info")],
    )?;
    client
        .wait_ready(socks.port(), Duration::from_secs(15))
        .map_err(|e| format!("{e}\nclient log:\n{}", client.logs().unwrap_or_default()))?;

    assert_multi_target_and_oversize_udp(socks.port(), &echo_a, &echo_b)?;

    let probed = poll_topology(
        control,
        CONTROL_TOKEN,
        |t| udp_health_effective(t, GROUP, "up-owf") == Some(true),
        Duration::from_secs(15),
    );
    assert!(
        probed.is_ok(),
        "OWF [outline.probe.dns] must report udp_health_effective=true after H3->H2 fallback; err={:?}; topology={:?}\nclient log:\n{}",
        probed.err(),
        get_topology(control, CONTROL_TOKEN).map(|t| t.raw().clone()),
        client.logs().unwrap_or_default()
    );

    let _ = dns_stop.send(());
    let _ = dns_handle.join();
    client.stop()?;
    server.kill()?;
    Ok(())
}
