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
    target_a: SocketAddr,
    target_b: SocketAddr,
) -> Result<(), BoxError> {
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

    assert_multi_target_and_oversize_udp(socks.port(), echo_a.udp_addr(), echo_b.udp_addr())?;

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

        assert_multi_target_and_oversize_udp(socks.port(), echo_a.udp_addr(), echo_b.udp_addr())?;

        client.stop()?;
        server.kill()?;
    }
    Ok(())
}
