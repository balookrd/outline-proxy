#![cfg(feature = "test-tls")]
//! End-to-end tests for `UplinkTransport::Owf` over HTTP/3 and HTTP/2 using
//! real `outline-server` and `outline-client` binaries.
//!
//! Run with:
//! `RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test e2e_owf_tcp -- --test-threads=1`

#[path = "support/failover_harness.rs"]
mod harness;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use harness::proxy_test_utils::socks5_connect;
use harness::tls_fixture::TlsFixture;
use harness::*;
use outline_uplink::UplinkTransport;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener as TokioTcpListener;
use tokio::runtime::Builder as RuntimeBuilder;

type BoxError = Box<dyn std::error::Error>;

const OWF_PATH: &str = "/api/v1/sync";
const OWF_SECRET_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const OWF_SECRET_B: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBQ";

struct LocalHttpFallback {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
    received_bodies: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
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
        let requests = Arc::new(AtomicUsize::new(0));
        let received_bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let req_counter = Arc::clone(&requests);
        let bodies = Arc::clone(&received_bodies);

        rt.spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let req_counter = Arc::clone(&req_counter);
                let bodies = Arc::clone(&bodies);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    let n = match sock.read(&mut buf).await {
                        Ok(n) if n > 0 => n,
                        _ => return,
                    };
                    req_counter.fetch_add(1, Ordering::Relaxed);
                    bodies.lock().expect("bodies poisoned").push(buf[..n].to_vec());
                    let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: close\r\n\r\nfallback-ok";
                    let _ = sock.write_all(resp).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        Ok(Self { addr, requests, received_bodies, _rt: rt })
    }
}

fn render_owf_server_config(
    tcp_addr: SocketAddr,
    h3_addr: Option<SocketAddr>,
    tls: &TlsFixture,
    fallback_addr: SocketAddr,
    owf_secret: &str,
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
owf_secret = "{owf_secret}"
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
    owf_secret: &str,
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
owf_secret = "{owf_secret}"
"#,
        state = state_path.to_string_lossy(),
    )
}

#[test]
fn owf_transport_variant_name_is_owf() {
    assert_eq!(UplinkTransport::Owf.to_string(), "owf");
}

#[test]
fn owf_h3_tcp_streams_half_close_and_target_refused_without_degradation() -> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("owf_h3_tcp_streams_half_close_and_target_refused_without_degradation");
        return Ok(());
    }

    let dir = TestDir::new()?;
    let echo = EchoUpstream::start()?;
    let fallback = LocalHttpFallback::start()?;
    let tls = TlsFixture::generate_into(dir.path())?;

    let tcp_addr = reserve_addr()?;
    let h3_addr = SocketAddr::from(([127, 0, 0, 1], tcp_addr.port()));
    let server_cfg =
        render_owf_server_config(tcp_addr, Some(h3_addr), &tls, fallback.addr, OWF_SECRET_A);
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
        OWF_SECRET_A,
    );
    let client_cfg_path = write_file(dir.path(), "client.toml", &client_cfg)?;
    let ca = tls.ca_der.to_string_lossy().to_string();
    let mut client = ProxyProcess::start_with_env(
        &client_cfg_path,
        &dir.path().join("client.log"),
        &[("OUTLINE_WS_TEST_TLS_CA_DER", &ca)],
    )?;
    client
        .wait_ready(socks.port(), Duration::from_secs(15))
        .map_err(|e| format!("{e}\nclient log:\n{}", client.logs().unwrap_or_default()))?;

    // 1. Small TCP stream.
    socks5_echo_roundtrip(socks.port(), echo.tcp_addr(), b"hello-owf-small")?;

    // 2. Large (> 128 KiB) TCP stream to verify framing past MAX_FRAME_LEN.
    let large: Vec<u8> = (0..(192 * 1024)).map(|i| (i % 251) as u8).collect();
    socks5_echo_roundtrip(socks.port(), echo.tcp_addr(), &large)?;

    // 3. Half-close (FIN) propagation: client sends payload + FIN, server reads until EOF,
    //    replies with response, and closes.
    let half_close_listener = TcpListener::bind(("127.0.0.1", 0))?;
    let hc_addr = half_close_listener.local_addr()?;
    let hc_handle = thread::spawn(move || -> std::io::Result<()> {
        let (mut srv, _) = half_close_listener.accept()?;
        let mut req = Vec::new();
        srv.read_to_end(&mut req)?;
        assert_eq!(req, b"ping-before-fin");
        srv.write_all(b"pong-after-fin")?;
        srv.shutdown(Shutdown::Write)?;
        Ok(())
    });

    let mut hc_stream = socks5_connect(socks.port(), "127.0.0.1", hc_addr.port())?;
    hc_stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    hc_stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    hc_stream.write_all(b"ping-before-fin")?;
    hc_stream.shutdown(Shutdown::Write)?;
    let mut hc_resp = Vec::new();
    hc_stream.read_to_end(&mut hc_resp)?;
    assert_eq!(hc_resp, b"pong-after-fin");
    hc_handle.join().expect("half-close server thread panicked")?;

    // 4. Target connect refused (CONNECT_REFUSED) must fail without degrading uplink.
    let closed_addr = reserve_addr()?;
    let refused_res = socks5_echo_roundtrip(socks.port(), closed_addr, b"refused");
    assert!(refused_res.is_err(), "expected SOCKS5 roundtrip to closed port to fail");

    let topo = get_topology(control, CONTROL_TOKEN)?;
    assert_ne!(
        topo.tcp_health_effective(GROUP, "up-owf"),
        Some(false),
        "TargetConnectRejected must not degrade uplink health: {}",
        topo.raw()
    );

    // Subsequent traffic still succeeds immediately.
    socks5_echo_roundtrip(socks.port(), echo.tcp_addr(), b"after-refused")?;

    client.stop()?;
    server.kill()?;
    Ok(())
}

#[test]
fn owf_h3_falls_back_to_h2_when_udp_blocked() -> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("owf_h3_falls_back_to_h2_when_udp_blocked");
        return Ok(());
    }

    let dir = TestDir::new()?;
    let echo = EchoUpstream::start()?;
    let fallback = LocalHttpFallback::start()?;
    let tls = TlsFixture::generate_into(dir.path())?;

    // Server listens on TCP TLS on `tcp_addr`, while its H3 UDP listener is
    // bound to a *different* UDP port (so UDP on `tcp_addr.port()` is closed/blocked).
    let tcp_addr = reserve_addr()?;
    let mut blocked_h3_addr = reserve_udp_addr()?;
    while blocked_h3_addr.port() == tcp_addr.port() {
        blocked_h3_addr = reserve_udp_addr()?;
    }
    let server_cfg = render_owf_server_config(
        tcp_addr,
        Some(blocked_h3_addr),
        &tls,
        fallback.addr,
        OWF_SECRET_A,
    );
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
        OWF_SECRET_A,
    );
    let client_cfg_path = write_file(dir.path(), "client.toml", &client_cfg)?;
    let ca = tls.ca_der.to_string_lossy().to_string();
    let mut client = ProxyProcess::start_with_env(
        &client_cfg_path,
        &dir.path().join("client.log"),
        &[("OUTLINE_WS_TEST_TLS_CA_DER", &ca)],
    )?;
    client
        .wait_ready(socks.port(), Duration::from_secs(15))
        .map_err(|e| format!("{e}\nclient log:\n{}", client.logs().unwrap_or_default()))?;

    socks5_echo_roundtrip(socks.port(), echo.tcp_addr(), b"owf-h3-to-h2-fallback").map_err(
        |e| {
            format!(
                "H3->H2 fallback roundtrip failed: {e}\nclient log:\n{}\nserver log:\n{}",
                client.logs().unwrap_or_default(),
                server.logs().unwrap_or_default()
            )
        },
    )?;

    client.stop()?;
    server.kill()?;
    Ok(())
}

#[test]
fn owf_wrong_secret_hits_http_fallback_and_rejects_without_leaking_target_bytes()
-> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("owf_wrong_secret_hits_http_fallback_and_rejects_without_leaking_target_bytes");
        return Ok(());
    }

    let dir = TestDir::new()?;
    let echo = EchoUpstream::start()?;
    let fallback = LocalHttpFallback::start()?;
    let tls = TlsFixture::generate_into(dir.path())?;

    let tcp_addr = reserve_addr()?;
    let h3_addr = SocketAddr::from(([127, 0, 0, 1], tcp_addr.port()));
    let server_cfg =
        render_owf_server_config(tcp_addr, Some(h3_addr), &tls, fallback.addr, OWF_SECRET_A);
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
        OWF_SECRET_B, // wrong secret
    );
    let client_cfg_path = write_file(dir.path(), "client.toml", &client_cfg)?;
    let ca = tls.ca_der.to_string_lossy().to_string();
    let mut client = ProxyProcess::start_with_env(
        &client_cfg_path,
        &dir.path().join("client.log"),
        &[("OUTLINE_WS_TEST_TLS_CA_DER", &ca)],
    )?;
    client
        .wait_ready(socks.port(), Duration::from_secs(15))
        .map_err(|e| format!("{e}\nclient log:\n{}", client.logs().unwrap_or_default()))?;

    let marker = b"SECRET_TARGET_PAYLOAD_DO_NOT_LEAK";
    let res = socks5_echo_roundtrip(socks.port(), echo.tcp_addr(), marker);
    assert!(res.is_err(), "expected wrong owf_secret to fail");
    assert_eq!(echo.tcp_connections(), 0, "wrong secret must never reach target upstream");
    assert_eq!(
        fallback.requests.load(Ordering::Relaxed),
        1,
        "wrong secret over xhttp_h3 must hit [http_fallback] exactly once without cascading to xhttp_h2"
    );

    let bodies = fallback.received_bodies.lock().expect("bodies poisoned");
    for body in bodies.iter() {
        assert!(
            !body.windows(marker.len()).any(|w| w == marker),
            "target payload leaked to http_fallback"
        );
    }

    let logs = client.logs()?;
    assert!(
        logs.contains("WARN"),
        "expected WARN log when OWF config/secret is rejected; client logs:\n{logs}"
    );

    client.stop()?;
    server.kill()?;
    Ok(())
}

#[test]
fn owf_multi_uplink_never_resends_sent_client_bytes_and_skips_failover_on_refused()
-> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice(
            "owf_multi_uplink_never_resends_sent_client_bytes_and_skips_failover_on_refused",
        );
        return Ok(());
    }

    let dir = TestDir::new()?;
    let fallback = LocalHttpFallback::start()?;
    let tls = TlsFixture::generate_into(dir.path())?;

    let tcp_addr1 = reserve_addr()?;
    let h3_addr1 = SocketAddr::from(([127, 0, 0, 1], tcp_addr1.port()));
    let cfg1 =
        render_owf_server_config(tcp_addr1, Some(h3_addr1), &tls, fallback.addr, OWF_SECRET_A);
    let cfg1_path = write_file(dir.path(), "server1.toml", &cfg1)?;
    let mut server1 = ServerProcess::start(&cfg1_path, &dir.path().join("server1.log"), tcp_addr1)?;
    server1.wait_ready(Duration::from_secs(15))?;

    let tcp_addr2 = reserve_addr()?;
    let h3_addr2 = SocketAddr::from(([127, 0, 0, 1], tcp_addr2.port()));
    let cfg2 =
        render_owf_server_config(tcp_addr2, Some(h3_addr2), &tls, fallback.addr, OWF_SECRET_A);
    let cfg2_path = write_file(dir.path(), "server2.toml", &cfg2)?;
    let mut server2 = ServerProcess::start(&cfg2_path, &dir.path().join("server2.log"), tcp_addr2)?;
    server2.wait_ready(Duration::from_secs(15))?;

    let socks = reserve_addr()?;
    let control = reserve_addr()?;
    let owf_url1 = format!("https://127.0.0.1:{}{OWF_PATH}", tcp_addr1.port());
    let owf_url2 = format!("https://127.0.0.1:{}{OWF_PATH}", tcp_addr2.port());
    let client_cfg = format!(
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
name = "up-owf-1"
group = "{GROUP}"
transport = "owf"
owf_url = "{owf_url1}"
owf_mode = "xhttp_h2"
owf_secret = "{OWF_SECRET_A}"

[[outline.uplinks]]
name = "up-owf-2"
group = "{GROUP}"
transport = "owf"
owf_url = "{owf_url2}"
owf_mode = "xhttp_h2"
owf_secret = "{OWF_SECRET_A}"
"#,
        state = dir.path().join("c.state.toml").to_string_lossy(),
    );
    let client_cfg_path = write_file(dir.path(), "client.toml", &client_cfg)?;
    let ca = tls.ca_der.to_string_lossy().to_string();
    let mut client = ProxyProcess::start_with_env(
        &client_cfg_path,
        &dir.path().join("client.log"),
        &[("OUTLINE_WS_TEST_TLS_CA_DER", &ca)],
    )?;
    client
        .wait_ready(socks.port(), Duration::from_secs(15))
        .map_err(|e| format!("{e}\nclient log:\n{}", client.logs().unwrap_or_default()))?;

    // Case A: CONNECT_REFUSED on closed port fails immediately without penalising either uplink.
    let closed_addr = reserve_addr()?;
    let refused_res = socks5_echo_roundtrip(socks.port(), closed_addr, b"refused-check");
    assert!(refused_res.is_err(), "expected refused target to fail");
    let topo = get_topology(control, CONTROL_TOKEN)?;
    assert_ne!(
        topo.tcp_health_effective(GROUP, "up-owf-1"),
        Some(false),
        "up-owf-1 must stay healthy on TargetConnectRejected: {}",
        topo.raw()
    );
    assert_ne!(
        topo.tcp_health_effective(GROUP, "up-owf-2"),
        Some(false),
        "up-owf-2 must stay healthy on TargetConnectRejected: {}",
        topo.raw()
    );

    // Case B: target accepts connection, reads "POST /charge 100", holds silent while
    // server1 is killed mid-chunk0 -> client must error out WITHOUT failing over to server2.
    let target_listener = TcpListener::bind(("127.0.0.1", 0))?;
    let target_addr = target_listener.local_addr()?;
    let target_conns = Arc::new(AtomicUsize::new(0));
    let target_conns_srv = Arc::clone(&target_conns);
    let (got_tx, got_rx) = std::sync::mpsc::channel::<()>();
    let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();

    let target_thread = thread::spawn(move || -> std::io::Result<()> {
        let mut sockets = Vec::new();
        target_listener.set_nonblocking(true)?;
        loop {
            if stop_rx.try_recv().is_ok() {
                break;
            }
            match target_listener.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false)?;
                    s.set_read_timeout(Some(Duration::from_secs(5)))?;
                    target_conns_srv.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 64];
                    let n = s.read(&mut buf).unwrap_or(0);
                    if &buf[..n] == b"POST /charge 100" {
                        let _ = got_tx.send(());
                    }
                    sockets.push(s);
                },
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                },
                Err(e) => return Err(e),
            }
        }
        Ok(())
    });

    let mut req_stream = socks5_connect(socks.port(), "127.0.0.1", target_addr.port())?;
    req_stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    req_stream.write_all(b"POST /charge 100")?;

    got_rx
        .recv_timeout(Duration::from_secs(10))
        .map_err(|e| format!("target never received first request bytes: {e}"))?;

    // Kill server1 while client is still waiting for target's first byte (in chunk0_failover).
    server1.kill()?;

    let mut resp = Vec::new();
    let read_res = req_stream.read_to_end(&mut resp);
    assert!(
        read_res.is_err() || resp.is_empty(),
        "expected SOCKS5 stream to fail with no response bytes, got {resp:?}"
    );
    assert_eq!(
        target_conns.load(Ordering::SeqCst),
        1,
        "client must NOT fail over to up-owf-2 and replay sent bytes to non-idempotent target"
    );

    let _ = stop_tx.send(());
    let _ = target_thread.join();
    client.stop()?;
    server2.kill()?;
    Ok(())
}

#[test]
fn owf_h2_multiplexes_four_concurrent_128kib_streams() -> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("owf_h2_multiplexes_four_concurrent_128kib_streams");
        return Ok(());
    }

    let dir = TestDir::new()?;
    let echo = EchoUpstream::start()?;
    let fallback = LocalHttpFallback::start()?;
    let tls = TlsFixture::generate_into(dir.path())?;

    let tcp_addr = reserve_addr()?;
    let h3_addr = SocketAddr::from(([127, 0, 0, 1], tcp_addr.port()));
    let server_cfg =
        render_owf_server_config(tcp_addr, Some(h3_addr), &tls, fallback.addr, OWF_SECRET_A);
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
        "xhttp_h2",
        OWF_SECRET_A,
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

    let socks_port = socks.port();
    let echo_addr = echo.tcp_addr();
    thread::scope(|scope| {
        let mut handles = Vec::new();
        for stream_idx in 0..4usize {
            handles.push(scope.spawn(move || -> Result<(), String> {
                let payload: Vec<u8> = (0..(128 * 1024))
                    .map(|i| ((i + stream_idx * 17) % 251) as u8)
                    .collect();
                socks5_echo_roundtrip(socks_port, echo_addr, &payload)
                    .map_err(|e| format!("stream {stream_idx} failed: {e}"))
            }));
        }
        for h in handles {
            h.join().expect("stream thread panicked")?;
        }
        Ok::<(), String>(())
    })
    .map_err(|e| -> BoxError { e.into() })?;

    client.stop()?;
    server.kill()?;

    let logs = client.logs()?;
    let opened_count = logs.matches("owf_h2s connection opened").count();
    assert!(
        (1..=2).contains(&opened_count),
        "4 concurrent OWF H2 streams must multiplex over 1..=2 connections, got {opened_count}\nclient log:\n{logs}"
    );
    Ok(())
}

#[test]
fn owf_h1_packet_up_tcp_streams_roundtrip() -> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("owf_h1_packet_up_tcp_streams_roundtrip");
        return Ok(());
    }

    let dir = TestDir::new()?;
    let echo = EchoUpstream::start()?;
    let fallback = LocalHttpFallback::start()?;
    let tls = TlsFixture::generate_into(dir.path())?;

    let tcp_addr = reserve_addr()?;
    let h3_addr = SocketAddr::from(([127, 0, 0, 1], tcp_addr.port()));
    let server_cfg =
        render_owf_server_config(tcp_addr, Some(h3_addr), &tls, fallback.addr, OWF_SECRET_A);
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
        "xhttp_h1",
        OWF_SECRET_A,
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

    socks5_echo_roundtrip(socks.port(), echo.tcp_addr(), b"owf-h1-e2e-tcp-payload")?;

    client.stop()?;
    server.kill()?;
    Ok(())
}

#[test]
fn owf_h1_caps_concurrent_flows_at_six_and_stays_healthy() -> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("owf_h1_caps_concurrent_flows_at_six_and_stays_healthy");
        return Ok(());
    }

    let dir = TestDir::new()?;
    let echo = EchoUpstream::start()?;
    let fallback = LocalHttpFallback::start()?;
    let tls = TlsFixture::generate_into(dir.path())?;

    let tcp_addr = reserve_addr()?;
    let h3_addr = SocketAddr::from(([127, 0, 0, 1], tcp_addr.port()));
    let server_cfg =
        render_owf_server_config(tcp_addr, Some(h3_addr), &tls, fallback.addr, OWF_SECRET_A);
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
        "xhttp_h1",
        OWF_SECRET_A,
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

    // Open 6 concurrent SOCKS5 TCP flows and keep them open so all 6 OWF H1 semaphore slots are held.
    let mut held_streams = Vec::with_capacity(6);
    for i in 0..6u8 {
        let mut s = socks5_connect(socks.port(), "127.0.0.1", echo.tcp_addr().port())?;
        s.set_read_timeout(Some(Duration::from_secs(10)))?;
        s.set_write_timeout(Some(Duration::from_secs(10)))?;
        let msg = [b'h', b'1', b'-', b'0' + i];
        s.write_all(&msg)?;
        let mut reply = [0u8; 4];
        s.read_exact(&mut reply)?;
        assert_eq!(reply, msg);
        held_streams.push(s);
    }

    // 7th concurrent flow must fail after the ~2s OWF H1 slot acquire timeout.
    let seventh_started = std::time::Instant::now();
    let seventh_res = socks5_echo_roundtrip(socks.port(), echo.tcp_addr(), b"seventh-flow");
    let seventh_elapsed = seventh_started.elapsed();
    assert!(
        seventh_res.is_err(),
        "7th concurrent OWF H1 flow must be rejected while 6 slots are held"
    );
    assert!(
        seventh_elapsed >= Duration::from_millis(1500) && seventh_elapsed < Duration::from_secs(6),
        "expected ~2s slot acquire timeout for 7th OWF H1 flow, got {seventh_elapsed:?}"
    );

    // Close one held stream so its H1 slot is released, then verify a new flow succeeds.
    drop(held_streams.pop());
    thread::sleep(Duration::from_millis(300));
    socks5_echo_roundtrip(socks.port(), echo.tcp_addr(), b"after-slot-released")?;

    let topo = get_topology(control, CONTROL_TOKEN)?;
    assert_ne!(
        topo.tcp_health_effective(GROUP, "up-owf"),
        Some(false),
        "OWF H1 uplink must stay healthy after semaphore rejection: {}",
        topo.raw()
    );

    drop(held_streams);
    client.stop()?;
    server.kill()?;
    Ok(())
}

fn http_get_local(addr: SocketAddr, path: &str, bearer: Option<&str>) -> Result<String, BoxError> {
    let mut stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let auth_header = match bearer {
        Some(tok) => format!("Authorization: Bearer {tok}\r\n"),
        None => String::new(),
    };
    let req =
        format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_header}Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (_, body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("malformed HTTP response from {addr}: {raw}"))?;
    Ok(body.to_string())
}

#[test]
fn owf_device_id_tracked_in_metrics_and_control_devices() -> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("owf_device_id_tracked_in_metrics_and_control_devices");
        return Ok(());
    }

    let dir = TestDir::new()?;
    let echo = EchoUpstream::start()?;
    let fallback = LocalHttpFallback::start()?;
    let tls = TlsFixture::generate_into(dir.path())?;

    let tcp_addr = reserve_addr()?;
    let h3_addr = SocketAddr::from(([127, 0, 0, 1], tcp_addr.port()));
    let metrics_addr = reserve_addr()?;
    let server_control_addr = reserve_addr()?;
    let server_control_token = "srv-device-test-token";

    let mut server_cfg =
        render_owf_server_config(tcp_addr, Some(h3_addr), &tls, fallback.addr, OWF_SECRET_A);
    server_cfg.push_str(&format!(
        r#"
[metrics]
listen = "{metrics_addr}"

[control]
listen = "{server_control_addr}"
token = "{server_control_token}"
"#
    ));
    let server_cfg_path = write_file(dir.path(), "server.toml", &server_cfg)?;
    let mut server =
        ServerProcess::start(&server_cfg_path, &dir.path().join("server.log"), tcp_addr)?;
    server.wait_ready(Duration::from_secs(15))?;

    let socks = reserve_addr()?;
    let control = reserve_addr()?;
    let owf_url = format!("https://127.0.0.1:{}{OWF_PATH}", tcp_addr.port());
    let device_id = "0123456789abcdef";
    let mut client_cfg = format!("device_id = \"{device_id}\"\n");
    client_cfg.push_str(&render_owf_client_config(
        socks,
        control,
        &dir.path().join("c.state.toml"),
        &owf_url,
        "xhttp_h3",
        OWF_SECRET_A,
    ));
    let client_cfg_path = write_file(dir.path(), "client.toml", &client_cfg)?;
    let ca = tls.ca_der.to_string_lossy().to_string();
    let mut client = ProxyProcess::start_with_env(
        &client_cfg_path,
        &dir.path().join("client.log"),
        &[("OUTLINE_WS_TEST_TLS_CA_DER", &ca)],
    )?;
    client
        .wait_ready(socks.port(), Duration::from_secs(15))
        .map_err(|e| format!("{e}\nclient log:\n{}", client.logs().unwrap_or_default()))?;

    let payload = b"owf-device-tracking-e2e-payload";
    socks5_echo_roundtrip(socks.port(), echo.tcp_addr(), payload)?;

    let prom = http_get_local(metrics_addr, "/metrics", None)?;
    let expected_up = format!(
        "outline_ss_device_payload_bytes_total{{user=\"owf-user\",device=\"{device_id}\",direction=\"up\"}} {}",
        payload.len()
    );
    let expected_down = format!(
        "outline_ss_device_payload_bytes_total{{user=\"owf-user\",device=\"{device_id}\",direction=\"down\"}} {}",
        payload.len()
    );
    assert!(prom.contains(&expected_up), "missing up device metric ({expected_up}):\n{prom}");
    assert!(
        prom.contains(&expected_down),
        "missing down device metric ({expected_down}):\n{prom}"
    );
    assert!(
        prom.contains("outline_ss_user_active_devices{user=\"owf-user\"} 1"),
        "missing active devices gauge:\n{prom}"
    );

    let devices_json =
        http_get_local(server_control_addr, "/control/devices", Some(server_control_token))?;
    let parsed: serde_json::Value = serde_json::from_str(&devices_json)?;
    assert_eq!(parsed["users"][0]["user"], "owf-user");
    assert_eq!(parsed["users"][0]["active_devices"], 1);
    assert_eq!(parsed["users"][0]["devices"][0]["device_id"], device_id);
    assert_eq!(parsed["users"][0]["devices"][0]["bytes_up"], payload.len() as u64);
    assert_eq!(parsed["users"][0]["devices"][0]["bytes_down"], payload.len() as u64);

    client.stop()?;
    server.kill()?;
    Ok(())
}
