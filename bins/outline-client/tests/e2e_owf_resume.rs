#![cfg(feature = "test-tls")]
//! End-to-end tests for OWF Phase 3 cross-transport session resumption
//! (`owf_h3 ↔ owf_h2 ↔ owf_h1`), `RESUME_TRUNCATED` ring overflow, UDP NAT port
//! preservation + parked burst delivery, and cluster `edge ↔ home` mesh
//! continuity with `home_affinity` and user isolation.
//!
//! Run with:
//! `RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test e2e_owf_resume -- --test-threads=1`

#[path = "support/failover_harness.rs"]
mod harness;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use harness::proxy_test_utils::{
    build_udp_packet, parse_udp_packet, socks5_connect, socks5_udp_associate,
};
use harness::tls_fixture::TlsFixture;
use harness::*;
use outline_transport::owf::{DialSource, OwfCookieCache, OwfDialOptions, connect_owf_tcp};
use outline_transport::{
    DnsCache, SessionId, TargetConnectRejected, find_typed, install_test_tls_root,
};
use outline_wire::TargetAddr;
use outline_wire::owf::{OwfAuthKey, OwfOpenStatus, OwfSecret};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener as TokioTcpListener, UdpSocket as TokioUdpSocket};
use tokio::runtime::{Builder as RuntimeBuilder, Runtime};
use tokio::sync::{Notify, watch};
use url::Url;

type BoxError = Box<dyn std::error::Error>;

const OWF_PATH: &str = "/api/v1/sync";
const SECRET_ALICE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const SECRET_BOB: &str = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBQ";
const CLUSTER_PSK_B64: &str = "ZTJlLW93Zi1jbHVzdGVyLW1lc2gtcHNrLTAwMDAwMQ==";

struct LocalHttpFallback {
    addr: SocketAddr,
    _rt: Runtime,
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
        rt.spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = sock.shutdown().await;
                });
            }
        });
        Ok(Self { addr, _rt: rt })
    }
}

/// Bind a single loopback port for both TCP and UDP simultaneously so a client
/// URL `https://127.0.0.1:<port>/...` reaches `ControlledTcpForwarder` on TCP
/// and `ControlledUdpForwarder` on UDP without TOCTOU races.
fn bind_paired_tcp_udp() -> std::io::Result<(TcpListener, std::net::UdpSocket, SocketAddr)> {
    for _ in 0..32 {
        let tcp = TcpListener::bind(("127.0.0.1", 0))?;
        let addr = tcp.local_addr()?;
        if let Ok(udp) = std::net::UdpSocket::bind(addr) {
            return Ok((tcp, udp, addr));
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AddrInUse,
        "failed to bind matching loopback TCP and UDP ports",
    ))
}

/// Controllable L4 UDP forwarder placed in front of an `outline-server` H3 port.
/// `cut()` tears down the front and upstream sockets so all H3 datagrams stop
/// immediately.
struct ControlledUdpForwarder {
    _front_addr: SocketAddr,
    cut_tx: watch::Sender<bool>,
    _rt: Runtime,
}

impl ControlledUdpForwarder {
    fn start_from_bound(
        std_sock: std::net::UdpSocket,
        target: SocketAddr,
    ) -> std::io::Result<Self> {
        std_sock.set_nonblocking(true)?;
        let rt = RuntimeBuilder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let (front, front_addr) = rt.block_on(async {
            let s = TokioUdpSocket::from_std(std_sock)?;
            let a = s.local_addr()?;
            std::io::Result::Ok((Arc::new(s), a))
        })?;
        let (cut_tx, mut cut_rx) = watch::channel(false);
        let cut_tx_loop = cut_tx.clone();

        rt.spawn(async move {
            let mut peers: HashMap<SocketAddr, Arc<TokioUdpSocket>> = HashMap::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                tokio::select! {
                    biased;
                    _ = cut_rx.changed() => {
                        if *cut_rx.borrow() {
                            peers.clear();
                            drop(front);
                            break;
                        }
                    }
                    res = front.recv_from(&mut buf) => {
                        let Ok((n, client_addr)) = res else {
                            break;
                        };
                        let upstream = if let Some(u) = peers.get(&client_addr) {
                            Arc::clone(u)
                        } else {
                            let Ok(u) = TokioUdpSocket::bind(("127.0.0.1", 0)).await else {
                                continue;
                            };
                            if u.connect(target).await.is_err() {
                                continue;
                            }
                            let u = Arc::new(u);
                            peers.insert(client_addr, Arc::clone(&u));
                            let front_reply = Arc::clone(&front);
                            let u_recv = Arc::clone(&u);
                            let mut u_cut = cut_tx_loop.subscribe();
                            tokio::spawn(async move {
                                let mut rbuf = vec![0u8; 64 * 1024];
                                loop {
                                    tokio::select! {
                                        biased;
                                        _ = u_cut.changed() => {
                                            if *u_cut.borrow() {
                                                break;
                                            }
                                        }
                                        r = u_recv.recv(&mut rbuf) => match r {
                                            Ok(m) => {
                                                let _ = front_reply.send_to(&rbuf[..m], client_addr).await;
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                }
                            });
                            u
                        };
                        let _ = upstream.send(&buf[..n]).await;
                    }
                }
            }
        });

        Ok(Self { _front_addr: front_addr, cut_tx, _rt: rt })
    }

    fn cut(&self) {
        let _ = self.cut_tx.send(true);
    }
}

#[derive(Default)]
struct TcpForwardControl {
    block_h2: bool,
    blackhole_downlink: bool,
    blackholed_bytes: usize,
    paused: bool,
    reject_new: bool,
    stopped: bool,
}

/// Controllable L4 TCP forwarder placed in front of an `outline-server` TCP/TLS
/// port. Supports dropping all active splices, blocking new TLS connections
/// offering ALPN `h2` (forcing `owf_h2 -> owf_h1` fallback without triggering
/// `L4ConnectError`), pausing new accepts, or rejecting all new dials.
struct ControlledTcpForwarder {
    front_addr: SocketAddr,
    ctrl: Arc<std::sync::Mutex<TcpForwardControl>>,
    pause_notify: Arc<Notify>,
    drop_tx: watch::Sender<u64>,
    _rt: Runtime,
}

impl ControlledTcpForwarder {
    fn start(target: SocketAddr) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        Self::start_from_bound(listener, target)
    }

    fn start_from_bound(std_listener: TcpListener, target: SocketAddr) -> std::io::Result<Self> {
        std_listener.set_nonblocking(true)?;
        let rt = RuntimeBuilder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let (listener, front_addr) = rt.block_on(async {
            let l = TokioTcpListener::from_std(std_listener)?;
            let a = l.local_addr()?;
            std::io::Result::Ok((l, a))
        })?;

        let ctrl = Arc::new(std::sync::Mutex::new(TcpForwardControl::default()));
        let pause_notify = Arc::new(Notify::new());
        let (drop_tx, _) = watch::channel(0u64);

        let ctrl_loop = Arc::clone(&ctrl);
        let pause_loop = Arc::clone(&pause_notify);
        let drop_tx_loop = drop_tx.clone();

        rt.spawn(async move {
            loop {
                let mut stop_rx = drop_tx_loop.subscribe();
                let mut stop_gen = *stop_rx.borrow();
                let accepted = tokio::select! {
                    biased;
                    res = listener.accept() => res,
                    _ = stop_rx.changed() => {
                        let _ = &mut stop_gen;
                        if ctrl_loop.lock().expect("ctrl").stopped {
                            break;
                        }
                        continue;
                    }
                };
                let Ok((mut client, _)) = accepted else {
                    break;
                };
                let (stopped, reject_new, block_h2, paused) = {
                    let g = ctrl_loop.lock().expect("ctrl");
                    (g.stopped, g.reject_new, g.block_h2, g.paused)
                };
                if stopped {
                    drop(client);
                    break;
                }
                if reject_new {
                    drop(client);
                    continue;
                }

                let ctrl_conn = Arc::clone(&ctrl_loop);
                let pause_conn = Arc::clone(&pause_loop);
                let mut drop_rx = drop_tx_loop.subscribe();
                let started_gen = *drop_rx.borrow();

                tokio::spawn(async move {
                    if paused {
                        loop {
                            let notified = pause_conn.notified();
                            let (still_paused, stopped, reject) = {
                                let g = ctrl_conn.lock().expect("ctrl");
                                (g.paused, g.stopped, g.reject_new)
                            };
                            if stopped || reject {
                                return;
                            }
                            if !still_paused {
                                break;
                            }
                            tokio::select! {
                                _ = notified => {},
                                _ = drop_rx.changed() => {
                                    if *drop_rx.borrow() != started_gen {
                                        return;
                                    }
                                }
                            }
                        }
                    }

                    let mut prefix = Vec::new();
                    if block_h2 {
                        let mut hello = [0u8; 2048];
                        if let Ok(Ok(n)) = tokio::time::timeout(
                            Duration::from_millis(250),
                            client.read(&mut hello),
                        )
                        .await
                        {
                            if n == 0 || hello[..n].windows(3).any(|w| w == b"\x02h2") {
                                // Drop after TCP accept + ClientHello so the client sees a TLS EOF
                                // rather than L4ConnectError and cascades from owf_h2 to owf_h1.
                                drop(client);
                                return;
                            }
                            prefix.extend_from_slice(&hello[..n]);
                        }
                    }

                    let Ok(mut server) = tokio::net::TcpStream::connect(target).await else {
                        return;
                    };
                    if !prefix.is_empty() && server.write_all(&prefix).await.is_err() {
                        return;
                    }

                    let (mut c_read, mut c_write) = client.into_split();
                    let (mut s_read, mut s_write) = server.into_split();
                    let ctrl_down = Arc::clone(&ctrl_conn);
                    let up_fut = async move {
                        let _ = tokio::io::copy(&mut c_read, &mut s_write).await;
                    };
                    let down_fut = async move {
                        let mut buf = [0u8; 16_384];
                        while let Ok(n) = s_read.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            let drop_down = {
                                let mut g = ctrl_down.lock().expect("ctrl");
                                if g.blackhole_downlink {
                                    g.blackholed_bytes += n;
                                    true
                                } else {
                                    false
                                }
                            };
                            if !drop_down && c_write.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    };
                    tokio::select! {
                        _ = async { tokio::join!(up_fut, down_fut) } => {}
                        _ = wait_gen_change(&mut drop_rx, started_gen) => {}
                    }
                });
            }
        });

        Ok(Self {
            front_addr,
            ctrl,
            pause_notify,
            drop_tx,
            _rt: rt,
        })
    }

    fn drop_active(&self) {
        self.drop_tx.send_modify(|g| *g += 1);
    }

    fn set_blackhole_downlink(&self, on: bool) {
        self.ctrl.lock().expect("ctrl").blackhole_downlink = on;
    }

    fn blackholed_bytes(&self) -> usize {
        self.ctrl.lock().expect("ctrl").blackholed_bytes
    }

    fn set_block_h2(&self, on: bool) {
        self.ctrl.lock().expect("ctrl").block_h2 = on;
    }

    fn set_paused(&self, on: bool) {
        self.ctrl.lock().expect("ctrl").paused = on;
        if !on {
            self.pause_notify.notify_waiters();
        }
    }

    fn cut(&self) {
        {
            let mut g = self.ctrl.lock().expect("ctrl");
            g.stopped = true;
            g.reject_new = true;
        }
        self.pause_notify.notify_waiters();
        self.drop_tx.send_modify(|g| *g += 1);
        let _ = TcpStream::connect_timeout(&self.front_addr, Duration::from_millis(50));
    }
}

async fn wait_gen_change(rx: &mut watch::Receiver<u64>, started: u64) {
    while *rx.borrow_and_update() == started {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_owf_server_config(
    tcp_addr: SocketAddr,
    h3_addr: Option<SocketAddr>,
    metrics_addr: SocketAddr,
    tls: &TlsFixture,
    fallback_addr: SocketAddr,
    downlink_buffer_bytes: usize,
    users: &[(&str, &str)],
    cluster: Option<(u8, SocketAddr, &[(u8, SocketAddr)])>,
) -> String {
    let mut s = format!(
        r#"[server]
listen = "{tcp_addr}"
cert_path = "{cert}"
key_path = "{key}"

[metrics]
listen = "{metrics_addr}"

[session_resumption]
enabled = true
downlink_buffer_bytes = {downlink_buffer_bytes}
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
"#
    ));
    for (id, secret) in users {
        s.push_str(&format!(
            r#"
[[users]]
id = "{id}"
owf_secret = "{secret}"
"#
        ));
    }
    if let Some((shard_id, mesh_listen, peers)) = cluster {
        s.push_str(&format!(
            r#"
[cluster]
enabled = true
shard_id = {shard_id}
cluster_psk = "{CLUSTER_PSK_B64}"
mesh_listen = "{mesh_listen}"
peers = [
"#
        ));
        for (peer_shard, peer_addr) in peers {
            s.push_str(&format!("  {{ shard = {peer_shard}, addr = \"{peer_addr}\" }},\n"));
        }
        s.push_str("]\n");
    }
    s
}

struct OwfUplinkCfg<'a> {
    name: &'a str,
    url: &'a str,
    mode: &'a str,
    secret: &'a str,
    weight: f64,
}

#[allow(clippy::too_many_arguments)]
fn render_owf_client_config(
    socks: SocketAddr,
    control: SocketAddr,
    client_metrics: Option<SocketAddr>,
    state_path: &std::path::Path,
    quic_fast_idle: bool,
    probe_fast: bool,
    shared_resume: bool,
    uplinks: &[OwfUplinkCfg<'_>],
) -> String {
    let mut s = format!(
        r#"state_path = "{state}"

[socks5]
listen = "{socks}"

[control]
listen = "{control}"
token = "{CONTROL_TOKEN}"
"#,
        state = state_path.to_string_lossy(),
    );
    if let Some(m) = client_metrics {
        s.push_str(&format!(
            r#"
[metrics]
listen = "{m}"
"#
        ));
    }
    if quic_fast_idle {
        s.push_str(
            r#"
[quic]
keepalive_secs = 1
idle_timeout_secs = 2
"#,
        );
    }
    if probe_fast {
        s.push_str(
            r#"
[outline.probe]
interval_secs = 1
timeout_secs = 2
min_failures = 1

[outline.probe.ws]
enabled = true
"#,
        );
    } else {
        s.push_str(
            r#"
[outline.probe]
interval_secs = 3600

[outline.probe.ws]
enabled = false
"#,
        );
    }
    s.push_str(&format!(
        r#"
[[uplink_group]]
name = "{GROUP}"
mode = "active_passive"
routing_scope = "global"
shared_resume = {shared_resume}
health_weighted_selection = false
mode_downgrade_secs = 30
auto_failback = false
tcp_mid_session_retry_buffer_bytes = 1048576
tcp_mid_session_retry_budget = 4
tcp_symmetric_replay_enabled = true
tcp_symmetric_replay_max_bytes = 1048576
"#
    ));
    for up in uplinks {
        s.push_str(&format!(
            r#"
[[outline.uplinks]]
name = "{name}"
group = "{GROUP}"
transport = "owf"
owf_url = "{url}"
owf_mode = "{mode}"
owf_secret = "{secret}"
weight = {weight}
"#,
            name = up.name,
            url = up.url,
            mode = up.mode,
            secret = up.secret,
            weight = up.weight,
        ));
    }
    s
}

fn pattern_bytes(offset: usize, len: usize, seed: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (((offset + i).wrapping_mul(seed).wrapping_add(17)) % 251) as u8)
        .collect()
}

/// 1. Byte-exact cross-transport TCP resume across `owf_h3 → owf_h2 → owf_h1`
///    (256 KiB + 256 KiB + 256 KiB = 768 KiB in both directions, single
///    target `accept()`, `orphan_resume_hit_total{kind="owf_tcp"} >= 2`, and
///    `0` parked sessions after final mutual `FIN`).
#[test]
fn e2e_owf_tcp_cross_transport_resume_h3_to_h2_to_h1_byte_exact() -> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("e2e_owf_tcp_cross_transport_resume_h3_to_h2_to_h1_byte_exact");
        return Ok(());
    }

    const CHUNK: usize = 256 * 1024;
    const TOTAL: usize = CHUNK * 3;
    let expected_c2s = pattern_bytes(0, TOTAL, 7);
    let expected_s2c = pattern_bytes(0, TOTAL, 13);

    let dir = TestDir::new()?;
    let fallback = LocalHttpFallback::start()?;
    let tls = TlsFixture::generate_into(dir.path())?;

    let server_tcp = reserve_addr()?;
    let server_h3 = reserve_udp_addr()?;
    let server_metrics = reserve_addr()?;
    let server_cfg = render_owf_server_config(
        server_tcp,
        Some(server_h3),
        server_metrics,
        &tls,
        fallback.addr,
        1_048_576,
        &[("alice", SECRET_ALICE)],
        None,
    );
    let server_cfg_path = write_file(dir.path(), "server.toml", &server_cfg)?;
    let mut server =
        ServerProcess::start(&server_cfg_path, &dir.path().join("server.log"), server_tcp)?;
    server.wait_ready(Duration::from_secs(15))?;

    let (front_tcp_listener, front_udp_sock, front_addr) = bind_paired_tcp_udp()?;
    let tcp_fwd = ControlledTcpForwarder::start_from_bound(front_tcp_listener, server_tcp)?;
    let udp_fwd = ControlledUdpForwarder::start_from_bound(front_udp_sock, server_h3)?;

    let socks = reserve_addr()?;
    let control = reserve_addr()?;
    let owf_url = format!("https://127.0.0.1:{}{OWF_PATH}", front_addr.port());
    let client_cfg = render_owf_client_config(
        socks,
        control,
        None,
        &dir.path().join("c.state.toml"),
        true,
        false,
        false,
        &[OwfUplinkCfg {
            name: "up-owf",
            url: &owf_url,
            mode: "xhttp_h3",
            secret: SECRET_ALICE,
            weight: 1.0,
        }],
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

    // Target TCP server: accepts a single connection, writes `expected_s2c` in
    // three 256 KiB phases gated by test signals so cuts happen mid-stream, and
    // reads all client bytes until EOF.
    let target_listener = TcpListener::bind(("127.0.0.1", 0))?;
    let target_addr = target_listener.local_addr()?;
    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_count_srv = Arc::clone(&accept_count);
    let received_c2s = Arc::new(std::sync::Mutex::new(Vec::<u8>::with_capacity(TOTAL)));
    let received_c2s_srv = Arc::clone(&received_c2s);
    let received_c2s_wait = Arc::clone(&received_c2s);

    let (phase2_go_tx, phase2_go_rx) = std::sync::mpsc::channel::<()>();
    let (phase3_go_tx, phase3_go_rx) = std::sync::mpsc::channel::<()>();
    let (phase2_mid_tx, phase2_mid_rx) = std::sync::mpsc::channel::<()>();
    let (phase3_mid_tx, phase3_mid_rx) = std::sync::mpsc::channel::<()>();

    let s2c_for_srv = expected_s2c.clone();
    let target_handle = thread::spawn(move || -> Result<(), String> {
        let (srv_stream, _) = target_listener.accept().map_err(|e| format!("accept: {e}"))?;
        accept_count_srv.fetch_add(1, Ordering::SeqCst);
        srv_stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .map_err(|e| format!("set_read_timeout: {e}"))?;
        srv_stream
            .set_write_timeout(Some(Duration::from_secs(30)))
            .map_err(|e| format!("set_write_timeout: {e}"))?;

        let mut reader = srv_stream.try_clone().map_err(|e| format!("clone: {e}"))?;
        let mut writer = srv_stream;

        let read_thread = thread::spawn(move || -> Result<(), String> {
            let mut buf = [0u8; 16 * 1024];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => received_c2s_srv.lock().expect("c2s").extend_from_slice(&buf[..n]),
                    Err(e) => return Err(format!("target read: {e}")),
                }
            }
            Ok(())
        });

        // Phase 1: send first 256 KiB once client sends phase-1 data.
        while received_c2s_wait.lock().expect("c2s").len() < CHUNK {
            thread::sleep(Duration::from_millis(10));
        }
        writer
            .write_all(&s2c_for_srv[..CHUNK])
            .map_err(|e| format!("write p1: {e}"))?;

        // Phase 2: wait for trigger, send 256 KiB in paced 16 KiB slices and notify mid-transfer.
        phase2_go_rx.recv().map_err(|e| format!("p2 rx: {e}"))?;
        for (idx, slice) in s2c_for_srv[CHUNK..CHUNK * 2].chunks(16 * 1024).enumerate() {
            writer.write_all(slice).map_err(|e| format!("write p2: {e}"))?;
            if idx == 3 {
                let _ = phase2_mid_tx.send(());
            }
            thread::sleep(Duration::from_millis(15));
        }

        // Phase 3: wait for trigger, send final 256 KiB in paced 16 KiB slices and notify mid-transfer.
        phase3_go_rx.recv().map_err(|e| format!("p3 rx: {e}"))?;
        for (idx, slice) in s2c_for_srv[CHUNK * 2..TOTAL].chunks(16 * 1024).enumerate() {
            writer.write_all(slice).map_err(|e| format!("write p3: {e}"))?;
            if idx == 3 {
                let _ = phase3_mid_tx.send(());
            }
            thread::sleep(Duration::from_millis(15));
        }
        writer
            .shutdown(Shutdown::Write)
            .map_err(|e| format!("shutdown write: {e}"))?;

        read_thread.join().map_err(|_| "target read panicked".to_string())??;
        Ok(())
    });

    let mut stream = socks5_connect(socks.port(), "127.0.0.1", target_addr.port())?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;

    let mut got_s2c = Vec::with_capacity(TOTAL);

    // ── Phase 1 on owf_h3 (256 KiB each way) ──
    stream.write_all(&expected_c2s[..CHUNK])?;
    while got_s2c.len() < CHUNK {
        let mut buf = vec![0u8; CHUNK - got_s2c.len()];
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Err("unexpected EOF in phase 1".into());
        }
        got_s2c.extend_from_slice(&buf[..n]);
    }
    assert_eq!(&got_s2c[..CHUNK], &expected_s2c[..CHUNK], "phase 1 s2c mismatch");
    let m1 = metrics_scrape(server_metrics)?;
    assert!(
        m1.sum(
            "outline_ss_tcp_payload_bytes_total",
            &[("app_protocol", "owf"), ("protocol", "xhttp_h3")],
        ) > 0.0,
        "phase 1 must ride owf_h3; metrics:\n{}",
        m1.raw()
    );

    // ── Phase 2: cut H3 UDP forwarder mid-transfer -> automatic migration to owf_h2 ──
    phase2_go_tx.send(())?;
    let mut reader_p2 = stream.try_clone()?;
    let p2_read = thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut part = Vec::with_capacity(CHUNK);
        let mut buf = [0u8; 16 * 1024];
        while part.len() < CHUNK {
            let n = reader_p2.read(&mut buf)?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF in phase 2",
                ));
            }
            part.extend_from_slice(&buf[..n]);
        }
        Ok(part)
    });

    // Write first half of phase 2, cut H3 UDP mid-transfer, then write the rest.
    stream.write_all(&expected_c2s[CHUNK..CHUNK + CHUNK / 2])?;
    phase2_mid_rx.recv_timeout(Duration::from_secs(10))?;
    udp_fwd.cut();
    stream.write_all(&expected_c2s[CHUNK + CHUNK / 2..CHUNK * 2])?;

    let part2 = p2_read.join().expect("p2 read panicked").map_err(|e| {
        format!(
            "phase 2 s2c failed: {e}\nclient log:\n{}\nserver log:\n{}",
            client.logs().unwrap_or_default(),
            server.logs().unwrap_or_default()
        )
    })?;
    got_s2c.extend_from_slice(&part2);
    assert_eq!(&got_s2c[..CHUNK * 2], &expected_s2c[..CHUNK * 2], "phase 2 s2c mismatch");

    let h2_seen = poll_until(
        || {
            metrics_scrape(server_metrics)
                .map(|m| {
                    m.sum("outline_ss_orphan_resume_hit_total", &[("kind", "owf_tcp")]) >= 1.0
                        && m.sum(
                            "outline_ss_tcp_payload_bytes_total",
                            &[("app_protocol", "owf"), ("protocol", "xhttp_h2")],
                        ) > 0.0
                })
                .unwrap_or(false)
        },
        Duration::from_secs(10),
    );
    assert!(
        h2_seen,
        "client did not resume onto owf_h2 after H3 UDP cut\nserver metrics:\n{}\nclient log:\n{}\nserver log:\n{}",
        metrics_scrape(server_metrics)?.raw(),
        client.logs().unwrap_or_default(),
        server.logs().unwrap_or_default()
    );

    // ── Phase 3: cut H2 + block ALPN h2 mid-transfer -> automatic migration to owf_h1 ──
    phase3_go_tx.send(())?;
    let mut reader_p3 = stream.try_clone()?;
    let p3_read = thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut tail = Vec::new();
        reader_p3.read_to_end(&mut tail)?;
        Ok(tail)
    });

    stream.write_all(&expected_c2s[CHUNK * 2..CHUNK * 2 + CHUNK / 2])?;
    phase3_mid_rx.recv_timeout(Duration::from_secs(10))?;
    tcp_fwd.set_block_h2(true);
    tcp_fwd.drop_active();
    stream.write_all(&expected_c2s[CHUNK * 2 + CHUNK / 2..TOTAL])?;
    stream.shutdown(Shutdown::Write)?;

    let part3 = p3_read.join().expect("p3 read panicked").map_err(|e| {
        format!(
            "phase 3 s2c failed: {e}\nclient log:\n{}\nserver log:\n{}",
            client.logs().unwrap_or_default(),
            server.logs().unwrap_or_default()
        )
    })?;
    got_s2c.extend_from_slice(&part3);

    target_handle.join().expect("target thread panicked").map_err(|e| {
        format!(
            "target failed: {e}\nreceived_c2s={}\nmetrics:\n{}\nclient log:\n{}\nserver log:\n{}",
            received_c2s.lock().expect("c2s").len(),
            metrics_scrape(server_metrics)
                .map(|m| m.raw().to_string())
                .unwrap_or_default(),
            client.logs().unwrap_or_default(),
            server.logs().unwrap_or_default()
        )
    })?;

    assert_eq!(accept_count.load(Ordering::SeqCst), 1, "target must see exactly 1 accept()");
    assert_eq!(got_s2c.len(), TOTAL, "expected 768 KiB s2c, got {}", got_s2c.len());
    assert_eq!(got_s2c, expected_s2c, "768 KiB s2c byte-exact check failed");

    let got_c2s = received_c2s.lock().expect("c2s").clone();
    assert_eq!(got_c2s.len(), TOTAL, "expected 768 KiB c2s, got {}", got_c2s.len());
    assert_eq!(got_c2s, expected_c2s, "768 KiB c2s byte-exact check failed");

    let final_m = metrics_scrape(server_metrics)?;
    assert!(
        final_m.sum("outline_ss_orphan_resume_hit_total", &[("kind", "owf_tcp")]) >= 2.0,
        "expected >= 2 owf_tcp resume hits; metrics:\n{}",
        final_m.raw()
    );
    assert!(
        final_m.sum(
            "outline_ss_tcp_payload_bytes_total",
            &[("app_protocol", "owf"), ("protocol", "xhttp_h1")],
        ) > 0.0,
        "phase 3 must ride owf_h1; metrics:\n{}",
        final_m.raw()
    );
    let zero_parked = poll_until(
        || {
            metrics_scrape(server_metrics)
                .map(|m| m.sum("outline_ss_orphan_current", &[("kind", "owf_tcp")]) == 0.0)
                .unwrap_or(false)
        },
        Duration::from_secs(5),
    );
    assert!(
        zero_parked,
        "expected 0 parked owf_tcp sessions after final mutual FIN; metrics:\n{}",
        metrics_scrape(server_metrics)?.raw()
    );

    client.stop()?;
    server.kill()?;
    Ok(())
}

/// 2. Server with `downlink_buffer_bytes = 65536`: target emits 256 KiB while
///    the carrier is down; on reconnect, server emits `ResumeTruncated`, increments
///    `outline_ss_orphan_downlink_replay_truncated_total`, closes the upstream
///    socket, and the client closes SOCKS5 without splicing a gapped stream.
#[test]
fn e2e_owf_tcp_resume_truncated_closes_cleanly_on_ring_overflow() -> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("e2e_owf_tcp_resume_truncated_closes_cleanly_on_ring_overflow");
        return Ok(());
    }

    let dir = TestDir::new()?;
    let fallback = LocalHttpFallback::start()?;
    let tls = TlsFixture::generate_into(dir.path())?;

    let server_tcp = reserve_addr()?;
    let server_h3 = reserve_udp_addr()?;
    let server_metrics = reserve_addr()?;
    let server_cfg = render_owf_server_config(
        server_tcp,
        Some(server_h3),
        server_metrics,
        &tls,
        fallback.addr,
        65_536,
        &[("alice", SECRET_ALICE)],
        None,
    );
    let server_cfg_path = write_file(dir.path(), "server.toml", &server_cfg)?;
    let mut server =
        ServerProcess::start(&server_cfg_path, &dir.path().join("server.log"), server_tcp)?;
    server.wait_ready(Duration::from_secs(15))?;

    let tcp_fwd = ControlledTcpForwarder::start(server_tcp)?;

    let socks = reserve_addr()?;
    let control = reserve_addr()?;
    let owf_url = format!("https://127.0.0.1:{}{OWF_PATH}", tcp_fwd.front_addr.port());
    let client_cfg = render_owf_client_config(
        socks,
        control,
        None,
        &dir.path().join("c.state.toml"),
        false,
        false,
        false,
        &[OwfUplinkCfg {
            name: "up-owf",
            url: &owf_url,
            mode: "xhttp_h2",
            secret: SECRET_ALICE,
            weight: 1.0,
        }],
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

    let target_listener = TcpListener::bind(("127.0.0.1", 0))?;
    let target_addr = target_listener.local_addr()?;
    let (burst_go_tx, burst_go_rx) = std::sync::mpsc::channel::<()>();
    let (burst_sent_tx, burst_sent_rx) = std::sync::mpsc::channel::<()>();
    let target_closed = Arc::new(AtomicBool::new(false));
    let target_closed_srv = Arc::clone(&target_closed);

    let target_handle = thread::spawn(move || -> Result<(), String> {
        let (mut srv, _) = target_listener.accept().map_err(|e| format!("accept: {e}"))?;
        srv.set_read_timeout(Some(Duration::from_secs(15)))
            .map_err(|e| e.to_string())?;
        srv.set_write_timeout(Some(Duration::from_secs(15)))
            .map_err(|e| e.to_string())?;

        let mut hello = [0u8; 11];
        srv.read_exact(&mut hello).map_err(|e| format!("read hello: {e}"))?;
        assert_eq!(&hello, b"hello-trunc");
        srv.write_all(b"ack-trunc").map_err(|e| format!("write ack: {e}"))?;

        burst_go_rx.recv().map_err(|e| format!("burst_go_rx: {e}"))?;
        let burst = vec![0x5Au8; 256 * 1024];
        srv.write_all(&burst).map_err(|e| format!("write burst: {e}"))?;
        let _ = burst_sent_tx.send(());

        // Server must close this upstream socket once ResumeTruncated fires.
        let mut sink = [0u8; 64];
        loop {
            match srv.read(&mut sink) {
                Ok(0) | Err(_) => {
                    target_closed_srv.store(true, Ordering::Release);
                    break;
                },
                Ok(_) => {},
            }
        }
        Ok(())
    });

    let mut stream = socks5_connect(socks.port(), "127.0.0.1", target_addr.port())?;
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;
    stream.write_all(b"hello-trunc")?;
    let mut ack = [0u8; 9];
    stream.read_exact(&mut ack)?;
    assert_eq!(&ack, b"ack-trunc");

    // Blackhole server->client TLS records while the old H2 connection stays open from the
    // server's perspective, so `outline-server` reads > 64 KiB from the target into its
    // 64 KiB `DownlinkRing` (evicting `down_acked == 9`) before the carrier drops.
    tcp_fwd.set_blackhole_downlink(true);
    burst_go_tx.send(())?;
    burst_sent_rx.recv_timeout(Duration::from_secs(10))?;
    let swallowed_enough =
        poll_until(|| tcp_fwd.blackholed_bytes() >= 96 * 1024, Duration::from_secs(5));
    assert!(
        swallowed_enough,
        "expected blackholed downlink >= 96 KiB, got {} B",
        tcp_fwd.blackholed_bytes()
    );

    tcp_fwd.set_blackhole_downlink(false);
    tcp_fwd.drop_active();

    let mut after = Vec::new();
    let read_res = stream.read_to_end(&mut after);
    assert!(
        after.is_empty(),
        "client must not splice any gapped burst bytes after ResumeTruncated, got {} bytes (res={read_res:?})",
        after.len()
    );

    let truncated_recorded = poll_until(
        || {
            metrics_scrape(server_metrics)
                .map(|m| {
                    m.sum("outline_ss_orphan_downlink_replay_truncated_total", &[]) > 0.0
                        && m.sum("outline_ss_orphan_current", &[("kind", "owf_tcp")]) == 0.0
                })
                .unwrap_or(false)
        },
        Duration::from_secs(5),
    );
    assert!(
        truncated_recorded,
        "expected orphan_downlink_replay_truncated_total > 0 and 0 parked sessions; metrics:\n{}",
        metrics_scrape(server_metrics)?.raw()
    );

    target_handle.join().expect("target thread panicked")?;
    assert!(
        target_closed.load(Ordering::Acquire),
        "server did not close target upstream socket on ResumeTruncated"
    );

    client.stop()?;
    server.kill()?;
    Ok(())
}

/// 3. UDP cross-transport resume (`owf_h3 -> owf_h2`): preserves the server's
///    outbound `server_nat_port` across migration and delivers 16 UDP packets
///    sent to `server_nat_port` during the parked migration window.
#[test]
fn e2e_owf_udp_cross_transport_resume_preserves_nat_port_and_delivers_parked_burst()
-> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice(
            "e2e_owf_udp_cross_transport_resume_preserves_nat_port_and_delivers_parked_burst",
        );
        return Ok(());
    }

    let dir = TestDir::new()?;
    let fallback = LocalHttpFallback::start()?;
    let tls = TlsFixture::generate_into(dir.path())?;

    let (srv_tcp_probe, srv_udp_probe, srv_addr) = bind_paired_tcp_udp()?;
    drop(srv_tcp_probe);
    drop(srv_udp_probe);
    let server_metrics = reserve_addr()?;
    let server_cfg = render_owf_server_config(
        srv_addr,
        Some(srv_addr),
        server_metrics,
        &tls,
        fallback.addr,
        65_536,
        &[("alice", SECRET_ALICE)],
        None,
    );
    let server_cfg_path = write_file(dir.path(), "server.toml", &server_cfg)?;
    let mut server =
        ServerProcess::start(&server_cfg_path, &dir.path().join("server.log"), srv_addr)?;
    server.wait_ready(Duration::from_secs(15))?;

    let h2_fwd = ControlledTcpForwarder::start(srv_addr)?;

    let socks = reserve_addr()?;
    let control = reserve_addr()?;
    let url_h3 = format!("https://127.0.0.1:{}{OWF_PATH}", srv_addr.port());
    let url_h2 = format!("https://127.0.0.1:{}{OWF_PATH}", h2_fwd.front_addr.port());
    let client_cfg = render_owf_client_config(
        socks,
        control,
        None,
        &dir.path().join("c.state.toml"),
        false,
        false,
        true,
        &[
            OwfUplinkCfg {
                name: "up-h3",
                url: &url_h3,
                mode: "xhttp_h3",
                secret: SECRET_ALICE,
                weight: 1.0,
            },
            OwfUplinkCfg {
                name: "up-h2",
                url: &url_h2,
                mode: "xhttp_h2",
                secret: SECRET_ALICE,
                weight: 0.5,
            },
        ],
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

    post_activate(control, CONTROL_TOKEN, GROUP, "up-h3", false)?;
    let topo0 = poll_topology(
        control,
        CONTROL_TOKEN,
        |t| t.global_active_uplink(GROUP).as_deref() == Some("up-h3"),
        Duration::from_secs(10),
    )?;
    assert_eq!(topo0.global_active_uplink(GROUP).as_deref(), Some("up-h3"));

    // Local UDP server: remembers the first peer (server_nat_port), bounces
    // initial packet, sends 16 parked-window packets on signal, then verifies the
    // post-migration packet arrives from the exact same server_nat_port.
    let udp_srv = std::net::UdpSocket::bind(("127.0.0.1", 0))?;
    let udp_srv_addr = udp_srv.local_addr()?;
    udp_srv.set_read_timeout(Some(Duration::from_secs(15)))?;
    let (peer1_tx, peer1_rx) = std::sync::mpsc::channel::<SocketAddr>();
    let (burst_go_tx, burst_go_rx) = std::sync::mpsc::channel::<()>();
    let (burst_done_tx, burst_done_rx) = std::sync::mpsc::channel::<()>();

    let udp_srv_handle = thread::spawn(move || -> Result<(), String> {
        let mut buf = [0u8; 4096];
        let (n1, peer1) = udp_srv.recv_from(&mut buf).map_err(|e| format!("recv1: {e}"))?;
        assert_eq!(&buf[..n1], b"udp-ping-1");
        let _ = peer1_tx.send(peer1);
        udp_srv
            .send_to(b"udp-pong-1", peer1)
            .map_err(|e| format!("send1: {e}"))?;

        burst_go_rx.recv().map_err(|e| format!("burst_go: {e}"))?;
        for i in 0..16u8 {
            let msg = format!("parked-{i:02}");
            udp_srv
                .send_to(msg.as_bytes(), peer1)
                .map_err(|e| format!("send burst {i}: {e}"))?;
        }
        let _ = burst_done_tx.send(());

        let (n2, peer2) = udp_srv.recv_from(&mut buf).map_err(|e| format!("recv2: {e}"))?;
        assert_eq!(&buf[..n2], b"udp-ping-2");
        assert_eq!(
            peer2.port(),
            peer1.port(),
            "server_nat_port changed across owf_h3 -> owf_h2 migration: {} vs {}",
            peer1.port(),
            peer2.port()
        );
        udp_srv
            .send_to(b"udp-pong-2", peer2)
            .map_err(|e| format!("send2: {e}"))?;
        Ok(())
    });

    let (_ctrl, relay_addr) = socks5_udp_associate(socks.port())?;
    let cli_udp = std::net::UdpSocket::bind(("127.0.0.1", 0))?;
    cli_udp.set_read_timeout(Some(Duration::from_secs(15)))?;
    cli_udp.set_write_timeout(Some(Duration::from_secs(15)))?;
    let mut rbuf = vec![0u8; 65_535];

    let pkt1 =
        build_udp_packet(&udp_srv_addr.ip().to_string(), udp_srv_addr.port(), b"udp-ping-1")?;
    cli_udp.send_to(&pkt1, relay_addr)?;
    let (n1, _) = cli_udp.recv_from(&mut rbuf)?;
    assert_eq!(parse_udp_packet(&rbuf[..n1])?.payload, b"udp-pong-1");
    let _nat_peer = peer1_rx.recv_timeout(Duration::from_secs(5))?;

    let m_h3 = metrics_scrape(server_metrics)?;
    assert!(
        m_h3.sum(
            "outline_ss_udp_payload_bytes_total",
            &[("app_protocol", "owf"), ("protocol", "xhttp_h3")],
        ) > 0.0,
        "initial UDP exchange must ride owf_h3; metrics:\n{}",
        m_h3.raw()
    );

    // Pause up-h2's TCP forwarder before soft-switching so the server parks the
    // UDP session and holds it long enough to buffer all 16 burst packets.
    h2_fwd.set_paused(true);
    let act = post_activate(control, CONTROL_TOKEN, GROUP, "up-h2", true)?;
    assert_eq!(
        act.get("soft").and_then(|v| v.as_bool()),
        Some(true),
        "expected soft switch: {act}"
    );

    let udp_parked = poll_until(
        || {
            metrics_scrape(server_metrics)
                .map(|m| m.sum("outline_ss_orphan_current", &[("kind", "owf_udp")]) >= 1.0)
                .unwrap_or(false)
        },
        Duration::from_secs(5),
    );
    assert!(udp_parked, "server did not park owf_udp session during soft switch");

    burst_go_tx.send(())?;
    burst_done_rx.recv_timeout(Duration::from_secs(5))?;
    // Give the background ParkedOwfUdp receiver a brief moment to drain the socket into queued_packets.
    thread::sleep(Duration::from_millis(50));
    h2_fwd.set_paused(false);

    let mut received_burst = Vec::with_capacity(16);
    for _ in 0..16 {
        let (n, _) = cli_udp.recv_from(&mut rbuf)?;
        received_burst.push(parse_udp_packet(&rbuf[..n])?.payload);
    }
    for i in 0..16u8 {
        let expected = format!("parked-{i:02}").into_bytes();
        assert!(
            received_burst.contains(&expected),
            "missing parked packet {i}: got {received_burst:?}"
        );
    }

    let pkt2 =
        build_udp_packet(&udp_srv_addr.ip().to_string(), udp_srv_addr.port(), b"udp-ping-2")?;
    cli_udp.send_to(&pkt2, relay_addr)?;
    let (n2, _) = cli_udp.recv_from(&mut rbuf)?;
    assert_eq!(parse_udp_packet(&rbuf[..n2])?.payload, b"udp-pong-2");

    udp_srv_handle.join().expect("udp server panicked")?;

    let m_after = metrics_scrape(server_metrics)?;
    assert!(
        m_after.sum("outline_ss_orphan_resume_hit_total", &[("kind", "owf_udp")]) >= 1.0,
        "expected >= 1 owf_udp resume hit; metrics:\n{}",
        m_after.raw()
    );
    assert!(
        m_after.sum(
            "outline_ss_udp_payload_bytes_total",
            &[("app_protocol", "owf"), ("protocol", "xhttp_h2")],
        ) > 0.0,
        "post-migration UDP exchange must ride owf_h2; metrics:\n{}",
        m_after.raw()
    );

    drop(_ctrl);
    client.stop()?;
    server.kill()?;
    Ok(())
}

/// 4. Two-node OWF mesh cluster (`node-a` shard 1, `node-b` shard 2) with
///    `alice` and `bob`: verifies live TCP + UDP cross-node failover/resume
///    over `mesh_relay`, `home_affinity` egress on `node-a` for new TCP flows
///    via `node-b`, and `OwfOpenStatus::ResumeMiss` without harming `alice`'s
///    session when `bob` presents `alice`'s `SessionId`.
#[test]
fn e2e_owf_cluster_cross_node_resume_home_affinity_and_user_isolation() -> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("e2e_owf_cluster_cross_node_resume_home_affinity_and_user_isolation");
        return Ok(());
    }

    let dir = TestDir::new()?;
    let echo = EchoUpstream::start()?;
    let echo_iso = EchoUpstream::start()?;
    let fallback = LocalHttpFallback::start()?;
    let tls = TlsFixture::generate_into(dir.path())?;

    let node_a_tcp = reserve_addr()?;
    let node_a_h3 = reserve_udp_addr()?;
    let node_a_mesh = reserve_udp_addr()?;
    let node_a_metrics = reserve_addr()?;
    let node_b_tcp = reserve_addr()?;
    let node_b_h3 = reserve_udp_addr()?;
    let node_b_mesh = reserve_udp_addr()?;
    let node_b_metrics = reserve_addr()?;

    let peers = vec![(1u8, node_a_mesh), (2u8, node_b_mesh)];
    let users = [("alice", SECRET_ALICE), ("bob", SECRET_BOB)];

    let cfg_a = render_owf_server_config(
        node_a_tcp,
        Some(node_a_h3),
        node_a_metrics,
        &tls,
        fallback.addr,
        65_536,
        &users,
        Some((1, node_a_mesh, &peers)),
    );
    let cfg_a_path = write_file(dir.path(), "node-a.toml", &cfg_a)?;
    let mut node_a = ServerProcess::start(&cfg_a_path, &dir.path().join("node-a.log"), node_a_tcp)?;
    node_a.wait_ready(Duration::from_secs(15))?;

    let cfg_b = render_owf_server_config(
        node_b_tcp,
        Some(node_b_h3),
        node_b_metrics,
        &tls,
        fallback.addr,
        65_536,
        &users,
        Some((2, node_b_mesh, &peers)),
    );
    let cfg_b_path = write_file(dir.path(), "node-b.toml", &cfg_b)?;
    let mut node_b = ServerProcess::start(&cfg_b_path, &dir.path().join("node-b.log"), node_b_tcp)?;
    node_b.wait_ready(Duration::from_secs(15))?;

    let fwd_a = ControlledTcpForwarder::start(node_a_tcp)?;

    let socks = reserve_addr()?;
    let control = reserve_addr()?;
    let url_a = format!("https://127.0.0.1:{}{OWF_PATH}", fwd_a.front_addr.port());
    let url_b = format!("https://127.0.0.1:{}{OWF_PATH}", node_b_tcp.port());

    let client_cfg = render_owf_client_config(
        socks,
        control,
        None,
        &dir.path().join("c.state.toml"),
        false,
        true,
        true,
        &[
            OwfUplinkCfg {
                name: "uplink-a",
                url: &url_a,
                mode: "xhttp_h2",
                secret: SECRET_ALICE,
                weight: 1.0,
            },
            OwfUplinkCfg {
                name: "uplink-b",
                url: &url_b,
                mode: "xhttp_h2",
                secret: SECRET_ALICE,
                weight: 0.5,
            },
        ],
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

    let topo0 = poll_topology(
        control,
        CONTROL_TOKEN,
        |t| t.global_active_uplink(GROUP).as_deref() == Some("uplink-a"),
        Duration::from_secs(10),
    )?;
    assert_eq!(topo0.global_active_uplink(GROUP).as_deref(), Some("uplink-a"));

    // 1. Open live TCP and UDP sessions for `alice` via uplink-a (`node-a` = home).
    let mut live_tcp = ContinuousEcho::connect(socks.port(), echo.tcp_addr())?;
    live_tcp.echo_chunk(b"alice-tcp-1")?;
    assert_eq!(echo.tcp_connections(), 1, "expected 1 upstream TCP connection on echo");

    let live_udp = ContinuousUdpEcho::connect(socks.port(), echo.udp_addr())?;
    let udp_reply_1 = live_udp.echo_datagram(b"alice-udp-1")?;
    assert_eq!(udp_reply_1, b"alice-udp-1");
    let udp_sources_before = echo.udp_sources();
    assert_eq!(udp_sources_before.len(), 1);
    let node_a_udp_source = udp_sources_before[0];

    // Also mint and park a dedicated `alice` OWF TCP session on `node-a` so we can
    // capture its SessionId and directly test `bob`'s ResumeMiss + non-destruction.
    let ca_bytes = std::fs::read(&tls.ca_der)?;
    install_test_tls_root(CertificateDer::from(ca_bytes));
    let rt = RuntimeBuilder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()?;
    let alice_key = OwfAuthKey::derive(&OwfSecret::from_base64url(SECRET_ALICE)?);
    let bob_key = OwfAuthKey::derive(&OwfSecret::from_base64url(SECRET_BOB)?);
    let url_a_direct = Url::parse(&format!("https://127.0.0.1:{}{OWF_PATH}", node_a_tcp.port()))?;
    let url_b_direct = Url::parse(&url_b)?;
    let dns_cache = DnsCache::new(Duration::from_secs(60));
    let alice_cookies = OwfCookieCache::new();
    let bob_cookies = OwfCookieCache::new();

    let (alice_iso_sid, alice_down_acked): (SessionId, u64) = rt.block_on(async {
        let sid_slot = Arc::new(std::sync::Mutex::new(None::<SessionId>));
        let sid_slot_cb = Arc::clone(&sid_slot);
        let mut conn = connect_owf_tcp(OwfDialOptions {
            cache: &dns_cache,
            url: &url_a_direct,
            mode: outline_transport::TransportMode::XhttpH2,
            source: DialSource::Traffic,
            network: Default::default(),
            target: TargetAddr::IpV4(std::net::Ipv4Addr::LOCALHOST, echo_iso.tcp_addr().port()),
            auth_key: &alice_key,
            cookie_name: "sid",
            cookie_cache: Some(&alice_cookies),
            resume_capable: true,
            home_affinity: None,
            device_id: None,
            resume: None,
            on_session_id: Some(Arc::new(move |id| {
                *sid_slot_cb.lock().expect("sid") = Some(id);
            })),
        })
        .await?;
        conn.writer.send_chunk(b"iso-before").await?;
        let chunk = conn.reader.read_chunk().await?.expect("iso-before reply");
        assert_eq!(&chunk[..], b"iso-before");
        let down_acked = chunk.len() as u64;
        let sid = conn
            .reader
            .issued_session_id()
            .or_else(|| *sid_slot.lock().expect("sid"))
            .expect("node-a must issue SessionId for alice");
        // Retire carrier without OwfFrame::Fin so node-a parks this session.
        conn.writer.retire_for_migration().await?;
        drop(conn.reader);
        Ok::<_, anyhow::Error>((sid, down_acked))
    })?;

    let iso_parked = poll_until(
        || {
            metrics_scrape(node_a_metrics)
                .map(|m| m.sum("outline_ss_orphan_current", &[("kind", "owf_tcp")]) >= 1.0)
                .unwrap_or(false)
        },
        Duration::from_secs(5),
    );
    assert!(iso_parked, "alice's direct session did not park on node-a");

    // 2. Sever the client entrance to node-a immediately (keeping mesh + outbound alive).
    //    Unlike an operator soft switch (which clears `home_affinity`), cutting the
    //    ingress triggers `SwitchIntent::Failover`: probes/data-plane move active to
    //    `uplink-b`, preserving `home_affinity`, and migrate live TCP & UDP sessions
    //    onto `node-b -> mesh_relay -> node-a`.
    fwd_a.cut();
    let failed_over = poll_until(
        || {
            get_topology(control, CONTROL_TOKEN)
                .map(|t| t.global_active_uplink(GROUP).as_deref() == Some("uplink-b"))
                .unwrap_or(false)
        },
        Duration::from_secs(10),
    );
    assert!(
        failed_over,
        "client did not fail over from uplink-a to uplink-b\nclient log:\n{}",
        client.logs().unwrap_or_default()
    );

    live_tcp.echo_chunk(b"alice-tcp-2").map_err(|e| {
        format!(
            "live TCP continuity failed across node-a -> node-b failover: {e}\nclient log:\n{}\nnode-a log:\n{}\nnode-b log:\n{}",
            client.logs().unwrap_or_default(),
            node_a.logs().unwrap_or_default(),
            node_b.logs().unwrap_or_default(),
        )
    })?;
    assert_eq!(
        echo.tcp_connections(),
        1,
        "live TCP stream must continue via mesh_relay without opening a second target connection"
    );

    let udp_reply_2 = live_udp.echo_datagram(b"alice-udp-2").map_err(|e| {
        format!(
            "live UDP continuity failed across node-a -> node-b failover: {e}\nclient log:\n{}\nnode-a log:\n{}\nnode-b log:\n{}",
            client.logs().unwrap_or_default(),
            node_a.logs().unwrap_or_default(),
            node_b.logs().unwrap_or_default(),
        )
    })?;
    assert_eq!(udp_reply_2, b"alice-udp-2");
    let udp_sources_after = echo.udp_sources();
    assert_eq!(udp_sources_after.len(), 2);
    assert_eq!(
        udp_sources_after[1], node_a_udp_source,
        "live UDP session must retain node-a's outbound UDP source IP:port across mesh_relay"
    );

    // 3. New TCP session on `node-b` must follow learned `home_affinity` (shard 1)
    //    and egress from `node-a`, never opening a direct upstream socket on `node-b`.
    socks5_echo_roundtrip(socks.port(), echo.tcp_addr(), b"alice-affinity-new")?;
    assert_eq!(echo.tcp_connections(), 2);

    let affinity_verified = poll_until(
        || {
            let b_m = metrics_scrape(node_b_metrics).ok();
            let a_m = metrics_scrape(node_a_metrics).ok();
            match (a_m, b_m) {
                (Some(am), Some(bm)) => {
                    bm.sum("outline_ss_tcp_upstream_connects_total", &[]) == 0.0
                        && bm.sum("outline_ss_mesh_relay_opened_total", &[("outcome", "ok")]) >= 3.0
                        && am.sum(
                            "outline_ss_mesh_bytes_total",
                            &[("role", "home"), ("direction", "up"), ("transport", "tcp")],
                        ) > 0.0
                        && am.sum("outline_ss_tcp_upstream_connects_total", &[]) >= 2.0
                },
                _ => false,
            }
        },
        Duration::from_secs(5),
    );
    assert!(
        affinity_verified,
        "expected home_affinity new flow to egress from node-a via mesh without node-b direct upstream connect\nnode-a metrics:\n{}\nnode-b metrics:\n{}",
        metrics_scrape(node_a_metrics)?.raw(),
        metrics_scrape(node_b_metrics)?.raw(),
    );

    // 4. User isolation: `bob` presents `alice`'s SessionId on `node-b` -> must
    //    receive `OwfOpenStatus::ResumeMiss` and leave `alice`'s parked and live
    //    sessions intact.
    let bob_err = rt.block_on(async {
        let mut bob_conn = connect_owf_tcp(OwfDialOptions {
            cache: &dns_cache,
            url: &url_b_direct,
            mode: outline_transport::TransportMode::XhttpH2,
            source: DialSource::Traffic,
            network: Default::default(),
            target: TargetAddr::IpV4(std::net::Ipv4Addr::LOCALHOST, 0),
            auth_key: &bob_key,
            cookie_name: "sid",
            cookie_cache: Some(&bob_cookies),
            resume_capable: true,
            home_affinity: None,
            device_id: None,
            resume: Some((alice_iso_sid, 0)),
            on_session_id: None,
        })
        .await?;
        bob_conn.writer.flush_pending_open().await?;
        bob_conn.reader.read_chunk().await
    });
    let bob_err = bob_err.expect_err("bob must be rejected when resuming alice's SessionId");
    assert_eq!(
        find_typed::<TargetConnectRejected>(&bob_err).map(|r| r.0),
        Some(OwfOpenStatus::ResumeMiss),
        "expected OwfOpenStatus::ResumeMiss for bob, got: {bob_err:#}"
    );

    // Verify `alice`'s parked session still resumes cleanly on `node-b` -> `node-a`.
    rt.block_on(async {
        let mut alice_resumed = connect_owf_tcp(OwfDialOptions {
            cache: &dns_cache,
            url: &url_b_direct,
            mode: outline_transport::TransportMode::XhttpH2,
            source: DialSource::Traffic,
            network: Default::default(),
            target: TargetAddr::IpV4(std::net::Ipv4Addr::LOCALHOST, 0),
            auth_key: &alice_key,
            cookie_name: "sid",
            cookie_cache: Some(&alice_cookies),
            resume_capable: true,
            home_affinity: None,
            device_id: None,
            resume: Some((alice_iso_sid, alice_down_acked)),
            on_session_id: None,
        })
        .await?;
        alice_resumed.writer.flush_pending_open().await?;
        let _ = alice_resumed
            .reader
            .consume_ack_prefix_with_timeout(Duration::from_secs(5))
            .await?;
        let _ = alice_resumed
            .reader
            .consume_downlink_replay_with_timeout(Duration::from_secs(5), 65_536)
            .await?;
        alice_resumed.writer.send_chunk(b"iso-after").await?;
        let reply = alice_resumed.reader.read_chunk().await?.expect("iso-after reply");
        assert_eq!(&reply[..], b"iso-after");
        alice_resumed.writer.finish().await?;
        Ok::<_, anyhow::Error>(())
    })?;

    // Verify `alice`'s live SOCKS5 TCP & UDP sessions remain healthy after `bob`'s probe.
    live_tcp.echo_chunk(b"alice-tcp-3")?;
    assert_eq!(live_udp.echo_datagram(b"alice-udp-3")?, b"alice-udp-3");

    drop(live_tcp);
    drop(live_udp);
    client.stop()?;
    node_a.kill()?;
    node_b.kill()?;
    Ok(())
}
