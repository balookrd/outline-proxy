//! End-to-end test for fast L4 failover (< 5s) and cluster Exit Affinity
//! (`x-outline-home-affinity`) on real `outline-server` and `outline-client`
//! binaries.
//!
//! Gated behind `RUN_E2E_FAILOVER=1`.

#[path = "support/failover_harness.rs"]
mod harness;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use harness::*;
use tokio::net::TcpListener;
use tokio::runtime::{Builder, Runtime};

type BoxError = Box<dyn std::error::Error>;

const CLUSTER_PSK_B64: &str = "ZTJlLWV4aXQtYWZmaW5pdHktbWVzaC1wc2stMDE=";

/// Local TCP forwarder that can be cut so new client dials immediately hit
/// `ConnectionRefused` (`L4ConnectError` -> `EndpointUnreachable`) while the
/// backend server stays alive on its mesh port.
struct CuttableForwarder {
    addr: SocketAddr,
    cut: Arc<AtomicBool>,
    _rt: Runtime,
}

impl CuttableForwarder {
    fn start(target: SocketAddr) -> std::io::Result<Self> {
        let rt = Builder::new_multi_thread().worker_threads(1).enable_all().build()?;
        let cut = Arc::new(AtomicBool::new(false));
        let (listener, addr) = rt.block_on(async {
            let l = TcpListener::bind(("127.0.0.1", 0)).await?;
            let a = l.local_addr()?;
            std::io::Result::Ok((l, a))
        })?;
        let cut_flag = Arc::clone(&cut);
        rt.spawn(async move {
            loop {
                if cut_flag.load(Ordering::Acquire) {
                    drop(listener);
                    break;
                }
                let accept =
                    tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
                let Ok(Ok((mut client, _))) = accept else {
                    continue;
                };
                if cut_flag.load(Ordering::Acquire) {
                    drop(client);
                    drop(listener);
                    break;
                }
                tokio::spawn(async move {
                    if let Ok(mut server) = tokio::net::TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                    }
                });
            }
        });
        Ok(Self { addr, cut, _rt: rt })
    }

    fn cut(&self) {
        self.cut.store(true, Ordering::Release);
        // Wake up the accept loop if it is parked and ensure listener drops.
        let _ = std::net::TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
    }
}

#[test]
fn fast_failover_preserves_exit_affinity_via_mesh_and_clears_on_manual_switch()
-> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("fast_failover_preserves_exit_affinity_via_mesh_and_clears_on_manual_switch");
        return Ok(());
    }

    let dir = TestDir::new()?;
    let echo = EchoUpstream::start()?;

    let srv_a_addr = reserve_addr()?;
    let srv_a_mesh = reserve_udp_addr()?;
    let srv_a_metrics = reserve_addr()?;
    let srv_b_addr = reserve_addr()?;
    let srv_b_mesh = reserve_udp_addr()?;
    let srv_b_metrics = reserve_addr()?;

    let peers = vec![(1, srv_a_mesh), (2, srv_b_mesh)];
    let srv_a_cfg = ServerConfig::new(srv_a_addr)
        .all_paths()
        .with_session_resumption(65_536)
        .with_metrics(srv_a_metrics)
        .with_cluster(1, CLUSTER_PSK_B64, srv_a_mesh, peers.clone())
        .render();
    let srv_a_cfg_path = write_file(dir.path(), "server-a.toml", &srv_a_cfg)?;
    let mut server_a =
        ServerProcess::start(&srv_a_cfg_path, &dir.path().join("server-a.log"), srv_a_addr)?;
    server_a.wait_ready(Duration::from_secs(15))?;

    let srv_b_cfg = ServerConfig::new(srv_b_addr)
        .all_paths()
        .with_session_resumption(65_536)
        .with_metrics(srv_b_metrics)
        .with_cluster(2, CLUSTER_PSK_B64, srv_b_mesh, peers)
        .render();
    let srv_b_cfg_path = write_file(dir.path(), "server-b.toml", &srv_b_cfg)?;
    let mut server_b =
        ServerProcess::start(&srv_b_cfg_path, &dir.path().join("server-b.log"), srv_b_addr)?;
    server_b.wait_ready(Duration::from_secs(15))?;

    let fwd_a = CuttableForwarder::start(srv_a_addr)?;

    let mut up_a = UplinkSpec::new(
        "up-a",
        Wire::SsXhttp {
            tcp_url: format!("http://{}{PATH_SS_XHTTP}", fwd_a.addr),
            udp_url: Some(format!("http://{}{PATH_SS_XHTTP}", fwd_a.addr)),
            mode: "xhttp_h1".into(),
        },
        Creds::ss(),
    );
    up_a.weight = 1.0;
    let mut up_b = UplinkSpec::new(
        "up-b",
        Wire::SsXhttp {
            tcp_url: format!("http://{srv_b_addr}{PATH_SS_XHTTP}"),
            udp_url: Some(format!("http://{srv_b_addr}{PATH_SS_XHTTP}")),
            mode: "xhttp_h1".into(),
        },
        Creds::ss(),
    );
    up_b.weight = 0.5;

    let socks = reserve_addr()?;
    let control = reserve_addr()?;
    let client_metrics = reserve_addr()?;
    let client_cfg = ClientConfig::new(socks, &dir.path().join("c.state.toml"), ProbeSpec::fast())
        .with_control(control, CONTROL_TOKEN)
        .with_metrics(client_metrics)
        .group(
            GroupSpec::new("active_passive", "global")
                .with_shared_resume(true)
                .uplink(up_a)
                .uplink(up_b),
        )
        .render();
    let client_cfg_path = write_file(dir.path(), "client.toml", &client_cfg)?;
    let mut client = ProxyProcess::start(&client_cfg_path, &dir.path().join("client.log"))?;
    client
        .wait_ready(socks.port(), Duration::from_secs(15))
        .map_err(|e| format!("{e}\nclient log:\n{}", client.logs().unwrap_or_default()))?;

    // 1. Initial session goes through up-a (weight 1.0 > 0.5), pinning home shard 1.
    socks5_echo_roundtrip(socks.port(), echo.tcp_addr(), b"initial-home-a")?;
    let topo = poll_topology(
        control,
        CONTROL_TOKEN,
        |t| t.global_active_uplink(GROUP).as_deref() == Some("up-a"),
        Duration::from_secs(10),
    )?;
    assert_eq!(topo.global_active_uplink(GROUP).as_deref(), Some("up-a"));

    // 2. Cut direct client path to server-a (mesh to server-a stays alive).
    fwd_a.cut();
    let failover_start = Instant::now();
    let switched = poll_until(
        || {
            let _ = socks5_echo_attempt(socks.port(), echo.tcp_addr());
            get_topology(control, CONTROL_TOKEN)
                .map(|t| t.global_active_uplink(GROUP).as_deref() == Some("up-b"))
                .unwrap_or(false)
        },
        Duration::from_secs(5),
    );
    let failover_elapsed = failover_start.elapsed();
    assert!(
        switched,
        "failover from up-a to up-b did not complete within 5s (elapsed {failover_elapsed:?})\nclient log:\n{}",
        client.logs().unwrap_or_default()
    );

    // 3. Brand-new TCP session over up-b must egress from server-a via mesh.
    socks5_echo_roundtrip(socks.port(), echo.tcp_addr(), b"via-edge-b-to-home-a")?;

    let mesh_seen = poll_until(
        || {
            let b_ok = metrics_scrape(srv_b_metrics)
                .map(|m| m.sum("outline_ss_mesh_relay_opened_total", &[("outcome", "ok")]) >= 1.0)
                .unwrap_or(false);
            let a_ok = metrics_scrape(srv_a_metrics)
                .map(|m| {
                    m.sum(
                        "outline_ss_mesh_bytes_total",
                        &[("role", "home"), ("direction", "up"), ("transport", "tcp")],
                    ) > 0.0
                })
                .unwrap_or(false);
            b_ok && a_ok
        },
        Duration::from_secs(5),
    );
    assert!(
        mesh_seen,
        "new session after failover did not use exit affinity over mesh\nserver-b metrics:\n{}\nserver-a metrics:\n{}",
        metrics_scrape(srv_b_metrics)?.raw(),
        metrics_scrape(srv_a_metrics)?.raw(),
    );
    let mesh_opened_before_manual = metrics_scrape(srv_b_metrics)?
        .sum("outline_ss_mesh_relay_opened_total", &[("outcome", "ok")]);

    // 4. Manual switch clears home affinity; subsequent new session exits directly from server-b.
    post_activate(control, CONTROL_TOKEN, GROUP, "up-b", false)?;
    socks5_echo_roundtrip(socks.port(), echo.tcp_addr(), b"direct-from-b-after-manual")?;
    std::thread::sleep(Duration::from_millis(1200));
    let mesh_opened_after_manual = metrics_scrape(srv_b_metrics)?
        .sum("outline_ss_mesh_relay_opened_total", &[("outcome", "ok")]);
    assert_eq!(
        mesh_opened_after_manual, mesh_opened_before_manual,
        "manual switch must clear home affinity so subsequent sessions exit directly from server-b"
    );

    client.stop()?;
    server_a.kill()?;
    server_b.kill()?;
    Ok(())
}

#[test]
fn active_active_single_exit_enters_via_all_uplinks_and_exits_from_one_node() -> Result<(), BoxError>
{
    if !e2e_enabled() {
        skip_notice("active_active_single_exit_enters_via_all_uplinks_and_exits_from_one_node");
        return Ok(());
    }

    let dir = TestDir::new()?;
    let echo = EchoUpstream::start()?;

    let srv_a_addr = reserve_addr()?;
    let srv_a_mesh = reserve_udp_addr()?;
    let srv_a_metrics = reserve_addr()?;
    let srv_b_addr = reserve_addr()?;
    let srv_b_mesh = reserve_udp_addr()?;
    let srv_b_metrics = reserve_addr()?;

    let peers = vec![(1, srv_a_mesh), (2, srv_b_mesh)];
    let srv_a_cfg = ServerConfig::new(srv_a_addr)
        .all_paths()
        .with_session_resumption(65_536)
        .with_metrics(srv_a_metrics)
        .with_cluster(1, CLUSTER_PSK_B64, srv_a_mesh, peers.clone())
        .render();
    let srv_a_cfg_path = write_file(dir.path(), "server-a.toml", &srv_a_cfg)?;
    let mut server_a =
        ServerProcess::start(&srv_a_cfg_path, &dir.path().join("server-a.log"), srv_a_addr)?;
    server_a.wait_ready(Duration::from_secs(15))?;

    let srv_b_cfg = ServerConfig::new(srv_b_addr)
        .all_paths()
        .with_session_resumption(65_536)
        .with_metrics(srv_b_metrics)
        .with_cluster(2, CLUSTER_PSK_B64, srv_b_mesh, peers)
        .render();
    let srv_b_cfg_path = write_file(dir.path(), "server-b.toml", &srv_b_cfg)?;
    let mut server_b =
        ServerProcess::start(&srv_b_cfg_path, &dir.path().join("server-b.log"), srv_b_addr)?;
    server_b.wait_ready(Duration::from_secs(15))?;

    // server_a is the initial exit node (higher weight: 1.5 > 1.0), while both
    // uplinks remain active ingress candidates under mode = "active_active".
    let mut up_a = UplinkSpec::new(
        "up-a",
        Wire::SsXhttp {
            tcp_url: format!("http://{srv_a_addr}{PATH_SS_XHTTP}"),
            udp_url: Some(format!("http://{srv_a_addr}{PATH_SS_XHTTP}")),
            mode: "xhttp_h1".into(),
        },
        Creds::ss(),
    );
    up_a.weight = 1.5;

    let mut up_b = UplinkSpec::new(
        "up-b",
        Wire::SsXhttp {
            tcp_url: format!("http://localhost:{}{PATH_SS_XHTTP}", srv_b_addr.port()),
            udp_url: Some(format!("http://localhost:{}{PATH_SS_XHTTP}", srv_b_addr.port())),
            mode: "xhttp_h1".into(),
        },
        Creds::ss(),
    )
    .with_ipv4_only(true);
    up_b.weight = 1.0;

    let socks = reserve_addr()?;
    let control = reserve_addr()?;
    let client_metrics = reserve_addr()?;
    let client_cfg = ClientConfig::new(socks, &dir.path().join("c.state.toml"), ProbeSpec::fast())
        .with_control(control, CONTROL_TOKEN)
        .with_metrics(client_metrics)
        .group(
            GroupSpec::new("active_active", "per_flow")
                .with_shared_resume(true)
                .with_sticky_ttl_secs(0)
                .uplink(up_a)
                .uplink(up_b),
        )
        .render();
    let client_cfg_path = write_file(dir.path(), "client.toml", &client_cfg)?;
    let mut client = ProxyProcess::start(&client_cfg_path, &dir.path().join("client.log"))?;
    client
        .wait_ready(socks.port(), Duration::from_secs(15))
        .map_err(|e| format!("{e}\nclient log:\n{}", client.logs().unwrap_or_default()))?;

    let topo = poll_topology(
        control,
        CONTROL_TOKEN,
        |t| t.global_active_uplink(GROUP).as_deref() == Some("up-a"),
        Duration::from_secs(10),
    )?;
    assert_eq!(topo.global_active_uplink(GROUP).as_deref(), Some("up-a"));

    // 1. Seed exit affinity on server-a by running initial sessions, then wait
    // past the 1s `/metrics` render cache TTL so baselines reflect every one.
    for idx in 0..12 {
        socks5_echo_roundtrip(
            socks.port(),
            echo.tcp_addr(),
            format!("seed-exit-{idx}").as_bytes(),
        )?;
    }
    std::thread::sleep(Duration::from_millis(1100));

    let c_base = metrics_scrape(client_metrics)?;
    let a_sel_base = c_base.sum(
        "outline_ws_uplink_selected_total",
        &[("group", GROUP), ("transport", "tcp"), ("uplink", "up-a")],
    );
    let b_sel_base = c_base.sum(
        "outline_ws_uplink_selected_total",
        &[("group", GROUP), ("transport", "tcp"), ("uplink", "up-b")],
    );
    let a_metrics_base = metrics_scrape(srv_a_metrics)?;
    let a_out_base =
        a_metrics_base.sum("outline_ss_tcp_upstream_connects_total", &[("result", "success")]);
    let a_mesh_home_up_base = a_metrics_base.sum(
        "outline_ss_mesh_bytes_total",
        &[("role", "home"), ("direction", "up"), ("transport", "tcp")],
    );
    let a_mesh_edge_base =
        a_metrics_base.sum("outline_ss_mesh_relay_opened_total", &[("outcome", "ok")]);
    let b_metrics_base = metrics_scrape(srv_b_metrics)?;
    let b_out_base =
        b_metrics_base.sum("outline_ss_tcp_upstream_connects_total", &[("result", "success")]);
    let b_mesh_base =
        b_metrics_base.sum("outline_ss_mesh_relay_opened_total", &[("outcome", "ok")]);
    assert_eq!(a_mesh_edge_base, 0.0, "exit server-a must never relay to server-b");
    assert!(
        a_sel_base >= 1.0 && a_out_base == a_sel_base,
        "failed to seed exit affinity on server-a: a_sel_base={a_sel_base}, a_out_base={a_out_base}\nserver-a metrics:\n{}\nclient log:\n{}",
        a_metrics_base.raw(),
        client.logs().unwrap_or_default()
    );

    // 2. Drive 24 fresh TCP sessions without scraping `/metrics` in the tight
    // loop, then wait for the cached metrics snapshots to refresh.
    const BATCH_SESSIONS: usize = 24;
    for idx in 0..BATCH_SESSIONS {
        socks5_echo_roundtrip(
            socks.port(),
            echo.tcp_addr(),
            format!("single-exit-{idx}").as_bytes(),
        )?;
    }

    let settled = poll_until(
        || {
            let Ok(c_now) = metrics_scrape(client_metrics) else {
                return false;
            };
            let delta_a = c_now.sum(
                "outline_ws_uplink_selected_total",
                &[("group", GROUP), ("transport", "tcp"), ("uplink", "up-a")],
            ) - a_sel_base;
            let delta_b = c_now.sum(
                "outline_ws_uplink_selected_total",
                &[("group", GROUP), ("transport", "tcp"), ("uplink", "up-b")],
            ) - b_sel_base;
            let Ok(a_metrics) = metrics_scrape(srv_a_metrics) else {
                return false;
            };
            let a_out_delta = a_metrics
                .sum("outline_ss_tcp_upstream_connects_total", &[("result", "success")])
                - a_out_base;
            let a_mesh_home_up_delta = a_metrics.sum(
                "outline_ss_mesh_bytes_total",
                &[("role", "home"), ("direction", "up"), ("transport", "tcp")],
            ) - a_mesh_home_up_base;
            let Ok(b_metrics) = metrics_scrape(srv_b_metrics) else {
                return false;
            };
            let b_mesh_delta = b_metrics
                .sum("outline_ss_mesh_relay_opened_total", &[("outcome", "ok")])
                - b_mesh_base;

            delta_a >= 3.0
                && delta_b >= 3.0
                && delta_a + delta_b == BATCH_SESSIONS as f64
                && a_out_delta == delta_a
                && b_mesh_delta == delta_b
                && a_mesh_home_up_delta > 0.0
        },
        Duration::from_secs(5),
    );
    assert!(
        settled,
        "sessions did not distribute across both uplinks and exit solely through server-a\nclient metrics:\n{}\nserver-a metrics:\n{}\nserver-b metrics:\n{}",
        metrics_scrape(client_metrics)?.raw(),
        metrics_scrape(srv_a_metrics)?.raw(),
        metrics_scrape(srv_b_metrics)?.raw(),
    );

    let a_mesh_edge_after = metrics_scrape(srv_a_metrics)?
        .sum("outline_ss_mesh_relay_opened_total", &[("outcome", "ok")]);
    assert_eq!(a_mesh_edge_after, 0.0, "exit server-a must never open edge mesh relays");
    let b_out_after_balanced = metrics_scrape(srv_b_metrics)?
        .sum("outline_ss_tcp_upstream_connects_total", &[("result", "success")]);
    assert_eq!(
        b_out_after_balanced, b_out_base,
        "server-b must not perform direct outbound connects while exit server-a is alive"
    );

    // 3. Kill the pinned exit node (server-a); new sessions must fail over to exit from server-b.
    server_a.kill()?;
    let failed_over = poll_until(
        || {
            let _ = socks5_echo_attempt(socks.port(), echo.tcp_addr());
            let b_egressed = metrics_scrape(srv_b_metrics)
                .map(|m| {
                    m.sum("outline_ss_tcp_upstream_connects_total", &[("result", "success")])
                        > b_out_after_balanced
                })
                .unwrap_or(false);
            let moved_global = get_topology(control, CONTROL_TOKEN)
                .map(|t| t.global_active_uplink(GROUP).as_deref() == Some("up-b"))
                .unwrap_or(false);
            b_egressed && moved_global
        },
        Duration::from_secs(10),
    );
    assert!(
        failed_over,
        "exit did not fail over to server-b after server-a death\nserver-b metrics:\n{}\nclient log:\n{}",
        metrics_scrape(srv_b_metrics)?.raw(),
        client.logs().unwrap_or_default(),
    );
    socks5_echo_roundtrip(socks.port(), echo.tcp_addr(), b"after-exit-death")?;

    client.stop()?;
    server_b.kill()?;
    Ok(())
}
