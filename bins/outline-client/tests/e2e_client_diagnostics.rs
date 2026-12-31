//! Authenticated diagnostics must survive an unavailable OWF carrier.
#[path = "support/failover_harness.rs"]
mod harness;

use clap::Parser;
use harness::*;
use outline_wire::owf::diagnostics::DiagnosticBatch;
use std::time::Duration;

const OWF_SECRET_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[tokio::test]
async fn diagnostics_reach_server_over_ss_and_vless_without_owf()
-> Result<(), Box<dyn std::error::Error>> {
    if !e2e_enabled() {
        return Ok(());
    }
    let dir = TestDir::new()?;
    let addr = reserve_addr()?;
    let metrics = reserve_addr()?;
    let cfg = ServerConfig::new(addr).all_paths().with_metrics(metrics).render();
    let path = write_file(dir.path(), "server.toml", &cfg)?;
    let mut server = ServerProcess::start(&path, &dir.path().join("server.log"), addr)?;
    server.wait_ready(Duration::from_secs(15))?;
    for (wire, creds, family, id) in [
        (
            Wire::SsXhttp {
                tcp_url: format!("http://{addr}{PATH_SS_XHTTP}"),
                udp_url: None,
                mode: "xhttp_h1".into(),
            },
            Creds::ss(),
            "ss_xhttp_h1",
            1u8,
        ),
        (
            Wire::VlessXhttp {
                url: format!("http://{addr}{PATH_VLESS_XHTTP}"),
                mode: "xhttp_h1".into(),
            },
            Creds::vless(),
            "vless_xhttp_h1",
            2u8,
        ),
    ] {
        // The server admits at most one new batch per account per second.
        if id > 1 {
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        let client_cfg = ClientConfig::new(
            reserve_addr()?,
            &dir.path().join("state.toml"),
            ProbeSpec::disabled(),
        )
        .group(
            GroupSpec::new("active_active", "per_flow").uplink(UplinkSpec::new("up", wire, creds)),
        )
        .render();
        let path = write_file(dir.path(), "client.toml", &client_cfg)?;
        let args = outline_client::config::Args::try_parse_from([
            "outline-client",
            "--config",
            path.to_str().unwrap(),
        ])?;
        let config = outline_client::config::load_config(&path, &args).await?;
        let batch = DiagnosticBatch::from_labels([id; 16], &[(family, "runtime")]).unwrap();
        outline_uplink::send_diagnostic_batch(&config.groups[0].uplinks[0], batch).await?;
        let text = metrics_scrape(metrics)?;
        assert!(
            text.raw()
                .lines()
                .any(|line| line.starts_with("outline_ss_client_diagnostic_events_total")
                    && line.contains(&format!("family=\"{family}\""))
                    && line.contains("stage=\"runtime\"")),
            "missing {family}: {}",
            text.raw()
        );
    }
    server.kill()?;
    Ok(())
}

#[tokio::test]
async fn diagnostics_fall_back_from_unavailable_owf_and_dead_wires_to_ss_xhttp()
-> Result<(), Box<dyn std::error::Error>> {
    if !e2e_enabled() {
        return Ok(());
    }
    let dir = TestDir::new()?;
    let addr = reserve_addr()?;
    let metrics = reserve_addr()?;
    let cfg = ServerConfig::new(addr).all_paths().with_metrics(metrics).render();
    let path = write_file(dir.path(), "server.toml", &cfg)?;
    let mut server = ServerProcess::start(&path, &dir.path().join("server.log"), addr)?;
    server.wait_ready(Duration::from_secs(15))?;

    // Wire 0 is an unavailable plaintext-loopback OWF endpoint. Wire 1 is a
    // dead SS fallback, wire 2 a dead VLESS fallback, and wire 3 is the live
    // SS XHTTP fallback. The diagnostic loop must walk past three failed
    // wires (including the OWF primary) and reach wire 3.
    let dead_owf = reserve_addr()?;
    let dead_ss = reserve_addr()?;
    let dead_vless = reserve_addr()?;
    let client_cfg =
        ClientConfig::new(reserve_addr()?, &dir.path().join("state.toml"), ProbeSpec::disabled())
            .group(
                GroupSpec::new("active_active", "per_flow").uplink(
                    UplinkSpec::new(
                        "up",
                        Wire::Owf {
                            url: format!("http://{dead_owf}/owf"),
                            mode: "xhttp_h2".into(),
                        },
                        Creds::owf(OWF_SECRET_A),
                    )
                    .with_fallback(
                        Wire::SsXhttp {
                            tcp_url: format!("http://{dead_ss}{PATH_SS_XHTTP}"),
                            udp_url: None,
                            mode: "xhttp_h1".into(),
                        },
                        Creds::ss(),
                    )
                    .with_fallback(
                        Wire::VlessXhttp {
                            url: format!("http://{dead_vless}{PATH_VLESS_XHTTP}"),
                            mode: "xhttp_h1".into(),
                        },
                        Creds::vless(),
                    )
                    .with_fallback(
                        Wire::SsXhttp {
                            tcp_url: format!("http://{addr}{PATH_SS_XHTTP}"),
                            udp_url: None,
                            mode: "xhttp_h1".into(),
                        },
                        Creds::ss(),
                    ),
                ),
            )
            .render();
    let path = write_file(dir.path(), "client.toml", &client_cfg)?;
    let args = outline_client::config::Args::try_parse_from([
        "outline-client",
        "--config",
        path.to_str().unwrap(),
    ])?;
    let config = outline_client::config::load_config(&path, &args).await?;
    let batch = DiagnosticBatch::from_labels([3u8; 16], &[("ss_xhttp_h1", "runtime")]).unwrap();
    outline_uplink::send_diagnostic_batch(&config.groups[0].uplinks[0], batch).await?;
    let text = metrics_scrape(metrics)?;
    assert!(
        text.raw()
            .lines()
            .any(|line| line.starts_with("outline_ss_client_diagnostic_events_total")
                && line.contains("family=\"ss_xhttp_h1\"")
                && line.contains("stage=\"runtime\"")),
        "diagnostic batch did not reach the server through the 4th wire: {}",
        text.raw()
    );
    server.kill()?;
    Ok(())
}

/// Four earlier wires can each stall for eight seconds. The shared deadline
/// must leave time for the live fifth wire to deliver the batch.
#[tokio::test]
async fn diagnostics_reach_live_fallback_after_four_hanging_wires()
-> Result<(), Box<dyn std::error::Error>> {
    if !e2e_enabled() {
        return Ok(());
    }
    let dir = TestDir::new()?;
    let addr = reserve_addr()?;
    let metrics = reserve_addr()?;
    let cfg = ServerConfig::new(addr).all_paths().with_metrics(metrics).render();
    let path = write_file(dir.path(), "server.toml", &cfg)?;
    let mut server = ServerProcess::start(&path, &dir.path().join("server.log"), addr)?;
    server.wait_ready(Duration::from_secs(15))?;

    let mut addrs = Vec::new();
    for _ in 0..4 {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        addrs.push(listener.local_addr()?);
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });
    }
    addrs.push(addr);
    let wire = |index: usize| Wire::SsXhttp {
        tcp_url: format!("http://{}{PATH_SS_XHTTP}", addrs[index]),
        udp_url: None,
        mode: "xhttp_h1".into(),
    };
    let mut upload = UplinkSpec::new("up", wire(0), Creds::ss());
    for index in 1..5 {
        upload = upload.with_fallback(wire(index), Creds::ss());
    }
    let client_cfg =
        ClientConfig::new(reserve_addr()?, &dir.path().join("state.toml"), ProbeSpec::disabled())
            .group(GroupSpec::new("active_active", "per_flow").uplink(upload))
            .render();
    let path = write_file(dir.path(), "client.toml", &client_cfg)?;
    let args = outline_client::config::Args::try_parse_from([
        "outline-client",
        "--config",
        path.to_str().unwrap(),
    ])?;
    let config = outline_client::config::load_config(&path, &args).await?;
    let batch = DiagnosticBatch::from_labels([5u8; 16], &[("ss_xhttp_h1", "runtime")]).unwrap();
    let started = std::time::Instant::now();
    outline_uplink::send_diagnostic_batch(&config.groups[0].uplinks[0], batch).await?;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(37),
        "diagnostic deadline must be shared globally across wires, took {elapsed:?}"
    );
    let text = metrics_scrape(metrics)?;
    assert!(
        text.raw()
            .lines()
            .any(|line| line.starts_with("outline_ss_client_diagnostic_events_total")
                && line.contains("family=\"ss_xhttp_h1\"")
                && line.contains("stage=\"runtime\"")),
        "diagnostic batch did not reach the live fifth wire: {}",
        text.raw()
    );
    server.kill()?;
    Ok(())
}
