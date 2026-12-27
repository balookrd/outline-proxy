//! Authenticated diagnostics must survive an unavailable OWF carrier.
#[path = "support/failover_harness.rs"]
mod harness;

use clap::Parser;
use harness::*;
use outline_wire::owf::diagnostics::DiagnosticBatch;
use std::time::Duration;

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
