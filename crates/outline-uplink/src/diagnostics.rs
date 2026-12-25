use anyhow::{Context, Result, anyhow};
use outline_transport::{
    DnsCache, TargetAddr,
    owf::{DialSource, OwfDialOptions, connect_owf_tcp, global_cookie_cache},
};
use outline_wire::owf::{OwfAuthKey, diagnostics::DiagnosticBatch};

use crate::{UplinkConfig, dial::dial_in_uplink_scope};

/// Sends a bounded batch through a dedicated authenticated OWF carrier.
pub async fn send_diagnostic_batch(uplink: &UplinkConfig, batch: DiagnosticBatch) -> Result<()> {
    let url = uplink.owf_url.as_ref().ok_or_else(|| anyhow!("OWF URL is missing"))?;
    let secret = uplink
        .owf_secret
        .as_ref()
        .ok_or_else(|| anyhow!("OWF secret is missing"))?;
    let auth_key = OwfAuthKey::derive(secret);
    let cache = DnsCache::default();
    let exchange = async {
        let mut connection = dial_in_uplink_scope(
            uplink,
            Box::pin(connect_owf_tcp(OwfDialOptions {
                cache: &cache,
                url,
                mode: uplink.owf_mode,
                source: DialSource::Probe,
                network: uplink.dial_network(),
                target: TargetAddr::Domain("diagnostics.invalid".into(), 443),
                auth_key: &auth_key,
                cookie_name: &uplink.owf_cookie_name,
                cookie_cache: Some(global_cookie_cache()),
                resume_capable: false,
                home_affinity: None,
                device_id: None,
                resume: None,
                on_session_id: None,
            })),
        )
        .await?;
        connection
            .writer
            .send_diagnostics(&mut connection.reader, batch)
            .await
    };
    tokio::time::timeout(std::time::Duration::from_secs(12), exchange)
        .await
        .context("diagnostic delivery timed out")?
}
