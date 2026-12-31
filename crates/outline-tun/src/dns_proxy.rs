use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::UdpSocket;
use tracing::{debug, warn};

/// Configuration for the built-in TUN DNS proxy.
#[derive(Debug, Clone)]
pub struct DnsProxyConfig {
    /// Local UDP socket address to bind (for example `10.0.85.1:53` or `127.0.0.1:0`).
    pub listen: SocketAddr,
    /// Hostnames of VPN entry uplinks resolved via physical interface bypass.
    pub uplink_hosts: Vec<String>,
    /// Upstream DNS servers used for uplink hostnames (bypassing `utun`), tried in order.
    pub bootstrap_dns: Vec<SocketAddr>,
    /// Physical interface index (`IP_BOUND_IF` on macOS) for bypass queries.
    pub bypass_if_index: Option<u32>,
    /// Upstream DNS servers used for all other queries (routed through the tunnel), tried in order.
    pub tunnel_dns: Vec<SocketAddr>,
}

/// Extracts the first question domain name (QNAME) from a raw DNS wire packet.
pub fn parse_dns_qname(packet: &[u8]) -> Option<String> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut off = 12usize;
    let mut labels = Vec::new();
    while off < packet.len() {
        let len = packet[off];
        if len == 0 {
            return if labels.is_empty() {
                None
            } else {
                Some(labels.join("."))
            };
        }
        // Reject compression pointers or reserved label types in QNAME start.
        if len & 0xC0 != 0 {
            return None;
        }
        let next = off + 1 + usize::from(len);
        if next > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[off + 1..next]).ok()?;
        labels.push(label.to_ascii_lowercase());
        off = next;
    }
    None
}

/// Returns `true` when `qname` matches one of the configured uplink hostnames.
pub fn is_uplink_host(qname: &str, uplinks: &[String]) -> bool {
    let norm_q = qname.trim_end_matches('.');
    uplinks
        .iter()
        .any(|u| u.trim_end_matches('.').eq_ignore_ascii_case(norm_q))
}

/// Spawns the UDP DNS proxy loop.
pub async fn spawn_dns_proxy(cfg: DnsProxyConfig) -> Result<tokio::task::JoinHandle<()>> {
    let sock = Arc::new(
        UdpSocket::bind(cfg.listen)
            .await
            .with_context(|| format!("bind DNS proxy socket on {}", cfg.listen))?,
    );
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let (len, peer) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(err) => {
                    warn!(error = %err, "DNS proxy recv_from failed");
                    break;
                },
            };
            let req = buf[..len].to_vec();
            let reply_sock = Arc::clone(&sock);
            let cfg_clone = cfg.clone();
            tokio::spawn(async move {
                if let Err(err) = handle_dns_packet(&reply_sock, peer, &req, &cfg_clone).await {
                    debug!(peer = %peer, error = %format!("{err:#}"), "DNS proxy query failed");
                }
            });
        }
    });
    Ok(handle)
}

async fn handle_dns_packet(
    reply_sock: &UdpSocket,
    peer: SocketAddr,
    req: &[u8],
    cfg: &DnsProxyConfig,
) -> Result<()> {
    let qname = parse_dns_qname(req);
    let is_bypass = qname
        .as_deref()
        .is_some_and(|name| is_uplink_host(name, &cfg.uplink_hosts));

    let upstreams = if is_bypass { &cfg.bootstrap_dns } else { &cfg.tunnel_dns };
    let mut last_err = anyhow::anyhow!("no upstream DNS servers configured");
    for &upstream in upstreams {
        match query_single_upstream(req, upstream, is_bypass, cfg.bypass_if_index).await {
            Ok(resp) => {
                reply_sock
                    .send_to(&resp, peer)
                    .await
                    .context("send DNS reply to client")?;
                return Ok(());
            },
            Err(err) => {
                last_err = err;
            },
        }
    }
    Err(last_err)
}

async fn query_single_upstream(
    req: &[u8],
    upstream: SocketAddr,
    is_bypass: bool,
    bypass_if_index: Option<u32>,
) -> Result<Vec<u8>> {
    let bind_addr = if upstream.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    };
    let up_sock = UdpSocket::bind(bind_addr).await.context("bind upstream DNS socket")?;

    #[cfg(target_os = "macos")]
    if is_bypass && let Some(idx) = bypass_if_index {
        use std::os::unix::io::AsRawFd;
        outline_transport::macos_if_bind::bind_socket_to_interface(up_sock.as_raw_fd(), idx)
            .with_context(|| format!("bind DNS proxy upstream socket to if_index={idx}"))?;
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (is_bypass, bypass_if_index);

    up_sock.connect(upstream).await.context("connect upstream DNS")?;
    up_sock.send(req).await.context("send upstream DNS query")?;

    let mut resp = [0u8; 4096];
    let n = tokio::time::timeout(Duration::from_millis(1500), up_sock.recv(&mut resp))
        .await
        .context("upstream DNS timeout")?
        .context("recv upstream DNS response")?;

    Ok(resp[..n].to_vec())
}

#[cfg(test)]
#[path = "tests/dns_proxy.rs"]
mod tests;
