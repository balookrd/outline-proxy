#[cfg(test)]
use anyhow::anyhow;
use anyhow::{Context, Result};
use std::net::SocketAddr;
#[cfg(test)]
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;
#[cfg(test)]
use tokio::net::UdpSocket;
use tokio::net::lookup_host;
use tracing::warn;

use crate::dns_cache::{AddrPreference, DnsCache};

/// Resolves `host:port` through the supplied cache, returning addresses
/// pre-sorted/filtered by the `ipv6_first` and `ipv4_only` preferences.
///
/// The cache key includes `AddrPreference`, so the sort/filtering happens once at insert
/// time; each cache hit returns a ready slice without re-sorting.
pub async fn resolve_host_with_preference(
    cache: &DnsCache,
    host: &str,
    port: u16,
    context: &str,
    ipv6_first: bool,
    ipv4_only: bool,
) -> Result<Arc<[SocketAddr]>> {
    let pref = AddrPreference::from_client_flags(ipv6_first, ipv4_only);
    if let Some(addrs) = cache.get(host, port, pref) {
        return Ok(addrs);
    }
    match lookup_host((host, port)).await {
        Ok(resolved) => {
            let mut addrs: Vec<SocketAddr> = resolved.collect();
            if ipv4_only {
                addrs.retain(SocketAddr::is_ipv4);
            } else {
                addrs.sort_by_key(|addr| {
                    if ipv6_first {
                        if addr.is_ipv6() { 0 } else { 1 }
                    } else if addr.is_ipv4() {
                        0
                    } else {
                        1
                    }
                });
            }
            let addrs: Arc<[SocketAddr]> = addrs.into();
            cache.insert(host, port, pref, Arc::clone(&addrs));
            Ok(addrs)
        },
        Err(err) => {
            if let Some(stale) = cache.get_stale(host, port, pref) {
                warn!(
                    host,
                    port,
                    ipv6_first,
                    ipv4_only,
                    error = %err,
                    "DNS lookup failed, using stale cached addresses"
                );
                Ok(stale)
            } else {
                Err(err).with_context(|| context.to_string())
            }
        },
    }
}

/// Resolves `host` via `upstream_dns` over UDP, optionally binding the socket
/// to `if_index` on macOS (`IP_BOUND_IF`) so the query bypasses `utun`.
#[cfg(test)]
pub async fn resolve_via_upstream_bypass(
    host: &str,
    port: u16,
    upstream_dns: SocketAddr,
    if_index: Option<u32>,
) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let bind_addr = if upstream_dns.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind_addr)
        .await
        .context("bind bypass DNS UDP socket")?;

    #[cfg(target_os = "macos")]
    if let Some(idx) = if_index {
        use std::os::unix::io::AsRawFd;
        crate::macos_if_bind::bind_socket_to_interface(sock.as_raw_fd(), idx)
            .with_context(|| format!("bind bypass DNS socket to if_index={idx}"))?;
    }
    #[cfg(not(target_os = "macos"))]
    let _ = if_index;

    let txid: u16 = rand::random();
    let query = build_dns_a_query(txid, host)?;
    sock.connect(upstream_dns)
        .await
        .context("connect bypass DNS socket")?;
    sock.send(&query).await.context("send bypass DNS query")?;

    let mut resp = [0u8; 1500];
    let len = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut resp))
        .await
        .context("bypass DNS query timed out")?
        .context("recv bypass DNS response")?;

    parse_dns_a_answers(&resp[..len], txid, port)
}

#[cfg(test)]
fn build_dns_a_query(txid: u16, host: &str) -> Result<Vec<u8>> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(anyhow!("invalid DNS host name: {host}"));
    }
    let mut pkt = Vec::with_capacity(18 + trimmed.len());
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(anyhow!("invalid DNS label in host: {host}"));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    Ok(pkt)
}

#[cfg(test)]
fn skip_dns_name(pkt: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0;
    while offset < pkt.len() {
        let len = pkt[offset];
        if len & 0xC0 == 0xC0 {
            return if offset + 1 < pkt.len() { Some(offset + 2) } else { None };
        }
        if len == 0 {
            return Some(offset + 1);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        offset += 1 + usize::from(len);
        jumps += 1;
        if jumps > 128 {
            return None;
        }
    }
    None
}

#[cfg(test)]
fn parse_dns_a_answers(pkt: &[u8], expected_txid: u16, port: u16) -> Result<Vec<SocketAddr>> {
    if pkt.len() < 12 {
        return Err(anyhow!("truncated DNS response"));
    }
    let txid = u16::from_be_bytes([pkt[0], pkt[1]]);
    if txid != expected_txid {
        return Err(anyhow!("DNS TXID mismatch"));
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut off = 12;
    for _ in 0..qdcount {
        off = skip_dns_name(pkt, off).ok_or_else(|| anyhow!("malformed DNS question"))?;
        if off + 4 > pkt.len() {
            return Err(anyhow!("truncated DNS question"));
        }
        off += 4;
    }

    let mut out = Vec::new();
    for _ in 0..ancount {
        off = skip_dns_name(pkt, off).ok_or_else(|| anyhow!("malformed DNS answer name"))?;
        if off + 10 > pkt.len() {
            return Err(anyhow!("truncated DNS answer header"));
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]));
        off += 10;
        if off + rdlen > pkt.len() {
            return Err(anyhow!("truncated DNS answer rdata"));
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            let ip = Ipv4Addr::new(pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]);
            out.push(SocketAddr::new(IpAddr::V4(ip), port));
        }
        off += rdlen;
    }

    if out.is_empty() {
        return Err(anyhow!("no IPv4 A records in bypass DNS response"));
    }
    Ok(out)
}

#[cfg(test)]
#[path = "tests/dns.rs"]
mod tests;
