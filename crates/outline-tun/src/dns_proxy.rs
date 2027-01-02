use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::time::timeout;
use tracing::{debug, warn};

const UPSTREAM_TIMEOUT: Duration = Duration::from_millis(1500);
/// How long the preferred system resolver may delay fallback queries before
/// the proxy proceeds without it. Keeps a silent system resolver from adding
/// the full upstream timeout while still giving its private DNS view priority.
const SYSTEM_DNS_GRACE: Duration = Duration::from_millis(250);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_QUERIES: usize = 128;
const DNS_NOERROR: u8 = 0;
const DNS_NXDOMAIN: u8 = 3;

/// Configuration for the built-in TUN DNS proxy.
#[derive(Debug, Clone)]
pub struct DnsProxyConfig {
    /// Local UDP/TCP socket address to bind (for example `127.0.0.1:53` or `127.0.0.1:0`).
    pub listen: SocketAddr,
    /// Hostnames of VPN entry uplinks resolved via physical interface bypass.
    pub uplink_hosts: Vec<String>,
    /// System resolver tried first for uplink hostnames, over the physical interface.
    pub system_dns: Option<SocketAddr>,
    /// Fallback resolvers for uplink hostnames, queried concurrently over the physical interface.
    pub bootstrap_dns: Vec<SocketAddr>,
    /// Physical interface index (`IP_BOUND_IF` on macOS) for bypass queries.
    pub bypass_if_index: Option<u32>,
    /// Upstream DNS servers used for all other queries (routed through the tunnel), queried
    /// concurrently; the first NOERROR response wins.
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

#[derive(Clone, Copy)]
enum UpstreamTransport {
    Udp,
    Tcp,
}

/// Spawns the UDP and TCP DNS proxy loops on `cfg.listen`.
pub async fn spawn_dns_proxy(cfg: DnsProxyConfig) -> Result<tokio::task::JoinHandle<()>> {
    let udp_sock = Arc::new(
        UdpSocket::bind(cfg.listen)
            .await
            .with_context(|| format!("bind DNS proxy UDP socket on {}", cfg.listen))?,
    );
    let tcp_listener = TcpListener::bind(cfg.listen)
        .await
        .with_context(|| format!("bind DNS proxy TCP socket on {}", cfg.listen))?;
    let handle = tokio::spawn(async move {
        let limiter = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_QUERIES));
        let udp_cfg = cfg.clone();
        tokio::join!(
            run_udp_proxy(udp_sock, udp_cfg, Arc::clone(&limiter)),
            run_tcp_proxy(tcp_listener, cfg, limiter),
        );
    });
    Ok(handle)
}

async fn run_udp_proxy(
    sock: Arc<UdpSocket>,
    cfg: DnsProxyConfig,
    limiter: Arc<tokio::sync::Semaphore>,
) {
    let mut buf = vec![0u8; 4096];
    loop {
        let (len, peer) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(err) => {
                warn!(error = %err, "DNS proxy recv_from failed");
                #[cfg(unix)]
                if matches!(err.raw_os_error(), Some(libc::EBADF | libc::ENOTSOCK)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            },
        };
        let Ok(permit) = Arc::clone(&limiter).try_acquire_owned() else {
            debug!(peer = %peer, "dropping DNS UDP query: concurrency limit reached");
            continue;
        };
        let req = buf[..len].to_vec();
        let reply_sock = Arc::clone(&sock);
        let cfg_clone = cfg.clone();
        tokio::spawn(async move {
            let _permit = permit;
            match resolve_query(&req, &cfg_clone, UpstreamTransport::Udp).await {
                Ok(resp) => {
                    if let Err(err) = reply_sock.send_to(&resp, peer).await {
                        debug!(peer = %peer, error = %err, "send DNS reply to client failed");
                    }
                },
                Err(err) => {
                    debug!(peer = %peer, error = %format!("{err:#}"), "DNS proxy query failed");
                },
            }
        });
    }
}

async fn run_tcp_proxy(
    listener: TcpListener,
    cfg: DnsProxyConfig,
    limiter: Arc<tokio::sync::Semaphore>,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(err) => {
                warn!(error = %err, "DNS proxy TCP accept failed");
                #[cfg(unix)]
                if matches!(err.raw_os_error(), Some(libc::EBADF | libc::ENOTSOCK)) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            },
        };
        let Ok(permit) = Arc::clone(&limiter).try_acquire_owned() else {
            debug!(peer = %peer, "dropping DNS TCP connection: concurrency limit reached");
            continue;
        };
        let cfg_clone = cfg.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle_tcp_connection(stream, peer, cfg_clone).await;
        });
    }
}

async fn handle_tcp_connection(mut stream: TcpStream, peer: SocketAddr, cfg: DnsProxyConfig) {
    loop {
        let mut len_buf = [0u8; 2];
        match timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {},
            _ => return,
        }
        let msg_len = u16::from_be_bytes(len_buf) as usize;
        if msg_len == 0 {
            return;
        }
        let mut req = vec![0u8; msg_len];
        match timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut req)).await {
            Ok(Ok(_)) => {},
            _ => return,
        }
        match resolve_query(&req, &cfg, UpstreamTransport::Tcp).await {
            Ok(resp) => {
                let Ok(resp_len) = u16::try_from(resp.len()) else {
                    return;
                };
                if stream.write_all(&resp_len.to_be_bytes()).await.is_err()
                    || stream.write_all(&resp).await.is_err()
                {
                    return;
                }
            },
            Err(err) => {
                debug!(peer = %peer, error = %format!("{err:#}"), "DNS proxy TCP query failed");
                return;
            },
        }
    }
}

async fn resolve_query(
    req: &[u8],
    cfg: &DnsProxyConfig,
    transport: UpstreamTransport,
) -> Result<Vec<u8>> {
    let qname = parse_dns_qname(req);
    let is_bypass = qname
        .as_deref()
        .is_some_and(|name| is_uplink_host(name, &cfg.uplink_hosts));

    let system_active = is_bypass && cfg.system_dns.is_some();
    let mut system_fut = std::pin::pin!(async {
        if let Some(system) = cfg.system_dns.filter(|_| is_bypass) {
            query_single_upstream(req, system, transport, true, cfg.bypass_if_index).await
        } else {
            std::future::pending::<Result<Vec<u8>>>().await
        }
    });
    let mut grace = std::pin::pin!(tokio::time::sleep(SYSTEM_DNS_GRACE));
    let mut system_pending = system_active;
    let mut grace_expired = !system_active;
    let upstreams = if is_bypass { &cfg.bootstrap_dns } else { &cfg.tunnel_dns };
    let mut queries = FuturesUnordered::new();
    let mut fallbacks_started = false;
    let mut fallback_remaining = 0usize;
    let mut negative: Option<(usize, Vec<u8>)> = None;
    let mut last_err: Option<anyhow::Error> = None;

    loop {
        if !fallbacks_started && (grace_expired || !system_pending) {
            fallbacks_started = true;
            fallback_remaining = upstreams.len();
            for (priority, &upstream) in (1..).zip(upstreams) {
                queries.push(async move {
                    (
                        priority,
                        query_single_upstream(
                            req,
                            upstream,
                            transport,
                            is_bypass,
                            cfg.bypass_if_index,
                        )
                        .await,
                    )
                });
            }
        }
        if fallback_remaining == 0 && !system_pending {
            if let Some((_, resp)) = negative {
                return Ok(resp);
            }
            return Err(
                last_err.unwrap_or_else(|| anyhow::anyhow!("no upstream DNS servers configured"))
            );
        }
        tokio::select! {
            biased;
            system_result = system_fut.as_mut(), if system_pending => {
                system_pending = false;
                match system_result {
                    Ok(resp)
                        if matches!(dns_response_rcode(&resp), Some(DNS_NOERROR | DNS_NXDOMAIN)) =>
                    {
                        return Ok(resp);
                    },
                    Ok(resp) => negative = Some((0, resp)),
                    Err(err) => last_err = Some(err),
                }
            },
            _ = grace.as_mut(), if !grace_expired => {
                grace_expired = true;
            },
            Some((priority, result)) = queries.next(), if fallback_remaining > 0 => {
                fallback_remaining -= 1;
                match result {
                    Ok(resp) if dns_response_rcode(&resp) == Some(DNS_NOERROR) => return Ok(resp),
                    Ok(resp) => {
                        if negative.as_ref().is_none_or(|(best, _)| priority < *best) {
                            negative = Some((priority, resp));
                        }
                    },
                    Err(err) => last_err = Some(err),
                }
            },
        }
    }
}

fn dns_response_rcode(resp: &[u8]) -> Option<u8> {
    (resp.len() >= 12).then(|| resp[3] & 0x0f)
}

async fn query_single_upstream(
    req: &[u8],
    upstream: SocketAddr,
    transport: UpstreamTransport,
    is_bypass: bool,
    bypass_if_index: Option<u32>,
) -> Result<Vec<u8>> {
    match transport {
        UpstreamTransport::Udp => {
            query_single_upstream_udp(req, upstream, is_bypass, bypass_if_index).await
        },
        UpstreamTransport::Tcp => {
            query_single_upstream_tcp(req, upstream, is_bypass, bypass_if_index).await
        },
    }
}

async fn query_single_upstream_udp(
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
    let n = timeout(UPSTREAM_TIMEOUT, up_sock.recv(&mut resp))
        .await
        .context("upstream DNS timeout")?
        .context("recv upstream DNS response")?;

    Ok(resp[..n].to_vec())
}

async fn query_single_upstream_tcp(
    req: &[u8],
    upstream: SocketAddr,
    is_bypass: bool,
    bypass_if_index: Option<u32>,
) -> Result<Vec<u8>> {
    let socket = if upstream.is_ipv4() {
        TcpSocket::new_v4().context("create upstream TCP DNS socket")?
    } else {
        TcpSocket::new_v6().context("create upstream TCP DNS socket")?
    };
    let _ = socket.set_nodelay(true);
    let bind_addr = if upstream.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    };
    socket.bind(bind_addr).context("bind upstream TCP DNS socket")?;

    #[cfg(target_os = "macos")]
    if is_bypass && let Some(idx) = bypass_if_index {
        use std::os::unix::io::AsRawFd;
        outline_transport::macos_if_bind::bind_socket_to_interface(socket.as_raw_fd(), idx)
            .with_context(|| format!("bind DNS proxy upstream TCP socket to if_index={idx}"))?;
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (is_bypass, bypass_if_index);

    let req_len = u16::try_from(req.len()).context("DNS query too large for TCP")?;

    timeout(UPSTREAM_TIMEOUT, async {
        let mut stream = socket.connect(upstream).await.context("connect upstream TCP DNS")?;
        stream
            .write_all(&req_len.to_be_bytes())
            .await
            .context("send upstream TCP DNS query length")?;
        stream.write_all(req).await.context("send upstream TCP DNS query")?;

        let mut len_buf = [0u8; 2];
        stream
            .read_exact(&mut len_buf)
            .await
            .context("recv upstream TCP DNS response length")?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        let mut resp = vec![0u8; resp_len];
        stream
            .read_exact(&mut resp)
            .await
            .context("recv upstream TCP DNS response")?;
        Ok::<_, anyhow::Error>(resp)
    })
    .await
    .context("upstream TCP DNS timeout")?
}

#[cfg(test)]
#[path = "tests/dns_proxy.rs"]
mod tests;
