use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

use super::{DnsProxyConfig, is_uplink_host, parse_dns_qname, spawn_dns_proxy};

#[test]
fn parses_standard_dns_query_name() {
    let mut pkt = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    pkt.extend_from_slice(b"\x05edge1\x07example\x03com\x00\x00\x01\x00\x01");
    assert_eq!(parse_dns_qname(&pkt).as_deref(), Some("edge1.example.com"));
}

#[test]
fn rejects_truncated_dns_query() {
    assert_eq!(parse_dns_qname(&[0u8; 8]), None);
}

#[test]
fn matches_uplink_host_case_insensitively() {
    let uplinks = vec!["edge1.example.com".to_string()];
    assert!(is_uplink_host("EDGE1.EXAMPLE.COM.", &uplinks));
    assert!(!is_uplink_host("api.openai.com", &uplinks));
}

#[tokio::test]
async fn routes_uplink_queries_to_bootstrap_and_others_to_tunnel_dns() {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bootstrap_addr = bootstrap.local_addr().unwrap();
    let tunnel = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tunnel_addr = tunnel.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (len, peer) = bootstrap.recv_from(&mut buf).await.unwrap();
        let mut resp = buf[..len].to_vec();
        resp.push(0xAA);
        bootstrap.send_to(&resp, peer).await.unwrap();
    });
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (len, peer) = tunnel.recv_from(&mut buf).await.unwrap();
        let mut resp = buf[..len].to_vec();
        resp.push(0xBB);
        tunnel.send_to(&resp, peer).await.unwrap();
    });

    // Bind ephemeral port first to discover free port, or use spawn_dns_proxy on a bound port.
    let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = probe_sock.local_addr().unwrap();
    drop(probe_sock);

    let handle = spawn_dns_proxy(DnsProxyConfig {
        listen: proxy_addr,
        uplink_hosts: vec!["edge1.example.com".to_string()],
        bootstrap_dns: vec![bootstrap_addr],
        bypass_if_index: None,
        tunnel_dns: vec![tunnel_addr],
    })
    .await
    .unwrap();

    let client = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();

    let mut q1 = vec![0x11, 0x22, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    q1.extend_from_slice(b"\x05edge1\x07example\x03com\x00\x00\x01\x00\x01");
    client.send_to(&q1, proxy_addr).await.unwrap();
    let mut r1 = [0u8; 512];
    let (n1, _) = client.recv_from(&mut r1).await.unwrap();
    assert_eq!(r1[n1 - 1], 0xAA);

    let mut q2 = vec![0x33, 0x44, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    q2.extend_from_slice(b"\x03api\x06openai\x03com\x00\x00\x01\x00\x01");
    client.send_to(&q2, proxy_addr).await.unwrap();
    let mut r2 = [0u8; 512];
    let (n2, _) = client.recv_from(&mut r2).await.unwrap();
    assert_eq!(r2[n2 - 1], 0xBB);

    handle.abort();
}

#[tokio::test]
async fn falls_back_to_secondary_dns_when_primary_times_out() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let secondary = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let secondary_addr = secondary.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (len, peer) = secondary.recv_from(&mut buf).await.unwrap();
        let mut resp = buf[..len].to_vec();
        resp.push(0xCC);
        secondary.send_to(&resp, peer).await.unwrap();
    });

    let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = probe_sock.local_addr().unwrap();
    drop(probe_sock);

    let handle = spawn_dns_proxy(DnsProxyConfig {
        listen: proxy_addr,
        uplink_hosts: vec![],
        bootstrap_dns: vec![silent_addr, secondary_addr],
        bypass_if_index: None,
        tunnel_dns: vec![silent_addr, secondary_addr],
    })
    .await
    .unwrap();

    let client = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let mut q = vec![0x55, 0x66, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(b"\x03api\x06openai\x03com\x00\x00\x01\x00\x01");
    let started = std::time::Instant::now();
    client.send_to(&q, proxy_addr).await.unwrap();
    let mut r = [0u8; 512];
    let (n, _) = client.recv_from(&mut r).await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(r[n - 1], 0xCC);
    assert!(
        elapsed < std::time::Duration::from_millis(500),
        "a silent primary DNS server must not delay the secondary by the full upstream timeout: {elapsed:?}"
    );

    drop(silent);
    handle.abort();
}

#[tokio::test]
async fn public_nxdomain_does_not_override_slower_system_dns_answer() {
    let system = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let system_addr = system.local_addr().unwrap();
    let public = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let public_addr = public.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (len, peer) = system.recv_from(&mut buf).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        let mut resp = buf[..len].to_vec();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0;
        resp[7] = 1;
        resp.push(0xAA);
        system.send_to(&resp, peer).await.unwrap();
    });
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (len, peer) = public.recv_from(&mut buf).await.unwrap();
        let mut resp = buf[..len].to_vec();
        resp[2] = 0x81;
        resp[3] = 0x83;
        resp[6] = 0;
        resp[7] = 0;
        resp.push(0xEE);
        public.send_to(&resp, peer).await.unwrap();
    });

    let probe_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = probe_sock.local_addr().unwrap();
    drop(probe_sock);

    let handle = spawn_dns_proxy(DnsProxyConfig {
        listen: proxy_addr,
        uplink_hosts: vec!["edge1.example.com".to_string()],
        bootstrap_dns: vec![system_addr, public_addr],
        bypass_if_index: None,
        tunnel_dns: vec![system_addr, public_addr],
    })
    .await
    .unwrap();

    let client = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let mut q = vec![0x77, 0x88, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(b"\x05edge1\x07example\x03com\x00\x00\x01\x00\x01");
    client.send_to(&q, proxy_addr).await.unwrap();
    let mut r = [0u8; 512];
    let (n, _) = client.recv_from(&mut r).await.unwrap();
    assert_eq!(
        r[n - 1],
        0xAA,
        "public NXDOMAIN must not win over the system resolver's positive answer"
    );

    handle.abort();
}

#[tokio::test]
async fn serves_tcp_dns_queries_via_tcp_upstream() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut conn, _) = upstream.accept().await.unwrap();
        let mut len_buf = [0u8; 2];
        conn.read_exact(&mut len_buf).await.unwrap();
        let len = u16::from_be_bytes(len_buf) as usize;
        let mut req = vec![0u8; len];
        conn.read_exact(&mut req).await.unwrap();
        let mut resp = req;
        resp.push(0xDD);
        conn.write_all(&(resp.len() as u16).to_be_bytes()).await.unwrap();
        conn.write_all(&resp).await.unwrap();
    });

    let udp_probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = udp_probe.local_addr().unwrap();
    drop(udp_probe);

    let handle = spawn_dns_proxy(DnsProxyConfig {
        listen: proxy_addr,
        uplink_hosts: vec![],
        bootstrap_dns: vec![upstream_addr],
        bypass_if_index: None,
        tunnel_dns: vec![upstream_addr],
    })
    .await
    .unwrap();

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    let mut q = vec![0x77, 0x88, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(b"\x03api\x06openai\x03com\x00\x00\x01\x00\x01");
    client.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
    client.write_all(&q).await.unwrap();

    let mut len_buf = [0u8; 2];
    client.read_exact(&mut len_buf).await.unwrap();
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut resp = vec![0u8; len];
    client.read_exact(&mut resp).await.unwrap();
    assert_eq!(resp.last().copied(), Some(0xDD));

    handle.abort();
}
