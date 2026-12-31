use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::net::UdpSocket;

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
    client.send_to(&q, proxy_addr).await.unwrap();
    let mut r = [0u8; 512];
    let (n, _) = client.recv_from(&mut r).await.unwrap();
    assert_eq!(r[n - 1], 0xCC);

    drop(silent);
    handle.abort();
}
