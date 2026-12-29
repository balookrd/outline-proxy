// ClientHello parsing / JA4 / handshake helpers shared by the TLS test modules.
pub(crate) mod client_hello;
#[path = "transport_stream.rs"]
mod transport_stream;

use super::*;
use shadowsocks_crypto::CipherKind;
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UdpSocket};

#[tokio::test]
async fn tcp_writer_splits_large_aead_payload_into_multiple_chunks() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 128 * 1024];
        let mut total = 0usize;
        loop {
            let read = stream.read(&mut buf[total..]).await.unwrap();
            if read == 0 {
                break;
            }
            total += read;
        }
        total
    });

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (_reader_half, writer_half) = stream.into_split();
    let cipher = CipherKind::Chacha20IetfPoly1305;
    let master_key = cipher.derive_master_key("password").unwrap();
    let lifetime = UpstreamTransportGuard::new("test", "tcp");
    let mut writer =
        TcpShadowsocksWriter::connect_socket(writer_half, cipher, &master_key, lifetime).unwrap();
    let payload = vec![0x42; 40_000];

    writer.send_chunk(&payload).await.unwrap();
    writer.close().await.unwrap();

    let total = server.await.unwrap();
    assert!(total > payload.len());
}

#[tokio::test]
async fn udp_socket_transport_close_wakes_blocked_reader() {
    let transport = Arc::new(
        UdpCarrierTransport::from_socket(
            UdpSocket::bind(("127.0.0.1", 0)).await.unwrap(),
            CipherKind::Chacha20IetfPoly1305,
            "password",
            "test",
        )
        .unwrap(),
    );
    let reader_transport = Arc::clone(&transport);
    let read_task = tokio::spawn(async move { reader_transport.read_packet().await });

    transport.close().await.unwrap();

    let error = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        read_task.await.unwrap().unwrap_err()
    })
    .await
    .unwrap();
    assert!(format!("{error:#}").contains("udp transport closed"));
}

#[tokio::test]
async fn connect_tcp_socket_enables_nodelay() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (_stream, _) = listener.accept().await.unwrap();
    });

    let stream = connect_tcp_socket(addr, crate::SocketMark::default()).await.unwrap();
    assert!(stream.nodelay().unwrap());

    drop(stream);
    server.await.unwrap();
}

// ── XHTTP resume capability echo negotiation ──────────────────────────────────

/// Spawns an in-process h2 server that answers the XHTTP session-opening GET
/// with the requested capability echoes, then dials it via `connect_transport`
/// with the given resume request flags.
async fn dial_xhttp_h2_echoing(
    ack_prefix_requested: bool,
    symmetric_replay_requested: bool,
    echo_ack_prefix: bool,
    echo_symmetric_replay: bool,
) -> TransportStream {
    use bytes::Bytes;
    use http::{HeaderValue, Request, Response};
    use http_body_util::Empty;
    use hyper::body::Incoming;
    use hyper::server::conn::http2 as hyper_http2;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use url::Url;

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        let builder = hyper_http2::Builder::new(TokioExecutor::new());
        let _ = builder
            .serve_connection(
                TokioIo::new(stream),
                service_fn(move |_req: Request<Incoming>| async move {
                    let mut response = Response::new(Empty::<Bytes>::new());
                    if echo_ack_prefix {
                        response.headers_mut().insert(
                            crate::resumption::ACK_PREFIX_HEADER,
                            HeaderValue::from_static("1"),
                        );
                    }
                    if echo_symmetric_replay {
                        response.headers_mut().insert(
                            crate::resumption::SYMMETRIC_REPLAY_HEADER,
                            HeaderValue::from_static("1"),
                        );
                    }
                    Ok::<_, hyper::Error>(response)
                }),
            )
            .await;
    });

    let cache = DnsCache::default();
    let url = Url::parse(&format!("http://{addr}/xh?mode=packet-up")).unwrap();
    connect_transport(
        TransportDialOptions::new(&cache, &url, TransportMode::XhttpH2, "test_xhttp_echo")
            .with_resume(DialResumeOptions {
                ack_prefix_requested,
                symmetric_replay_requested,
                ..DialResumeOptions::default()
            }),
    )
    .await
    .expect("xhttp h2 dial to the echo server succeeds")
}

/// Equivalent of the removed WebSocket h2 capability-negotiation tests, on the
/// XHTTP carrier: the transport's `ack_prefix_advertised_by_server()` /
/// `symmetric_replay_advertised_by_server()` mirror the server's response echo
/// (gated on what the client advertised).
#[tokio::test]
async fn xhttp_ack_prefix_and_symmetric_replay_flip_on_server_echo() {
    // Server echoes both, client requested both → both accessors flip on.
    let echoed = dial_xhttp_h2_echoing(true, true, true, true).await;
    assert!(echoed.ack_prefix_advertised_by_server());
    assert!(echoed.symmetric_replay_advertised_by_server());
    drop(echoed);

    // Server stays silent → both stay off.
    let silent = dial_xhttp_h2_echoing(true, true, false, false).await;
    assert!(!silent.ack_prefix_advertised_by_server());
    assert!(!silent.symmetric_replay_advertised_by_server());
    drop(silent);

    // Client did not advertise → an echoing server confirms nothing.
    let unsolicited = dial_xhttp_h2_echoing(false, false, true, true).await;
    assert!(!unsolicited.ack_prefix_advertised_by_server());
    assert!(!unsolicited.symmetric_replay_advertised_by_server());
    drop(unsolicited);
}

// ── Measured browser request headers (shared by the header tests) ─────────────

/// Request kinds of [`measured_browser_headers`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MeasuredKind {
    FetchGet,
    FetchPost,
}

/// Authority, origin and referer every measured table is rendered for.
pub(crate) const MEASURED_AUTHORITY: &str = "example.test:8443";
pub(crate) const MEASURED_ORIGIN: &str = "https://example.test:8443";
/// `Content-Length` the tables are rendered with.
pub(crate) const MEASURED_CONTENT_LENGTH: &str = "4";

/// The request headers Chrome 156 / Firefox 159 sent on 2026-10-30 (macOS,
/// same-origin page; dumps in the plan's measurement notes), transcribed by
/// hand and rendered with `profile`'s own identity values. `h1 = true`
/// returns the names in the case the browser writes them on HTTP/1.1,
/// otherwise lowercase (h2). Two deliberate, documented differences from the
/// raw dumps, both decided in the plan: `Referer` is the site root (the
/// carrier has no page path) and the POST has no `Content-Type` (xhttp's
/// body is binary; the dump's `text/plain;charset=UTF-8` is a string body).
///
/// Chromium and Firefox were measured 2026-10-30; Safari 27.0.1 on
/// 2026-10-31 (its h3 is not measured and uses the h2 rows).
pub(crate) fn measured_browser_headers(
    profile: &crate::fingerprint_profile::Profile,
    kind: MeasuredKind,
    h1: bool,
) -> Vec<(String, String)> {
    use crate::fingerprint_profile::TlsFingerprint;
    let post = kind == MeasuredKind::FetchPost;
    let referer = format!("{MEASURED_ORIGIN}/");
    let ua = profile.user_agent;
    let al = profile.accept_language;
    let ae = profile.accept_encoding;
    // (h1 name, value, included)
    let rows: Vec<(&str, String, bool)> = match (profile.tls, kind, h1) {
        (TlsFingerprint::Chromium, _, true) => vec![
            ("Host", MEASURED_AUTHORITY.into(), true),
            ("Connection", "keep-alive".into(), true),
            ("Content-Length", MEASURED_CONTENT_LENGTH.into(), post),
            ("sec-ch-ua-platform", profile.sec_ch_ua_platform.unwrap().into(), true),
            ("User-Agent", ua.into(), true),
            ("sec-ch-ua", profile.sec_ch_ua.unwrap().into(), true),
            ("sec-ch-ua-mobile", profile.sec_ch_ua_mobile.unwrap().into(), true),
            ("Accept", "*/*".into(), true),
            ("Origin", MEASURED_ORIGIN.into(), post),
            ("Sec-Fetch-Site", "same-origin".into(), true),
            ("Sec-Fetch-Mode", "cors".into(), true),
            ("Sec-Fetch-Dest", "empty".into(), true),
            ("Referer", referer, true),
            ("Accept-Encoding", ae.into(), true),
            ("Accept-Language", al.into(), true),
        ],
        (TlsFingerprint::Chromium, _, false) => vec![
            ("content-length", MEASURED_CONTENT_LENGTH.into(), post),
            ("sec-ch-ua-platform", profile.sec_ch_ua_platform.unwrap().into(), true),
            ("user-agent", ua.into(), true),
            ("sec-ch-ua", profile.sec_ch_ua.unwrap().into(), true),
            ("sec-ch-ua-mobile", profile.sec_ch_ua_mobile.unwrap().into(), true),
            ("accept", "*/*".into(), true),
            ("origin", MEASURED_ORIGIN.into(), post),
            ("sec-fetch-site", "same-origin".into(), true),
            ("sec-fetch-mode", "cors".into(), true),
            ("sec-fetch-dest", "empty".into(), true),
            ("referer", referer, true),
            ("accept-encoding", ae.into(), true),
            ("accept-language", al.into(), true),
            ("priority", "u=1, i".into(), true),
        ],
        (TlsFingerprint::Firefox, _, true) => vec![
            ("Host", MEASURED_AUTHORITY.into(), true),
            ("User-Agent", ua.into(), true),
            ("Accept", "*/*".into(), true),
            ("Accept-Language", al.into(), true),
            ("Accept-Encoding", ae.into(), true),
            ("Referer", referer, true),
            ("Content-Length", MEASURED_CONTENT_LENGTH.into(), post),
            ("Origin", MEASURED_ORIGIN.into(), post),
            ("Connection", "keep-alive".into(), true),
            ("Sec-Fetch-Dest", "empty".into(), true),
            ("Sec-Fetch-Mode", "cors".into(), true),
            ("Sec-Fetch-Site", "same-origin".into(), true),
        ],
        (TlsFingerprint::Firefox, _, false) => vec![
            ("user-agent", ua.into(), true),
            ("accept", "*/*".into(), true),
            ("accept-language", al.into(), true),
            ("accept-encoding", ae.into(), true),
            ("referer", referer, true),
            ("content-length", MEASURED_CONTENT_LENGTH.into(), post),
            ("origin", MEASURED_ORIGIN.into(), post),
            ("sec-fetch-dest", "empty".into(), true),
            ("sec-fetch-mode", "cors".into(), true),
            ("sec-fetch-site", "same-origin".into(), true),
            ("te", "trailers".into(), true),
        ],
        // Safari 27.0.1 (2026-10-31): fetch GET and POST differ in order.
        (TlsFingerprint::Safari, MeasuredKind::FetchGet, true) => vec![
            ("Host", MEASURED_AUTHORITY.into(), true),
            ("Sec-Fetch-Dest", "empty".into(), true),
            ("User-Agent", ua.into(), true),
            ("Accept", "*/*".into(), true),
            ("Referer", referer, true),
            ("Sec-Fetch-Site", "same-origin".into(), true),
            ("Sec-Fetch-Mode", "cors".into(), true),
            ("Accept-Language", al.into(), true),
            ("Priority", "u=3, i".into(), true),
            ("Accept-Encoding", ae.into(), true),
            ("Connection", "keep-alive".into(), true),
        ],
        (TlsFingerprint::Safari, MeasuredKind::FetchGet, false) => vec![
            ("sec-fetch-dest", "empty".into(), true),
            ("user-agent", ua.into(), true),
            ("accept", "*/*".into(), true),
            ("referer", referer, true),
            ("sec-fetch-site", "same-origin".into(), true),
            ("sec-fetch-mode", "cors".into(), true),
            ("accept-language", al.into(), true),
            ("priority", "u=3, i".into(), true),
            ("accept-encoding", ae.into(), true),
        ],
        (TlsFingerprint::Safari, MeasuredKind::FetchPost, true) => vec![
            ("Host", MEASURED_AUTHORITY.into(), true),
            ("Accept", "*/*".into(), true),
            ("Origin", MEASURED_ORIGIN.into(), true),
            ("Sec-Fetch-Site", "same-origin".into(), true),
            ("Sec-Fetch-Mode", "cors".into(), true),
            ("User-Agent", ua.into(), true),
            ("Referer", referer, true),
            ("Sec-Fetch-Dest", "empty".into(), true),
            ("Content-Length", MEASURED_CONTENT_LENGTH.into(), true),
            ("Accept-Language", al.into(), true),
            ("Priority", "u=3, i".into(), true),
            ("Accept-Encoding", ae.into(), true),
            ("Connection", "keep-alive".into(), true),
        ],
        (TlsFingerprint::Safari, MeasuredKind::FetchPost, false) => vec![
            ("accept", "*/*".into(), true),
            ("origin", MEASURED_ORIGIN.into(), true),
            ("sec-fetch-site", "same-origin".into(), true),
            ("sec-fetch-mode", "cors".into(), true),
            ("user-agent", ua.into(), true),
            ("referer", referer, true),
            ("sec-fetch-dest", "empty".into(), true),
            ("content-length", MEASURED_CONTENT_LENGTH.into(), true),
            ("accept-language", al.into(), true),
            ("priority", "u=3, i".into(), true),
            ("accept-encoding", ae.into(), true),
        ],
    };
    rows.into_iter()
        .filter(|(_, _, included)| *included)
        .map(|(name, value, _)| {
            let name = if h1 { name.to_owned() } else { name.to_ascii_lowercase() };
            (name, value)
        })
        .collect()
}

/// Every profile of the catalog (all three families are measured).
pub(crate) fn measured_profiles() -> Vec<&'static crate::fingerprint_profile::Profile> {
    crate::fingerprint_profile::PROFILES.iter().collect()
}

/// `(lowercase name, value)` pairs in `HeaderMap` (= wire) order.
pub(crate) fn header_pairs(headers: &http::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(n, v)| (n.as_str().to_owned(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
        .collect()
}

/// [`measured_browser_headers`] with lowercase names (for `HeaderMap`
/// comparisons of an h1 table).
pub(crate) fn lowercased(rows: Vec<(String, String)>) -> Vec<(String, String)> {
    rows.into_iter().map(|(n, v)| (n.to_ascii_lowercase(), v)).collect()
}
