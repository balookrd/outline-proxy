//! Integration tests for `[[endpoint]] kind = "owf"` on H2 and H3:
//! 1. Active probing & instant cookie fallback (H2 and H3 with `[http_fallback]`).
//! 2. Full TCP round-trip (accept marker, `OPEN_OK(Ok)` + `EarlyShaper` coalescing,
//!    half-close `FIN`, `ConnectRefused` + `PAD` + `END_STREAM`).
//! 3. Raw TLS record check on H2 (`HEADERS 200 OK` + `PAD` accept marker in one TLS record).

use std::{
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use axum::{
    Router,
    extract::Request,
    http::{HeaderMap, Method, StatusCode, header},
    response::IntoResponse,
    routing::any,
};
use bytes::{Buf, Bytes, BytesMut};
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use hyper::body::Frame;
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo},
};
use outline_wire::TargetAddr;
use outline_wire::owf::{
    ACCEPT_MARKER_MAX_LEN, ACCEPT_MARKER_MIN_LEN, AcceptMarkerCheck, DEFAULT_COOKIE_NAME,
    OwfAuthKey, OwfFrame, OwfOpenMode, OwfOpenStatus, OwfResetCode, OwfSecret, OwfStreamDecoder,
    compute_accept_tag, encode_cookie_token, encode_frame_into, verify_accept_marker_prefix,
};
use outline_wire::varint::encode_varint;
use rustls::pki_types::ServerName;
use sockudo_ws::{
    Config as H3WsConfig, Http3 as H3Transport, WebSocketServer as H3WebSocketServer,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};

use super::super::bootstrap::{serve_listener, serve_tcp_listener};
use super::super::endpoint_routes::{
    build_owf_user_pool, build_route_registry_with_owf, build_ss_user_pool, build_vless_user_pool,
};
use super::super::nat::{NatLimits, NatTable};
use super::super::outbound_filter::OutboundFilter;
use super::super::shutdown::ShutdownSignal;
use super::super::state::{RoutesSnapshot, UserKeySlice};
use super::super::transport::{HttpFallbackContext, XhttpRegistryLimits};
use super::super::{
    AuthPolicy, DnsCache, H3ServeCtx, Services, UdpServices, build_app, serve_h3_server,
};
use super::sni_fallback::{make_sample_config_with_tls, permissive_client_config};
use super::{build_test_state, sample_config, test_h3_client_config, test_h3_server_tls};
use crate::config::{
    BackendProto, EndpointConfig, EndpointKind, H3Alpn, HttpFallbackConfig, UserEntry,
};
use crate::metrics::Metrics;

const OWF_PATH: &str = "/api/v1/sync";

fn test_owf_secret() -> OwfSecret {
    OwfSecret::from_bytes([0x42; 32])
}

fn owf_endpoint(path: &str) -> EndpointConfig {
    EndpointConfig {
        path: path.to_owned(),
        kind: EndpointKind::Owf,
        padded: true,
        cookie_name: DEFAULT_COOKIE_NAME.to_owned(),
    }
}

fn owf_user(id: &str, secret: &OwfSecret) -> UserEntry {
    UserEntry {
        id: id.to_owned(),
        password: None,
        fwmark: None,
        method: None,
        vless_id: None,
        owf_secret: Some(secret.to_base64url()),
        enabled: Some(true),
        aliases: None,
    }
}

fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn fallback_ctx(
    backend_addr: SocketAddr,
    inbound_addr: SocketAddr,
    proto: BackendProto,
) -> Arc<HttpFallbackContext> {
    Arc::new(HttpFallbackContext {
        config: Arc::new(HttpFallbackConfig {
            backend_authority: backend_addr.to_string(),
            backend_proto: proto,
            apply_to_h1: true,
            apply_to_h3: true,
            proxy_protocol: None,
            request_timeout_secs: 5,
            add_x_forwarded_for: false,
            add_x_forwarded_proto: false,
            add_x_forwarded_host: false,
        }),
        tcp_inbound_listen: Some(inbound_addr),
        h3_inbound_listen: Some(inbound_addr),
        inbound_tls: false,
    })
}

async fn spawn_cover_site_h1() -> Result<SocketAddr> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let app = Router::new().fallback(any(|_req: Request| async {
        (
            StatusCode::NOT_FOUND,
            [("content-type", "text/html"), ("x-cover-marker", "owf-cover")],
            "<html>404 cover</html>",
        )
            .into_response()
    }));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(addr)
}

async fn spawn_cover_site_h2c() -> Result<SocketAddr> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(
                    |_req: hyper::Request<hyper::body::Incoming>| async {
                        let mut resp = hyper::Response::new(Full::new(Bytes::from_static(
                            b"<html>404 cover h2c</html>",
                        )));
                        *resp.status_mut() = StatusCode::NOT_FOUND;
                        resp.headers_mut().insert(
                            header::CONTENT_TYPE,
                            header::HeaderValue::from_static("text/html"),
                        );
                        resp.headers_mut().insert(
                            "x-cover-marker",
                            header::HeaderValue::from_static("owf-cover"),
                        );
                        Ok::<_, std::convert::Infallible>(resp)
                    },
                );
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    Ok(addr)
}

/// Spawns a TCP echo server that supports half-close (`FIN`):
/// reads until client EOF, echoes each chunk, then flushes a trailing `"tail"`
/// (when `send_tail_on_eof` is true) and closes its write half.
async fn spawn_echo_target(send_tail_on_eof: bool) -> Result<SocketAddr> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => {
                            if send_tail_on_eof {
                                let _ = sock.write_all(b"::tail").await;
                            }
                            let _ = sock.shutdown().await;
                            break;
                        },
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        },
                        Err(_) => break,
                    }
                }
            });
        }
    });
    Ok(addr)
}

#[derive(Debug, PartialEq, Eq)]
struct ObservableHttpResponse {
    status: StatusCode,
    headers: Vec<(String, String)>,
    body: Bytes,
}

fn normalize_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = headers
        .iter()
        .filter(|(name, _)| *name != header::DATE)
        .map(|(name, value)| {
            (name.as_str().to_owned(), value.to_str().unwrap_or_default().to_owned())
        })
        .collect();
    out.sort();
    out
}

async fn h2_send_probe(
    addr: SocketAddr,
    method: Method,
    path: &str,
    cookie_header: Option<&str>,
) -> Result<ObservableHttpResponse> {
    let stream = TcpStream::connect(addr).await?;
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(format!("http://localhost:{}{path}", addr.port()));
    if let Some(cookie) = cookie_header {
        builder = builder.header(header::COOKIE, cookie);
    }
    let req = builder.body(Empty::<Bytes>::new())?;
    let resp = sender.send_request(req).await?;
    let status = resp.status();
    let headers = normalize_headers(resp.headers());
    let body = resp.into_body().collect().await?.to_bytes();
    Ok(ObservableHttpResponse { status, headers, body })
}

async fn h1_send_probe(
    addr: SocketAddr,
    method: Method,
    path: &str,
    cookie_header: Option<&str>,
) -> Result<ObservableHttpResponse> {
    let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
    let mut builder = hyper::Request::builder()
        .method(method)
        .uri(format!("http://localhost:{}{path}", addr.port()))
        .header(header::HOST, format!("localhost:{}", addr.port()));
    if let Some(cookie) = cookie_header {
        builder = builder.header(header::COOKIE, cookie);
    }
    let req = builder.body(Empty::<Bytes>::new())?;
    let resp = client.request(req).await?;
    let status = resp.status();
    let headers = normalize_headers(resp.headers());
    let body = resp.into_body().collect().await?.to_bytes();
    Ok(ObservableHttpResponse { status, headers, body })
}

async fn h3_send_probe(
    send_request: &mut h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    method: Method,
    uri: &str,
    cookie_header: Option<&str>,
) -> Result<ObservableHttpResponse> {
    let mut builder = hyper::Request::builder().method(method).uri(uri);
    if let Some(cookie) = cookie_header {
        builder = builder.header(header::COOKIE, cookie);
    }
    let req = builder.body(())?;
    let mut stream = send_request.send_request(req).await?;
    stream.finish().await?;
    let resp = stream.recv_response().await?;
    let status = resp.status();
    let headers = normalize_headers(resp.headers());
    let mut body = BytesMut::new();
    while let Some(mut chunk) = stream.recv_data().await? {
        while chunk.has_remaining() {
            let s = chunk.chunk();
            body.extend_from_slice(s);
            let len = s.len();
            chunk.advance(len);
        }
    }
    Ok(ObservableHttpResponse { status, headers, body: body.freeze() })
}

#[tokio::test]
async fn owf_active_probing_h2_and_h1_returns_cover_site() -> Result<()> {
    let cover_addr = spawn_cover_site_h1().await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);

    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let (routes, services, auth) = build_test_state(
        &config,
        Metrics::new(&config),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let fb = fallback_ctx(cover_addr, addr, BackendProto::H1);
    let app = build_app(routes, services, auth, Some(fb), None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let baseline_h2 = h2_send_probe(addr, Method::GET, "/unknown-path", None).await?;
    assert_eq!(baseline_h2.status, StatusCode::NOT_FOUND);
    assert_eq!(baseline_h2.body.as_ref(), b"<html>404 cover</html>");

    let authority = format!("localhost:{}", addr.port());
    let now = now_unix_sec();
    let bad_cookie = "sid=not-valid-base64url";
    let wrong_auth_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, [1; 8], now as u32, "other.example:443", OWF_PATH)
    );
    let wrong_path_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, [2; 8], now as u32, &authority, "/other/path")
    );
    let expired_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, [3; 8], (now - 305) as u32, &authority, OWF_PATH)
    );

    // H2 probes: no cookie, bad cookie, wrong authority, wrong base_path, expired ts_sec, GET
    for (method, cookie) in [
        (Method::POST, None),
        (Method::POST, Some(bad_cookie)),
        (Method::POST, Some(wrong_auth_cookie.as_str())),
        (Method::POST, Some(wrong_path_cookie.as_str())),
        (Method::POST, Some(expired_cookie.as_str())),
        (Method::GET, None),
    ] {
        let resp = h2_send_probe(addr, method.clone(), OWF_PATH, cookie).await?;
        assert!(
            !resp
                .headers
                .iter()
                .any(|(n, _)| n == "x-padding" || n.starts_with("x-outline-")),
            "H2 probe ({method}, {cookie:?}) leaked header: {:?}",
            resp.headers
        );
        assert_eq!(
            resp, baseline_h2,
            "H2 probe ({method}, {cookie:?}) differed from /unknown-path"
        );
    }

    // HTTP/1.1 POST even with a valid cookie must fall back to cover-site
    let valid_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, [4; 8], now as u32, &authority, OWF_PATH)
    );
    let baseline_h1 = h1_send_probe(addr, Method::GET, "/unknown-path", None).await?;
    let h1_post = h1_send_probe(addr, Method::POST, OWF_PATH, Some(&valid_cookie)).await?;
    assert_eq!(
        h1_post, baseline_h1,
        "HTTP/1.1 POST on OWF endpoint differed from /unknown-path"
    );

    server.abort();
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn owf_active_probing_h3_returns_cover_site() -> Result<()> {
    let cover_addr = spawn_cover_site_h2c().await?;
    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let h3_server =
        H3WebSocketServer::<H3Transport>::bind(server_addr, tls_config, H3WsConfig::default())
            .await?;
    let addr = h3_server.local_addr()?;

    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);
    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let (routes, services, auth) = build_test_state(
        &config,
        Metrics::new(&config),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let fb = fallback_ctx(cover_addr, addr, BackendProto::H2);
    let server_task = tokio::spawn(async move {
        serve_h3_server(
            h3_server,
            H3ServeCtx {
                udp_datagrams: true,
                routes,
                services,
                auth,
                alpn: Arc::from(vec![H3Alpn::H3].into_boxed_slice()),
                http_fallback: Some(fb),
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(cert_der)?);
    let conn = endpoint.connect(addr, "localhost")?.await?;
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
    let driver_task =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let base = format!("https://localhost:{}", addr.port());
    let baseline =
        h3_send_probe(&mut send_req, Method::GET, &format!("{base}/unknown-path"), None).await?;
    assert_eq!(baseline.status, StatusCode::NOT_FOUND);
    assert_eq!(baseline.body.as_ref(), b"<html>404 cover h2c</html>");

    let authority = format!("localhost:{}", addr.port());
    let now = now_unix_sec();
    let wrong_auth_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, [1; 8], now as u32, "other.example:443", OWF_PATH)
    );
    let wrong_path_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, [2; 8], now as u32, &authority, "/other/path")
    );
    let expired_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, [3; 8], (now - 305) as u32, &authority, OWF_PATH)
    );

    for (method, cookie) in [
        (Method::POST, None),
        (Method::POST, Some("sid=bad")),
        (Method::POST, Some(wrong_auth_cookie.as_str())),
        (Method::POST, Some(wrong_path_cookie.as_str())),
        (Method::POST, Some(expired_cookie.as_str())),
        (Method::GET, None),
    ] {
        let resp =
            h3_send_probe(&mut send_req, method.clone(), &format!("{base}{OWF_PATH}"), cookie)
                .await?;
        assert!(
            !resp
                .headers
                .iter()
                .any(|(n, _)| n == "x-padding" || n.starts_with("x-outline-")),
            "H3 probe ({method}, {cookie:?}) leaked header: {:?}",
            resp.headers
        );
        assert_eq!(resp, baseline, "H3 probe ({method}, {cookie:?}) differed from /unknown-path");
    }

    drop(send_req);
    driver_task.abort();
    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[tokio::test]
async fn owf_h2_tcp_round_trip_half_close_and_connect_refused() -> Result<()> {
    let echo_addr = spawn_echo_target(true).await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);

    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let (routes, services, auth) = build_test_state(
        &config,
        Metrics::new(&config),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let app = build_app(routes, services, auth, None, None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    // 1. Successful echo + half-close FIN
    let stream = TcpStream::connect(addr).await?;
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let authority = format!("localhost:{}", addr.port());
    let nonce = [0x11u8; 8];
    let cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, nonce, now_unix_sec() as u32, &authority, OWF_PATH)
    );
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(16);
    let body = axum::body::Body::new(StreamBody::new(Box::pin(futures_util::stream::unfold(
        rx,
        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
    ))));
    let req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{authority}{OWF_PATH}"))
        .header(header::COOKIE, &cookie)
        .body(body)?;

    let mut initial = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_addr.port()),
            home_affinity: None,
        }),
        &mut initial,
    );
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"hello-owf")), &mut initial);
    tx.send(Ok(Frame::data(initial.freeze()))).await.unwrap();

    let mut resp = sender.send_request(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(header::SERVER).and_then(|v| v.to_str().ok()), Some("Caddy"));
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );
    assert!(!resp.headers().contains_key("x-padding"));

    // First frame must be accept-marker PAD (16..=63 B) with valid accept_tag
    let first_chunk = resp.frame().await.expect("accept marker frame")?.into_data().unwrap();
    let expected_tag = compute_accept_tag(&auth_key, &nonce);
    let consumed = match verify_accept_marker_prefix(&first_chunk, &expected_tag) {
        AcceptMarkerCheck::Verified { consumed } => consumed,
        other => panic!("expected verified accept marker, got {other:?}"),
    };
    let marker_body_len = consumed - 2;
    assert!((ACCEPT_MARKER_MIN_LEN..=ACCEPT_MARKER_MAX_LEN).contains(&marker_body_len));

    let mut dec_buf = BytesMut::from(&first_chunk[consumed..]);
    let mut decoder = OwfStreamDecoder::new();
    let mut got_open_ok = false;
    let mut echo_payload = Vec::new();
    let mut got_fin = false;

    // Send client FIN right after reading OPEN_OK + first echo chunk
    let mut fin_sent = false;
    while !got_fin {
        while let Some(frame) = decoder.decode(&mut dec_buf)? {
            match frame {
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(ok.status, OwfOpenStatus::Ok);
                    got_open_ok = true;
                },
                OwfFrame::Data(d) => {
                    echo_payload.extend_from_slice(&d);
                    if !fin_sent && echo_payload == b"hello-owf" {
                        let mut fin_buf = BytesMut::new();
                        encode_frame_into(&OwfFrame::Fin, &mut fin_buf);
                        tx.send(Ok(Frame::data(fin_buf.freeze()))).await.unwrap();
                        drop(tx.clone());
                        fin_sent = true;
                    }
                },
                OwfFrame::Pad(_) => {},
                OwfFrame::Fin => {
                    got_fin = true;
                    break;
                },
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        if got_fin {
            break;
        }
        match resp.frame().await {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    // Check that OPEN_OK(Ok) was coalesced with the first echo DATA in one frame
                    if !got_open_ok && dec_buf.is_empty() {
                        let mut probe = BytesMut::from(&data[..]);
                        let mut pdec = OwfStreamDecoder::new();
                        let mut frames = Vec::new();
                        while let Some(f) = pdec.decode(&mut probe)? {
                            frames.push(f);
                        }
                        assert!(
                            frames.iter().any(|f| matches!(f, OwfFrame::OpenOk(_)))
                                && frames.iter().any(|f| matches!(f, OwfFrame::Data(_))),
                            "OPEN_OK(Ok) must be coalesced with first echo response, got: {frames:?}"
                        );
                    }
                    dec_buf.extend_from_slice(&data);
                }
            },
            Some(Err(e)) => return Err(e.into()),
            None => break,
        }
    }
    assert!(got_open_ok);
    assert!(got_fin);
    assert_eq!(echo_payload, b"hello-owf::tail");
    drop(tx);

    // 2. Closed port -> OPEN_OK(ConnectRefused) + PAD + END_STREAM
    let closed_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let closed_addr = closed_listener.local_addr()?;
    drop(closed_listener);

    let (tx2, rx2) = mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(4);
    let body2 = axum::body::Body::new(StreamBody::new(Box::pin(futures_util::stream::unfold(
        rx2,
        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
    ))));
    let req2 = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{authority}{OWF_PATH}"))
        .header(header::COOKIE, &cookie)
        .body(body2)?;
    let mut open2 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, closed_addr.port()),
            home_affinity: None,
        }),
        &mut open2,
    );
    tx2.send(Ok(Frame::data(open2.freeze()))).await.unwrap();

    let mut resp2 = sender.send_request(req2).await?;
    assert_eq!(resp2.status(), StatusCode::OK);
    let mut body2_bytes = BytesMut::new();
    while let Some(frame) = resp2.frame().await {
        if let Ok(data) = frame?.into_data() {
            body2_bytes.extend_from_slice(&data);
        }
    }
    let consumed2 = match verify_accept_marker_prefix(&body2_bytes, &expected_tag) {
        AcceptMarkerCheck::Verified { consumed } => consumed,
        other => panic!("expected verified marker, got {other:?}"),
    };
    let mut tail2 = BytesMut::from(&body2_bytes[consumed2..]);
    let mut dec2 = OwfStreamDecoder::new();
    let f1 = dec2.decode(&mut tail2)?.expect("OPEN_OK(ConnectRefused)");
    assert!(matches!(
        f1,
        OwfFrame::OpenOk(ref ok) if ok.status == OwfOpenStatus::ConnectRefused
    ));
    let f2 = dec2.decode(&mut tail2)?.expect("trailing PAD");
    assert!(matches!(f2, OwfFrame::Pad(len) if (40..=160).contains(&len)));
    assert!(dec2.decode(&mut tail2)?.is_none());

    drop(tx2);
    server.abort();
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn owf_h3_tcp_round_trip_half_close_and_connect_refused() -> Result<()> {
    let echo_addr = spawn_echo_target(true).await?;
    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let h3_server =
        H3WebSocketServer::<H3Transport>::bind(server_addr, tls_config, H3WsConfig::default())
            .await?;
    let addr = h3_server.local_addr()?;

    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);
    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let (routes, services, auth) = build_test_state(
        &config,
        Metrics::new(&config),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let server_task = tokio::spawn(async move {
        serve_h3_server(
            h3_server,
            H3ServeCtx {
                udp_datagrams: true,
                routes,
                services,
                auth,
                alpn: Arc::from(vec![H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(cert_der)?);
    let conn = endpoint.connect(addr, "localhost")?.await?;
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
    let driver_task =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let authority = format!("localhost:{}", addr.port());
    let nonce = [0x22u8; 8];
    let cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, nonce, now_unix_sec() as u32, &authority, OWF_PATH)
    );
    let req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("https://{authority}{OWF_PATH}"))
        .header(header::COOKIE, &cookie)
        .body(())?;
    let mut stream = send_req.send_request(req).await?;

    let mut initial = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_addr.port()),
            home_affinity: None,
        }),
        &mut initial,
    );
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"hello-h3")), &mut initial);
    stream.send_data(initial.freeze()).await?;

    let resp = stream.recv_response().await?;
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().contains_key(header::DATE), "H3 200 OK must include Date header");
    assert_eq!(resp.headers().get(header::SERVER).and_then(|v| v.to_str().ok()), Some("Caddy"));
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );

    let expected_tag = compute_accept_tag(&auth_key, &nonce);
    let mut dec_buf = BytesMut::new();
    let mut marker_verified = false;
    let mut decoder = OwfStreamDecoder::new();
    let mut got_open_ok = false;
    let mut echo_payload = Vec::new();
    let mut got_fin = false;
    let mut fin_sent = false;

    while !got_fin {
        let Some(mut chunk) = stream.recv_data().await? else {
            break;
        };
        while chunk.has_remaining() {
            let s = chunk.chunk();
            dec_buf.extend_from_slice(s);
            let len = s.len();
            chunk.advance(len);
        }
        if !marker_verified {
            match verify_accept_marker_prefix(&dec_buf, &expected_tag) {
                AcceptMarkerCheck::NeedMore => continue,
                AcceptMarkerCheck::Verified { consumed } => {
                    let _ = dec_buf.split_to(consumed);
                    marker_verified = true;
                },
                AcceptMarkerCheck::Rejected => panic!("accept marker rejected"),
            }
        }
        while let Some(frame) = decoder.decode(&mut dec_buf)? {
            match frame {
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(ok.status, OwfOpenStatus::Ok);
                    got_open_ok = true;
                },
                OwfFrame::Data(d) => {
                    echo_payload.extend_from_slice(&d);
                    if !fin_sent && echo_payload == b"hello-h3" {
                        let mut fin_buf = BytesMut::new();
                        encode_frame_into(&OwfFrame::Fin, &mut fin_buf);
                        stream.send_data(fin_buf.freeze()).await?;
                        stream.finish().await?;
                        fin_sent = true;
                    }
                },
                OwfFrame::Pad(_) => {},
                OwfFrame::Fin => {
                    got_fin = true;
                    break;
                },
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    }
    assert!(marker_verified);
    assert!(got_open_ok);
    assert!(got_fin);
    assert_eq!(echo_payload, b"hello-h3::tail");

    drop(send_req);
    driver_task.abort();
    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

/// Wraps a `TcpStream` to count TLS Application Data (`0x17`) records received
/// from the server after the test marks `recording = true`.
struct TlsRecordSpy {
    inner: TcpStream,
    recording: Arc<Mutex<bool>>,
    app_record_sizes: Arc<Mutex<Vec<usize>>>,
    parse_buf: Vec<u8>,
}

impl AsyncRead for TlsRecordSpy {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let newly_read = &buf.filled()[before..];
            if *self.recording.lock().unwrap() && !newly_read.is_empty() {
                self.parse_buf.extend_from_slice(newly_read);
                let mut offset = 0usize;
                while offset + 5 <= self.parse_buf.len() {
                    let rec_type = self.parse_buf[offset];
                    let rec_len = u16::from_be_bytes([
                        self.parse_buf[offset + 3],
                        self.parse_buf[offset + 4],
                    ]) as usize;
                    if offset + 5 + rec_len > self.parse_buf.len() {
                        break;
                    }
                    if rec_type == 0x17 {
                        self.app_record_sizes.lock().unwrap().push(rec_len);
                    }
                    offset += 5 + rec_len;
                }
                if offset > 0 {
                    self.parse_buf.drain(..offset);
                }
            }
        }
        poll
    }
}

impl AsyncWrite for TlsRecordSpy {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[tokio::test]
async fn owf_h2_headers_and_accept_marker_share_single_tls_record() -> Result<()> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let (mut config, _cert_path, _key_path) = make_sample_config_with_tls(addr)?;
    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];

    let metrics = Metrics::new(&config);
    let (routes, services, auth) = build_test_state(
        &config,
        Arc::clone(&metrics),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let app = build_app(routes, services, auth, None, None);
    let server = tokio::spawn(async move {
        serve_tcp_listener(listener, app, Arc::new(config), None, metrics, ShutdownSignal::never())
            .await
    });
    tokio::time::sleep(Duration::from_millis(20)).await;

    let mut client_cfg = permissive_client_config();
    client_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

    let tcp = TcpStream::connect(addr).await?;
    let recording = Arc::new(Mutex::new(false));
    let app_record_sizes = Arc::new(Mutex::new(Vec::new()));
    let spy = TlsRecordSpy {
        inner: tcp,
        recording: Arc::clone(&recording),
        app_record_sizes: Arc::clone(&app_record_sizes),
        parse_buf: Vec::new(),
    };
    let tls = connector
        .connect(ServerName::try_from("localhost")?.to_owned(), spy)
        .await?;

    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    // Let TLS 1.3 NewSessionTicket / initial SETTINGS settle before recording.
    tokio::time::sleep(Duration::from_millis(30)).await;
    *recording.lock().unwrap() = true;

    let authority = format!("localhost:{}", addr.port());
    let nonce = [0x33u8; 8];
    let cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, nonce, now_unix_sec() as u32, &authority, OWF_PATH)
    );
    let (_tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(4);
    let body = StreamBody::new(Box::pin(futures_util::stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    })));
    let req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("https://{authority}{OWF_PATH}"))
        .header(header::COOKIE, &cookie)
        .body(body)?;

    // Do NOT send OPEN yet: only 200 OK + accept marker should arrive immediately.
    let mut resp = sender.send_request(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let marker = resp.frame().await.expect("accept marker")?.into_data().unwrap();
    let expected_tag = compute_accept_tag(&auth_key, &nonce);
    assert!(matches!(
        verify_accept_marker_prefix(&marker, &expected_tag),
        AcceptMarkerCheck::Verified { .. }
    ));

    let sizes = app_record_sizes.lock().unwrap().clone();
    assert_eq!(
        sizes.len(),
        1,
        "HEADERS (200 OK) and PAD accept marker must arrive in a single TLS record, got {sizes:?}"
    );

    server.abort();
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn server_closes_upstream_immediately_when_client_aborts_before_open_ok() -> Result<()> {
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_addr = target_listener.local_addr()?;
    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let Ok((mut sock, _)) = target_listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 64];
        loop {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = eof_tx.send(());
                    break;
                },
                Ok(_) => {},
            }
        }
    });

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);
    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let (routes, services, auth) = build_test_state(
        &config,
        Metrics::new(&config),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let app = build_app(routes, services, auth, None, None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let stream = TcpStream::connect(addr).await?;
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let authority = format!("localhost:{}", addr.port());
    let nonce = [0x44u8; 8];
    let cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, nonce, now_unix_sec() as u32, &authority, OWF_PATH)
    );
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(8);
    let body = axum::body::Body::new(StreamBody::new(Box::pin(futures_util::stream::unfold(
        rx,
        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
    ))));
    let req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{authority}{OWF_PATH}"))
        .header(header::COOKIE, &cookie)
        .body(body)?;

    let mut initial = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
        }),
        &mut initial,
    );
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"silent-target-req")), &mut initial);
    tx.send(Ok(Frame::data(initial.freeze()))).await.unwrap();

    let mut resp = sender.send_request(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let _marker = resp.frame().await.expect("accept marker")?.into_data().unwrap();

    // Abort the request body WITHOUT sending OwfFrame::Fin while server is in
    // the 1500ms FIRST_RESPONSE_HOLD_WITH_DATA window.
    tokio::time::sleep(Duration::from_millis(30)).await;
    drop(tx);

    // Target socket must see EOF AND server must terminate the response stream
    // immediately without waiting for the 1500ms hold window or sending OPEN_OK.
    let closed_in_time = tokio::time::timeout(Duration::from_millis(300), eof_rx).await;
    assert!(
        closed_in_time.is_ok(),
        "server leaked/held upstream socket past 300ms after client aborted before OPEN_OK"
    );
    let resp_tail = tokio::time::timeout(Duration::from_millis(300), async {
        let mut payload = Vec::new();
        while let Some(frame) = resp.frame().await {
            match frame {
                Ok(f) => {
                    if let Ok(d) = f.into_data() {
                        payload.extend_from_slice(&d);
                    }
                },
                Err(e) => return Err(e),
            }
        }
        Ok(payload)
    })
    .await;
    assert!(
        matches!(resp_tail, Ok(Ok(ref b)) if b.is_empty()) || matches!(resp_tail, Ok(Err(_))),
        "server must abort session immediately without waiting 1500ms or sending OPEN_OK, got: {resp_tail:?}"
    );

    server.abort();
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn server_closes_upstream_when_client_ends_stream_without_fin_after_open_ok() -> Result<()> {
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_addr = target_listener.local_addr()?;
    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let Ok((mut sock, _)) = target_listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 64];
        let _ = sock.read(&mut buf).await;
        let _ = sock.write_all(b"target-banner").await;
        loop {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = eof_tx.send(());
                    break;
                },
                Ok(_) => {},
            }
        }
    });

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);
    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let (routes, services, auth) = build_test_state(
        &config,
        Metrics::new(&config),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let app = build_app(routes, services, auth, None, None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let stream = TcpStream::connect(addr).await?;
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let authority = format!("localhost:{}", addr.port());
    let nonce = [0x45u8; 8];
    let cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, nonce, now_unix_sec() as u32, &authority, OWF_PATH)
    );
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(8);
    let body = axum::body::Body::new(StreamBody::new(Box::pin(futures_util::stream::unfold(
        rx,
        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
    ))));
    let req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{authority}{OWF_PATH}"))
        .header(header::COOKIE, &cookie)
        .body(body)?;

    let mut initial = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
        }),
        &mut initial,
    );
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"hello")), &mut initial);
    tx.send(Ok(Frame::data(initial.freeze()))).await.unwrap();

    let mut resp = sender.send_request(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let first = resp.frame().await.expect("accept marker")?.into_data().unwrap();
    let expected_tag = compute_accept_tag(&auth_key, &nonce);
    let consumed = match verify_accept_marker_prefix(&first, &expected_tag) {
        AcceptMarkerCheck::Verified { consumed } => consumed,
        other => panic!("expected verified marker, got {other:?}"),
    };
    let mut dec_buf = BytesMut::from(&first[consumed..]);
    let mut decoder = OwfStreamDecoder::new();
    let mut got_open_ok = false;
    while !got_open_ok {
        while let Some(frame) = decoder.decode(&mut dec_buf)? {
            if let OwfFrame::OpenOk(ok) = frame {
                assert_eq!(ok.status, OwfOpenStatus::Ok);
                got_open_ok = true;
            }
        }
        if !got_open_ok {
            let chunk = resp.frame().await.expect("open_ok")?.into_data().unwrap();
            dec_buf.extend_from_slice(&chunk);
        }
    }

    // End uplink stream WITHOUT OwfFrame::Fin.
    drop(tx);
    let closed_in_time = tokio::time::timeout(Duration::from_millis(500), eof_rx).await;
    assert!(
        closed_in_time.is_ok(),
        "server must close upstream on abrupt END_STREAM without FIN"
    );
    // Downlink must also terminate without sending OwfFrame::Fin (not hang indefinitely on tcp_read).
    let tail_res = tokio::time::timeout(Duration::from_millis(500), async {
        let mut payload = Vec::new();
        while let Some(frame) = resp.frame().await {
            match frame {
                Ok(f) => {
                    if let Ok(d) = f.into_data() {
                        payload.extend_from_slice(&d);
                    }
                },
                Err(e) => return Err(e),
            }
        }
        Ok(payload)
    })
    .await;
    assert!(
        matches!(tail_res, Ok(Ok(ref b)) if b.is_empty()) || matches!(tail_res, Ok(Err(_))),
        "server response stream must terminate without hanging or sending FIN, got: {tail_res:?}"
    );

    server.abort();
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn server_sends_protocol_error_reset_on_invalid_pre_open_frame_and_data_after_fin()
-> Result<()> {
    let echo_addr = spawn_echo_target(false).await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);
    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let (routes, services, auth) = build_test_state(
        &config,
        Metrics::new(&config),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let app = build_app(routes, services, auth, None, None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let stream = TcpStream::connect(addr).await?;
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let authority = format!("localhost:{}", addr.port());

    // Case 1: DATA before OPEN -> RESET(ProtocolError).
    let nonce1 = [0x51u8; 8];
    let cookie1 = format!(
        "sid={}",
        encode_cookie_token(&auth_key, nonce1, now_unix_sec() as u32, &authority, OWF_PATH)
    );
    let (tx1, rx1) = mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(4);
    let body1 = axum::body::Body::new(StreamBody::new(Box::pin(futures_util::stream::unfold(
        rx1,
        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
    ))));
    let req1 = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{authority}{OWF_PATH}"))
        .header(header::COOKIE, &cookie1)
        .body(body1)?;
    let mut bad_pre_open = BytesMut::new();
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"oops")), &mut bad_pre_open);
    tx1.send(Ok(Frame::data(bad_pre_open.freeze()))).await.unwrap();
    drop(tx1);

    let mut resp1 = sender.send_request(req1).await?;
    assert_eq!(resp1.status(), StatusCode::OK);
    let mut buf1 = BytesMut::new();
    while let Some(frame) = resp1.frame().await {
        if let Ok(d) = frame?.into_data() {
            buf1.extend_from_slice(&d);
        }
    }
    let tag1 = compute_accept_tag(&auth_key, &nonce1);
    let consumed1 = match verify_accept_marker_prefix(&buf1, &tag1) {
        AcceptMarkerCheck::Verified { consumed } => consumed,
        other => panic!("expected verified marker, got {other:?}"),
    };
    let mut tail1 = BytesMut::from(&buf1[consumed1..]);
    let mut dec1 = OwfStreamDecoder::new();
    assert_eq!(
        dec1.decode(&mut tail1)?,
        Some(OwfFrame::Reset(outline_wire::owf::OwfResetCode::ProtocolError)),
        "DATA before OPEN must emit RESET(ProtocolError)"
    );

    // Case 2: FIN followed by DATA in the same chunk -> RESET(ProtocolError).
    let nonce2 = [0x52u8; 8];
    let cookie2 = format!(
        "sid={}",
        encode_cookie_token(&auth_key, nonce2, now_unix_sec() as u32, &authority, OWF_PATH)
    );
    let (tx2, rx2) = mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(8);
    let body2 = axum::body::Body::new(StreamBody::new(Box::pin(futures_util::stream::unfold(
        rx2,
        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
    ))));
    let req2 = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{authority}{OWF_PATH}"))
        .header(header::COOKIE, &cookie2)
        .body(body2)?;
    let mut open_and_data = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_addr.port()),
            home_affinity: None,
        }),
        &mut open_and_data,
    );
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"ping")), &mut open_and_data);
    tx2.send(Ok(Frame::data(open_and_data.freeze()))).await.unwrap();

    let mut resp2 = sender.send_request(req2).await?;
    assert_eq!(resp2.status(), StatusCode::OK);
    let tag2 = compute_accept_tag(&auth_key, &nonce2);
    let mut buf2 = BytesMut::new();
    let mut marker2_ok = false;
    let mut dec2 = OwfStreamDecoder::new();
    let mut got_open_ok2 = false;
    while !got_open_ok2 {
        let chunk = resp2.frame().await.expect("chunk")?.into_data().unwrap();
        buf2.extend_from_slice(&chunk);
        if !marker2_ok
            && let AcceptMarkerCheck::Verified { consumed } =
                verify_accept_marker_prefix(&buf2, &tag2)
        {
            let _ = buf2.split_to(consumed);
            marker2_ok = true;
        }
        if marker2_ok {
            while let Some(f) = dec2.decode(&mut buf2)? {
                if matches!(f, OwfFrame::OpenOk(_)) {
                    got_open_ok2 = true;
                }
            }
        }
    }

    // Now send FIN + DATA coalesced in a single chunk.
    let mut fin_then_data = BytesMut::new();
    encode_frame_into(&OwfFrame::Fin, &mut fin_then_data);
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"smuggled")), &mut fin_then_data);
    tx2.send(Ok(Frame::data(fin_then_data.freeze()))).await.unwrap();

    let mut got_reset = false;
    while let Some(frame) = resp2.frame().await {
        if let Ok(d) = frame?.into_data() {
            buf2.extend_from_slice(&d);
            while let Some(f) = dec2.decode(&mut buf2)? {
                if matches!(f, OwfFrame::Reset(outline_wire::owf::OwfResetCode::ProtocolError)) {
                    got_reset = true;
                    break;
                }
            }
            if got_reset {
                break;
            }
        }
    }
    assert!(got_reset, "FIN + DATA in one chunk must emit RESET(ProtocolError)");

    drop(tx2);
    server.abort();
    let _ = server.await;
    Ok(())
}

#[test]
fn map_connect_error_maps_socket_timeout_to_connect_timeout() {
    let io_timeout =
        anyhow::Error::new(std::io::Error::new(std::io::ErrorKind::TimedOut, "connect timed out"));
    assert_eq!(
        super::super::transport::map_owf_connect_error(&io_timeout),
        OwfOpenStatus::ConnectTimeout
    );

    let msg_timeout = anyhow::anyhow!("tcp connect timed out after 5s for 198.51.100.1:443");
    assert_eq!(
        super::super::transport::map_owf_connect_error(&msg_timeout),
        OwfOpenStatus::ConnectTimeout
    );
}

#[tokio::test]
async fn owf_bidirectional_idle_session_survives_past_half_close_idle_window() -> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};
    use outline_wire::owf::OwfResetCode;

    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_addr = target_listener.local_addr()?;
    let (target_accepted_tx, target_accepted_rx) = tokio::sync::oneshot::channel::<TcpStream>();
    let _target_srv = tokio::spawn(async move {
        if let Ok((sock, _)) = target_listener.accept().await {
            let _ = target_accepted_tx.send(sock);
        }
    });

    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let secret = test_owf_secret();
    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let (_routes, services, _auth) = build_test_state(
        &config,
        Metrics::new(&config),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let user = OwfUser::from_entry(&config.users[0])?.expect("owf user");

    let (uplink_tx, mut uplink_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let uplink_stream = futures_util::stream::poll_fn(move |cx| uplink_rx.poll_recv(cx));
    let uplink =
        OwfUplinkSource::H2(axum::body::Body::from_stream(uplink_stream).into_data_stream());
    let (downlink_tx, mut downlink_rx) = mpsc::channel::<Bytes>(16);
    let sink = OwfDownlinkSink::H2(downlink_tx);

    let session_task = tokio::spawn(run_owf_session(
        uplink,
        sink,
        services,
        user,
        "127.0.0.1:40000".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));

    let mut initial = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
        }),
        &mut initial,
    );
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"ping")), &mut initial);
    uplink_tx.send(Ok(initial.freeze())).await.unwrap();

    let mut target_sock = tokio::time::timeout(Duration::from_secs(2), target_accepted_rx)
        .await
        .expect("target accept")
        .expect("target sock");
    let mut buf = [0u8; 32];
    let n = tokio::time::timeout(Duration::from_secs(2), target_sock.read(&mut buf))
        .await
        .expect("target read")
        .expect("target read io");
    assert_eq!(&buf[..n], b"ping");

    // Drain OPEN_OK(Ok).
    let mut decoder = OwfStreamDecoder::new();
    let mut dec_buf = BytesMut::new();
    let mut got_open_ok = false;
    while !got_open_ok {
        let chunk = tokio::time::timeout(Duration::from_secs(3), downlink_rx.recv())
            .await
            .expect("open_ok wait")
            .expect("downlink open");
        dec_buf.extend_from_slice(&chunk);
        while let Some(frame) = decoder.decode(&mut dec_buf)? {
            if let OwfFrame::OpenOk(ok) = frame {
                assert_eq!(ok.status, OwfOpenStatus::Ok);
                got_open_ok = true;
            }
        }
    }

    // Advance virtual clock past the 180s idle window while the client stream is STILL OPEN.
    tokio::time::pause();
    for _ in 0..20 {
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::task::yield_now().await;
    }
    if let Ok(extra) = downlink_rx.try_recv() {
        dec_buf.extend_from_slice(&extra);
        while let Some(frame) = decoder.decode(&mut dec_buf)? {
            assert!(
                !matches!(frame, OwfFrame::Reset(_)),
                "open bidirectional idle session must NOT be reset, got {frame:?}"
            );
        }
    }
    assert!(
        !session_task.is_finished(),
        "open bidirectional idle session must remain alive past half-close idle window"
    );
    tokio::time::resume();

    // Verify the session still forwards data after the long idle pause.
    let mut second = BytesMut::new();
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"still-alive")), &mut second);
    uplink_tx.send(Ok(second.freeze())).await.unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), target_sock.read(&mut buf))
        .await
        .expect("target read still-alive")
        .expect("target read io");
    assert_eq!(&buf[..n], b"still-alive");

    // Now send client FIN (half-close) while keeping the silent target open.
    let mut fin = BytesMut::new();
    encode_frame_into(&OwfFrame::Fin, &mut fin);
    uplink_tx.send(Ok(fin.freeze())).await.unwrap();
    let eof = tokio::time::timeout(Duration::from_secs(2), target_sock.read(&mut buf))
        .await
        .expect("target EOF after client FIN")
        .expect("target read io");
    assert_eq!(eof, 0, "server must shutdown target write half on OwfFrame::Fin");

    // Advance virtual clock past the half-close idle timeout: now the silent target MUST be aborted.
    tokio::time::pause();
    for _ in 0..20 {
        tokio::time::advance(Duration::from_secs(10)).await;
        tokio::task::yield_now().await;
    }
    tokio::time::resume();

    let mut saw_abort = false;
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(2), downlink_rx.recv())
        .await
        .expect("downlink wait after half-close timeout")
    {
        dec_buf.extend_from_slice(&chunk);
        while let Some(frame) = decoder.decode(&mut dec_buf)? {
            if matches!(frame, OwfFrame::Reset(OwfResetCode::Abort)) {
                saw_abort = true;
            }
        }
    }
    assert!(saw_abort, "half-closed session with silent target must emit Reset(Abort)");

    drop(uplink_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), session_task).await;
    Ok(())
}

#[test]
fn owf_config_rejects_root_or_trailing_slash_path() {
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let secret = test_owf_secret();

    for bad_path in ["/", "/api/", "/api/v1/sync/"] {
        let mut cfg = sample_config(addr);
        cfg.users = vec![owf_user("alice", &secret)];
        cfg.endpoints.push(owf_endpoint(bad_path));
        assert!(
            cfg.validate().is_err(),
            "OWF endpoint path {bad_path:?} must be rejected by config validation"
        );
    }

    let mut ok_cfg = sample_config(addr);
    ok_cfg.users = vec![owf_user("alice", &secret)];
    ok_cfg.endpoints.push(owf_endpoint("/api/v1/sync"));
    assert!(ok_cfg.validate().is_ok());
}

#[tokio::test]
async fn owf_h1_packet_up_roundtrip_and_half_close() -> Result<()> {
    let echo_addr = spawn_echo_target(true).await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);

    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let (routes, services, auth) = build_test_state(
        &config,
        Metrics::new(&config),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let app = build_app(routes, services, auth, None, None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let authority = format!("localhost:{}", addr.port());
    let stream_id = "owfH1Stream0001";
    let get_nonce = [0x61u8; 8];
    let get_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, get_nonce, now_unix_sec() as u32, &authority, OWF_PATH)
    );

    let h1_stream = TcpStream::connect(addr).await?;
    let (mut get_sender, get_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(h1_stream)).await?;
    let get_conn_task = tokio::spawn(async move {
        let _ = get_conn.await;
    });

    let get_req = hyper::Request::builder()
        .method(Method::GET)
        .uri(format!("{OWF_PATH}/{stream_id}"))
        .header(header::HOST, &authority)
        .header(header::COOKIE, &get_cookie)
        .body(Empty::<Bytes>::new())?;
    let mut get_resp = get_sender.send_request(get_req).await?;
    assert_eq!(get_resp.status(), StatusCode::OK);
    assert_eq!(
        get_resp.headers().get(header::SERVER).and_then(|v| v.to_str().ok()),
        Some("Caddy")
    );
    assert_eq!(
        get_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/octet-stream")
    );
    assert!(!get_resp.headers().contains_key("x-padding"));

    // Verify accept_tag on GET before sending POST /0.
    let expected_tag = compute_accept_tag(&auth_key, &get_nonce);
    let mut dec_buf = BytesMut::new();
    let mut marker_verified = false;
    while !marker_verified {
        let frame = get_resp.frame().await.expect("GET accept marker chunk")?;
        if let Ok(data) = frame.into_data() {
            dec_buf.extend_from_slice(&data);
            match verify_accept_marker_prefix(&dec_buf, &expected_tag) {
                AcceptMarkerCheck::NeedMore => continue,
                AcceptMarkerCheck::Verified { consumed } => {
                    let _ = dec_buf.split_to(consumed);
                    marker_verified = true;
                },
                AcceptMarkerCheck::Rejected => panic!("accept marker rejected on H1 GET"),
            }
        }
    }

    let post_client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let post_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, [0x62u8; 8], now_unix_sec() as u32, &authority, OWF_PATH)
    );

    let mut post0_buf = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_addr.port()),
            home_affinity: None,
        }),
        &mut post0_buf,
    );
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"hello-owf-h1")), &mut post0_buf);
    encode_frame_into(&OwfFrame::Pad(12), &mut post0_buf);

    let post0_req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{authority}{OWF_PATH}/{stream_id}/0"))
        .header(header::HOST, &authority)
        .header(header::COOKIE, &post_cookie)
        .body(Full::new(post0_buf.freeze()))?;
    let post0_resp = post_client.request(post0_req).await?;
    assert_eq!(post0_resp.status(), StatusCode::OK);
    assert_eq!(
        post0_resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );
    assert!(!post0_resp.headers().contains_key("x-padding"));
    let post0_body = post0_resp.into_body().collect().await?.to_bytes();
    assert!(post0_body.is_empty());

    let mut decoder = OwfStreamDecoder::new();
    let mut got_open_ok = false;
    let mut echo_payload = Vec::new();
    let mut got_fin = false;
    let mut fin_sent = false;

    while !got_fin {
        while let Some(frame) = decoder.decode(&mut dec_buf)? {
            match frame {
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(ok.status, OwfOpenStatus::Ok);
                    got_open_ok = true;
                },
                OwfFrame::Data(d) => {
                    echo_payload.extend_from_slice(&d);
                    if !fin_sent && echo_payload == b"hello-owf-h1" {
                        let mut fin_buf = BytesMut::new();
                        encode_frame_into(&OwfFrame::Fin, &mut fin_buf);
                        encode_frame_into(&OwfFrame::Pad(8), &mut fin_buf);
                        let post1_req = hyper::Request::builder()
                            .method(Method::POST)
                            .uri(format!("http://{authority}{OWF_PATH}/{stream_id}/1"))
                            .header(header::HOST, &authority)
                            .header(header::COOKIE, &post_cookie)
                            .body(Full::new(fin_buf.freeze()))?;
                        let post1_resp = post_client.request(post1_req).await?;
                        assert_eq!(post1_resp.status(), StatusCode::OK);
                        assert_eq!(
                            post1_resp
                                .headers()
                                .get(header::CONTENT_LENGTH)
                                .and_then(|v| v.to_str().ok()),
                            Some("0")
                        );
                        fin_sent = true;
                    }
                },
                OwfFrame::Pad(_) => {},
                OwfFrame::Fin => {
                    got_fin = true;
                    break;
                },
                other => panic!("unexpected frame on H1 GET: {other:?}"),
            }
        }
        if got_fin {
            break;
        }
        match get_resp.frame().await {
            Some(Ok(frame)) => {
                if let Ok(d) = frame.into_data() {
                    dec_buf.extend_from_slice(&d);
                }
            },
            Some(Err(e)) => return Err(e.into()),
            None => break,
        }
    }

    assert!(got_open_ok);
    assert!(got_fin);
    assert_eq!(echo_payload, b"hello-owf-h1::tail");

    drop(get_resp);
    drop(get_sender);
    get_conn_task.abort();
    server.abort();
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn owf_h1_rejects_post_before_get_wrong_user_duplicate_get_and_bad_seq_via_fallback()
-> Result<()> {
    let cover_h1_addr = spawn_cover_site_h1().await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;

    let alice_secret = OwfSecret::from_bytes([0x42; 32]);
    let alice_key = OwfAuthKey::derive(&alice_secret);
    let bob_secret = OwfSecret::from_bytes([0x99; 32]);
    let bob_key = OwfAuthKey::derive(&bob_secret);

    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &alice_secret), owf_user("bob", &bob_secret)];
    let (routes, services, auth) = build_test_state(
        &config,
        Metrics::new(&config),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let fb_h1 = fallback_ctx(cover_h1_addr, addr, BackendProto::H1);
    let app = build_app(routes, services, auth, Some(fb_h1), None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let authority = format!("localhost:{}", addr.port());
    let now = now_unix_sec() as u32;
    let alice_cookie =
        format!("sid={}", encode_cookie_token(&alice_key, [0x71; 8], now, &authority, OWF_PATH));
    let bob_cookie =
        format!("sid={}", encode_cookie_token(&bob_key, [0x72; 8], now, &authority, OWF_PATH));

    let baseline_h1 = h1_send_probe(addr, Method::GET, "/unknown-path", None).await?;
    assert_eq!(baseline_h1.status, StatusCode::NOT_FOUND);
    assert_eq!(baseline_h1.body.as_ref(), b"<html>404 cover</html>");
    let baseline_h2 = h2_send_probe(addr, Method::GET, "/unknown-path", None).await?;

    // 1. POST /0 before GET (even with valid alice cookie) -> cover fallback.
    let stream_id = "owfH1Probe0001";
    let pre_get_post = h1_send_probe(
        addr,
        Method::POST,
        &format!("{OWF_PATH}/{stream_id}/0"),
        Some(&alice_cookie),
    )
    .await?;
    assert_eq!(pre_get_post, baseline_h1, "POST before GET must match cover site");

    // 2. Open live GET as alice, then probe with wrong user, duplicate GET, bad seq, bad id, H2 GET.
    let h1_stream = TcpStream::connect(addr).await?;
    let (mut get_sender, get_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(h1_stream)).await?;
    let get_conn_task = tokio::spawn(async move {
        let _ = get_conn.await;
    });
    let get_req = hyper::Request::builder()
        .method(Method::GET)
        .uri(format!("{OWF_PATH}/{stream_id}"))
        .header(header::HOST, &authority)
        .header(header::COOKIE, &alice_cookie)
        .body(Empty::<Bytes>::new())?;
    let mut get_resp = get_sender.send_request(get_req).await?;
    assert_eq!(get_resp.status(), StatusCode::OK);
    let _marker = get_resp.frame().await.expect("GET accept marker")?;

    let wrong_user_post =
        h1_send_probe(addr, Method::POST, &format!("{OWF_PATH}/{stream_id}/0"), Some(&bob_cookie))
            .await?;
    assert_eq!(wrong_user_post, baseline_h1, "POST from wrong user must match cover site");

    let dup_get =
        h1_send_probe(addr, Method::GET, &format!("{OWF_PATH}/{stream_id}"), Some(&alice_cookie))
            .await?;
    assert_eq!(dup_get, baseline_h1, "duplicate GET must match cover site");

    let bad_seq_post = h1_send_probe(
        addr,
        Method::POST,
        &format!("{OWF_PATH}/{stream_id}/abc"),
        Some(&alice_cookie),
    )
    .await?;
    assert_eq!(bad_seq_post, baseline_h1, "non-numeric seq POST must match cover site");

    let bad_id_post =
        h1_send_probe(addr, Method::POST, &format!("{OWF_PATH}/bad!id/0"), Some(&alice_cookie))
            .await?;
    assert_eq!(bad_id_post, baseline_h1, "invalid stream_id POST must match cover site");

    let h2_get =
        h2_send_probe(addr, Method::GET, &format!("{OWF_PATH}/{stream_id}"), Some(&alice_cookie))
            .await?;
    assert_eq!(h2_get, baseline_h2, "GET over HTTP/2 must match cover site");

    drop(get_resp);
    drop(get_sender);
    get_conn_task.abort();
    server.abort();
    let _ = server.await;

    // 3. GET <base>/<stream_id> over HTTP/3 -> cover fallback.
    let cover_h2_addr = spawn_cover_site_h2c().await?;
    let h3_bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let h3_server =
        H3WebSocketServer::<H3Transport>::bind(h3_bind, tls_config, H3WsConfig::default()).await?;
    let h3_addr = h3_server.local_addr()?;

    let mut h3_cfg = sample_config(h3_addr);
    h3_cfg.endpoints.push(owf_endpoint(OWF_PATH));
    h3_cfg.users = vec![owf_user("alice", &alice_secret)];
    let (h3_routes, h3_services, h3_auth) = build_test_state(
        &h3_cfg,
        Metrics::new(&h3_cfg),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        h3_cfg.http_root_realm.clone(),
    );
    let fb_h3 = fallback_ctx(cover_h2_addr, h3_addr, BackendProto::H2);
    let h3_task = tokio::spawn(async move {
        serve_h3_server(
            h3_server,
            H3ServeCtx {
                udp_datagrams: true,
                routes: h3_routes,
                services: h3_services,
                auth: h3_auth,
                alpn: Arc::from(vec![H3Alpn::H3].into_boxed_slice()),
                http_fallback: Some(fb_h3),
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(test_h3_client_config(cert_der)?);
    let conn = endpoint.connect(h3_addr, "localhost")?.await?;
    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
    let driver_task =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let base = format!("https://localhost:{}", h3_addr.port());
    let h3_authority = format!("localhost:{}", h3_addr.port());
    let h3_cookie = format!(
        "sid={}",
        encode_cookie_token(&alice_key, [0x73; 8], now, &h3_authority, OWF_PATH)
    );
    let baseline_h3 =
        h3_send_probe(&mut send_req, Method::GET, &format!("{base}/unknown-path"), None).await?;
    let h3_get = h3_send_probe(
        &mut send_req,
        Method::GET,
        &format!("{base}{OWF_PATH}/{stream_id}"),
        Some(&h3_cookie),
    )
    .await?;
    assert_eq!(h3_get, baseline_h3, "GET <base>/<stream_id> over HTTP/3 must match cover site");

    drop(send_req);
    driver_task.abort();
    h3_task.abort();
    let _ = h3_task.await;
    Ok(())
}

async fn spawn_udp_echo_target() -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = sock.local_addr()?;
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    Ok((addr, handle))
}

#[tokio::test]
async fn owf_h2_udp_multi_target_and_domain_default_roundtrip() -> Result<()> {
    let (echo_a, _h_a) = spawn_udp_echo_target().await?;
    let (echo_b, _h_b) = spawn_udp_echo_target().await?;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);

    let mut config = sample_config(addr);
    config.prefer_ipv4_upstream = true;
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let (routes, services, auth) = build_test_state(
        &config,
        Metrics::new(&config),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let app = build_app(routes, services, auth, None, None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let stream = TcpStream::connect(addr).await?;
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let authority = format!("localhost:{}", addr.port());
    let nonce = [0x31u8; 8];
    let cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, nonce, now_unix_sec() as u32, &authority, OWF_PATH)
    );
    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(16);
    let body = axum::body::Body::new(StreamBody::new(Box::pin(futures_util::stream::unfold(
        rx,
        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
    ))));
    let req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{authority}{OWF_PATH}"))
        .header(header::COOKIE, &cookie)
        .body(body)?;

    // Open with Domain default target (`localhost:echo_a.port()`) + first UDP packet (omitted target).
    let mut initial = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::Domain("localhost".into(), echo_a.port()),
            home_affinity: None,
        }),
        &mut initial,
    );
    encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"udp-default"),
        },
        &mut initial,
    );
    tx.send(Ok(Frame::data(initial.freeze()))).await.unwrap();

    let mut resp = sender.send_request(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);

    let first_chunk = resp.frame().await.expect("accept marker")?.into_data().unwrap();
    let expected_tag = compute_accept_tag(&auth_key, &nonce);
    let consumed = match verify_accept_marker_prefix(&first_chunk, &expected_tag) {
        AcceptMarkerCheck::Verified { consumed } => consumed,
        other => panic!("expected verified accept marker, got {other:?}"),
    };
    let mut dec_buf = BytesMut::from(&first_chunk[consumed..]);
    let mut decoder = OwfStreamDecoder::new_for_response(true);

    let mut saw_open_ok = false;
    let mut saw_default = false;
    let mut saw_second = false;
    let mut sent_second = false;
    let mut sent_fin = false;

    loop {
        while let Some(frame) = decoder.decode(&mut dec_buf)? {
            match frame {
                OwfFrame::Pad(_) => {},
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(ok.status, OwfOpenStatus::Ok);
                    assert!(!ok.dgram_ok);
                    saw_open_ok = true;
                },
                OwfFrame::Udp { target, payload } => {
                    if payload.as_ref() == b"udp-default" {
                        assert_eq!(target, None, "response from default_resolved omits target");
                        saw_default = true;
                        if !sent_second {
                            let mut pkt2 = BytesMut::new();
                            encode_frame_into(
                                &OwfFrame::Udp {
                                    target: Some(TargetAddr::IpV4(
                                        Ipv4Addr::LOCALHOST,
                                        echo_b.port(),
                                    )),
                                    payload: Bytes::from_static(b"udp-second"),
                                },
                                &mut pkt2,
                            );
                            tx.send(Ok(Frame::data(pkt2.freeze()))).await.unwrap();
                            sent_second = true;
                        }
                    } else if payload.as_ref() == b"udp-second" {
                        assert_eq!(
                            target,
                            Some(TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_b.port())),
                            "response from second target must carry explicit TargetAddr"
                        );
                        saw_second = true;
                        if !sent_fin {
                            let mut fin_buf = BytesMut::new();
                            encode_frame_into(&OwfFrame::Fin, &mut fin_buf);
                            tx.send(Ok(Frame::data(fin_buf.freeze()))).await.unwrap();
                            sent_fin = true;
                        }
                    } else {
                        panic!("unexpected UDP payload: {payload:?}");
                    }
                },
                OwfFrame::Fin => {
                    assert!(
                        saw_open_ok && saw_default && saw_second,
                        "open_ok={saw_open_ok}, default={saw_default}, second={saw_second}"
                    );
                    server.abort();
                    let _ = server.await;
                    return Ok(());
                },
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        let frame_res_opt = tokio::time::timeout(Duration::from_secs(5), resp.frame())
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "H2 UDP timeout waiting next frame (open_ok={saw_open_ok}, default={saw_default}, second={saw_second})"
                )
            })?;
        let Some(frame_res) = frame_res_opt else {
            break;
        };
        if let Ok(data) = frame_res?.into_data() {
            dec_buf.extend_from_slice(&data);
        }
    }
    panic!(
        "H2 UDP session ended before FIN (open_ok={saw_open_ok}, default={saw_default}, second={saw_second})"
    );
}

#[tokio::test]
async fn owf_h3_udp_datagram_multi_target_and_oversize_fallback() -> Result<()> {
    use outline_wire::owf::{decode_owf_h3_datagram, encode_owf_h3_datagram};

    let (echo_a, _h_a) = spawn_udp_echo_target().await?;
    let (echo_b, _h_b) = spawn_udp_echo_target().await?;

    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let h3_server =
        H3WebSocketServer::<H3Transport>::bind(server_addr, tls_config, H3WsConfig::default())
            .await?;
    let addr = h3_server.local_addr()?;

    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);
    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let (routes, services, auth) = build_test_state(
        &config,
        Metrics::new(&config),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let server_task = tokio::spawn(async move {
        serve_h3_server(
            h3_server,
            H3ServeCtx {
                udp_datagrams: true,
                routes,
                services,
                auth,
                alpn: Arc::from(vec![H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut client_cfg = test_h3_client_config(cert_der)?;
    let mut tp = quinn::TransportConfig::default();
    tp.datagram_receive_buffer_size(Some(crate::server::constants::H3_DATAGRAM_BUFFER_BYTES))
        .datagram_send_buffer_size(crate::server::constants::H3_DATAGRAM_BUFFER_BYTES);
    client_cfg.transport_config(Arc::new(tp));

    let mut endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(client_cfg);
    let conn = endpoint.connect(addr, "localhost")?.await?;
    let quic_conn = conn.clone();
    let (mut driver, mut send_req) = h3::client::builder()
        .enable_datagram(true)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn))
        .await?;
    let driver_task =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let authority = format!("localhost:{}", addr.port());
    let nonce = [0x44u8; 8];
    let cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, nonce, now_unix_sec() as u32, &authority, OWF_PATH)
    );
    let req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("https://{authority}{OWF_PATH}"))
        .header(header::COOKIE, &cookie)
        .body(())?;
    let stream = send_req.send_request(req).await?;
    let qsid = stream.id().index();
    let (mut send_half, mut recv_half) = stream.split();

    let mut open_buf = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: true,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_a.port()),
            home_affinity: None,
        }),
        &mut open_buf,
    );
    send_half.send_data(open_buf.freeze()).await?;

    let _resp = recv_half.recv_response().await?;
    let mut dec_buf = BytesMut::new();
    while dec_buf.len() < 2 {
        let mut chunk = recv_half.recv_data().await?.expect("accept marker");
        dec_buf.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    let expected_tag = compute_accept_tag(&auth_key, &nonce);
    let consumed = loop {
        match verify_accept_marker_prefix(&dec_buf, &expected_tag) {
            AcceptMarkerCheck::Verified { consumed } => break consumed,
            AcceptMarkerCheck::NeedMore => {
                let mut chunk = recv_half.recv_data().await?.expect("accept marker rest");
                dec_buf.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            },
            other => panic!("unexpected accept marker check: {other:?}"),
        }
    };
    let mut dec_buf = BytesMut::from(&dec_buf[consumed..]);
    let mut decoder = OwfStreamDecoder::new_for_response(true);

    // Wait for OPEN_OK(dgram_ok = true)
    loop {
        if let Some(frame) = decoder.decode(&mut dec_buf)? {
            match frame {
                OwfFrame::Pad(_) => continue,
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(ok.status, OwfOpenStatus::Ok);
                    assert!(
                        ok.dgram_ok,
                        "H3 UDP session with udp_datagrams=true must agree dgram_ok"
                    );
                    break;
                },
                other => panic!("expected OPEN_OK, got {other:?}"),
            }
        }
        let mut chunk = recv_half.recv_data().await?.expect("OPEN_OK chunk");
        dec_buf.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }

    let max_dgram = quic_conn.max_datagram_size().unwrap_or(1200);
    // 1. H3 DATAGRAM to default target (target omitted)
    let mut dgram1 = Vec::new();
    encode_owf_h3_datagram(qsid, None, b"dgram-a", (4, 8), max_dgram, &mut dgram1)?;
    quic_conn.send_datagram(dgram1.into())?;

    let raw1 = tokio::time::timeout(Duration::from_secs(5), quic_conn.read_datagram())
        .await
        .map_err(|_| {
            anyhow::anyhow!("timeout waiting for dgram-a (max_dgram={max_dgram}, qsid={qsid})")
        })??;
    let dec1 = decode_owf_h3_datagram(&raw1)?;
    assert_eq!(dec1.quarter_stream_id, qsid);
    assert_eq!(dec1.target, None);
    assert_eq!(dec1.payload.as_ref(), b"dgram-a");

    // 2. H3 DATAGRAM to second target (explicit TargetAddr)
    let target_b = TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_b.port());
    let mut dgram2 = Vec::new();
    encode_owf_h3_datagram(qsid, Some(&target_b), b"dgram-b", (0, 0), max_dgram, &mut dgram2)?;
    quic_conn.send_datagram(dgram2.into())?;

    let raw2 = tokio::time::timeout(Duration::from_secs(5), quic_conn.read_datagram())
        .await
        .map_err(|_| anyhow::anyhow!("timeout waiting for dgram-b"))??;
    let dec2 = decode_owf_h3_datagram(&raw2)?;
    assert_eq!(dec2.quarter_stream_id, qsid);
    assert_eq!(dec2.target, Some(target_b));
    assert_eq!(dec2.payload.as_ref(), b"dgram-b");

    // 3. Oversized UDP packet (> QUIC max_datagram_size) rides stream 0x06 UDP in both directions
    let big_payload = vec![0x5au8; 3000];
    let mut big_buf = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from(big_payload.clone()),
        },
        &mut big_buf,
    );
    send_half.send_data(big_buf.freeze()).await?;

    let echoed_big = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            while let Some(frame) = decoder.decode(&mut dec_buf)? {
                match frame {
                    OwfFrame::Pad(_) => continue,
                    OwfFrame::Udp { target, payload } => {
                        return Ok::<_, anyhow::Error>((target, payload));
                    },
                    other => panic!("unexpected stream frame: {other:?}"),
                }
            }
            let mut chunk = recv_half.recv_data().await?.expect("oversized stream fallback");
            dec_buf.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("timeout waiting for big_payload stream fallback"))??;
    assert_eq!(echoed_big.0, None);
    assert_eq!(echoed_big.1.as_ref(), big_payload.as_slice());

    let mut fin_buf = BytesMut::new();
    encode_frame_into(&OwfFrame::Fin, &mut fin_buf);
    send_half.send_data(fin_buf.freeze()).await?;
    let _ = send_half.finish().await;

    driver_task.abort();
    server_task.abort();
    let _ = server_task.await;
    Ok(())
}

#[tokio::test]
async fn owf_h1_udp_multi_target_packet_up_roundtrip() -> Result<()> {
    let (echo_a, _h_a) = spawn_udp_echo_target().await?;
    let (echo_b, _h_b) = spawn_udp_echo_target().await?;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);

    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let (routes, services, auth) = build_test_state(
        &config,
        Metrics::new(&config),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let app = build_app(routes, services, auth, None, None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let authority = format!("localhost:{}", addr.port());
    let stream_id = "h1udpstream01";
    let get_nonce = [0x61u8; 8];
    let post_nonce = [0x62u8; 8];
    let get_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, get_nonce, now_unix_sec() as u32, &authority, OWF_PATH)
    );
    let post_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, post_nonce, now_unix_sec() as u32, &authority, OWF_PATH)
    );

    let get_stream = TcpStream::connect(addr).await?;
    let (mut get_sender, get_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(get_stream)).await?;
    tokio::spawn(async move {
        let _ = get_conn.await;
    });
    let get_req = hyper::Request::builder()
        .method(Method::GET)
        .uri(format!("http://{authority}{OWF_PATH}/{stream_id}"))
        .header(header::HOST, &authority)
        .header(header::COOKIE, &get_cookie)
        .body(Empty::<Bytes>::new())?;
    let mut get_resp = get_sender.send_request(get_req).await?;
    assert_eq!(get_resp.status(), StatusCode::OK);

    let first_chunk = get_resp.frame().await.expect("accept marker")?.into_data().unwrap();
    let expected_tag = compute_accept_tag(&auth_key, &get_nonce);
    let consumed = match verify_accept_marker_prefix(&first_chunk, &expected_tag) {
        AcceptMarkerCheck::Verified { consumed } => consumed,
        other => panic!("expected verified marker, got {other:?}"),
    };
    let mut dec_buf = BytesMut::from(&first_chunk[consumed..]);

    let post_client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut post0 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_a.port()),
            home_affinity: None,
        }),
        &mut post0,
    );
    encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"h1-udp-a"),
        },
        &mut post0,
    );
    encode_frame_into(
        &OwfFrame::Udp {
            target: Some(TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_b.port())),
            payload: Bytes::from_static(b"h1-udp-b"),
        },
        &mut post0,
    );
    let post0_req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{authority}{OWF_PATH}/{stream_id}/0"))
        .header(header::HOST, &authority)
        .header(header::COOKIE, &post_cookie)
        .body(Full::new(post0.freeze()))?;
    let post0_resp = post_client.request(post0_req).await?;
    assert_eq!(post0_resp.status(), StatusCode::OK);

    let mut decoder = OwfStreamDecoder::new_for_response(true);
    let mut got_open_ok = false;
    let mut got_a = false;
    let mut got_b = false;
    let mut sent_fin = false;

    loop {
        while let Some(frame) = decoder.decode(&mut dec_buf)? {
            match frame {
                OwfFrame::Pad(_) => {},
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(ok.status, OwfOpenStatus::Ok);
                    assert!(!ok.dgram_ok);
                    got_open_ok = true;
                },
                OwfFrame::Udp { target, payload } => {
                    if payload.as_ref() == b"h1-udp-a" {
                        assert_eq!(target, None);
                        got_a = true;
                    } else if payload.as_ref() == b"h1-udp-b" {
                        assert_eq!(
                            target,
                            Some(TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_b.port()))
                        );
                        got_b = true;
                    }
                    if got_a && got_b && !sent_fin {
                        let mut fin = BytesMut::new();
                        encode_frame_into(&OwfFrame::Fin, &mut fin);
                        let post1_req = hyper::Request::builder()
                            .method(Method::POST)
                            .uri(format!("http://{authority}{OWF_PATH}/{stream_id}/1"))
                            .header(header::HOST, &authority)
                            .header(header::COOKIE, &post_cookie)
                            .body(Full::new(fin.freeze()))?;
                        assert_eq!(post_client.request(post1_req).await?.status(), StatusCode::OK);
                        sent_fin = true;
                    }
                },
                OwfFrame::Fin => {
                    assert!(got_open_ok && got_a && got_b);
                    server.abort();
                    let _ = server.await;
                    return Ok(());
                },
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        let Some(frame_res) = get_resp.frame().await else {
            break;
        };
        if let Ok(data) = frame_res?.into_data() {
            dec_buf.extend_from_slice(&data);
        }
    }
    panic!("H1 UDP session ended before FIN (open_ok={got_open_ok}, a={got_a}, b={got_b})");
}

#[tokio::test]
async fn owf_h1_invalid_percent_encoded_subpaths_route_to_fallback_without_400() -> Result<()> {
    let cover_addr = spawn_cover_site_h1().await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);

    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let (routes, services, auth) = build_test_state(
        &config,
        Metrics::new(&config),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let fb = fallback_ctx(cover_addr, addr, BackendProto::H1);
    let app = build_app(routes, services, auth, Some(fb), None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    let authority = format!("localhost:{}", addr.port());
    let valid_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, [0x21; 8], now_unix_sec() as u32, &authority, OWF_PATH)
    );

    let baseline = h1_send_probe(addr, Method::GET, "/unknown/%FF", None).await?;
    assert_eq!(baseline.status, StatusCode::NOT_FOUND);
    assert_eq!(baseline.body.as_ref(), b"<html>404 cover</html>");

    for (method, path, cookie) in [
        (Method::GET, format!("{OWF_PATH}/%FF"), None),
        (Method::GET, format!("{OWF_PATH}/%FF"), Some(valid_cookie.as_str())),
        (Method::POST, format!("{OWF_PATH}/%FF/0"), None),
        (Method::POST, format!("{OWF_PATH}/%FF/0"), Some(valid_cookie.as_str())),
    ] {
        let resp = h1_send_probe(addr, method.clone(), &path, cookie).await?;
        assert_ne!(resp.status, StatusCode::BAD_REQUEST, "{method} {path} returned 400");
        assert_eq!(resp, baseline, "{method} {path} differed from /unknown/%FF");
    }

    server.abort();
    let _ = server.await;
    Ok(())
}

#[tokio::test]
async fn owf_udp_enforces_per_user_nat_limit_and_outbound_filter() -> Result<()> {
    use outline_wire::owf::{decode_owf_h3_datagram, encode_owf_h3_datagram};

    let (echo_a, _h_a) = spawn_udp_echo_target().await?;

    // 1. Per-user NAT limit (max_entries_per_user = 1) + malformed H3 datagram drop counter.
    let server_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let h3_server =
        H3WebSocketServer::<H3Transport>::bind(server_addr, tls_config, H3WsConfig::default())
            .await?;
    let h3_addr = h3_server.local_addr()?;

    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);
    let mut config = sample_config(h3_addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let metrics = Metrics::new(&config);
    let nat_table = NatTable::with_outbound_ipv6(
        Duration::from_secs(300),
        NatLimits { max_entries: 0, max_entries_per_user: 1 },
        None,
    );
    let (routes, services, auth) = build_test_state(
        &config,
        Arc::clone(&metrics),
        nat_table,
        DnsCache::new(Duration::from_secs(30)),
        false,
        config.http_root_realm.clone(),
    );
    let h3_task = tokio::spawn(async move {
        serve_h3_server(
            h3_server,
            H3ServeCtx {
                udp_datagrams: true,
                routes,
                services,
                auth,
                alpn: Arc::from(vec![H3Alpn::H3].into_boxed_slice()),
                http_fallback: None,
                cluster: None,
                max_connections_per_ip: None,
            },
            ShutdownSignal::never(),
        )
        .await
    });

    let mut client_cfg = test_h3_client_config(cert_der)?;
    let mut tp = quinn::TransportConfig::default();
    tp.datagram_receive_buffer_size(Some(crate::server::constants::H3_DATAGRAM_BUFFER_BYTES))
        .datagram_send_buffer_size(crate::server::constants::H3_DATAGRAM_BUFFER_BYTES);
    client_cfg.transport_config(Arc::new(tp));

    let mut endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(client_cfg);
    let conn = endpoint.connect(h3_addr, "localhost")?.await?;
    let quic_conn = conn.clone();
    let (mut driver, mut send_req) = h3::client::builder()
        .enable_datagram(true)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn))
        .await?;
    let driver_task =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let authority = format!("localhost:{}", h3_addr.port());

    let make_h3_open_req = |nonce: [u8; 8]| {
        let cookie = format!(
            "sid={}",
            encode_cookie_token(&auth_key, nonce, now_unix_sec() as u32, &authority, OWF_PATH)
        );
        hyper::Request::builder()
            .method(Method::POST)
            .uri(format!("https://{authority}{OWF_PATH}"))
            .header(header::COOKIE, &cookie)
            .body(())
            .unwrap()
    };

    // Session 1 acquires the single per-user NAT slot.
    let nonce1 = [0x51u8; 8];
    let stream1 = send_req.send_request(make_h3_open_req(nonce1)).await?;
    let qsid1 = stream1.id().index();
    let (mut send1, mut recv1) = stream1.split();
    let mut open_buf = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: true,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_a.port()),
            home_affinity: None,
        }),
        &mut open_buf,
    );
    send1.send_data(open_buf.freeze()).await?;
    let _resp1 = recv1.recv_response().await?;
    let mut dec_buf1 = BytesMut::new();
    let expected_tag1 = compute_accept_tag(&auth_key, &nonce1);
    let consumed1 = loop {
        let mut chunk = recv1.recv_data().await?.expect("session1 marker");
        dec_buf1.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        if let AcceptMarkerCheck::Verified { consumed } =
            verify_accept_marker_prefix(&dec_buf1, &expected_tag1)
        {
            break consumed;
        }
    };
    let mut dec_buf1 = BytesMut::from(&dec_buf1[consumed1..]);
    let mut dec1 = OwfStreamDecoder::new_for_response(true);
    loop {
        if let Some(frame) = dec1.decode(&mut dec_buf1)? {
            match frame {
                OwfFrame::Pad(_) => continue,
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(ok.status, OwfOpenStatus::Ok);
                    assert!(ok.dgram_ok);
                    break;
                },
                other => panic!("expected OPEN_OK on session1, got {other:?}"),
            }
        }
        let mut chunk = recv1.recv_data().await?.expect("session1 OPEN_OK");
        dec_buf1.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }

    // Session 2 for the same user must be rejected with Reset(ResourceLimit).
    let nonce2 = [0x52u8; 8];
    let stream2 = send_req.send_request(make_h3_open_req(nonce2)).await?;
    let (mut send2, mut recv2) = stream2.split();
    let mut open_buf2 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: true,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_a.port()),
            home_affinity: None,
        }),
        &mut open_buf2,
    );
    send2.send_data(open_buf2.freeze()).await?;
    let _resp2 = recv2.recv_response().await?;
    let mut dec_buf2 = BytesMut::new();
    let expected_tag2 = compute_accept_tag(&auth_key, &nonce2);
    let consumed2 = loop {
        let mut chunk = recv2.recv_data().await?.expect("session2 marker");
        dec_buf2.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        if let AcceptMarkerCheck::Verified { consumed } =
            verify_accept_marker_prefix(&dec_buf2, &expected_tag2)
        {
            break consumed;
        }
    };
    let mut dec_buf2 = BytesMut::from(&dec_buf2[consumed2..]);
    let mut dec2 = OwfStreamDecoder::new_for_response(true);
    let reset_frame = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(frame) = dec2.decode(&mut dec_buf2)? {
                if !matches!(frame, OwfFrame::Pad(_)) {
                    return Ok::<_, anyhow::Error>(frame);
                }
                continue;
            }
            let Some(mut chunk) = recv2.recv_data().await? else {
                anyhow::bail!("session2 ended without Reset(ResourceLimit)");
            };
            dec_buf2.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
    })
    .await??;
    assert_eq!(reset_frame, OwfFrame::Reset(OwfResetCode::ResourceLimit));
    drop(send2);
    drop(recv2);

    // Send malformed H3 datagram (reserved flag bit 0x80) on session 1: dropped as malformed without closing session 1.
    let mut bad_dgram = BytesMut::new();
    encode_varint(qsid1, &mut bad_dgram);
    bad_dgram.extend_from_slice(&[0x80, 0x01, 0x02]);
    quic_conn.send_datagram(bad_dgram.freeze())?;

    // Valid datagram on session 1 still succeeds and proves session 1 stayed alive.
    let max_dgram = quic_conn.max_datagram_size().unwrap_or(1200);
    let mut good_dgram = Vec::new();
    encode_owf_h3_datagram(qsid1, None, b"still-alive", (0, 0), max_dgram, &mut good_dgram)?;
    quic_conn.send_datagram(good_dgram.into())?;
    let raw_reply =
        tokio::time::timeout(Duration::from_secs(5), quic_conn.read_datagram()).await??;
    let decoded_reply = decode_owf_h3_datagram(&raw_reply)?;
    assert_eq!(decoded_reply.payload.as_ref(), b"still-alive");

    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains("outline_ss_udp_h3_datagram_dropped_total{reason=\"malformed\"} 1"),
        "expected malformed H3 datagram metric in:\n{rendered}"
    );

    // Close session 1 with FIN; after it finishes, session 3 acquires the freed slot.
    let mut fin_buf = BytesMut::new();
    encode_frame_into(&OwfFrame::Fin, &mut fin_buf);
    send1.send_data(fin_buf.freeze()).await?;
    let _ = send1.finish().await;
    while let Some(chunk) = recv1.recv_data().await? {
        drop(chunk);
    }
    drop(send1);
    drop(recv1);

    let nonce3 = [0x53u8; 8];
    let stream3 = send_req.send_request(make_h3_open_req(nonce3)).await?;
    let (mut send3, mut recv3) = stream3.split();
    let mut open_buf3 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: true,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_a.port()),
            home_affinity: None,
        }),
        &mut open_buf3,
    );
    send3.send_data(open_buf3.freeze()).await?;
    let _resp3 = recv3.recv_response().await?;
    let mut dec_buf3 = BytesMut::new();
    let expected_tag3 = compute_accept_tag(&auth_key, &nonce3);
    let consumed3 = loop {
        let mut chunk = recv3.recv_data().await?.expect("session3 marker");
        dec_buf3.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        if let AcceptMarkerCheck::Verified { consumed } =
            verify_accept_marker_prefix(&dec_buf3, &expected_tag3)
        {
            break consumed;
        }
    };
    let mut dec_buf3 = BytesMut::from(&dec_buf3[consumed3..]);
    let mut dec3 = OwfStreamDecoder::new_for_response(true);
    let ok3 = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(frame) = dec3.decode(&mut dec_buf3)? {
                match frame {
                    OwfFrame::Pad(_) => continue,
                    OwfFrame::OpenOk(ok) => return Ok::<_, anyhow::Error>(ok),
                    other => anyhow::bail!("expected OPEN_OK on session3, got {other:?}"),
                }
            }
            let Some(mut chunk) = recv3.recv_data().await? else {
                anyhow::bail!("session3 ended before OPEN_OK");
            };
            dec_buf3.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
    })
    .await??;
    assert_eq!(ok3.status, OwfOpenStatus::Ok);

    drop(send3);
    drop(recv3);
    drop(send_req);
    driver_task.abort();
    h3_task.abort();
    let _ = h3_task.await;

    // 2. OutboundFilter blocking loopback yields OPEN_OK(TargetDeniedOrUnreachable).
    let h2_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let h2_addr = h2_listener.local_addr()?;
    let mut f_cfg = sample_config(h2_addr);
    f_cfg.endpoints.push(owf_endpoint(OWF_PATH));
    f_cfg.users = vec![owf_user("alice", &secret)];
    let effective = f_cfg.effective_users()?;
    let ss_users = build_ss_user_pool(&effective, f_cfg.method)?;
    let vless_users = build_vless_user_pool(&effective)?;
    let owf_users = build_owf_user_pool(&effective)?;
    let registry =
        build_route_registry_with_owf(&f_cfg.endpoints, &ss_users, &vless_users, &owf_users);
    let routes_f: RoutesSnapshot = Arc::new(arc_swap::ArcSwap::from_pointee(registry));
    let users_f: Arc<[crate::crypto::UserKey]> = Arc::from(ss_users.into_boxed_slice());
    let services_f = Arc::new(Services::with_outbound_filter(
        Metrics::new(&f_cfg),
        DnsCache::new(Duration::from_secs(30)),
        false,
        None,
        UdpServices {
            nat_table: NatTable::new(Duration::from_secs(300)),
            replay_store: super::super::replay::ReplayStore::new(Duration::from_secs(300), 0, 0),
            relay_semaphore: None,
        },
        None,
        16,
        XhttpRegistryLimits::unbounded(),
        super::super::salt_replay::SaltReplayStore::new(Duration::from_secs(60), 0),
        Arc::new(OutboundFilter::new(true, &[])?),
    ));
    let auth_f = Arc::new(AuthPolicy::new(
        Arc::new(arc_swap::ArcSwap::from_pointee(UserKeySlice(users_f))),
        false,
        f_cfg.http_root_realm.clone().into(),
    ));
    let app_f = build_app(routes_f, services_f, auth_f, None, None);
    let h2_server =
        tokio::spawn(
            async move { serve_listener(h2_listener, app_f, ShutdownSignal::never()).await },
        );

    let stream = TcpStream::connect(h2_addr).await?;
    let (mut sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await?;
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    let h2_authority = format!("localhost:{}", h2_addr.port());
    let h2_nonce = [0x54u8; 8];
    let h2_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, h2_nonce, now_unix_sec() as u32, &h2_authority, OWF_PATH)
    );
    let mut open_denied = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_a.port()),
            home_affinity: None,
        }),
        &mut open_denied,
    );
    let req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{h2_authority}{OWF_PATH}"))
        .header(header::COOKIE, &h2_cookie)
        .body(Full::new(open_denied.freeze()))?;
    let mut resp = sender.send_request(req).await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let first_chunk = resp.frame().await.expect("denied marker")?.into_data().unwrap();
    let expected_tag = compute_accept_tag(&auth_key, &h2_nonce);
    let consumed = match verify_accept_marker_prefix(&first_chunk, &expected_tag) {
        AcceptMarkerCheck::Verified { consumed } => consumed,
        other => panic!("expected verified accept marker, got {other:?}"),
    };
    let mut dec_buf = BytesMut::from(&first_chunk[consumed..]);
    let mut dec = OwfStreamDecoder::new_for_response(true);
    let denied_ok = loop {
        if let Some(frame) = dec.decode(&mut dec_buf)? {
            match frame {
                OwfFrame::Pad(_) => continue,
                OwfFrame::OpenOk(ok) => break ok,
                other => panic!("expected OPEN_OK, got {other:?}"),
            }
        }
        let chunk = resp.frame().await.expect("denied OPEN_OK")?.into_data().unwrap();
        dec_buf.extend_from_slice(&chunk);
    };
    assert_eq!(denied_ok.status, OwfOpenStatus::TargetDeniedOrUnreachable);

    h2_server.abort();
    let _ = h2_server.await;
    Ok(())
}
