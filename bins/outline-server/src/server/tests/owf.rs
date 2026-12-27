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
    OwfAuthKey, OwfFrame, OwfOpenMode, OwfOpenStatus, OwfResetCode, OwfResumeHit, OwfSecret,
    OwfStreamDecoder, compute_accept_tag, encode_cookie_token, try_encode_frame_into,
    verify_accept_marker_prefix,
};

fn encode_frame_into(frame: &OwfFrame, out: &mut BytesMut) {
    try_encode_frame_into(frame, out).unwrap();
}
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
use super::super::resumption::{OrphanRegistry, ParkProbe, ParkQuery, ParkShape, ResumptionConfig};
use super::super::shutdown::{ShutdownSignal, shutdown_channel};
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
            device_id: None,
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
    let mut decoder = OwfStreamDecoder::new_for_response(false);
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
                        let mut pdec = OwfStreamDecoder::new_for_response(false);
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
            device_id: None,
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
    let mut dec2 = OwfStreamDecoder::new_for_response(false);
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
    #[cfg(feature = "control")]
    {
        config.control = Some(crate::config::ControlConfig {
            listen: server_addr,
            token: "test-token".into(),
            access_keys_generator: None,
            access_keys_python: "python3".into(),
            access_keys_timeout_secs: 15,
        });
    }
    let metrics = Metrics::new(&config);
    let (routes, services, auth) = build_test_state(
        &config,
        Arc::clone(&metrics),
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
            device_id: Some(outline_wire::owf::OwfDeviceId::from_hex("0123456789abcdef").unwrap()),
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
    let mut decoder = OwfStreamDecoder::new_for_response(false);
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
                    #[cfg(feature = "control")]
                    {
                        let topology = metrics.topology.as_ref().unwrap();
                        let snapshot = serde_json::to_value(topology.snapshot())?;
                        let row = &snapshot["sessions"][0];
                        assert_eq!(row["user"], "alice");
                        assert_eq!(row["protocol"], "owf");
                        assert_eq!(row["carrier"], "http3");
                        assert_eq!(row["device_id"], "0123456789abcdef");
                        assert_eq!(row["sessions"], 1);
                        assert!(row["rtt_ms"].as_f64().is_some_and(|rtt| rtt > 0.0), "{row}");
                        assert_eq!(row["quality"]["kind"], "quic_loss");
                    }
                    assert!(metrics.render_prometheus().lines().any(|line| {
                        line.starts_with("outline_ss_client_open_sessions{")
                            && line.contains("app_protocol=\"owf\"")
                            && line.contains("user=\"alice\"")
                            && line.ends_with("} 1")
                    }));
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
    // Complete a warm-up request/response round-trip so TLS 1.3 NewSessionTicket
    // and HTTP/2 SETTINGS/SETTINGS-ACK frames are fully flushed before recording.
    let (_warmup_tx, warmup_rx) =
        mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(1);
    drop(_warmup_tx);
    let warmup_body =
        StreamBody::new(Box::pin(futures_util::stream::unfold(warmup_rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        })))
        .boxed();
    let warmup_req = hyper::Request::builder()
        .method(Method::GET)
        .uri(format!("https://localhost:{}/warmup", addr.port()))
        .body(warmup_body)?;
    let mut warmup_resp = sender.send_request(warmup_req).await?;
    while warmup_resp.frame().await.is_some() {}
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
    })))
    .boxed();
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
            device_id: None,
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
            device_id: None,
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
    let mut decoder = OwfStreamDecoder::new_for_response(false);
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
    let mut dec1 = OwfStreamDecoder::new_for_response(false);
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
            device_id: None,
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
    let mut dec2 = OwfStreamDecoder::new_for_response(false);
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
            device_id: None,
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
    let mut decoder = OwfStreamDecoder::new_for_response(false);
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
                break;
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
            device_id: None,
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

    let mut decoder = OwfStreamDecoder::new_for_response(false);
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
            device_id: None,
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
            device_id: None,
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
            device_id: None,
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
            device_id: None,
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
            device_id: None,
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
            device_id: None,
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
            device_id: None,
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

fn build_owf_state_with_registry(
    config: &crate::config::Config,
    metrics: Arc<Metrics>,
    orphan_registry: Arc<OrphanRegistry>,
) -> (RoutesSnapshot, Arc<Services>, Arc<AuthPolicy>) {
    let effective = config.effective_users().expect("test config resolves to valid users");
    let ss_users =
        build_ss_user_pool(&effective, config.method).expect("test config builds an ss pool");
    let vless_users = build_vless_user_pool(&effective).expect("test config builds a vless pool");
    let owf_users = build_owf_user_pool(&effective).expect("test config builds an owf pool");
    let registry =
        build_route_registry_with_owf(&config.endpoints, &ss_users, &vless_users, &owf_users);
    let users: Arc<[crate::crypto::UserKey]> = Arc::from(ss_users.into_boxed_slice());
    let routes: RoutesSnapshot = Arc::new(arc_swap::ArcSwap::from_pointee(registry));
    let services = Arc::new(Services::new(
        metrics,
        DnsCache::new(Duration::from_secs(30)),
        config.prefer_ipv4_upstream,
        None,
        UdpServices {
            nat_table: NatTable::new(Duration::from_secs(300)),
            replay_store: super::super::replay::ReplayStore::new(Duration::from_secs(300), 0, 0),
            relay_semaphore: None,
        },
        Some(orphan_registry),
        16,
        XhttpRegistryLimits::unbounded(),
        super::super::salt_replay::SaltReplayStore::new(Duration::from_secs(60), 0),
    ));
    let auth = Arc::new(AuthPolicy::new(
        Arc::new(arc_swap::ArcSwap::from_pointee(UserKeySlice(users))),
        false,
        config.http_root_realm.clone().into(),
    ));
    (routes, services, auth)
}

#[tokio::test]
async fn owf_tcp_resume_across_h3_h2_h1_replays_exact_bytes_and_mutual_fin_does_not_park()
-> Result<()> {
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_addr = target_listener.local_addr()?;

    let (h2_resumed_tx, h2_resumed_rx) = tokio::sync::oneshot::channel::<()>();
    let (h2_got_300_tx, h2_got_300_rx) = tokio::sync::oneshot::channel::<()>();
    let (h2_dropped_tx, h2_dropped_rx) = tokio::sync::oneshot::channel::<()>();
    let (target_eof_tx, target_eof_rx) = tokio::sync::oneshot::channel::<()>();

    let first_512: Vec<u8> = (0..512usize).map(|i| (i % 251) as u8).collect();
    let up_300: Vec<u8> = (0..300usize).map(|i| ((i * 3) % 241) as u8).collect();
    let extra_700: Vec<u8> = (0..700usize).map(|i| ((i * 7 + 13) % 239) as u8).collect();

    let first_512_srv = first_512.clone();
    let up_300_srv = up_300.clone();
    let extra_700_srv = extra_700.clone();
    let target_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = target_listener.accept().await else {
            return;
        };
        let _ = h2_resumed_rx.await;
        sock.write_all(&first_512_srv).await.unwrap();
        let mut received = vec![0u8; 300];
        sock.read_exact(&mut received).await.unwrap();
        assert_eq!(received, up_300_srv);
        let _ = h2_got_300_tx.send(());

        let _ = h2_dropped_rx.await;
        sock.write_all(&extra_700_srv).await.unwrap();

        let mut tail = [0u8; 64];
        loop {
            match sock.read(&mut tail).await {
                Ok(0) => {
                    let _ = target_eof_tx.send(());
                    break;
                },
                Ok(_) => {},
                Err(_) => break,
            }
        }
        let _ = sock.shutdown().await;
    });

    let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let tcp_addr = tcp_listener.local_addr()?;

    let h3_bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (tls_config, cert_der) = test_h3_server_tls()?;
    let h3_server =
        H3WebSocketServer::<H3Transport>::bind(h3_bind, tls_config, H3WsConfig::default()).await?;
    let h3_addr = h3_server.local_addr()?;

    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);
    let mut config = sample_config(tcp_addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let metrics = Metrics::new(&config);
    let mut r_cfg = ResumptionConfig::defaults_disabled();
    r_cfg.enabled = true;
    r_cfg.downlink_buffer_bytes = 65_536;
    let orphan_registry = Arc::new(OrphanRegistry::new(r_cfg, Arc::clone(&metrics)));
    let (routes, services, auth) = build_owf_state_with_registry(&config, metrics, orphan_registry);

    let app = build_app(Arc::clone(&routes), Arc::clone(&services), Arc::clone(&auth), None, None);
    let tcp_server =
        tokio::spawn(
            async move { serve_listener(tcp_listener, app, ShutdownSignal::never()).await },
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

    // Step 1: Open Fresh TCP stream on owf_h3 with resume_capable=true, get id0, abort without FIN.
    let client_cfg = test_h3_client_config(cert_der)?;
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    endpoint.set_default_client_config(client_cfg);
    let conn = endpoint.connect(h3_addr, "localhost")?.await?;
    let (mut h3_driver, mut h3_send_req) = h3::client::builder()
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn))
        .await?;
    let h3_driver_task =
        tokio::spawn(async move { std::future::poll_fn(|cx| h3_driver.poll_close(cx)).await });

    let h3_authority = format!("localhost:{}", h3_addr.port());
    let h3_nonce = [0x11u8; 8];
    let h3_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, h3_nonce, now_unix_sec() as u32, &h3_authority, OWF_PATH)
    );
    let h3_req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("https://{h3_authority}{OWF_PATH}"))
        .header(header::COOKIE, &h3_cookie)
        .body(())?;
    let h3_stream = h3_send_req.send_request(h3_req).await?;
    let (mut h3_send, mut h3_recv) = h3_stream.split();
    let mut open_h3 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open_h3,
    );
    h3_send.send_data(open_h3.freeze()).await?;
    let _resp_h3 = h3_recv.recv_response().await?;
    let mut h3_buf = BytesMut::new();
    let h3_tag = compute_accept_tag(&auth_key, &h3_nonce);
    let h3_consumed = loop {
        let mut chunk = h3_recv.recv_data().await?.expect("h3 marker");
        h3_buf.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        if let AcceptMarkerCheck::Verified { consumed } =
            verify_accept_marker_prefix(&h3_buf, &h3_tag)
        {
            break consumed;
        }
    };
    let mut h3_buf = BytesMut::from(&h3_buf[h3_consumed..]);
    let mut h3_dec = OwfStreamDecoder::new_for_response(false);
    let id0 = loop {
        if let Some(frame) = h3_dec.decode(&mut h3_buf)? {
            match frame {
                OwfFrame::Pad(_) => continue,
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(ok.status, OwfOpenStatus::Ok);
                    break ok.issued_session.expect("owf_h3 must issue session id0");
                },
                other => panic!("expected OPEN_OK on h3, got {other:?}"),
            }
        }
        let mut chunk = h3_recv.recv_data().await?.expect("h3 OPEN_OK");
        h3_buf.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    };
    // Close H3 request stream cleanly without OwfFrame::Fin to trigger carrier-broken parking.
    h3_send.finish().await?;
    while let Ok(Some(_)) = h3_recv.recv_data().await {}
    drop(h3_send);
    drop(h3_recv);
    drop(h3_send_req);
    h3_driver_task.abort();

    // Step 2: Resume id0 on owf_h2, receive 512B, send 300B, abort H2 request body without FIN.
    let h2_tcp = TcpStream::connect(tcp_addr).await?;
    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(h2_tcp)).await?;
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    let h2_authority = format!("localhost:{}", tcp_addr.port());
    let h2_nonce = [0x22u8; 8];
    let h2_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, h2_nonce, now_unix_sec() as u32, &h2_authority, OWF_PATH)
    );
    let (h2_tx, h2_rx) = mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(16);
    let h2_body = axum::body::Body::new(StreamBody::new(Box::pin(futures_util::stream::unfold(
        h2_rx,
        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
    ))));
    let h2_req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{h2_authority}{OWF_PATH}"))
        .header(header::COOKIE, &h2_cookie)
        .body(h2_body)?;
    let mut open_h2 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: id0,
            down_acked: 0,
            device_id: None,
        }),
        &mut open_h2,
    );
    h2_tx.send(Ok(Frame::data(open_h2.freeze()))).await.unwrap();
    let mut h2_resp = h2_sender.send_request(h2_req).await?;
    assert_eq!(h2_resp.status(), StatusCode::OK);
    let first_h2 = h2_resp.frame().await.expect("h2 marker")?.into_data().unwrap();
    let h2_tag = compute_accept_tag(&auth_key, &h2_nonce);
    let h2_consumed = match verify_accept_marker_prefix(&first_h2, &h2_tag) {
        AcceptMarkerCheck::Verified { consumed } => consumed,
        other => panic!("expected verified h2 marker, got {other:?}"),
    };
    let mut h2_buf = BytesMut::from(&first_h2[h2_consumed..]);
    let mut h2_dec = OwfStreamDecoder::new_for_response(false);
    let id1 = loop {
        if let Some(frame) = h2_dec.decode(&mut h2_buf)? {
            match frame {
                OwfFrame::Pad(_) => continue,
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(ok.status, OwfOpenStatus::Ok);
                    assert_eq!(
                        ok.resume_hit,
                        Some(OwfResumeHit::Tcp { up_acked: 0, replay_len: 0 })
                    );
                    break ok.issued_session.expect("owf_h2 resume must issue id1");
                },
                other => panic!("expected OPEN_OK on h2, got {other:?}"),
            }
        }
        let chunk = h2_resp.frame().await.expect("h2 OPEN_OK")?.into_data().unwrap();
        h2_buf.extend_from_slice(&chunk);
    };
    let _ = h2_resumed_tx.send(());

    let mut received_512 = Vec::new();
    while received_512.len() < 512 {
        while let Some(frame) = h2_dec.decode(&mut h2_buf)? {
            match frame {
                OwfFrame::Pad(_) => {},
                OwfFrame::Data(d) => received_512.extend_from_slice(&d),
                other => panic!("unexpected h2 frame while reading 512B: {other:?}"),
            }
        }
        if received_512.len() >= 512 {
            break;
        }
        let chunk = h2_resp.frame().await.expect("h2 512B")?.into_data().unwrap();
        h2_buf.extend_from_slice(&chunk);
    }
    assert_eq!(received_512, first_512);

    let mut data_300 = BytesMut::new();
    encode_frame_into(&OwfFrame::Data(Bytes::from(up_300)), &mut data_300);
    h2_tx.send(Ok(Frame::data(data_300.freeze()))).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), h2_got_300_rx).await??;

    // Abort H2 request body without OwfFrame::Fin and wait until response stream terminates.
    drop(h2_tx);
    while let Some(Ok(_)) = h2_resp.frame().await {}
    let _ = h2_dropped_tx.send(());
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Step 3: Resume id1 on owf_h1 with down_acked=256, verify replay_len=956 & exact bytes, exchange FIN.
    let stream_id = "h1ResumedTcp01";
    let h1_get_nonce = [0x33u8; 8];
    let h1_post_nonce = [0x34u8; 8];
    let h1_get_cookie = format!(
        "sid={}",
        encode_cookie_token(
            &auth_key,
            h1_get_nonce,
            now_unix_sec() as u32,
            &h2_authority,
            OWF_PATH
        )
    );
    let h1_post_cookie = format!(
        "sid={}",
        encode_cookie_token(
            &auth_key,
            h1_post_nonce,
            now_unix_sec() as u32,
            &h2_authority,
            OWF_PATH
        )
    );

    let h1_stream = TcpStream::connect(tcp_addr).await?;
    let (mut get_sender, get_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(h1_stream)).await?;
    let get_conn_task = tokio::spawn(async move {
        let _ = get_conn.await;
    });
    let get_req = hyper::Request::builder()
        .method(Method::GET)
        .uri(format!("{OWF_PATH}/{stream_id}"))
        .header(header::HOST, &h2_authority)
        .header(header::COOKIE, &h1_get_cookie)
        .body(Empty::<Bytes>::new())?;
    let mut get_resp = get_sender.send_request(get_req).await?;
    assert_eq!(get_resp.status(), StatusCode::OK);
    let h1_tag = compute_accept_tag(&auth_key, &h1_get_nonce);
    let mut h1_buf = BytesMut::new();
    let mut h1_marker_ok = false;
    while !h1_marker_ok {
        let data = get_resp.frame().await.expect("h1 marker")?.into_data().unwrap();
        h1_buf.extend_from_slice(&data);
        if let AcceptMarkerCheck::Verified { consumed } =
            verify_accept_marker_prefix(&h1_buf, &h1_tag)
        {
            let _ = h1_buf.split_to(consumed);
            h1_marker_ok = true;
        }
    }

    let post_client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut post0 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: id1,
            down_acked: 256,
            device_id: None,
        }),
        &mut post0,
    );
    let post0_req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{h2_authority}{OWF_PATH}/{stream_id}/0"))
        .header(header::HOST, &h2_authority)
        .header(header::COOKIE, &h1_post_cookie)
        .body(Full::new(post0.freeze()))?;
    assert_eq!(post_client.request(post0_req).await?.status(), StatusCode::OK);

    let mut h1_dec = OwfStreamDecoder::new_for_response(false);
    let mut id2_opt = None;
    let mut replayed = Vec::new();
    let mut got_server_fin = false;
    let mut sent_client_fin = false;
    while !got_server_fin {
        while let Some(frame) = h1_dec.decode(&mut h1_buf)? {
            match frame {
                OwfFrame::Pad(_) => {},
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(ok.status, OwfOpenStatus::Ok);
                    assert_eq!(
                        ok.resume_hit,
                        Some(OwfResumeHit::Tcp { up_acked: 300, replay_len: 256 })
                    );
                    id2_opt = Some(ok.issued_session.expect("h1 resume must issue id2"));
                },
                OwfFrame::Data(d) => {
                    replayed.extend_from_slice(&d);
                    if !sent_client_fin && replayed.len() == 956 {
                        let mut fin_buf = BytesMut::new();
                        encode_frame_into(&OwfFrame::Fin, &mut fin_buf);
                        let post1_req = hyper::Request::builder()
                            .method(Method::POST)
                            .uri(format!("http://{h2_authority}{OWF_PATH}/{stream_id}/1"))
                            .header(header::HOST, &h2_authority)
                            .header(header::COOKIE, &h1_post_cookie)
                            .body(Full::new(fin_buf.freeze()))?;
                        assert_eq!(post_client.request(post1_req).await?.status(), StatusCode::OK);
                        sent_client_fin = true;
                    }
                },
                OwfFrame::Fin => {
                    got_server_fin = true;
                    break;
                },
                other => panic!("unexpected frame on h1 resume: {other:?}"),
            }
        }
        if got_server_fin {
            break;
        }
        match tokio::time::timeout(Duration::from_secs(5), get_resp.frame()).await? {
            Some(Ok(frame)) => {
                if let Ok(d) = frame.into_data() {
                    h1_buf.extend_from_slice(&d);
                }
            },
            Some(Err(e)) => return Err(e.into()),
            None => break,
        }
    }
    let id2 = id2_opt.expect("id2 received");
    assert!(got_server_fin);
    tokio::time::timeout(Duration::from_secs(5), target_eof_rx).await??;
    let mut expected_replay = Vec::with_capacity(956);
    expected_replay.extend_from_slice(&first_512[256..]);
    expected_replay.extend_from_slice(&extra_700);
    assert_eq!(replayed, expected_replay);

    // Step 4: Mutual FIN must NOT park id2.
    let miss_nonce = [0x35u8; 8];
    let miss_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, miss_nonce, now_unix_sec() as u32, &h2_authority, OWF_PATH)
    );
    let mut miss_open = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: id2,
            down_acked: 0,
            device_id: None,
        }),
        &mut miss_open,
    );
    let miss_req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{h2_authority}{OWF_PATH}"))
        .header(header::COOKIE, &miss_cookie)
        .body(axum::body::Body::from(miss_open.freeze()))?;
    let mut miss_resp = h2_sender.send_request(miss_req).await?;
    let mut miss_bytes = BytesMut::new();
    while let Some(frame) = miss_resp.frame().await {
        if let Ok(d) = frame?.into_data() {
            miss_bytes.extend_from_slice(&d);
        }
    }
    let miss_tag = compute_accept_tag(&auth_key, &miss_nonce);
    let miss_consumed = match verify_accept_marker_prefix(&miss_bytes, &miss_tag) {
        AcceptMarkerCheck::Verified { consumed } => consumed,
        other => panic!("expected verified marker, got {other:?}"),
    };
    let mut miss_tail = BytesMut::from(&miss_bytes[miss_consumed..]);
    let mut miss_dec = OwfStreamDecoder::new_for_response(false);
    let miss_ok = loop {
        match miss_dec.decode(&mut miss_tail)?.expect("OPEN_OK(ResumeMiss)") {
            OwfFrame::Pad(_) => continue,
            OwfFrame::OpenOk(ok) => break ok,
            other => panic!("expected OPEN_OK(ResumeMiss), got {other:?}"),
        }
    };
    assert_eq!(miss_ok.status, OwfOpenStatus::ResumeMiss);

    drop(get_resp);
    drop(get_sender);
    get_conn_task.abort();
    target_task.abort();
    h3_task.abort();
    tcp_server.abort();
    Ok(())
}

#[tokio::test]
async fn owf_tcp_resume_truncated_closes_upstream_and_increments_metric() -> Result<()> {
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_addr = target_listener.local_addr()?;
    let (write_burst_tx, write_burst_rx) = tokio::sync::oneshot::channel::<()>();
    let (wrote_100k_tx, wrote_100k_rx) = tokio::sync::oneshot::channel::<()>();
    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();

    let target_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = target_listener.accept().await else {
            return;
        };
        let _ = write_burst_rx.await;
        let payload = vec![0x5a_u8; 100_000];
        let _ = sock.write_all(&payload).await;
        let _ = wrote_100k_tx.send(());
        let mut buf = [0u8; 256];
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
    let metrics = Metrics::new(&config);
    let mut r_cfg = ResumptionConfig::defaults_disabled();
    r_cfg.enabled = true;
    r_cfg.downlink_buffer_bytes = 65_536;
    let orphan_registry = Arc::new(OrphanRegistry::new(r_cfg, Arc::clone(&metrics)));
    let (routes, services, auth) =
        build_owf_state_with_registry(&config, Arc::clone(&metrics), orphan_registry);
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

    let nonce1 = [0x41u8; 8];
    let cookie1 = format!(
        "sid={}",
        encode_cookie_token(&auth_key, nonce1, now_unix_sec() as u32, &authority, OWF_PATH)
    );
    let (tx1, rx1) = mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(8);
    let body1 = axum::body::Body::new(StreamBody::new(Box::pin(futures_util::stream::unfold(
        rx1,
        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
    ))));
    let req1 = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{authority}{OWF_PATH}"))
        .header(header::COOKIE, &cookie1)
        .body(body1)?;
    let mut open1 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open1,
    );
    tx1.send(Ok(Frame::data(open1.freeze()))).await.unwrap();
    let mut resp1 = sender.send_request(req1).await?;
    let first1 = resp1.frame().await.expect("marker1")?.into_data().unwrap();
    let tag1 = compute_accept_tag(&auth_key, &nonce1);
    let c1 = match verify_accept_marker_prefix(&first1, &tag1) {
        AcceptMarkerCheck::Verified { consumed } => consumed,
        other => panic!("unexpected marker check: {other:?}"),
    };
    let mut buf1 = BytesMut::from(&first1[c1..]);
    let mut dec1 = OwfStreamDecoder::new_for_response(false);
    let session_id = loop {
        if let Some(frame) = dec1.decode(&mut buf1)? {
            match frame {
                OwfFrame::Pad(_) => continue,
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(ok.status, OwfOpenStatus::Ok);
                    break ok.issued_session.expect("session_id issued");
                },
                other => panic!("expected OPEN_OK, got {other:?}"),
            }
        }
        let chunk = resp1.frame().await.expect("open_ok1")?.into_data().unwrap();
        buf1.extend_from_slice(&chunk);
    };

    // Target writes 100_000 bytes (> 65_536 ring capacity) while the first carrier is alive
    // so the server reads them into DownlinkRing (evicting offset 0), before the client drops
    // its carrier without acknowledging them (down_acked = 0).
    let _ = write_burst_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), wrote_100k_rx).await??;
    let mut read_before_drop = 0usize;
    while read_before_drop < 100_000 {
        let Some(frame) = resp1.frame().await else {
            break;
        };
        if let Ok(d) = frame?.into_data() {
            read_before_drop += d.len();
        }
    }

    // Drop uplink without FIN -> server parks session with total_sent >= 100_000 > 65_536.
    drop(tx1);
    while let Some(Ok(_)) = resp1.frame().await {}

    // Client resumes with down_acked=0 -> expects ResumeTruncated + upstream EOF + metric.
    let nonce2 = [0x42u8; 8];
    let cookie2 = format!(
        "sid={}",
        encode_cookie_token(&auth_key, nonce2, now_unix_sec() as u32, &authority, OWF_PATH)
    );
    let mut open2 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id,
            down_acked: 0,
            device_id: None,
        }),
        &mut open2,
    );
    let req2 = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{authority}{OWF_PATH}"))
        .header(header::COOKIE, &cookie2)
        .body(axum::body::Body::from(open2.freeze()))?;
    let mut resp2 = sender.send_request(req2).await?;
    let mut body2 = BytesMut::new();
    while let Some(frame) = resp2.frame().await {
        if let Ok(d) = frame?.into_data() {
            body2.extend_from_slice(&d);
        }
    }
    let tag2 = compute_accept_tag(&auth_key, &nonce2);
    let c2 = match verify_accept_marker_prefix(&body2, &tag2) {
        AcceptMarkerCheck::Verified { consumed } => consumed,
        other => panic!("unexpected marker2: {other:?}"),
    };
    let mut tail2 = BytesMut::from(&body2[c2..]);
    let mut dec2 = OwfStreamDecoder::new_for_response(false);
    let f1 = dec2.decode(&mut tail2)?.expect("OPEN_OK(ResumeTruncated)");
    assert!(matches!(
        f1,
        OwfFrame::OpenOk(ref ok) if ok.status == OwfOpenStatus::ResumeTruncated
    ));
    let f2 = dec2.decode(&mut tail2)?.expect("trailing PAD");
    assert!(matches!(f2, OwfFrame::Pad(len) if (40..=160).contains(&len)));
    assert!(dec2.decode(&mut tail2)?.is_none());

    tokio::time::timeout(Duration::from_secs(2), eof_rx).await??;

    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains("outline_ss_orphan_downlink_replay_truncated_total")
            && rendered.contains("transport=\"owf\"")
            && rendered.contains("reason=\"evicted\""),
        "expected truncated metric in:\n{rendered}"
    );

    target_task.abort();
    server.abort();
    Ok(())
}

#[tokio::test]
async fn owf_tcp_reset_evicts_any_session_and_shutdown_signal_parks_without_fin_or_reset()
-> Result<()> {
    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_addr = target_listener.local_addr()?;
    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let Ok((mut sock, _)) = target_listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 256];
        loop {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = eof_tx.send(());
                    break;
                },
                Ok(n) => {
                    if sock.write_all(&buf[..n]).await.is_err() {
                        let _ = eof_tx.send(());
                        break;
                    }
                },
            }
        }
    });

    let listener1 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr1 = listener1.local_addr()?;
    let listener2 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr2 = listener2.local_addr()?;

    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);
    let mut config1 = sample_config(addr1);
    config1.endpoints.push(owf_endpoint(OWF_PATH));
    config1.users = vec![owf_user("alice", &secret)];
    let metrics1 = Metrics::new(&config1);
    let mut r_cfg = ResumptionConfig::defaults_disabled();
    r_cfg.enabled = true;
    r_cfg.downlink_buffer_bytes = 65_536;
    let shared_registry = Arc::new(OrphanRegistry::new(r_cfg, Arc::clone(&metrics1)));

    let (shutdown_tx, shutdown_signal) = shutdown_channel();
    let (routes1, services1, auth1) =
        build_owf_state_with_registry(&config1, metrics1, Arc::clone(&shared_registry));
    services1.set_shutdown_signal(shutdown_signal);
    let app1 = build_app(routes1, services1, auth1, None, None);
    let server1 =
        tokio::spawn(async move { serve_listener(listener1, app1, ShutdownSignal::never()).await });

    let mut config2 = sample_config(addr2);
    config2.endpoints.push(owf_endpoint(OWF_PATH));
    config2.users = vec![owf_user("alice", &secret)];
    let (routes2, services2, auth2) = build_owf_state_with_registry(
        &config2,
        Metrics::new(&config2),
        Arc::clone(&shared_registry),
    );
    let app2 = build_app(routes2, services2, auth2, None, None);
    let server2 =
        tokio::spawn(async move { serve_listener(listener2, app2, ShutdownSignal::never()).await });

    // Open active H2 stream on server1, exchange "ping".
    let tcp1 = TcpStream::connect(addr1).await?;
    let (mut sender1, conn1) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp1)).await?;
    tokio::spawn(async move {
        let _ = conn1.await;
    });
    let auth1_str = format!("localhost:{}", addr1.port());
    let nonce1 = [0x51u8; 8];
    let cookie1 = format!(
        "sid={}",
        encode_cookie_token(&auth_key, nonce1, now_unix_sec() as u32, &auth1_str, OWF_PATH)
    );
    let (tx1, rx1) = mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(8);
    let body1 = axum::body::Body::new(StreamBody::new(Box::pin(futures_util::stream::unfold(
        rx1,
        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
    ))));
    let req1 = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{auth1_str}{OWF_PATH}"))
        .header(header::COOKIE, &cookie1)
        .body(body1)?;
    let mut open1 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open1,
    );
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"ping")), &mut open1);
    tx1.send(Ok(Frame::data(open1.freeze()))).await.unwrap();

    let mut resp1 = sender1.send_request(req1).await?;
    let first1 = resp1.frame().await.expect("marker1")?.into_data().unwrap();
    let tag1 = compute_accept_tag(&auth_key, &nonce1);
    let c1 = match verify_accept_marker_prefix(&first1, &tag1) {
        AcceptMarkerCheck::Verified { consumed } => consumed,
        other => panic!("unexpected marker1: {other:?}"),
    };
    let mut buf1 = BytesMut::from(&first1[c1..]);
    let mut dec1 = OwfStreamDecoder::new_for_response(false);
    let mut id1 = None;
    let mut got_ping = Vec::new();
    while id1.is_none() || got_ping.len() < 4 {
        while let Some(frame) = dec1.decode(&mut buf1)? {
            match frame {
                OwfFrame::Pad(_) => {},
                OwfFrame::OpenOk(ok) => id1 = Some(ok.issued_session.expect("id1 issued")),
                OwfFrame::Data(d) => got_ping.extend_from_slice(&d),
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        if id1.is_some() && got_ping.len() >= 4 {
            break;
        }
        let chunk = resp1.frame().await.expect("ping chunk")?.into_data().unwrap();
        buf1.extend_from_slice(&chunk);
    }
    let id1 = id1.expect("id1 issued");
    assert_eq!(got_ping, b"ping");

    // Trigger ShutdownSignal: response stream must close WITHOUT OwfFrame::Fin or OwfFrame::Reset!
    shutdown_tx.send();
    while let Some(frame) = tokio::time::timeout(Duration::from_secs(2), resp1.frame()).await? {
        if let Ok(data) = frame?.into_data() {
            buf1.extend_from_slice(&data);
            while let Some(f) = dec1.decode(&mut buf1)? {
                match f {
                    OwfFrame::Pad(_) => {},
                    OwfFrame::Fin | OwfFrame::Reset(_) => {
                        panic!("ShutdownSignal must NOT emit Fin or Reset, got {f:?}");
                    },
                    other => panic!("unexpected frame on shutdown: {other:?}"),
                }
            }
        }
    }
    drop(tx1);
    assert_eq!(
        shared_registry.probe_park(id1, ParkQuery::Exact(ParkShape::OwfTcp)),
        ParkProbe::Splicable(Some(ParkShape::OwfTcp))
    );

    // Resume on server2, then send OwfFrame::Reset(Abort): session must NOT park.
    let tcp2 = TcpStream::connect(addr2).await?;
    let (mut sender2, conn2) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp2)).await?;
    tokio::spawn(async move {
        let _ = conn2.await;
    });
    let auth2_str = format!("localhost:{}", addr2.port());
    let nonce2 = [0x52u8; 8];
    let cookie2 = format!(
        "sid={}",
        encode_cookie_token(&auth_key, nonce2, now_unix_sec() as u32, &auth2_str, OWF_PATH)
    );
    let (tx2, rx2) = mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(8);
    let body2 = axum::body::Body::new(StreamBody::new(Box::pin(futures_util::stream::unfold(
        rx2,
        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
    ))));
    let req2 = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{auth2_str}{OWF_PATH}"))
        .header(header::COOKIE, &cookie2)
        .body(body2)?;
    let mut open2 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: id1,
            down_acked: 4,
            device_id: None,
        }),
        &mut open2,
    );
    tx2.send(Ok(Frame::data(open2.freeze()))).await.unwrap();
    let mut resp2 = sender2.send_request(req2).await?;
    let first2 = resp2.frame().await.expect("marker2")?.into_data().unwrap();
    let tag2 = compute_accept_tag(&auth_key, &nonce2);
    let c2 = match verify_accept_marker_prefix(&first2, &tag2) {
        AcceptMarkerCheck::Verified { consumed } => consumed,
        other => panic!("unexpected marker2: {other:?}"),
    };
    let mut buf2 = BytesMut::from(&first2[c2..]);
    let mut dec2 = OwfStreamDecoder::new_for_response(false);
    let id2 = loop {
        if let Some(frame) = dec2.decode(&mut buf2)? {
            match frame {
                OwfFrame::Pad(_) => continue,
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(ok.status, OwfOpenStatus::Ok);
                    assert_eq!(
                        ok.resume_hit,
                        Some(OwfResumeHit::Tcp { up_acked: 4, replay_len: 0 })
                    );
                    break ok.issued_session.expect("id2 issued");
                },
                other => panic!("expected OPEN_OK, got {other:?}"),
            }
        }
        let chunk = resp2.frame().await.expect("open_ok2")?.into_data().unwrap();
        buf2.extend_from_slice(&chunk);
    };

    let mut reset_buf = BytesMut::new();
    encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut reset_buf);
    tx2.send(Ok(Frame::data(reset_buf.freeze()))).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), eof_rx).await??;
    while let Some(Ok(_)) = resp2.frame().await {}
    drop(tx2);

    assert_eq!(
        shared_registry.probe_park(id2, ParkQuery::Exact(ParkShape::OwfTcp)),
        ParkProbe::Missing
    );

    server1.abort();
    server2.abort();
    Ok(())
}

#[tokio::test]
async fn owf_udp_resume_preserves_source_port_and_drains_buffered_packets() -> Result<()> {
    let udp_sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let udp_addr = udp_sock.local_addr()?;

    let (send_5_tx, send_5_rx) = tokio::sync::oneshot::channel::<()>();
    let (sent_5_tx, sent_5_rx) = tokio::sync::oneshot::channel::<()>();
    let (peer1_tx, peer1_rx) = tokio::sync::oneshot::channel::<u16>();
    let (peer2_tx, peer2_rx) = tokio::sync::oneshot::channel::<u16>();

    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        let (n, peer1) = udp_sock.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"udp-first");
        let _ = peer1_tx.send(peer1.port());
        udp_sock.send_to(b"pong-1", peer1).await.unwrap();

        let _ = send_5_rx.await;
        for i in 0..5u8 {
            let pkt = format!("queued-{i}");
            udp_sock.send_to(pkt.as_bytes(), peer1).await.unwrap();
        }
        let _ = sent_5_tx.send(());

        let (n2, peer2) = udp_sock.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n2], b"udp-after-resume");
        let _ = peer2_tx.send(peer2.port());
        udp_sock.send_to(b"pong-after", peer2).await.unwrap();
    });

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let secret = test_owf_secret();
    let auth_key = OwfAuthKey::derive(&secret);
    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let metrics = Metrics::new(&config);
    let mut r_cfg = ResumptionConfig::defaults_disabled();
    r_cfg.enabled = true;
    let orphan_registry = Arc::new(OrphanRegistry::new(r_cfg, Arc::clone(&metrics)));
    let (routes, services, auth) = build_owf_state_with_registry(&config, metrics, orphan_registry);
    let app = build_app(routes, services, auth, None, None);
    let server =
        tokio::spawn(async move { serve_listener(listener, app, ShutdownSignal::never()).await });

    // Step 1: Open UDP session on owf_h2 with resume_capable=true, send "udp-first", get pong-1.
    let h2_tcp = TcpStream::connect(addr).await?;
    let (mut h2_sender, h2_conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(h2_tcp)).await?;
    tokio::spawn(async move {
        let _ = h2_conn.await;
    });
    let authority = format!("localhost:{}", addr.port());
    let nonce1 = [0x61u8; 8];
    let cookie1 = format!(
        "sid={}",
        encode_cookie_token(&auth_key, nonce1, now_unix_sec() as u32, &authority, OWF_PATH)
    );
    let (tx1, rx1) = mpsc::channel::<Result<Frame<Bytes>, std::convert::Infallible>>(8);
    let body1 = axum::body::Body::new(StreamBody::new(Box::pin(futures_util::stream::unfold(
        rx1,
        |mut rx| async move { rx.recv().await.map(|item| (item, rx)) },
    ))));
    let req1 = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{authority}{OWF_PATH}"))
        .header(header::COOKIE, &cookie1)
        .body(body1)?;
    let mut open1 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, udp_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open1,
    );
    encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"udp-first"),
        },
        &mut open1,
    );
    tx1.send(Ok(Frame::data(open1.freeze()))).await.unwrap();

    let mut resp1 = h2_sender.send_request(req1).await?;
    let first1 = resp1.frame().await.expect("marker1")?.into_data().unwrap();
    let tag1 = compute_accept_tag(&auth_key, &nonce1);
    let c1 = match verify_accept_marker_prefix(&first1, &tag1) {
        AcceptMarkerCheck::Verified { consumed } => consumed,
        other => panic!("unexpected marker1: {other:?}"),
    };
    let mut buf1 = BytesMut::from(&first1[c1..]);
    let mut dec1 = OwfStreamDecoder::new_for_response(true);
    let mut uid1 = None;
    let mut got_pong1 = false;
    while uid1.is_none() || !got_pong1 {
        while let Some(frame) = dec1.decode(&mut buf1)? {
            match frame {
                OwfFrame::Pad(_) => {},
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(ok.status, OwfOpenStatus::Ok);
                    uid1 = Some(ok.issued_session.expect("uid1 issued"));
                },
                OwfFrame::Udp { payload, .. } => {
                    assert_eq!(payload.as_ref(), b"pong-1");
                    got_pong1 = true;
                },
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        if uid1.is_some() && got_pong1 {
            break;
        }
        let chunk = resp1.frame().await.expect("pong1")?.into_data().unwrap();
        buf1.extend_from_slice(&chunk);
    }
    let uid1 = uid1.expect("uid1 issued");
    let peer_port_1 = tokio::time::timeout(Duration::from_secs(2), peer1_rx).await??;

    // Abort H2 stream without FIN -> server parks UDP session.
    drop(tx1);
    while let Some(Ok(_)) = resp1.frame().await {}

    // Target sends 5 packets to peer_port_1 while parked.
    let _ = send_5_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), sent_5_rx).await??;
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Step 2: Resume uid1 on owf_h1, verify OPEN_OK(RESUME_HIT) + 5 queued packets + same source port.
    let stream_id = "h1ResumedUdp01";
    let get_nonce = [0x62u8; 8];
    let post_nonce = [0x63u8; 8];
    let get_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, get_nonce, now_unix_sec() as u32, &authority, OWF_PATH)
    );
    let post_cookie = format!(
        "sid={}",
        encode_cookie_token(&auth_key, post_nonce, now_unix_sec() as u32, &authority, OWF_PATH)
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
    let h1_tag = compute_accept_tag(&auth_key, &get_nonce);
    let mut h1_buf = BytesMut::new();
    loop {
        let data = get_resp.frame().await.expect("h1 marker")?.into_data().unwrap();
        h1_buf.extend_from_slice(&data);
        if let AcceptMarkerCheck::Verified { consumed } =
            verify_accept_marker_prefix(&h1_buf, &h1_tag)
        {
            let _ = h1_buf.split_to(consumed);
            break;
        }
    }

    let post_client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let mut post0 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: true,
            dgram_capable: false,
            session_id: uid1,
            down_acked: 0,
            device_id: None,
        }),
        &mut post0,
    );
    let post0_req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{authority}{OWF_PATH}/{stream_id}/0"))
        .header(header::HOST, &authority)
        .header(header::COOKIE, &post_cookie)
        .body(Full::new(post0.freeze()))?;
    assert_eq!(post_client.request(post0_req).await?.status(), StatusCode::OK);

    let mut h1_dec = OwfStreamDecoder::new_for_response(true);
    let mut got_open_ok = false;
    let mut queued_received = Vec::new();
    while !got_open_ok || queued_received.len() < 5 {
        while let Some(frame) = h1_dec.decode(&mut h1_buf)? {
            match frame {
                OwfFrame::Pad(_) => {},
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(ok.status, OwfOpenStatus::Ok);
                    assert_eq!(ok.resume_hit, Some(OwfResumeHit::Udp));
                    assert!(!ok.dgram_ok);
                    assert!(ok.issued_session.is_some());
                    got_open_ok = true;
                },
                OwfFrame::Udp { payload, .. } => {
                    queued_received.push(payload);
                },
                other => panic!("unexpected frame on H1 UDP resume: {other:?}"),
            }
        }
        if got_open_ok && queued_received.len() >= 5 {
            break;
        }
        let chunk = tokio::time::timeout(Duration::from_secs(2), get_resp.frame())
            .await?
            .expect("queued udp packet")?
            .into_data()
            .unwrap();
        h1_buf.extend_from_slice(&chunk);
    }
    let expected_queued: Vec<Bytes> =
        (0..5u8).map(|i| Bytes::from(format!("queued-{i}"))).collect();
    assert_eq!(queued_received, expected_queued);

    // Send another UDP packet over resumed session -> peer_port must match peer_port_1!
    let mut post1 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"udp-after-resume"),
        },
        &mut post1,
    );
    let post1_req = hyper::Request::builder()
        .method(Method::POST)
        .uri(format!("http://{authority}{OWF_PATH}/{stream_id}/1"))
        .header(header::HOST, &authority)
        .header(header::COOKIE, &post_cookie)
        .body(Full::new(post1.freeze()))?;
    assert_eq!(post_client.request(post1_req).await?.status(), StatusCode::OK);

    let peer_port_2 = tokio::time::timeout(Duration::from_secs(2), peer2_rx).await??;
    assert_eq!(peer_port_2, peer_port_1);

    let mut got_after = false;
    let mut sent_fin = false;
    let mut got_fin = false;
    while !got_fin {
        while let Some(frame) = h1_dec.decode(&mut h1_buf)? {
            match frame {
                OwfFrame::Pad(_) => {},
                OwfFrame::Udp { payload, .. } => {
                    assert_eq!(payload.as_ref(), b"pong-after");
                    got_after = true;
                    if !sent_fin {
                        let mut post2 = BytesMut::new();
                        encode_frame_into(&OwfFrame::Fin, &mut post2);
                        let post2_req = hyper::Request::builder()
                            .method(Method::POST)
                            .uri(format!("http://{authority}{OWF_PATH}/{stream_id}/2"))
                            .header(header::HOST, &authority)
                            .header(header::COOKIE, &post_cookie)
                            .body(Full::new(post2.freeze()))?;
                        assert_eq!(post_client.request(post2_req).await?.status(), StatusCode::OK);
                        sent_fin = true;
                    }
                },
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
        let Some(frame) = get_resp.frame().await else {
            break;
        };
        if let Ok(d) = frame?.into_data() {
            h1_buf.extend_from_slice(&d);
        }
    }
    assert!(got_after);
    assert!(got_fin);

    drop(get_resp);
    drop(get_sender);
    get_conn_task.abort();
    udp_task.abort();
    server.abort();
    Ok(())
}

#[tokio::test]
async fn owf_tcp_resume_sink_drop_before_open_ok_keeps_original_session_id() -> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_addr = target_listener.local_addr()?;
    let target_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_listener.accept().await {
            let mut buf = [0u8; 64];
            while let Ok(n) = sock.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        }
    });

    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let secret = test_owf_secret();
    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let metrics = Metrics::new(&config);
    let mut r_cfg = ResumptionConfig::defaults_disabled();
    r_cfg.enabled = true;
    r_cfg.downlink_buffer_bytes = 65_536;
    let orphan_registry = Arc::new(OrphanRegistry::new(r_cfg, Arc::clone(&metrics)));
    let (_routes, services, _auth) =
        build_owf_state_with_registry(&config, metrics, Arc::clone(&orphan_registry));
    let user = OwfUser::from_entry(&config.users[0])?.expect("owf user");

    // 1. Open Fresh resume-capable TCP session and drop uplink without FIN to park id1.
    let (up_tx1, mut up_rx1) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up_stream1 = futures_util::stream::poll_fn(move |cx| up_rx1.poll_recv(cx));
    let uplink1 = OwfUplinkSource::H2(axum::body::Body::from_stream(up_stream1).into_data_stream());
    let (dn_tx1, mut dn_rx1) = mpsc::channel::<Bytes>(8);
    let sink1 = OwfDownlinkSink::H2(dn_tx1);

    let t1 = tokio::spawn(run_owf_session(
        uplink1,
        sink1,
        Arc::clone(&services),
        user.clone(),
        "127.0.0.1:41001".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));
    let mut open1 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open1,
    );
    up_tx1.send(Ok(open1.freeze())).await.unwrap();
    let mut dec1 = OwfStreamDecoder::new_for_response(false);
    let mut buf1 = BytesMut::new();
    let id1 = loop {
        let chunk = dn_rx1.recv().await.expect("open_ok 1");
        buf1.extend_from_slice(&chunk);
        if let Some(frame) = dec1.decode(&mut buf1)? {
            match frame {
                OwfFrame::Pad(_) => continue,
                OwfFrame::OpenOk(ok) => break ok.issued_session.expect("id1 issued"),
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    };
    drop(up_tx1);
    while dn_rx1.recv().await.is_some() {}
    t1.await?;
    assert_eq!(
        orphan_registry.probe_park(id1, ParkQuery::Exact(ParkShape::OwfTcp)),
        ParkProbe::Splicable(Some(ParkShape::OwfTcp))
    );

    // 2. Attempt Resume(id1) with an already-closed downlink sink (fails BEFORE OPEN_OK).
    let (up_tx2, mut up_rx2) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up_stream2 = futures_util::stream::poll_fn(move |cx| up_rx2.poll_recv(cx));
    let uplink2 = OwfUplinkSource::H2(axum::body::Body::from_stream(up_stream2).into_data_stream());
    let (dead_tx2, dead_rx2) = mpsc::channel::<Bytes>(1);
    drop(dead_rx2);
    let sink2 = OwfDownlinkSink::H2(dead_tx2);

    let mut open2 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: id1,
            down_acked: 0,
            device_id: None,
        }),
        &mut open2,
    );
    up_tx2.send(Ok(open2.freeze())).await.unwrap();
    run_owf_session(
        uplink2,
        sink2,
        Arc::clone(&services),
        user.clone(),
        "127.0.0.1:41002".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    )
    .await;
    drop(up_tx2);

    // Original id1 must remain parked for safe retry; no orphan under unknown next_session_id.
    assert_eq!(orphan_registry.len(), 1);
    assert_eq!(
        orphan_registry.probe_park(id1, ParkQuery::Exact(ParkShape::OwfTcp)),
        ParkProbe::Splicable(Some(ParkShape::OwfTcp))
    );

    // 3. Retry Resume(id1) on a healthy sink succeeds.
    let (up_tx3, mut up_rx3) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up_stream3 = futures_util::stream::poll_fn(move |cx| up_rx3.poll_recv(cx));
    let uplink3 = OwfUplinkSource::H2(axum::body::Body::from_stream(up_stream3).into_data_stream());
    let (dn_tx3, mut dn_rx3) = mpsc::channel::<Bytes>(8);
    let sink3 = OwfDownlinkSink::H2(dn_tx3);
    let t3 = tokio::spawn(run_owf_session(
        uplink3,
        sink3,
        Arc::clone(&services),
        user,
        "127.0.0.1:41003".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));
    let mut open3 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: id1,
            down_acked: 0,
            device_id: None,
        }),
        &mut open3,
    );
    up_tx3.send(Ok(open3.freeze())).await.unwrap();
    let mut dec3 = OwfStreamDecoder::new_for_response(false);
    let mut buf3 = BytesMut::new();
    let ok3 = loop {
        let chunk = dn_rx3.recv().await.expect("open_ok 3");
        buf3.extend_from_slice(&chunk);
        if let Some(frame) = dec3.decode(&mut buf3)? {
            match frame {
                OwfFrame::Pad(_) => continue,
                OwfFrame::OpenOk(ok) => break ok,
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    };
    assert_eq!(ok3.status, OwfOpenStatus::Ok);
    assert_eq!(ok3.resume_hit, Some(OwfResumeHit::Tcp { up_acked: 0, replay_len: 0 }));
    let mut reset3 = BytesMut::new();
    encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut reset3);
    let _ = up_tx3.send(Ok(reset3.freeze())).await;
    drop(up_tx3);
    t3.await?;
    target_task.abort();
    Ok(())
}

#[tokio::test]
async fn owf_udp_resume_sink_drop_before_open_ok_keeps_original_session_id() -> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

    let udp_sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let udp_addr = udp_sock.local_addr()?;
    let (got_pkt_tx, got_pkt_rx) = tokio::sync::oneshot::channel::<SocketAddr>();
    let udp_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        if let Ok((_, peer)) = udp_sock.recv_from(&mut buf).await {
            let _ = got_pkt_tx.send(peer);
            let _ = udp_sock.send_to(b"udp-pong", peer).await;
        }
    });

    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let secret = test_owf_secret();
    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let metrics = Metrics::new(&config);
    let mut r_cfg = ResumptionConfig::defaults_disabled();
    r_cfg.enabled = true;
    let orphan_registry = Arc::new(OrphanRegistry::new(r_cfg, Arc::clone(&metrics)));
    let (_routes, services, _auth) =
        build_owf_state_with_registry(&config, metrics, Arc::clone(&orphan_registry));
    let user = OwfUser::from_entry(&config.users[0])?.expect("owf user");

    // 1. Park UDP session uid1, letting "udp-pong" queue while parked.
    let (up_tx1, mut up_rx1) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up_stream1 = futures_util::stream::poll_fn(move |cx| up_rx1.poll_recv(cx));
    let uplink1 = OwfUplinkSource::H2(axum::body::Body::from_stream(up_stream1).into_data_stream());
    let (dn_tx1, mut dn_rx1) = mpsc::channel::<Bytes>(8);
    let sink1 = OwfDownlinkSink::H2(dn_tx1);

    let t1 = tokio::spawn(run_owf_session(
        uplink1,
        sink1,
        Arc::clone(&services),
        user.clone(),
        "127.0.0.1:42001".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));
    let mut open1 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, udp_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open1,
    );
    encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"udp-hi"),
        },
        &mut open1,
    );
    up_tx1.send(Ok(open1.freeze())).await.unwrap();
    let mut dec1 = OwfStreamDecoder::new_for_response(true);
    let mut buf1 = BytesMut::new();
    let uid1 = loop {
        let chunk = dn_rx1.recv().await.expect("open_ok 1");
        buf1.extend_from_slice(&chunk);
        if let Some(frame) = dec1.decode(&mut buf1)? {
            match frame {
                OwfFrame::Pad(_) => continue,
                OwfFrame::OpenOk(ok) => break ok.issued_session.expect("uid1 issued"),
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    };
    let _peer = tokio::time::timeout(Duration::from_secs(2), got_pkt_rx).await??;
    drop(up_tx1);
    while dn_rx1.recv().await.is_some() {}
    t1.await?;
    assert_eq!(
        orphan_registry.probe_park(uid1, ParkQuery::Exact(ParkShape::OwfUdp)),
        ParkProbe::Splicable(Some(ParkShape::OwfUdp))
    );

    // 2. Attempt Resume(uid1) with dead sink (fails BEFORE OPEN_OK).
    let (up_tx2, mut up_rx2) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up_stream2 = futures_util::stream::poll_fn(move |cx| up_rx2.poll_recv(cx));
    let uplink2 = OwfUplinkSource::H2(axum::body::Body::from_stream(up_stream2).into_data_stream());
    let (dead_tx2, dead_rx2) = mpsc::channel::<Bytes>(1);
    drop(dead_rx2);
    let sink2 = OwfDownlinkSink::H2(dead_tx2);

    let mut open2 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: true,
            dgram_capable: false,
            session_id: uid1,
            down_acked: 0,
            device_id: None,
        }),
        &mut open2,
    );
    up_tx2.send(Ok(open2.freeze())).await.unwrap();
    run_owf_session(
        uplink2,
        sink2,
        Arc::clone(&services),
        user.clone(),
        "127.0.0.1:42002".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    )
    .await;
    drop(up_tx2);

    assert_eq!(orphan_registry.len(), 1);
    assert_eq!(
        orphan_registry.probe_park(uid1, ParkQuery::Exact(ParkShape::OwfUdp)),
        ParkProbe::Splicable(Some(ParkShape::OwfUdp))
    );

    // 3. Retry Resume(uid1) succeeds.
    let (up_tx3, mut up_rx3) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up_stream3 = futures_util::stream::poll_fn(move |cx| up_rx3.poll_recv(cx));
    let uplink3 = OwfUplinkSource::H2(axum::body::Body::from_stream(up_stream3).into_data_stream());
    let (dn_tx3, mut dn_rx3) = mpsc::channel::<Bytes>(8);
    let sink3 = OwfDownlinkSink::H2(dn_tx3);
    let t3 = tokio::spawn(run_owf_session(
        uplink3,
        sink3,
        Arc::clone(&services),
        user,
        "127.0.0.1:42003".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));
    let mut open3 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: true,
            dgram_capable: false,
            session_id: uid1,
            down_acked: 0,
            device_id: None,
        }),
        &mut open3,
    );
    up_tx3.send(Ok(open3.freeze())).await.unwrap();
    let mut dec3 = OwfStreamDecoder::new_for_response(true);
    let mut buf3 = BytesMut::new();
    let ok3 = loop {
        let chunk = dn_rx3.recv().await.expect("open_ok 3");
        buf3.extend_from_slice(&chunk);
        if let Some(frame) = dec3.decode(&mut buf3)? {
            match frame {
                OwfFrame::Pad(_) => continue,
                OwfFrame::OpenOk(ok) => break ok,
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    };
    assert_eq!(ok3.status, OwfOpenStatus::Ok);
    assert_eq!(ok3.resume_hit, Some(OwfResumeHit::Udp));
    let mut reset3 = BytesMut::new();
    encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut reset3);
    let _ = up_tx3.send(Ok(reset3.freeze())).await;
    drop(up_tx3);
    t3.await?;
    udp_task.abort();
    Ok(())
}

#[tokio::test]
async fn owf_tcp_resume_partial_replay_drop_preserves_client_fin() -> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_addr = target_listener.local_addr()?;
    let (send_40k_tx, send_40k_rx) = tokio::sync::oneshot::channel::<()>();
    let (sent_40k_tx, sent_40k_rx) = tokio::sync::oneshot::channel::<()>();
    let (target_eof_tx, target_eof_rx) = tokio::sync::oneshot::channel::<()>();
    let (close_target_tx, close_target_rx) = tokio::sync::oneshot::channel::<()>();

    let target_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = target_listener.accept().await else {
            return;
        };
        let _ = send_40k_rx.await;
        sock.write_all(&vec![0x7b_u8; 40_000]).await.unwrap();
        let _ = sent_40k_tx.send(());

        let mut buf = [0u8; 64];
        loop {
            match sock.read(&mut buf).await {
                Ok(0) => {
                    let _ = target_eof_tx.send(());
                    break;
                },
                Ok(_) => {},
                Err(_) => break,
            }
        }
        let _ = close_target_rx.await;
        let _ = sock.shutdown().await;
    });

    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let secret = test_owf_secret();
    let mut config = sample_config(addr);
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![owf_user("alice", &secret)];
    let metrics = Metrics::new(&config);
    let mut r_cfg = ResumptionConfig::defaults_disabled();
    r_cfg.enabled = true;
    r_cfg.downlink_buffer_bytes = 65_536;
    let orphan_registry = Arc::new(OrphanRegistry::new(r_cfg, Arc::clone(&metrics)));
    let (_routes, services, _auth) =
        build_owf_state_with_registry(&config, metrics, Arc::clone(&orphan_registry));
    let user = OwfUser::from_entry(&config.users[0])?.expect("owf user");

    // 1. Fresh session -> park id1 -> target writes 40_000B (> 2 H2 records).
    let (up_tx1, mut up_rx1) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up_stream1 = futures_util::stream::poll_fn(move |cx| up_rx1.poll_recv(cx));
    let uplink1 = OwfUplinkSource::H2(axum::body::Body::from_stream(up_stream1).into_data_stream());
    let (dn_tx1, mut dn_rx1) = mpsc::channel::<Bytes>(8);
    let sink1 = OwfDownlinkSink::H2(dn_tx1);

    let t1 = tokio::spawn(run_owf_session(
        uplink1,
        sink1,
        Arc::clone(&services),
        user.clone(),
        "127.0.0.1:43001".parse().unwrap(),
        crate::metrics::Protocol::XhttpH3,
        None,
    ));
    let mut open1 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open1,
    );
    up_tx1.send(Ok(open1.freeze())).await.unwrap();
    let mut dec1 = OwfStreamDecoder::new_for_response(false);
    let mut buf1 = BytesMut::new();
    let id1 = loop {
        let chunk = dn_rx1.recv().await.expect("open_ok 1");
        buf1.extend_from_slice(&chunk);
        if let Some(frame) = dec1.decode(&mut buf1)? {
            match frame {
                OwfFrame::Pad(_) => continue,
                OwfFrame::OpenOk(ok) => break ok.issued_session.expect("id1 issued"),
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    };
    let _ = send_40k_tx.send(());
    tokio::time::timeout(Duration::from_secs(2), sent_40k_rx).await??;
    let mut drained_initial = 0usize;
    while drained_initial < 40_000 {
        let chunk = tokio::time::timeout(Duration::from_secs(2), dn_rx1.recv())
            .await?
            .expect("40k chunk on carrier 1");
        buf1.extend_from_slice(&chunk);
        while let Some(frame) = dec1.decode(&mut buf1)? {
            if let OwfFrame::Data(d) = frame {
                drained_initial += d.len();
            }
        }
    }
    drop(up_tx1);
    while dn_rx1.recv().await.is_some() {}
    t1.await?;

    // 2. Resume(id1) + OwfFrame::Fin in initial chunk; drop sink after reading 1st record (OPEN_OK + partial replay).
    let (up_tx2, mut up_rx2) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up_stream2 = futures_util::stream::poll_fn(move |cx| up_rx2.poll_recv(cx));
    let uplink2 = OwfUplinkSource::H2(axum::body::Body::from_stream(up_stream2).into_data_stream());
    let (dn_tx2, mut dn_rx2) = mpsc::channel::<Bytes>(1);
    let sink2 = OwfDownlinkSink::H2(dn_tx2);

    let t2 = tokio::spawn(run_owf_session(
        uplink2,
        sink2,
        Arc::clone(&services),
        user.clone(),
        "127.0.0.1:43002".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));
    let mut open2 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: id1,
            down_acked: 0,
            device_id: None,
        }),
        &mut open2,
    );
    encode_frame_into(&OwfFrame::Fin, &mut open2);
    up_tx2.send(Ok(open2.freeze())).await.unwrap();

    // Read only the first record (contains OPEN_OK with id2) and immediately drop dn_rx2 -> Err(true).
    let mut dec2 = OwfStreamDecoder::new_for_response(false);
    let mut buf2 = BytesMut::new();
    let mut first_received = 0u64;
    let id2 = loop {
        let chunk = dn_rx2.recv().await.expect("first replay record");
        buf2.extend_from_slice(&chunk);
        let mut issued = None;
        while let Some(frame) = dec2.decode(&mut buf2)? {
            match frame {
                OwfFrame::Pad(_) => {},
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(ok.status, OwfOpenStatus::Ok);
                    assert_eq!(
                        ok.resume_hit,
                        Some(OwfResumeHit::Tcp { up_acked: 0, replay_len: 40_000 })
                    );
                    issued = Some(ok.issued_session.expect("id2 issued"));
                },
                OwfFrame::Data(d) => first_received += d.len() as u64,
                other => panic!("unexpected frame: {other:?}"),
            }
        }
        if let Some(id2) = issued {
            assert!(first_received < 40_000, "first chunk must be partial replay");
            break id2;
        }
    };
    drop(dn_rx2);
    drop(up_tx2);
    t2.await?;

    // Target must have seen client FIN shutdown, and session must be re-parked under id2.
    tokio::time::timeout(Duration::from_secs(2), target_eof_rx).await??;
    assert_ne!(id2, id1);
    assert_eq!(
        orphan_registry.probe_park(id1, ParkQuery::Exact(ParkShape::OwfTcp)),
        ParkProbe::Missing
    );
    assert_eq!(
        orphan_registry.probe_park(id2, ParkQuery::Exact(ParkShape::OwfTcp)),
        ParkProbe::Splicable(Some(ParkShape::OwfTcp))
    );

    // 3. Resume(id2) without sending another FIN; close target -> server sends Fin and completes CleanMutualFin!
    let (up_tx3, mut up_rx3) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let up_stream3 = futures_util::stream::poll_fn(move |cx| up_rx3.poll_recv(cx));
    let uplink3 = OwfUplinkSource::H2(axum::body::Body::from_stream(up_stream3).into_data_stream());
    let (dn_tx3, mut dn_rx3) = mpsc::channel::<Bytes>(8);
    let sink3 = OwfDownlinkSink::H2(dn_tx3);

    let t3 = tokio::spawn(run_owf_session(
        uplink3,
        sink3,
        Arc::clone(&services),
        user,
        "127.0.0.1:43003".parse().unwrap(),
        crate::metrics::Protocol::XhttpH3,
        None,
    ));
    let mut open3 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: id2,
            down_acked: first_received,
            device_id: None,
        }),
        &mut open3,
    );
    up_tx3.send(Ok(open3.freeze())).await.unwrap();
    let _ = close_target_tx.send(());

    let mut dec3 = OwfStreamDecoder::new_for_response(false);
    let mut buf3 = BytesMut::new();
    let mut total_after = first_received;
    let mut got_fin = false;
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(2), dn_rx3.recv()).await? {
        buf3.extend_from_slice(&chunk);
        while let Some(frame) = dec3.decode(&mut buf3)? {
            match frame {
                OwfFrame::Pad(_) => {},
                OwfFrame::OpenOk(ok) => assert_eq!(ok.status, OwfOpenStatus::Ok),
                OwfFrame::Data(d) => total_after += d.len() as u64,
                OwfFrame::Fin => got_fin = true,
                other => panic!("unexpected frame on retry: {other:?}"),
            }
        }
    }
    t3.await?;
    assert!(got_fin, "preserved client_fin_received must yield CleanMutualFin on target EOF");
    assert_eq!(total_after, 40_000);
    assert_eq!(orphan_registry.len(), 0);
    target_task.abort();
    Ok(())
}

#[tokio::test]
async fn owf_tcp_parked_socket_with_256kib_kernel_backlog_resumes_without_false_truncation()
-> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_addr = target_listener.local_addr()?;
    let (parked_tx, parked_rx) = tokio::sync::oneshot::channel::<()>();
    let (burst_done_tx, burst_done_rx) = tokio::sync::oneshot::channel::<()>();

    let expected_burst: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
    let burst_srv = expected_burst.clone();
    let target_task = tokio::spawn(async move {
        let Ok((mut sock, _)) = target_listener.accept().await else {
            return;
        };
        let _ = parked_rx.await;
        // Write 256 KiB (> 64 KiB DownlinkRing) while the session is parked in OrphanRegistry.
        let mut burst_done_tx = Some(burst_done_tx);
        let mut offset = 0usize;
        while offset < burst_srv.len() {
            let end = (offset + 32 * 1024).min(burst_srv.len());
            sock.write_all(&burst_srv[offset..end]).await.unwrap();
            offset = end;
            if offset >= 96 * 1024
                && let Some(tx) = burst_done_tx.take()
            {
                let _ = tx.send(());
            }
        }
        let _ = sock.shutdown().await;
    });

    let secret = test_owf_secret();
    let user = owf_user("alice", &secret);
    let mut config = sample_config("127.0.0.1:0".parse().unwrap());
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![user.clone()];
    let metrics = Metrics::new(&config);
    let mut r_cfg = ResumptionConfig::defaults_disabled();
    r_cfg.enabled = true;
    r_cfg.downlink_buffer_bytes = 65_536;
    let orphan_registry = Arc::new(OrphanRegistry::new(r_cfg, Arc::clone(&metrics)));
    let (_routes, services, _auth) =
        build_owf_state_with_registry(&config, metrics, Arc::clone(&orphan_registry));
    let owf_user_entry = OwfUser::from_entry(&config.users[0])?.expect("owf user");

    // 1. Fresh TCP session -> get id1 -> drop carrier without FIN.
    let (up_tx1, mut up_rx1) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink1 = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| {
            up_rx1.poll_recv(cx)
        }))
        .into_data_stream(),
    );
    let (dn_tx1, mut dn_rx1) = mpsc::channel::<Bytes>(8);
    let t1 = tokio::spawn(run_owf_session(
        uplink1,
        OwfDownlinkSink::H2(dn_tx1),
        Arc::clone(&services),
        owf_user_entry.clone(),
        "127.0.0.1:44001".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));
    let mut open1 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open1,
    );
    up_tx1.send(Ok(open1.freeze())).await.unwrap();
    let mut dec1 = OwfStreamDecoder::new_for_response(false);
    let mut buf1 = BytesMut::new();
    let id1 = loop {
        let chunk = dn_rx1.recv().await.expect("open_ok1");
        buf1.extend_from_slice(&chunk);
        if let Some(frame) = dec1.decode(&mut buf1)?
            && let OwfFrame::OpenOk(ok) = frame
        {
            break ok.issued_session.expect("id1");
        }
    };
    drop(up_tx1);
    t1.await?;
    assert_eq!(orphan_registry.len(), 1);

    // 2. Target pushes >= 96 KiB (and up to 256 KiB) into the parked socket's kernel SO_RCVBUF.
    let _ = parked_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), burst_done_rx).await??;
    tokio::time::sleep(Duration::from_millis(20)).await;

    // 3. Resume(id1, down_acked=0) MUST succeed with RESUME_HIT (NOT ResumeTruncated!) and deliver all 256 KiB.
    let (up_tx2, mut up_rx2) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink2 = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| {
            up_rx2.poll_recv(cx)
        }))
        .into_data_stream(),
    );
    let (dn_tx2, mut dn_rx2) = mpsc::channel::<Bytes>(32);
    let t2 = tokio::spawn(run_owf_session(
        uplink2,
        OwfDownlinkSink::H2(dn_tx2),
        Arc::clone(&services),
        owf_user_entry,
        "127.0.0.1:44002".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));
    let mut open2 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: id1,
            down_acked: 0,
            device_id: None,
        }),
        &mut open2,
    );
    encode_frame_into(&OwfFrame::Fin, &mut open2);
    up_tx2.send(Ok(open2.freeze())).await.unwrap();

    let mut dec2 = OwfStreamDecoder::new_for_response(false);
    let mut buf2 = BytesMut::new();
    let mut received = Vec::with_capacity(256 * 1024);
    let mut got_fin = false;
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), dn_rx2.recv()).await? {
        buf2.extend_from_slice(&chunk);
        while let Some(frame) = dec2.decode(&mut buf2)? {
            match frame {
                OwfFrame::Pad(_) => {},
                OwfFrame::OpenOk(ok) => {
                    assert_eq!(
                        ok.status,
                        OwfOpenStatus::Ok,
                        "256 KiB kernel backlog must NOT cause false ResumeTruncated"
                    );
                },
                OwfFrame::Data(d) => received.extend_from_slice(&d),
                OwfFrame::Fin => got_fin = true,
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    }
    t2.await?;
    assert!(got_fin);
    assert_eq!(received, expected_burst);
    target_task.await?;
    Ok(())
}

#[tokio::test]
async fn owf_tcp_open_resume_followed_by_reset_evicts_park_and_server_fin_upload_parks()
-> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_addr = target_listener.local_addr()?;
    let (read_upload_tx, read_upload_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();

    let target_task = tokio::spawn(async move {
        // Connection 1: immediately send FIN (s->c EOF) while keeping read side open for client upload!
        let (mut sock1, _) = target_listener.accept().await.unwrap();
        sock1.shutdown().await.unwrap();
        let mut uploaded = Vec::new();
        sock1.read_to_end(&mut uploaded).await.unwrap();
        let _ = read_upload_tx.send(uploaded);

        // Connection 2: stay open to test OPEN(Resume) + RESET eviction.
        let (_sock2, _) = target_listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let secret = test_owf_secret();
    let user = owf_user("alice", &secret);
    let mut config = sample_config("127.0.0.1:0".parse().unwrap());
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![user];
    let metrics = Metrics::new(&config);
    let mut r_cfg = ResumptionConfig::defaults_disabled();
    r_cfg.enabled = true;
    r_cfg.downlink_buffer_bytes = 65_536;
    let orphan_registry = Arc::new(OrphanRegistry::new(r_cfg, Arc::clone(&metrics)));
    let (_routes, services, _auth) =
        build_owf_state_with_registry(&config, metrics, Arc::clone(&orphan_registry));
    let owf_user_entry = OwfUser::from_entry(&config.users[0])?.expect("owf user");

    // Part A: Target closes s->c immediately (server_fin_sent = true), client has NOT sent FIN yet,
    // carrier breaks -> MUST still park per spec §5 so client can finish uploading!
    let (up_tx1, mut up_rx1) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink1 = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| {
            up_rx1.poll_recv(cx)
        }))
        .into_data_stream(),
    );
    let (dn_tx1, mut dn_rx1) = mpsc::channel::<Bytes>(8);
    let t1 = tokio::spawn(run_owf_session(
        uplink1,
        OwfDownlinkSink::H2(dn_tx1),
        Arc::clone(&services),
        owf_user_entry.clone(),
        "127.0.0.1:44101".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));
    let mut open1 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open1,
    );
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"part1-")), &mut open1);
    up_tx1.send(Ok(open1.freeze())).await.unwrap();

    let mut dec1 = OwfStreamDecoder::new_for_response(false);
    let mut buf1 = BytesMut::new();
    let mut id1_opt = None;
    let mut saw_server_fin = false;
    while !saw_server_fin {
        let chunk = dn_rx1.recv().await.expect("open_ok + server fin");
        buf1.extend_from_slice(&chunk);
        while let Some(frame) = dec1.decode(&mut buf1)? {
            match frame {
                OwfFrame::Pad(_) => {},
                OwfFrame::OpenOk(ok) => id1_opt = ok.issued_session,
                OwfFrame::Fin => saw_server_fin = true,
                other => panic!("unexpected frame: {other:?}"),
            }
        }
    }
    let id1 = id1_opt.expect("id1 issued");
    // Break carrier without client FIN while server_fin_sent == true!
    drop(up_tx1);
    t1.await?;
    assert_eq!(
        orphan_registry.len(),
        1,
        "session must park on carrier break when server_fin_sent && !client_fin_received"
    );

    // Resume id1 and finish client upload + client FIN -> CleanMutualFin!
    let (up_tx2, mut up_rx2) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink2 = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| {
            up_rx2.poll_recv(cx)
        }))
        .into_data_stream(),
    );
    let (dn_tx2, mut dn_rx2) = mpsc::channel::<Bytes>(8);
    let t2 = tokio::spawn(run_owf_session(
        uplink2,
        OwfDownlinkSink::H2(dn_tx2),
        Arc::clone(&services),
        owf_user_entry.clone(),
        "127.0.0.1:44102".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));
    let mut open2 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: id1,
            down_acked: 0,
            device_id: None,
        }),
        &mut open2,
    );
    up_tx2.send(Ok(open2.freeze())).await.unwrap();
    let mut dec2 = OwfStreamDecoder::new_for_response(false);
    let mut buf2 = BytesMut::new();
    loop {
        let chunk = dn_rx2.recv().await.expect("resume open_ok");
        buf2.extend_from_slice(&chunk);
        let mut got_ok = false;
        while let Some(frame) = dec2.decode(&mut buf2)? {
            if let OwfFrame::OpenOk(ok) = frame {
                assert_eq!(ok.status, OwfOpenStatus::Ok);
                assert_eq!(ok.resume_hit, Some(OwfResumeHit::Tcp { up_acked: 6, replay_len: 0 }));
                got_ok = true;
            }
        }
        if got_ok {
            break;
        }
    }
    let mut tail_upload = BytesMut::new();
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"part2")), &mut tail_upload);
    encode_frame_into(&OwfFrame::Fin, &mut tail_upload);
    up_tx2.send(Ok(tail_upload.freeze())).await.unwrap();
    t2.await?;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), read_upload_rx).await??,
        b"part1-part2"
    );
    assert_eq!(orphan_registry.len(), 0);

    // Part B: Park a second session, then send OPEN(Resume, id_b) + RESET in a single buffer -> must evict!
    let (up_tx3, mut up_rx3) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink3 = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| {
            up_rx3.poll_recv(cx)
        }))
        .into_data_stream(),
    );
    let (dn_tx3, mut dn_rx3) = mpsc::channel::<Bytes>(8);
    let t3 = tokio::spawn(run_owf_session(
        uplink3,
        OwfDownlinkSink::H2(dn_tx3),
        Arc::clone(&services),
        owf_user_entry.clone(),
        "127.0.0.1:44103".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));
    let mut open3 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open3,
    );
    up_tx3.send(Ok(open3.freeze())).await.unwrap();
    let mut dec3 = OwfStreamDecoder::new_for_response(false);
    let mut buf3 = BytesMut::new();
    let id_b = loop {
        let chunk = dn_rx3.recv().await.expect("open_ok3");
        buf3.extend_from_slice(&chunk);
        if let Some(OwfFrame::OpenOk(ok)) = dec3.decode(&mut buf3)? {
            break ok.issued_session.expect("id_b");
        }
    };
    drop(up_tx3);
    t3.await?;
    assert_eq!(orphan_registry.len(), 1);

    let (up_tx4, mut up_rx4) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink4 = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| {
            up_rx4.poll_recv(cx)
        }))
        .into_data_stream(),
    );
    let (dn_tx4, _dn_rx4) = mpsc::channel::<Bytes>(8);
    let t4 = tokio::spawn(run_owf_session(
        uplink4,
        OwfDownlinkSink::H2(dn_tx4),
        Arc::clone(&services),
        owf_user_entry,
        "127.0.0.1:44104".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));
    let mut open_reset = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: id_b,
            down_acked: 0,
            device_id: None,
        }),
        &mut open_reset,
    );
    encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut open_reset);
    up_tx4.send(Ok(open_reset.freeze())).await.unwrap();
    drop(up_tx4);
    t4.await?;
    assert_eq!(
        orphan_registry.len(),
        0,
        "OPEN(Resume) + RESET in one initial buffer must evict the parked session"
    );

    target_task.abort();
    Ok(())
}

#[tokio::test]
async fn owf_udp_rejects_dgram_capable_on_h2_and_preserves_trigger_packet_on_carrier_break()
-> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

    let udp_target = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_addr = udp_target.local_addr()?;

    let secret = test_owf_secret();
    let user = owf_user("alice", &secret);
    let mut config = sample_config("127.0.0.1:0".parse().unwrap());
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![user];
    let metrics = Metrics::new(&config);
    let mut r_cfg = ResumptionConfig::defaults_disabled();
    r_cfg.enabled = true;
    let orphan_registry = Arc::new(OrphanRegistry::new(r_cfg, Arc::clone(&metrics)));
    let (_routes, services, _auth) =
        build_owf_state_with_registry(&config, metrics, Arc::clone(&orphan_registry));
    let owf_user_entry = OwfUser::from_entry(&config.users[0])?.expect("owf user");

    // Part A: dgram_capable = true on XhttpH2 MUST be rejected with RESET(PROTOCOL_ERROR) per spec §3.3.
    let (up_tx0, mut up_rx0) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink0 = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| {
            up_rx0.poll_recv(cx)
        }))
        .into_data_stream(),
    );
    let (dn_tx0, mut dn_rx0) = mpsc::channel::<Bytes>(8);
    let t0 = tokio::spawn(run_owf_session(
        uplink0,
        OwfDownlinkSink::H2(dn_tx0),
        Arc::clone(&services),
        owf_user_entry.clone(),
        "127.0.0.1:44200".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));
    let mut bad_open = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: true,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut bad_open,
    );
    up_tx0.send(Ok(bad_open.freeze())).await.unwrap();
    drop(up_tx0);
    let mut dec0 = OwfStreamDecoder::new_for_response(true);
    let mut buf0 = BytesMut::new();
    let mut saw_reset = false;
    while let Some(chunk) = dn_rx0.recv().await {
        buf0.extend_from_slice(&chunk);
        while let Some(frame) = dec0.decode(&mut buf0)? {
            if frame == OwfFrame::Reset(OwfResetCode::ProtocolError) {
                saw_reset = true;
                break;
            }
        }
    }
    t0.await?;
    assert!(saw_reset, "dgram_capable=true on H2 must yield RESET(PROTOCOL_ERROR)");

    // Part B: Drop downlink sink BEFORE uplink closes; send reply from UDP target -> send_downlink_udp_packet
    // fails -> trigger packet MUST be preserved in ParkedOwfUdp and delivered on Resume!
    let (up_tx1, mut up_rx1) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink1 = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| {
            up_rx1.poll_recv(cx)
        }))
        .into_data_stream(),
    );
    let (dn_tx1, mut dn_rx1) = mpsc::channel::<Bytes>(8);
    let t1 = tokio::spawn(run_owf_session(
        uplink1,
        OwfDownlinkSink::H2(dn_tx1),
        Arc::clone(&services),
        owf_user_entry.clone(),
        "127.0.0.1:44201".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));
    let mut open1 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: true,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open1,
    );
    encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"ping"),
        },
        &mut open1,
    );
    up_tx1.send(Ok(open1.freeze())).await.unwrap();
    let mut dec1 = OwfStreamDecoder::new_for_response(true);
    let mut buf1 = BytesMut::new();
    let uid1 = loop {
        let chunk = dn_rx1.recv().await.expect("udp open_ok");
        buf1.extend_from_slice(&chunk);
        if let Some(OwfFrame::OpenOk(ok)) = dec1.decode(&mut buf1)? {
            break ok.issued_session.expect("uid1");
        }
    };
    let mut recv_buf = [0u8; 64];
    let (n, peer) = udp_target.recv_from(&mut recv_buf).await?;
    assert_eq!(&recv_buf[..n], b"ping");

    // Drop ONLY downlink receiver (keeping up_tx1 alive!) so the UDP reply itself triggers CarrierBroken!
    drop(dn_rx1);
    udp_target.send_to(b"trigger-pkt", peer).await?;
    t1.await?;
    drop(up_tx1);

    // Resume uid1 -> MUST immediately receive `b"trigger-pkt"`!
    let (up_tx2, mut up_rx2) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink2 = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| {
            up_rx2.poll_recv(cx)
        }))
        .into_data_stream(),
    );
    let (dn_tx2, mut dn_rx2) = mpsc::channel::<Bytes>(8);
    let t2 = tokio::spawn(run_owf_session(
        uplink2,
        OwfDownlinkSink::H2(dn_tx2),
        Arc::clone(&services),
        owf_user_entry,
        "127.0.0.1:44202".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));
    let mut open2 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: true,
            dgram_capable: false,
            session_id: uid1,
            down_acked: 0,
            device_id: None,
        }),
        &mut open2,
    );
    up_tx2.send(Ok(open2.freeze())).await.unwrap();
    let mut dec2 = OwfStreamDecoder::new_for_response(true);
    let mut buf2 = BytesMut::new();
    let got_pkt = loop {
        let chunk = tokio::time::timeout(Duration::from_secs(2), dn_rx2.recv())
            .await?
            .expect("resumed udp packet");
        buf2.extend_from_slice(&chunk);
        let mut found = None;
        while let Some(frame) = dec2.decode(&mut buf2)? {
            if let OwfFrame::Udp { payload, .. } = frame {
                found = Some(payload);
            }
        }
        if let Some(p) = found {
            break p;
        }
    };
    assert_eq!(got_pkt.as_ref(), b"trigger-pkt");
    let mut fin_buf = BytesMut::new();
    encode_frame_into(&OwfFrame::Fin, &mut fin_buf);
    up_tx2.send(Ok(fin_buf.freeze())).await.unwrap();
    t2.await?;
    Ok(())
}

#[tokio::test]
async fn owf_udp_domain_dns_stall_does_not_block_concurrent_ip_targets() -> anyhow::Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};
    let echo_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let echo_addr = echo_sock.local_addr()?;
    let _echo = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        while let Ok((n, peer)) = echo_sock.recv_from(&mut buf).await {
            let _ = echo_sock.send_to(&buf[..n], peer).await;
        }
    });

    let secret = test_owf_secret();
    let user = owf_user("alice", &secret);
    let mut config = sample_config("127.0.0.1:0".parse().unwrap());
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![user];
    let metrics = Metrics::new(&config);
    let orphan_registry =
        Arc::new(OrphanRegistry::new(ResumptionConfig::defaults_disabled(), Arc::clone(&metrics)));
    let (_routes, services, _auth) =
        build_owf_state_with_registry(&config, metrics, Arc::clone(&orphan_registry));
    let owf_user_entry = OwfUser::from_entry(&config.users[0])?.expect("owf user");

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let (dn_tx, mut dn_rx) = mpsc::channel::<Bytes>(16);

    let session_task = tokio::spawn(run_owf_session(
        uplink,
        OwfDownlinkSink::H2(dn_tx),
        Arc::clone(&services),
        owf_user_entry,
        "127.0.0.1:44210".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));

    let mut open_buf = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open_buf,
    );
    up_tx.send(Ok(open_buf.freeze())).await.unwrap();

    let mut dec = OwfStreamDecoder::new_for_response(true);
    let mut dn_buf = BytesMut::new();
    'wait_ok: loop {
        let chunk = tokio::time::timeout(Duration::from_secs(2), dn_rx.recv())
            .await?
            .expect("OPEN_OK chunk");
        dn_buf.extend_from_slice(&chunk);
        while let Some(f) = dec.decode(&mut dn_buf)? {
            if matches!(f, OwfFrame::OpenOk(_)) {
                break 'wait_ok;
            }
        }
    }

    // Send a packet to a slow/nonexistent domain, followed immediately by an IPv4 packet.
    let mut pkt_buf = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Udp {
            target: Some(TargetAddr::Domain("slow.nonexistent.invalid".into(), 5353)),
            payload: Bytes::from_static(b"dns-stall"),
        },
        &mut pkt_buf,
    );
    encode_frame_into(
        &OwfFrame::Udp {
            target: Some(TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_addr.port())),
            payload: Bytes::from_static(b"fast-ip"),
        },
        &mut pkt_buf,
    );
    up_tx.send(Ok(pkt_buf.freeze())).await.unwrap();

    let started = tokio::time::Instant::now();
    let got_echo = tokio::time::timeout(Duration::from_millis(500), async {
        loop {
            let chunk = dn_rx.recv().await.expect("downlink udp echo");
            dn_buf.extend_from_slice(&chunk);
            while let Some(f) = dec.decode(&mut dn_buf)? {
                if let OwfFrame::Udp { payload, .. } = f {
                    return Ok::<_, anyhow::Error>(payload);
                }
            }
        }
    })
    .await
    .expect("IPv4 UDP echo must not be blocked behind Domain DNS resolve")?;
    assert_eq!(got_echo.as_ref(), b"fast-ip");
    assert!(started.elapsed() < Duration::from_millis(500));

    let mut fin_buf = BytesMut::new();
    encode_frame_into(&OwfFrame::Fin, &mut fin_buf);
    let _ = up_tx.send(Ok(fin_buf.freeze())).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), session_task).await;
    Ok(())
}

#[tokio::test]
async fn owf_tcp_client_abort_during_slow_connect_cancels_connect_without_waiting_full_budget()
-> anyhow::Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};
    let secret = test_owf_secret();
    let user = owf_user("alice", &secret);
    let mut config = sample_config("127.0.0.1:0".parse().unwrap());
    config.endpoints.push(owf_endpoint(OWF_PATH));
    config.users = vec![user];
    let metrics = Metrics::new(&config);
    let orphan_registry =
        Arc::new(OrphanRegistry::new(ResumptionConfig::defaults_disabled(), Arc::clone(&metrics)));
    let (_routes, services, _auth) =
        build_owf_state_with_registry(&config, metrics, Arc::clone(&orphan_registry));
    let owf_user_entry = OwfUser::from_entry(&config.users[0])?.expect("owf user");

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let (dn_tx, _dn_rx) = mpsc::channel::<Bytes>(8);

    let session_task = tokio::spawn(run_owf_session(
        uplink,
        OwfDownlinkSink::H2(dn_tx),
        Arc::clone(&services),
        owf_user_entry,
        "127.0.0.1:44211".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));

    // TEST-NET-1 (192.0.2.1:443) stalls on SYN, simulating a slow upstream connect.
    let mut open_buf = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::new(192, 0, 2, 1), 443),
            home_affinity: None,
            device_id: None,
        }),
        &mut open_buf,
    );
    up_tx.send(Ok(open_buf.freeze())).await.unwrap();

    tokio::time::sleep(Duration::from_millis(50)).await;
    // Abort client uplink carrier while connect_tcp_target is in flight.
    drop(up_tx);

    tokio::time::timeout(Duration::from_secs(1), session_task)
        .await
        .expect("server session must abort connect immediately when client drops uplink")?;
    Ok(())
}

#[tokio::test]
async fn owf_tcp_trailing_invalid_frame_after_fin_during_connect_cancels_immediately()
-> anyhow::Result<()> {
    use super::super::shutdown::ShutdownSignal;
    use super::super::transport::owf::relay_tcp::{
        PreOpenAwaitError, await_with_pre_open_uplink, finish_pre_open_await_error,
        push_pre_open_tcp_frame,
    };
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource};

    // Case 1: FIN + valid PAD in the same chunk must update `client_fin` and allow the pending
    // connect/mesh future to finish normally.
    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let mut uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let mut decoder = OwfStreamDecoder::new();
    let mut init_buf = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::new(127, 0, 0, 1), 80),
            home_affinity: None,
            device_id: None,
        }),
        &mut init_buf,
    );
    assert!(matches!(decoder.decode(&mut init_buf)?, Some(OwfFrame::Open(_))));
    let mut chunk_ok = BytesMut::new();
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"hello")), &mut chunk_ok);
    encode_frame_into(&OwfFrame::Fin, &mut chunk_ok);
    encode_frame_into(&OwfFrame::Pad(4), &mut chunk_ok);
    up_tx.send(Ok(chunk_ok.freeze())).await.unwrap();

    let mut shutdown = ShutdownSignal::never();
    let mut uplink_buf = BytesMut::new();
    let mut client_fin = false;
    let mut initial_data = Vec::new();
    let (dn_tx, _dn_rx) = mpsc::channel::<Bytes>(1);
    let sink_dummy = OwfDownlinkSink::H2(dn_tx);
    let mut pre_open_budget = crate::server::transport::owf::relay_tcp::PreOpenBudget::default();
    let res = await_with_pre_open_uplink(
        tokio::time::sleep(Duration::from_millis(40)),
        &mut shutdown,
        &mut uplink,
        &sink_dummy,
        &mut decoder,
        &mut uplink_buf,
        &mut client_fin,
        &mut pre_open_budget,
        |frame| push_pre_open_tcp_frame(&mut initial_data, frame),
    )
    .await;
    assert!(res.is_ok(), "FIN followed by valid PAD must not abort pre-open await");
    assert!(client_fin);
    assert_eq!(initial_data, vec![Bytes::from_static(b"hello")]);
    drop(up_tx);

    // Case 2: FIN + illegal DATA in the same chunk while connect future is `pending()` must
    // still be decoded immediately and emit Reset(ProtocolError).
    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let mut uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let (dn_tx, mut dn_rx) = mpsc::channel::<Bytes>(8);
    let mut decoder = OwfStreamDecoder::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::new(127, 0, 0, 1), 80),
            home_affinity: None,
            device_id: None,
        }),
        &mut init_buf,
    );
    assert!(matches!(decoder.decode(&mut init_buf)?, Some(OwfFrame::Open(_))));

    let mut bad_buf = BytesMut::new();
    encode_frame_into(&OwfFrame::Fin, &mut bad_buf);
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"illegal-after-fin")), &mut bad_buf);
    up_tx.send(Ok(bad_buf.freeze())).await.unwrap();

    let mut uplink_buf = BytesMut::new();
    let mut client_fin = false;
    let mut initial_data = Vec::new();
    let mut pre_open_budget = crate::server::transport::owf::relay_tcp::PreOpenBudget::default();
    let (dn_tx_unused, _dn_rx_unused) = mpsc::channel::<Bytes>(1);
    let sink_unused = OwfDownlinkSink::H2(dn_tx_unused);
    let outcome = tokio::time::timeout(
        Duration::from_secs(1),
        await_with_pre_open_uplink(
            std::future::pending::<()>(),
            &mut shutdown,
            &mut uplink,
            &sink_unused,
            &mut decoder,
            &mut uplink_buf,
            &mut client_fin,
            &mut pre_open_budget,
            |frame| push_pre_open_tcp_frame(&mut initial_data, frame),
        ),
    )
    .await
    .expect("must decode trailing illegal frame after FIN without waiting forever");
    let err = match outcome {
        Err(err) => err,
        Ok(()) => panic!("expected ProtocolError"),
    };
    assert!(matches!(err, PreOpenAwaitError::ProtocolError));
    finish_pre_open_await_error(OwfDownlinkSink::H2(dn_tx), err).await;

    let mut dn_buf = BytesMut::new();
    while let Some(chunk) = dn_rx.recv().await {
        dn_buf.extend_from_slice(&chunk);
    }
    let mut resp_dec = OwfStreamDecoder::new_for_response(false);
    let first = loop {
        match resp_dec.decode(&mut dn_buf)? {
            Some(OwfFrame::Pad(_)) => continue,
            other => break other,
        }
    };
    assert_eq!(first, Some(OwfFrame::Reset(OwfResetCode::ProtocolError)));
    drop(up_tx);
    Ok(())
}

#[tokio::test]
async fn await_with_pre_open_uplink_enforces_buffer_cap_with_resource_limit() -> Result<()> {
    use super::super::shutdown::ShutdownSignal;
    use super::super::transport::owf::relay_tcp::{
        MAX_PRE_OPEN_BUFFERED_BYTES, PreOpenAwaitError, await_with_pre_open_uplink,
        finish_pre_open_await_error, push_pre_open_tcp_frame,
    };
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource};

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(32);
    let (dn_tx, mut dn_rx) = mpsc::channel(8);
    let mut uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let mut shutdown = ShutdownSignal::never();

    let mut decoder = OwfStreamDecoder::new_after_open(false);
    let mut uplink_buf = BytesMut::new();
    let mut client_fin = false;
    let mut initial_data = Vec::new();
    let mut pre_open_budget = crate::server::transport::owf::relay_tcp::PreOpenBudget::default();

    // Send enough DATA frames to exceed MAX_PRE_OPEN_BUFFERED_BYTES (256 KiB).
    let chunk_payload = Bytes::from(vec![0x5a; 8 * 1024]);
    let mut over_buf = BytesMut::new();
    for _ in 0..((MAX_PRE_OPEN_BUFFERED_BYTES / chunk_payload.len()) + 1) {
        encode_frame_into(&OwfFrame::Data(chunk_payload.clone()), &mut over_buf);
    }
    up_tx.send(Ok(over_buf.freeze())).await.unwrap();

    let (dn_tx_unused, _dn_rx_unused) = mpsc::channel::<Bytes>(1);
    let sink_unused = OwfDownlinkSink::H2(dn_tx_unused);
    let outcome = tokio::time::timeout(
        Duration::from_secs(1),
        await_with_pre_open_uplink(
            std::future::pending::<()>(),
            &mut shutdown,
            &mut uplink,
            &sink_unused,
            &mut decoder,
            &mut uplink_buf,
            &mut client_fin,
            &mut pre_open_budget,
            |frame| push_pre_open_tcp_frame(&mut initial_data, frame),
        ),
    )
    .await
    .expect("must abort on pre-open buffer cap");
    let err = match outcome {
        Err(err) => err,
        Ok(()) => panic!("expected ResourceLimit"),
    };
    assert!(matches!(err, PreOpenAwaitError::ResourceLimit));
    finish_pre_open_await_error(OwfDownlinkSink::H2(dn_tx), err).await;

    let mut dn_buf = BytesMut::new();
    while let Some(chunk) = dn_rx.recv().await {
        dn_buf.extend_from_slice(&chunk);
    }
    let mut resp_dec = OwfStreamDecoder::new_for_response(false);
    let first = loop {
        match resp_dec.decode(&mut dn_buf)? {
            Some(OwfFrame::Pad(_)) => continue,
            other => break other,
        }
    };
    assert_eq!(first, Some(OwfFrame::Reset(OwfResetCode::ResourceLimit)));
    Ok(())
}

#[tokio::test]
async fn owf_udp_multi_target_literal_ip_respects_outbound_filter_and_prefer_ipv4() -> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

    let blocked_v4 = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let blocked_v4_port = blocked_v4.local_addr()?.port();
    let allowed_v4 = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let allowed_v4_port = allowed_v4.local_addr()?.port();
    let blocked_v6 = tokio::net::UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, 0)).await?;
    let blocked_v6_port = blocked_v6.local_addr()?.port();

    let secret = test_owf_secret();
    let mut cfg = sample_config("127.0.0.1:0".parse().unwrap());
    cfg.endpoints.push(owf_endpoint(OWF_PATH));
    cfg.users = vec![owf_user("alice", &secret)];
    let user = OwfUser::from_entry(&cfg.users[0])?.expect("owf user");

    // Case 1: OutboundFilter blocks private/loopback 127.0.0.1 while 198.51.100.1 is whitelisted as default target.
    let services1 = Arc::new(Services::with_outbound_filter(
        Metrics::new(&cfg),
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
        Arc::new(OutboundFilter::new(true, &["198.51.100.1/32".to_string()])?),
    ));

    let (up_tx1, mut up_rx1) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let uplink1 = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| {
            up_rx1.poll_recv(cx)
        }))
        .into_data_stream(),
    );
    let (dn_tx1, mut dn_rx1) = mpsc::channel::<Bytes>(16);
    let task1 = tokio::spawn(run_owf_session(
        uplink1,
        OwfDownlinkSink::H2(dn_tx1),
        services1,
        user.clone(),
        "127.0.0.1:40011".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));

    let mut pkt1 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::new(198, 51, 100, 1), 9999),
            home_affinity: None,
            device_id: None,
        }),
        &mut pkt1,
    );
    encode_frame_into(
        &OwfFrame::Udp {
            target: Some(TargetAddr::IpV4(Ipv4Addr::LOCALHOST, blocked_v4_port)),
            payload: Bytes::from_static(b"ssrf-v4"),
        },
        &mut pkt1,
    );
    up_tx1.send(Ok(pkt1.freeze())).await.unwrap();

    // Wait for OPEN_OK
    let _ = tokio::time::timeout(Duration::from_secs(2), dn_rx1.recv()).await?;
    let mut recv_buf = [0u8; 64];
    let got_blocked =
        tokio::time::timeout(Duration::from_millis(120), blocked_v4.recv_from(&mut recv_buf)).await;
    assert!(
        got_blocked.is_err(),
        "OutboundFilter must block multi-target literal 127.0.0.1 UDP packet"
    );
    drop(up_tx1);
    let _ = tokio::time::timeout(Duration::from_secs(2), task1).await;

    // Case 2: prefer_ipv4_upstream = true must reject multi-target literal IpV6(::1) even when whitelisted.
    let services2 = Arc::new(Services::with_outbound_filter(
        Metrics::new(&cfg),
        DnsCache::new(Duration::from_secs(30)),
        true,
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
        Arc::new(OutboundFilter::new(true, &["127.0.0.1/32".to_string(), "::1/128".to_string()])?),
    ));

    let (up_tx2, mut up_rx2) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let uplink2 = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| {
            up_rx2.poll_recv(cx)
        }))
        .into_data_stream(),
    );
    let (dn_tx2, mut dn_rx2) = mpsc::channel::<Bytes>(16);
    let task2 = tokio::spawn(run_owf_session(
        uplink2,
        OwfDownlinkSink::H2(dn_tx2),
        services2,
        user,
        "127.0.0.1:40012".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));

    let mut pkt2 = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, allowed_v4_port),
            home_affinity: None,
            device_id: None,
        }),
        &mut pkt2,
    );
    encode_frame_into(
        &OwfFrame::Udp {
            target: Some(TargetAddr::IpV6(std::net::Ipv6Addr::LOCALHOST, blocked_v6_port)),
            payload: Bytes::from_static(b"ssrf-v6"),
        },
        &mut pkt2,
    );
    encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"ok-v4"),
        },
        &mut pkt2,
    );
    up_tx2.send(Ok(pkt2.freeze())).await.unwrap();

    let _ = tokio::time::timeout(Duration::from_secs(2), dn_rx2.recv()).await?;
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), allowed_v4.recv_from(&mut recv_buf))
        .await
        .expect("default IPv4 packet must arrive")?;
    assert_eq!(&recv_buf[..n], b"ok-v4");

    let got_v6 =
        tokio::time::timeout(Duration::from_millis(120), blocked_v6.recv_from(&mut recv_buf)).await;
    assert!(
        got_v6.is_err(),
        "prefer_ipv4_upstream must reject multi-target literal IPv6 packet"
    );
    drop(up_tx2);
    let _ = tokio::time::timeout(Duration::from_secs(2), task2).await;
    Ok(())
}

#[tokio::test]
async fn owf_udp_initial_domain_packets_do_not_stall_loop_beyond_timeout() -> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

    let echo_sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let echo_port = echo_sock.local_addr()?.port();

    let secret = test_owf_secret();
    let mut cfg = sample_config("127.0.0.1:0".parse().unwrap());
    cfg.endpoints.push(owf_endpoint(OWF_PATH));
    cfg.users = vec![owf_user("alice", &secret)];
    let (_routes, services, _auth) = build_test_state(
        &cfg,
        Metrics::new(&cfg),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        cfg.http_root_realm.clone(),
    );
    let user = OwfUser::from_entry(&cfg.users[0])?.expect("owf user");

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let (dn_tx, mut dn_rx) = mpsc::channel::<Bytes>(16);
    let task = tokio::spawn(run_owf_session(
        uplink,
        OwfDownlinkSink::H2(dn_tx),
        services,
        user,
        "127.0.0.1:40013".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));

    let mut pkt = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_port),
            home_affinity: None,
            device_id: None,
        }),
        &mut pkt,
    );
    for i in 0..4u8 {
        encode_frame_into(
            &OwfFrame::Udp {
                target: Some(TargetAddr::Domain(format!("slow-dns-{i}.invalid"), 53)),
                payload: Bytes::from_static(b"dns-stall"),
            },
            &mut pkt,
        );
    }
    encode_frame_into(
        &OwfFrame::Udp {
            target: Some(TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_port)),
            payload: Bytes::from_static(b"fast-ip"),
        },
        &mut pkt,
    );
    up_tx.send(Ok(pkt.freeze())).await.unwrap();

    let _ = tokio::time::timeout(Duration::from_secs(2), dn_rx.recv()).await?;
    let mut recv_buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(1), echo_sock.recv_from(&mut recv_buf))
        .await
        .expect("initial literal IP packet must arrive promptly without waiting for domain DNS")?;
    assert_eq!(&recv_buf[..n], b"fast-ip");

    drop(up_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    Ok(())
}

#[tokio::test]
async fn owf_h1_slow_get_consumer_evicted_and_releases_relay_permit() -> Result<()> {
    use super::super::transport::owf::h1_packet_up::{
        OwfH1CreateOutcome, OwfH1Registry, OwfH1RelayPermit,
    };
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

    let blaster = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let blaster_addr = blaster.local_addr()?;
    let _blaster_task = tokio::spawn(async move {
        if let Ok((mut sock, _)) = blaster.accept().await {
            let chunk = vec![0xABu8; 32 * 1024];
            for _ in 0..32 {
                if sock.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    let secret = test_owf_secret();
    let mut cfg = sample_config("127.0.0.1:0".parse().unwrap());
    cfg.endpoints.push(owf_endpoint(OWF_PATH));
    cfg.users = vec![owf_user("alice", &secret)];
    let (_routes, services, _auth) = build_test_state(
        &cfg,
        Metrics::new(&cfg),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        cfg.http_root_realm.clone(),
    );
    let user = OwfUser::from_entry(&cfg.users[0])?.expect("owf user");

    let registry = OwfH1Registry::with_limits(XhttpRegistryLimits {
        max_relay_tasks: 1,
        ..XhttpRegistryLimits::unbounded()
    });
    let permit = match registry.try_acquire_relay_permit() {
        OwfH1RelayPermit::Acquired(p) => p,
        OwfH1RelayPermit::AtCapacity => panic!("expected initial permit"),
    };
    let session = match registry.create_session(
        OWF_PATH,
        "slowGetStream01",
        Ipv4Addr::LOCALHOST.into(),
        Arc::clone(&user.id),
    ) {
        OwfH1CreateOutcome::Created(s) => s,
        OwfH1CreateOutcome::Rejected(r) => panic!("session rejected: {r}"),
    };

    let (tx, _rx_held_by_slow_consumer) = mpsc::channel::<Bytes>(8);
    let uplink = OwfUplinkSource::H1(Arc::clone(&session));
    let sink = OwfDownlinkSink::H1 { tx, session: Arc::clone(&session) };
    let task = tokio::spawn(async move {
        let _permit = permit;
        run_owf_session(
            uplink,
            sink,
            services,
            user,
            "127.0.0.1:40099".parse().unwrap(),
            crate::metrics::Protocol::XhttpH1,
            None,
        )
        .await;
    });

    let mut open_buf = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, blaster_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open_buf,
    );
    session
        .ingest_uplink_waiting(0, open_buf.freeze(), Duration::from_secs(1))
        .await
        .unwrap();

    // Let blaster fill the mpsc(8) channel so send_bytes blocks on tx.send(data).await.
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(matches!(registry.try_acquire_relay_permit(), OwfH1RelayPermit::AtCapacity));

    session.close();
    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("run_owf_session must exit promptly when OwfH1Session::close() is called")
        .unwrap();

    assert!(
        matches!(registry.try_acquire_relay_permit(), OwfH1RelayPermit::Acquired(_)),
        "relay permit must be released after OwfH1Session::close()"
    );
    Ok(())
}

#[tokio::test]
async fn owf_udp_open_domain_and_fin_in_same_chunk_delivers_packet() -> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

    let echo_sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let echo_port = echo_sock.local_addr()?.port();

    let secret = test_owf_secret();
    let mut cfg = sample_config("127.0.0.1:0".parse().unwrap());
    cfg.prefer_ipv4_upstream = true;
    cfg.endpoints.push(owf_endpoint(OWF_PATH));
    cfg.users = vec![owf_user("alice", &secret)];
    let (_routes, services, _auth) = build_test_state(
        &cfg,
        Metrics::new(&cfg),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        cfg.http_root_realm.clone(),
    );
    let user = OwfUser::from_entry(&cfg.users[0])?.expect("owf user");

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let (dn_tx, mut dn_rx) = mpsc::channel::<Bytes>(16);
    let task = tokio::spawn(run_owf_session(
        uplink,
        OwfDownlinkSink::H2(dn_tx),
        services,
        user,
        "127.0.0.1:40014".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));

    let mut pkt = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_port),
            home_affinity: None,
            device_id: None,
        }),
        &mut pkt,
    );
    encode_frame_into(
        &OwfFrame::Udp {
            target: Some(TargetAddr::Domain("localhost".to_string(), echo_port)),
            payload: Bytes::from_static(b"domain-before-fin"),
        },
        &mut pkt,
    );
    encode_frame_into(&OwfFrame::Fin, &mut pkt);
    up_tx.send(Ok(pkt.freeze())).await.unwrap();

    let mut recv_buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), echo_sock.recv_from(&mut recv_buf))
        .await
        .expect("domain UDP packet sent before FIN in the same chunk must be delivered")?;
    assert_eq!(&recv_buf[..n], b"domain-before-fin");

    while let Ok(Some(_)) = tokio::time::timeout(Duration::from_secs(2), dn_rx.recv()).await {}
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("relay task must finish after draining pending domain resolves")
        .unwrap();
    Ok(())
}

#[tokio::test]
async fn read_initial_open_enforces_pre_open_buffer_cap_with_resource_limit() -> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};
    use outline_wire::owf::{OwfFrame, OwfOpenMode, OwfResetCode};

    let secret = test_owf_secret();
    let mut cfg = sample_config("127.0.0.1:0".parse().unwrap());
    cfg.endpoints.push(owf_endpoint(OWF_PATH));
    cfg.users = vec![owf_user("alice", &secret)];
    let (_routes, services, _auth) = build_test_state(
        &cfg,
        Metrics::new(&cfg),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        cfg.http_root_realm.clone(),
    );
    let user = OwfUser::from_entry(&cfg.users[0])?.expect("owf user");

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let (dn_tx, mut dn_rx) = mpsc::channel::<Bytes>(16);
    let task = tokio::spawn(run_owf_session(
        uplink,
        OwfDownlinkSink::H2(dn_tx),
        services,
        user,
        "127.0.0.1:40015".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));

    let mut pkt = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::Domain("nonexistent.invalid".to_string(), 80),
            home_affinity: None,
            device_id: None,
        }),
        &mut pkt,
    );
    let chunk = Bytes::from(vec![0x42u8; 8 * 1024]);
    for _ in 0..36 {
        encode_frame_into(&OwfFrame::Data(chunk.clone()), &mut pkt);
    }
    up_tx.send(Ok(pkt.freeze())).await.unwrap();

    let mut dn_buf = BytesMut::new();
    while let Ok(Some(bytes)) = tokio::time::timeout(Duration::from_secs(2), dn_rx.recv()).await {
        dn_buf.extend_from_slice(&bytes);
    }
    let mut dec = OwfStreamDecoder::new_for_response(false);
    let mut saw_resource_limit = false;
    while let Ok(Some(frame)) = dec.decode(&mut dn_buf) {
        if matches!(frame, OwfFrame::Reset(OwfResetCode::ResourceLimit)) {
            saw_resource_limit = true;
        }
    }
    assert!(
        saw_resource_limit,
        "initial open with > MAX_PRE_OPEN_BUFFERED_BYTES must fail with Reset(ResourceLimit)"
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await.unwrap();
    Ok(())
}

#[tokio::test]
async fn await_with_pre_open_uplink_continues_reading_after_client_fin() -> Result<()> {
    use super::super::transport::OwfUplinkSource;
    use outline_wire::owf::{OwfFrame, OwfResetCode};

    use crate::server::transport::owf::relay_tcp::{PreOpenAwaitError, await_with_pre_open_uplink};

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let mut uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let mut decoder = OwfStreamDecoder::new_after_open(false);
    let mut uplink_buf = BytesMut::new();
    let mut client_fin = false;
    let mut shutdown = crate::server::shutdown::ShutdownSignal::never();
    let mut pre_open_budget = crate::server::transport::owf::relay_tcp::PreOpenBudget::default();

    let mut fin_pkt = BytesMut::new();
    encode_frame_into(&OwfFrame::Fin, &mut fin_pkt);
    up_tx.send(Ok(fin_pkt.freeze())).await.unwrap();

    let mut reset_pkt = BytesMut::new();
    encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut reset_pkt);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        let _ = up_tx.send(Ok(reset_pkt.freeze())).await;
    });

    let (dn_tx_unused, _dn_rx_unused) = mpsc::channel::<Bytes>(1);
    let sink_unused = super::super::transport::OwfDownlinkSink::H2(dn_tx_unused);
    let res = tokio::time::timeout(
        Duration::from_millis(500),
        await_with_pre_open_uplink(
            std::future::pending::<()>(),
            &mut shutdown,
            &mut uplink,
            &sink_unused,
            &mut decoder,
            &mut uplink_buf,
            &mut client_fin,
            &mut pre_open_budget,
            |_| true,
        ),
    )
    .await
    .expect("await_with_pre_open_uplink must not stall after client FIN when Reset arrives");

    assert!(res.is_err(), "Reset arriving after Fin must cancel pre-open wait");
    let _ = PreOpenAwaitError::Aborted;
    Ok(())
}

#[tokio::test]
async fn owf_pre_open_zero_byte_udp_frames_hit_resource_limit() -> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};
    use outline_wire::owf::{OwfFrame, OwfOpenMode, OwfResetCode};

    let secret = test_owf_secret();
    let mut cfg = sample_config("127.0.0.1:0".parse().unwrap());
    cfg.endpoints.push(owf_endpoint(OWF_PATH));
    cfg.users = vec![owf_user("alice", &secret)];
    let (_routes, services, _auth) = build_test_state(
        &cfg,
        Metrics::new(&cfg),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        cfg.http_root_realm.clone(),
    );
    let user = OwfUser::from_entry(&cfg.users[0])?.expect("owf user");

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(16);
    let uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let (dn_tx, mut dn_rx) = mpsc::channel::<Bytes>(16);

    let mut pkt = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: false,
            home_affinity: None,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, 5353),
            device_id: None,
        }),
        &mut pkt,
    );
    for _ in 0..300 {
        encode_frame_into(&OwfFrame::Udp { target: None, payload: Bytes::new() }, &mut pkt);
    }
    up_tx.send(Ok(pkt.freeze())).await.unwrap();

    let task = tokio::spawn(run_owf_session(
        uplink,
        OwfDownlinkSink::H2(dn_tx),
        services,
        user,
        "127.0.0.1:41000".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));

    let mut dn_buf = BytesMut::new();
    while let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_secs(2), dn_rx.recv()).await {
        dn_buf.extend_from_slice(&chunk);
    }
    let mut dec = OwfStreamDecoder::new_for_response(true);
    let mut saw_resource_limit = false;
    while let Ok(Some(frame)) = dec.decode(&mut dn_buf) {
        if matches!(frame, OwfFrame::Reset(OwfResetCode::ResourceLimit)) {
            saw_resource_limit = true;
        }
    }
    assert!(
        saw_resource_limit,
        "300 zero-byte UDP frames in pre-open buffer must fail with Reset(ResourceLimit)"
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await.unwrap();
    Ok(())
}

#[tokio::test]
async fn owf_local_tcp_resume_with_initial_data_drops_parked_session() -> Result<()> {
    use super::super::resumption::downlink_ring::DownlinkRing;
    use super::super::resumption::{Parked, ParkedOwfTcp};
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};
    use outline_wire::owf::{OwfFrame, OwfOpenMode, OwfResetCode};

    let secret = test_owf_secret();
    let mut cfg = sample_config("127.0.0.1:0".parse().unwrap());
    cfg.endpoints.push(owf_endpoint(OWF_PATH));
    cfg.users = vec![owf_user("alice", &secret)];
    let (_routes, services, _auth) = {
        let metrics = Metrics::new(&cfg);
        let mut r_cfg = ResumptionConfig::defaults_disabled();
        r_cfg.enabled = true;
        r_cfg.downlink_buffer_bytes = 65_536;
        let orphan_registry = Arc::new(OrphanRegistry::new(r_cfg, Arc::clone(&metrics)));
        build_owf_state_with_registry(&cfg, metrics, orphan_registry)
    };
    let user = OwfUser::from_entry(&cfg.users[0])?.expect("owf user");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (client_sock, _) =
        tokio::try_join!(tokio::net::TcpStream::connect(addr), listener.accept())?;
    let (read_half, write_half) = client_sock.into_split();

    let sid = services.orphan_registry.mint_session_id().expect("sid");
    let metrics = Arc::clone(&services.tcp_server.metrics);
    let counters = metrics.user_counters(&user.id);
    services.orphan_registry.park(
        sid,
        Parked::OwfTcp(ParkedOwfTcp {
            read_half,
            write_half,
            up_acked: 0,
            downlink_ring: DownlinkRing::new(64 * 1024),
            client_fin_received: false,
            server_fin_sent: false,
            target_host: Arc::from("127.0.0.1"),
            owner: Arc::clone(&user.id),
            user_counters: counters,
            device_entry: None,
            upstream_guard: metrics.open_tcp_upstream_connection(
                Arc::clone(&user.id),
                crate::metrics::Protocol::XhttpH2,
                crate::metrics::AppProtocol::Owf,
            ),
        }),
    );
    assert_eq!(services.orphan_registry.len(), 1);

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let (dn_tx, mut dn_rx) = mpsc::channel::<Bytes>(8);

    let mut pkt = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Resume {
            is_udp: false,
            dgram_capable: false,
            session_id: sid,
            down_acked: 0,
            device_id: None,
        }),
        &mut pkt,
    );
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"illegal-resume-data")), &mut pkt);
    up_tx.send(Ok(pkt.freeze())).await.unwrap();

    let task = tokio::spawn(run_owf_session(
        uplink,
        OwfDownlinkSink::H2(dn_tx),
        Arc::clone(&services),
        user,
        "127.0.0.1:41005".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));

    let mut dn_buf = BytesMut::new();
    while let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_secs(2), dn_rx.recv()).await {
        dn_buf.extend_from_slice(&chunk);
    }
    let mut dec = OwfStreamDecoder::new_for_response(false);
    let mut saw_proto_err = false;
    while let Ok(Some(frame)) = dec.decode(&mut dn_buf) {
        if matches!(frame, OwfFrame::Reset(OwfResetCode::ProtocolError)) {
            saw_proto_err = true;
        }
    }
    assert!(saw_proto_err, "expected Reset(ProtocolError)");
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await.unwrap();
    assert_eq!(
        services.orphan_registry.len(),
        0,
        "OPEN(Resume TCP) with illegal initial DATA must drop the parked session"
    );
    Ok(())
}

#[tokio::test]
async fn owf_await_with_pre_open_uplink_cancels_on_sink_wait_closed() -> Result<()> {
    use super::super::shutdown::ShutdownSignal;
    use super::super::transport::owf::relay_tcp::{
        PreOpenAwaitError, PreOpenBudget, await_with_pre_open_uplink,
    };
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource};

    let (_up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let mut uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let (dn_tx, dn_rx) = mpsc::channel::<Bytes>(8);
    let sink = OwfDownlinkSink::H2(dn_tx);
    let mut decoder = OwfStreamDecoder::new_after_open(false);
    let mut uplink_buf = BytesMut::new();
    let mut client_fin = true;
    let mut shutdown = ShutdownSignal::never();
    let mut budget = PreOpenBudget::default();

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        drop(dn_rx);
    });

    let res = tokio::time::timeout(
        Duration::from_millis(500),
        await_with_pre_open_uplink(
            std::future::pending::<()>(),
            &mut shutdown,
            &mut uplink,
            &sink,
            &mut decoder,
            &mut uplink_buf,
            &mut client_fin,
            &mut budget,
            |_| true,
        ),
    )
    .await
    .expect("await_with_pre_open_uplink must cancel promptly when downlink sink closes");

    assert!(matches!(res, Err(PreOpenAwaitError::Aborted)));
    Ok(())
}

#[tokio::test]
async fn owf_truncated_frame_after_fin_returns_protocol_error() -> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};
    use outline_wire::owf::{OwfFrame, OwfOpenMode, OwfResetCode};

    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let target_addr = target_listener.local_addr()?;
    let _target_task = tokio::spawn(async move {
        if let Ok((_sock, _)) = target_listener.accept().await {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });

    let secret = test_owf_secret();
    let mut cfg = sample_config("127.0.0.1:0".parse().unwrap());
    cfg.endpoints.push(owf_endpoint(OWF_PATH));
    cfg.users = vec![owf_user("alice", &secret)];
    let (_routes, services, _auth) = build_test_state(
        &cfg,
        Metrics::new(&cfg),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        cfg.http_root_realm.clone(),
    );
    let user = OwfUser::from_entry(&cfg.users[0])?.expect("owf user");

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let (dn_tx, mut dn_rx) = mpsc::channel::<Bytes>(8);

    let mut pkt = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut pkt,
    );
    encode_frame_into(&OwfFrame::Fin, &mut pkt);
    // Truncated PAD frame (header says 5 bytes, only 1 byte provided) before EOF.
    pkt.extend_from_slice(&[0x01, 0x05, 0xaa]);
    up_tx.send(Ok(pkt.freeze())).await.unwrap();
    drop(up_tx);

    let task = tokio::spawn(run_owf_session(
        uplink,
        OwfDownlinkSink::H2(dn_tx),
        services,
        user,
        "127.0.0.1:41010".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));

    let mut dn_buf = BytesMut::new();
    while let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_secs(2), dn_rx.recv()).await {
        dn_buf.extend_from_slice(&chunk);
    }
    let mut dec = OwfStreamDecoder::new_for_response(false);
    let mut saw_proto_err = false;
    while let Ok(Some(frame)) = dec.decode(&mut dn_buf) {
        if matches!(frame, OwfFrame::Reset(OwfResetCode::ProtocolError)) {
            saw_proto_err = true;
        }
    }
    assert!(
        saw_proto_err,
        "truncated frame after FIN followed by EOF must emit Reset(ProtocolError)"
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await.unwrap();
    Ok(())
}

#[tokio::test]
async fn owf_h1_stalled_get_not_kept_alive_by_drip_pad_posts() -> Result<()> {
    use super::super::transport::owf::h1_packet_up::{OwfH1CreateOutcome, OwfH1Registry};

    let registry = OwfH1Registry::with_limits(XhttpRegistryLimits::unbounded());
    let session = match registry.create_session(
        OWF_PATH,
        "dripPostStream1",
        Ipv4Addr::LOCALHOST.into(),
        Arc::from("alice"),
    ) {
        OwfH1CreateOutcome::Created(s) => s,
        OwfH1CreateOutcome::Rejected(r) => panic!("session rejected: {r}"),
    };

    session
        .ingest_uplink_waiting(0, Bytes::from_static(b"first"), Duration::from_secs(1))
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(25)).await;
    let cutoff = std::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(25)).await;

    session
        .ingest_uplink_waiting(1, Bytes::from_static(&[0x01, 0x01, 0x00]), Duration::from_secs(1))
        .await
        .unwrap();

    assert!(
        session.is_evictable(cutoff),
        "drip POST while ready queue is unread must not refresh last_progress"
    );
    Ok(())
}

#[tokio::test]
async fn owf_h1_empty_post_does_not_refresh_progress_when_ready_is_empty() -> Result<()> {
    use super::super::transport::owf::h1_packet_up::{OwfH1CreateOutcome, OwfH1Registry};

    let registry = OwfH1Registry::with_limits(XhttpRegistryLimits::unbounded());
    let session = match registry.create_session(
        OWF_PATH,
        "emptyPostStream1",
        Ipv4Addr::LOCALHOST.into(),
        Arc::from("alice"),
    ) {
        OwfH1CreateOutcome::Created(s) => s,
        OwfH1CreateOutcome::Rejected(r) => panic!("session rejected: {r}"),
    };

    tokio::time::sleep(Duration::from_millis(25)).await;
    let cutoff = std::time::Instant::now();
    tokio::time::sleep(Duration::from_millis(25)).await;

    session
        .ingest_uplink_waiting(0, Bytes::new(), Duration::from_secs(1))
        .await
        .unwrap();

    assert!(
        session.is_evictable(cutoff),
        "empty 0-byte POST with empty ready queue must not refresh last_progress"
    );
    Ok(())
}

#[tokio::test]
async fn owf_tcp_trailing_garbage_after_fin_when_server_fin_sent_resets() -> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_addr = listener.local_addr()?;
    let accept_task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let _ = sock.read(&mut buf).await;
        sock.write_all(b"pong").await.unwrap();
        let _ = sock.shutdown().await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    });

    let secret = OwfSecret::from_bytes([7u8; 32]);
    let mut cfg = sample_config("127.0.0.1:0".parse().unwrap());
    cfg.endpoints.push(owf_endpoint(OWF_PATH));
    cfg.users = vec![owf_user("alice", &secret)];
    let (_routes, services, _auth) = build_test_state(
        &cfg,
        Metrics::new(&cfg),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        cfg.http_root_realm.clone(),
    );
    let user = OwfUser::from_entry(&cfg.users[0])?.expect("owf user");

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let (dn_tx, mut dn_rx) = mpsc::channel::<Bytes>(16);

    let mut open = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open,
    );
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"ping")), &mut open);
    up_tx.send(Ok(open.freeze())).await.unwrap();

    let task = tokio::spawn(run_owf_session(
        uplink,
        OwfDownlinkSink::H2(dn_tx),
        services,
        user,
        "127.0.0.1:41020".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));

    let mut dec = OwfStreamDecoder::new_for_response(false);
    let mut dn_buf = BytesMut::new();
    let mut saw_server_fin = false;
    while !saw_server_fin {
        let chunk = tokio::time::timeout(Duration::from_secs(2), dn_rx.recv())
            .await
            .expect("wait server response")
            .expect("downlink open");
        dn_buf.extend_from_slice(&chunk);
        while let Some(frame) = dec.decode(&mut dn_buf).unwrap() {
            if matches!(frame, OwfFrame::Fin) {
                saw_server_fin = true;
            }
        }
    }

    let mut tail = BytesMut::new();
    encode_frame_into(&OwfFrame::Fin, &mut tail);
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"evil")), &mut tail);
    up_tx.send(Ok(tail.freeze())).await.unwrap();
    drop(up_tx);

    while let Ok(Some(chunk)) = tokio::time::timeout(Duration::from_secs(2), dn_rx.recv()).await {
        dn_buf.extend_from_slice(&chunk);
    }
    let mut saw_proto_err = false;
    while let Ok(Some(frame)) = dec.decode(&mut dn_buf) {
        if matches!(frame, OwfFrame::Reset(OwfResetCode::ProtocolError)) {
            saw_proto_err = true;
        }
    }
    assert!(
        saw_proto_err,
        "DATA after FIN in same chunk when server_fin_sent must emit Reset(ProtocolError)"
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await.unwrap();
    let _ = accept_task.await;
    Ok(())
}

#[tokio::test]
async fn owf_active_sessions_gauge_tracks_live_tcp_and_udp_sessions() -> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

    let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let tcp_target = tcp_listener.local_addr()?;
    let (tcp_close_tx, tcp_close_rx) = tokio::sync::oneshot::channel::<()>();
    let tcp_target_task = tokio::spawn(async move {
        let (mut sock, _) = tcp_listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let n = sock.read(&mut buf).await.unwrap();
        sock.write_all(&buf[..n]).await.unwrap();
        let _ = tcp_close_rx.await;
        let _ = sock.shutdown().await;
    });

    let udp_sock = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let udp_target = udp_sock.local_addr()?;
    let udp_echo_task = tokio::spawn(async move {
        let mut buf = [0u8; 256];
        if let Ok((n, peer)) = udp_sock.recv_from(&mut buf).await {
            let _ = udp_sock.send_to(&buf[..n], peer).await;
        }
    });

    let secret = OwfSecret::from_bytes([9u8; 32]);
    let mut cfg = sample_config("127.0.0.1:0".parse().unwrap());
    cfg.endpoints.push(owf_endpoint(OWF_PATH));
    cfg.users = vec![owf_user("alice", &secret)];
    let metrics = Metrics::new(&cfg);
    let (_routes, services, _auth) = build_test_state(
        &cfg,
        Arc::clone(&metrics),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        cfg.http_root_realm.clone(),
    );
    let user = OwfUser::from_entry(&cfg.users[0])?.expect("owf user");

    // 1. Open live OWF TCP session (`is_udp: false`).
    let (tcp_up_tx, mut tcp_up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let tcp_uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| {
            tcp_up_rx.poll_recv(cx)
        }))
        .into_data_stream(),
    );
    let (tcp_dn_tx, mut tcp_dn_rx) = mpsc::channel::<Bytes>(16);

    let mut tcp_open = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, tcp_target.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut tcp_open,
    );
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"hello")), &mut tcp_open);
    tcp_up_tx.send(Ok(tcp_open.freeze())).await.unwrap();

    let tcp_task = tokio::spawn(run_owf_session(
        tcp_uplink,
        OwfDownlinkSink::H2(tcp_dn_tx),
        Arc::clone(&services),
        user.clone(),
        "127.0.0.1:41030".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));

    let mut tcp_dec = OwfStreamDecoder::new_for_response(false);
    let mut tcp_dn_buf = BytesMut::new();
    let mut saw_tcp_open_ok = false;
    while !saw_tcp_open_ok {
        let chunk = tokio::time::timeout(Duration::from_secs(2), tcp_dn_rx.recv())
            .await?
            .expect("tcp downlink chunk");
        tcp_dn_buf.extend_from_slice(&chunk);
        while let Some(frame) = tcp_dec.decode(&mut tcp_dn_buf)? {
            if matches!(frame, OwfFrame::OpenOk(_)) {
                saw_tcp_open_ok = true;
            }
        }
    }

    // 2. Open live OWF UDP session (`is_udp: true`) in parallel.
    let (udp_up_tx, mut udp_up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let udp_uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| {
            udp_up_rx.poll_recv(cx)
        }))
        .into_data_stream(),
    );
    let (udp_dn_tx, mut udp_dn_rx) = mpsc::channel::<Bytes>(16);

    let mut udp_open = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, udp_target.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut udp_open,
    );
    encode_frame_into(
        &OwfFrame::Udp {
            target: None,
            payload: Bytes::from_static(b"dgram"),
        },
        &mut udp_open,
    );
    udp_up_tx.send(Ok(udp_open.freeze())).await.unwrap();

    let udp_task = tokio::spawn(run_owf_session(
        udp_uplink,
        OwfDownlinkSink::H2(udp_dn_tx),
        Arc::clone(&services),
        user,
        "127.0.0.1:41031".parse().unwrap(),
        crate::metrics::Protocol::XhttpH3,
        None,
    ));

    let mut udp_dec = OwfStreamDecoder::new_for_response(true);
    let mut udp_dn_buf = BytesMut::new();
    let mut saw_udp_reply = false;
    while !saw_udp_reply {
        let chunk = tokio::time::timeout(Duration::from_secs(2), udp_dn_rx.recv())
            .await?
            .expect("udp downlink chunk");
        udp_dn_buf.extend_from_slice(&chunk);
        while let Some(frame) = udp_dec.decode(&mut udp_dn_buf)? {
            if matches!(frame, OwfFrame::Udp { .. }) {
                saw_udp_reply = true;
            }
        }
    }

    // Both OWF sessions are currently live: active session gauges must report 1 each.
    let live_rendered = metrics.render_prometheus();
    assert!(
        live_rendered.contains(
            "outline_ss_active_websocket_sessions{transport=\"tcp\",protocol=\"xhttp_h2\",app_protocol=\"owf\"} 1"
        ),
        "expected live OWF TCP active session gauge in:\n{live_rendered}"
    );
    assert!(
        live_rendered.contains(
            "outline_ss_active_websocket_sessions{transport=\"udp\",protocol=\"xhttp_h3\",app_protocol=\"owf\"} 1"
        ),
        "expected live OWF UDP active session gauge in:\n{live_rendered}"
    );

    // 3. Cleanly close both sessions and verify gauges return to 0 with normal disconnect reason.
    let mut fin = BytesMut::new();
    encode_frame_into(&OwfFrame::Fin, &mut fin);
    let fin_bytes = fin.freeze();

    tcp_up_tx.send(Ok(fin_bytes.clone())).await.unwrap();
    drop(tcp_up_tx);
    let _ = tcp_close_tx.send(());

    udp_up_tx.send(Ok(fin_bytes)).await.unwrap();
    drop(udp_up_tx);

    tokio::time::timeout(Duration::from_secs(2), tcp_task).await??;
    tokio::time::timeout(Duration::from_secs(2), udp_task).await??;
    let _ = tcp_target_task.await;
    let _ = udp_echo_task.await;

    let closed_rendered = metrics.render_prometheus();
    assert!(
        closed_rendered.contains(
            "outline_ss_active_websocket_sessions{transport=\"tcp\",protocol=\"xhttp_h2\",app_protocol=\"owf\"} 0"
        ),
        "expected closed OWF TCP active session gauge = 0 in:\n{closed_rendered}"
    );
    assert!(
        closed_rendered.contains(
            "outline_ss_active_websocket_sessions{transport=\"udp\",protocol=\"xhttp_h3\",app_protocol=\"owf\"} 0"
        ),
        "expected closed OWF UDP active session gauge = 0 in:\n{closed_rendered}"
    );
    assert!(
        closed_rendered.contains(
            "outline_ss_websocket_disconnects_total{transport=\"tcp\",protocol=\"xhttp_h2\",app_protocol=\"owf\",reason=\"normal\"} 1"
        ),
        "expected normal OWF TCP disconnect counter in:\n{closed_rendered}"
    );
    assert!(
        closed_rendered.contains(
            "outline_ss_websocket_disconnects_total{transport=\"udp\",protocol=\"xhttp_h3\",app_protocol=\"owf\",reason=\"normal\"} 1"
        ),
        "expected normal OWF UDP disconnect counter in:\n{closed_rendered}"
    );
    Ok(())
}

#[tokio::test]
async fn owf_tcp_client_reset_is_recorded_as_client_reset_without_broken_session() -> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

    let target_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let target_addr = target_listener.local_addr()?;
    let target_task = tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        loop {
            match sock.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                },
            }
        }
    });

    let secret = test_owf_secret();
    let mut cfg = sample_config("127.0.0.1:0".parse().unwrap());
    cfg.endpoints.push(owf_endpoint(OWF_PATH));
    cfg.users = vec![owf_user("alice", &secret)];
    let metrics = Metrics::new(&cfg);
    let (_routes, services, _auth) = build_test_state(
        &cfg,
        Arc::clone(&metrics),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        cfg.http_root_realm.clone(),
    );
    let user = OwfUser::from_entry(&cfg.users[0])?.expect("owf user");

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let (dn_tx, mut dn_rx) = mpsc::channel::<Bytes>(16);

    let mut open = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: false,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, target_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open,
    );
    encode_frame_into(&OwfFrame::Data(Bytes::from_static(b"ping")), &mut open);
    up_tx.send(Ok(open.freeze())).await.unwrap();

    let session_task = tokio::spawn(run_owf_session(
        uplink,
        OwfDownlinkSink::H2(dn_tx),
        Arc::clone(&services),
        user,
        "127.0.0.1:41040".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));

    let mut dec = OwfStreamDecoder::new_for_response(false);
    let mut dn_buf = BytesMut::new();
    let mut saw_open_ok = false;
    while !saw_open_ok {
        let chunk = tokio::time::timeout(Duration::from_secs(2), dn_rx.recv())
            .await?
            .expect("downlink chunk");
        dn_buf.extend_from_slice(&chunk);
        while let Some(frame) = dec.decode(&mut dn_buf)? {
            if matches!(frame, OwfFrame::OpenOk(_)) {
                saw_open_ok = true;
            }
        }
    }

    // Client closes the flow with OwfFrame::Reset(Abort), then ends its uplink.
    let mut reset = BytesMut::new();
    encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut reset);
    up_tx.send(Ok(reset.freeze())).await.unwrap();
    drop(up_tx);

    tokio::time::timeout(Duration::from_secs(2), session_task).await??;
    target_task.abort();

    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains(
            "outline_ss_owf_session_close_total{carrier=\"h2\",cause=\"client_reset\",transport=\"tcp\"} 1"
        ),
        "expected client_reset close cause in:\n{rendered}"
    );
    assert!(
        !rendered.contains("cause=\"upstream_error\""),
        "client RESET must not be classified as upstream_error in:\n{rendered}"
    );
    assert!(
        !rendered.contains("cause=\"carrier_broken\""),
        "client RESET must not be classified as carrier_broken in:\n{rendered}"
    );
    assert!(
        !rendered.contains("outline_ss_owf_broken_session_bytes_"),
        "client RESET must not record a broken-session histogram in:\n{rendered}"
    );
    assert!(
        !rendered.contains("outline_ss_owf_broken_session_duration_seconds_"),
        "client RESET must not record a broken-session duration in:\n{rendered}"
    );
    assert!(
        rendered.contains(
            "outline_ss_websocket_disconnects_total{transport=\"tcp\",protocol=\"xhttp_h2\",app_protocol=\"owf\",reason=\"normal\"} 1"
        ),
        "client RESET must disconnect with reason=normal in:\n{rendered}"
    );
    Ok(())
}

#[tokio::test]
async fn owf_h2_udp_client_reset_is_recorded_as_client_reset_without_broken_session() -> Result<()>
{
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

    let (echo_addr, echo_task) = spawn_udp_echo_target().await?;
    let secret = test_owf_secret();
    let mut cfg = sample_config("127.0.0.1:0".parse().unwrap());
    cfg.endpoints.push(owf_endpoint(OWF_PATH));
    cfg.users = vec![owf_user("alice", &secret)];
    let metrics = Metrics::new(&cfg);
    let (_routes, services, _auth) = build_test_state(
        &cfg,
        Arc::clone(&metrics),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        cfg.http_root_realm.clone(),
    );
    let user = OwfUser::from_entry(&cfg.users[0])?.expect("owf user");

    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let (dn_tx, mut dn_rx) = mpsc::channel::<Bytes>(16);

    let mut open = BytesMut::new();
    encode_frame_into(
        &OwfFrame::Open(OwfOpenMode::Fresh {
            is_udp: true,
            resume_capable: false,
            dgram_capable: false,
            target: TargetAddr::IpV4(Ipv4Addr::LOCALHOST, echo_addr.port()),
            home_affinity: None,
            device_id: None,
        }),
        &mut open,
    );
    up_tx.send(Ok(open.freeze())).await.unwrap();

    let session_task = tokio::spawn(run_owf_session(
        uplink,
        OwfDownlinkSink::H2(dn_tx),
        Arc::clone(&services),
        user,
        "127.0.0.1:41041".parse().unwrap(),
        crate::metrics::Protocol::XhttpH2,
        None,
    ));

    let mut dec = OwfStreamDecoder::new_for_response(true);
    let mut dn_buf = BytesMut::new();
    let mut saw_open_ok = false;
    while !saw_open_ok {
        let chunk = tokio::time::timeout(Duration::from_secs(2), dn_rx.recv())
            .await?
            .expect("downlink chunk");
        dn_buf.extend_from_slice(&chunk);
        while let Some(frame) = dec.decode(&mut dn_buf)? {
            if matches!(frame, OwfFrame::OpenOk(_)) {
                saw_open_ok = true;
            }
        }
    }

    // Client cancels the UDP flow with OwfFrame::Reset(Abort), then ends its uplink.
    let mut reset = BytesMut::new();
    encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut reset);
    up_tx.send(Ok(reset.freeze())).await.unwrap();
    drop(up_tx);

    tokio::time::timeout(Duration::from_secs(2), session_task).await??;
    echo_task.abort();

    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains(
            "outline_ss_owf_session_close_total{carrier=\"h2\",cause=\"client_reset\",transport=\"udp\"} 1"
        ),
        "expected UDP client_reset close cause in:\n{rendered}"
    );
    assert!(
        !rendered.contains("cause=\"upstream_error\""),
        "UDP client RESET must not be classified as upstream_error in:\n{rendered}"
    );
    assert!(
        !rendered.contains("cause=\"carrier_broken\""),
        "UDP client RESET must not be classified as carrier_broken in:\n{rendered}"
    );
    assert!(
        !rendered.contains("outline_ss_owf_broken_session_bytes_"),
        "UDP client RESET must not record a broken-session histogram in:\n{rendered}"
    );
    assert!(
        !rendered.contains("outline_ss_owf_broken_session_duration_seconds_"),
        "UDP client RESET must not record a broken-session duration in:\n{rendered}"
    );
    assert!(
        rendered.contains(
            "outline_ss_websocket_disconnects_total{transport=\"udp\",protocol=\"xhttp_h2\",app_protocol=\"owf\",reason=\"normal\"} 1"
        ),
        "UDP client RESET must disconnect with reason=normal in:\n{rendered}"
    );
    Ok(())
}

#[tokio::test]
async fn owf_reset_before_open_is_recorded_as_client_reset_without_broken_session() -> Result<()> {
    use super::super::transport::{OwfDownlinkSink, OwfUplinkSource, OwfUser, run_owf_session};

    let secret = test_owf_secret();
    let mut cfg = sample_config("127.0.0.1:0".parse().unwrap());
    cfg.endpoints.push(owf_endpoint(OWF_PATH));
    cfg.users = vec![owf_user("alice", &secret)];
    let metrics = Metrics::new(&cfg);
    let (_routes, services, _auth) = build_test_state(
        &cfg,
        Arc::clone(&metrics),
        NatTable::new(Duration::from_secs(300)),
        DnsCache::new(Duration::from_secs(30)),
        false,
        cfg.http_root_realm.clone(),
    );
    let user = OwfUser::from_entry(&cfg.users[0])?.expect("owf user");

    // A client that cancels the stream while OPEN is still pending sends
    // OwfFrame::Reset(Abort) before any OPEN frame.
    let (up_tx, mut up_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    let uplink = OwfUplinkSource::H2(
        axum::body::Body::from_stream(futures_util::stream::poll_fn(move |cx| up_rx.poll_recv(cx)))
            .into_data_stream(),
    );
    let (dn_tx, _dn_rx) = mpsc::channel::<Bytes>(16);
    let mut reset = BytesMut::new();
    encode_frame_into(&OwfFrame::Reset(OwfResetCode::Abort), &mut reset);
    up_tx.send(Ok(reset.freeze())).await.unwrap();
    drop(up_tx);

    tokio::time::timeout(
        Duration::from_secs(2),
        run_owf_session(
            uplink,
            OwfDownlinkSink::H2(dn_tx),
            Arc::clone(&services),
            user,
            "127.0.0.1:41041".parse().unwrap(),
            crate::metrics::Protocol::XhttpH2,
            None,
        ),
    )
    .await?;

    let rendered = metrics.render_prometheus();
    assert!(
        rendered.contains(
            "outline_ss_owf_session_close_total{carrier=\"h2\",cause=\"client_reset\",transport=\"tcp\"} 1"
        ),
        "expected client_reset close cause in:\n{rendered}"
    );
    assert!(
        !rendered.contains("cause=\"silent_eof\""),
        "Reset before OPEN must not be classified as silent_eof in:\n{rendered}"
    );
    assert!(
        !rendered.contains("outline_ss_owf_broken_session_bytes_"),
        "Reset before OPEN must not record a broken-session histogram in:\n{rendered}"
    );
    assert!(
        !rendered.contains("outline_ss_owf_broken_session_duration_seconds_"),
        "Reset before OPEN must not record a broken-session duration in:\n{rendered}"
    );
    Ok(())
}
