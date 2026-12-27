use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use outline_transport::{CarrierFrame, TransportStream};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

pub(crate) type ConnectionKill = Arc<Mutex<Option<tokio::sync::oneshot::Sender<()>>>>;
type OpenSession =
    dyn Fn(TransportStream, HeaderMap, String, ConnectionKill) -> HeaderMap + Send + Sync;
type BridgeSink = futures_util::stream::SplitSink<TransportStream, CarrierFrame>;

struct SessionBridge {
    sink: Mutex<BridgeSink>,
}

struct RemoveSessionOnDrop {
    sessions: Arc<Mutex<HashMap<String, Arc<SessionBridge>>>>,
    path: String,
}

impl Drop for RemoveSessionOnDrop {
    fn drop(&mut self) {
        if let Ok(mut sessions) = self.sessions.try_lock() {
            sessions.remove(&self.path);
        }
    }
}

/// Starts a cleartext HTTP/1.1 XHTTP packet-up server for transport tests.
///
/// The callback receives the server side of an in-memory stream pair, the GET
/// request headers, and its request path. It returns headers to echo in the
/// GET response and may spawn the protocol task that owns the server stream.
pub(crate) async fn start(
    on_open: impl Fn(TransportStream, HeaderMap, String, ConnectionKill) -> HeaderMap
    + Send
    + Sync
    + 'static,
) -> SocketAddr {
    start_with_protocol(false, on_open).await
}

pub(crate) async fn start_h2(
    on_open: impl Fn(TransportStream, HeaderMap, String, ConnectionKill) -> HeaderMap
    + Send
    + Sync
    + 'static,
) -> SocketAddr {
    start_with_protocol(true, on_open).await
}

async fn start_with_protocol(
    http2: bool,
    on_open: impl Fn(TransportStream, HeaderMap, String, ConnectionKill) -> HeaderMap
    + Send
    + Sync
    + 'static,
) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let on_open: Arc<OpenSession> = Arc::new(on_open);
    let sessions = Arc::new(Mutex::new(HashMap::<String, Arc<SessionBridge>>::new()));

    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let on_open = Arc::clone(&on_open);
            let sessions = Arc::clone(&sessions);
            let _ = socket2::SockRef::from(&socket).set_linger(Some(std::time::Duration::ZERO));
            let (connection_kill_tx, mut connection_kill_rx) =
                tokio::sync::oneshot::channel::<()>();
            let connection_kill = Arc::new(Mutex::new(Some(connection_kill_tx)));
            let connection_kill_keepalive = Arc::clone(&connection_kill);
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let on_open = Arc::clone(&on_open);
                    let sessions = Arc::clone(&sessions);
                    let connection_kill = Arc::clone(&connection_kill);
                    async move {
                        match *request.method() {
                            Method::GET => {
                                let path = request.uri().path().to_owned();
                                let udp_records =
                                    request.headers().get("x-outline-udp-records").is_some();
                                let (server, bridge) = TransportStream::test_pair();
                                let (bridge_sink, bridge_stream) = bridge.split();
                                let body_path = path.clone();
                                let body_sessions = Arc::clone(&sessions);
                                let cleanup = RemoveSessionOnDrop {
                                    sessions: Arc::clone(&body_sessions),
                                    path: body_path.clone(),
                                };
                                let mut response = Response::new(BodyExt::boxed(StreamBody::new(
                                    futures_util::stream::unfold(
                                        (
                                            bridge_stream,
                                            body_sessions,
                                            body_path,
                                            udp_records,
                                            cleanup,
                                        ),
                                        |(mut stream, sessions, path, udp_records, cleanup)| async move {
                                            match stream.next().await {
                                                Some(Ok(CarrierFrame::Binary(data))) => {
                                                    let data = if udp_records {
                                                        let mut framed = Vec::new();
                                                        outline_wire::udp_records::encode_record_into(
                                                            &data,
                                                            &mut framed,
                                                        )
                                                        .expect("test UDP datagram fits record");
                                                        Bytes::from(framed)
                                                    } else {
                                                        data
                                                    };
                                                    Some((
                                                        Ok::<_, Infallible>(Frame::data(data)),
                                                        (
                                                            stream,
                                                            sessions,
                                                            path,
                                                            udp_records,
                                                            cleanup,
                                                        ),
                                                    ))
                                                },
                                                Some(Ok(_)) => Some((
                                                    Ok(Frame::data(Bytes::new())),
                                                    (stream, sessions, path, udp_records, cleanup),
                                                )),
                                                Some(Err(_)) | None => {
                                                    sessions.lock().await.remove(&path);
                                                    None
                                                },
                                            }
                                        },
                                    ),
                                )));
                                *response.headers_mut() = on_open(
                                    server,
                                    request.headers().clone(),
                                    path.clone(),
                                    Arc::clone(&connection_kill),
                                );
                                if udp_records {
                                    response.headers_mut().insert(
                                        "x-outline-udp-records",
                                        http::HeaderValue::from_static("1"),
                                    );
                                }
                                sessions.lock().await.insert(
                                    path.clone(),
                                    Arc::new(SessionBridge { sink: Mutex::new(bridge_sink) }),
                                );
                                Ok::<_, Infallible>(response)
                            },
                            Method::POST => {
                                let path = request.uri().path();
                                let udp_records =
                                    request.headers().get("x-outline-udp-records").is_some();
                                let Some((session_path, _seq)) = path.rsplit_once('/') else {
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::BAD_REQUEST)
                                            .body(Empty::<Bytes>::new().boxed())
                                            .unwrap(),
                                    );
                                };
                                let bridge = sessions.lock().await.get(session_path).cloned();
                                if let Some(bridge) = bridge {
                                    let mut body = request.into_body();
                                    let mut decoder =
                                        outline_wire::udp_records::UdpRecordDecoder::new();
                                    while let Some(Ok(frame)) = body.frame().await {
                                        if let Some(data) = frame.data_ref() {
                                            if udp_records {
                                                decoder.push(data);
                                                while let Some(record) = decoder.next_record() {
                                                    let _ = bridge
                                                        .sink
                                                        .lock()
                                                        .await
                                                        .send(CarrierFrame::Binary(record))
                                                        .await;
                                                }
                                            } else {
                                                let _ = bridge
                                                    .sink
                                                    .lock()
                                                    .await
                                                    .send(CarrierFrame::Binary(data.clone()))
                                                    .await;
                                            }
                                        }
                                    }
                                    Ok::<_, Infallible>(Response::new(
                                        Empty::<Bytes>::new().boxed(),
                                    ))
                                } else {
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::NOT_FOUND)
                                            .body(Empty::<Bytes>::new().boxed())
                                            .unwrap(),
                                    )
                                }
                            },
                            _ => Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::METHOD_NOT_ALLOWED)
                                    .body(Empty::<Bytes>::new().boxed())
                                    .unwrap(),
                            ),
                        }
                    }
                });
                let _connection_kill_keepalive = connection_kill_keepalive;
                if http2 {
                    let connection = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(socket), service);
                    tokio::select! {
                        _ = &mut connection_kill_rx => {},
                        result = connection => {
                            if let Err(error) = result {
                                eprintln!("xhttp h2 mock connection failed: {error}");
                            }
                        },
                    }
                } else {
                    let connection = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), service);
                    tokio::select! {
                        _ = &mut connection_kill_rx => {},
                        _ = connection => {},
                    }
                }
            });
        }
    });

    addr
}

#[cfg(test)]
#[tokio::test]
async fn xhttp_h1_mock_accepts_packet_up_get() {
    let (opened_tx, opened_rx) = tokio::sync::oneshot::channel();
    let opened_tx = std::sync::Mutex::new(Some(opened_tx));
    let addr = start(move |_stream, _headers, path, _kill| {
        if let Some(tx) = opened_tx.lock().unwrap().take() {
            let _ = tx.send(path);
        }
        HeaderMap::new()
    })
    .await;

    let cache = outline_transport::DnsCache::default();
    let url = url::Url::parse(&format!("http://{addr}/tcp?mode=packet-up")).unwrap();
    let stream =
        outline_transport::connect_transport(outline_transport::TransportDialOptions::new(
            &cache,
            &url,
            outline_transport::TransportMode::XhttpH1,
            "xhttp_h1_mock_test",
        ))
        .await
        .expect("XHTTP/H1 dial");

    assert!(
        !tokio::time::timeout(std::time::Duration::from_secs(1), opened_rx)
            .await
            .expect("GET reached mock")
            .expect("mock sent session id")
            .is_empty()
    );
    drop(stream);
}

#[cfg(test)]
#[tokio::test]
async fn xhttp_h2_mock_accepts_packet_up_get() {
    let (opened_tx, opened_rx) = tokio::sync::oneshot::channel();
    let opened_tx = std::sync::Mutex::new(Some(opened_tx));
    let addr = start_h2(move |_stream, _headers, path, _kill| {
        if let Some(tx) = opened_tx.lock().unwrap().take() {
            let _ = tx.send(path);
        }
        HeaderMap::new()
    })
    .await;

    let cache = outline_transport::DnsCache::default();
    let url = url::Url::parse(&format!("http://{addr}/tcp?mode=packet-up")).unwrap();
    let _stream =
        outline_transport::connect_transport(outline_transport::TransportDialOptions::new(
            &cache,
            &url,
            outline_transport::TransportMode::XhttpH2,
            "xhttp_h2_mock_test",
        ))
        .await
        .expect("XHTTP/H2 dial");

    assert!(
        !tokio::time::timeout(std::time::Duration::from_secs(1), opened_rx)
            .await
            .expect("GET reached mock")
            .expect("mock sent session id")
            .is_empty()
    );
}
