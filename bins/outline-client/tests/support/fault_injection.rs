#![allow(dead_code)]
//! Fault injectors that stand in for a "downed" sub-uplink / uplink without
//! Docker or iptables.
//!
//! * [`RejectingListener`] — accepts the TCP connection and immediately closes
//!   it. The client's HTTP/XHTTP dial fails fast with a reset
//!   (no waiting for the 10 s `FRESH_CONNECT_TIMEOUT`), so it is the default
//!   "broken wire" for dial-driven wire / cross-uplink failover. It also keeps
//!   the port bound for the whole test, so the address can't be recycled by
//!   the OS the way a closed reserved port can.
//! * [`BlackholeListener`] — accepts and then stays silent, never answering the
//!   handshake. Reproduces a DPI black-hole; the client only gives up after the
//!   10 s connect timeout, so it is reserved for the explicit slow
//!   timeout-pathway case.
//! * [`MidSessionBreaker`] — a transparent TCP splice between the client and a
//!   live server. `cut()` drops every in-flight splice mid-stream while the
//!   backend keeps running, so the client re-dials the same URL and the
//!   server's session-resumption path engages (Ack-Prefix resume).
//!
//! Each injector owns a small tokio runtime so `start()` is synchronous and the
//! bound address is available immediately for config generation.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::net::TcpListener;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::watch;

fn rt() -> io::Result<Runtime> {
    Builder::new_multi_thread().worker_threads(1).enable_all().build()
}

// ── RejectingListener ────────────────────────────────────────────────────────

/// Accepts and instantly closes every connection → fast handshake reset.
pub struct RejectingListener {
    addr: SocketAddr,
    accepted: Arc<AtomicUsize>,
    _rt: Runtime,
}

impl RejectingListener {
    pub fn start() -> io::Result<Self> {
        let rt = rt()?;
        let accepted = Arc::new(AtomicUsize::new(0));
        let (listener, addr) = rt.block_on(async {
            let l = TcpListener::bind(("127.0.0.1", 0)).await?;
            let a = l.local_addr()?;
            io::Result::Ok((l, a))
        })?;
        let counter = Arc::clone(&accepted);
        rt.spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::Relaxed);
                // Drop immediately: the peer sees the handshake fail at once.
                drop(sock);
            }
        });
        Ok(Self { addr, accepted, _rt: rt })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn http_url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }

    pub fn accepted(&self) -> usize {
        self.accepted.load(Ordering::Relaxed)
    }
}

// ── BlackholeListener ────────────────────────────────────────────────────────

/// Accepts and stays silent forever → client gives up only after its connect
/// timeout (~10 s). Reserved for the explicit slow timeout-pathway case.
pub struct BlackholeListener {
    addr: SocketAddr,
    _rt: Runtime,
}

impl BlackholeListener {
    pub fn start() -> io::Result<Self> {
        let rt = rt()?;
        let (listener, addr) = rt.block_on(async {
            let l = TcpListener::bind(("127.0.0.1", 0)).await?;
            let a = l.local_addr()?;
            io::Result::Ok((l, a))
        })?;
        rt.spawn(async move {
            let mut held = Vec::new();
            // Hold each socket so the peer's connection stays open but unanswered.
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        Ok(Self { addr, _rt: rt })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn http_url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

// ── MidSessionBreaker ────────────────────────────────────────────────────────

/// Transparent TCP splice `client ↔ backend` that can sever live carriers on
/// demand. Put `front_addr()` in the client config as the wire endpoint and
/// `backend` = the real server's listen address. `cut()` advances a generation
/// counter; every splice that started on an older generation tears down (both
/// halves dropped), so the carrier dies mid-stream while the backend stays up
/// and accepts the client's resume redial.
pub struct MidSessionBreaker {
    front_addr: SocketAddr,
    cut_tx: watch::Sender<u64>,
    release_tx: watch::Sender<u64>,
    splices_open: Arc<AtomicUsize>,
    splices_total: Arc<AtomicUsize>,
    fin_posts_acked: Arc<AtomicUsize>,
    _rt: Runtime,
}

impl MidSessionBreaker {
    pub fn start(backend: SocketAddr) -> io::Result<Self> {
        let rt = rt()?;
        let (cut_tx, _cut_rx) = watch::channel(0u64);
        let (release_tx, _release_rx) = watch::channel(0u64);
        let splices_open = Arc::new(AtomicUsize::new(0));
        let splices_total = Arc::new(AtomicUsize::new(0));
        let fin_posts_acked = Arc::new(AtomicUsize::new(0));

        let (listener, front_addr) = rt.block_on(async {
            let l = TcpListener::bind(("127.0.0.1", 0)).await?;
            let a = l.local_addr()?;
            io::Result::Ok((l, a))
        })?;

        let cut_tx_for_loop = cut_tx.clone();
        let release_tx_for_loop = release_tx.clone();
        let open = Arc::clone(&splices_open);
        let total = Arc::clone(&splices_total);
        let fin_acks = Arc::clone(&fin_posts_acked);
        rt.spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    break;
                };
                let cut_rx = cut_tx_for_loop.subscribe();
                let generation = *cut_rx.borrow();
                let release_rx = release_tx_for_loop.subscribe();
                let release_generation = *release_rx.borrow();
                let open = Arc::clone(&open);
                let total = Arc::clone(&total);
                let fin_acks = Arc::clone(&fin_acks);
                tokio::spawn(async move {
                    total.fetch_add(1, Ordering::Relaxed);
                    open.fetch_add(1, Ordering::Relaxed);
                    let _ = splice(
                        client,
                        backend,
                        cut_rx,
                        generation,
                        release_rx,
                        release_generation,
                        fin_acks,
                    )
                    .await;
                    open.fetch_sub(1, Ordering::Relaxed);
                });
            }
        });

        Ok(Self {
            front_addr,
            cut_tx,
            release_tx,
            splices_open,
            splices_total,
            fin_posts_acked,
            _rt: rt,
        })
    }

    pub fn front_addr(&self) -> SocketAddr {
        self.front_addr
    }

    pub fn http_url(&self, path: &str) -> String {
        format!("http://{}{}", self.front_addr, path)
    }

    /// Sever every currently-open splice. New connections after this call
    /// splice normally to the (still-live) backend.
    pub fn cut(&self) {
        self.cut_tx.send_modify(|g| *g += 1);
    }

    /// Let FIN requests reach the server and wait for the caller to confirm
    /// that the session was parked before closing its downlink.
    pub fn close_downlink(&self) {
        self.release_tx.send_modify(|g| *g += 1);
    }

    pub fn fin_posts_acked(&self) -> usize {
        self.fin_posts_acked.load(Ordering::Relaxed)
    }

    pub fn splices_open(&self) -> usize {
        self.splices_open.load(Ordering::Relaxed)
    }

    /// Total splices opened over the breaker's lifetime — a non-trivial signal
    /// that the client re-dialled after a `cut()`.
    pub fn splices_total(&self) -> usize {
        self.splices_total.load(Ordering::Relaxed)
    }
}

/// Splice one client connection to a fresh backend connection. On `cut`, send
/// an empty XHTTP FIN POST and hold the downlink open until the test observes
/// that the server parked the upstream session.
async fn splice(
    client: tokio::net::TcpStream,
    backend: SocketAddr,
    mut cut_rx: watch::Receiver<u64>,
    started_at: u64,
    mut release_rx: watch::Receiver<u64>,
    release_started_at: u64,
    fin_posts_acked: Arc<AtomicUsize>,
) -> io::Result<()> {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let server = tokio::net::TcpStream::connect(backend).await?;
    let (mut cr, mut cw) = client.into_split();
    let (mut sr, mut sw) = server.into_split();
    let mut up = [0u8; 16 * 1024];
    let mut down = [0u8; 16 * 1024];
    let mut post_tracker = XhttpPostTracker::default();

    loop {
        tokio::select! {
            // client → server
            read = cr.read(&mut up) => match read {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    post_tracker.observe(&up[..n]);
                    if sw.write_all(&up[..n]).await.is_err() { break; }
                },
            },
            // server → client
            read = sr.read(&mut down) => match read {
                Ok(0) | Err(_) => break,
                Ok(n) => { if cw.write_all(&down[..n]).await.is_err() { break; } },
            },
            _ = wait_for_cut(&mut cut_rx, started_at) => {
                if let Some(target) = post_tracker.latest {
                    let fin = format!(
                        "POST {}{} HTTP/1.1\r\nHost: {}\r\nContent-Length: 0\r\n\
                         x-xhttp-fin: 1\r\n\r\n",
                        target.uri_prefix,
                        target.sequence.saturating_add(1),
                        target.host,
                    );
                    if sw.write_all(fin.as_bytes()).await.is_ok()
                        && sw.flush().await.is_ok()
                        && matches!(
                            tokio::time::timeout(
                                Duration::from_secs(2),
                                read_http_response_status(&mut sr),
                            )
                            .await,
                            Ok(Ok(Some(200)))
                        )
                    {
                        fin_posts_acked.fetch_add(1, Ordering::Relaxed);
                    }
                }
                wait_for_release(&mut release_rx, release_started_at).await;
                let _ = cw.shutdown().await;
                return Ok(());
            }
        }
    }
    Ok(())
}

async fn read_http_response_status<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<u16>> {
    use tokio::io::AsyncReadExt;

    const MAX_HEADER_BYTES: usize = 8 * 1024;
    let mut response = Vec::with_capacity(256);
    loop {
        if response.len() >= MAX_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP response headers exceeded the test limit",
            ));
        }
        let mut chunk = [0u8; 512];
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            return Ok(None);
        }
        response.extend_from_slice(&chunk[..read]);
        let Some(header_end) = response.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let line_end = response[..header_end]
            .windows(2)
            .position(|w| w == b"\r\n")
            .unwrap_or(header_end);
        let status_line = std::str::from_utf8(&response[..line_end])
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        let mut fields = status_line.split_ascii_whitespace();
        if !fields.next().is_some_and(|version| version.starts_with("HTTP/1.")) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid HTTP response status line",
            ));
        }
        let status = fields
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status"))?
            .parse()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        return Ok(Some(status));
    }
}

/// Resolve once the cut generation advances past `started_at`.
async fn wait_for_cut(cut_rx: &mut watch::Receiver<u64>, started_at: u64) {
    loop {
        if *cut_rx.borrow() != started_at {
            return;
        }
        if cut_rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Wait until the test confirms server-side parking, then close the downlink.
async fn wait_for_release(release_rx: &mut watch::Receiver<u64>, started_at: u64) {
    loop {
        if *release_rx.borrow() != started_at {
            return;
        }
        if release_rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct XhttpPostTarget {
    pub(crate) host: String,
    pub(crate) sequence: u64,
    pub(crate) uri_prefix: String,
    pub(crate) body_len: usize,
}

pub(crate) fn parse_xhttp_post_header(header: &[u8]) -> Option<XhttpPostTarget> {
    let header = std::str::from_utf8(header).ok()?;
    let mut lines = header.split("\r\n");
    let mut request = lines.next()?.split_ascii_whitespace();
    if request.next()? != "POST" {
        return None;
    }
    let target = request.next()?;
    if !target.starts_with('/') {
        return None;
    }
    let (uri_prefix, sequence) = target.rsplit_once('/')?;
    let sequence = sequence.parse().ok()?;
    let mut host = None;
    let mut body_len = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("host") {
            host = Some(value.trim().to_owned());
        } else if name.eq_ignore_ascii_case("content-length") {
            body_len = value.trim().parse().ok();
        }
    }
    Some(XhttpPostTarget {
        host: host?,
        sequence,
        uri_prefix: format!("{uri_prefix}/"),
        body_len: body_len?,
    })
}

#[derive(Default)]
pub(crate) struct XhttpPostTracker {
    buffer: Vec<u8>,
    body_remaining: usize,
    pub(crate) latest: Option<XhttpPostTarget>,
}

impl XhttpPostTracker {
    pub(crate) fn observe(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
        loop {
            if self.body_remaining != 0 {
                let consumed = self.body_remaining.min(self.buffer.len());
                self.buffer.drain(..consumed);
                self.body_remaining -= consumed;
                if self.body_remaining != 0 {
                    return;
                }
            }

            let Some(header_end) = self.buffer.windows(4).position(|w| w == b"\r\n\r\n") else {
                return;
            };
            let header_end = header_end + 4;
            let header: Vec<_> = self.buffer.drain(..header_end).collect();
            if let Some(target) = parse_xhttp_post_header(&header) {
                self.body_remaining = target.body_len;
                self.latest = Some(target);
            } else {
                self.buffer.clear();
                return;
            }
        }
    }
}
