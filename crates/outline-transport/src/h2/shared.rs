// HTTP/2 connection infrastructure: keepalive statics, TLS config, H2Io
// async-IO adapter, connect_tls_h2, H2Dialer (WsDialer impl), connection
// cache, and connect / gc logic.
//
// Stream adapter types (H2WsStream) live in the parent module (`mod.rs`).
// The generic dial skeleton is in `crate::shared_dial`.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use http::{Method, Request, Version};
use http_body_util::Empty;
use hyper::client::conn::http2;
use hyper::ext::Protocol;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use pin_project_lite::pin_project;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::protocol::Role;
use url::Url;

use crate::fingerprint_profile::TlsFingerprint;
use crate::shared_cache::{
    ConnLife, ConnLifeGuard, ConnLifeLevel, SharedConnectionRegistry, classify_by_substrings,
};
use crate::url_utils::{format_authority, websocket_path};
use crate::{AbortOnDrop, DnsCache, SharedConnectionHealth, TransportStream, connect_tcp_socket};

use super::H2WsStream;

// ── Keepalive ─────────────────────────────────────────────────────────────────

// SETTINGS come from the dial's browser profile; flow-control windows are the
// carrier's defaults (`crate::h2_profile`), overridable per window via `[h2]`.
static H2_KEEPALIVE_INTERVAL: OnceLock<Duration> = OnceLock::new();
static H2_KEEPALIVE_TIMEOUT: OnceLock<Duration> = OnceLock::new();

/// Initialise H2 keepalive interval and timeout from config. Must be called before
/// the first outbound H2 connection is opened.
pub fn init_h2_keepalive(interval: Duration, timeout: Duration) {
    H2_KEEPALIVE_INTERVAL.get_or_init(|| interval);
    H2_KEEPALIVE_TIMEOUT.get_or_init(|| timeout);
}

pub(crate) fn h2_keepalive_interval() -> Duration {
    *H2_KEEPALIVE_INTERVAL.get_or_init(|| Duration::from_secs(10))
}

pub(crate) fn h2_keepalive_timeout() -> Duration {
    *H2_KEEPALIVE_TIMEOUT.get_or_init(|| Duration::from_secs(10))
}

// ── TLS config ────────────────────────────────────────────────────────────────

fn h2_client_tls_config() -> Arc<ClientConfig> {
    // Offer `[h2, http/1.1]` like a browser does — a lone `h2` ALPN is itself
    // a fingerprint (no real browser omits http/1.1 from the list). The
    // server's own preference order picks h2 first, so the negotiated
    // protocol is unchanged. Cache + per-dial fingerprint live in
    // `build_client_config` (keyed by `(fingerprint, ALPN)`).
    crate::tls::build_client_config(&[b"h2", b"http/1.1"])
}

async fn connect_tls_h2(
    addr: SocketAddr,
    host: &str,
    mark: crate::SocketMark,
) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, Option<crate::CarrierLossProbe>)> {
    let tcp = connect_tcp_socket(addr, mark).await?;
    // Captured before the TLS handshake consumes `tcp`: once wrapped in a
    // `TlsStream` the raw socket is unreachable from the outside, and after
    // this dial completes there is no other point that could recover it.
    let loss_probe = crate::CarrierLossProbe::from_tcp_stream(&tcp);
    let connector = TlsConnector::from(h2_client_tls_config());
    let server_name = if let Ok(ip) = host.parse::<IpAddr>() {
        ServerName::IpAddress(ip.into())
    } else {
        ServerName::try_from(host.to_string())
            .map_err(|_| anyhow!("invalid TLS server name: {host}"))?
    };
    let tls = connector
        .connect(server_name, tcp)
        .await
        .context("TLS handshake for h2 websocket failed")?;
    Ok((tls, loss_probe))
}

// ── H2Io ──────────────────────────────────────────────────────────────────────

pin_project! {
    #[project = H2IoProj]
    enum H2Io {
        Plain { #[pin] inner: TcpStream },
        Tls { #[pin] inner: tokio_rustls::client::TlsStream<TcpStream> },
    }
}

impl tokio::io::AsyncRead for H2Io {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.project() {
            H2IoProj::Plain { inner } => inner.poll_read(cx, buf),
            H2IoProj::Tls { inner } => inner.poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for H2Io {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.project() {
            H2IoProj::Plain { inner } => inner.poll_write(cx, buf),
            H2IoProj::Tls { inner } => inner.poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        // Forward vectored writes: without this the h2 crate falls back to separate
        // writes for the frame header and payload (and 1024-byte chunks), which
        // rustls turns into separate TLS records (26 B / 1041 B markers).
        match self.project() {
            H2IoProj::Plain { inner } => inner.poll_write_vectored(cx, bufs),
            H2IoProj::Tls { inner } => inner.poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            H2Io::Plain { inner } => inner.is_write_vectored(),
            H2Io::Tls { inner } => inner.is_write_vectored(),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.project() {
            H2IoProj::Plain { inner } => inner.poll_flush(cx),
            H2IoProj::Tls { inner } => inner.poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.project() {
            H2IoProj::Plain { inner } => inner.poll_shutdown(cx),
            H2IoProj::Tls { inner } => inner.poll_shutdown(cx),
        }
    }
}

type H2SendRequestHandle = http2::SendRequest<Empty<Bytes>>;

// Upper bound for opening a new H2 WebSocket stream on top of an already
// established HTTP/2 connection.  Hyper's own keep-alive (interval 20s +
// timeout 20s) would eventually detect a silently-broken shared connection
// and tear it down, but that leaves new SOCKS TCP sessions stalled for up to
// ~40s in the worst case.  Bounding each await keeps the worst-case recovery
// latency short enough that `report_runtime_failure` fires and the probe-based
// failover has a chance to react promptly.  The handshake itself is already
// complete at this point; 10 seconds is a generous budget for issuing a
// CONNECT request and reading its response on a healthy link.
use crate::dial_timeouts::open_stream_timeout;

// Upper bound for establishing a fresh HTTP/2 connection (TCP + TLS +
// h2 handshake).  Neither `TcpStream::connect`, `connect_tls_h2`, nor
// `hyper::client::conn::http2::Builder::handshake` enforce a deadline, so
// without this bound a server in a network black hole could stall the
// fallback path for the entire TCP SYN retransmit budget (Linux ~127s,
// macOS ~75s).  10 seconds is plenty for a healthy fresh connect and
// matches the bound used for HTTP/1 websocket handshakes.
use crate::dial_timeouts::fresh_connect_timeout;

// ── Connection key ────────────────────────────────────────────────────────────

// The cache key is intentionally based on the *hostname* and port rather than
// the resolved IP address.  Using the IP address would create a new cache entry
// on every DNS rotation (round-robin CDN, failover, etc.), leaving the old
// TCP socket alive in the map forever because `is_open()` stays `true` until
// the server eventually drops the idle connection.  A hostname-based key means
// there is at most one shared H2 connection per logical server: when the DNS
// answer changes, the old connection is kept until it fails naturally, at which
// point a fresh connection is made to the (now re-resolved) new address.
//
// The browser family (`tls`) is part of the key too: it fixes the TLS
// ClientHello and the HTTP/2 SETTINGS / windows of the connection, so a
// connection opened as one browser must not carry streams of a dial that
// pinned another (`random` strategy, per-uplink profile overrides). `None`
// (no profile) is normalised to Chromium, the hello and shape it sends.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct H2ConnectionKey {
    base: crate::shared_cache::ConnectionKey,
    use_tls: bool,
    tls: TlsFingerprint,
}

impl H2ConnectionKey {
    fn new(
        server_name: &str,
        server_port: u16,
        use_tls: bool,
        mark: crate::SocketMark,
        tls: TlsFingerprint,
    ) -> Self {
        Self {
            // TCP carrier: UDP GSO is irrelevant, so h2 dials that differ only
            // in it keep sharing one connection.
            base: crate::shared_cache::ConnectionKey::new(server_name, server_port, mark, false),
            use_tls,
            tls,
        }
    }
}

// ── Shared connection ─────────────────────────────────────────────────────────

struct SharedH2Connection {
    id: u64,
    // hyper's http2::SendRequest<B> is Send + Sync + Clone — concurrent stream
    // opens on the same shared connection do not need a Mutex.  Using a Mutex
    // serialises .ready().await calls: under load, one task blocking on
    // .ready() holds the lock, which causes all other tasks to queue behind it.
    // When the blocked task times out it counts as a runtime failure and sets a
    // cooldown on a healthy uplink.  Using Clone instead lets every task call
    // .ready() independently; hyper's H2 layer handles flow-control internally.
    send_request: H2SendRequestHandle,
    closed: Arc<AtomicBool>,
    /// Soft-retirement deadline for source-port rotation: once reached,
    /// `is_open()` turns `false` so new streams dial a fresh TCP/TLS/H2
    /// connection (new ephemeral TCP source port) while existing streams keep
    /// draining on this `Arc<SharedH2Connection>` undisturbed.
    retire_at: tokio::time::Instant,
    // conn_life diagnostics: counts every WS stream opened on this connection
    // (observed at close by the driver task) to correlate session_death bursts
    // with a single underlying connection's death.
    streams_opened: Arc<AtomicU64>,
    /// Loss counters for the TCP socket underneath, captured at dial time
    /// (before it is handed to the h2 handshake, which is the last point the
    /// raw socket is reachable). `None` on a non-Linux build or when the fd
    /// could not be duplicated — best-effort, never fails the dial.
    loss_probe: Option<crate::CarrierLossProbe>,
    /// Lifetime token weakly referenced by cloned TCP `CarrierLossProbe`s so
    /// probes evicted/abandoned after this shared H2 connection closes report
    /// `alive: false` on the next tick instead of holding a duplicated fd.
    loss_owner: Arc<()>,
    _driver_task: AbortOnDrop,
    // Declared last so it drops *after* `_driver_task`: the driver is aborted
    // first, then this guard writes the `conn_life` close line the aborted task
    // can no longer produce. Keeps every `connection opened` paired.
    _conn_life: ConnLifeGuard,
}

impl SharedH2Connection {
    fn is_open(&self) -> bool {
        self.is_open_at(tokio::time::Instant::now())
    }

    fn is_open_at(&self, now: tokio::time::Instant) -> bool {
        !self.closed.load(Ordering::Acquire) && now < self.retire_at
    }

    async fn open_websocket(
        self: &Arc<Self>,
        target_uri: &str,
        resume: &crate::dial_plan::DialResumeOptions,
        profile: Option<&'static crate::fingerprint_profile::Profile>,
    ) -> Result<TransportStream> {
        match self.open_websocket_inner(target_uri, resume, profile).await {
            Ok(ws) => Ok(ws),
            Err(error) => {
                // Any failure opening a new CONNECT stream on an already-cached
                // shared connection is a strong signal the connection is sick
                // (hyper's .ready() failed, server sent non-2xx, upgrade hung,
                // etc.).  Mark it closed now so concurrent callers racing to
                // open another stream skip this entry in `is_open()` instead
                // of repeating the same failure before the caller invalidates
                // the cache entry.
                self.closed.store(true, Ordering::Release);
                Err(error)
            },
        }
    }

    async fn open_websocket_inner(
        self: &Arc<Self>,
        target_uri: &str,
        resume: &crate::dial_plan::DialResumeOptions,
        profile: Option<&'static crate::fingerprint_profile::Profile>,
    ) -> Result<TransportStream> {
        if !self.is_open() {
            bail!("shared h2 connection is already closed");
        }

        let request = build_websocket_connect_request(target_uri, resume, profile)?;

        // Clone the SendRequest handle so each concurrent open_websocket call
        // proceeds independently.  hyper's http2::SendRequest is Send+Sync+Clone
        // and internally manages per-connection concurrency via flow control.
        // Previously we held a Mutex here, which caused all callers to queue
        // behind a single .ready().await — any timeout became a false runtime
        // failure on a healthy uplink.
        let response_future = timeout(open_stream_timeout(), async {
            let mut send_request = self.send_request.clone();
            send_request
                .ready()
                .await
                .context("shared h2 connection is not ready for a new websocket CONNECT")?;
            Ok::<_, anyhow::Error>(send_request.send_request(request))
        })
        .await
        .map_err(|_| {
            anyhow!(
                "HTTP/2 websocket CONNECT send timed out after {}s on shared connection",
                open_stream_timeout().as_secs()
            )
        })??;

        let mut response = timeout(open_stream_timeout(), response_future)
            .await
            .map_err(|_| {
                anyhow!(
                    "HTTP/2 websocket CONNECT response timed out after {}s on shared connection",
                    open_stream_timeout().as_secs()
                )
            })?
            .context("failed to send HTTP/2 websocket CONNECT request")?;
        if !response.status().is_success() {
            bail!("HTTP/2 websocket CONNECT failed with status {}", response.status());
        }
        // The request offers `permessage-deflate` like a browser; this client
        // does not implement it (see `crate::request_headers`).
        if response
            .headers()
            .contains_key(http::header::SEC_WEBSOCKET_EXTENSIONS)
        {
            bail!("server negotiated a websocket extension this client does not implement");
        }
        let negotiated = crate::resumption::parse_resume_response_echo(resume, response.headers());

        let upgraded = timeout(open_stream_timeout(), hyper::upgrade::on(&mut response))
            .await
            .map_err(|_| {
                anyhow!(
                    "HTTP/2 websocket upgrade timed out after {}s on shared connection",
                    open_stream_timeout().as_secs()
                )
            })?
            .context("failed to upgrade HTTP/2 websocket stream")?;
        let ws = WebSocketStream::from_raw_socket(
            TokioIo::new(upgraded),
            Role::Client,
            Some(crate::ws_client_config()),
        )
        .await;
        let shared_connection: Arc<dyn SharedConnectionHealth> = self.clone();
        self.streams_opened.fetch_add(1, Ordering::Relaxed);
        Ok(TransportStream::H2 {
            inner: H2WsStream::new_shared(ws, shared_connection),
            issued_session_id: negotiated.issued_session_id,
            downgraded_from: None,
            downgraded_by_udp_block: false,
            ack_prefix_advertised_by_server: negotiated.ack_prefix_advertised_by_server,
            symmetric_replay_advertised_by_server: negotiated.symmetric_replay_advertised_by_server,
        })
    }
}

/// Target URI of a `ws_h2` extended CONNECT. Like a browser, `:authority`
/// leaves out the scheme's default port (`host` for 443 over TLS, 80 in clear).
pub(crate) fn websocket_h2_target_uri(use_tls: bool, host: &str, port: u16, path: &str) -> String {
    let (scheme, default_port) = if use_tls { ("https", 443) } else { ("http", 80) };
    let port = (port != default_port).then_some(port);
    format!("{scheme}://{}{path}", format_authority(host, port))
}

/// The RFC 8441 extended CONNECT that opens a WebSocket stream: the
/// WebSocket request headers of `profile`'s browser on h2, in its order
/// (`sec-websocket-version` at the browser's position), then the
/// `X-Outline-Resume*` headers — the shape of a page's request with a few
/// custom headers. No `host`: `:authority` carries it on h2.
pub(crate) fn build_websocket_connect_request(
    target_uri: &str,
    resume: &crate::dial_plan::DialResumeOptions,
    profile: Option<&'static crate::fingerprint_profile::Profile>,
) -> Result<Request<Empty<Bytes>>> {
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .version(Version::HTTP_2)
        .uri(target_uri)
        .extension(Protocol::from_static("websocket"))
        .body(Empty::new())
        .context("invalid HTTP/2 websocket CONNECT target")?;
    let origin = crate::request_headers::web_origin_of_uri(request.uri())
        .context("HTTP/2 websocket CONNECT target has no authority")?;
    let headers = request.headers_mut();
    crate::request_headers::browser_headers(
        profile,
        crate::request_headers::RequestKind::WebSocket,
        crate::request_headers::HttpVersion::H2,
        &origin,
        &crate::request_headers::CarrierSlots::default(),
        headers,
    );
    crate::resumption::apply_resume_request_headers(resume, headers);
    Ok(request)
}

impl SharedConnectionHealth for SharedH2Connection {
    fn is_open(&self) -> bool {
        self.is_open()
    }

    fn conn_id(&self) -> u64 {
        self.id
    }

    fn mode(&self) -> &'static str {
        "h2"
    }

    fn loss_probe(&self) -> Option<crate::CarrierLossProbe> {
        // The shared connection outlives every stream on it, so every session
        // riding it gets its own clone here. `CarrierLossProbe::identity()`
        // is what keeps that from double-counting the wire: two clones of
        // this connection's probe report the same identity, so the registry
        // that aggregates probes per wire can recognise and de-duplicate them.
        self.loss_probe
            .as_ref()
            .and_then(|probe| probe.try_clone())
            .map(|probe| probe.with_owner(Arc::downgrade(&self.loss_owner)))
    }
}

impl crate::shared_cache::CachedEntry for SharedH2Connection {
    fn conn_id(&self) -> u64 {
        self.id
    }

    fn is_open(&self) -> bool {
        self.is_open()
    }
}

// ── Shared-connection cache ───────────────────────────────────────────────────

// Global registry holding the shared-connection map, the per-key reconnect
// locks, and the connection-id counter. Hot-path lookups take only a brief
// read-lock on the inner map, mirroring the flow-table pattern in `tun_tcp` /
// `tun_udp`. The registry abstraction lives in `shared_cache` and is shared
// with H3.
static H2_REGISTRY: OnceLock<SharedConnectionRegistry<H2ConnectionKey, SharedH2Connection>> =
    OnceLock::new();

fn h2_registry() -> &'static SharedConnectionRegistry<H2ConnectionKey, SharedH2Connection> {
    H2_REGISTRY.get_or_init(SharedConnectionRegistry::new)
}

// ── H2Dialer ──────────────────────────────────────────────────────────────────

struct H2Dialer {
    use_tls: bool,
    /// Resume negotiation the caller wants on this open. Captured at
    /// dialer construction so the trait `open_on` method can stay
    /// signature-stable while threading the request through to
    /// `SharedH2Connection::open_websocket`.
    resume: crate::dial_plan::DialResumeOptions,
    /// Browser identity to mix into the CONNECT request headers,
    /// or `None` when fingerprint diversification is disabled. Same
    /// rationale as `resume` above — captured at dialer construction
    /// so `open_on`'s trait signature is unaffected.
    profile: Option<&'static crate::fingerprint_profile::Profile>,
    /// Browser family the connection is established as: the dial-scoped
    /// family, read once at construction (inside the dial scope), so the
    /// cache key and the TLS / HTTP/2 shape `establish` builds agree.
    tls: TlsFingerprint,
}

impl H2Dialer {
    fn new(
        use_tls: bool,
        resume: crate::dial_plan::DialResumeOptions,
        profile: Option<&'static crate::fingerprint_profile::Profile>,
    ) -> Self {
        let tls = crate::fingerprint_profile::current_dial_fingerprint()
            .unwrap_or(TlsFingerprint::Chromium);
        Self { use_tls, resume, profile, tls }
    }
}

impl crate::shared_dial::WsDialer for H2Dialer {
    type Key = H2ConnectionKey;
    type Conn = SharedH2Connection;

    fn registry(&self) -> &'static SharedConnectionRegistry<H2ConnectionKey, SharedH2Connection> {
        h2_registry()
    }

    fn metric_label(&self) -> &'static str {
        "h2"
    }

    fn multi_address_failover_enabled(&self) -> bool {
        false
    }

    fn make_key(
        &self,
        server_name: &str,
        server_port: u16,
        network: crate::dial_plan::DialNetworkOptions,
    ) -> H2ConnectionKey {
        H2ConnectionKey::new(
            server_name,
            server_port,
            self.use_tls,
            network.socket_mark(),
            self.tls,
        )
    }

    async fn establish(
        &self,
        addr: SocketAddr,
        server_name: &str,
        network: crate::dial_plan::DialNetworkOptions,
        cache_key: Option<H2ConnectionKey>,
    ) -> Result<Arc<SharedH2Connection>> {
        Ok(Arc::new(
            connect_h2_connection(
                addr,
                server_name,
                self.use_tls,
                network.socket_mark(),
                cache_key,
            )
            .await?,
        ))
    }

    async fn open_on(
        &self,
        conn: &Arc<SharedH2Connection>,
        server_name: &str,
        server_port: u16,
        path: &str,
    ) -> Result<TransportStream> {
        // `websocket_path` always returns a leading `/`, so concatenate
        // directly — `format!("https://{}/{path}", …)` would produce
        // a `//{path}` :path pseudo-header that axum's router rejects
        // as 404 against a `/vless` route. The h1 fallback masked this
        // for years because tungstenite normalises the URL itself.
        let path = if path.is_empty() { "/" } else { path };
        let target_uri = websocket_h2_target_uri(self.use_tls, server_name, server_port, path);
        conn.open_websocket(&target_uri, &self.resume, self.profile).await
    }
}

// ── Connect ───────────────────────────────────────────────────────────────────

pub(crate) async fn connect_websocket_h2(
    cache: &DnsCache,
    url: &Url,
    network: crate::dial_plan::DialNetworkOptions,
    source: &'static str,
    resume: crate::dial_plan::DialResumeOptions,
) -> Result<TransportStream> {
    let host = url.host_str().ok_or_else(|| anyhow!("URL is missing host: {url}"))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| anyhow!("URL is missing port"))?;
    let use_tls = match url.scheme() {
        "ws" => false,
        "wss" => true,
        scheme => bail!("unsupported scheme for h2 websocket: {scheme}"),
    };
    let path = websocket_path(url);
    let profile = crate::fingerprint_profile::select(url);
    let dialer = H2Dialer::new(use_tls, resume, profile);

    // The dial-scoped TLS fingerprint is set once by `DialPlan::connect`
    // above this call, so the TLS handshake inside `establish` already
    // builds its config under the right browser family — no per-carrier
    // wrapper needed here.
    if crate::shared_cache::should_reuse_connection(source) {
        // DNS resolution is deferred to the slow path inside connect_ws_reused
        // so the cache key stays hostname-based and is not affected by DNS rotation.
        crate::shared_dial::connect_ws_reused(&dialer, cache, host, port, &path, network, source)
            .await
    } else {
        // Probes never share connections; fresh dial with no cache interaction.
        crate::shared_dial::connect_ws_probe(&dialer, cache, host, port, &path, network, source)
            .await
    }
}

async fn connect_h2_connection(
    server_addr: SocketAddr,
    server_name: &str,
    use_tls: bool,
    mark: crate::SocketMark,
    cache_key: Option<H2ConnectionKey>,
) -> Result<SharedH2Connection> {
    let (send_request, conn, loss_probe) = timeout(fresh_connect_timeout(), async {
        let (io, loss_probe) = if use_tls {
            let (tls, loss_probe) = connect_tls_h2(server_addr, server_name, mark).await?;
            (H2Io::Tls { inner: tls }, loss_probe)
        } else {
            let tcp = connect_tcp_socket(server_addr, mark).await?;
            let loss_probe = crate::CarrierLossProbe::from_tcp_stream(&tcp);
            (H2Io::Plain { inner: tcp }, loss_probe)
        };

        let mut builder = http2::Builder::new(TokioExecutor::new());
        // SETTINGS of the dial's browser family; windows are the carrier's
        // defaults with the `[h2]` windows on top. Runs inside the
        // dial-fingerprint scope, like the TLS config built just above.
        crate::h2_profile::apply_dial_h2_shape(&mut builder, crate::h2_profile::H2Carrier::Ws);
        let (send_request, conn) = builder
            .timer(TokioTimer::new())
            // Tighter than the previous 20s/20s so a silently-broken shared
            // connection (e.g. NAT/conntrack on the router path through
            // hev-socks5-tunnel loses the TCP mapping) is detected within ~20s
            // instead of ~40s, bounding how long new SOCKS sessions stall on
            // the dead cache entry before failover can pick a fresh uplink.
            // Drawn per connection: hyper keeps one interval for the life of
            // a connection, so this at least stops every connection of every
            // client from sharing the same PING period.
            .keep_alive_interval(Some(crate::jittered(h2_keepalive_interval())))
            .keep_alive_timeout(h2_keepalive_timeout())
            .handshake::<_, Empty<Bytes>>(TokioIo::new(io))
            .await
            .context("HTTP/2 handshake failed")?;
        Ok::<_, anyhow::Error>((send_request, conn, loss_probe))
    })
    .await
    .map_err(|_| {
        anyhow!(
            "HTTP/2 fresh connect timed out after {}s to {server_addr}",
            fresh_connect_timeout().as_secs()
        )
    })??;

    let id = h2_registry().next_id();
    let closed = Arc::new(AtomicBool::new(false));
    let closed_flag = Arc::clone(&closed);
    let streams_opened = Arc::new(AtomicU64::new(0));
    let mode = if use_tls { "h2s" } else { "h2c" };
    // A dial with no cache key is a probe: one-shot, never shared, and by far
    // the most frequent kind — it keeps its lifecycle pair at debug.
    let conn_life = ConnLife::open(
        id,
        server_addr.to_string(),
        mode,
        ConnLifeLevel::for_cached(cache_key.is_some()),
        Arc::clone(&streams_opened),
    );
    let conn_life_driver = Arc::clone(&conn_life);
    let driver_task = AbortOnDrop::new(tokio::spawn(async move {
        let result = conn.await;
        closed_flag.store(true, Ordering::Release);
        if let Some(cache_key) = cache_key {
            h2_registry().invalidate_if_current(&cache_key, id).await;
        }
        match result {
            Ok(()) => conn_life_driver.close(None, "normal", true),
            Err(error) => {
                let error_text = error.to_string();
                let class = classify_h2_close(&error_text);
                let expected = is_expected_h2_close(&error_text);
                conn_life_driver.close(Some(&error_text), class, expected)
            },
        };
    }));

    Ok(SharedH2Connection {
        id,
        send_request,
        closed,
        retire_at: tokio::time::Instant::now()
            + crate::shared_cache::sample_pooled_carrier_max_age(),
        streams_opened,
        loss_probe,
        loss_owner: Arc::new(()),
        _driver_task: driver_task,
        _conn_life: ConnLifeGuard::new(conn_life),
    })
}

fn classify_h2_close(error: &str) -> &'static str {
    // H2 errors come from several layers (hyper, h2 crate, rustls, tokio IO);
    // normalize to lowercase once so the table stays case-insensitive.
    let e = error.to_ascii_lowercase();
    classify_by_substrings(
        &e,
        &[
            (&["goaway"], "goaway"),
            (&["reset", "rst"], "rst"),
            (&["timed out", "timeout", "keepalive"], "timeout"),
            (&["tls", "certificate", "handshake"], "tls"),
            (
                &["broken pipe", "connection reset", "connection closed", "eof", "unexpected end"],
                "eof",
            ),
            (&["operation was canceled", "operation was cancelled"], "cancelled"),
            (&["io"], "io"),
        ],
        "other",
    )
}

// ── Cache helpers ─────────────────────────────────────────────────────────────

/// Remove all cache entries whose shared connection is no longer open.
/// Called periodically from the warm-standby maintenance loop so dead entries
/// do not linger indefinitely when no new request re-checks their key (e.g.
/// after DNS rotation changes the resolved address for a server name).
pub(crate) async fn gc_shared_h2_connections() {
    h2_registry().gc().await;
}

pub(crate) async fn clear_shared_h2_connections() {
    if let Some(reg) = H2_REGISTRY.get() {
        reg.clear().await;
    }
}

fn is_expected_h2_close(error: &str) -> bool {
    error.contains("connection closed")
        || error.contains("operation was canceled")
        || error.contains("operation was cancelled")
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[path = "tests/shared.rs"]
mod tests;
