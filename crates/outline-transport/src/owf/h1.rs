//! Client-side OWF HTTP/1.1 `packet-up` transport (`GET <base>/<stream_id>` +
//! `POST <base>/<stream_id>/<seq>`) with a per-server concurrent flow cap of
//! [`OWF_H1_MAX_CONCURRENT_FLOWS`] (6).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Version};
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use outline_wire::owf::{
    OwfAuthKey, OwfFrame, OwfResetCode, compute_accept_tag, try_encode_frame_into,
};
use outline_wire::xhttp::SESSION_ID_ALPHABET;
use rand::RngExt;
use rustls::pki_types::ServerName;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tracing::debug;
use url::Url;

use super::accept_tag::{AcceptTagCheck, read_and_verify_accept_marker};
use super::codec_io::{OwfOpenInit, OwfReaderResumeInit, OwfTcpReader, OwfTcpWriter};
use super::cookie_cache::fresh_cookie_header;
use super::error::{
    OwfTerminalState, classify_owf_dial_stage, fp_family_label, http_status_class,
    tag_endpoint_unreachable_if_l4, warn_config_rejected,
};
use super::tcp::{ConnectedOwfTcp, DialSource, OwfDialOptions, parse_owf_url};
use crate::dial_timeouts::fresh_connect_timeout;
use crate::dns::resolve_host_with_preference;
use crate::fingerprint_profile::Profile;
use crate::guards::AbortOnDrop;
use crate::request_headers::{
    CarrierSlots, HttpVersion, RequestKind, browser_headers, h1_browser_case,
};
use crate::xhttp::stream::BoxedIo;
use crate::{
    OwfConfigRejectKind, OwfConfigRejected, OwfH1FlowCapReached, TransportOperation,
    connect_tcp_socket,
};

/// Maximum concurrent OWF HTTP/1.1 `packet-up` flows per server `(host, port, fwmark)`.
/// Each H1 flow holds 2 TLS sockets, keeping total sockets per server <= 12.
pub const OWF_H1_MAX_CONCURRENT_FLOWS: usize = 6;

/// Maximum number of concurrent dials waiting for a per-server OWF HTTP/1.1 flow slot.
/// Dials beyond this bound fail immediately with [`OwfH1FlowCapReached`].
pub const H1_WAITERS_LIMIT: usize = 64;

/// Bounded wait for acquiring a per-server OWF HTTP/1.1 flow slot before failing
/// with [`OwfH1FlowCapReached`]. Chosen to fit inside the default 10s TUN connect
/// budget while leaving room for DNS/TLS/handshake.
pub const OWF_H1_FLOW_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

const H1_POST_TIMEOUT: Duration = Duration::from_secs(30);
const H1_RESET_TIMEOUT: Duration = Duration::from_secs(2);
const H1_STREAM_ID_LEN: usize = 16;
const H1_MAX_POST_RESPONSE_BYTES: usize = 16 * 1024;

type H1Body = BoxBody<Bytes, std::convert::Infallible>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct OwfH1ServerKey {
    host: Arc<str>,
    port: u16,
    mark: Option<u32>,
    dscp: Option<u8>,
}

/// Per-server OWF H1 slots: `permits` caps live flows, `waiters` bounds the
/// number of dials queued for a slot. Both are kept as `Weak` in the map so a
/// permit/waiter holder keeps the entry alive without a global strong ref.
static H1_FLOW_SEMAPHORES: OnceLock<
    StdMutex<HashMap<OwfH1ServerKey, (Weak<Semaphore>, Weak<Semaphore>)>>,
> = OnceLock::new();

fn server_key(host: &str, port: u16, mark: crate::SocketMark) -> OwfH1ServerKey {
    OwfH1ServerKey {
        host: Arc::from(host.to_ascii_lowercase().as_str()),
        port,
        mark: mark.fwmark,
        dscp: mark.dscp,
    }
}

pub(crate) fn gc_semaphores() {
    let Some(map) = H1_FLOW_SEMAPHORES.get() else {
        return;
    };
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|_, (permits, waiters)| permits.strong_count() > 0 || waiters.strong_count() > 0);
}

fn slots_for_server(
    host: &str,
    port: u16,
    mark: crate::SocketMark,
) -> (Arc<Semaphore>, Arc<Semaphore>) {
    let map = H1_FLOW_SEMAPHORES.get_or_init(|| StdMutex::new(HashMap::new()));
    let key = server_key(host, port, mark);
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard.retain(|_, (permits, waiters)| permits.strong_count() > 0 || waiters.strong_count() > 0);
    let (existing_permits, existing_waiters) = guard
        .get(&key)
        .map_or((None, None), |(permits, waiters)| (permits.upgrade(), waiters.upgrade()));
    let permits =
        existing_permits.unwrap_or_else(|| Arc::new(Semaphore::new(OWF_H1_MAX_CONCURRENT_FLOWS)));
    let waiters = existing_waiters.unwrap_or_else(|| Arc::new(Semaphore::new(H1_WAITERS_LIMIT)));
    guard.insert(key, (Arc::downgrade(&permits), Arc::downgrade(&waiters)));
    (permits, waiters)
}

#[cfg(test)]
pub(super) fn semaphore_for_server(
    host: &str,
    port: u16,
    mark: crate::SocketMark,
) -> Arc<Semaphore> {
    slots_for_server(host, port, mark).0
}

/// Number of free OWF H1 flow slots for the server named by `url` under `mark`.
/// Returns 0 when the server has never been dialed in this process; callers
/// treat 0 as "no known free slot", which deliberately loses the fresh-server
/// case (ordering then falls back to weight).
pub fn available_slots_for(url: &Url, mark: crate::SocketMark) -> usize {
    let Ok(parsed) = parse_owf_url(url) else {
        return 0;
    };
    let Some(map) = H1_FLOW_SEMAPHORES.get() else {
        return 0;
    };
    let key = server_key(&parsed.host, parsed.port, mark);
    let guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .get(&key)
        .and_then(|(permits, _)| permits.upgrade())
        .map_or(0, |permits| permits.available_permits())
}

/// Returns `true` only when the server has an active H1 flow semaphore entry
/// with zero free permits. Unlike [`available_slots_for`], an unused or idle
/// server (no live semaphore entry) is reported as **not** saturated.
pub fn is_server_saturated(url: &Url, mark: crate::SocketMark) -> bool {
    let Ok(parsed) = parse_owf_url(url) else {
        return false;
    };
    let Some(map) = H1_FLOW_SEMAPHORES.get() else {
        return false;
    };
    let key = server_key(&parsed.host, parsed.port, mark);
    let guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .get(&key)
        .and_then(|(permits, _)| permits.upgrade())
        .is_some_and(|permits| permits.available_permits() == 0)
}

async fn acquire_h1_flow_permit(
    host: &str,
    port: u16,
    mark: crate::SocketMark,
    wait_timeout: Duration,
    source: DialSource,
    uplink: &str,
) -> Result<OwnedSemaphorePermit> {
    let (permits, waiters) = slots_for_server(host, port, mark);
    let started = std::time::Instant::now();
    if let Ok(permit) = permits.clone().try_acquire_owned() {
        outline_metrics::record_owf_h1_flow_wait(started.elapsed());
        return Ok(permit);
    }
    if wait_timeout.is_zero() {
        outline_metrics::record_owf_h1_flow_cap_rejected(uplink, source.as_metric_source());
        return Err(anyhow!(
            "OWF H1 concurrent flow cap ({OWF_H1_MAX_CONCURRENT_FLOWS}) reached for {host}:{port}"
        )
        .context(OwfH1FlowCapReached));
    }
    let Ok(waiter_permit) = waiters.clone().try_acquire_owned() else {
        outline_metrics::record_owf_h1_flow_cap_rejected(uplink, source.as_metric_source());
        return Err(anyhow!(
            "OWF H1 concurrent flow cap ({OWF_H1_MAX_CONCURRENT_FLOWS}) reached for {host}:{port}: waiter limit ({H1_WAITERS_LIMIT}) exhausted"
        )
        .context(OwfH1FlowCapReached));
    };
    // Re-check after taking the waiter slot: a permit may have freed while we
    // queued for the waiter permit.
    if let Ok(permit) = permits.clone().try_acquire_owned() {
        outline_metrics::record_owf_h1_flow_wait(started.elapsed());
        drop(waiter_permit);
        return Ok(permit);
    }
    match timeout(wait_timeout, permits.clone().acquire_owned()).await {
        Ok(Ok(permit)) => {
            outline_metrics::record_owf_h1_flow_wait(started.elapsed());
            drop(waiter_permit);
            Ok(permit)
        },
        Ok(Err(_)) => {
            outline_metrics::record_owf_h1_flow_cap_rejected(uplink, source.as_metric_source());
            Err(anyhow!("OWF H1 flow semaphore closed").context(OwfH1FlowCapReached))
        },
        Err(_) => {
            outline_metrics::record_owf_h1_flow_cap_rejected(uplink, source.as_metric_source());
            Err(anyhow!(
                "OWF H1 concurrent flow cap ({OWF_H1_MAX_CONCURRENT_FLOWS}) reached for {host}:{port}"
            )
            .context(OwfH1FlowCapReached))
        },
    }
}

pub(super) struct OwfH1UplinkSender {
    send: http1::SendRequest<H1Body>,
    uri_prefix: String,
    base_headers: HeaderMap,
    next_seq: u64,
    profile: Option<&'static Profile>,
    auth_key: OwfAuthKey,
    authority: String,
    base_path: String,
    cookie_name: String,
    closed: bool,
    uplink: Arc<str>,
    source: &'static str,
}

impl OwfH1UplinkSender {
    async fn send_post(&mut self, payload: Bytes, close_after: bool) -> Result<()> {
        if self.closed {
            anyhow::bail!("OWF H1 uplink already closed");
        }

        self.send
            .ready()
            .await
            .context("OWF H1 uplink connection not ready")?;

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        if close_after {
            self.closed = true;
        }

        let (cookie_header, _) = fresh_cookie_header(
            &self.auth_key,
            &self.authority,
            &self.base_path,
            &self.cookie_name,
        )?;
        let content_len = payload.len();
        let mut headers = self.base_headers.clone();
        if let Some(val) = headers.get_mut(http::header::CONTENT_LENGTH) {
            *val = HeaderValue::from(content_len);
        }
        if let Some(val) = headers.get_mut(http::header::COOKIE) {
            *val = cookie_header;
        }

        let body: H1Body = Full::new(payload).boxed();
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(format!("{}{}", self.uri_prefix, seq))
            .version(Version::HTTP_11)
            .body(body)
            .context("failed to build OWF H1 POST request")?;
        *req.headers_mut() = headers;
        crate::hyper_vendored::set_h1_header_case(&mut req, self.profile);

        match timeout(H1_POST_TIMEOUT, async {
            let resp = self.send.send_request(req).await.map_err(|e| {
                outline_metrics::record_owf_h1_post_error("io", &self.uplink, self.source);
                anyhow!(e).context("OWF H1 POST send_request failed")
            })?;
            let status = resp.status();
            if !status.is_success() {
                outline_metrics::record_owf_h1_post_error("http_status", &self.uplink, self.source);
                anyhow::bail!("OWF H1 POST seq={seq} returned {status}");
            }
            http_body_util::Limited::new(resp.into_body(), H1_MAX_POST_RESPONSE_BYTES)
                .collect()
                .await
                .map_err(|e| {
                    outline_metrics::record_owf_h1_post_error("body", &self.uplink, self.source);
                    anyhow!("OWF H1 POST seq={seq} response body failed: {e}")
                })?;
            Ok::<_, anyhow::Error>(())
        })
        .await
        {
            Ok(res) => res?,
            Err(_) => {
                outline_metrics::record_owf_h1_post_error("timeout", &self.uplink, self.source);
                anyhow::bail!(
                    "OWF H1 POST seq={seq} timed out after {}s",
                    H1_POST_TIMEOUT.as_secs()
                );
            },
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn new_for_test(send: http1::SendRequest<H1Body>, auth_key: OwfAuthKey) -> Self {
        let mut base_headers = HeaderMap::new();
        base_headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        base_headers.insert(http::header::COOKIE, HeaderValue::from_static("sid=0"));
        Self {
            send,
            uri_prefix: "/owf/stream/".to_owned(),
            base_headers,
            next_seq: 0,
            profile: None,
            auth_key,
            authority: "127.0.0.1:443".to_owned(),
            base_path: "/owf".to_owned(),
            cookie_name: "sid".to_owned(),
            closed: false,
            uplink: Arc::from("unknown"),
            source: DialSource::Traffic.as_metric_source(),
        }
    }

    #[cfg(test)]
    pub(super) async fn send_post_for_test(&mut self, payload: Bytes) -> Result<()> {
        self.send_post(payload, false).await
    }

    #[cfg(test)]
    pub(super) async fn send_raw_get_for_test(
        &mut self,
    ) -> Result<
        impl std::future::Future<Output = hyper::Result<http::Response<hyper::body::Incoming>>>
        + Send
        + 'static,
    > {
        self.send.ready().await?;
        let req = Request::builder()
            .method(Method::GET)
            .uri("/owf/stall")
            .version(Version::HTTP_11)
            .body(Empty::<Bytes>::new().boxed())?;
        Ok(self.send.send_request(req))
    }
}

pub(super) struct OwfH1FlowLifetime {
    permit: StdMutex<Option<OwnedSemaphorePermit>>,
    down_conn: StdMutex<Option<AbortOnDrop>>,
    up_conn: StdMutex<Option<AbortOnDrop>>,
    aborted: AtomicBool,
    uplink: Mutex<OwfH1UplinkSender>,
}

impl OwfH1FlowLifetime {
    pub(super) async fn send_post(&self, payload: Bytes, close_after: bool) -> Result<()> {
        if self.aborted.load(Ordering::Acquire) {
            anyhow::bail!("OWF H1 flow retired for migration");
        }
        let res = self.uplink.lock().await.send_post(payload, close_after).await;
        if close_after {
            self.up_conn.lock().unwrap_or_else(|e| e.into_inner()).take();
        }
        res
    }

    pub(super) async fn send_reset_and_close(&self, code: OwfResetCode) {
        if self.aborted.load(Ordering::Acquire) {
            return;
        }
        let mut out = BytesMut::with_capacity(4);
        let _ = try_encode_frame_into(&OwfFrame::Reset(code), &mut out);
        if let Ok(mut guard) = timeout(H1_RESET_TIMEOUT, self.uplink.lock()).await
            && !guard.closed
        {
            let _ = timeout(H1_RESET_TIMEOUT, guard.send_post(out.freeze(), true)).await;
        }
    }

    /// Aborts both H1 GET and POST connections without sending a `POST` with
    /// `OwfFrame::Fin`, allowing the server to park the session for migration.
    pub(super) fn abort_for_migration(&self) {
        self.aborted.store(true, Ordering::Release);
        self.down_conn.lock().unwrap_or_else(|e| e.into_inner()).take();
        self.up_conn.lock().unwrap_or_else(|e| e.into_inner()).take();
        self.permit.lock().unwrap_or_else(|e| e.into_inner()).take();
    }

    #[cfg(test)]
    pub(super) fn new_flow_for_test(
        permit: OwnedSemaphorePermit,
        send: http1::SendRequest<H1Body>,
        auth_key: OwfAuthKey,
    ) -> Self {
        Self {
            permit: StdMutex::new(Some(permit)),
            down_conn: StdMutex::new(None),
            up_conn: StdMutex::new(None),
            aborted: AtomicBool::new(false),
            uplink: Mutex::new(OwfH1UplinkSender::new_for_test(send, auth_key)),
        }
    }
}

pub(super) async fn connect_owf_h1_with_kind(
    options: &OwfDialOptions<'_>,
    cookie_name: &str,
    is_udp: bool,
) -> Result<ConnectedOwfTcp> {
    let fp_label = fp_family_label(crate::fingerprint_profile::select(options.url));
    let res = connect_owf_h1_inner(options, cookie_name, is_udp).await;
    match &res {
        Ok(_) => super::record_dial(options.source, "h1", fp_label, "ok"),
        Err(err) => {
            super::record_dial(options.source, "h1", fp_label, classify_owf_dial_stage(err))
        },
    }
    res
}

async fn connect_owf_h1_inner(
    options: &OwfDialOptions<'_>,
    cookie_name: &str,
    is_udp: bool,
) -> Result<ConnectedOwfTcp> {
    let parsed = parse_owf_url(options.url)?;
    let dial_uplink = super::current_uplink_label();
    let dial_source = options.source.as_metric_source();
    let wait_timeout = match options.source {
        super::DialSource::Traffic => OWF_H1_FLOW_ACQUIRE_TIMEOUT,
        super::DialSource::Probe => Duration::ZERO,
    };
    let permit = acquire_h1_flow_permit(
        &parsed.host,
        parsed.port,
        options.network.socket_mark(),
        wait_timeout,
        options.source,
        &dial_uplink,
    )
    .await?;

    let profile = crate::fingerprint_profile::select(options.url);
    let browser_case = h1_browser_case(profile);
    let _ = options.cookie_cache;

    let addrs = timeout(
        fresh_connect_timeout(),
        resolve_host_with_preference(
            options.cache,
            &parsed.host,
            parsed.port,
            "failed to resolve OWF h1 host",
            options.network.ipv6_first,
            options.network.ipv4_only,
        ),
    )
    .await
    .with_context(|| format!("OWF h1 DNS resolve for {} timed out", options.url))??;
    if addrs.is_empty() {
        return Err(anyhow::Error::new(TransportOperation::DnsResolveNoAddresses {
            host: parsed.host.clone(),
        }));
    }
    let addr_count = addrs.len();

    let dial_fut = async {
        let mark = options.network.socket_mark();
        let mut last_err = None;
        let mut handshakes = None;
        for &server_addr in addrs.iter() {
            let per_addr_res = timeout(fresh_connect_timeout(), async {
                tokio::try_join!(
                    h1_handshake(server_addr, &parsed.host, parsed.use_tls, mark, browser_case),
                    h1_handshake(server_addr, &parsed.host, parsed.use_tls, mark, browser_case),
                )
            })
            .await;
            match per_addr_res {
                Ok(Ok(pair)) => {
                    handshakes = Some(pair);
                    break;
                },
                Ok(Err(err)) => {
                    last_err = Some(err);
                },
                Err(_) => {
                    last_err = Some(
                        anyhow!("OWF h1 handshake to {server_addr} timed out")
                            .context(crate::L4ConnectError),
                    );
                },
            }
        }
        let ((mut down_send, down_conn), (up_send, up_conn)) = match handshakes {
            Some(pair) => pair,
            None => {
                let err = last_err.expect("addrs non-empty");
                return Err(tag_endpoint_unreachable_if_l4(err));
            },
        };

        let stream_id = generate_owf_stream_id();
        let (cookie_header, cookie_nonce) = fresh_cookie_header(
            options.auth_key,
            &parsed.authority,
            &parsed.base_path,
            cookie_name,
        )?;
        let expected_tag = compute_accept_tag(options.auth_key, &cookie_nonce);

        let host_hdr = HeaderValue::try_from(parsed.authority.as_str())
            .context("invalid OWF H1 authority for Host header")?;
        let get_slots = CarrierSlots {
            host: Some(host_hdr.clone()),
            cookie: Some(cookie_header.clone()),
            ..Default::default()
        };
        let mut get_headers = HeaderMap::new();
        browser_headers(
            profile,
            RequestKind::FetchGet,
            HttpVersion::H1,
            &parsed.web_origin,
            &get_slots,
            &mut get_headers,
        );
        let get_body: H1Body = Empty::new().boxed();
        let mut get_req = Request::builder()
            .method(Method::GET)
            .uri(format!("{}/{}", parsed.base_path, stream_id))
            .version(Version::HTTP_11)
            .body(get_body)
            .context("failed to build OWF H1 GET request")?;
        *get_req.headers_mut() = get_headers;
        crate::hyper_vendored::set_h1_header_case(&mut get_req, profile);

        down_send.ready().await.context("OWF H1 GET connection not ready")?;
        let resp = down_send
            .send_request(get_req)
            .await
            .context("OWF H1 GET send_request failed")?;
        let status = resp.status();
        if status != StatusCode::OK {
            outline_metrics::record_owf_config_rejected(
                "h1",
                "http_status",
                http_status_class(status),
                &dial_uplink,
                dial_source,
            );
            warn_config_rejected(
                options.url,
                status,
                resp.headers(),
                "OWF h1 server returned non-200 status",
            );
            return Err(anyhow!("OWF h1 server returned {status}")
                .context(OwfConfigRejectKind::HttpStatus(status.as_u16()))
                .context(OwfConfigRejected));
        }

        let resp_headers = resp.headers().clone();
        let mut body = resp.into_body();
        let mut read_buf = BytesMut::new();
        read_and_verify_accept_marker(
            &AcceptTagCheck {
                url: options.url,
                status,
                resp_headers: &resp_headers,
                carrier: "h1",
                expected_tag: &expected_tag,
                dial_uplink: &dial_uplink,
                dial_source,
            },
            &mut read_buf,
            &mut body,
        )
        .await?;

        let post_slots = CarrierSlots {
            host: Some(host_hdr),
            content_length: Some(HeaderValue::from(0_usize)),
            cookie: Some(cookie_header),
        };
        let mut base_post_headers = HeaderMap::new();
        browser_headers(
            profile,
            RequestKind::FetchPost,
            HttpVersion::H1,
            &parsed.web_origin,
            &post_slots,
            &mut base_post_headers,
        );

        let h1_guard = Arc::new(OwfH1FlowLifetime {
            permit: StdMutex::new(Some(permit)),
            down_conn: StdMutex::new(Some(down_conn)),
            up_conn: StdMutex::new(Some(up_conn)),
            aborted: AtomicBool::new(false),
            uplink: Mutex::new(OwfH1UplinkSender {
                send: up_send,
                uri_prefix: format!("{}/{}/", parsed.base_path, stream_id),
                base_headers: base_post_headers,
                next_seq: 0,
                profile,
                auth_key: options.auth_key.clone(),
                authority: parsed.authority,
                base_path: parsed.base_path,
                cookie_name: cookie_name.to_owned(),
                closed: false,
                uplink: Arc::clone(&dial_uplink),
                source: dial_source,
            }),
        });

        let issued_session = Arc::new(OnceLock::new());
        let terminal = Arc::new(OwfTerminalState::default());
        let writer = OwfTcpWriter::new_h1(
            Arc::clone(&h1_guard),
            OwfOpenInit {
                target: options.target.clone(),
                resume_capable: options.resume_capable,
                home_affinity: options.home_affinity,
                device_id: options.device_id,
                resume: options.resume,
                is_udp,
                dgram_capable: false,
            },
            Arc::clone(&issued_session),
            Arc::clone(&terminal),
        );
        let reader = OwfTcpReader::new_h1(
            body,
            h1_guard,
            read_buf,
            is_udp,
            OwfReaderResumeInit {
                issued_session,
                on_session_id: options.on_session_id.clone(),
                expect_resume_hit: options.resume.is_some(),
                terminal,
            },
        );
        Ok(ConnectedOwfTcp {
            writer,
            reader,
            downgraded_from: None,
            downgraded_by_udp_block: false,
            loss_probe: None,
            #[cfg(feature = "h3")]
            h3_datagram: None,
        })
    };

    let mut connect_guard =
        crate::TransportConnectGuard::new(options.source.as_metric_source(), "http1");
    let connected =
        timeout(super::dual_stack_outer_budget(fresh_connect_timeout(), addr_count), dial_fut)
            .await
            .unwrap_or_else(|_| Err(anyhow!("OWF h1 dial to {} timed out", options.url)))?;
    connect_guard.finish("success");
    Ok(connected)
}

fn generate_owf_stream_id() -> String {
    let mut raw = [0u8; H1_STREAM_ID_LEN];
    rand::rng().fill(&mut raw);
    raw.iter()
        .map(|b| char::from(SESSION_ID_ALPHABET[(*b as usize) % SESSION_ID_ALPHABET.len()]))
        .collect()
}

pub(super) async fn h1_handshake(
    addr: SocketAddr,
    host: &str,
    use_tls: bool,
    mark: crate::SocketMark,
    browser_case: bool,
) -> Result<(http1::SendRequest<H1Body>, AbortOnDrop)> {
    let tcp = connect_tcp_socket(addr, mark).await?;
    let io = if use_tls {
        let tls_cfg = crate::tls::build_client_config(&[b"http/1.1"]);
        let connector = TlsConnector::from(tls_cfg);
        let server_name = if let Ok(ip) = host.parse::<IpAddr>() {
            ServerName::IpAddress(ip.into())
        } else {
            ServerName::try_from(host.to_string())
                .map_err(|_| anyhow!("invalid TLS server name for OWF h1: {host}"))?
        };
        let tls = connector
            .connect(server_name, tcp)
            .await
            .context("TLS handshake for OWF h1 failed")?;
        BoxedIo::Tls(Box::new(tls))
    } else {
        BoxedIo::Plain(tcp)
    };
    let (send_request, conn) = http1::Builder::new()
        .preserve_header_case(browser_case)
        .handshake(TokioIo::new(io))
        .await
        .context("OWF h1 handshake failed")?;
    let conn_task = AbortOnDrop::new(tokio::spawn(async move {
        if let Err(error) = conn.await {
            debug!(?error, "OWF h1 connection ended");
        }
    }));
    Ok((send_request, conn_task))
}

#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub fn h1_permit_semaphore_for_server_for_test(
    host: &str,
    port: u16,
    mark: crate::SocketMark,
) -> Arc<Semaphore> {
    slots_for_server(host, port, mark).0
}

/// Test helper: number of dials currently waiting for an H1 slot on `url`
/// under `mark`, or `None` when no waiter semaphore exists yet.
#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub fn h1_waiters_in_use_for_test(url: &Url, mark: crate::SocketMark) -> Option<usize> {
    let parsed = parse_owf_url(url).ok()?;
    let map = H1_FLOW_SEMAPHORES.get()?;
    let key = server_key(&parsed.host, parsed.port, mark);
    let guard = map.lock().unwrap_or_else(|e| e.into_inner());
    let waiters = guard.get(&key)?.1.upgrade()?;
    Some(H1_WAITERS_LIMIT - waiters.available_permits())
}
