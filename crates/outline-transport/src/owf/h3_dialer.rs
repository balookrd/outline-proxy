//! HTTP/3 pooled dialer for OWF streams (with fallback to H2/H1).

#[cfg(feature = "h3")]
use std::net::SocketAddr;
#[cfg(feature = "h3")]
use std::sync::Arc;
#[cfg(feature = "h3")]
use std::sync::OnceLock;

#[cfg(feature = "h3")]
use anyhow::Context;
use anyhow::Result;
#[cfg(feature = "h3")]
use anyhow::anyhow;
#[cfg(feature = "h3")]
use bytes::Buf;
#[cfg(feature = "h3")]
use bytes::BytesMut;
#[cfg(feature = "h3")]
use http::{Method, Request, StatusCode, Version};
#[cfg(feature = "h3")]
use outline_wire::owf::compute_accept_tag;
#[cfg(feature = "h3")]
use socks5_proto::TargetAddr;
#[cfg(feature = "h3")]
use tokio::time::timeout;
#[cfg(not(feature = "h3"))]
use tracing::debug;
#[cfg(feature = "h3")]
use tracing::warn;

#[cfg(feature = "h3")]
use super::accept_tag::{AcceptTagCheck, AcceptTagSource, read_and_verify_accept_marker};
#[cfg(feature = "h3")]
use super::codec_io::{
    H3StreamLifetime, OwfOpenInit, OwfReaderResumeInit, OwfTcpReader, OwfTcpWriter,
};
#[cfg(feature = "h3")]
use super::cookie_cache::global_cookie_cache;
#[cfg(feature = "h3")]
use super::error::{
    OwfTerminalState, classify_owf_dial_stage, classify_owf_fallback_reason, fp_family_label,
    http_status_class, is_h3_goaway_or_closing, tag_endpoint_unreachable_if_l4,
    warn_config_rejected,
};
use super::h2_dialer::connect_owf_h2_or_fallback;
#[cfg(feature = "h3")]
use super::tcp::DialSource;
#[cfg(feature = "h3")]
use super::tcp::OwfH3ClientDatagram;
use super::tcp::{ConnectedOwfTcp, OwfDialOptions};
#[cfg(feature = "h3")]
use super::tcp::{build_owf_post_headers, parse_owf_url};
use crate::config::TransportMode;
#[cfg(feature = "h3")]
use crate::dial_timeouts::fresh_connect_timeout;
#[cfg(feature = "h3")]
use crate::dns::resolve_host_with_preference;
#[cfg(feature = "h3")]
use crate::resumption::SessionId;
#[cfg(feature = "h3")]
use crate::xhttp_mode_cache::{self, ModeNamespace};
#[cfg(feature = "h3")]
use crate::{
    OwfConfigRejectKind, OwfConfigRejected, TransportOperation, find_typed,
    request_headers::HttpVersion,
};

#[cfg(feature = "h3")]
struct H3AcceptStream<'a, S>(&'a mut h3::client::RequestStream<S, bytes::Bytes>);

#[cfg(feature = "h3")]
impl<S> AcceptTagSource for H3AcceptStream<'_, S>
where
    S: h3::quic::RecvStream,
{
    async fn next_chunk(&mut self, buf: &mut BytesMut) -> Result<bool> {
        loop {
            match self.0.recv_data().await {
                Ok(Some(mut chunk)) => {
                    let remaining = chunk.remaining();
                    if remaining > 0 {
                        buf.extend_from_slice(&chunk.copy_to_bytes(remaining));
                        return Ok(true);
                    }
                },
                Ok(None) => return Ok(false),
                Err(e) => {
                    return Err(anyhow!(e)).context("OWF h3 recv_data during accept_tag");
                },
            }
        }
    }
}

#[cfg(feature = "h3")]
pub(in crate::owf) async fn connect_owf_h3_or_fallback(
    options: OwfDialOptions<'_>,
    cookie_name: &str,
    is_udp: bool,
) -> Result<(ConnectedOwfTcp, TransportMode)> {
    let mut connect_guard =
        crate::TransportConnectGuard::new(options.source.as_metric_source(), "h3");
    let fp_label = fp_family_label(crate::fingerprint_profile::select(options.url));
    let h3_budget = crate::dial_timeouts::h3_attempt_budget();
    let h3_res =
        match timeout(h3_budget, Box::pin(connect_owf_h3(&options, cookie_name, is_udp))).await {
            Ok(res) => res,
            Err(_) => Err(anyhow!("OWF h3 dial to {} timed out after {h3_budget:?}", options.url)
                .context(crate::L4ConnectError)),
        };
    match h3_res {
        Ok(connected) => {
            connect_guard.finish("success");
            super::record_dial(options.source, "h3", fp_label, "ok");
            if options.source == DialSource::Traffic {
                xhttp_mode_cache::record_success_for_mark(
                    ModeNamespace::Owf,
                    options.url,
                    options.network.socket_mark(),
                    TransportMode::XhttpH3,
                )
                .await;
            }
            Ok((connected, TransportMode::XhttpH3))
        },
        Err(err) => {
            drop(connect_guard);
            super::record_dial(options.source, "h3", fp_label, classify_owf_dial_stage(&err));
            if find_typed::<OwfConfigRejected>(&err).is_some() {
                return Err(err);
            }
            let udp_l4_blocked = find_typed::<crate::L4ConnectError>(&err).is_some();
            super::record_fallback(options.source, "h3", "h2", classify_owf_fallback_reason(&err));
            warn!(
                url = %options.url,
                error = %format!("{err:#}"),
                fallback = "xhttp_h2",
                udp_l4_blocked,
                "OWF h3 dial failed, falling back to h2"
            );
            if options.source == DialSource::Traffic {
                xhttp_mode_cache::record_failure_for_mark(
                    ModeNamespace::Owf,
                    options.url,
                    options.network.socket_mark(),
                    TransportMode::XhttpH3,
                )
                .await;
            }
            let url = options.url;
            let mark = options.network.socket_mark();
            let source = options.source;
            let (mut connected, actual_mode) =
                Box::pin(connect_owf_h2_or_fallback(options, cookie_name, true, is_udp)).await?;
            if udp_l4_blocked {
                if source == DialSource::Traffic {
                    xhttp_mode_cache::record_h3_udp_blocked_for_mark(ModeNamespace::Owf, url, mark)
                        .await;
                }
                connected.downgraded_by_udp_block = true;
            }
            Ok((connected, actual_mode))
        },
    }
}

#[cfg(not(feature = "h3"))]
pub(in crate::owf) async fn connect_owf_h3_or_fallback(
    options: OwfDialOptions<'_>,
    cookie_name: &str,
    is_udp: bool,
) -> Result<(ConnectedOwfTcp, TransportMode)> {
    debug!(url = %options.url, "h3 feature disabled, using OWF h2");
    connect_owf_h2_or_fallback(options, cookie_name, false, is_udp).await
}

#[cfg(feature = "h3")]
pub(in crate::owf) async fn connect_owf_h3(
    options: &OwfDialOptions<'_>,
    cookie_name: &str,
    is_udp: bool,
) -> Result<ConnectedOwfTcp> {
    let parsed = parse_owf_url(options.url)?;
    let dial_uplink = super::current_uplink_label();
    let dial_source = options.source.as_metric_source();
    if !parsed.use_tls {
        outline_metrics::record_owf_config_rejected(
            "h3",
            "config",
            "none",
            &dial_uplink,
            dial_source,
        );
        return Err(anyhow!(OwfConfigRejected)
            .context(OwfConfigRejectKind::InvalidConfig)
            .context("owf/h3 requires an https URL"));
    }
    let profile = crate::fingerprint_profile::select(options.url);
    let cookie_cache = match options.cookie_cache {
        Some(c) => c,
        None => global_cookie_cache(),
    };

    let open_on = |carrier: super::h3_pool::PooledCarrier,
                   target: TargetAddr,
                   resume_capable: bool,
                   home_affinity: Option<SessionId>| {
        let parsed_uri = parsed.full_uri.clone();
        let web_origin = parsed.web_origin.clone();
        let url = options.url.clone();
        let resume = options.resume;
        let device_id = options.device_id;
        let on_session_id = options.on_session_id.clone();
        let authority = parsed.authority.clone();
        let base_path = parsed.base_path.clone();
        let auth_key = options.auth_key.clone();
        let cookie_name = cookie_name.to_owned();
        let cookie_cache = cookie_cache.clone();
        let dial_uplink = std::sync::Arc::clone(&dial_uplink);
        async move {
            let (cookie_header, cookie_nonce) = cookie_cache.get_or_insert_for_carrier_kind(
                &auth_key,
                &authority,
                &base_path,
                &cookie_name,
                super::cookie_cache::OwfCookieCarrierKind::H3,
                carrier.id(),
            )?;
            let expected_tag = compute_accept_tag(&auth_key, &cookie_nonce);
            let mut req = Request::builder()
                .method(Method::POST)
                .uri(&parsed_uri)
                .version(Version::HTTP_3)
                .body(())
                .context("failed to build OWF h3 POST request")?;
            *req.headers_mut() =
                build_owf_post_headers(profile, HttpVersion::H3, &web_origin, cookie_header);

            let mut send = carrier.send_request.clone();
            let mut stream = send
                .send_request(req)
                .await
                .map_err(|e| anyhow!(e))
                .context("OWF h3 send_request failed")?;

            let h3_datagram = if is_udp {
                let qsid = crate::h3::vendored::request_quarter_stream_id(&stream);
                carrier.datagrams.as_ref().map(|demux| OwfH3ClientDatagram {
                    connection: carrier.connection.clone(),
                    quarter_stream_id: qsid,
                    registration: demux.register(qsid),
                })
            } else {
                None
            };
            let dgram_capable = h3_datagram.is_some();

            // Wait for 200 OK AND AcceptMarkerCheck::Verified BEFORE writing OPEN + DATA.
            let resp = stream
                .recv_response()
                .await
                .map_err(|e| anyhow!(e))
                .context("OWF h3 recv_response failed")?;
            let status = resp.status();
            if status != StatusCode::OK {
                outline_metrics::record_owf_config_rejected(
                    "h3",
                    "http_status",
                    http_status_class(status),
                    &dial_uplink,
                    dial_source,
                );
                warn_config_rejected(
                    &url,
                    status,
                    resp.headers(),
                    "OWF h3 server returned non-200 status",
                );
                return Err(anyhow!("OWF h3 server returned {status}")
                    .context(OwfConfigRejectKind::HttpStatus(status.as_u16()))
                    .context(OwfConfigRejected));
            }

            let mut read_buf = BytesMut::new();
            let resp_headers = resp.headers().clone();
            let mut h3_accept = H3AcceptStream(&mut stream);
            read_and_verify_accept_marker(
                &AcceptTagCheck {
                    url: &url,
                    status,
                    resp_headers: &resp_headers,
                    carrier: "h3",
                    expected_tag: &expected_tag,
                    dial_uplink: &dial_uplink,
                    dial_source,
                },
                &mut read_buf,
                &mut h3_accept,
            )
            .await?;

            let (send_half, recv_half) = stream.split();
            let loss_probe = carrier.loss_probe;
            let h3_guard = Arc::new(H3StreamLifetime {
                _send_request: carrier.send_request,
                _carrier: carrier.carrier,
                send_half: tokio::sync::Mutex::new(Some(Box::new(send_half))),
            });
            let issued_session = Arc::new(OnceLock::new());
            let terminal = Arc::new(OwfTerminalState::default());
            let writer = OwfTcpWriter::new_h3(
                Arc::clone(&h3_guard),
                OwfOpenInit {
                    target,
                    resume_capable,
                    home_affinity,
                    device_id,
                    resume,
                    is_udp,
                    dgram_capable,
                },
                Arc::clone(&issued_session),
                Arc::clone(&terminal),
            );
            let reader = OwfTcpReader::new_h3(
                recv_half,
                h3_guard,
                read_buf,
                is_udp,
                OwfReaderResumeInit {
                    issued_session,
                    on_session_id,
                    expect_resume_hit: resume.is_some(),
                    terminal,
                },
            );
            Ok(ConnectedOwfTcp {
                writer,
                reader,
                downgraded_from: None,
                downgraded_by_udp_block: false,
                loss_probe,
                h3_datagram,
            })
        }
    };

    enum Step {
        Opened(Box<ConnectedOwfTcp>),
        Redial(super::h3_pool::ReusedCarrier, std::sync::Arc<[SocketAddr]>, usize),
    }

    let addrs = timeout(
        fresh_connect_timeout(),
        resolve_host_with_preference(
            options.cache,
            &parsed.host,
            parsed.port,
            "failed to resolve OWF h3 host",
            options.network.ipv6_first,
            options.network.ipv4_only,
        ),
    )
    .await
    .with_context(|| format!("OWF h3 DNS resolve for {} timed out", options.url))??;
    if addrs.is_empty() {
        return Err(anyhow::Error::new(TransportOperation::DnsResolveNoAddresses {
            host: parsed.host.clone(),
        }));
    }
    let addr_count = addrs.len();

    let first = async {
        let mut last_err = None;
        for (idx, &server_addr) in addrs.iter().enumerate() {
            let acquired = match super::h3_pool::acquire(
                server_addr,
                &parsed.host,
                parsed.port,
                options.network.socket_mark(),
                options.network.disable_udp_gso,
            )
            .await
            {
                Ok(acq) => acq,
                Err(err) if find_typed::<crate::L4ConnectError>(&err).is_some() => {
                    last_err = Some(err);
                    continue;
                },
                Err(err) => return Err(err),
            };

            let Some(reused) = acquired.reused else {
                return open_on(
                    acquired.carrier,
                    options.target.clone(),
                    options.resume_capable,
                    options.home_affinity,
                )
                .await
                .map(|pair| Step::Opened(Box::new(pair)));
            };

            let budget = crate::dial_timeouts::reused_h3_open_budget(reused.rtt());
            let reason = match timeout(
                budget,
                open_on(
                    acquired.carrier,
                    options.target.clone(),
                    options.resume_capable,
                    options.home_affinity,
                ),
            )
            .await
            {
                Ok(Ok(opened)) => return Ok(Step::Opened(Box::new(opened))),
                Ok(Err(err)) if find_typed::<OwfConfigRejected>(&err).is_some() => return Err(err),
                Ok(Err(err)) if reused.connection_alive() && !is_h3_goaway_or_closing(&err) => {
                    return Err(err);
                },
                Ok(Err(err)) => format!("{err:#}"),
                Err(_) => format!("no OWF accept_tag within {budget:?}"),
            };
            warn!(
                url = %options.url,
                carrier = reused.id(),
                %reason,
                "pooled OWF h3 carrier did not verify accept_tag; redialing"
            );
            return Ok(Step::Redial(reused, addrs, idx));
        }
        Err(tag_endpoint_unreachable_if_l4(last_err.expect("addrs non-empty")))
    };

    let step = timeout(super::dual_stack_outer_budget(fresh_connect_timeout(), addr_count), first)
        .await
        .unwrap_or_else(|_| Err(anyhow!("OWF h3 dial to {} timed out", options.url)))?;

    let (stale, addrs, idx) = match step {
        Step::Opened(pair) => return Ok(*pair),
        Step::Redial(stale, addrs, idx) => (stale, addrs, idx),
    };

    let retry = async {
        let mut last_err;
        let first_addr = addrs[idx];
        match super::h3_pool::redial(
            stale,
            first_addr,
            &parsed.host,
            options.network.socket_mark(),
            options.network.disable_udp_gso,
        )
        .await
        {
            Ok(fresh) => {
                return open_on(
                    fresh,
                    options.target.clone(),
                    options.resume_capable,
                    options.home_affinity,
                )
                .await;
            },
            Err(err) if find_typed::<crate::L4ConnectError>(&err).is_some() => {
                last_err = Some(err);
            },
            Err(err) => return Err(err),
        }
        for &server_addr in &addrs[idx + 1..] {
            let acquired = match super::h3_pool::acquire(
                server_addr,
                &parsed.host,
                parsed.port,
                options.network.socket_mark(),
                options.network.disable_udp_gso,
            )
            .await
            {
                Ok(acq) => acq,
                Err(err) if find_typed::<crate::L4ConnectError>(&err).is_some() => {
                    last_err = Some(err);
                    continue;
                },
                Err(err) => return Err(err),
            };
            let carrier = if let Some(reused) = acquired.reused {
                let budget = crate::dial_timeouts::reused_h3_open_budget(reused.rtt());
                match timeout(
                    budget,
                    open_on(
                        acquired.carrier,
                        options.target.clone(),
                        options.resume_capable,
                        options.home_affinity,
                    ),
                )
                .await
                {
                    Ok(Ok(opened)) => return Ok(opened),
                    Ok(Err(err)) if find_typed::<OwfConfigRejected>(&err).is_some() => {
                        return Err(err);
                    },
                    Ok(Err(err)) if reused.connection_alive() && !is_h3_goaway_or_closing(&err) => {
                        return Err(err);
                    },
                    Ok(Err(_)) | Err(_) => {
                        match super::h3_pool::redial(
                            reused,
                            server_addr,
                            &parsed.host,
                            options.network.socket_mark(),
                            options.network.disable_udp_gso,
                        )
                        .await
                        {
                            Ok(fresh) => fresh,
                            Err(err) if find_typed::<crate::L4ConnectError>(&err).is_some() => {
                                last_err = Some(err);
                                continue;
                            },
                            Err(err) => return Err(err),
                        }
                    },
                }
            } else {
                acquired.carrier
            };
            return open_on(
                carrier,
                options.target.clone(),
                options.resume_capable,
                options.home_affinity,
            )
            .await;
        }
        Err(tag_endpoint_unreachable_if_l4(last_err.expect("redial L4 error present")))
    };
    timeout(super::dual_stack_outer_budget(fresh_connect_timeout(), addr_count), retry)
        .await
        .unwrap_or_else(|_| Err(anyhow!("OWF h3 redial to {} timed out", options.url)))
}
