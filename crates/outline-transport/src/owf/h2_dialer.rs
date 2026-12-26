//! HTTP/2 pooled dialer for OWF streams (with fallback to H1).

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result, anyhow};
use bytes::{Bytes, BytesMut};
use http::{Method, Request, StatusCode, Version};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use hyper::client::conn::http2;
use outline_wire::owf::compute_accept_tag;
use socks5_proto::TargetAddr;
use tokio::sync::watch;
use tokio::time::timeout;
use tracing::warn;

use super::accept_tag::{AcceptTagCheck, read_and_verify_accept_marker};
use super::codec_io::{
    EitherAbortOrRecv, H2StreamControl, OwfOpenInit, OwfReaderResumeInit, OwfTcpReader,
    OwfTcpWriter,
};
use super::cookie_cache::{fresh_cookie_header, global_cookie_cache};
use super::error::{
    OwfTerminalState, classify_owf_dial_stage, classify_owf_fallback_reason, fp_family_label,
    http_status_class, tag_endpoint_unreachable_if_l4, warn_config_rejected,
};
use super::h2_pool::{OwfH2Body, PooledOwfH2Carrier};
use super::tcp::{
    ConnectedOwfTcp, DialSource, OwfDialOptions, build_owf_post_headers, parse_owf_url,
};
use crate::config::TransportMode;
use crate::dial_timeouts::fresh_connect_timeout;
use crate::dns::resolve_host_with_preference;
use crate::request_headers::HttpVersion;
use crate::resumption::SessionId;
use crate::xhttp_mode_cache::{self, ModeNamespace};
use crate::{OwfConfigRejectKind, OwfConfigRejected, TransportOperation, find_typed};

pub(in crate::owf) async fn connect_owf_h2_or_fallback(
    options: OwfDialOptions<'_>,
    cookie_name: &str,
    via_h3_fallback: bool,
    is_udp: bool,
) -> Result<(ConnectedOwfTcp, TransportMode)> {
    let mut connect_guard =
        crate::TransportConnectGuard::new(options.source.as_metric_source(), "h2");
    let fp_label = fp_family_label(crate::fingerprint_profile::select(options.url));
    match Box::pin(connect_owf_h2(&options, cookie_name, is_udp)).await {
        Ok(connected) => {
            connect_guard.finish("success");
            super::record_dial(options.source, "h2", fp_label, "ok");
            if !via_h3_fallback && options.source == DialSource::Traffic {
                xhttp_mode_cache::record_success_for_mark(
                    ModeNamespace::Owf,
                    options.url,
                    options.network.socket_mark(),
                    TransportMode::XhttpH2,
                )
                .await;
            }
            Ok((connected, TransportMode::XhttpH2))
        },
        Err(err) => {
            drop(connect_guard);
            super::record_dial(options.source, "h2", fp_label, classify_owf_dial_stage(&err));
            if find_typed::<OwfConfigRejected>(&err).is_some()
                || find_typed::<crate::L4ConnectError>(&err).is_some()
            {
                return Err(err);
            }
            super::record_fallback(options.source, "h2", "h1", classify_owf_fallback_reason(&err));
            warn!(
                url = %options.url,
                error = %format!("{err:#}"),
                fallback = "xhttp_h1",
                "OWF h2 dial failed, falling back to h1"
            );
            if options.source == DialSource::Traffic {
                xhttp_mode_cache::record_failure_for_mark(
                    ModeNamespace::Owf,
                    options.url,
                    options.network.socket_mark(),
                    TransportMode::XhttpH2,
                )
                .await;
            }
            let connected =
                super::h1::connect_owf_h1_with_kind(&options, cookie_name, is_udp).await?;
            if options.source == DialSource::Traffic {
                xhttp_mode_cache::record_success_for_mark(
                    ModeNamespace::Owf,
                    options.url,
                    options.network.socket_mark(),
                    TransportMode::XhttpH1,
                )
                .await;
            }
            Ok((connected, TransportMode::XhttpH1))
        },
    }
}

pub(super) fn build_h2_body_stream(
    frame_rx: tokio::sync::mpsc::Receiver<
        crate::carrier_queue::Queued<Result<Frame<Bytes>, std::io::Error>>,
    >,
    abort_rx: watch::Receiver<H2StreamControl>,
) -> impl futures_util::Stream<Item = Result<Frame<Bytes>, std::io::Error>> + Send + 'static {
    futures_util::stream::unfold(
        (frame_rx, Some(abort_rx), false),
        |(mut rx, mut abort_opt, reset_sent)| async move {
            if reset_sent {
                // Yield so hyper/h2 flushes DATA(Reset) before RST_STREAM aborts the stream.
                tokio::task::yield_now().await;
                tokio::task::yield_now().await;
                return Some((
                    Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "OWF stream aborted",
                    )),
                    (rx, abort_opt, false),
                ));
            }
            if let Some(ref abort) = abort_opt {
                let ctrl = abort.borrow().clone();
                match ctrl {
                    H2StreamControl::ResetThenAbort(reset_bytes) => {
                        if let Ok(queued) = rx.try_recv() {
                            return Some((queued.into_parts().0, (rx, abort_opt, false)));
                        }
                        return Some((Ok(Frame::data(reset_bytes)), (rx, abort_opt, true)));
                    },
                    H2StreamControl::AbortOnly => {
                        return Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::ConnectionAborted,
                                "OWF stream aborted",
                            )),
                            (rx, abort_opt, false),
                        ));
                    },
                    H2StreamControl::Active => {},
                }
            }
            let Some(mut abort) = abort_opt.take() else {
                return rx
                    .recv()
                    .await
                    .map(|queued| (queued.into_parts().0, (rx, None, false)));
            };
            loop {
                let res = tokio::select! {
                    biased;
                    res = abort.changed() => EitherAbortOrRecv::Abort(res),
                    maybe = rx.recv() => EitherAbortOrRecv::Recv(maybe),
                };
                match res {
                    EitherAbortOrRecv::Abort(Ok(())) => {
                        let ctrl = abort.borrow().clone();
                        match ctrl {
                            H2StreamControl::ResetThenAbort(reset_bytes) => {
                                if let Ok(queued) = rx.try_recv() {
                                    return Some((queued.into_parts().0, (rx, Some(abort), false)));
                                }
                                return Some((
                                    Ok(Frame::data(reset_bytes)),
                                    (rx, Some(abort), true),
                                ));
                            },
                            H2StreamControl::AbortOnly => {
                                return Some((
                                    Err(std::io::Error::new(
                                        std::io::ErrorKind::ConnectionAborted,
                                        "OWF stream aborted",
                                    )),
                                    (rx, Some(abort), false),
                                ));
                            },
                            H2StreamControl::Active => continue,
                        }
                    },
                    EitherAbortOrRecv::Abort(Err(_)) => {
                        // All abort_tx senders dropped; drain remaining queued frames.
                        return rx
                            .recv()
                            .await
                            .map(|queued| (queued.into_parts().0, (rx, None, false)));
                    },
                    EitherAbortOrRecv::Recv(maybe) => {
                        return maybe
                            .map(|queued| (queued.into_parts().0, (rx, Some(abort), false)));
                    },
                }
            }
        },
    )
}

pub(in crate::owf) async fn connect_owf_h2(
    options: &OwfDialOptions<'_>,
    cookie_name: &str,
    is_udp: bool,
) -> Result<ConnectedOwfTcp> {
    let parsed = parse_owf_url(options.url)?;
    let profile = crate::fingerprint_profile::select(options.url);
    let cookie_cache = match options.cookie_cache {
        Some(c) => c,
        None => global_cookie_cache(),
    };
    let dial_uplink = super::current_uplink_label();
    let dial_source = options.source.as_metric_source();

    let open_h2_on = |carrier: PooledOwfH2Carrier,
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
        let use_tls = parsed.use_tls;
        let cookie_cache = cookie_cache.clone();
        let dial_uplink = std::sync::Arc::clone(&dial_uplink);
        async move {
            let (cookie_header, cookie_nonce) = if use_tls {
                cookie_cache.get_or_insert_for_carrier_kind(
                    &auth_key,
                    &authority,
                    &base_path,
                    &cookie_name,
                    super::cookie_cache::OwfCookieCarrierKind::H2,
                    carrier.id(),
                )?
            } else {
                fresh_cookie_header(&auth_key, &authority, &base_path, &cookie_name)?
            };
            let expected_tag = compute_accept_tag(&auth_key, &cookie_nonce);
            let (frame_tx, frame_rx) =
                crate::carrier_queue::channel::<Result<Frame<Bytes>, std::io::Error>>();
            let (abort_tx, abort_rx) = watch::channel(H2StreamControl::Active);
            let body_stream = build_h2_body_stream(frame_rx, abort_rx);
            let req_body: OwfH2Body = BodyExt::boxed(StreamBody::new(body_stream));

            let mut req = Request::builder()
                .method(Method::POST)
                .uri(&parsed_uri)
                .version(Version::HTTP_2)
                .body(req_body)
                .context("failed to build OWF h2 POST request")?;
            *req.headers_mut() =
                build_owf_post_headers(profile, HttpVersion::H2, &web_origin, cookie_header);

            let mut send_req: http2::SendRequest<OwfH2Body> = carrier.send_request;
            send_req.ready().await.context("OWF h2 not ready for POST")?;
            let resp = send_req
                .send_request(req)
                .await
                .context("OWF h2 send_request failed")?;
            let status = resp.status();
            if status != StatusCode::OK {
                outline_metrics::record_owf_config_rejected(
                    "h2",
                    "http_status",
                    http_status_class(status),
                    &dial_uplink,
                    dial_source,
                );
                warn_config_rejected(
                    &url,
                    status,
                    resp.headers(),
                    "OWF h2 server returned non-200 status",
                );
                return Err(anyhow!("OWF h2 server returned {status}")
                    .context(OwfConfigRejectKind::HttpStatus(status.as_u16()))
                    .context(OwfConfigRejected));
            }

            let resp_headers = resp.headers().clone();
            let mut body = resp.into_body();
            let mut read_buf = BytesMut::new();
            read_and_verify_accept_marker(
                &AcceptTagCheck {
                    url: &url,
                    status,
                    resp_headers: &resp_headers,
                    carrier: "h2",
                    expected_tag: &expected_tag,
                    dial_uplink: &dial_uplink,
                    dial_source,
                },
                &mut read_buf,
                &mut body,
            )
            .await?;

            let issued_session = Arc::new(OnceLock::new());
            let terminal = Arc::new(OwfTerminalState::default());
            let writer = OwfTcpWriter::new_h2(
                frame_tx,
                Arc::clone(&carrier._session),
                OwfOpenInit {
                    target,
                    resume_capable,
                    home_affinity,
                    device_id,
                    resume,
                    is_udp,
                    dgram_capable: false,
                },
                Arc::clone(&issued_session),
                Arc::clone(&terminal),
            );
            let reader = OwfTcpReader::new_h2(
                body,
                abort_tx,
                carrier._session,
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
                loss_probe: carrier.loss_probe,
                #[cfg(feature = "h3")]
                h3_datagram: None,
            })
        }
    };

    enum Step {
        Opened(Box<ConnectedOwfTcp>),
        Redial(super::h2_pool::ReusedOwfH2Carrier, std::sync::Arc<[SocketAddr]>, usize),
    }

    let addrs = timeout(
        fresh_connect_timeout(),
        resolve_host_with_preference(
            options.cache,
            &parsed.host,
            parsed.port,
            "failed to resolve OWF h2 host",
            options.network.ipv6_first,
            options.network.ipv4_only,
        ),
    )
    .await
    .with_context(|| format!("OWF h2 DNS resolve for {} timed out", options.url))??;
    if addrs.is_empty() {
        return Err(anyhow::Error::new(TransportOperation::DnsResolveNoAddresses {
            host: parsed.host.clone(),
        }));
    }
    let addr_count = addrs.len();

    let first = async {
        let mut last_err = None;
        for (idx, &server_addr) in addrs.iter().enumerate() {
            let acquired = match super::h2_pool::acquire(
                server_addr,
                &parsed.host,
                parsed.port,
                parsed.use_tls,
                options.network.socket_mark(),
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
                return open_h2_on(
                    acquired.carrier,
                    options.target.clone(),
                    options.resume_capable,
                    options.home_affinity,
                )
                .await
                .map(|c| Step::Opened(Box::new(c)));
            };

            if !reused.is_alive() {
                outline_metrics::record_owf_h2_redial("dead", &dial_uplink, dial_source);
                return Ok(Step::Redial(reused, addrs, idx));
            }

            let budget = crate::dial_timeouts::reused_h3_open_floor();
            let (reason, redial_metric) = match timeout(
                budget,
                open_h2_on(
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
                Ok(Err(err)) if reused.is_alive() && !super::error::is_h2_goaway(&err) => {
                    return Err(err);
                },
                Ok(Err(err)) => {
                    let metric_reason = if super::error::is_h2_goaway(&err) {
                        "goaway"
                    } else {
                        "other"
                    };
                    (format!("{err:#}"), metric_reason)
                },
                Err(_) => (format!("no OWF accept_tag within {budget:?}"), "accept_tag_timeout"),
            };
            outline_metrics::record_owf_h2_redial(redial_metric, &dial_uplink, dial_source);
            warn!(
                url = %options.url,
                carrier = reused.id(),
                %reason,
                "pooled OWF h2 carrier did not verify accept_tag; redialing"
            );
            return Ok(Step::Redial(reused, addrs, idx));
        }
        Err(tag_endpoint_unreachable_if_l4(last_err.expect("addrs non-empty")))
    };

    let step = timeout(super::dual_stack_outer_budget(fresh_connect_timeout(), addr_count), first)
        .await
        .unwrap_or_else(|_| Err(anyhow!("OWF h2 dial to {} timed out", options.url)))?;

    let (stale, addrs, idx) = match step {
        Step::Opened(connected) => return Ok(*connected),
        Step::Redial(stale, addrs, idx) => (stale, addrs, idx),
    };

    let retry = async {
        let mut last_err;
        let first_addr = addrs[idx];
        match super::h2_pool::redial(stale, first_addr, &parsed.host, options.network.socket_mark())
            .await
        {
            Ok(fresh) => {
                return open_h2_on(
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
            let acquired = match super::h2_pool::acquire(
                server_addr,
                &parsed.host,
                parsed.port,
                parsed.use_tls,
                options.network.socket_mark(),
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
                if !reused.is_alive() {
                    match super::h2_pool::redial(
                        reused,
                        server_addr,
                        &parsed.host,
                        options.network.socket_mark(),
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
                } else {
                    let budget = crate::dial_timeouts::reused_h3_open_floor();
                    match timeout(
                        budget,
                        open_h2_on(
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
                        Ok(Err(err)) if reused.is_alive() && !super::error::is_h2_goaway(&err) => {
                            return Err(err);
                        },
                        Ok(Err(_)) | Err(_) => {
                            match super::h2_pool::redial(
                                reused,
                                server_addr,
                                &parsed.host,
                                options.network.socket_mark(),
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
                }
            } else {
                acquired.carrier
            };
            return open_h2_on(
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
        .unwrap_or_else(|_| Err(anyhow!("OWF h2 redial to {} timed out", options.url)))
}
