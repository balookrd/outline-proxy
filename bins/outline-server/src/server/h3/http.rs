use std::{sync::Arc, time::Duration};

use anyhow::{Context, Result, anyhow};
use axum::http::{self, Method, StatusCode};
use bytes::Bytes;
use h3::server::Connection as H3Connection;
use outline_wire::h3_datagram::{DatagramDemux, DropReason, PathSample};
use outline_wire::xhttp::{SsPathKind, decode_kind};
use tracing::{debug, warn};

use super::super::{
    auth::{
        ROOT_HTTP_AUTH_MAX_FAILURES, build_not_found_response,
        build_root_http_auth_challenge_response, build_root_http_auth_forbidden_response,
        build_root_http_auth_success_response, parse_failed_root_auth_attempts,
        parse_root_http_auth_password, password_matches_any_user,
    },
    cluster::{
        RouteDecision,
        mesh::{MeshFraming, MeshProtocol},
    },
    state::{RoutesSnapshot, empty_transport_route, empty_vless_transport_route},
    transport::{
        H3DatagramRoute, ResumeContext, UdpRouteCtx, UpstreamSource, VlessWsRouteCtx,
        WS_H3_CARRIER, WsTcpRouteCtx, XhttpH3Ctx, XhttpRoute, apply_udp_datagram_echo, edge_route,
        finish_ws_session, generate_anonymous_xhttp_session_id, h3_fallback_handle,
        handle_tcp_h3_connection, handle_udp_h3_connection, handle_vless_h3_connection,
        handle_xhttp_h3_request, is_malformed_xhttp_request, is_normal_h3_shutdown,
        mesh_relay::{edge_echo, edge_udp_echo, edge_upstream, open_edge_relay},
        offers_udp_datagrams, owf_h3_handle,
    },
};
use super::H3ConnectionCtx;
use super::vendored::{
    self, H3ExtendedConnectRequest, build_extended_connect_error, build_extended_connect_response,
};
use crate::metrics::{AppProtocol, Protocol, Transport};

pub(super) async fn handle_h3_connection(
    connection: quinn::Connection,
    ctx: Arc<H3ConnectionCtx>,
) -> Result<()> {
    let peer_addr = connection.remote_address();
    debug!(
        peer = %peer_addr,
        udp_datagrams = ctx.udp_datagrams,
        datagram_size = ?connection.max_datagram_size(),
        "HTTP/3 connection accepted"
    );
    // One datagram reader per connection, and only where UDP over DATAGRAM can
    // be agreed at all; dropped with the connection loop and the last stream.
    let datagrams = h3_connection_datagrams(&connection, &ctx);
    let carrier = ctx
        .udp_server
        .metrics
        .topology
        .as_ref()
        .map(|_| Arc::new(crate::server::topology::Carrier::Quic(connection.clone())));
    let mut h3_conn: H3Connection<h3_quinn::Connection, Bytes> =
        super::vendored::h3_server_builder(ctx.udp_datagrams)
            .build(h3_quinn::Connection::new(connection))
            .await
            .context("failed to initialize HTTP/3 connection")?;

    let mut is_first_request = true;
    loop {
        let accept_res = if is_first_request {
            match tokio::time::timeout(Duration::from_secs(15), h3_conn.accept()).await {
                Ok(res) => res,
                Err(_) => {
                    debug!(peer = %peer_addr, "HTTP/3 initial request timeout; closing");
                    break;
                },
            }
        } else {
            h3_conn.accept().await
        };
        match accept_res {
            Ok(Some(resolver)) => {
                is_first_request = false;
                let (request, stream) = match resolver.resolve_request().await {
                    Ok(parts) => parts,
                    Err(error) => {
                        let error = anyhow!(error);
                        if !is_normal_h3_shutdown(&error) {
                            warn!(?error, "failed to resolve HTTP/3 request");
                        }
                        continue;
                    },
                };

                // Cap the total number of in-flight stream handlers across
                // all connections.  QUIC already bounds streams per
                // connection via `max_concurrent_bidi_streams`, but without
                // a global cap an attacker with many connections could
                // force `connections * streams_per_connection` task spawns.
                let stream_permit = match ctx.stream_semaphore.clone().acquire_owned().await {
                    Ok(permit) => permit,
                    Err(_) => break,
                };

                let ctx = Arc::clone(&ctx);
                let datagrams = datagrams.clone();
                let future = async move {
                    let _stream_permit = stream_permit;
                    if let Err(error) =
                        handle_h3_request(request, stream, ctx, peer_addr, datagrams).await
                        && !is_normal_h3_shutdown(&error)
                    {
                        warn!(?error, "HTTP/3 request terminated with error");
                    }
                };
                tokio::spawn(crate::server::topology::observe(
                    carrier.as_ref().map(Arc::downgrade),
                    future,
                ));
            },
            Ok(None) => break,
            Err(error) => {
                let error = anyhow!(error);
                if is_normal_h3_shutdown(&error) {
                    break;
                }
                return Err(error).context("failed to accept HTTP/3 request");
            },
        }
    }

    Ok(())
}

/// The QUIC connection and its datagram demux, when this connection may carry
/// UDP over HTTP/3 DATAGRAM.
pub(in crate::server) type H3ConnectionDatagrams = Option<(quinn::Connection, Arc<DatagramDemux>)>;

/// `Some` only when `[server.h3] udp_datagrams` is on and the peer accepted
/// QUIC datagrams. The peer's HTTP/3 SETTINGS are not readable here, so the
/// client's request header plus this transport-level check decide.
fn h3_connection_datagrams(
    connection: &quinn::Connection,
    ctx: &H3ConnectionCtx,
) -> H3ConnectionDatagrams {
    if !ctx.udp_datagrams || connection.max_datagram_size().is_none() {
        return None;
    }
    let metrics = Arc::clone(&ctx.udp_server.metrics);
    let on_drop = Arc::new(move |reason: DropReason| {
        metrics.record_udp_h3_datagram_dropped(match reason {
            DropReason::UnknownStream => "unknown_stream",
            DropReason::ClosedStream => "closed_stream",
            DropReason::Malformed => "malformed",
            DropReason::QueueFull => "queue_full",
            DropReason::QueueStalled => "queue_stalled",
        });
    });
    let path_metrics = Arc::clone(&ctx.udp_server.metrics);
    let on_path = Arc::new(move |s: PathSample| {
        path_metrics.record_quic_path_sample(s.current_mtu, s.black_holes, s.lost_probes);
    });
    let demux = DatagramDemux::spawn_watched(connection.clone(), on_drop, on_path);
    Some((connection.clone(), demux))
}

async fn handle_h3_request(
    request: http::Request<()>,
    mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    ctx: Arc<H3ConnectionCtx>,
    peer_addr: std::net::SocketAddr,
    datagrams: H3ConnectionDatagrams,
) -> Result<()> {
    let path = request.uri().path().to_owned();

    if request.method() != Method::CONNECT {
        if let Some(owf_route) = ctx.routes.load().owf.get(&path).cloned() {
            return owf_h3_handle(request, stream, ctx, owf_route, peer_addr, datagrams).await;
        }

        // Try XHTTP first: GET/POST on `<base>/<id>` map to the
        // packet-up handler, where `<base>` is one of the known
        // xhttp paths. We do this before the plain-HTTP fallback
        // (auth challenge / 404) because XHTTP shares the GET
        // method with the root-auth handler, and confusing those
        // two would either expose the auth challenge to xhttp
        // clients or eat xhttp upgrade requests.
        if let Some((base, session_id, path_seq)) =
            match_xhttp_path(&path, ctx.xhttp_paths.as_ref())
            // A request no XHTTP client produces is not handed to the XHTTP
            // handler: it falls through and is answered like any other miss,
            // so the response does not confirm the base path.
            && !is_malformed_xhttp_request(
                session_id.as_deref(),
                path_seq,
                request.method(),
                request.uri().query(),
                request.headers(),
            )
            && let Some(route) =
                resolve_xhttp_h3_route(&ctx.routes, base.as_ref(), session_id.as_deref())
        {
            // `match_xhttp_path` returns `session_id = None` for the
            // bare-`<base>` shape (xray's sessionless stream-one
            // form). Mint a fresh server-side id here so every code
            // path further in still sees a non-empty `String` —
            // mirrors what `xhttp_handler_no_session` does on the
            // axum side.
            let session_id = session_id.unwrap_or_else(generate_anonymous_xhttp_session_id);
            let xhttp_ctx = XhttpH3Ctx {
                registry: Arc::clone(&ctx.xhttp_registry),
                services: Arc::clone(&ctx.services),
                route,
                base_path: base,
                cluster: ctx.cluster.clone(),
                datagram: datagrams,
            };
            return handle_xhttp_h3_request(
                request, stream, xhttp_ctx, session_id, path_seq, peer_addr,
            )
            .await;
        }

        // The auth-root challenge (when configured) takes priority
        // over the fallback for `/` — same precedence the axum router
        // applies on the TCP listener: `router.route("/", ...)` is
        // pinned ahead of the wildcard fallback. Without this, an
        // active `[http_fallback]` would swallow auth challenges.
        // Only GET/HEAD reach the challenge; any other method on `/` is an
        // ordinary miss and goes to the fallback like on the TCP listener.
        let is_root_auth = path == "/"
            && ctx.auth.http_root_auth
            && matches!(*request.method(), Method::GET | Method::HEAD);
        if !is_root_auth
            && let Some(fb) = ctx.http_fallback.as_ref()
            && fb.config.apply_to_h3
        {
            return h3_fallback_handle(request, stream, Arc::clone(fb), peer_addr).await;
        }

        let response =
            h3_http_response(&ctx.auth, peer_addr.ip(), request.method(), &path, request.headers());
        stream
            .send_response(response)
            .await
            .context("failed to send HTTP/3 plain response")?;
        let _ = stream.finish().await;
        return Ok(());
    }

    let protocol_header = vendored::request_websocket_protocol(&request);

    let mut ws_req = H3ExtendedConnectRequest::from_request(&request)
        .ok_or_else(|| anyhow!("invalid HTTP/3 CONNECT request"))?;
    if ws_req.protocol.is_none() {
        ws_req.protocol = protocol_header;
    }

    // Combined WS path: an h3 CONNECT lands on `<base>/<token>`. When the
    // base is in both the tcp and udp tables, rewrite the request path to the
    // base and force the matching leg from the token's hidden bit — mirrors
    // the axum `combined_websocket_upgrade` and the XHTTP combined path above.
    let force_kind = match combined_ws_h3_base(&ws_req.path, &ctx.tcp_paths, &ctx.udp_paths) {
        Some((base, kind)) => {
            ws_req.path = base;
            Some(kind)
        },
        None => None,
    };
    let path_is_tcp = match force_kind {
        Some(kind) => kind == SsPathKind::Tcp,
        None => ctx.tcp_paths.contains(ws_req.path.as_str()),
    };
    let path_is_udp = match force_kind {
        Some(kind) => kind == SsPathKind::Udp,
        None => ctx.udp_paths.contains(ws_req.path.as_str()),
    };
    let path_is_vless = force_kind.is_none() && ctx.vless_paths.contains(ws_req.path.as_str());

    if !path_is_tcp && !path_is_udp && !path_is_vless {
        let mut res = build_extended_connect_error(StatusCode::NOT_FOUND, None);
        res.headers_mut()
            .insert(axum::http::header::SERVER, axum::http::HeaderValue::from_static("Caddy"));
        stream
            // No reason: it would be sent as an `x-error-reason` header, which
            // no ordinary web server emits.
            .send_response(res)
            .await
            .context("failed to send HTTP/3 not found response")?;
        let _ = stream.finish().await;
        return Ok(());
    }

    if let Err(status) = ws_req.validate() {
        let mut res = build_extended_connect_error(status, None);
        res.headers_mut()
            .insert(axum::http::header::SERVER, axum::http::HeaderValue::from_static("Caddy"));
        stream
            .send_response(res)
            .await
            .context("failed to send HTTP/3 websocket error response")?;
        let _ = stream.finish().await;
        return Ok(());
    }

    // Cluster edge (v5): the session being resumed lives on another node, but the
    // client is authenticated *here* — against this node's own SS keys or VLESS
    // UUIDs — so only the upstream is taken over the mesh. Asked before the
    // CONNECT response, so a home holding no such park still leaves this node
    // free to serve a fresh local session.
    //
    // The three carriers differ only in which server context owns the registry
    // and the metrics, and in the framing the mesh stream uses — datagram for
    // SS-UDP, whose packets are atomic (a byte splice would break the per-packet
    // AEAD), byte stream for the rest. The hand-off itself is identical, which is
    // the point of terminating crypto on the edge.
    let mut edge = None;
    {
        let (metrics, orphan_registry, protocol, framing) = if path_is_tcp {
            (
                &ctx.tcp_server.metrics,
                &ctx.tcp_server.orphan_registry,
                MeshProtocol::Ss,
                MeshFraming::Tcp,
            )
        } else if path_is_udp {
            (
                &ctx.udp_server.metrics,
                &ctx.udp_server.orphan_registry,
                MeshProtocol::Ss,
                MeshFraming::Udp,
            )
        } else {
            (
                &ctx.vless_server.metrics,
                &ctx.vless_server.orphan_registry,
                MeshProtocol::Vless,
                MeshFraming::Tcp,
            )
        };
        if let Some(cluster) = ctx.cluster.as_deref()
            && let (RouteDecision::Relay(shard), Some(advert)) =
                edge_route(request.headers(), orphan_registry.cluster_identity())
        {
            edge = open_edge_relay(cluster, shard, &advert, framing, protocol, peer_addr)
                .await
                .map(|(pooled, shape)| {
                    edge_upstream(pooled, shape, &advert, cluster, metrics, orphan_registry)
                });
        }
    }

    // Resume negotiation. Parse `X-Outline-*` headers up-front (cheap)
    // so we can both echo the assigned Session ID in the upgrade
    // response and pass the request side into the relay path. Each
    // proxy protocol owns its own registry handle (in practice they
    // point at the same underlying `Arc<OrphanRegistry>`); we pick the
    // one that matches the path so the receiving relay queries the
    // intended registry.
    //
    // A relayed SS-TCP session brings its own instead: the id echoed is the one
    // the client presented (the home parks under exactly that one), nothing is
    // resumed or parked locally, and the Ack-Prefix capability still rides
    // through because this node re-emits the home's acked offset to the client.
    // A home that refused leaves the local negotiation in force, so the echo
    // carries the locally minted id — the only one this node can honour.
    let local = if path_is_tcp {
        ResumeContext::from_request_headers(request.headers(), &ctx.tcp_server.orphan_registry)
    } else if path_is_udp {
        ResumeContext::from_request_headers(request.headers(), &ctx.udp_server.orphan_registry)
    } else if path_is_vless {
        ResumeContext::from_request_headers(request.headers(), &ctx.vless_server.orphan_registry)
    } else {
        ResumeContext::default()
    };
    // Mirror the h1/h2 upgrade paths: SS-WS and VLESS-WS confirm the v1/v2
    // capabilities so the client arms its ORSM/ORDR frame consumption (the
    // relay already emits them on a resume hit regardless of carrier — an
    // unconfirmed client would misread the control frames as payload). The
    // UDP datagram path echoes only the Session ID, as on h1/h2 — but which id
    // still depends on whether the home admitted the relay.
    let echo = if path_is_udp {
        edge_udp_echo(edge.as_ref(), &local)
    } else {
        edge_echo(edge.as_ref(), &local)
    };
    let (resume, upstream) = match edge {
        Some(edge) => (edge.resume, edge.source),
        None => (local, UpstreamSource::Direct),
    };
    let mut response = build_extended_connect_response(None, None);
    response
        .headers_mut()
        .insert(axum::http::header::SERVER, axum::http::HeaderValue::from_static("Caddy"));
    echo.apply(response.headers_mut());
    // UDP over HTTP/3 DATAGRAM, on SS-UDP and VLESS paths. Registered before the
    // response goes out, so the client's first datagram after it is not lost.
    // An SS-UDP stream is counted here; a VLESS one by its relay, once the
    // VLESS command says whether it uses the route (plain UDP) or declines it.
    let datagram_route =
        if (path_is_udp || path_is_vless) && offers_udp_datagrams(request.headers()) {
            let route = datagrams.map(|(connection, demux)| {
                let quarter_stream_id = vendored::request_quarter_stream_id(&stream);
                H3DatagramRoute {
                    connection,
                    quarter_stream_id,
                    registration: demux.register(quarter_stream_id),
                }
            });
            if route.is_none() {
                ctx.udp_server
                    .metrics
                    .record_udp_h3_datagram_session(WS_H3_CARRIER, "declined");
            } else if path_is_udp {
                ctx.udp_server
                    .metrics
                    .record_udp_h3_datagram_session(WS_H3_CARRIER, "negotiated");
            }
            if route.is_some() {
                apply_udp_datagram_echo(response.headers_mut());
            }
            route
        } else {
            None
        };

    stream
        .send_response(response)
        .await
        .context("failed to send HTTP/3 websocket response")?;

    let socket = vendored::server_ws_stream(stream, ctx.ws_config.clone());

    if path_is_tcp {
        let routes_snap = ctx.routes.load();
        let route = routes_snap
            .tcp
            .get(&ws_req.path)
            .cloned()
            .unwrap_or_else(empty_transport_route);
        drop(routes_snap);
        debug!(method = "CONNECT", version = "HTTP/3", path = %ws_req.path, candidates = ?route.candidate_users, "incoming tcp websocket upgrade");
        let session = ctx.tcp_server.metrics.open_websocket_session(
            Transport::Tcp,
            Protocol::Http3,
            AppProtocol::Shadowsocks,
        );
        let route_ctx = WsTcpRouteCtx {
            users: Arc::clone(&route.users),
            protocol: Protocol::Http3,
            path: Arc::from(ws_req.path.as_str()),
            candidate_users: Arc::clone(&route.candidate_users),
            peer_user_cache: Arc::clone(&route.peer_user_cache),
            padding: crate::server::transport::carrier_padding::scheme_for_path(
                ws_req.path.as_str(),
            ),
        };
        let result = handle_tcp_h3_connection(
            socket,
            Arc::clone(&ctx.tcp_server),
            route_ctx,
            resume,
            Some(peer_addr),
            upstream,
        )
        .await;
        finish_ws_session(session, result, "tcp");
    } else if path_is_udp {
        let routes_snap = ctx.routes.load();
        let route = routes_snap
            .udp
            .get(&ws_req.path)
            .cloned()
            .unwrap_or_else(empty_transport_route);
        drop(routes_snap);
        debug!(method = "CONNECT", version = "HTTP/3", path = %ws_req.path, candidates = ?route.candidate_users, "incoming udp websocket upgrade");
        let session = ctx.udp_server.metrics.open_websocket_session(
            Transport::Udp,
            Protocol::Http3,
            AppProtocol::Shadowsocks,
        );
        let route_ctx = Arc::new(UdpRouteCtx {
            users: Arc::clone(&route.users),
            protocol: Protocol::Http3,
            path: Arc::from(ws_req.path.as_str()),
            candidate_users: Arc::clone(&route.candidate_users),
            // For a combined-SS base, `ws_req.path` was rewritten to the base
            // above, so this resolves the same scheme as the TCP leg — the
            // combined UDP leg pads iff the base path is listed.
            padding: crate::server::transport::carrier_padding::scheme_for_path(&ws_req.path),
            session_key_cache: Arc::clone(&route.session_key_cache),
        });
        let result = handle_udp_h3_connection(
            socket,
            Arc::clone(&ctx.udp_server),
            route_ctx,
            resume,
            upstream,
            datagram_route,
        )
        .await;
        finish_ws_session(session, result, "udp");
    } else if path_is_vless {
        let routes_snap = ctx.routes.load();
        let route = routes_snap
            .vless
            .get(&ws_req.path)
            .cloned()
            .unwrap_or_else(empty_vless_transport_route);
        drop(routes_snap);
        debug!(method = "CONNECT", version = "HTTP/3", path = %ws_req.path, candidates = ?route.candidate_users, "incoming vless websocket upgrade");
        let session = ctx.vless_server.metrics.open_websocket_session(
            Transport::Tcp,
            Protocol::Http3,
            AppProtocol::Vless,
        );
        let route_ctx = VlessWsRouteCtx {
            users: Arc::clone(&route.users),
            protocol: Protocol::Http3,
            path: Arc::from(ws_req.path.as_str()),
            candidate_users: Arc::clone(&route.candidate_users),
            padding: crate::server::transport::carrier_padding::scheme_for_path(&ws_req.path),
            peer: Some(peer_addr.ip()),
        };
        let result = handle_vless_h3_connection(
            socket,
            Arc::clone(&ctx.vless_server),
            route_ctx,
            resume,
            upstream,
            datagram_route,
        )
        .await;
        finish_ws_session(session, result, "vless");
    }

    Ok(())
}

/// The client asked for UDP over HTTP/3 DATAGRAM (`x-outline-udp-datagram: 1`).
/// Returns `Some((base, session_id, path_seq))` for any of:
/// - `<base>` or `<base>/` — `session_id = None`, `path_seq = None`.
///   xray / sing-box stream-one wire shape (the client passes
///   `sessionId=""` and the path is left at the base + optional
///   normalising slash); the caller mints a fresh server-side id.
/// - `<base>/<id>` — `path_seq = None` (every GET, every stream-one
///   POST that carries an explicit `?mode=stream-one`, and
///   packet-up POSTs from header-based-seq clients).
/// - `<base>/<id>/<seq>` — `path_seq = Some(seq)` (packet-up POSTs
///   from xray / sing-box-default clients that place `seq` in the
///   URL path, e.g. `happ`, `hiddify`, `v2rayN`).
///
/// Done with a linear scan — `xhttp_paths` is at most a few entries
/// in any realistic deployment, and the cost is dominated by the
/// per-request work that follows.
/// If `path` is `<base>/<token>` with `base` present in BOTH the tcp and udp
/// path sets (a combined WS base), returns the base and the tcp/udp kind the
/// token's first character encodes. The axum router handles this split via a
/// `/{token}` route shape; h3 matches CONNECT paths by hand, so it decodes
/// the segment here.
fn combined_ws_h3_base(
    path: &str,
    tcp_paths: &std::collections::BTreeSet<String>,
    udp_paths: &std::collections::BTreeSet<String>,
) -> Option<(String, SsPathKind)> {
    let (base, token) = path.rsplit_once('/')?;
    if base.is_empty() || token.is_empty() {
        return None;
    }
    (tcp_paths.contains(base) && udp_paths.contains(base))
        .then(|| (base.to_owned(), decode_kind(token)))
}

/// Resolves the XHTTP route serving `base` from the *live* route snapshot, the
/// same way the CONNECT branches below and the axum-side `resolve_route` do. A
/// control-plane mutation (block / delete / password change) republishes the
/// whole `RouteRegistry`, so reading it per request is what makes the mutation
/// take effect without a restart. The set of known base paths stays frozen per
/// listener (`ctx.xhttp_paths`) — h3 path registration is startup-time — but the
/// route record behind a path must never be.
///
/// The h3 side carries no per-path `XhttpAppProtocol`, so which table owns the
/// base decides the protocol; a base present in both SS tables is a combined
/// path and the hidden tcp/udp bit is decoded from the session id.
fn resolve_xhttp_h3_route(
    routes: &RoutesSnapshot,
    base: &str,
    session_id: Option<&str>,
) -> Option<XhttpRoute> {
    let routes_snap = routes.load();
    let route = if routes_snap.xhttp_ss.contains_key(base)
        && routes_snap.xhttp_ss_udp.contains_key(base)
    {
        // Combined SS path (base in both tables): decode the hidden tcp/udp bit
        // from the session id, mirroring the axum `resolve_route`. A missing /
        // non-encoding id defaults to tcp.
        match session_id.map(decode_kind).unwrap_or(SsPathKind::Tcp) {
            SsPathKind::Tcp => routes_snap.xhttp_ss.get(base).cloned().map(XhttpRoute::Ss),
            SsPathKind::Udp => routes_snap.xhttp_ss_udp.get(base).cloned().map(XhttpRoute::SsUdp),
        }
    } else {
        routes_snap
            .xhttp_vless
            .get(base)
            .cloned()
            .map(XhttpRoute::Vless)
            .or_else(|| routes_snap.xhttp_ss.get(base).cloned().map(XhttpRoute::Ss))
            .or_else(|| routes_snap.xhttp_ss_udp.get(base).cloned().map(XhttpRoute::SsUdp))
    };
    drop(routes_snap);
    route
}

fn match_xhttp_path(
    path: &str,
    xhttp_paths: &std::collections::BTreeSet<String>,
) -> Option<(std::sync::Arc<str>, Option<String>, Option<u64>)> {
    for base in xhttp_paths {
        let Some(rest) = path.strip_prefix(base.as_str()) else { continue };
        if rest.is_empty() || rest == "/" {
            // `<base>` or `<base>/` — sessionless stream-one shape.
            return Some((std::sync::Arc::from(base.as_str()), None, None));
        }
        let Some(rest) = rest.strip_prefix('/') else { continue };
        if rest.is_empty() {
            continue;
        }
        match rest.split_once('/') {
            None => {
                // `<base>/<id>` — single segment after base.
                return Some((std::sync::Arc::from(base.as_str()), Some(rest.to_owned()), None));
            },
            Some((id, tail)) => {
                // `<base>/<id>/<seq>` — `seq` must be a non-empty
                // u64 with no further path segments. Anything else
                // means the URL is not an XHTTP one and the caller
                // should fall through to 404 / fallback.
                if id.is_empty() || tail.is_empty() || tail.contains('/') {
                    continue;
                }
                let Ok(seq) = tail.parse::<u64>() else { continue };
                return Some((std::sync::Arc::from(base.as_str()), Some(id.to_owned()), Some(seq)));
            },
        }
    }
    None
}

pub(in crate::server) fn h3_http_response(
    auth: &crate::server::state::AuthPolicy,
    peer_ip: std::net::IpAddr,
    method: &Method,
    path: &str,
    headers: &axum::http::HeaderMap,
) -> http::Response<()> {
    if path != "/" || !auth.http_root_auth || !(method == Method::GET || method == Method::HEAD) {
        return build_not_found_response(());
    }

    let cookie_attempts = parse_failed_root_auth_attempts(headers);
    let server_attempts = auth.rate_limiter.failed_attempts(peer_ip);
    let current_attempts = cookie_attempts.max(server_attempts);

    if current_attempts >= ROOT_HTTP_AUTH_MAX_FAILURES {
        return build_root_http_auth_forbidden_response(());
    }

    let users_snap = auth.users.load();
    match parse_root_http_auth_password(headers) {
        Some(password) if password_matches_any_user(users_snap.0.as_ref(), &password) => {
            auth.rate_limiter.reset(peer_ip);
            build_root_http_auth_success_response(())
        },
        Some(_) => {
            let failed_attempts = auth.rate_limiter.record_failure(peer_ip, cookie_attempts);
            if failed_attempts >= ROOT_HTTP_AUTH_MAX_FAILURES {
                build_root_http_auth_forbidden_response(())
            } else {
                build_root_http_auth_challenge_response(
                    failed_attempts,
                    auth.http_root_realm.as_ref(),
                    (),
                )
            }
        },
        None => build_root_http_auth_challenge_response(
            current_attempts,
            auth.http_root_realm.as_ref(),
            (),
        ),
    }
}

#[cfg(test)]
#[path = "tests/http.rs"]
mod tests;
