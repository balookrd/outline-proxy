use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use futures_util::StreamExt;
use tracing::{debug, info, warn};

use outline_metrics as metrics;
use outline_transport::{
    SessionId, TcpReader, TcpShadowsocksReader, TcpShadowsocksWriter, TcpWriter,
    UplinkConnectionBinding, UpstreamTransportGuard,
};
use outline_uplink::UplinkTransport;
use outline_uplink::{TransportKind, UplinkCandidate, UplinkManager, WireAttempt};
use socks5_proto::TargetAddr;

/// A TUN TCP flow's freshly-established upstream: the uplink it landed on, the
/// transport halves, and the Session ID the server minted for **this flow**.
///
/// The id is per-flow, never per-uplink: on a resume hit the server ignores the
/// handshake target and re-attaches whatever upstream is parked under the id, so
/// one flow presenting another's id would be spliced onto that flow's
/// destination. It travels with the halves it was issued alongside so it cannot
/// drift apart from them. `None` against a server without resumption.
pub(super) struct ConnectedTunTcpUplink {
    pub(super) candidate: UplinkCandidate,
    pub(super) writer: TcpWriter,
    pub(super) reader: TcpReader,
    pub(super) session_id: Option<SessionId>,
}

pub(super) async fn select_tcp_candidate_and_connect(
    uplinks: &UplinkManager,
    target: &TargetAddr,
    client: Option<&str>,
) -> Result<ConnectedTunTcpUplink> {
    let mut last_error = None;
    let mut failed_uplink = None::<String>;
    let strict_transport = uplinks.strict_active_uplink_for(TransportKind::Tcp);
    let mut tried_indexes = std::collections::HashSet::new();
    loop {
        let candidates = uplinks.tcp_candidates_for(target, client).await;
        if candidates.is_empty() {
            let cooldowns = uplinks.tcp_cooldown_debug_summary().await;
            warn!(
                remote = %target,
                tcp_uplinks = cooldowns.join("; "),
                "dropping TUN TCP flow because all TCP uplinks are in cooldown or unavailable"
            );
            return Err(anyhow!("all TCP uplinks are in cooldown or unavailable for TUN flow"));
        }

        let iter = if strict_transport {
            candidates.into_iter().take(1).collect::<Vec<_>>()
        } else {
            candidates
        };
        let mut progressed = false;
        for candidate in iter {
            if strict_transport && !tried_indexes.insert(candidate.index) {
                continue;
            }
            progressed = true;
            match connect_tcp_uplink(uplinks, &candidate, target).await {
                Ok((writer, reader, session_id)) => {
                    if failed_uplink.is_some() {
                        uplinks
                            .confirm_runtime_failover_uplink_for(
                                TransportKind::Tcp,
                                Some(target),
                                client,
                                candidate.index,
                            )
                            .await;
                    } else {
                        uplinks
                            .confirm_selected_uplink_for(
                                TransportKind::Tcp,
                                Some(target),
                                client,
                                candidate.index,
                            )
                            .await;
                    }
                    if let Some(from_uplink) = failed_uplink.take() {
                        metrics::record_failover(
                            "tcp",
                            uplinks.group_name(),
                            &from_uplink,
                            &candidate.uplink.name,
                        );
                        info!(
                            from_uplink,
                            to_uplink = %candidate.uplink.name,
                            remote = %target,
                            "runtime TCP failover activated for TUN flow"
                        );
                    }
                    return Ok(ConnectedTunTcpUplink { candidate, writer, reader, session_id });
                },
                Err(error) => {
                    uplinks
                        .report_runtime_failure(candidate.index, TransportKind::Tcp, &error)
                        .await;
                    if failed_uplink.is_none() {
                        failed_uplink = Some(candidate.uplink.name.clone());
                    }
                    last_error = Some(format!("{}: {error:#}", candidate.uplink.name));
                },
            }
        }
        if !strict_transport || !progressed {
            break;
        }
    }

    Err(anyhow!(
        "all TCP uplinks failed for TUN flow: {}",
        last_error.unwrap_or_else(|| "no uplinks available".to_string())
    ))
}

/// Re-dials `candidate` to migrate a flow whose carrier died, presenting **this
/// flow's own** Session ID so the server re-attaches the upstream it parked
/// rather than opening a fresh one to the destination.
///
/// Unlike every other dial in this file it advertises the resume replay
/// protocols — Ack-Prefix (v1) always, Symmetric Downlink Replay (v2) when the
/// group enables it — so that on a **hit** the server tells us exactly how many
/// uplink bytes it forwarded (`up_acked`) and hands back the downstream slice we
/// never saw. Those frames are also the only proof of a hit the client gets: the
/// capability echo on the upgrade response says the server *would* emit them,
/// not that it did, because it echoes the capability even on a miss. The caller
/// treats "no v1 frame" as a miss and tears the flow down.
///
/// Never served from the warm-standby pool: a pooled carrier already completed
/// its upgrade under a Session ID of its own, and resume is a property of the
/// handshake — it can only be requested by a dial we make ourselves.
pub(super) async fn redial_tcp_uplink_for_migration(
    uplinks: &UplinkManager,
    candidate: &UplinkCandidate,
    target: &TargetAddr,
    resume_request: SessionId,
    client_acked_offset: u64,
    symmetric_replay: bool,
    wire_override: Option<u8>,
) -> Result<(TcpWriter, TcpReader, Option<SessionId>)> {
    // Padding scope wraps the dial *and* the transport build — see
    // `connect_tcp_uplink` for why the scope cannot stop at the dial.
    let (writer, reader, session_id) = outline_uplink::dial::with_uplink_padding_scope(
        &candidate.uplink,
        redial_tcp_uplink_for_migration_inner(
            uplinks,
            candidate,
            target,
            resume_request,
            client_acked_offset,
            symmetric_replay,
            wire_override,
        ),
    )
    .await?;
    let reader = install_throttle_handle(uplinks, candidate, reader);
    Ok((writer, reader, session_id))
}

/// Resolves and redials **the uplink's current active wire** — not always its
/// primary — mirroring the fresh-dial path's wire selection
/// (`connect_tcp_uplink_inner`). Deliberately not "the wire this flow was
/// riding": no per-flow wire memory exists (the fresh path discards the wire it
/// landed on), so the redial follows whatever wire the uplink's state machine
/// points at right now, which may differ from the one the dying carrier used.
/// Gated by `tun_wire_dial`: with the gate off this always dials wire 0,
/// exactly as it did before wire support existed.
/// `active_wire` is not provably 0 on a gate-off node even so (the
/// fallback-wire prober, the shuffle timer's `rotate_active_wire`, and the
/// SOCKS ingress can all move it independently of this ingress's own gate),
/// which is why the read below is itself gated rather than trusted bare.
///
/// A wire change here can change proxy protocol (VLESS <-> SS mid-flow): the
/// server permits cross-protocol session resume on the byte-stream path, so
/// no client-side gate against *that* is needed.
///
/// The `is_ws_family` check below establishes that this wire's proxy protocol
/// is one the migration dial knows how to speak (SS or VLESS) — today that is
/// every `UplinkTransport` variant, so it rejects nothing and is kept as the
/// guard that will start rejecting when a non-WS-family protocol is added
/// rather than letting one through silently. It is **not** what keeps an
/// XHTTP carrier out: the carrier (`ws_h*` versus `xhttp_h*`) is a property of
/// the wire's `TransportMode`, which this predicate does not read.
///
/// **One wire, no cascade.** Unlike the fresh path this does *not* go through
/// `dial_over_wires`: it resolves exactly one wire, dials it, and fails the
/// migration if that dial fails — no sibling wire is tried and no
/// `record_wire_outcome` is filed. That is deliberate. A migration is rescuing
/// a live flow whose upstream is parked under a Session ID, and only a wire of
/// this same uplink can re-attach it; cascading here would spend the rescue
/// budget dialing carriers while the flow's ack clock runs out, and the caller
/// already treats a failed migration as "tear the flow down" (the pre-wire
/// behaviour). The visible consequence, gate-on only: when the active wire has
/// no TCP URL the migration hard-fails instead of degrading to wire 0.
async fn redial_tcp_uplink_for_migration_inner(
    uplinks: &UplinkManager,
    candidate: &UplinkCandidate,
    target: &TargetAddr,
    resume_request: SessionId,
    client_acked_offset: u64,
    symmetric_replay: bool,
    wire_override: Option<u8>,
) -> Result<(TcpWriter, TcpReader, Option<SessionId>)> {
    let keepalive_interval = uplinks.load_balancing().tcp_ws_keepalive_interval;
    let wire = wire_override.unwrap_or_else(|| {
        if uplinks.load_balancing().tun_wire_dial {
            uplinks.active_wire(candidate.index, TransportKind::Tcp)
        } else {
            0
        }
    });
    // Wire 0 is projected infallibly: every uplink has a primary, so routing it
    // through the fallible `of()` produced a "has no wire 0" arm that cannot be
    // reached — and it was the *only* arm a gate-off node could ever take, which
    // made the error text read as if wire support had introduced a new failure
    // mode there. A missing wire is only possible gate-on, when `active_wire`
    // points past a chain a config reload has shrunk, and the message now says
    // exactly that.
    let spec = match wire {
        0 => outline_uplink::WireSpec::from_uplink(&candidate.uplink),
        w => outline_uplink::WireSpec::of(&candidate.uplink, w).ok_or_else(|| {
            anyhow!(
                "uplink {} has no wire {w}: the active wire points past the configured \
                 fallback chain",
                candidate.uplink.name,
            )
        })?,
    };
    if spec.transport == UplinkTransport::Owf {
        let (writer, reader) = uplinks
            .connect_owf_tcp_migrate_on_wire(candidate, wire, resume_request, client_acked_offset)
            .await?;
        let binding = tun_tcp_binding(uplinks, spec.name);
        let lifetime = UpstreamTransportGuard::new_with_uplink("tun_tcp_migrate", "tcp", binding);
        let writer = match writer {
            TcpWriter::Owf(w) => TcpWriter::Owf(w.with_lifetime(Arc::clone(&lifetime))),
            other => other,
        };
        let reader = match reader {
            TcpReader::Owf(r) => TcpReader::Owf(r.with_lifetime(lifetime)),
            other => other,
        };
        return Ok((writer, reader, None));
    }
    if !spec.is_ws_family() {
        bail!(
            "carrier migration needs a WS-family or OWF wire; uplink {} wire {} \
             uses transport {:?}",
            spec.name,
            wire,
            spec.transport,
        );
    }
    // The migrate-* dials ask for the configured carrier rather than the
    // capped one: the carrier death we are recovering from has just capped
    // this uplink's mode (h3 -> h2), and a flow handed the capped carrier
    // keeps it for the rest of its life. See
    // `connect_tcp_ws_migrate_with_ack_prefix`.
    let ws = if symmetric_replay {
        uplinks
            .connect_tcp_ws_migrate_with_symmetric_replay_on_wire(
                candidate,
                wire,
                "tun_tcp_migrate",
                Some(resume_request),
                client_acked_offset,
            )
            .await?
    } else {
        uplinks
            .connect_tcp_ws_migrate_with_ack_prefix_on_wire(
                candidate,
                wire,
                "tun_tcp_migrate",
                Some(resume_request),
            )
            .await?
    };
    let binding = tun_tcp_binding(uplinks, &candidate.uplink.name);
    do_tcp_ss_setup(ws, &spec, target, keepalive_interval, binding, true).await
}

async fn connect_tcp_uplink(
    uplinks: &UplinkManager,
    candidate: &UplinkCandidate,
    target: &TargetAddr,
) -> Result<(TcpWriter, TcpReader, Option<SessionId>)> {
    // Scope the per-uplink padding override over the whole dial + build. The
    // transport reads `effective_carrier_padding` when it splits/spawns the
    // writer (`do_tcp_ss_setup` / `vless_tcp_pair_from_ws`), which runs AFTER
    // the dial future returns — so the scope must wrap this entire call, not
    // just the dial (the manager's `dial_in_uplink_scope` covers only the dial:
    // enough for the TLS fingerprint, not for padding). Without this the hot
    // path falls back to the global `[padding] enabled` default, so a padded
    // per-uplink dials plain and the padded server path drops it while the
    // (correctly scoped) probe stays green. Mirrors the SOCKS path in
    // `outline-client`'s `proxy/tcp/failover.rs::connect_tcp_uplink`.
    let (writer, reader, session_id) = outline_uplink::dial::with_uplink_padding_scope(
        &candidate.uplink,
        connect_tcp_uplink_inner(uplinks, candidate, target),
    )
    .await?;
    let reader = install_throttle_handle(uplinks, candidate, reader);
    Ok((writer, reader, session_id))
}

/// Install the carrier control-signal handler so a server downstream-throttle
/// notice on this carrier penalises the uplink and migrates traffic away. No-op
/// (handle is `None`) unless the client opted in; ignored by every
/// non-VLESS-over-WS reader.
fn install_throttle_handle(
    uplinks: &UplinkManager,
    candidate: &UplinkCandidate,
    reader: TcpReader,
) -> TcpReader {
    match outline_uplink::dial::throttle_handle(uplinks, candidate.index, TransportKind::Tcp) {
        Some(handle) => reader.with_throttle_handle(handle),
        None => reader,
    }
}

async fn connect_tcp_uplink_inner(
    uplinks: &UplinkManager,
    candidate: &UplinkCandidate,
    target: &TargetAddr,
) -> Result<(TcpWriter, TcpReader, Option<SessionId>)> {
    let keepalive_interval = uplinks.load_balancing().tcp_ws_keepalive_interval;
    // The TUN ingress's wire support is what ships gated; the helper itself
    // stays neutral so the SOCKS path keeps the chain it has always had.
    let wires_enabled = uplinks.load_balancing().tun_wire_dial;

    let (built, _wire) = uplinks
        .dial_over_wires(candidate, TransportKind::Tcp, wires_enabled, |wire| async move {
            // Credentials come from the wire being dialed, not from the
            // parent: an SS fallback behind a VLESS primary must be set up
            // with its own family, cipher and password.
            let spec = outline_uplink::WireSpec::of(&candidate.uplink, wire)
                .ok_or_else(|| anyhow!("uplink {} has no wire {wire}", candidate.uplink.name))?;

            // A wire with no TCP path is not a broken wire — it was never
            // dialable on this plane, so it must not move the wire state
            // machine. Mirrors the UDP twin's `supports_udp` skip
            // (`udp/lifecycle.rs`); charging it as a failure taught the
            // liveness weights that a perfectly healthy UDP-only wire is
            // failing, and on `shuffle_wires` it burned a round slot too.
            //
            // Gated on `wires_enabled`, not on `wire == 0`, for the same reason
            // the UDP twin is: with the gate off `dial_over_wires` only ever
            // asks for wire 0, and that call must still reach
            // `connect_tcp_ws_fresh_on_wire` and fail with its own "missing tcp
            // dial URL" text — swapping it for `dial_over_wires`'s generic "no
            // wires configured" would change a production metric label on a
            // node this flag promises to leave inert.
            if wires_enabled && !spec.supports_tcp() {
                return Ok(WireAttempt::NotApplicable);
            }

            if spec.transport == UplinkTransport::Owf {
                let (writer, reader) =
                    uplinks.connect_owf_tcp_on_wire(candidate, wire, target).await?;
                let binding = tun_tcp_binding(uplinks, &candidate.uplink.name);
                let lifetime = UpstreamTransportGuard::new_with_uplink("tun_tcp", "tcp", binding);
                return Ok(WireAttempt::Built((
                    TcpWriter::Owf(writer.with_lifetime(Arc::clone(&lifetime))),
                    TcpReader::Owf(reader.with_lifetime(lifetime)),
                    None,
                )));
            }

            // Variant A: a warm-standby connection. The pool follows the
            // active wire, so `try_take_tcp_standby` answers `None` on its
            // own for any wire it is not currently prewarming — no guard
            // needed here. If the popped entry turns out to be stale (fails
            // before any server bytes arrive) discard it silently and fall
            // through to a fresh dial, without recording a runtime failure.
            if let Some(ws) = uplinks.try_take_tcp_standby(candidate, wire).await {
                let binding = tun_tcp_binding(uplinks, &candidate.uplink.name);
                match do_tcp_ss_setup(ws, &spec, target, keepalive_interval, binding, false).await {
                    Ok(v) => return Ok(WireAttempt::Built(v)),
                    Err(e) => {
                        debug!(
                            uplink = %candidate.uplink.name,
                            error = %format!("{e:#}"),
                            "stale standby TCP pool connection, retrying with fresh dial"
                        );
                    },
                }
            }

            let ws = uplinks
                .connect_tcp_ws_fresh_on_wire(candidate, wire, "tun_tcp")
                .await?;
            let binding = tun_tcp_binding(uplinks, &candidate.uplink.name);
            do_tcp_ss_setup(ws, &spec, target, keepalive_interval, binding, false)
                .await
                .map(WireAttempt::Built)
        })
        .await?;

    Ok(built)
}

fn tun_tcp_binding(uplinks: &UplinkManager, uplink_name: &str) -> UplinkConnectionBinding {
    UplinkConnectionBinding::new(uplinks.group_name(), "tcp", uplink_name)
}

async fn do_tcp_ss_setup(
    carrier_stream: outline_transport::TransportStream,
    wire: &outline_uplink::WireSpec<'_>,
    target: &TargetAddr,
    keepalive_interval: Option<std::time::Duration>,
    binding: UplinkConnectionBinding,
    // Whether this dial presented a Session ID, i.e. whether a resume *hit* was
    // even possible. The server echoes the capability whenever it understands
    // it — including on a fresh dial, which now advertises so the downlink ring
    // starts filling from byte 0 — but it emits the control frames only after a
    // hit. Expecting a frame on a dial that could not hit would consume a prefix
    // that was never sent and desynchronise the stream on its first byte.
    resume_was_requested: bool,
) -> Result<(TcpWriter, TcpReader, Option<SessionId>)> {
    let lifetime = UpstreamTransportGuard::new_with_uplink("tun_tcp", "tcp", binding);
    let diag = outline_transport::CarrierReadDiag {
        conn_id: None,
        mode: if carrier_stream.is_h3() {
            "h3"
        } else if carrier_stream.is_h2() {
            "h2"
        } else {
            "h1"
        },
        is_h3: carrier_stream.is_h3(),
        uplink: wire.name.to_string(),
        target: target.to_string(),
    };

    // Snapshot the resume negotiation outcome before any consume — both VLESS's
    // `vless_tcp_pair_from_ws` and SS-WS's `.split()` take ownership of the
    // underlying stream halves, after which the accessors on the enum are gone.
    //
    // `issued_session_id` is the id the server minted for THIS flow's stream;
    // the flow stores it (alongside its uplink replay ring and its
    // downstream-accepted offset) so a future carrier migration can present it
    // and have the parked upstream re-attached byte-exact.
    //
    // `ack_prefix_advertised_by_server` is `false` on the *fresh* dial and
    // deliberately so: it dials with `resume_request: None` /
    // `ack_prefix_requested: false`, and the server only emits the v1 `ORSM` /
    // v2 `ORDR` control frames on a resume HIT. Advertising a capability the
    // dial cannot honour would make the server emit frames nobody consumes. The
    // migration redial (`redial_tcp_uplink_for_migration`) is the one that opts
    // in, and these two flags are how its reader knows to expect the frames.
    let issued_session_id = carrier_stream.issued_session_id();
    let expect_ack_prefix =
        resume_was_requested && carrier_stream.ack_prefix_advertised_by_server();
    let expect_downlink_replay =
        resume_was_requested && carrier_stream.symmetric_replay_advertised_by_server();

    if wire.transport == UplinkTransport::Vless {
        let uuid = wire
            .vless_id
            .as_ref()
            .ok_or_else(|| anyhow!("uplink {} missing vless_id", wire.name))?;
        let (writer, reader) = outline_transport::vless::vless_tcp_pair_from_ws(
            carrier_stream,
            uuid,
            target,
            lifetime,
            diag,
            keepalive_interval,
        )?;
        let reader = TcpReader::Vless(reader)
            .with_expect_ack_prefix(expect_ack_prefix)
            .with_expect_downlink_replay(expect_downlink_replay);
        // NB: the VLESS writer holds its request header back until the first
        // `send_chunk`, so a migration redial must flush it before it can expect
        // the server's control frames — see `migrate.rs`.
        return Ok((TcpWriter::Vless(writer), reader, issued_session_id));
    }

    // Early-session shaping: h1/h2 only (not h3, not XHTTP packet-up); the
    // SS2022 header hold: everything but h3.
    let shape = carrier_stream.shapes_client_start();
    let hold_header = carrier_stream.holds_client_header();
    let h2_uplink = carrier_stream.caps_h2_uplink();
    let (carrier_sink, carrier_stream) = carrier_stream.split();
    let master_key = wire.cipher.derive_master_key(wire.password)?;
    let (writer, ctrl_tx) = TcpShadowsocksWriter::connect(
        carrier_sink,
        wire.cipher,
        &master_key,
        Arc::clone(&lifetime),
        shape,
        hold_header,
    )
    .await?;
    let mut writer = writer.with_h2_uplink_cap(h2_uplink);
    let request_salt = writer.request_salt();
    let reader =
        TcpShadowsocksReader::new(carrier_stream, wire.cipher, &master_key, lifetime, ctrl_tx)
            .with_request_salt(request_salt)
            .with_diag(diag)
            .with_expect_ack_prefix(expect_ack_prefix)
            .with_expect_downlink_replay(expect_downlink_replay);
    // The target header goes out on a migration redial too. The server parses it
    // off every stream, then — on a resume hit — throws it away and keeps the
    // parked target (`transport/tcp.rs`: "the target sent in this handshake is
    // intentionally ignored on a hit"). It is also what makes the server reach
    // the resume take, and so emit the control frames the migration waits for.
    writer
        .send_chunk(&target.to_wire_bytes()?)
        .await
        .context("failed to send target address")?;
    Ok((
        TcpWriter::Carrier(writer),
        TcpReader::Carrier(Box::new(reader)),
        issued_session_id,
    ))
}
