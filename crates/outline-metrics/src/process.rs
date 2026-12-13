use super::METRICS;
use crate::snapshot_types::ProcessFdSnapshot;

pub fn init() {
    let _ = METRICS.build_info.with_label_values(&[env!("CARGO_PKG_VERSION")]);
    let _ = METRICS.start_time_seconds.get();
    METRICS.bytes_total.reset();
    METRICS.udp_datagrams_total.reset();
    METRICS.udp_oversized_dropped_total.reset();
    METRICS.udp_malformed_dropped_total.reset();
    METRICS.udp_h3_datagrams_total.reset();
    METRICS.udp_h3_datagram_fallback_total.reset();
    METRICS.udp_h3_datagram_dropped_total.reset();
    METRICS.udp_h3_datagram_sessions_total.reset();
    METRICS.quic_path_mtu_bytes.reset();
    METRICS.quic_black_holes_total.reset();
    METRICS.quic_mtu_probes_lost_total.reset();
    #[cfg(feature = "tun")]
    {
        METRICS.tun_ip_fragments_total.reset();
        METRICS.tun_ip_reassemblies_total.reset();
        METRICS.tun_ip_fragment_sets_active.reset();
    }
    for kind in ["socket", "pipe", "anon_inode", "regular_file", "other"] {
        METRICS.process_fd_by_type.with_label_values(&[kind]).set(0.0);
    }
    for protocol in ["tcp", "udp"] {
        for family in ["ipv4", "ipv6"] {
            let baseline_state = if protocol == "tcp" { "established" } else { "connected" };
            METRICS
                .process_sockets_by_state
                .with_label_values(&[protocol, family, baseline_state])
                .set(0);
        }
    }
    for source in [
        "direct",
        "socks_tcp",
        "socks_udp",
        "tun_udp",
        "tun_tcp",
        "standby_tcp",
        "standby_udp",
        "probe_ws",
        "probe_http",
        "probe_dns",
        "traffic",
        "probe",
    ] {
        for mode in ["http1", "h2", "h3"] {
            METRICS
                .transport_connects_active
                .with_label_values(&[source, mode])
                .set(0);
            for result in ["started", "success", "error"] {
                let _ = METRICS
                    .transport_connects_total
                    .with_label_values(&[source, mode, result]);
            }
        }
    }
    for source in ["socks_tcp", "socks_udp", "tun_tcp", "tun_udp", "probe_http", "probe_dns"] {
        for protocol in ["tcp", "udp"] {
            METRICS
                .upstream_transports_active
                .with_label_values(&[source, protocol])
                .set(0);
            for result in ["opened", "closed"] {
                let _ = METRICS
                    .upstream_transports_total
                    .with_label_values(&[source, protocol, result]);
            }
        }
    }
    for command in ["connect", "udp_associate", "udp_in_tcp"] {
        let _ = METRICS.socks_requests_total.with_label_values(&[command]);
    }
    for direction in ["up", "down"] {
        for cause in [
            "vless_udp",
            "ss_socket",
            "socks_client",
            "socks_relay",
            "socks_direct",
            "socks_in_tcp",
        ] {
            let _ = METRICS
                .udp_oversized_dropped_total
                .with_label_values(&[direction, cause]);
        }
    }
    for cause in ["parse", "reassembly"] {
        let _ = METRICS.udp_malformed_dropped_total.with_label_values(&[cause]);
    }
    for (transport, protos) in [
        ("ws_h3", &["ss", "vless"][..]),
        ("xhttp_h3", &["ss", "vless"][..]),
        ("owf_h3", &["owf"][..]),
    ] {
        for direction in ["up", "down"] {
            for proto in protos {
                let labels = [direction, transport, *proto];
                let _ = METRICS.udp_h3_datagrams_total.with_label_values(&labels);
                let reasons: &[&str] = if direction == "up" {
                    &["unarmed", "domain", "too_large", "send_failed"]
                } else {
                    &["stream"]
                };
                for reason in reasons {
                    let _ = METRICS
                        .udp_h3_datagram_fallback_total
                        .with_label_values(&[direction, transport, *proto, reason]);
                }
            }
        }
        for state in ["negotiated", "declined"] {
            let _ = METRICS
                .udp_h3_datagram_sessions_total
                .with_label_values(&[transport, state]);
        }
        let _ = METRICS.quic_path_mtu_bytes.with_label_values(&[transport]);
        let _ = METRICS.quic_black_holes_total.with_label_values(&[transport]);
        let _ = METRICS.quic_mtu_probes_lost_total.with_label_values(&[transport]);
    }
    for reason in
        ["unknown_stream", "closed_stream", "malformed", "queue_full", "queue_stalled", "early"]
    {
        let _ = METRICS.udp_h3_datagram_dropped_total.with_label_values(&[reason]);
    }
    for protocol in ["tcp", "udp"] {
        for direction in ["up", "down"] {
            METRICS
                .bytes_total
                .with_label_values(&[
                    protocol,
                    direction,
                    super::DIRECT_GROUP_LABEL,
                    super::DIRECT_UPLINK_LABEL,
                ])
                .inc_by(0);
        }
    }
    for direction in ["up", "down"] {
        METRICS
            .udp_datagrams_total
            .with_label_values(&[direction, super::DIRECT_GROUP_LABEL, super::DIRECT_UPLINK_LABEL])
            .inc_by(0);
    }
    for protocol in ["tcp", "udp"] {
        let _ = METRICS.sessions_active.with_label_values(&[protocol]);
    }
    // `selection_mode_info` and `routing_scope_info` now carry a `group`
    // label; groups are not known at init() time, so zero-value series get
    // emitted on first snapshot render instead of here.
    #[cfg(feature = "tun")]
    {
        for result in
            ["started", "connected", "cancelled", "failed", "timeout", "discarded_closed_flow"]
        {
            let _ = METRICS.tun_tcp_async_connects_total.with_label_values(&[result]);
        }
        METRICS.tun_tcp_async_connects_active.set(0);
        for reason in ["all_uplinks_failed", "transport_error", "connect_failed", "other"] {
            let _ = METRICS.tun_udp_forward_errors_total.with_label_values(&[reason]);
        }
        for ip_family in ["ipv4", "ipv6"] {
            METRICS
                .tun_icmp_local_replies_total
                .with_label_values(&[ip_family])
                .inc_by(0);
            METRICS
                .tun_ip_fragments_total
                .with_label_values(&[ip_family])
                .inc_by(0);
            METRICS
                .tun_ip_fragment_sets_active
                .with_label_values(&[ip_family])
                .set(0);
            for result in ["success", "timeout", "overlap", "inconsistent", "resource_limit"] {
                METRICS
                    .tun_ip_reassemblies_total
                    .with_label_values(&[ip_family, result])
                    .inc_by(0);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn update_process_memory(
    rss_bytes: Option<u64>,
    virtual_bytes: Option<u64>,
    heap_bytes: Option<u64>,
    heap_allocated_bytes: Option<u64>,
    heap_free_bytes: Option<u64>,
    heap_mode: &'static str,
    open_fds: Option<u64>,
    thread_count: Option<u64>,
    fd_snapshot: Option<ProcessFdSnapshot>,
) {
    METRICS
        .process_resident_memory_bytes
        .set(rss_bytes.unwrap_or(0) as f64);
    METRICS
        .process_virtual_memory_bytes
        .set(virtual_bytes.unwrap_or(0) as f64);
    METRICS
        .process_heap_allocated_bytes
        .set(heap_allocated_bytes.unwrap_or(0) as f64);
    // Published only when the allocator itself reported them; the estimating
    // sampler passes `None` and these stay at zero, which reads as "no data"
    // rather than as a heap with nothing free in it.
    METRICS
        .process_heap_resident_bytes
        .set(heap_bytes.unwrap_or(0) as f64);
    METRICS
        .process_heap_free_bytes
        .set(heap_free_bytes.unwrap_or(0) as f64);
    for mode in ["exact", "estimated", "unavailable"] {
        METRICS
            .process_heap_mode_info
            .with_label_values(&[mode])
            .set(if mode == heap_mode { 1 } else { 0 });
    }
    METRICS.process_open_fds.set(open_fds.unwrap_or(0) as f64);
    METRICS.process_threads.set(thread_count.unwrap_or(0) as f64);
    let snapshot = fd_snapshot.unwrap_or_default();
    METRICS
        .process_fd_by_type
        .with_label_values(&["socket"])
        .set(snapshot.sockets as f64);
    METRICS
        .process_fd_by_type
        .with_label_values(&["pipe"])
        .set(snapshot.pipes as f64);
    METRICS
        .process_fd_by_type
        .with_label_values(&["anon_inode"])
        .set(snapshot.anon_inodes as f64);
    METRICS
        .process_fd_by_type
        .with_label_values(&["regular_file"])
        .set(snapshot.regular_files as f64);
    METRICS
        .process_fd_by_type
        .with_label_values(&["other"])
        .set(snapshot.other as f64);
    if let Some(states) = snapshot.socket_states.as_ref() {
        // Reset to drop label series whose count dropped to zero (e.g. last
        // CLOSE_WAIT closed since previous sample). Then re-emit observed rows
        // plus the always-present zero baseline so panels stay continuous.
        METRICS.process_sockets_by_state.reset();
        for protocol in ["tcp", "udp"] {
            for family in ["ipv4", "ipv6"] {
                let baseline_state = if protocol == "tcp" { "established" } else { "connected" };
                METRICS
                    .process_sockets_by_state
                    .with_label_values(&[protocol, family, baseline_state])
                    .set(0);
            }
        }
        for entry in states {
            METRICS
                .process_sockets_by_state
                .with_label_values(&[entry.protocol, entry.family, entry.state])
                .set(i64::try_from(entry.count).unwrap_or(i64::MAX));
        }
    }
}
