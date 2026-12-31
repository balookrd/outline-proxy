use std::path::Path;
use std::time::Duration;

#[cfg(not(windows))]
use anyhow::anyhow;
use anyhow::{Context, Result, bail};

use outline_tun::{TunConfig, TunTcpConfig};

use super::super::args::Args;
use super::super::schema::TunSection;

pub(super) fn load_tun_config(
    tun: Option<&TunSection>,
    args: &Args,
    config_dir: &Path,
) -> Result<Option<TunConfig>> {
    let path = args
        .tun_path
        .clone()
        .or_else(|| tun.and_then(|section| section.path.clone()));
    let name = args
        .tun_name
        .clone()
        .or_else(|| tun.and_then(|section| section.name.clone()));
    let mtu = args
        .tun_mtu
        .or_else(|| tun.and_then(|section| section.mtu))
        .unwrap_or(1500);
    let max_flows = tun.and_then(|section| section.max_flows).unwrap_or(4096);
    // Tunnelled flows own a carrier each and cost ~28× a direct flow's socket
    // (0.279 MiB vs 0.010 MiB measured against a plain `ws://` upstream; more
    // with TLS/H3). `max_flows` prices both alike, so it is not the ceiling
    // that binds first on a memory-capped host — the cgroup is, and its
    // `MemoryHigh` throttle wedges the runtime rather than failing fast.
    // Default off so the limit stays an explicit operator decision.
    let max_carrier_flows = tun.and_then(|section| section.max_carrier_flows).unwrap_or(0);
    let idle_timeout =
        Duration::from_secs(tun.and_then(|section| section.idle_timeout_secs).unwrap_or(300));
    // Shared TCP+UDP admission gate on concurrent upstream dials: a flow burst
    // dials one carrier handshake per flow, and 141-at-once is what livelocked
    // a 1 GiB host on 2026-07-18. 32 keeps a burst handshaking in fast waves
    // without bounding steady-state flow concurrency. 0 = no gate.
    let max_concurrent_upstream_dials = tun
        .and_then(|section| section.max_concurrent_upstream_dials)
        .unwrap_or(32);

    if path.is_none() && name.is_none() {
        return Ok(None);
    }

    #[cfg(windows)]
    let path = path.unwrap_or_else(|| std::path::PathBuf::from("wintun"));
    #[cfg(not(windows))]
    let path =
        path.ok_or_else(|| anyhow!("missing tun.path: set it in config.toml or pass --tun-path"))?;

    if mtu < 1280 {
        bail!("tun mtu must be at least 1280");
    }
    if max_flows == 0 {
        bail!("tun max_flows must be greater than zero");
    }
    // A cap above `max_flows` can never bind — the flow table stops growing
    // first — so it is a config mistake worth naming rather than silently
    // clamping.
    if max_carrier_flows > max_flows {
        bail!(
            "tun max_carrier_flows ({max_carrier_flows}) must not exceed tun max_flows \
             ({max_flows}); it caps the tunnelled subset of that table"
        );
    }
    if idle_timeout < Duration::from_secs(5) {
        bail!("tun idle_timeout_secs must be at least 5");
    }

    let file_poll =
        Duration::from_secs(tun.and_then(|section| section.file_poll_secs).unwrap_or(60));

    let mut sniff_override_include_files = Vec::new();
    if let Some(p) = tun.and_then(|s| s.sniff_override_include_file.as_deref()) {
        sniff_override_include_files.push(super::routing::resolve_config_path(p, config_dir)?);
    }
    if let Some(files) = tun.and_then(|s| s.sniff_override_include_files.as_deref()) {
        for p in files {
            sniff_override_include_files.push(super::routing::resolve_config_path(p, config_dir)?);
        }
    }
    let sniff_override_inline_include =
        tun.and_then(|s| s.sniff_override_include.clone()).unwrap_or_default();

    let mut sniff_override_exclude_files = Vec::new();
    if let Some(p) = tun.and_then(|s| s.sniff_override_exclude_file.as_deref()) {
        sniff_override_exclude_files.push(super::routing::resolve_config_path(p, config_dir)?);
    }
    if let Some(files) = tun.and_then(|s| s.sniff_override_exclude_files.as_deref()) {
        for p in files {
            sniff_override_exclude_files.push(super::routing::resolve_config_path(p, config_dir)?);
        }
    }
    let sniff_override_inline_exclude =
        tun.and_then(|s| s.sniff_override_exclude.clone()).unwrap_or_default();

    let initial_include = outline_tun::reload_domain_suffixes_from_files(
        &sniff_override_include_files,
        &sniff_override_inline_include,
    )
    .with_context(|| "failed to load sniff_override_include domains")?;

    let initial_exclude = outline_tun::reload_domain_suffixes_from_files(
        &sniff_override_exclude_files,
        &sniff_override_inline_exclude,
    )
    .with_context(|| "failed to load sniff_override_exclude domains")?;

    let sniff_override_include =
        std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(initial_include));
    let sniff_override_exclude =
        std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(initial_exclude));

    let tcp_section = tun.and_then(|section| section.tcp.as_ref());
    // `route_by_sni` is a top-level `[tun]` flag but is consumed by both the UDP
    // engine (via `TunConfig`) and the TCP engine (via `TunTcpConfig`), so it is
    // read once here and copied into both. `tcp_sniffing` is hoisted so the
    // route_by_sni validation below can see whether the TCP SNI source is on.
    let tcp_sniffing = tcp_section.and_then(|section| section.sniffing).unwrap_or(true);
    let route_by_sni = tun.and_then(|section| section.route_by_sni).unwrap_or(false);
    let tcp = TunTcpConfig {
        connect_timeout: Duration::from_secs(
            tcp_section
                .and_then(|section| section.connect_timeout_secs)
                .unwrap_or(10),
        ),
        handshake_timeout: Duration::from_secs(
            tcp_section
                .and_then(|section| section.handshake_timeout_secs)
                .unwrap_or(15),
        ),
        half_close_timeout: Duration::from_secs(
            tcp_section
                .and_then(|section| section.half_close_timeout_secs)
                .unwrap_or(60),
        ),
        // Per-flow downlink buffer soft limit. Downlink backpressure parks the
        // buffer here for the whole of a slow bulk download, so this is roughly
        // the committed RAM per saturated flow; the hard limit is
        // `backlog_hard_limit_multiplier`× it, so worst-case RSS is about
        // `max_flows × this × multiplier`. 2 MiB comfortably covers a fast
        // last-mile BDP (e.g. ~800 Mbit × 20 ms ≈ 2 MB) while keeping that
        // ceiling in check; raise it only for a high-bandwidth *and*
        // high-latency client link that cannot keep the pipe full otherwise.
        max_pending_server_bytes: tcp_section
            .and_then(|section| section.max_pending_server_bytes)
            .unwrap_or(2_097_152),
        // Engine-wide cap on Σ pending downlink bytes across all flows. The
        // per-flow soft limit above bounds one download; a burst of concurrent
        // ones legally holds N× it — the 2026-07-18 incident: ~141 flows in 2 s
        // on a 1 GiB host outran kernel reclaim and livelocked the box. Over
        // the budget, every reader parks (same backpressure gate, no aborts)
        // until client ACKs drain the queues. 0 (default) disables.
        pending_server_budget_bytes: tcp_section
            .and_then(|section| section.pending_server_budget_bytes)
            .unwrap_or(0),
        backlog_abort_grace: Duration::from_secs(
            tcp_section
                .and_then(|section| section.backlog_abort_grace_secs)
                .unwrap_or(3),
        ),
        backlog_hard_limit_multiplier: tcp_section
            .and_then(|section| section.backlog_hard_limit_multiplier)
            .unwrap_or(2),
        backlog_no_progress_abort: Duration::from_secs(
            tcp_section
                .and_then(|section| section.backlog_no_progress_abort_secs)
                .unwrap_or(8),
        ),
        max_buffered_client_segments: tcp_section
            .and_then(|section| section.max_buffered_client_segments)
            .unwrap_or(4096),
        max_buffered_client_bytes: tcp_section
            .and_then(|section| section.max_buffered_client_bytes)
            .unwrap_or(2_097_152),
        // Uplink receive-window auto-tuning: a new flow advertises this much
        // from the SYN-ACK and grows toward `max_buffered_client_bytes` as its
        // bytes actually drain upstream. Bounds what a burst of still-dialling
        // flows can buffer (N × 64 KiB instead of N × 2 MiB — the 2026-07-18
        // livelock scale). 0 = start at the full window (pre-tuning
        // behaviour).
        initial_receive_window_bytes: tcp_section
            .and_then(|section| section.initial_receive_window_bytes)
            .unwrap_or(65_536),
        max_retransmits: tcp_section.and_then(|section| section.max_retransmits).unwrap_or(12),
        downlink_max_rate_bps: tcp_section
            .and_then(|section| section.downlink_max_mbit)
            .map(|mbit| mbit.saturating_mul(1_000_000) / 8)
            .unwrap_or(0),
        keepalive_idle: tcp_section
            .and_then(|section| section.keepalive_idle_secs)
            .map(Duration::from_secs),
        keepalive_interval: Duration::from_secs(
            tcp_section
                .and_then(|section| section.keepalive_interval_secs)
                .unwrap_or(30),
        ),
        keepalive_max_probes: tcp_section
            .and_then(|section| section.keepalive_max_probes)
            .unwrap_or(6),
        sniffing: tcp_sniffing,
        sniff_timeout: Duration::from_millis(
            tcp_section
                .and_then(|section| section.sniff_timeout_ms)
                .unwrap_or(300),
        ),
        sniff_override_include: sniff_override_include.clone(),
        sniff_override_exclude: sniff_override_exclude.clone(),
        sniff_direct_reresolve: tcp_section
            .and_then(|section| section.sniff_direct_reresolve)
            .unwrap_or(false),
        route_by_sni,
        // Default on: it costs nothing where it cannot help (a server without
        // resumption never issues a Session ID, so those flows are not even
        // eligible) and it only ever engages on a confirmed resume hit.
        carrier_migration: tcp_section
            .and_then(|section| section.carrier_migration)
            .unwrap_or(true),
    };
    if tcp.connect_timeout < Duration::from_secs(1) {
        bail!("tun.tcp.connect_timeout_secs must be at least 1");
    }
    if tcp.handshake_timeout < Duration::from_secs(1) {
        bail!("tun.tcp.handshake_timeout_secs must be at least 1");
    }
    if tcp.half_close_timeout < Duration::from_secs(1) {
        bail!("tun.tcp.half_close_timeout_secs must be at least 1");
    }
    if tcp.max_pending_server_bytes < 16_384 {
        bail!("tun.tcp.max_pending_server_bytes must be at least 16384");
    }
    if tcp.backlog_abort_grace < Duration::from_secs(1) {
        bail!("tun.tcp.backlog_abort_grace_secs must be at least 1");
    }
    if tcp.backlog_hard_limit_multiplier < 2 {
        bail!("tun.tcp.backlog_hard_limit_multiplier must be at least 2");
    }
    if tcp.backlog_no_progress_abort < Duration::from_secs(1) {
        bail!("tun.tcp.backlog_no_progress_abort_secs must be at least 1");
    }
    if tcp.max_buffered_client_segments == 0 {
        bail!("tun.tcp.max_buffered_client_segments must be greater than zero");
    }
    if tcp.max_buffered_client_bytes < 16_384 {
        bail!("tun.tcp.max_buffered_client_bytes must be at least 16384");
    }
    if tcp.max_buffered_client_bytes > 4_194_304 {
        bail!("tun.tcp.max_buffered_client_bytes must be at most 4194304");
    }
    if tcp.initial_receive_window_bytes != 0 && tcp.initial_receive_window_bytes < 16_384 {
        bail!("tun.tcp.initial_receive_window_bytes must be 0 (disabled) or at least 16384");
    }
    if tcp.max_retransmits == 0 {
        bail!("tun.tcp.max_retransmits must be greater than zero");
    }
    if tcp.sniffing && tcp.sniff_timeout < Duration::from_millis(10) {
        bail!("tun.tcp.sniff_timeout_ms must be at least 10 when sniffing is enabled");
    }
    if let Some(idle) = tcp.keepalive_idle {
        if idle < Duration::from_secs(5) {
            bail!("tun.tcp.keepalive_idle_secs must be at least 5");
        }
        if tcp.keepalive_interval < Duration::from_secs(1) {
            bail!("tun.tcp.keepalive_interval_secs must be at least 1");
        }
        if tcp.keepalive_max_probes == 0 {
            bail!("tun.tcp.keepalive_max_probes must be greater than zero");
        }
    }

    #[cfg(target_os = "linux")]
    if name.is_none() {
        bail!("missing tun.name: Linux TUN attach requires --tun-name or [tun].name");
    }

    let ipsec_bypass = tun.and_then(|section| section.ipsec_bypass).unwrap_or(false);
    let pmtud_emit_below_quic_initial = tun
        .and_then(|section| section.pmtud_emit_below_quic_initial)
        .unwrap_or(false);
    let sniff_quic = tun.and_then(|section| section.sniff_quic).unwrap_or(true);
    // SNI routing needs a sniffer to recover the SNI: `sniff_quic` feeds the
    // UDP/QUIC path, `[tun.tcp] sniffing` feeds the TCP/TLS path. With both off
    // `route_by_sni` could never fire, so reject that silent no-op (mirrors the
    // gro/uso-require-gso validation below). `route_by_sni` / `tcp_sniffing`
    // were hoisted above the `[tun.tcp]` build.
    if route_by_sni && !sniff_quic && !tcp_sniffing {
        bail!(
            "tun.route_by_sni needs at least one SNI source on: tun.sniff_quic (UDP/QUIC) \
             or [tun.tcp] sniffing (TCP/TLS)"
        );
    }
    // Offload defaults on: the kernel degrades gracefully where it cannot
    // honour it (plain-TUN fallback without IFF_VNET_HDR, logged TUNSETOFFLOAD
    // rejection), and non-Linux targets ignore it entirely. `gro` follows `gso`
    // (like `uso` below) so a lone `gso = false` disables the whole offload
    // stack instead of tripping the requires-gso validation.
    let gso = tun.and_then(|section| section.gso).unwrap_or(true);
    let gro = tun.and_then(|section| section.gro).unwrap_or(gso);
    if gro && !gso {
        bail!("tun.gro requires tun.gso (GRO needs the vnet header)");
    }
    // USO defaults to `gso`: with IFF_VNET_HDR the kernel frames a local app's
    // UDP-GSO (UDP_SEGMENT — the egress batching every QUIC/HTTP3 stack uses on
    // :443) as a GSO_UDP_L4 super-packet, only delivered intact when TUN_F_USO
    // is requested. Enabling `gso`/`gro` without USO leaves that path malformed
    // and breaks all UDP, so USO follows `gso` unless explicitly set to `false`
    // (a diagnostic escape hatch).
    let uso = tun.and_then(|section| section.uso).unwrap_or(gso);
    if uso && !gso {
        bail!("tun.uso requires tun.gso (USO needs the vnet header)");
    }
    let defrag_max_fragment_sets = tun
        .and_then(|section| section.defrag_max_fragment_sets)
        .unwrap_or(1024);
    let defrag_max_fragments_per_set = tun
        .and_then(|section| section.defrag_max_fragments_per_set)
        .unwrap_or(64);
    let defrag_max_total_bytes = tun
        .and_then(|section| section.defrag_max_total_bytes)
        .unwrap_or(16 * 1024 * 1024);
    let defrag_max_bytes_per_set = tun
        .and_then(|section| section.defrag_max_bytes_per_set)
        .unwrap_or(128 * 1024);
    if defrag_max_fragment_sets == 0 {
        bail!("tun.defrag_max_fragment_sets must be greater than zero");
    }
    if defrag_max_fragments_per_set == 0 {
        bail!("tun.defrag_max_fragments_per_set must be greater than zero");
    }
    if defrag_max_total_bytes < 64 * 1024 {
        bail!("tun.defrag_max_total_bytes must be at least 65536");
    }
    if defrag_max_bytes_per_set < 1500 {
        bail!("tun.defrag_max_bytes_per_set must be at least 1500");
    }
    if defrag_max_bytes_per_set > defrag_max_total_bytes {
        bail!("tun.defrag_max_bytes_per_set must not exceed tun.defrag_max_total_bytes");
    }

    Ok(Some(TunConfig {
        path,
        name,
        mtu,
        max_flows,
        max_carrier_flows,
        idle_timeout,
        max_concurrent_upstream_dials,
        tcp,
        defrag_max_fragment_sets,
        defrag_max_fragments_per_set,
        defrag_max_total_bytes,
        defrag_max_bytes_per_set,
        ipsec_bypass,
        pmtud_emit_below_quic_initial,
        sniff_quic,
        route_by_sni,
        sniff_override_include,
        sniff_override_exclude,
        sniff_override_include_files,
        sniff_override_inline_include,
        sniff_override_exclude_files,
        sniff_override_inline_exclude,
        file_poll,
        gso,
        gro,
        uso,
        dns_proxy: None,
    }))
}

#[cfg(test)]
pub(super) fn build_macos_dns_proxy_config_from_hosts(
    uplink_hosts: Vec<String>,
    bypass_if_index: Option<u32>,
) -> outline_tun::DnsProxyConfig {
    build_macos_dns_proxy_config_with_bootstrap(uplink_hosts, bypass_if_index, None)
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn build_macos_dns_proxy_config_with_bootstrap(
    uplink_hosts: Vec<String>,
    bypass_if_index: Option<u32>,
    bootstrap_dns: Option<std::net::SocketAddr>,
) -> outline_tun::DnsProxyConfig {
    let cf_dns =
        std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)), 53);
    let google_dns =
        std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8)), 53);
    // Keep bootstrap fallback IPs disjoint from tunnel_dns so tun-runner.sh
    // can install /32 bypass routes for uplink resolution without leaking
    // ordinary DNS queries outside utun.
    let cf_secondary =
        std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(1, 0, 0, 1)), 53);
    let google_secondary =
        std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 4, 4)), 53);
    let tunnel_dns = vec![cf_dns, google_dns];
    let mut bootstrap_list = Vec::with_capacity(3);
    if let Some(sys_dns) = bootstrap_dns
        && !tunnel_dns.contains(&sys_dns)
    {
        bootstrap_list.push(sys_dns);
    }
    for fallback in [cf_secondary, google_secondary] {
        if !bootstrap_list.contains(&fallback) {
            bootstrap_list.push(fallback);
        }
    }
    outline_tun::DnsProxyConfig {
        // Loopback is reachable regardless of the resolver's interface scope
        // (the DNS key belongs to the en0/Wi-Fi service) and is not hijacked by
        // third-party DNS filters such as AdGuard's network extension, which
        // intercepts port 53 traffic to non-loopback addresses.
        listen: std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 53),
        uplink_hosts,
        bootstrap_dns: bootstrap_list,
        bypass_if_index,
        tunnel_dns,
    }
}

#[cfg(any(target_os = "macos", test))]
pub(super) fn parse_scutil_ipv4_dns(output: &str) -> Option<std::net::SocketAddr> {
    for line in output.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("nameserver[") else {
            continue;
        };
        let Some((_, addr_str)) = rest.split_once(':') else {
            continue;
        };
        if let Ok(ip) = addr_str.trim().parse::<std::net::Ipv4Addr>() {
            let octets = ip.octets();
            if !(octets[0] == 10 && octets[1] == 0 && octets[2] == 85) && !ip.is_loopback() {
                return Some(std::net::SocketAddr::new(std::net::IpAddr::V4(ip), 53));
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
pub(super) fn detect_bootstrap_dns() -> Option<std::net::SocketAddr> {
    let out = std::process::Command::new("/usr/sbin/scutil")
        .arg("--dns")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_scutil_ipv4_dns(&String::from_utf8_lossy(&out.stdout))
}

#[cfg(target_os = "macos")]
pub(super) fn collect_uplink_hosts(groups: &[outline_uplink::UplinkGroupConfig]) -> Vec<String> {
    let mut hosts = std::collections::BTreeSet::new();
    let mut push_url = |url: Option<&url::Url>| {
        if let Some(host) = url.and_then(|u| u.host_str())
            && host.parse::<std::net::IpAddr>().is_err()
        {
            hosts.insert(host.to_ascii_lowercase());
        }
    };
    for group in groups {
        for uplink in &group.uplinks {
            push_url(uplink.tcp_dial_url());
            push_url(uplink.udp_dial_url());
            for fb in &uplink.fallbacks {
                push_url(fb.tcp_dial_url());
                push_url(fb.udp_dial_url());
            }
        }
    }
    hosts.into_iter().collect()
}

#[cfg(target_os = "macos")]
pub(super) fn detect_default_interface_index() -> Option<u32> {
    let out = std::process::Command::new("/sbin/route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let ifname = stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface:"))?
        .trim();
    let c_name = std::ffi::CString::new(ifname).ok()?;
    // SAFETY: `c_name` is a valid NUL-terminated C string created by `CString::new`.
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx > 0 { Some(idx) } else { None }
}

#[cfg(target_os = "macos")]
pub(super) fn default_macos_dns_proxy_config(
    groups: &[outline_uplink::UplinkGroupConfig],
) -> outline_tun::DnsProxyConfig {
    build_macos_dns_proxy_config_with_bootstrap(
        collect_uplink_hosts(groups),
        detect_default_interface_index(),
        detect_bootstrap_dns(),
    )
}
