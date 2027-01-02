//! TUN read loop and engine lifecycle.
//!
//! Owns the top-level `spawn_tun_loop` entry point: opens the device, wires
//! up the UDP/TCP engines and the IPv6 defragmenter, then runs the read
//! loop that classifies each packet and dispatches it to the right engine
//! (or synthesises a local ICMP reply).

#[cfg(unix)]
use std::os::fd::RawFd;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Weak};
use std::time::Instant;

#[cfg(unix)]
use anyhow::bail;
use anyhow::{Context, Result};
use futures_util::FutureExt as _;
#[cfg(unix)]
use tokio::io::Interest;
#[cfg(unix)]
use tokio::io::unix::AsyncFd;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use outline_metrics as metrics;

use crate::carrier_slots::{CarrierSlots, carrier_flow_cap};
use crate::classify::{PacketDisposition, classify_packet};
use crate::config::TunConfig;
use crate::defrag::{DefragmentedPacket, TunDefragmenter};
#[cfg(unix)]
use crate::device::{attach_preopened_fd, open_tun_device_with_retry, set_nonblocking};
use crate::icmp::{build_icmp_echo_reply_packets, icmp_echo_destination};
use crate::routing::{TunRoute, TunRouting};
use crate::tcp::TunTcpEngine;
#[cfg(unix)]
use crate::udp::resegment_udp_gso;
use crate::udp::{TunUdpEngine, classify_tun_udp_forward_error, parse_udp_packet};
#[cfg(unix)]
use crate::vnet::{
    VIRTIO_NET_HDR_GSO_ECN, VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4,
    VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_GSO_UDP_L4, VIRTIO_NET_HDR_LEN, VirtioNetHdr,
};
#[cfg(unix)]
use crate::wire::recompute_transport_checksum;
use crate::wire::{L4Checksum, ip_to_target};
use crate::writer::SharedTunWriter;

#[cfg(unix)]
pub type PreopenedTunFd = RawFd;
#[cfg(not(unix))]
pub type PreopenedTunFd = std::os::raw::c_int;

#[cfg(test)]
#[path = "tests/engine.rs"]
mod tests;

/// Opens the TUN device and spawns the read loop plus the engine-wide
/// cleanup / maintenance tasks, returning once they are running.
///
/// Lifecycle (deliberate, not an oversight): these tasks are
/// **process-lifetime**. No handle is returned and there is no cooperative
/// shutdown, because the TUN device and its config are fixed at startup —
/// the control-plane `/control/apply` path hot-swaps only uplink groups, and
/// changing `[tun]` (like `listen` / `routing` / `metrics`) requires a full
/// process restart (see `outline-client` `http::control::apply`). The engine
/// is therefore created exactly once per process and the OS tears the fd and
/// tasks down on exit. The per-engine cleanup/maintenance loops in
/// `tcp::engine` and `udp` intentionally share this lifetime (unlike the
/// defragmenter cleanup, which is `Weak`-scoped to the read loop).
///
/// If TUN is ever made hot-reloadable (recreating the engine while the
/// process keeps running), this MUST grow an explicit teardown: return a
/// shutdown handle and cancel the read loop + cleanup/maintenance tasks
/// before respawning. Otherwise two read loops race on the same TUN fd and
/// the previous engine's tasks leak (they hold a strong `engine` clone).
pub async fn spawn_tun_loop(
    config: TunConfig,
    routing: TunRouting,
    dns_cache: Arc<outline_transport::DnsCache>,
    preopened_fd: Option<PreopenedTunFd>,
) -> Result<()> {
    let tun_path = config.path.clone();
    let tun_name = config.name.clone();
    let tun_mtu = config.mtu;
    let tun_path_for_task = tun_path.clone();

    #[cfg(unix)]
    let (device, gso) = match preopened_fd {
        Some(fd) => attach_preopened_fd(fd)
            .with_context(|| format!("failed to attach preopened TUN fd {fd}"))?,
        None => open_tun_device_with_retry(&config)
            .await
            .with_context(|| format!("failed to open TUN device {}", config.path.display()))?,
    };

    #[cfg(windows)]
    let (device, gso) = {
        let _ = preopened_fd;
        crate::device::open_wintun_device(&config).context("failed to open Wintun device")?
    };
    #[cfg(windows)]
    let wintun_if_index = device.if_index();
    #[cfg(windows)]
    info!(wintun_if_index, "Wintun TUN engine ready");

    #[cfg(unix)]
    let gso_enabled = gso.vnet_hdr;
    #[cfg(windows)]
    let gso_enabled = false;

    #[cfg(unix)]
    set_nonblocking(&device).context("failed to set O_NONBLOCK on TUN device")?;
    // SAFETY: `device` is a `File` that solely owns its fd (a preopened fd is
    // dup'ed first), and the `AsyncFd` takes the `File` by value, so the fd
    // stays open and refers to the same file description until the `AsyncFd`
    // drops it; `File::as_raw_fd` always returns that same fd.
    #[cfg(unix)]
    let async_fd = Arc::new(
        unsafe { AsyncFd::register_with_interest(device, Interest::READABLE | Interest::WRITABLE) }
            .context("failed to register TUN fd with tokio reactor")?,
    );
    #[cfg(unix)]
    let writer = SharedTunWriter::from_async_fd(async_fd.clone(), gso_enabled, gso.af_hdr);

    #[cfg(windows)]
    let writer = SharedTunWriter::from_wintun_session(device.session.clone());

    let idle_timeout = config.idle_timeout;
    let max_flows = config.max_flows;
    let max_carrier_flows = config.max_carrier_flows;
    let defrag_max_fragment_sets = config.defrag_max_fragment_sets;
    let defrag_max_fragments_per_set = config.defrag_max_fragments_per_set;
    let defrag_max_total_bytes = config.defrag_max_total_bytes;
    let defrag_max_bytes_per_set = config.defrag_max_bytes_per_set;
    let udp_engine = TunUdpEngine::new(
        writer.clone(),
        routing.clone(),
        max_flows,
        max_carrier_flows,
        idle_timeout,
        config.pmtud_emit_below_quic_initial,
        config.sniff_quic,
        config.route_by_sni,
        config.sniff_override_include.clone(),
        config.sniff_override_exclude.clone(),
        gso.udp_gso,
    );
    let tcp_engine = TunTcpEngine::new(
        writer.clone(),
        routing.clone(),
        max_flows,
        idle_timeout,
        gso_enabled,
        config.tcp.clone(),
        dns_cache,
    );
    // One admission semaphore across both engines: the cap bounds the
    // process-wide dial fan-out, not a per-protocol slice of it.
    if config.max_concurrent_upstream_dials > 0 {
        let dial_admission =
            Arc::new(tokio::sync::Semaphore::new(config.max_concurrent_upstream_dials));
        udp_engine.set_dial_admission(Arc::clone(&dial_admission));
        tcp_engine.set_dial_admission(dial_admission);
    }
    // Likewise one carrier-slot budget for both engines. Every tunnelled flow
    // owns a carrier, so `max_carrier_flows` only means "how many carriers may
    // live at once" if TCP and UDP draw from the same pool; when the cap bound
    // the UDP table alone the two paths together reached roughly twice it.
    // `0` keeps the historical "disabled" meaning — the counter still tracks
    // live carriers for the gauge, it just never refuses.
    let carrier_slots = Arc::new(CarrierSlots::new(carrier_flow_cap(max_carrier_flows, max_flows)));
    udp_engine.set_carrier_slots(Arc::clone(&carrier_slots));
    tcp_engine.set_carrier_slots(carrier_slots);
    metrics::set_tun_config(max_flows, max_carrier_flows, idle_timeout);
    if !config.sniff_override_include_files.is_empty()
        || !config.sniff_override_exclude_files.is_empty()
    {
        std::mem::forget(crate::sniff::spawn_sniff_override_watcher(
            config.sniff_override_include_files.clone(),
            config.sniff_override_inline_include.clone(),
            config.sniff_override_include.clone(),
            config.sniff_override_exclude_files.clone(),
            config.sniff_override_inline_exclude.clone(),
            config.sniff_override_exclude.clone(),
            config.file_poll,
        ));
    }
    // Kernel-side netdev counters: the only place a packet dropped *by the
    // kernel* (rather than by us) is visible from inside the process. sysfs is
    // Linux-only; elsewhere the engine simply runs without this series.
    #[cfg(target_os = "linux")]
    if let Some(name) = tun_name.as_deref() {
        crate::device_stats::spawn_collector(name);
    }
    let dns_proxy_guard = if let Some(dns_cfg) = config.dns_proxy.clone() {
        let listen = dns_cfg.listen;
        let handle = crate::dns_proxy::spawn_dns_proxy(dns_cfg)
            .await
            .with_context(|| format!("failed to start built-in TUN DNS proxy on {listen}"))?;
        Some(outline_net::task::AbortOnDrop::new(handle))
    } else {
        None
    };
    #[cfg(unix)]
    {
        let af_hdr_enabled = gso.af_hdr;
        tokio::spawn(async move {
            let _dns_proxy_guard = dns_proxy_guard;
            if let Err(error) = tun_read_loop(
                async_fd,
                writer,
                udp_engine,
                tcp_engine,
                routing,
                tun_mtu,
                gso_enabled,
                af_hdr_enabled,
                defrag_max_total_bytes,
                defrag_max_bytes_per_set,
                defrag_max_fragment_sets,
                defrag_max_fragments_per_set,
            )
            .await
            {
                warn!(path = %tun_path_for_task.display(), error = %format!("{error:#}"), "TUN loop stopped");
            }
        });
    }

    #[cfg(windows)]
    {
        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(2048);
        let timer_guard = device.timer_guard;
        spawn_wintun_reader_thread(device.session, device.read_event, tx);

        // Collect uplink server IPs to install host routes through default gateway
        let mut server_ips = Vec::new();
        let mut collect_url = |url_opt: Option<&url::Url>| {
            if let Some(url) = url_opt {
                if let Some(host) = url.host_str() {
                    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                        server_ips.push(ip);
                    } else if let Ok(addrs) =
                        std::net::ToSocketAddrs::to_socket_addrs(&(host, url.port().unwrap_or(443)))
                    {
                        for addr in addrs {
                            server_ips.push(addr.ip());
                        }
                    }
                }
            }
        };

        for group in routing.registry().groups() {
            for uplink in group.manager.uplinks() {
                collect_url(uplink.tcp_dial_url());
                collect_url(uplink.udp_dial_url());
                for fb in &uplink.fallbacks {
                    collect_url(fb.tcp_dial_url());
                    collect_url(fb.udp_dial_url());
                }
            }
        }
        server_ips.sort();
        server_ips.dedup();

        // 1. Setup DNS on Wintun adapter (Cloudflare + Google DNS)
        let _ = crate::routing::windows::set_interface_dns(
            wintun_if_index,
            &["1.1.1.1".parse().unwrap(), "8.8.8.8".parse().unwrap()],
        );

        // 2. Setup routes: host routes to servers via physical gateway + default 0.0.0.0/1 and 128.0.0.0/1 via Wintun.
        // Retry up to 3 times to account for Windows adapter IP assignment / DAD state transitions.
        let mut route_guard = None;
        for attempt in 1..=3 {
            match crate::routing::windows::setup_windows_routes_multi(&server_ips, wintun_if_index)
            {
                Ok(guard) => {
                    route_guard = Some(guard);
                    break;
                },
                Err(e) if attempt < 3 => {
                    tracing::warn!(attempt, error = %e, "Retrying setup_windows_routes_multi after delay");
                    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                },
                Err(e) => {
                    return Err(e).context("failed to setup Windows routing for Wintun");
                },
            }
        }

        tokio::spawn(async move {
            let _route_guard_holder = route_guard;
            let _timer_guard_holder = timer_guard;
            let _dns_proxy_guard = dns_proxy_guard;
            if let Err(error) = wintun_read_loop(
                rx,
                writer,
                udp_engine,
                tcp_engine,
                routing,
                defrag_max_total_bytes,
                defrag_max_bytes_per_set,
                defrag_max_fragment_sets,
                defrag_max_fragments_per_set,
            )
            .await
            {
                warn!(path = %tun_path_for_task.display(), error = %format!("{error:#}"), "Wintun read loop stopped");
            }
        });
    }

    info!(
        path = %tun_path.display(),
        name = tun_name.as_deref().unwrap_or("n/a"),
        mtu = tun_mtu,
        max_flows,
        max_carrier_flows,
        idle_timeout_secs = idle_timeout.as_secs(),
        gso = gso.vnet_hdr,
        rx_gro = gso.tcp_gro,
        udp_gso = gso.udp_gso,
        af_hdr = gso.af_hdr,
        "TUN loop started"
    );
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
async fn tun_read_loop(
    reader: Arc<AsyncFd<std::fs::File>>,
    writer: SharedTunWriter,
    udp_engine: TunUdpEngine,
    tcp_engine: TunTcpEngine,
    routing: TunRouting,
    mtu: usize,
    gso_enabled: bool,
    af_hdr_enabled: bool,
    defrag_max_total_bytes: usize,
    defrag_max_bytes_per_set: usize,
    defrag_max_fragment_sets: usize,
    defrag_max_fragments_per_set: usize,
) -> Result<()> {
    use std::io::Read as _;

    // Sized to hold a full GRO super-packet (up to 64 KB) plus the
    // virtio_net_hdr prefix and headroom: with RX offload the kernel can
    // coalesce several inbound MSS segments / datagrams into one >MSS read, and
    // a smaller buffer would truncate it. Without offload this is one larger
    // one-off allocation for the single read buffer — negligible.
    let mut buf = vec![0u8; mtu.max(65_535) + 256 + VIRTIO_NET_HDR_LEN];
    let defragmenter = Arc::new(Mutex::new(TunDefragmenter::new(
        defrag_max_total_bytes,
        defrag_max_bytes_per_set,
        defrag_max_fragment_sets,
        defrag_max_fragments_per_set,
    )));
    spawn_tun_defragmenter_cleanup(Arc::downgrade(&defragmenter));
    loop {
        let read = reader
            .async_io(Interest::READABLE, |f| {
                let mut r: &std::fs::File = f;
                r.read(&mut buf)
            })
            .await
            .context("failed to read TUN packet")?;
        if read == 0 {
            bail!("TUN device returned EOF");
        }
        let (buf_slice, read_len) = if af_hdr_enabled
            && read >= 4
            && (buf[0..4] == (libc::AF_INET as u32).to_be_bytes()
                || buf[0..4] == (libc::AF_INET6 as u32).to_be_bytes())
        {
            (&mut buf[4..], read - 4)
        } else {
            (&mut buf[..], read)
        };
        if read_len == 0 {
            continue;
        }
        // Wire-arrival timestamp for the env-gated ingress-latency diag: the
        // instant this packet became available to userspace. Threaded down to
        // the TCP apply site so `read → apply` can be measured for one flow.
        let read_at = Instant::now();
        // Strip the virtio_net_hdr prefix when IFF_VNET_HDR is enabled and
        // dispatch by gso_type. With RX offload (`TUNSETOFFLOAD`) the kernel may
        // hand us TCP GRO super-packets (TCPV4/6) or UDP GRO super-packets
        // (UDP_L4); without it, only GSO_NONE single packets (possibly with an
        // un-finalised L4 checksum). The gso_type match MUST precede any
        // recompute: `recompute_transport_checksum` sizes off the 16-bit IP
        // total_len, so a UDP aggregate takes a separate re-segmentation path
        // and never reaches recompute here.
        //
        // Whether the recompute below actually rewrote the L4 checksum is
        // carried to the parser: a checksum we produced ourselves over these
        // exact bytes does not need a second full pass over the payload to be
        // believed. Everything the kernel hands over with a final checksum
        // (`flags == 0`, or no vnet header at all) stays `Unverified`.
        let mut read_checksum = L4Checksum::Unverified;
        let input_packet = if gso_enabled {
            if read_len <= VIRTIO_NET_HDR_LEN {
                debug!(read = read_len, "dropping short TUN read (no packet after vnet header)");
                continue;
            }
            let header = VirtioNetHdr::decode(&buf_slice[..VIRTIO_NET_HDR_LEN])
                .expect("read > VIRTIO_NET_HDR_LEN guarantees a full header");
            // Mask the ECN CE bit before matching the base GSO type: the kernel
            // ORs `VIRTIO_NET_HDR_GSO_ECN` (0x80) onto the type for ECN-marked
            // super-packets, which would otherwise miss every arm and be dropped.
            match header.gso_type & !VIRTIO_NET_HDR_GSO_ECN {
                VIRTIO_NET_HDR_GSO_UDP_L4 => {
                    // UDP GRO: split the aggregate back into its datagrams and
                    // dispatch each in order — behaviourally identical to the
                    // per-packet path (the kernel merely batched the read).
                    dispatch_udp_gso_superpacket(
                        &udp_engine,
                        &buf_slice[VIRTIO_NET_HDR_LEN..read_len],
                        header.gso_size,
                    )
                    .await;
                    continue;
                },
                VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_TCPV6 => {
                    // TCP GRO super-packet — the userspace TCP receive path
                    // accepts an oversized segment whole (it sizes from IP
                    // total_len, buffers as `Bytes`, and trims to the window).
                    // Count it (the uplink GRO signal — how often the kernel
                    // actually coalesced inbound TCP), recompute the checksum the
                    // kernel may have left un-finalised, then hand the packet to
                    // the normal classify / dispatch path below.
                    metrics::record_tun_packet(
                        "up",
                        ip_family_name(buf_slice[VIRTIO_NET_HDR_LEN] >> 4),
                        "tcp_gro_superpacket",
                    );
                    if header.flags != 0 {
                        read_checksum = recompute_transport_checksum(
                            &mut buf_slice[VIRTIO_NET_HDR_LEN..read_len],
                        );
                    }
                    &buf_slice[VIRTIO_NET_HDR_LEN..read_len]
                },
                VIRTIO_NET_HDR_GSO_NONE => {
                    // A single packet, possibly with an un-finalised L4 checksum
                    // (F_NEEDS_CSUM / F_DATA_VALID from a CHECKSUM_PARTIAL local
                    // / forwarded hop). Recompute, then hand it to the normal
                    // classify / dispatch path below.
                    if header.flags != 0 {
                        read_checksum = recompute_transport_checksum(
                            &mut buf_slice[VIRTIO_NET_HDR_LEN..read_len],
                        );
                    }
                    &buf_slice[VIRTIO_NET_HDR_LEN..read_len]
                },
                other => {
                    metrics::record_tun_packet("up", "unknown", "vnet_gso_unsupported");
                    debug!(gso_type = other, "dropping unsupported GSO super-packet on TUN read");
                    continue;
                },
            }
        } else {
            &buf_slice[..read_len]
        };

        process_inbound_tun_packet(
            input_packet,
            read_checksum,
            read_at,
            &defragmenter,
            &udp_engine,
            &tcp_engine,
            &routing,
            &writer,
        )
        .await;
    }
}

#[cfg(windows)]
fn spawn_wintun_reader_thread(
    session: Arc<wintun::Session>,
    read_event: windows_sys::Win32::Foundation::HANDLE,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
) {
    let event_val = read_event as usize;
    std::thread::Builder::new()
        .name("wintun-reader".to_string())
        .spawn(move || {
            let read_event = event_val as windows_sys::Win32::Foundation::HANDLE;
            loop {
                match session.try_receive() {
                    Ok(Some(packet)) => {
                        let bytes = packet.bytes().to_vec();
                        if tx.blocking_send(bytes).is_err() {
                            break;
                        }
                    },
                    Ok(None) => {
                        let wait_res = unsafe {
                            windows_sys::Win32::System::Threading::WaitForSingleObject(
                                read_event,
                                windows_sys::Win32::System::Threading::INFINITE,
                            )
                        };
                        if wait_res != windows_sys::Win32::Foundation::WAIT_OBJECT_0 {
                            debug!(wait_res, "Wintun wait event returned non-zero, exiting reader");
                            break;
                        }
                    },
                    Err(err) => {
                        warn!(error = %err, "Wintun receive error, exiting reader");
                        break;
                    },
                }
            }
        })
        .expect("failed to spawn wintun reader thread");
}

#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
async fn wintun_read_loop(
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    writer: SharedTunWriter,
    udp_engine: TunUdpEngine,
    tcp_engine: TunTcpEngine,
    routing: TunRouting,
    defrag_max_total_bytes: usize,
    defrag_max_bytes_per_set: usize,
    defrag_max_fragment_sets: usize,
    defrag_max_fragments_per_set: usize,
) -> Result<()> {
    let defragmenter = Arc::new(Mutex::new(TunDefragmenter::new(
        defrag_max_total_bytes,
        defrag_max_bytes_per_set,
        defrag_max_fragment_sets,
        defrag_max_fragments_per_set,
    )));
    spawn_tun_defragmenter_cleanup(Arc::downgrade(&defragmenter));

    while let Some(packet) = rx.recv().await {
        let read_at = Instant::now();
        process_inbound_tun_packet(
            &packet,
            L4Checksum::Unverified,
            read_at,
            &defragmenter,
            &udp_engine,
            &tcp_engine,
            &routing,
            &writer,
        )
        .await;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn process_inbound_tun_packet(
    input_packet: &[u8],
    read_checksum: L4Checksum,
    read_at: Instant,
    defragmenter: &Mutex<TunDefragmenter>,
    udp_engine: &TunUdpEngine,
    tcp_engine: &TunTcpEngine,
    routing: &TunRouting,
    writer: &SharedTunWriter,
) {
    if input_packet.is_empty() {
        return;
    }
    let version_nibble = input_packet[0] >> 4;
    let owned_packet = {
        let mut defragmenter = defragmenter.lock().await;
        match defragmenter.push(input_packet) {
            Ok(DefragmentedPacket::ReadyBorrowed) => None,
            Ok(DefragmentedPacket::ReadyOwned(packet)) => {
                metrics::record_tun_packet(
                    "up",
                    ip_family_name(version_nibble),
                    "fragment_reassembled",
                );
                Some(packet)
            },
            Ok(DefragmentedPacket::Pending) => {
                metrics::record_tun_packet(
                    "up",
                    ip_family_name(version_nibble),
                    "fragment_buffered",
                );
                return;
            },
            Ok(DefragmentedPacket::Dropped(reason)) => {
                metrics::record_tun_packet("up", ip_family_name(version_nibble), "fragment_drop");
                debug!(reason, packet_len = input_packet.len(), "dropping fragmented TUN packet");
                return;
            },
            Err(error) => {
                metrics::record_tun_packet("up", ip_family_name(version_nibble), "error");
                debug!(
                    error = %format!("{error:#}"),
                    packet_len = input_packet.len(),
                    "dropping malformed fragmented TUN packet"
                );
                return;
            },
        }
    };
    let packet_checksum = packet_l4_checksum(read_checksum, owned_packet.is_some());
    let packet_storage;
    let packet = if let Some(packet) = owned_packet {
        packet_storage = packet;
        packet_storage.as_slice()
    } else {
        input_packet
    };
    let version_nibble = packet[0] >> 4;
    let disposition = match classify_packet(packet) {
        Ok(disposition) => disposition,
        Err(error) => {
            metrics::record_tun_packet("up", ip_family_name(version_nibble), "error");
            debug!(error = %format!("{error:#}"), packet_len = packet.len(), "dropping malformed TUN packet");
            return;
        },
    };
    match disposition {
        PacketDisposition::Udp => {
            metrics::record_tun_packet("up", ip_family_name(version_nibble), "accepted");
            let parsed = match parse_udp_packet(packet) {
                Ok(parsed) => parsed,
                Err(error) => {
                    metrics::record_tun_packet("up", ip_family_name(version_nibble), "error");
                    debug!(error = %format!("{error:#}"), packet_len = packet.len(), "dropping malformed UDP packet from TUN");
                    return;
                },
            };
            if let Some(Err(error)) = guard_packet_dispatch(
                udp_engine.handle_packet(parsed),
                ip_family_name(version_nibble),
                "udp_dispatch_panic",
            )
            .await
            {
                metrics::record_tun_udp_forward_error(classify_tun_udp_forward_error(&error));
                metrics::record_tun_packet("up", ip_family_name(version_nibble), "udp_error");
                warn!(
                    error = %format!("{error:#}"),
                    packet_len = packet.len(),
                    "failed to forward UDP packet from TUN"
                );
            }
        },
        PacketDisposition::Tcp => {
            metrics::record_tun_packet("up", ip_family_name(version_nibble), "tcp_observed");
            if let Some(Err(error)) = guard_packet_dispatch(
                tcp_engine.handle_packet(packet, packet_checksum, read_at),
                ip_family_name(version_nibble),
                "tcp_dispatch_panic",
            )
            .await
            {
                metrics::record_tun_packet("up", ip_family_name(version_nibble), "tcp_error");
                warn!(
                    error = %format!("{error:#}"),
                    packet_len = packet.len(),
                    "failed to handle TCP packet from TUN"
                );
            }
        },
        PacketDisposition::IcmpEchoRequest => {
            if let Some(reason) = echo_reply_suppressed_for_down_group(routing, packet).await {
                metrics::record_tun_packet(
                    "up",
                    ip_family_name(version_nibble),
                    reason.metric_outcome(),
                );
                return;
            }
            match build_icmp_echo_reply_packets(packet) {
                Ok(replies) => {
                    metrics::record_tun_packet(
                        "up",
                        ip_family_name(version_nibble),
                        "icmp_local_reply",
                    );
                    if replies.len() > 1 {
                        debug!(
                            reply_packet_len = replies.iter().map(Vec::len).sum::<usize>(),
                            fragment_count = replies.len(),
                            "fragmented local IPv6 ICMP echo reply to minimum MTU"
                        );
                    }
                    let packet_len = packet.len();
                    let mut write_error = None;
                    for reply in &replies {
                        if let Err(error) = writer
                            .write_packet_or_report(reply.clone(), move |error| {
                                warn!(
                                    error = %format!("{error:#}"),
                                    packet_len,
                                    "failed to write local ICMP echo reply to TUN"
                                );
                            })
                            .await
                        {
                            write_error = Some(error);
                            break;
                        }
                    }
                    if let Some(error) = write_error {
                        metrics::record_tun_packet("down", ip_family_name(version_nibble), "error");
                        warn!(
                            error = %format!("{error:#}"),
                            packet_len,
                            "failed to write local ICMP echo reply to TUN"
                        );
                    } else {
                        metrics::record_tun_icmp_local_reply(ip_family_name(version_nibble));
                        metrics::record_tun_packet(
                            "down",
                            ip_family_name(version_nibble),
                            "icmp_local_reply",
                        );
                    }
                },
                Err(error) => {
                    metrics::record_tun_packet("up", ip_family_name(version_nibble), "error");
                    debug!(
                        error = %format!("{error:#}"),
                        packet_len = packet.len(),
                        "dropping malformed ICMP packet from TUN"
                    );
                },
            }
        },
        PacketDisposition::Unsupported(reason) => {
            metrics::record_tun_packet("up", ip_family_name(version_nibble), "unsupported");
            debug!(reason, packet_len = packet.len(), "ignoring unsupported TUN packet");
        },
    }
}

/// Run one packet's engine dispatch behind a panic firewall, returning `None`
/// when it panicked (the packet is dropped) and the dispatch's own result
/// otherwise.
///
/// [`tun_read_loop`] is a *single* task: every TCP flow, every UDP flow and the
/// local ICMP replies are dispatched from it, one packet at a time. A panic
/// while handling one inbound packet — an `.expect()` on a header the wire
/// never guarantees, an unchecked slice, an arithmetic overflow in a debug
/// build — would therefore not cost that one flow: it would end the loop and
/// with it the entire data plane, and silently, because nothing joins this
/// task. Containing the dispatch reduces the blast radius to what it should
/// have been all along — the poisoned packet is dropped and counted, and the
/// loop reads the next one.
///
/// There is no known reachable panic on this path today; this guards against
/// future regressions in code that parses untrusted bytes (the `slice_chunks`
/// indexing in `tcp::state_machine::send::flush` is the kind of fragility
/// meant here).
///
/// Deliberate caveat: the release profile sets `panic = "abort"` (workspace
/// `Cargo.toml`), and an aborting panic never unwinds — there the process is
/// gone before this can catch anything. The firewall is effective in
/// debug/test builds and in any future unwinding build; it is a safety net for
/// the loop, never a substitute for the bounds checks themselves.
///
/// Engine state survives a caught panic: the flow tables are tokio locks and
/// the eviction index a `parking_lot` mutex, none of which poison, so the worst
/// case is one flow's bookkeeping left mid-update — which the generation checks
/// on every flow path already tolerate.
async fn guard_packet_dispatch<F>(
    dispatch: F,
    family: &'static str,
    outcome: &'static str,
) -> Option<Result<()>>
where
    F: Future<Output = Result<()>>,
{
    match AssertUnwindSafe(dispatch).catch_unwind().await {
        Ok(result) => Some(result),
        Err(_) => {
            metrics::record_tun_packet("up", family, outcome);
            warn!(outcome, "TUN packet dispatch panicked: packet dropped, read loop kept alive");
            None
        },
    }
}

/// L4-checksum provenance of the packet the engines finally parse.
///
/// `read_checksum` is what the read itself established (see
/// [`recompute_transport_checksum`]). A packet that came out of the
/// defragmenter is a *reassembled* one, and its L4 checksum is the sender's:
/// it rides in the first fragment, and the recompute deliberately skips
/// fragments (it can only fold a whole L4 payload, which no single fragment
/// carries). Such a packet must still be validated, so reassembly always
/// downgrades the provenance back to [`L4Checksum::Unverified`].
fn packet_l4_checksum(read_checksum: L4Checksum, reassembled: bool) -> L4Checksum {
    if reassembled {
        L4Checksum::Unverified
    } else {
        read_checksum
    }
}

/// Split a UDP GRO super-packet into its datagrams and forward each to the UDP
/// engine, in order. Behaviourally identical to the per-packet path — the
/// kernel merely coalesced several same-flow datagrams into one read. A
/// malformed aggregate is dropped whole (never partially delivered).
#[cfg(unix)]
async fn dispatch_udp_gso_superpacket(udp_engine: &TunUdpEngine, packet: &[u8], gso_size: u16) {
    let version_nibble = packet.first().map_or(0, |b| b >> 4);
    let datagrams = match resegment_udp_gso(packet, gso_size) {
        Ok(datagrams) => datagrams,
        Err(error) => {
            metrics::record_tun_packet(
                "up",
                ip_family_name(version_nibble),
                "udp_gso_resegment_error",
            );
            debug!(
                error = %format!("{error:#}"),
                gso_size,
                "dropping malformed UDP GSO super-packet"
            );
            return;
        },
    };
    // Counts UDP GRO super-packets the kernel actually delivered — the signal
    // for whether `TUN_F_CSUM|TSO` (without USO) still yields UDP aggregates on
    // this kernel, or UDP truly stays per-datagram (to confirm on the live host).
    metrics::record_tun_packet("up", ip_family_name(version_nibble), "udp_gso_superpacket");
    debug!(count = datagrams.len(), gso_size, "re-segmented UDP GRO super-packet");
    for parsed in datagrams {
        metrics::record_tun_packet("up", ip_family_name(version_nibble), "accepted");
        if let Some(Err(error)) = guard_packet_dispatch(
            udp_engine.handle_packet(parsed),
            ip_family_name(version_nibble),
            "udp_dispatch_panic",
        )
        .await
        {
            metrics::record_tun_udp_forward_error(classify_tun_udp_forward_error(&error));
            metrics::record_tun_packet("up", ip_family_name(version_nibble), "udp_error");
            warn!(
                error = %format!("{error:#}"),
                "failed to forward UDP datagram from GSO super-packet"
            );
        }
    }
}

/// Why a local ICMP echo reply was withheld. Separate variants because the
/// two say different things to whoever is pinging: one means "the uplinks are
/// down", the other "this daemon can no longer vouch for anything".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EchoSuppression {
    /// No uplink in the group is healthy.
    NoHealthyUplink,
    /// Some uplink is still *flagged* healthy, but nothing has refreshed that
    /// verdict inside the liveness window — no traffic, no completed probe
    /// cycle. The flag is sticky, so this is what a half-stuck daemon looks
    /// like from the outside.
    StaleEvidence,
}

impl EchoSuppression {
    pub(crate) fn metric_outcome(self) -> &'static str {
        match self {
            Self::NoHealthyUplink => "icmp_reply_suppressed",
            Self::StaleEvidence => "icmp_reply_suppressed_stale",
        }
    }
}

/// Liveness gate for the local ICMP echo reply.
///
/// Returns `Some(reason)` when the echo request's destination routes to a
/// group that opted into `tun_suppress_icmp_reply_when_down` and that group
/// cannot currently vouch for the tunnel. An echo request has no transport of
/// its own, so it resolves with `resolve_any_transport` and gates on both —
/// unlike a TCP/UDP flow, which scopes the same check to the transport it
/// needs. Direct/drop routes and unparseable destinations never suppress; the
/// reply builder remains the sole validator for malformed packets.
///
/// Two conditions withhold the reply. The uplinks being down is the obvious
/// one. The second matters because this reply is generated locally — the ping
/// never leaves the host — so answering it proves only that *this loop* ran.
/// A daemon whose probe loop has died keeps its last `healthy` verdict
/// forever (nothing ages it out) and would go on answering `ping` while
/// carrying no traffic at all, which is precisely the false green a router's
/// ping-check must not get. So a stale verdict is treated as no verdict:
/// something must have refreshed it — real traffic or a completed probe cycle
/// — inside the liveness window.
///
/// The freshness half is skipped when the group has no probes configured
/// (there would be no stamp to age) or when the operator sets the window to
/// zero.
async fn echo_reply_suppressed_for_down_group(
    routing: &TunRouting,
    packet: &[u8],
) -> Option<EchoSuppression> {
    let destination = icmp_echo_destination(packet)?;
    // Port 0: policy routing matches on CIDR prefixes only.
    let target = ip_to_target(destination, 0);
    let TunRoute::Group { name, manager } = routing.resolve_any_transport(&target).await else {
        return None;
    };
    if !manager.load_balancing().tun_suppress_icmp_reply_when_down {
        return None;
    }
    if !(manager.has_any_healthy(outline_uplink::TransportKind::Tcp).await
        || manager.has_any_healthy(outline_uplink::TransportKind::Udp).await)
    {
        debug!(
            group = %name,
            destination = %destination,
            "suppressing local ICMP echo reply: no healthy uplink in group"
        );
        return Some(EchoSuppression::NoHealthyUplink);
    }
    let window = manager
        .load_balancing()
        .tun_icmp_liveness_window
        .unwrap_or_else(|| manager.probe_config().liveness_evidence_window());
    if window.is_zero() || !manager.probe_config().enabled() {
        return None;
    }
    if manager
        .has_recent_liveness_evidence(outline_uplink::TransportKind::Tcp, window)
        .await
        || manager
            .has_recent_liveness_evidence(outline_uplink::TransportKind::Udp, window)
            .await
    {
        return None;
    }
    debug!(
        group = %name,
        destination = %destination,
        window_secs = window.as_secs(),
        "suppressing local ICMP echo reply: health verdict is stale, this daemon is not working"
    );
    Some(EchoSuppression::StaleEvidence)
}

fn spawn_tun_defragmenter_cleanup(defragmenter: Weak<Mutex<TunDefragmenter>>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(TunDefragmenter::cleanup_interval());
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        interval.tick().await;
        loop {
            interval.tick().await;
            let Some(defragmenter) = defragmenter.upgrade() else {
                break;
            };
            defragmenter.lock().await.run_maintenance();
        }
    });
}

fn ip_family_name(version: u8) -> &'static str {
    match version {
        4 => "ipv4",
        6 => "ipv6",
        _ => "unknown",
    }
}
