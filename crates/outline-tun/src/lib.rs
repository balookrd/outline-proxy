//! TUN device engine for transparent proxying.
//!
//! Reads raw IP packets from a TUN interface, reassembles IPv6 fragments, and
//! dispatches traffic to two relay engines: a stateful userspace TCP stack
//! (`tun2tcp`) and a stateless UDP forwarder (`tun2udp`).

mod atomic_counter;
mod carrier_slots;
mod classify;
pub mod config;
pub(crate) mod defrag;
mod device;
// Only Linux exposes these counters (the sysfs path is the platform-specific
// part), but the module itself is plain file parsing — keep it compiled and
// tested everywhere rather than hiding it behind `cfg` and losing the tests on
// non-Linux hosts.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod device_stats;
pub mod dns_proxy;
mod engine;
pub(crate) mod error_classify;
mod frag;
mod h1_offload;
mod icmp;
mod quic_sniff;
mod routing;
mod sniff;
pub mod tcp;
pub mod udp;
mod utils;
mod vnet;
pub(crate) mod wire;
mod writer;

#[cfg(test)]
pub(crate) mod tests;

pub use config::{TunConfig, TunTcpConfig, empty_sniff_override};
pub use dns_proxy::DnsProxyConfig;
pub use engine::{PreopenedTunFd, spawn_tun_loop};
pub use routing::{TunRoute, TunRouting};
pub use sniff::{
    SniffOverrideWatcherGuard, normalize_domain_suffix, parse_domain_suffixes_from_str,
    reload_domain_suffixes_from_files, spawn_sniff_override_watcher,
};
pub use tcp::TunTcpEngine;

#[cfg(windows)]
pub use device::{TunDevice, WintunDevice};
#[cfg(windows)]
pub use routing::windows::{
    RouteEntry, RouteGuard, add_route, default_tunnel_routes_v4, delete_route, get_best_interface,
    host_route, set_interface_dns, setup_windows_routes, setup_windows_routes_multi,
    setup_windows_routes_with_gateway, validate_route_entry,
};

pub(crate) use writer::SharedTunWriter;

#[cfg(test)]
pub(crate) use classify::{PacketDisposition, classify_packet};
#[cfg(test)]
pub(crate) use device::{EBUSY_OS_ERROR, is_tun_device_busy_error};
#[cfg(test)]
pub(crate) use icmp::{
    IPV4_MIN_PATH_MTU, IPV6_MIN_PATH_MTU, build_icmp_echo_reply, build_icmp_echo_reply_packets,
    build_icmpv4_frag_needed, build_icmpv6_packet_too_big, icmpv6_checksum,
};
#[cfg(test)]
pub(crate) use udp::{should_emit_ptb_for_limit, should_emit_ptb_now};
#[cfg(test)]
pub(crate) use wire::{
    IPV4_HEADER_LEN, IPV6_HEADER_LEN, IPV6_NEXT_HEADER_FRAGMENT, IpVersion, checksum16,
};
