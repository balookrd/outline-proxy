use crate::traffic_monitor::{IfRow, sum_traffic};

fn row(alias: &str, desc: &str, oper_status: i32, if_type: u32, tx: u64, rx: u64) -> IfRow {
    IfRow {
        alias: alias.to_string(),
        description: desc.to_string(),
        oper_status,
        if_type,
        tx,
        rx,
    }
}

#[test]
fn tun_mode_does_not_use_ethernet_baseline_before_adapter_appears() {
    let rows = vec![row("Ethernet", "VirtIO Ethernet", 1, 6, 25_000_000, 1_500_000)];
    assert_eq!(sum_traffic(&rows, true), (0, 0));
}

#[test]
fn tun_mode_counts_only_dedicated_adapter() {
    let rows = vec![
        row("Ethernet", "VirtIO Ethernet", 1, 6, 25_000_000, 1_500_000),
        row("OutlineProxy\0\0", "OutlineProxyPool Tunnel", 1, 6, 120_000, 30_000),
        row("Other Wintun", "Wintun", 1, 6, 2_000, 3_000),
    ];
    assert_eq!(sum_traffic(&rows, true), (120_000, 30_000));
}

#[test]
fn socks_mode_sums_active_non_loopback_interfaces() {
    let rows = vec![
        row("Ethernet", "VirtIO Ethernet", 1, 6, 1_000, 2_000),
        row("Loopback Pseudo-Interface 1", "Loopback", 1, 24, 9_999, 9_999),
        row("Down", "Disconnected", 2, 6, 8_888, 8_888),
    ];
    assert_eq!(sum_traffic(&rows, false), (1_000, 2_000));
}
