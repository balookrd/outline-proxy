#[test]
fn local_close_reason_keeps_clean_fin_paths() {
    assert!(!super::super::flow_ops::local_close_needs_cancel("upstream_closed"));
    assert!(!super::super::flow_ops::local_close_needs_cancel("last_ack_acked"));
    for reason in [
        "client_rst",
        "write_tun_error",
        "build_packet_error",
        "read_error",
        "idle_gc",
        "half_close_timeout",
        "carrier_cap",
        "evicted",
    ] {
        assert!(super::super::flow_ops::local_close_needs_cancel(reason), "{reason}");
    }
}
