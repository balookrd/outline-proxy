use crate::device::wintun_mtu_netsh_args;

#[test]
fn wintun_mtu_netsh_args_format_index_and_fallback_name() {
    let by_index = wintun_mtu_netsh_args("42", 1280);
    assert_eq!(
        by_index,
        vec!["interface", "ipv4", "set", "subinterface", "42", "mtu=1280", "store=active",]
    );

    let by_name = wintun_mtu_netsh_args("OutlineProxy", 1380);
    assert_eq!(
        by_name,
        vec![
            "interface",
            "ipv4",
            "set",
            "subinterface",
            "OutlineProxy",
            "mtu=1380",
            "store=active",
        ]
    );
}
