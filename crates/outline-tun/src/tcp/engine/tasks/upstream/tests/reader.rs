use anyhow::anyhow;
use outline_transport::{OwfConfigRejected, OwfProtocolReset, OwfServerReset, OwfUpstreamReset};

use super::should_abort_with_rst;

#[test]
fn owf_server_reset_and_config_rejected_trigger_tun_tcp_rst() {
    let upstream_reset = anyhow!("upstream").context(OwfUpstreamReset);
    assert!(should_abort_with_rst(false, &upstream_reset));
    assert!(!should_abort_with_rst(true, &upstream_reset));

    let server_reset =
        anyhow!("server reset").context(OwfServerReset(outline_wire::owf::OwfResetCode::Abort));
    assert!(
        should_abort_with_rst(false, &server_reset),
        "OwfServerReset must trigger TUN TCP RST instead of FIN"
    );
    assert!(!should_abort_with_rst(true, &server_reset));

    let proto_reset = anyhow!("proto reset").context(OwfProtocolReset);
    assert!(
        should_abort_with_rst(false, &proto_reset),
        "OwfProtocolReset must trigger TUN TCP RST instead of FIN"
    );
    assert!(!should_abort_with_rst(true, &proto_reset));

    let config_rejected = anyhow!("config rejected").context(OwfConfigRejected);
    assert!(
        should_abort_with_rst(false, &config_rejected),
        "OwfConfigRejected must trigger TUN TCP RST instead of FIN"
    );
}
