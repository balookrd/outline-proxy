use std::time::Duration;

use super::carrier_liveness;

/// XHTTP has no on-wire Ping/Pong: every carrier mode must disable both the
/// read-idle watchdog and the client keepalive tick, and rely on HTTP transport
/// liveness plus server-side registry eviction instead.
#[test]
fn xhttp_carriers_disable_watchdog_and_keepalive() {
    for is_h3 in [true, false] {
        assert_eq!(carrier_liveness(is_h3, Some(Duration::from_secs(60))), (None, None));
        assert_eq!(carrier_liveness(is_h3, None), (None, None));
    }
}
