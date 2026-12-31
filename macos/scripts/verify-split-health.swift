import Foundation

func assertEqual<T: Equatable>(_ lhs: T, _ rhs: T, _ message: String) {
    if lhs != rhs {
        fputs("FAIL: \(message): got \(lhs), expected \(rhs)\n", stderr)
        exit(1)
    }
}

let healthyLine = #"2026-12-31T11:12:00.123Z  INFO outline_uplink::health: split_health uplink="cloud1" dns_ok=true tcp_stream_ok=true owf_carrier_ok=true diagnosis="healthy""#
let parsedHealthy = SplitHealthStatus.parse(fromLogLine: healthyLine)
assertEqual(parsedHealthy?.dnsOk, true, "healthy dnsOk")
assertEqual(parsedHealthy?.tcpStreamOk, true, "healthy tcpStreamOk")
assertEqual(parsedHealthy?.owfCarrierOk, true, "healthy owfCarrierOk")
assertEqual(parsedHealthy?.diagnosis, "healthy", "healthy diagnosis")

let stalledLine = #"2026-12-31T11:12:05.123Z  INFO outline_uplink::health: split_health uplink="cloud1" dns_ok=true tcp_stream_ok=false owf_carrier_ok=false diagnosis="owf_carrier_stalled""#
let parsedStalled = SplitHealthStatus.parse(fromLogLine: stalledLine)
assertEqual(parsedStalled?.dnsOk, true, "stalled dnsOk")
assertEqual(parsedStalled?.tcpStreamOk, false, "stalled tcpStreamOk")
assertEqual(parsedStalled?.owfCarrierOk, false, "stalled owfCarrierOk")
assertEqual(parsedStalled?.diagnosis, "owf_carrier_stalled", "stalled diagnosis")

let unrelatedLine = "2026-12-31T11:12:05.123Z  INFO outline_tun::device: configured IP 10.0.85.2/32"
assertEqual(SplitHealthStatus.parse(fromLogLine: unrelatedLine), nil, "unrelated line")

print("PASS: SplitHealthStatus tests")
