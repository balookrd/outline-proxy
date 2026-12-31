import Foundation

/// Parsed split health status emitted by `outline-uplink` (`split_health` log event).
public struct SplitHealthStatus: Equatable, Sendable {
    public let dnsOk: Bool
    public let tcpStreamOk: Bool
    public let owfCarrierOk: Bool
    public let diagnosis: String

    public init(dnsOk: Bool, tcpStreamOk: Bool, owfCarrierOk: Bool, diagnosis: String) {
        self.dnsOk = dnsOk
        self.tcpStreamOk = tcpStreamOk
        self.owfCarrierOk = owfCarrierOk
        self.diagnosis = diagnosis
    }

    /// Parses a `split_health` log line (including optional ANSI color escapes).
    public static func parse(fromLogLine line: String) -> SplitHealthStatus? {
        let clean = line.replacingOccurrences(
            of: #"\u{001B}\[[0-9;]*m"#,
            with: "",
            options: .regularExpression
        )
        guard clean.contains("split_health"),
              clean.contains("dns_ok=") else {
            return nil
        }

        guard let dnsOk = extractBool(key: "dns_ok", in: clean),
              let tcpOk = extractBool(key: "tcp_stream_ok", in: clean),
              let owfOk = extractBool(key: "owf_carrier_ok", in: clean) else {
            return nil
        }
        let diagnosis = extractQuoted(key: "diagnosis", in: clean) ?? "unknown"
        return SplitHealthStatus(
            dnsOk: dnsOk,
            tcpStreamOk: tcpOk,
            owfCarrierOk: owfOk,
            diagnosis: diagnosis
        )
    }

    private static func extractBool(key: String, in text: String) -> Bool? {
        let prefix = "\(key)="
        guard let range = text.range(of: prefix) else { return nil }
        let rest = text[range.upperBound...]
        if rest.hasPrefix("true") { return true }
        if rest.hasPrefix("false") { return false }
        return nil
    }

    private static func extractQuoted(key: String, in text: String) -> String? {
        let prefix = "\(key)=\""
        guard let range = text.range(of: prefix) else { return nil }
        let rest = text[range.upperBound...]
        guard let end = rest.firstIndex(of: "\"") else { return nil }
        return String(rest[..<end])
    }
}
