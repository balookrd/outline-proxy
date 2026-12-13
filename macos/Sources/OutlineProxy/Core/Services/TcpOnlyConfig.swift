import Foundation

/// Utility to sanitize TOML configurations and link strings to enforce TCP-only mode (h2/h1 instead of h3).
///
/// Designed to eliminate UDP/QUIC (HTTP/3) connection attempts in networks where UDP 443
/// is blocked or heavily throttled.
public enum TcpOnlyConfig {

    private static let h3TransportRegex: NSRegularExpression = {
        let pattern = #"(?m)^(\s*(?:transport|vless_mode|ss_mode|owf_mode|tcp_mode|udp_mode)\s*=\s*["'])(?:xhttp_h3|ws_h3)(["'])"#
        return try! NSRegularExpression(pattern: pattern)
    }()

    private static let linkDoubleQuoteRegex: NSRegularExpression = {
        let pattern = #"(?m)^(\s*link\s*=\s*")((?:[^"\\]|\\.)*)(")"#
        return try! NSRegularExpression(pattern: pattern)
    }()

    private static let linkSingleQuoteRegex: NSRegularExpression = {
        let pattern = #"(?m)^(\s*link\s*=\s*')([^']*)(')"#
        return try! NSRegularExpression(pattern: pattern)
    }()

    private static let alpnH3QueryRegex: NSRegularExpression = {
        let pattern = #"([?&]alpn=)([^&#"'\s]*)"#
        return try! NSRegularExpression(pattern: pattern, options: .caseInsensitive)
    }()

    /// Rewrites h3 carrier transports (xhttp_h3 -> xhttp_h2, ws_h3 -> ws_h2) and strips h3 from alpn query parameters in links.
    public static func apply(to rawToml: String) -> String {
        var result = rawToml

        // 1. Replace carrier transports (xhttp_h3 -> xhttp_h2, ws_h3 -> ws_h2)
        let nsString = result as NSString
        let transportMatches = h3TransportRegex.matches(in: result, range: NSRange(location: 0, length: nsString.length))
        for match in transportMatches.reversed() {
            guard match.numberOfRanges == 3 else { continue }
            let fullRange = match.range(at: 0)
            let prefixRange = match.range(at: 1)
            let suffixRange = match.range(at: 2)
            let prefix = nsString.substring(with: prefixRange)
            let suffix = nsString.substring(with: suffixRange)
            let matchedText = nsString.substring(with: fullRange)
            let replTransport = matchedText.contains("xhttp_h3") ? "xhttp_h2" : "ws_h2"
            let replacement = "\(prefix)\(replTransport)\(suffix)"
            result = (result as NSString).replacingCharacters(in: fullRange, with: replacement)
        }

        // 2. Sanitize embedded links in TOML
        for regex in [linkDoubleQuoteRegex, linkSingleQuoteRegex] {
            let updatedNsString = result as NSString
            let linkMatches = regex.matches(in: result, range: NSRange(location: 0, length: updatedNsString.length))
            for match in linkMatches.reversed() {
                guard match.numberOfRanges == 4 else { continue }
                let fullRange = match.range(at: 0)
                let prefix = updatedNsString.substring(with: match.range(at: 1))
                let linkText = updatedNsString.substring(with: match.range(at: 2))
                let suffix = updatedNsString.substring(with: match.range(at: 3))
                let sanitizedLink = enforceLink(linkText)
                let replacement = "\(prefix)\(sanitizedLink)\(suffix)"
                result = (result as NSString).replacingCharacters(in: fullRange, with: replacement)
            }
        }

        return injectImplicitOwfModeH2(result)
    }

    private static func injectImplicitOwfModeH2(_ toml: String) -> String {
        let lines = toml.components(separatedBy: "\n")
        var out: [String] = []
        out.reserveCapacity(lines.count + 4)
        var i = 0
        while i < lines.count {
            var end = i + 1
            while end < lines.count && !lines[end].trimmingCharacters(in: .whitespaces).hasPrefix("[") {
                end += 1
            }
            var hasOwfUrl = false
            var hasOwfMode = false
            var hasLink = false
            for k in i..<end {
                let t = lines[k].trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("#") { continue }
                if lineHasTomlKey(t, key: "owf_url") { hasOwfUrl = true }
                if lineHasTomlKey(t, key: "owf_mode") { hasOwfMode = true }
                if lineHasTomlKey(t, key: "link") { hasLink = true }
            }
            var injected = false
            for k in i..<end {
                let line = lines[k]
                out.append(line)
                if hasOwfUrl && !hasOwfMode && !hasLink && !injected {
                    let t = line.trimmingCharacters(in: .whitespaces)
                    if !t.hasPrefix("#") && lineHasTomlKey(t, key: "owf_url") {
                        let indent = String(line.prefix { $0 == " " || $0 == "\t" })
                        out.append("\(indent)owf_mode = \"xhttp_h2\"")
                        injected = true
                    }
                }
            }
            i = end
        }
        return out.joined(separator: "\n")
    }

    private static func lineHasTomlKey(_ trimmed: String, key: String) -> Bool {
        for candidate in [key, "\"\(key)\"", "'\(key)'"] {
            if trimmed.hasPrefix(candidate) {
                let rest = trimmed.dropFirst(candidate.count).trimmingCharacters(in: .whitespaces)
                if rest.hasPrefix("=") {
                    return true
                }
            }
        }
        return false
    }

    /// Rewrites `alpn=...` query parameters in a link string so that `h3` is eliminated and replaced with `h2` if necessary.
    /// For `owf://` links without an explicit `alpn=` parameter, inserts `?alpn=h2` or `&alpn=h2` before any `#fragment`.
    public static func enforceLink(_ link: String) -> String {
        let trimmed = link.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return link }

        let hashIndex = trimmed.firstIndex(of: "#")
        let base = hashIndex.map { String(trimmed[..<$0]) } ?? trimmed
        let fragment = hashIndex.map { String(trimmed[$0...]) } ?? ""

        let baseNs = base as NSString
        let matches = alpnH3QueryRegex.matches(in: base, range: NSRange(location: 0, length: baseNs.length))
        if matches.isEmpty {
            guard trimmed.lowercased().hasPrefix("owf://") else {
                return link
            }
            let sep: String
            if !base.contains("?") {
                sep = "?"
            } else if base.hasSuffix("?") || base.hasSuffix("&") {
                sep = ""
            } else {
                sep = "&"
            }
            return "\(base)\(sep)alpn=h2\(fragment)"
        }

        var rewrittenBase = base
        for match in matches.reversed() {
            guard match.numberOfRanges == 3 else { continue }
            let fullRange = match.range(at: 0)
            let prefixRange = match.range(at: 1)
            let alpnRange = match.range(at: 2)
            let currentNs = rewrittenBase as NSString
            let prefix = currentNs.substring(with: prefixRange)
            let rawAlpn = currentNs.substring(with: alpnRange)

            let normalizedComma = rawAlpn.replacingOccurrences(of: "%2C", with: ",", options: .caseInsensitive)
            let tokens = normalizedComma.components(separatedBy: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            let clean = tokens.filter { $0.lowercased() != "h3" }
            let newAlpn = clean.isEmpty ? "h2" : clean.joined(separator: ",")
            let replacement = "\(prefix)\(newAlpn)"
            rewrittenBase = currentNs.replacingCharacters(in: fullRange, with: replacement)
        }
        return "\(rewrittenBase)\(fragment)"
    }
}
