import Foundation

/// A saved server profile for Outline Proxy macOS.
///
/// Models manual links (OWF / VLESS / Shadowsocks) and HTTPS config subscriptions,
/// matching the Android model.
public struct ServerProfile: Identifiable, Codable, Equatable, Sendable {
    public var id: String
    public var name: String
    public var transport: String // "owf" | "vless" | "ss"
    public var link: String      // owf://..., vless://... or ss://...
    public var paddingEnabled: Bool
    public var tcpOnly: Bool
    public var rawTomlOverride: String
    public var configUrl: String
    public var cachedToml: String
    public var updatedAt: Double

    enum CodingKeys: String, CodingKey {
        case id, name, transport, link, paddingEnabled, tcpOnly, rawTomlOverride, configUrl, cachedToml, updatedAt
    }

    public init(
        id: String = UUID().uuidString,
        name: String = "",
        transport: String = "vless",
        link: String = "",
        paddingEnabled: Bool = false,
        tcpOnly: Bool = false,
        rawTomlOverride: String = "",
        configUrl: String = "",
        cachedToml: String = "",
        updatedAt: Double = Date().timeIntervalSince1970
    ) {
        self.id = id
        self.name = name
        self.transport = transport
        self.link = link
        self.paddingEnabled = paddingEnabled
        self.tcpOnly = tcpOnly
        self.rawTomlOverride = rawTomlOverride
        self.configUrl = configUrl
        self.cachedToml = cachedToml
        self.updatedAt = updatedAt
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        name = try container.decode(String.self, forKey: .name)
        transport = try container.decode(String.self, forKey: .transport)
        link = try container.decode(String.self, forKey: .link)
        let decodedPadding = try container.decodeIfPresent(Bool.self, forKey: .paddingEnabled) ?? false
        paddingEnabled = (transport.lowercased() == "owf") ? true : decodedPadding
        tcpOnly = try container.decodeIfPresent(Bool.self, forKey: .tcpOnly) ?? false
        rawTomlOverride = try container.decodeIfPresent(String.self, forKey: .rawTomlOverride) ?? ""
        configUrl = try container.decodeIfPresent(String.self, forKey: .configUrl) ?? ""
        cachedToml = try container.decodeIfPresent(String.self, forKey: .cachedToml) ?? ""
        updatedAt = try container.decodeIfPresent(Double.self, forKey: .updatedAt) ?? Date().timeIntervalSince1970
    }

    public var isSubscription: Bool {
        !configUrl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    /// Parses a share link (`owf://...`, `ss://...`, `vless://...`, `outline://...`) or HTTPS subscription URL into a profile.
    public static func from(link: String) -> ServerProfile? {
        var trimmed = link.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { return nil }

        // Support outline:// protocol wrappers (plain or base64/base64url-encoded inner URI)
        if trimmed.lowercased().hasPrefix("outline://") {
            trimmed = String(trimmed.dropFirst("outline://".count)).trimmingCharacters(in: .whitespacesAndNewlines)
            let candidateLower = trimmed.lowercased()
            if !candidateLower.hasPrefix("owf://") &&
                !candidateLower.hasPrefix("vless://") &&
                !candidateLower.hasPrefix("ss://") &&
                !candidateLower.hasPrefix("https://"),
               let decodedInner = decodeFlexibleBase64String(trimmed) {
                trimmed = decodedInner.trimmingCharacters(in: .whitespacesAndNewlines)
            }
        }

        let lower = trimmed.lowercased()
        let transport: String
        if lower.hasPrefix("owf://") {
            transport = "owf"
            trimmed = "owf://" + String(trimmed.dropFirst("owf://".count))
            if !isValidOwfShareLink(trimmed) {
                return nil
            }
        } else if lower.hasPrefix("vless://") {
            transport = "vless"
            trimmed = "vless://" + String(trimmed.dropFirst("vless://".count))
        } else if lower.hasPrefix("ss://") {
            transport = "ss"
            trimmed = "ss://" + String(trimmed.dropFirst("ss://".count))
        } else if lower.hasPrefix("https://") {
            // Subscription URL (HTTPS only)
            return ServerProfile(
                name: "Подписка",
                configUrl: trimmed
            )
        } else {
            return nil
        }

        let name: String
        if let remark = extractRemark(from: trimmed) {
            name = remark
        } else {
            name = extractHost(from: trimmed) ?? (transport.uppercased() + " сервер")
        }

        return ServerProfile(
            name: name,
            transport: transport,
            link: trimmed,
            paddingEnabled: transport == "owf"
        )
    }

    private static func isValidOwfShareLink(_ link: String) -> Bool {
        let base = link.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? link
        guard let components = URLComponents(string: base),
              components.scheme?.lowercased() == "owf",
              components.password == nil,
              let secret = components.user,
              isValidOwfSecret(secret),
              let host = components.host,
              sanitizeHost(host) != nil,
              let port = components.port,
              (1...65535).contains(port) else {
            return false
        }

        let queryItems = components.queryItems ?? []
        let allowedKeys: Set<String> = ["sni", "fp", "alpn", "path", "host", "security", "cookie"]
        var seenKeys = Set<String>()
        var securityNone = false
        var alpnRaw: String? = nil
        var hasExplicitPathParam = false
        for item in queryItems {
            let name = item.name.lowercased()
            if name == "pad" || name == "padding" {
                return false
            }
            if !allowedKeys.contains(name) || !seenKeys.insert(name).inserted {
                return false
            }
            let val = item.value ?? ""
            switch name {
            case "sni":
                if !val.isEmpty {
                    if val.contains("[") || val.contains("]") || isIpLiteral(val) {
                        return false
                    }
                }
            case "fp":
                if !val.isEmpty {
                    let lower = val.lowercased()
                    if lower != "chrome" && lower != "firefox" && lower != "safari" {
                        return false
                    }
                }
            case "security":
                let sec = val.lowercased()
                if !sec.isEmpty && sec != "tls" && sec != "none" {
                    return false
                }
                securityNone = (sec == "none")
            case "alpn":
                alpnRaw = val.lowercased()
            case "path":
                if !val.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    hasExplicitPathParam = true
                }
            default:
                break
            }
        }
        if let alpn = alpnRaw {
            let tokens = alpn.split(separator: ",", omittingEmptySubsequences: false).map {
                $0.trimmingCharacters(in: .whitespaces)
            }
            if tokens.isEmpty || tokens.contains(where: { $0.isEmpty }) {
                return false
            }
            for token in tokens {
                if token == "h3" && securityNone {
                    return false
                }
                if token != "h3" && token != "h2" && token != "h1" && token != "http/1.1" {
                    return false
                }
            }
        }
        return (!components.path.isEmpty && components.path != "/") || hasExplicitPathParam
    }

    private static func isIpLiteral(_ value: String) -> Bool {
        var sin = in_addr()
        var sin6 = in6_addr()
        return value.withCString { inet_pton(AF_INET, $0, &sin) == 1 || inet_pton(AF_INET6, $0, &sin6) == 1 }
    }

    private static func isValidOwfSecret(_ secret: String) -> Bool {
        guard secret.count == 43,
              secret.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil else {
            return false
        }
        let standard = secret
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/") + "="
        guard let data = Data(base64Encoded: standard), data.count == 32 else {
            return false
        }
        return true
    }

    private static func extractRemark(from link: String) -> String? {
        guard let hashIndex = link.lastIndex(of: "#") else { return nil }
        let fragment = String(link[link.index(after: hashIndex)...])
        guard !fragment.isEmpty else { return nil }
        let decoded = fragment.removingPercentEncoding ?? fragment
        let cleaned = decoded
            .replacingOccurrences(of: "\r", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? nil : cleaned
    }

    public var serverHost: String? {
        if !link.isEmpty, let host = ServerProfile.extractHost(from: link) {
            return host
        }
        if !cachedToml.isEmpty {
            for line in cachedToml.components(separatedBy: .newlines) {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.hasPrefix("link =") || trimmed.hasPrefix("link=") ||
                    trimmed.hasPrefix("owf_url =") || trimmed.hasPrefix("owf_url=") {
                    if let host = ServerProfile.extractHost(from: trimmed) {
                        return host
                    }
                }
            }
        }
        if !configUrl.isEmpty, let url = URL(string: configUrl), let host = url.host {
            return ServerProfile.sanitizeHost(host)
        }
        return nil
    }

    public var displayName: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            return trimmed
        }
        if isSubscription {
            return "Подписка"
        }
        if let host = serverHost {
            return host
        }
        return transport.uppercased() + " сервер"
    }

    private static func decodeFlexibleBase64String(_ raw: String) -> String? {
        var standard = raw
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = standard.count % 4
        if rem == 1 {
            return nil
        } else if rem > 1 {
            standard += String(repeating: "=", count: 4 - rem)
        }
        guard let data = Data(base64Encoded: standard),
              let text = String(data: data, encoding: .utf8) else {
            return nil
        }
        return text
    }

    public static func sanitizeHost(_ host: String) -> String? {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        guard trimmed.range(of: "^[a-zA-Z0-9.:\\[\\]-]+$", options: .regularExpression) != nil else {
            return nil
        }
        let clean = trimmed.replacingOccurrences(of: "[", with: "").replacingOccurrences(of: "]", with: "")
        guard let first = clean.first else {
            return nil
        }
        let isCompressedIpv6 = clean.hasPrefix("::")
            && clean.contains(where: { $0.isHexDigit })
            && clean.allSatisfy { $0.isHexDigit || $0 == ":" || $0 == "." }
        guard first.isLetter || first.isNumber || isCompressedIpv6 else {
            return nil
        }
        return clean
    }

    public static func extractHost(from urlStr: String) -> String? {
        var working = urlStr
        let hasScheme: Bool
        if let schemeRange = working.range(of: "://") {
            working = String(working[schemeRange.upperBound...])
            hasScheme = true
        } else {
            guard working.contains("@") else { return nil }
            hasScheme = false
        }

        if let qOrHash = working.firstIndex(where: { $0 == "?" || $0 == "#" }) {
            working = String(working[..<qOrHash])
        }
        if let atIndex = working.lastIndex(of: "@") {
            working = String(working[working.index(after: atIndex)...])
        } else if !hasScheme {
            return nil
        }

        let hostPort = working.prefix {
            $0 != "/" && $0 != "\"" && $0 != "'" && !$0.isWhitespace
        }
        let rawHost: String
        if hostPort.hasPrefix("["), let closeIdx = hostPort.firstIndex(of: "]") {
            rawHost = String(hostPort[hostPort.index(after: hostPort.startIndex)..<closeIdx])
        } else {
            rawHost = String(hostPort.prefix { $0 != ":" })
        }
        return sanitizeHost(rawHost)
    }
}
