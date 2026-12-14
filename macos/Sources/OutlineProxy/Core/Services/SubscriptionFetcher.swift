import Foundation

/// Fetches config subscriptions from remote HTTPS URLs.
public enum SubscriptionFetcher {

    public static let maxResponseBytes = 512 * 1024 // 512 KiB max config size

    public static func updateSubscription(_ profile: ServerProfile) async throws -> ServerProfile {
        guard let url = URL(string: profile.configUrl),
              let scheme = url.scheme?.lowercased(),
              scheme == "https" else {
            throw NSError(domain: "SubscriptionFetcher", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Некорректный URL подписки: разрешён только защищённый протокол https://"
            ])
        }

        var request = URLRequest(url: url)
        request.timeoutInterval = 15
        request.setValue("OutlineProxy-macOS/1.0", forHTTPHeaderField: "User-Agent")

        let (bytesStream, response) = try await URLSession.shared.bytes(for: request)
        guard let httpResponse = response as? HTTPURLResponse, (200...299).contains(httpResponse.statusCode) else {
            let code = (response as? HTTPURLResponse)?.statusCode ?? 0
            throw NSError(domain: "SubscriptionFetcher", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Ошибка загрузки подписки: статус HTTP \(code)"
            ])
        }

        if let contentLengthStr = httpResponse.value(forHTTPHeaderField: "Content-Length"),
           let contentLength = Int(contentLengthStr),
           contentLength > maxResponseBytes {
            throw NSError(domain: "SubscriptionFetcher", code: 4, userInfo: [
                NSLocalizedDescriptionKey: "Размер файла конфигурации превышает лимит \(maxResponseBytes / 1024) КБ"
            ])
        }

        var data = Data()
        for try await byte in bytesStream {
            if data.count >= maxResponseBytes {
                throw NSError(domain: "SubscriptionFetcher", code: 4, userInfo: [
                    NSLocalizedDescriptionKey: "Размер файла конфигурации превышает лимит \(maxResponseBytes / 1024) КБ"
                ])
            }
            data.append(byte)
        }

        guard let content = String(data: data, encoding: .utf8) else {
            throw NSError(domain: "SubscriptionFetcher", code: 3, userInfo: [
                NSLocalizedDescriptionKey: "Конфигурация не в формате UTF-8"
            ])
        }

        let trimmed = content.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw NSError(domain: "SubscriptionFetcher", code: 5, userInfo: [
                NSLocalizedDescriptionKey: "Получен пустой ответ конфигурации"
            ])
        }

        let lower = trimmed.lowercased()
        if lower.contains("<!doctype html") || lower.contains("<html") || lower.hasPrefix("<?xml") {
            throw NSError(domain: "SubscriptionFetcher", code: 6, userInfo: [
                NSLocalizedDescriptionKey: "Ответ сервера содержит HTML/XML вместо конфигурации"
            ])
        }

        guard let normalizedToml = normalizeSubscriptionBody(content) else {
            throw NSError(domain: "SubscriptionFetcher", code: 7, userInfo: [
                NSLocalizedDescriptionKey: "Невалидный формат подписки: ожидается TOML-конфигурация ([tun] / [[outline.uplinks]]) или список ссылок owf://, vless://, ss://"
            ])
        }

        var updated = profile
        updated.cachedToml = normalizedToml
        updated.updatedAt = Date().timeIntervalSince1970
        ProfileStore.shared.updateProfile(updated)
        return updated
    }

    public static func looksLikeTomlConfig(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        let sectionHeaders: Set<String> = [
            "[tun]",
            "[outline]",
            "[[outline.uplinks]]",
            "[[uplinks]]"
        ]
        for rawLine in trimmed.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if sectionHeaders.contains(line) {
                return true
            }
        }
        return false
    }

    /// Normalizes a subscription response body (TOML or plain/Base64 `.txt` list of share links) into valid TOML.
    public static func normalizeSubscriptionBody(_ content: String) -> String? {
        let cleanContent = content.hasPrefix("\u{FEFF}") ? String(content.dropFirst()) : content
        let trimmed = cleanContent.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let lower = trimmed.lowercased()
        if lower.contains("<!doctype html") || lower.contains("<html") || lower.hasPrefix("<?xml") {
            return nil
        }

        if looksLikeTomlConfig(trimmed) {
            return cleanContent
        }

        if let links = extractShareLinks(from: trimmed) {
            return buildTomlFromLinks(links)
        }

        if let decoded = decodeBase64Subscription(trimmed),
           let links = extractShareLinks(from: decoded) {
            return buildTomlFromLinks(links)
        }

        return nil
    }

    private static func extractShareLinks(from text: String) -> [(transport: String, link: String)]? {
        var links: [(transport: String, link: String)] = []
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let lower = line.lowercased()
            if lower.hasPrefix("ssconf://") { continue }

            let transport: String
            let prefixLen: Int
            if lower.hasPrefix("owf://") {
                transport = "owf"
                prefixLen = 6
            } else if lower.hasPrefix("vless://") {
                transport = "vless"
                prefixLen = 8
            } else if lower.hasPrefix("ss://") {
                transport = "ss"
                prefixLen = 5
            } else {
                return nil
            }

            let normalizedLink = transport + "://" + String(line.dropFirst(prefixLen))
            if transport == "owf", ServerProfile.from(link: normalizedLink) == nil {
                return nil
            }
            links.append((transport: transport, link: normalizedLink))
        }
        return links.isEmpty ? nil : links
    }

    private static func decodeBase64Subscription(_ input: String) -> String? {
        let compact = input.filter { !$0.isWhitespace }
        guard !compact.isEmpty, compact.count % 4 != 1 else { return nil }
        var standard = compact
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = standard.count % 4
        if rem > 0 {
            standard.append(String(repeating: "=", count: 4 - rem))
        }
        guard let data = Data(base64Encoded: standard) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    private static func buildTomlFromLinks(_ links: [(transport: String, link: String)]) -> String {
        var lines: [String] = [
            "[tun]",
            "path = \"utun\"",
            "mtu = 1500",
            "sniff_quic = true",
            "",
            "[tun.tcp]",
            "sniffing = true",
            "",
            "[[uplink_group]]",
            "name = \"default\"",
            "mode = \"active_passive\"",
            "routing_scope = \"global\"",
            "tun_wire_dial = true",
            ""
        ]

        var usedNames = Set<String>()
        for (index, entry) in links.enumerated() {
            let parsedName = ServerProfile.from(link: entry.link)?.name.trimmingCharacters(in: .whitespacesAndNewlines)
            let baseName = (parsedName?.isEmpty == false) ? parsedName! : "uplink-\(index + 1)"
            var candidate = baseName
            var suffix = 2
            while !usedNames.insert(candidate).inserted {
                candidate = "\(baseName)-\(suffix)"
                suffix += 1
            }

            lines.append("[[outline.uplinks]]")
            lines.append("name = \"\(ConfigGenerator.escapeToml(candidate))\"")
            lines.append("group = \"default\"")
            lines.append("transport = \"\(entry.transport)\"")
            lines.append("link = \"\(ConfigGenerator.escapeToml(entry.link))\"")
            lines.append("")
        }

        return lines.joined(separator: "\n")
    }
}
