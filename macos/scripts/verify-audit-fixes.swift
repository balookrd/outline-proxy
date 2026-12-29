import Foundation

// MARK: - Test Runner for macOS Security Audit Fixes

func assertEq<T: Equatable>(_ actual: T, _ expected: T, _ msg: String) {
    if actual != expected {
        print("FAIL: \(msg) - Expected [\(expected)], got [\(actual)]")
        exit(1)
    }
}

func assertTrue(_ condition: Bool, _ msg: String) {
    if !condition {
        print("FAIL: \(msg)")
        exit(1)
    }
}

// 1. Shell Quoting Test
func testShellQuote() {
    print("-> Testing shellQuote...")
    func shellQuote(_ string: String) -> String {
        "'" + string.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    let malicious = "hello; rm -rf /; echo $(whoami); `id`"
    let quoted = shellQuote(malicious)
    assertEq(quoted, "'hello; rm -rf /; echo $(whoami); `id`'", "shellQuote must wrap in single quotes without executing")

    let withQuotes = "it's a test"
    assertEq(shellQuote(withQuotes), "'it'\\''s a test'", "shellQuote must escape single quotes as '\\''")
    print("   [OK] shellQuote passed")
}

// 2. TOML Escaping & Transport Sanitization Test
func testTomlSanitization() {
    print("-> Testing TOML Escaping and Transport Sanitization...")
    func escapeToml(_ str: String) -> String {
        var result = ""
        result.reserveCapacity(str.count + 8)
        for scalar in str.unicodeScalars {
            switch scalar.value {
            case 0x5C: result.append("\\\\")
            case 0x22: result.append("\\\"")
            case 0x0A: result.append("\\n")
            case 0x0D: result.append("\\r")
            case 0x09: result.append("\\t")
            case 0x08: result.append("\\b")
            case 0x0C: result.append("\\f")
            case 0x00...0x1F, 0x7F:
                result.append(String(format: "\\u%04x", scalar.value))
            default:
                result.append(Character(scalar))
            }
        }
        return result
    }

    let maliciousName = "test\"\n[evil_section]\ninjected = \"true"
    let escaped = escapeToml(maliciousName)
    assertTrue(!escaped.contains("\n"), "escapeToml must not allow raw newlines")
    assertTrue(escaped.contains("\\n"), "escapeToml must escape newlines as \\n")
    assertTrue(escaped.contains("\\\""), "escapeToml must escape quotes as \\\"")

    let allowedTransports: Set<String> = [
        "owf", "vless", "ss", "xhttp_h2", "xhttp_h3"
    ]
    func sanitizeTransport(_ transport: String) -> String {
        let trimmed = transport.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if allowedTransports.contains(trimmed) { return trimmed }
        return "vless"
    }

    assertEq(sanitizeTransport("owf"), "owf", "OWF transport allowed")
    assertEq(sanitizeTransport("xhttp_h3"), "xhttp_h3", "Valid transport allowed")
    assertEq(sanitizeTransport("ws_h2"), "vless", "Removed WS transport falls back")
    assertEq(sanitizeTransport("vless\n[injected]"), "vless", "Malicious transport falls back to vless")
    assertEq(sanitizeTransport("unknown_protocol"), "vless", "Unknown transport falls back to vless")
    print("   [OK] TOML sanitization passed")
}

// 3. Host Sanitization Test
func testHostSanitization() {
    print("-> Testing Host Sanitization...")
    func sanitizeHost(_ host: String) -> String? {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        guard trimmed.range(of: "^[a-zA-Z0-9.:\\[\\]-]+$", options: .regularExpression) != nil else {
            return nil
        }
        let clean = trimmed.replacingOccurrences(of: "[", with: "").replacingOccurrences(of: "]", with: "")
        return clean.isEmpty ? nil : clean
    }

    assertEq(sanitizeHost("vpn.example.com"), "vpn.example.com", "Valid domain allowed")
    assertEq(sanitizeHost("192.168.1.1"), "192.168.1.1", "Valid IPv4 allowed")
    assertEq(sanitizeHost("[2001:db8::1]"), "2001:db8::1", "Valid IPv6 allowed without brackets")
    assertTrue(sanitizeHost("example.com; rm -rf /") == nil, "Shell injection in host rejected")
    assertTrue(sanitizeHost("example.com$(id)") == nil, "Command substitution rejected")
    assertTrue(sanitizeHost("example.com`id`") == nil, "Backtick substitution rejected")
    assertTrue(sanitizeHost("evil|cat /etc/passwd") == nil, "Pipe injection rejected")
    print("   [OK] Host sanitization passed")
}

// 4. Update Installer Asset Sanitization Test
func testAssetSanitization() {
    print("-> Testing Asset Name Sanitization...")
    func sanitizeAsset(_ assetName: String) -> Bool {
        let trimmedName = assetName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty,
              !trimmedName.contains("/"),
              !trimmedName.contains("\\"),
              !trimmedName.contains(".."),
              trimmedName != ".",
              trimmedName.lowercased().hasSuffix(".dmg") else {
            return false
        }
        return true
    }

    assertTrue(sanitizeAsset("OutlineProxy-1.0.0.dmg"), "Valid DMG name accepted")
    assertTrue(!sanitizeAsset("../../.bashrc"), "Path traversal rejected")
    assertTrue(!sanitizeAsset("../evil.dmg"), "Path traversal with .dmg rejected")
    assertTrue(!sanitizeAsset("evil.exe"), "Non-dmg rejected")
    assertTrue(!sanitizeAsset("/etc/sudoers"), "Absolute path rejected")
    print("   [OK] Asset sanitization passed")
}

// 5. Real tun-runner.sh BSD Compatibility & Host Extraction Test
func runBash(_ args: [String]) -> (Int32, String) {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/bin/bash")
    proc.arguments = args
    let pipe = Pipe()
    proc.standardOutput = pipe
    proc.standardError = pipe
    do {
        try proc.run()
    } catch {
        return (-1, error.localizedDescription)
    }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    proc.waitUntilExit()
    return (proc.terminationStatus, String(data: data, encoding: .utf8) ?? "")
}

func testTunRunnerScript() {
    print("-> Testing real macos/Resources/tun-runner.sh...")
    let scriptDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    let runnerURL = scriptDir.deletingLastPathComponent().appendingPathComponent("Resources/tun-runner.sh")
    guard let content = try? String(contentsOf: runnerURL, encoding: .utf8) else {
        print("FAIL: Cannot read \(runnerURL.path)")
        exit(1)
    }

    let (syntaxCode, syntaxOut) = runBash(["-n", runnerURL.path])
    assertEq(syntaxCode, 0, "bash -n tun-runner.sh failed: \(syntaxOut)")

    // BSD /sbin/route and macOS dig reject `--` with `bad keyword: -` / `Invalid option: --`
    for (idx, line) in content.components(separatedBy: .newlines).enumerated() {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("#") { continue }
        if trimmed.contains("/sbin/route") {
            assertTrue(!trimmed.contains(" -- "), "Line \(idx + 1) passes GNU `--` to BSD /sbin/route: \(trimmed)")
        }
        if trimmed.contains("dig ") {
            assertTrue(!trimmed.contains(" -- "), "Line \(idx + 1) passes unsupported `--` to macOS dig: \(trimmed)")
        }
    }

    assertTrue(content.contains("STATE_PATH="), "tun-runner.sh must isolate STATE_PATH inside RUN_DIR")
    assertTrue(content.contains("-reject"), "tun-runner.sh must use -reject for IPv6 leak prevention so apps fail over to IPv4 immediately")
    assertTrue(!content.contains("-blackhole"), "tun-runner.sh must not silently blackhole IPv6 packets")

    // Source helper functions from tun-runner.sh (guarded by TUN_RUNNER_LIB_ONLY=1) and test host extraction + validation
    let tmpCfg = FileManager.default.temporaryDirectory.appendingPathComponent("tun-runner-test-\(UUID().uuidString).toml")
    defer { try? FileManager.default.removeItem(at: tmpCfg) }

    let sampleToml = """
    [[outline.uplinks]]
    link = "vless://uuid@edge1.example.com:443?type=xhttp#edge1"

      [[outline.uplinks.fallbacks]]
      link = "ss://YWJj@203.0.113.10"

    [[outline.uplinks]]
    ws_url = "wss://ws.example.com:8443/secret"
    server_addr = "198.51.100.7:9000"

    [[outline.uplinks]]
    link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf-link.example.com:443/api/v1/sync?sni=owf-link.example.com&fp=chrome#OWF"

    [[outline.uplinks]]
    link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf-frag-at.example.com:443/api/v1/sync#alice@org"

    [[outline.uplinks]]
    owf_url = "https://owf-direct.example.com:443/api/v1/sync"
    vless_xhttp_url = "https://xhttp-direct.example.com:443/xh"

    [[outline.uplinks]]
    link = "vless://uuid@-flag-injection.example.com:443?type=ws"
    """
    try! sampleToml.write(to: tmpCfg, atomically: true, encoding: .utf8)

    let bashCmd = """
    set -e
    TUN_RUNNER_LIB_ONLY=1 source "\(runnerURL.path)"
    extract_valid_hosts "\(tmpCfg.path)" "-badhost.example.com"
    """
    let (extractCode, extractOut) = runBash(["-c", bashCmd])
    assertEq(extractCode, 0, "extract_valid_hosts execution failed: \(extractOut)")

    let hosts = Set(extractOut.split(whereSeparator: \.isNewline).map(String.init))
    assertTrue(hosts.contains("edge1.example.com"), "Must extract host from vless link with port, got: \(hosts)")
    assertTrue(hosts.contains("203.0.113.10"), "Must extract host from link without port before closing quote, got: \(hosts)")
    assertTrue(hosts.contains("ws.example.com"), "Must extract host from ws_url, got: \(hosts)")
    assertTrue(hosts.contains("198.51.100.7"), "Must extract host from server_addr, got: \(hosts)")
    assertTrue(hosts.contains("owf-link.example.com"), "Must extract host from owf:// link, got: \(hosts)")
    assertTrue(hosts.contains("owf-frag-at.example.com"), "Must extract host from owf:// link with @ in #fragment, got: \(hosts)")
    assertTrue(!hosts.contains("org"), "Must not mistake #alice@org fragment for host, got: \(hosts)")
    assertTrue(hosts.contains("owf-direct.example.com"), "Must extract host from owf_url, got: \(hosts)")
    assertTrue(hosts.contains("xhttp-direct.example.com"), "Must extract host from vless_xhttp_url, got: \(hosts)")
    assertTrue(!hosts.contains("-flag-injection.example.com"), "Must reject host starting with `-`, got: \(hosts)")
    assertTrue(!hosts.contains("-badhost.example.com"), "Must reject raw server_host starting with `-`, got: \(hosts)")

    print("   [OK] tun-runner.sh BSD compatibility and host extraction passed")
}

// 6. Real SubscriptionFetcher & ConfigGenerator OWF / .txt Subscription Test
func testSubscriptionNormalizationAndConfigGenerator() {
    print("-> Testing SubscriptionFetcher (.txt / base64 / TOML) and ConfigGenerator OWF...")
    let scriptDir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    let sourcesDir = scriptDir.deletingLastPathComponent().appendingPathComponent("Sources/OutlineProxy")
    let tmpDir = FileManager.default.temporaryDirectory
        .appendingPathComponent("sub-norm-test-\(UUID().uuidString)", isDirectory: true)
    try! FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tmpDir) }

    let driverURL = tmpDir.appendingPathComponent("driver.swift")
    let binURL = tmpDir.appendingPathComponent("sub-norm-test")

    let driverCode = #"""
    import Foundation

    func fail(_ msg: String) -> Never {
        fputs("FAIL: \(msg)\n", stderr)
        exit(1)
    }

    @main
    enum Driver {
        static func main() {
            // 1. ConfigGenerator must allow "owf" transport and keep padding enabled for owf
            if ConfigGenerator.sanitizeTransport("owf") != "owf" {
                fail("ConfigGenerator.sanitizeTransport(\"owf\") must return \"owf\"")
            }
            let owfProfile = ServerProfile(
                name: "OWF Edge",
                transport: "owf",
                link: "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.fleet.example:443/api/v1/sync?sni=owf.fleet.example&fp=chrome#OWF"
            )
            let generated = ConfigGenerator.generateConfig(for: owfProfile, mode: .socks5, socksPort: 1080, forceTcpOnly: false)
            if !generated.contains("transport = \"owf\"") {
                fail("Generated config must contain transport = \"owf\"")
            }
            if !generated.contains("enabled = true") {
                fail("Generated OWF config must enforce [padding] enabled = true")
            }
            if ConfigGenerator.sanitizeTransport("ws_h2") != "vless" {
                fail("ConfigGenerator must reject removed ws_h2 transport")
            }

            // 2. Plain .txt subscription with comments, owf://, vless://, ss://
            let plainTxt = """
            # Comment line
            owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.fleet.example:443/api/v1/sync?sni=owf.fleet.example&fp=chrome#OWF%20Primary
            vless://11111111-1111-1111-1111-111111111111@vless.fleet.example:443?type=xhttp#VLESS
            ss://YWVzLTI1Ni1nY206cGFzcw@ss.fleet.example:443?type=xhttp#SS
            """
            guard let plainToml = SubscriptionFetcher.normalizeSubscriptionBody(plainTxt) else {
                fail("Plain .txt subscription must normalize to TOML")
            }
            if !plainToml.contains("[[outline.uplinks]]") ||
               !plainToml.contains("transport = \"owf\"") ||
               !plainToml.contains("transport = \"vless\"") ||
               !plainToml.contains("transport = \"ss\"") {
                fail("Normalized plain .txt TOML missing expected uplinks: \(plainToml)")
            }
            if plainToml.contains("ssconf://") {
                fail("Normalized plain .txt TOML must not contain ssconf://")
            }
            if plainToml.contains("[padding]") {
                fail("Normalized plain .txt TOML must not force global [padding] on plain VLESS/SS links:\n\(plainToml)")
            }
            let rejectedLegacySubscriptions = [
                "ssconf://sub.example.com/legacy\n\(plainTxt)",
                "vless://11111111-1111-1111-1111-111111111111@vless.example.com:443?type=ws",
                "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:443?type=ws",
                "vless://11111111-1111-1111-1111-111111111111@vless.example.com:443",
                "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:443",
            ]
            for body in rejectedLegacySubscriptions {
                if SubscriptionFetcher.normalizeSubscriptionBody(body) != nil {
                    fail("SubscriptionFetcher must reject removed share-link format: \(body)")
                }
            }

            // 2b. ServerProfile.from(link:) must support outline://<base64(owf://...)> and compressed IPv6 [::1]
            let innerOwf = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.fleet.example:443/api/v1/sync?fp=chrome#WrappedOWF"
            let wrappedOwf = "outline://" + Data(innerOwf.utf8).base64EncodedString()
            guard let parsedWrapped = ServerProfile.from(link: wrappedOwf), parsedWrapped.transport == "owf", parsedWrapped.name == "WrappedOWF" else {
                fail("ServerProfile.from(link:) must decode outline://<base64(owf://...)>")
            }
            let ipv6LoopbackOwf = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@[::1]:443/api/v1/sync#LoopbackV6"
            guard let parsedV6 = ServerProfile.from(link: ipv6LoopbackOwf), parsedV6.transport == "owf" else {
                fail("ServerProfile.from(link:) must accept compressed IPv6 [::1] host")
            }
            for invalidLink in [
                "vless://11111111-1111-1111-1111-111111111111@vless.example.com:443?type=ws",
                "vless://11111111-1111-1111-1111-111111111111@vless.example.com:443",
                "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:443?type=ws",
                "ss://YWVzLTI1Ni1nY206cGFzcw@ss.example.com:443",
            ] where ServerProfile.from(link: invalidLink) != nil {
                fail("ServerProfile.from(link:) must reject removed share-link type: \(invalidLink)")
            }

            // 3. Base64-encoded .txt subscription
            let b64 = Data(plainTxt.utf8).base64EncodedString()
            guard let b64Toml = SubscriptionFetcher.normalizeSubscriptionBody(b64) else {
                fail("Base64 .txt subscription must normalize to TOML")
            }
            if !b64Toml.contains("[[outline.uplinks]]") || !b64Toml.contains("owf://") {
                fail("Normalized base64 TOML missing expected OWF uplink")
            }

            // 4. Real TOML subscription preserved
            let validToml = """
            [outline]
            [[outline.uplinks]]
            name = "edge"
            transport = "owf"
            owf_url = "https://owf.fleet.example:443/api/v1/sync"
            """
            if SubscriptionFetcher.normalizeSubscriptionBody(validToml) == nil {
                fail("Valid TOML subscription must be accepted")
            }
            let tcpOnlyImplicit = TcpOnlyConfig.apply(to: validToml)
            if !tcpOnlyImplicit.contains("owf_mode = \"xhttp_h2\"") {
                fail("TcpOnlyConfig.apply must inject owf_mode = \"xhttp_h2\" for structured OWF without explicit owf_mode:\n\(tcpOnlyImplicit)")
            }
            let legacyWsToml = """
            [[outline.uplinks]]
            transport = "ss"
            ss_mode = "ws_h3"
            """
            let unchangedWsToml = TcpOnlyConfig.apply(to: legacyWsToml)
            if !unchangedWsToml.contains(#"ss_mode = "ws_h3""#) ||
                unchangedWsToml.contains("ws_h2") {
                fail("TcpOnlyConfig must only rewrite XHTTP H3 modes:\n\(unchangedWsToml)")
            }

            // 5. Custom socksPort must apply to normalized .txt subscription in both socks5 and tun modes
            let subProfile = ServerProfile(
                name: "TXT Sub",
                configUrl: "https://sub.example.com/list.txt",
                cachedToml: plainToml
            )
            let socksCustom = ConfigGenerator.generateConfig(for: subProfile, mode: .socks5, socksPort: 1081, forceTcpOnly: false)
            if !socksCustom.contains("listen = \"127.0.0.1:1081\"") || socksCustom.contains("127.0.0.1:1080") {
                fail("Normalized .txt subscription must respect custom socksPort=1081 in socks5 mode:\n\(socksCustom)")
            }
            let tunCustom = ConfigGenerator.generateConfig(for: subProfile, mode: .tun, socksPort: 1081, forceTcpOnly: false)
            if !tunCustom.contains("listen = \"127.0.0.1:1081\"") || tunCustom.contains("127.0.0.1:1080") || !tunCustom.contains("path = \"utun\"") {
                fail("Normalized .txt subscription must respect custom socksPort=1081 in tun mode:\n\(tunCustom)")
            }

            // 6. Reject malformed owf:// links in .txt subscriptions, HTML, garbage, and plain URL with ?sni= (false `=` check)
            for malformedOwf in ["owf://", "owf://garbage", "owf://secret@"] {
                if SubscriptionFetcher.normalizeSubscriptionBody(malformedOwf) != nil {
                    fail("Malformed owf:// line in .txt subscription must be rejected: \(malformedOwf)")
                }
            }
            let html = "<!DOCTYPE html><html><body>Just a moment...</body></html>"
            if SubscriptionFetcher.normalizeSubscriptionBody(html) != nil {
                fail("HTML body must be rejected")
            }
            let garbage = "not-a-config-key = just-some-random-text"
            if SubscriptionFetcher.normalizeSubscriptionBody(garbage) != nil {
                fail("Arbitrary key=value garbage without TOML sections must be rejected")
            }
            let strayUrl = "https://example.com/login?sni=example.com"
            if SubscriptionFetcher.normalizeSubscriptionBody(strayUrl) != nil {
                fail("Stray URL with ?sni= must be rejected")
            }

            // 7. DeviceIdStore: cross-platform vector, UTF-8 BOM strip, quoted keys
            if DeviceIdStore.deriveFromHostId("test-host-id") != "06b0ba6d5b6227ac" {
                fail("DeviceIdStore.deriveFromHostId vector mismatch")
            }
            let bomToml = "\u{FEFF}[outline]\nname = \"a\"\n"
            let injectedBom = DeviceIdStore.injectIntoToml(bomToml, deviceId: "06b0ba6d5b6227ac")
            if injectedBom.contains("\u{FEFF}") || !injectedBom.hasPrefix("device_id = \"06b0ba6d5b6227ac\"\n[outline]") {
                fail("DeviceIdStore.injectIntoToml must strip UTF-8 BOM before prepending device_id:\n\(injectedBom)")
            }
            let quotedId = "\"device_id\" = \"fedcba9876543210\"\n[outline]\n"
            if DeviceIdStore.injectIntoToml(quotedId, deviceId: "06b0ba6d5b6227ac") != quotedId {
                fail("DeviceIdStore.injectIntoToml must detect double-quoted device_id key")
            }
            let singleQuotedId = "'device_id' = 'fedcba9876543210'\n[outline]\n"
            if DeviceIdStore.injectIntoToml(singleQuotedId, deviceId: "06b0ba6d5b6227ac") != singleQuotedId {
                fail("DeviceIdStore.injectIntoToml must detect single-quoted device_id key")
            }

            // 8. TcpOnlyConfig: extra spaces around '=', apostrophes in link, trailing # "comment"
            let alignedOwf = """
            [[outline.uplinks]]
            name = "aligned"
            transport = "owf"
            owf_url   = "https://owf.fleet.example:443/api/v1/sync"
            """
            let alignedOut = TcpOnlyConfig.apply(to: alignedOwf)
            if !alignedOut.contains("owf_mode = \"xhttp_h2\"") {
                fail("TcpOnlyConfig must inject owf_mode when owf_url has 2+ spaces before '=':\n\(alignedOut)")
            }

            let alignedExplicitMode = """
            [[outline.uplinks]]
            name = "explicit"
            transport = "owf"
            owf_url = "https://owf.fleet.example:443/api/v1/sync"
            owf_mode   = "xhttp_h1"
            """
            let alignedExplicitOut = TcpOnlyConfig.apply(to: alignedExplicitMode)
            if alignedExplicitOut.contains("owf_mode = \"xhttp_h2\"") {
                fail("TcpOnlyConfig must not duplicate owf_mode when existing key has 2+ spaces before '=':\n\(alignedExplicitOut)")
            }

            let apostropheLink = "link = \"owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.fleet.example:443/sync?cookie=a'b#tag\""
            let apostropheOut = TcpOnlyConfig.apply(to: apostropheLink)
            if !apostropheOut.contains("cookie=a'b&alpn=h2#tag\"") {
                fail("TcpOnlyConfig must preserve apostrophe inside double-quoted link:\n\(apostropheOut)")
            }

            let commentQuoteLink = "link = \"owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.fleet.example:443/sync\" # \"primary\""
            let commentQuoteOut = TcpOnlyConfig.apply(to: commentQuoteLink)
            if !commentQuoteOut.contains("sync?alpn=h2\" # \"primary\"") {
                fail("TcpOnlyConfig must not leak into trailing # \"comment\":\n\(commentQuoteOut)")
            }

            // 9. Strict owf:// validation parity with OwfShareLink::parse
            let invalidOwfLinks = [
                "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB@edge.example.com:443/api/v1/sync",
                "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync?cookie=auth_attempts",
                "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync?cookie=bad;name",
                "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync?cookie=",
                "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/..",
                "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/.",
                "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/%2e%2e/sync",
                "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/?path=/",
                "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/a?path=/b",
                "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/sync?sni=other.example.com",
                "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/sync?host=other.example.com:8443",
                "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/sync?host=edge.example.com:8443"
            ]
            for badLink in invalidOwfLinks {
                if ServerProfile.from(link: badLink) != nil {
                    fail("ServerProfile.from(link:) must reject invalid owf:// link: \(badLink)")
                }
            }
            let matchingPathLink = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync?path=%2Fapi%2Fv1%2Fsync&sni=EDGE.EXAMPLE.COM&host=edge.example.com:443&cookie=session_id"
            if ServerProfile.from(link: matchingPathLink) == nil {
                fail("ServerProfile.from(link:) must accept valid owf:// link with matching path/sni/host/cookie")
            }

            // 10. R5-14 percentEncodedPath (%25) & R5-06 UTF-8 BOM stripping
            let encodedPercentLink = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api%25sync/v1?path=%2Fapi%2525sync%2Fv1"
            if ServerProfile.from(link: encodedPercentLink) == nil {
                fail("ServerProfile.from(link:) must compare percentEncodedPath for %25")
            }
            let bomRawToml = "\u{FEFF}[outline]\n[[outline.uplinks]]\nname = \"bom\"\n"
            let bomProfile = ServerProfile(name: "bom", transport: "owf", link: matchingPathLink, rawTomlOverride: bomRawToml)
            let generatedBom = ConfigGenerator.generateConfig(for: bomProfile, mode: .socks5, socksPort: 1080)
            if generatedBom.contains("\u{FEFF}") {
                fail("ConfigGenerator.generateConfig must strip UTF-8 BOM before applyModeConfiguration:\n\(generatedBom)")
            }
            if let normBom = SubscriptionFetcher.normalizeSubscriptionBody(bomRawToml), normBom.contains("\u{FEFF}") {
                fail("SubscriptionFetcher.normalizeSubscriptionBody must strip UTF-8 BOM:\n\(normBom)")
            }

            // 11. Strip removed WebSocket (type=ws) fallbacks & subscription 12h auto-refresh check
            let subTomlWithWsFallbacks = """
            [tun]
            path = "utun"

            [[outline.uplinks]]
            name = "cloud1"
            link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud1.example.com:443/api/v1/sync?sni=cloud1.example.com&fp=chrome#cloud1"

              [[outline.uplinks.fallbacks]]
              link = "vless://11111111-1111-1111-1111-111111111111@cloud1.example.com:443?type=xhttp&mode=stream-one&security=tls#xhttp1"

              [[outline.uplinks.fallbacks]]
              link = "vless://11111111-1111-1111-1111-111111111111@cloud1.example.com:443?type=ws&security=tls#ws-vless"

              [[outline.uplinks.fallbacks]]
              link = "ss://YWVzLTI1Ni1nY206cGFzcw@cloud1.example.com:443?type=ws&security=tls#ws-ss"

              [[outline.uplinks.fallbacks]]
              link = "ss://YWVzLTI1Ni1nY206cGFzcw@cloud1.example.com:443?type=xhttp&mode=stream-one&security=tls#xhttp2"

            [[outline.uplinks]]
            name = "cloud2"
            link = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud2.example.com:443/api/v1/sync?sni=cloud2.example.com&fp=chrome#cloud2"
            """
            guard let normalizedSub = SubscriptionFetcher.normalizeSubscriptionBody(subTomlWithWsFallbacks) else {
                fail("SubscriptionFetcher.normalizeSubscriptionBody must accept TOML subscription with fallbacks")
            }
            if normalizedSub.contains("type=ws") {
                fail("SubscriptionFetcher.normalizeSubscriptionBody must strip type=ws fallbacks:\n\(normalizedSub)")
            }
            if !normalizedSub.contains("type=xhttp") || !normalizedSub.contains("name = \"cloud2\"") {
                fail("SubscriptionFetcher.normalizeSubscriptionBody must keep xhttp fallbacks and subsequent uplinks:\n\(normalizedSub)")
            }

            let cachedWsProfile = ServerProfile(
                name: "sub",
                transport: "vless",
                configUrl: "https://example.com/sub.toml",
                cachedToml: subTomlWithWsFallbacks,
                updatedAt: Date().timeIntervalSince1970
            )
            let generatedSub = ConfigGenerator.generateConfig(for: cachedWsProfile, mode: .socks5, socksPort: 1080)
            if generatedSub.contains("type=ws") {
                fail("ConfigGenerator.generateConfig must strip type=ws fallbacks from cachedToml:\n\(generatedSub)")
            }
            if !generatedSub.contains("type=xhttp") || !generatedSub.contains("name = \"cloud2\"") {
                fail("ConfigGenerator.generateConfig must preserve xhttp fallbacks and subsequent uplinks:\n\(generatedSub)")
            }

            let now = Date(timeIntervalSince1970: 1_800_000_000)
            let freshSub = ServerProfile(
                name: "fresh",
                configUrl: "https://example.com/sub.toml",
                cachedToml: "[[outline.uplinks]]\nlink = \"owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud1.example.com:443/sync\"\n",
                updatedAt: now.timeIntervalSince1970 - 3600
            )
            if SubscriptionFetcher.needsAutoRefresh(freshSub, now: now) {
                fail("Fresh subscription updated 1h ago must not require auto-refresh")
            }
            let staleSub = ServerProfile(
                name: "stale",
                configUrl: "https://example.com/sub.toml",
                cachedToml: "[[outline.uplinks]]\nlink = \"owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud1.example.com:443/sync\"\n",
                updatedAt: now.timeIntervalSince1970 - (12 * 3600 + 60)
            )
            if !SubscriptionFetcher.needsAutoRefresh(staleSub, now: now) {
                fail("Subscription older than 12h must require auto-refresh")
            }
            let emptySub = ServerProfile(
                name: "empty",
                configUrl: "https://example.com/sub.toml",
                cachedToml: "",
                updatedAt: now.timeIntervalSince1970
            )
            if !SubscriptionFetcher.needsAutoRefresh(emptySub, now: now) {
                fail("Subscription with empty cachedToml must require auto-refresh")
            }
            if !SubscriptionFetcher.needsAutoRefresh(cachedWsProfile, now: now) {
                fail("Subscription with cached type=ws must trigger refresh")
            }

            // 12. Server-provided profile-update-interval header
            if SubscriptionFetcher.parseUpdateIntervalHours("12") != 12 {
                fail("parseUpdateIntervalHours(\"12\") must return 12")
            }
            if SubscriptionFetcher.parseUpdateIntervalHours(" 6 ") != 6 {
                fail("parseUpdateIntervalHours(\" 6 \") must trim whitespace and return 6")
            }
            if SubscriptionFetcher.parseUpdateIntervalHours("0") != nil || SubscriptionFetcher.parseUpdateIntervalHours("-2") != nil || SubscriptionFetcher.parseUpdateIntervalHours("abc") != nil || SubscriptionFetcher.parseUpdateIntervalHours(nil) != nil {
                fail("parseUpdateIntervalHours must reject non-positive, non-numeric, and nil values")
            }

            let oneHourSubFresh = ServerProfile(
                name: "1h-fresh",
                configUrl: "https://example.com/sub.toml",
                cachedToml: "[[outline.uplinks]]\nlink = \"owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud1.example.com:443/sync\"\n",
                updatedAt: now.timeIntervalSince1970 - 1800,
                updateIntervalHours: 1
            )
            if SubscriptionFetcher.needsAutoRefresh(oneHourSubFresh, now: now) {
                fail("1h subscription updated 30m ago must not require auto-refresh")
            }
            let oneHourSubStale = ServerProfile(
                name: "1h-stale",
                configUrl: "https://example.com/sub.toml",
                cachedToml: "[[outline.uplinks]]\nlink = \"owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud1.example.com:443/sync\"\n",
                updatedAt: now.timeIntervalSince1970 - 3700,
                updateIntervalHours: 1
            )
            if !SubscriptionFetcher.needsAutoRefresh(oneHourSubStale, now: now) {
                fail("1h subscription updated >1h ago must require auto-refresh")
            }
            let daySubStillFresh = ServerProfile(
                name: "24h-fresh",
                configUrl: "https://example.com/sub.toml",
                cachedToml: "[[outline.uplinks]]\nlink = \"owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@cloud1.example.com:443/sync\"\n",
                updatedAt: now.timeIntervalSince1970 - (14 * 3600),
                updateIntervalHours: 24
            )
            if SubscriptionFetcher.needsAutoRefresh(daySubStillFresh, now: now) {
                fail("24h subscription updated 14h ago must not require auto-refresh")
            }
        }
    }
    """#
    try! driverCode.write(to: driverURL, atomically: true, encoding: .utf8)

    let compileArgs = [
        sourcesDir.appendingPathComponent("Core/Models/ProxyMode.swift").path,
        sourcesDir.appendingPathComponent("Core/Models/ServerProfile.swift").path,
        sourcesDir.appendingPathComponent("Core/Services/TcpOnlyConfig.swift").path,
        sourcesDir.appendingPathComponent("Core/Services/DeviceIdStore.swift").path,
        sourcesDir.appendingPathComponent("Core/Services/ProfileStore.swift").path,
        sourcesDir.appendingPathComponent("Core/Services/ConfigGenerator.swift").path,
        sourcesDir.appendingPathComponent("Core/Services/SubscriptionFetcher.swift").path,
        driverURL.path,
        "-o", binURL.path
    ]

    let compProc = Process()
    compProc.executableURL = URL(fileURLWithPath: "/usr/bin/swiftc")
    compProc.arguments = compileArgs
    let compPipe = Pipe()
    compProc.standardOutput = compPipe
    compProc.standardError = compPipe
    try! compProc.run()
    let compData = compPipe.fileHandleForReading.readDataToEndOfFile()
    compProc.waitUntilExit()
    let compOut = String(data: compData, encoding: .utf8) ?? ""
    assertEq(compProc.terminationStatus, 0, "swiftc compile for SubscriptionFetcher test failed:\n\(compOut)")

    let runProc = Process()
    runProc.executableURL = binURL
    let runPipe = Pipe()
    runProc.standardOutput = runPipe
    runProc.standardError = runPipe
    try! runProc.run()
    let runData = runPipe.fileHandleForReading.readDataToEndOfFile()
    runProc.waitUntilExit()
    let runOut = String(data: runData, encoding: .utf8) ?? ""
    assertEq(runProc.terminationStatus, 0, "SubscriptionFetcher / ConfigGenerator OWF test failed:\n\(runOut)")
    print("   [OK] SubscriptionFetcher and ConfigGenerator OWF checks passed")
}

// Run all tests
testShellQuote()
testTomlSanitization()
testHostSanitization()
testAssetSanitization()
testTunRunnerScript()
testSubscriptionNormalizationAndConfigGenerator()
print("\nALL SECURITY TESTS PASSED SUCCESSFULLY!")
