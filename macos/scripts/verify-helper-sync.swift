import Foundation

func assertEq<T: Equatable>(_ actual: T, _ expected: T, _ msg: String) {
    if actual != expected {
        fputs("FAIL: \(msg) — expected [\(expected)], got [\(actual)]\n", stderr)
        exit(1)
    }
}

func assertTrue(_ condition: Bool, _ msg: String) {
    if !condition {
        fputs("FAIL: \(msg)\n", stderr)
        exit(1)
    }
}

func assertFalse(_ condition: Bool, _ msg: String) {
    if condition {
        fputs("FAIL: \(msg)\n", stderr)
        exit(1)
    }
}

@main
enum VerifyHelperSync {
    static func main() throws {
        print("-> Testing ServerProfile host extraction & leading-dash rejection...")
        assertEq(ServerProfile.sanitizeHost("edge.example.com"), "edge.example.com", "valid domain")
        assertTrue(ServerProfile.sanitizeHost("-flag.example.com") == nil, "leading dash must be rejected")
        assertTrue(ServerProfile.sanitizeHost("[-flag]") == nil, "bracketed leading dash must be rejected")
        assertEq(
            ServerProfile.extractHost(from: #"link = "ss://YWJj@203.0.113.10""#),
            "203.0.113.10",
            "host without port before closing quote must be extracted cleanly"
        )
        print("   [OK] ServerProfile host checks passed")

        print("-> Testing OWF ServerProfile parsing & serverHost...")
        let owfLink = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.fleet.example:443/api/v1/sync?sni=owf.fleet.example&fp=chrome#OWF%20Edge"
        guard let owfProfile = ServerProfile.from(link: owfLink) else {
            fputs("FAIL: ServerProfile.from(link:) returned nil for owf://\n", stderr)
            exit(1)
        }
        assertEq(owfProfile.transport, "owf", "owf:// transport must be owf")
        assertEq(owfProfile.name, "OWF Edge", "owf:// fragment name must be percent-decoded")
        assertEq(owfProfile.serverHost, "owf.fleet.example", "owf:// serverHost must match host")
        assertTrue(owfProfile.paddingEnabled, "owf:// profile must have paddingEnabled = true")

        guard let wrappedOwf = ServerProfile.from(link: "outline://\(owfLink)") else {
            fputs("FAIL: ServerProfile.from(link:) returned nil for outline://owf://\n", stderr)
            exit(1)
        }
        assertEq(wrappedOwf.transport, "owf", "outline://owf:// transport must be owf")
        assertEq(wrappedOwf.name, "OWF Edge", "outline://owf:// name must match fragment")
        assertEq(wrappedOwf.serverHost, "owf.fleet.example", "outline://owf:// serverHost must match host")

        let disallowedOwfPad = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.fleet.example:443/api/v1/sync?pad=1"
        assertTrue(ServerProfile.from(link: disallowedOwfPad) == nil, "owf:// with pad= must be rejected")
        let disallowedOwfPadding = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.fleet.example:443/api/v1/sync?padding=false"
        assertTrue(ServerProfile.from(link: disallowedOwfPadding) == nil, "owf:// with padding= must be rejected")

        for invalidOwf in [
            "owf://",
            "owf://garbage",
            "owf://secret@",
            "owf://short@owf.fleet.example:443/api/v1/sync",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:pass@owf.fleet.example:443/api/v1/sync",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.fleet.example/api/v1/sync",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.fleet.example:443",
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.fleet.example:443/"
        ] {
            assertTrue(ServerProfile.from(link: invalidOwf) == nil, "malformed owf:// link must be rejected: \(invalidOwf)")
        }

        let ipv6Owf = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@[2001:db8::1]:8443/sync?fp=firefox#IPv6"
        guard let ipv6Profile = ServerProfile.from(link: ipv6Owf) else {
            fputs("FAIL: ServerProfile.from(link:) returned nil for IPv6 owf://\n", stderr)
            exit(1)
        }
        assertEq(ipv6Profile.transport, "owf", "IPv6 owf:// transport must be owf")
        assertEq(ipv6Profile.serverHost, "2001:db8::1", "IPv6 owf:// serverHost must match")
        assertEq(ipv6Profile.name, "IPv6", "IPv6 owf:// name must match fragment")

        let owfSubToml = """
        [[outline.uplinks]]
        name = "owf-sub"
        transport = "owf"
        owf_url = "https://owf.fleet.example:443/api/v1/sync"
        """
        let owfSubProfile = ServerProfile(
            name: "OWF Sub",
            configUrl: "https://sub.example.com/config.toml",
            cachedToml: owfSubToml
        )
        assertEq(
            owfSubProfile.serverHost,
            "owf.fleet.example",
            "subscription serverHost must extract host from owf_url"
        )
        print("   [OK] OWF ServerProfile checks passed")

        print("-> Testing TcpOnlyConfig OWF link and TOML enforcement...")
        let owfWithoutAlpn = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.fleet.example:443/api/v1/sync?sni=owf.fleet.example&fp=chrome#Edge"
        assertEq(
            TcpOnlyConfig.enforceLink(owfWithoutAlpn),
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.fleet.example:443/api/v1/sync?sni=owf.fleet.example&fp=chrome&alpn=h2#Edge",
            "TcpOnlyConfig.enforceLink must append alpn=h2 before #fragment on owf:// without alpn="
        )
        let owfNoQuery = "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.fleet.example:443/api/v1/sync#Edge"
        assertEq(
            TcpOnlyConfig.enforceLink(owfNoQuery),
            "owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@owf.fleet.example:443/api/v1/sync?alpn=h2#Edge",
            "TcpOnlyConfig.enforceLink must insert ?alpn=h2 before #fragment when no query string"
        )
        let owfToml = """
        [[outline.uplinks]]
        owf_url = "https://owf.fleet.example:443/api/v1/sync"
        owf_mode = "xhttp_h3"
        link = "\(owfWithoutAlpn)"
        """
        let enforcedOwfToml = TcpOnlyConfig.apply(to: owfToml)
        assertTrue(
            enforcedOwfToml.contains(#"owf_mode = "xhttp_h2""#),
            "TcpOnlyConfig.apply must replace owf_mode = \"xhttp_h3\" with \"xhttp_h2\""
        )
        assertTrue(
            enforcedOwfToml.contains("&alpn=h2#Edge"),
            "TcpOnlyConfig.apply must enforce alpn=h2 on embedded owf:// links"
        )
        print("   [OK] TcpOnlyConfig OWF checks passed")

        print("-> Testing PrivilegedHelperManager SHA-256 sync detection...")
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("helper-sync-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let bundleFile = tmpDir.appendingPathComponent("bundle-runner.sh")
        let systemFile = tmpDir.appendingPathComponent("system-runner.sh")
        let missingFile = tmpDir.appendingPathComponent("missing.sh")

        try Data("#!/bin/bash\necho v1\n".utf8).write(to: bundleFile)
        try Data("#!/bin/bash\necho v1\n".utf8).write(to: systemFile)

        assertTrue(
            PrivilegedHelperManager.filesMatchSha256(bundleFile, systemFile),
            "identical files must match SHA-256"
        )
        assertFalse(
            PrivilegedHelperManager.filesMatchSha256(bundleFile, missingFile),
            "missing destination file must not match"
        )

        // Simulate app bundle update while /Library/Application Support keeps old copy
        try Data("#!/bin/bash\necho v2-fixed-route\n".utf8).write(to: bundleFile)
        assertFalse(
            PrivilegedHelperManager.filesMatchSha256(bundleFile, systemFile),
            "updated bundle file must be detected as out-of-sync with stale system file"
        )

        let syncScript = PrivilegedHelperManager.systemFilesSyncScript(
            runnerSrc: "/Applications/Outline Proxy.app/Contents/Resources/tun-runner.sh",
            binarySrc: "/Applications/Outline Proxy.app/Contents/Resources/outline-client"
        )
        assertTrue(syncScript.contains("tun-runner.sh"), "sync script must copy tun-runner.sh")
        assertTrue(syncScript.contains("outline-client"), "sync script must copy outline-client")
        assertTrue(syncScript.contains("chown root:wheel"), "sync script must set root:wheel ownership")
        print("   [OK] PrivilegedHelperManager SHA-256 sync passed")
    }
}
