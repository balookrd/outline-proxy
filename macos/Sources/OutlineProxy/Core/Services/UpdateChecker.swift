import Foundation

/// Checks GitHub for a newer build of *this* app's channel.
///
/// Mirrors the Android client's `UpdateChecker.kt`: channels are identified
/// differently because they are versioned differently. Stable releases use the
/// unified repository CalVer tag (`v26.11.0`, resolved via `/releases/latest`)
/// and compare by version, while every nightly shares the rolling `macos-nightly`
/// tag and is identified only by the commit baked into its DMG name
/// (`OutlineProxy-nightly-<sha8>-macOS-Universal.dmg`).
public enum UpdateChecker {
    static let repo = "balookrd/outline-proxy"
    static let nightlyTag = "macos-nightly"
    static let releaseTagPrefix = "v"
    static let nightlyAssetPrefix = "OutlineProxy-nightly-"
    static let assetSuffix = "-macOS-Universal.dmg"
    static let checksumsAsset = "SHA256SUMS.txt"

    /// A newer build that can be fetched.
    public struct Update: Sendable, Equatable {
        /// How the build is named on its channel ("v26.11.0", "nightly · 4c7821c4").
        public let label: String
        public let assetName: String
        public let assetURL: URL
        /// `SHA256SUMS.txt` of the same release; nil when the release has none.
        public let checksumsURL: URL?
        /// Raw GitHub release body (Markdown); "" when the release has none.
        public let notes: String
    }

    public enum Result: Sendable {
        /// This build is the newest one published for its channel.
        case upToDate
        case available(Update)
        case failed(String)
    }

    struct Release: Decodable {
        let tag_name: String
        let draft: Bool?
        let body: String?
        let assets: [Asset]
    }

    struct Asset: Decodable {
        let name: String
        let browser_download_url: URL
    }

    /// Ask GitHub what the newest build on this channel is. Every failure is
    /// reported rather than thrown — an updater must never be the reason the
    /// app misbehaves.
    public static func check() async -> Result {
        do {
            if AppVersion.channel == "release" {
                let data = try await get("https://api.github.com/repos/\(repo)/releases/latest")
                let release = try JSONDecoder().decode(Release.self, from: data)
                return evaluateRelease(release, currentVersion: AppVersion.version)
            }
            let data = try await get("https://api.github.com/repos/\(repo)/releases/tags/\(nightlyTag)")
            let release = try JSONDecoder().decode(Release.self, from: data)
            return evaluateNightly(release, currentCommit: AppVersion.commit)
        } catch {
            return .failed(error.localizedDescription)
        }
    }

    /// Nightlies all publish under one rolling tag, so "newer" is "the published
    /// DMG was built from a different commit than this build". The DMG name
    /// carries an 8-character sha while the bundle carries `git rev-parse
    /// --short` (7+ characters, possibly with `-dirty`), so they are compared by
    /// prefix.
    static func evaluateNightly(_ release: Release, currentCommit: String) -> Result {
        guard let asset = dmgAsset(release) else {
            return .failed("в nightly-релизе нет DMG")
        }
        let sha = String(asset.name.dropFirst(nightlyAssetPrefix.count).dropLast(assetSuffix.count))
        guard asset.name.hasPrefix(nightlyAssetPrefix), !sha.isEmpty else {
            return .failed("неожиданное имя DMG: \(asset.name)")
        }
        if sameCommit(sha, currentCommit) {
            return .upToDate
        }
        return .available(update(release, asset: asset, label: "nightly · \(sha)"))
    }

    /// Stable releases share one unified CalVer tag (`v26.11.0`) published as
    /// `/releases/latest`.
    static func evaluateRelease(_ release: Release, currentVersion: String) -> Result {
        guard release.draft != true,
              release.tag_name.hasPrefix(releaseTagPrefix),
              let firstChar = release.tag_name.dropFirst(releaseTagPrefix.count).first,
              firstChar.isNumber
        else {
            return .failed("ещё не опубликовано ни одного релиза \(releaseTagPrefix)*")
        }
        let remoteVersion = String(release.tag_name.dropFirst(releaseTagPrefix.count))
        if compareVersions(versionParts(remoteVersion), versionParts(currentVersion)) <= 0 {
            return .upToDate
        }
        guard let asset = dmgAsset(release) else {
            return .failed("в \(release.tag_name) нет DMG")
        }
        return .available(update(release, asset: asset, label: release.tag_name))
    }

    static func sameCommit(_ published: String, _ current: String) -> Bool {
        let a = published.lowercased()
        let b = current.lowercased().replacingOccurrences(of: "-dirty", with: "")
        // A bare build number ("1") or an empty commit is not a commit at all.
        guard a.count >= 7, b.count >= 7 else { return false }
        return a.hasPrefix(b) || b.hasPrefix(a)
    }

    /// `1.9.2` → `[1, 9, 2]`; non-numeric parts (a `-rc1` suffix) stop the parse.
    static func versionParts(_ version: String) -> [Int] {
        let trimmed = version.hasPrefix("v") ? String(version.dropFirst()) : version
        return trimmed.split(separator: ".").map { part in
            Int(part.prefix(while: \.isNumber)) ?? 0
        }
    }

    static func compareVersions(_ a: [Int], _ b: [Int]) -> Int {
        for i in 0..<max(a.count, b.count) {
            let diff = (i < a.count ? a[i] : 0) - (i < b.count ? b[i] : 0)
            if diff != 0 { return diff }
        }
        return 0
    }

    /// The expected digest of [assetName] from a `sha256sum` listing.
    static func expectedDigest(in checksums: String, for assetName: String) -> String? {
        let targetName = (assetName.split(whereSeparator: { $0 == "/" || $0 == "\\" }).last.map(String.init) ?? assetName)
            .lowercased()
        for rawLine in checksums.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 2 else { continue }
            let hash = String(fields[0])
            guard hash.count == 64,
                  hash.unicodeScalars.allSatisfy({
                      ($0 >= "0" && $0 <= "9") || ($0 >= "a" && $0 <= "f") || ($0 >= "A" && $0 <= "F")
                  }) else {
                continue
            }
            // `sha256sum` marks binary mode with a leading `*` on the name.
            let rawName = fields[1].hasPrefix("*") ? String(fields[1].dropFirst()) : String(fields[1])
            let basename = (rawName.split(whereSeparator: { $0 == "/" || $0 == "\\" }).last.map(String.init) ?? rawName)
                .lowercased()
            if basename == targetName { return hash.lowercased() }
        }
        return nil
    }

    private static func dmgAsset(_ release: Release) -> Asset? {
        release.assets.first { $0.name.hasSuffix(assetSuffix) }
    }

    private static func update(_ release: Release, asset: Asset, label: String) -> Update {
        Update(
            label: label,
            assetName: asset.name,
            assetURL: asset.browser_download_url,
            checksumsURL: release.assets.first { $0.name == checksumsAsset }?.browser_download_url,
            notes: release.body ?? ""
        )
    }

    private static func get(_ url: String) async throws -> Data {
        guard let parsedURL = URL(string: url) else {
            throw NSError(domain: "UpdateChecker", code: -1, userInfo: [NSLocalizedDescriptionKey: "Некорректный URL обновления"])
        }
        var request = URLRequest(url: parsedURL)
        request.timeoutInterval = 15
        request.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        request.setValue("OutlineProxy-macOS/\(AppVersion.version)", forHTTPHeaderField: "User-Agent")
        let (data, response) = try await UpdateNetwork.session.data(for: request)
        let code = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard code == 200 else {
            throw NSError(domain: "UpdateChecker", code: code, userInfo: [NSLocalizedDescriptionKey: "HTTP \(code)"])
        }
        return data
    }
}

/// Network access for the updater.
///
/// Deliberately bypasses the system proxy: in SOCKS5 mode the app points the
/// system proxy at its own `outline-client`, and an update download must not
/// depend on the very link the user may be updating to fix. (TUN mode routes
/// at L3 and cannot be bypassed from here.)
enum UpdateNetwork {
    static let session: URLSession = URLSession(configuration: configuration())

    static func configuration() -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.connectionProxyDictionary = [
            kCFNetworkProxiesHTTPEnable as String: false,
            kCFNetworkProxiesHTTPSEnable as String: false,
            kCFNetworkProxiesSOCKSEnable as String: false,
            kCFNetworkProxiesProxyAutoConfigEnable as String: false,
            kCFNetworkProxiesProxyAutoDiscoveryEnable as String: false,
        ]
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = 600
        return config
    }
}
