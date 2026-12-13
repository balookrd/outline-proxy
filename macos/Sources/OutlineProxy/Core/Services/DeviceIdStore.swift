import CryptoKit
import Foundation
import IOKit
import Security

/// Deterministic, non-portable OWF `device_id` derivation and TOML injection for macOS.
///
/// Uses `SHA-256("outline-owf-device-id-v1:" || IOPlatformUUID)[0..8]` rendered as
/// 16 lowercase hex characters, avoiding Keychain prompts on ad-hoc signed builds.
public enum DeviceIdStore {
    private static let domainPrefix = "outline-owf-device-id-v1:"
    private static let cachedDeviceId: String = computeOrLoad()

    public static func getOrCreate() -> String {
        cachedDeviceId
    }

    public static func deriveFromHostId(_ rawHostId: String) -> String {
        let input = Data((domainPrefix + rawHostId).utf8)
        let digest = SHA256.hash(data: input)
        return digest.prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    /// Prepends `device_id = "<16hex>"` at the top of `toml` (before the first `[section]`)
    /// unless a `device_id = ...` assignment is already present.
    public static func injectIntoToml(_ toml: String, deviceId: String) -> String {
        let clean = toml.hasPrefix("\u{FEFF}") ? String(toml.dropFirst()) : toml
        if clean.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return clean
        }
        let normalized = deviceId.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard isValidHex16(normalized) else {
            return clean
        }
        if containsDeviceIdAssignment(clean) {
            return clean
        }
        return "device_id = \"\(normalized)\"\n\(clean)"
    }

    private static func containsDeviceIdAssignment(_ toml: String) -> Bool {
        for line in toml.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("#") { continue }
            for key in ["device_id", "\"device_id\"", "'device_id'"] {
                if trimmed.hasPrefix(key) {
                    let rest = trimmed.dropFirst(key.count).trimmingCharacters(in: .whitespaces)
                    if rest.hasPrefix("=") {
                        return true
                    }
                }
            }
        }
        return false
    }

    private static func isValidHex16(_ value: String) -> Bool {
        guard value.count == 16 else { return false }
        return value.unicodeScalars.allSatisfy { scalar in
            (scalar >= "0" && scalar <= "9") || (scalar >= "a" && scalar <= "f")
        }
    }

    private static func computeOrLoad() -> String {
        if let uuid = readIOPlatformUUID() {
            return deriveFromHostId(uuid)
        }
        return loadOrCreateFallbackFile()
    }

    private static func readIOPlatformUUID() -> String? {
        let service = IOServiceGetMatchingService(
            kIOMainPortDefault,
            IOServiceMatching("IOPlatformExpertDevice")
        )
        guard service != 0 else { return nil }
        defer { IOObjectRelease(service) }
        guard let prop = IORegistryEntryCreateCFProperty(
            service,
            "IOPlatformUUID" as CFString,
            kCFAllocatorDefault,
            0
        )?.takeRetainedValue() as? String else {
            return nil
        }
        let trimmed = prop.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private static func loadOrCreateFallbackFile() -> String {
        let fm = FileManager.default
        let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        let dir = appSupport.appendingPathComponent("OutlineProxy", isDirectory: true)
        let fileURL = dir.appendingPathComponent("device_id", isDirectory: false)

        if let existing = try? String(contentsOf: fileURL, encoding: .utf8)
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased(),
           isValidHex16(existing) {
            return existing
        }

        var bytes = [UInt8](repeating: 0, count: 8)
        if SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) != errSecSuccess {
            var rng = SystemRandomNumberGenerator()
            for i in bytes.indices {
                bytes[i] = UInt8.random(in: 0...255, using: &rng)
            }
        }
        let generated = bytes.map { String(format: "%02x", $0) }.joined()

        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        fm.createFile(
            atPath: fileURL.path,
            contents: Data((generated + "\n").utf8),
            attributes: [.posixPermissions: NSNumber(value: 0o600)]
        )
        var mutableURL = fileURL
        var resourceValues = URLResourceValues()
        resourceValues.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(resourceValues)

        return generated
    }
}
