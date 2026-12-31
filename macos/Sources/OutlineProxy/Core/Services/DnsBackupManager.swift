import Foundation

/// Parsed snapshot of system DNS configuration saved before starting `utun`.
public struct DnsBackupSnapshot: Equatable, Sendable {
    public let serviceId: String
    public let servers: [String]

    public init(serviceId: String, servers: [String]) {
        self.serviceId = serviceId
        self.servers = servers
    }
}

/// Manages orphaned macOS DNS backup detection and recovery on app launch.
public final class DnsBackupManager: @unchecked Sendable {
    public static let shared = DnsBackupManager()
    public static let backupFilePath = "\(PrivilegedHelperManager.systemRunDir)/dns.backup"

    private init() {}

    /// Parses IPv4/IPv6 server addresses from `scutil` `ServerAddresses` output.
    public static func parseScutilDnsServers(from output: String) -> [String] {
        var inServerAddresses = false
        var servers: [String] = []

        for rawLine in output.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("ServerAddresses : <array>") {
                inServerAddresses = true
                continue
            }
            if inServerAddresses {
                if line == "}" {
                    break
                }
                if let colonRange = line.range(of: " : ") {
                    let addr = String(line[colonRange.upperBound...]).trimmingCharacters(in: .whitespaces)
                    if !addr.isEmpty {
                        servers.append(addr)
                    }
                }
            }
        }
        return servers
    }

    /// Parses `/var/run/outline-proxy/dns.backup`.
    public static func parseBackupFile(_ content: String) -> DnsBackupSnapshot? {
        var serviceId: String?
        var serversRaw: String?

        for line in content.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.hasPrefix("SERVICE_ID=") {
                serviceId = String(trimmed.dropFirst("SERVICE_ID=".count))
            } else if trimmed.hasPrefix("SERVERS=") {
                serversRaw = String(trimmed.dropFirst("SERVERS=".count))
            }
        }

        guard let sid = serviceId, !sid.isEmpty else { return nil }
        let servers: [String]
        if let raw = serversRaw, raw != "EMPTY", !raw.isEmpty {
            servers = raw.split(separator: " ").map(String.init)
        } else {
            servers = []
        }
        return DnsBackupSnapshot(serviceId: sid, servers: servers)
    }

    /// If a prior TUN session crashed leaving `dns.backup` while `outline-client` is stopped,
    /// invokes `tun-runner.sh restore-dns` via passwordless sudo.
    public func restoreOrphanedDnsIfNeeded() {
        let fm = FileManager.default
        guard fm.fileExists(atPath: Self.backupFilePath),
              PrivilegedHelperManager.shared.canRunPasswordlessSudo() else {
            return
        }

        let statusProc = Process()
        statusProc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
        statusProc.arguments = ["-n", PrivilegedHelperManager.systemRunnerPath, "status"]
        let pipe = Pipe()
        statusProc.standardOutput = pipe
        statusProc.standardError = FileHandle.nullDevice

        do {
            try statusProc.run()
            statusProc.waitUntilExit()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            let status = String(data: data, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            guard status == "stopped" else { return }

            let restoreProc = Process()
            restoreProc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
            restoreProc.arguments = ["-n", PrivilegedHelperManager.systemRunnerPath, "restore-dns"]
            restoreProc.standardOutput = FileHandle.nullDevice
            restoreProc.standardError = FileHandle.nullDevice
            try restoreProc.run()
            restoreProc.waitUntilExit()
        } catch {
            // Best-effort cleanup on launch; never block UI startup.
        }
    }
}
