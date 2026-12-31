import Foundation

func assertEqual<T: Equatable>(_ lhs: T, _ rhs: T, _ message: String) {
    if lhs != rhs {
        fputs("FAIL: \(message): got \(lhs), expected \(rhs)\n", stderr)
        exit(1)
    }
}

let emptySample = """
<dictionary> {
}
"""
assertEqual(DnsBackupManager.parseScutilDnsServers(from: emptySample), [], "empty scutil output")

let populatedSample = """
<dictionary> {
  ServerAddresses : <array> {
    0 : 1.1.1.1
    1 : 8.8.8.8
  }
}
"""
assertEqual(
    DnsBackupManager.parseScutilDnsServers(from: populatedSample),
    ["1.1.1.1", "8.8.8.8"],
    "populated scutil output"
)

let backupContent = "SERVICE_ID=ABC-123\nSERVERS=1.1.1.1 8.8.8.8\n"
let parsed = DnsBackupManager.parseBackupFile(backupContent)
assertEqual(parsed?.serviceId, "ABC-123", "backup service id")
assertEqual(parsed?.servers, ["1.1.1.1", "8.8.8.8"], "backup servers")

let emptyBackup = "SERVICE_ID=ABC-123\nSERVERS=EMPTY\n"
let parsedEmpty = DnsBackupManager.parseBackupFile(emptyBackup)
assertEqual(parsedEmpty?.serviceId, "ABC-123", "empty backup service id")
assertEqual(parsedEmpty?.servers, [], "empty backup servers")

print("PASS: DnsBackupManager tests")
