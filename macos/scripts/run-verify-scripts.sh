#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 1. Shell lifecycle test for tun-runner.sh
bash "$SCRIPT_DIR/verify-dns-lifecycle.sh"

# 2. SplitHealthStatus Swift verification (compiled with the real model source)
cp "$SCRIPT_DIR/verify-split-health.swift" "$TMP_DIR/main.swift"
swiftc \
    "$REPO_ROOT/macos/Sources/OutlineProxy/Core/Models/SplitHealthStatus.swift" \
    "$TMP_DIR/main.swift" \
    -o "$TMP_DIR/verify-split-health"
"$TMP_DIR/verify-split-health"

# 3. DnsBackupManager Swift verification (compiled with real source + minimal stub)
cat > "$TMP_DIR/helper-stub.swift" << 'EOF'
import Foundation
public final class PrivilegedHelperManager {
    public static let shared = PrivilegedHelperManager()
    public static let systemRunDir = "/var/run/outline-proxy"
    public static let systemRunnerPath = "/Library/Application Support/OutlineProxy/tun-runner.sh"
    public func canRunPasswordlessSudo() -> Bool { false }
}
EOF
cp "$SCRIPT_DIR/verify-dns-backup.swift" "$TMP_DIR/main.swift"
swiftc \
    "$TMP_DIR/helper-stub.swift" \
    "$REPO_ROOT/macos/Sources/OutlineProxy/Core/Services/DnsBackupManager.swift" \
    "$TMP_DIR/main.swift" \
    -o "$TMP_DIR/verify-dns-backup"
"$TMP_DIR/verify-dns-backup"

# 4. ProcessController Swift verification with the same helper stub.
cat >> "$TMP_DIR/helper-stub.swift" << 'EOF'
extension PrivilegedHelperManager {
    public static let systemBinaryPath = "/unused/outline-client"
    public static func shellQuote(_ value: String) -> String { value }
    public static func executeAsAdmin(command: String) throws -> String { "" }
    public func isSudoersConfigured() -> Bool { false }
    public func executeAsAdmin(command: String) throws -> String { "" }
    public static func systemFilesSyncScript(runnerSrc: String, binarySrc: String) -> String { "" }
}
public enum ProxyMode { case socks5, tun }
public enum ServerProfile { public static func sanitizeHost(_ value: String) -> String? { value } }
EOF
cp "$SCRIPT_DIR/verify-tun-stop.swift" "$TMP_DIR/main.swift"
swiftc \
    "$TMP_DIR/helper-stub.swift" \
    "$REPO_ROOT/macos/Sources/OutlineProxy/Core/Services/ProcessController.swift" \
    "$TMP_DIR/main.swift" \
    -o "$TMP_DIR/verify-tun-stop"
"$TMP_DIR/verify-tun-stop"

# 5. Self-contained audit-fixes verification
swift "$SCRIPT_DIR/verify-audit-fixes.swift"
