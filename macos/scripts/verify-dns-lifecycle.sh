#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
RUNNER="$REPO_ROOT/macos/Resources/tun-runner.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

export RUN_DIR="$TMP_DIR/run"
mkdir -p "$RUN_DIR"
export TUN_RUNNER_LIB_ONLY=1

# Source helper functions from tun-runner.sh (override SCUTIL_BIN for testing).
# shellcheck source=/dev/null
source "$RUNNER"

SCUTIL_LOG="$TMP_DIR/scutil.log"
MOCK_SCUTIL="$TMP_DIR/mock-scutil"
cat > "$MOCK_SCUTIL" << 'EOF'
#!/bin/bash
INPUT="$(cat)"
echo "CALL:$INPUT" >> "${SCUTIL_LOG:?}"
if [ "${MOCK_SCUTIL_FAIL:-0}" = "1" ]; then
    exit 1
fi
if printf '%s\n' "$INPUT" | grep -q 'show State:/Network/Global/IPv4'; then
    echo "  PrimaryService : SVC-123"
elif printf '%s\n' "$INPUT" | grep -q 'show State:/Network/Service/SVC-123/DNS'; then
    printf '%s\n' "${MOCK_SCUTIL_DNS:-}"
fi
EOF
chmod +x "$MOCK_SCUTIL"
export SCUTIL_BIN="$MOCK_SCUTIL"
export SCUTIL_LOG

assert_eq() {
    local got="$1"
    local want="$2"
    local msg="$3"
    if [ "$got" != "$want" ]; then
        echo "FAIL: $msg (got='$got', want='$want')" >&2
        exit 1
    fi
}

# 1. Existing backup must NOT be overwritten with loopback 127.0.0.1.
cat > "$RUN_DIR/dns.backup" << 'EOF'
SERVICE_ID=SVC-123
SERVERS=8.8.8.8 1.1.1.1
EOF
export MOCK_SCUTIL_DNS=$'<dictionary> {\n  ServerAddresses : <array> {\n    0 : 127.0.0.1\n  }\n}'
backup_and_set_dns
if ! grep -q '^SERVERS=8.8.8.8 1.1.1.1$' "$RUN_DIR/dns.backup"; then
    echo "FAIL: backup_and_set_dns overwrote valid dns.backup!" >&2
    cat "$RUN_DIR/dns.backup" >&2
    exit 1
fi

# 2. restore_dns MUST keep dns.backup when scutil fails.
export MOCK_SCUTIL_FAIL=1
if restore_dns; then
    echo "FAIL: restore_dns succeeded despite scutil failure" >&2
    exit 1
fi
if [ ! -f "$RUN_DIR/dns.backup" ]; then
    echo "FAIL: restore_dns deleted dns.backup despite scutil failure" >&2
    exit 1
fi

# 3. restore_dns deletes dns.backup after scutil succeeds.
export MOCK_SCUTIL_FAIL=0
restore_dns
if [ -f "$RUN_DIR/dns.backup" ]; then
    echo "FAIL: restore_dns did not delete dns.backup after successful scutil" >&2
    exit 1
fi

# 4. backup_and_set_dns must NOT record 127.0.0.1 or ::1 as original DNS.
export MOCK_SCUTIL_DNS=$'<dictionary> {\n  ServerAddresses : <array> {\n    0 : 127.0.0.1\n    1 : ::1\n    2 : 9.9.9.9\n  }\n}'
backup_and_set_dns
assert_eq "$(grep '^SERVERS=' "$RUN_DIR/dns.backup")" "SERVERS=9.9.9.9" "loopback filtered from backup"

# 5. backup_and_set_dns with only loopback stores EMPTY.
rm -f "$RUN_DIR/dns.backup"
export MOCK_SCUTIL_DNS=$'<dictionary> {\n  ServerAddresses : <array> {\n    0 : 127.0.0.1\n  }\n}'
backup_and_set_dns
assert_eq "$(grep '^SERVERS=' "$RUN_DIR/dns.backup")" "SERVERS=EMPTY" "loopback-only DNS saved as EMPTY"

# 6. stop_watchdog terminates and waits for the old watchdog pid.
sleep 30 &
FAKE_WD=$!
echo "$FAKE_WD" > "$RUN_DIR/tun.watchdog.pid"
stop_watchdog
if kill -0 "$FAKE_WD" 2>/dev/null; then
    kill -9 "$FAKE_WD" 2>/dev/null || true
    echo "FAIL: stop_watchdog did not terminate watchdog pid $FAKE_WD" >&2
    exit 1
fi
if [ -f "$RUN_DIR/tun.watchdog.pid" ]; then
    echo "FAIL: stop_watchdog did not remove tun.watchdog.pid" >&2
    exit 1
fi

echo "PASS: macOS DNS lifecycle tests"
