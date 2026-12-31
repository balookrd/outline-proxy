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
SCUTIL_STATE="$TMP_DIR/scutil.state"
MOCK_SCUTIL="$TMP_DIR/mock-scutil"
cat > "$MOCK_SCUTIL" << 'MOCK'
#!/bin/bash
INPUT="$(cat)"
echo "CALL:$INPUT" >> "${SCUTIL_LOG:?}"
if [ "${MOCK_SCUTIL_FAIL:-0}" = "1" ]; then
    exit 1
fi
if [ "${MOCK_SCUTIL_SHOW_SERVICE_FAIL:-0}" = "1" ] \
    && printf '%s\n' "$INPUT" | grep -q 'show State:/Network/Service/SVC-123/DNS'; then
    exit 42
fi
if printf '%s\n' "$INPUT" | grep -q 'show State:/Network/Global/IPv4'; then
    echo "  PrimaryService : SVC-123"
elif printf '%s\n' "$INPUT" | grep -q 'show State:/Network/Service/SVC-123/DNS'; then
    if [ -f "${SCUTIL_STATE:?}" ]; then
        cat "$SCUTIL_STATE"
    else
        printf '%s\n' "${MOCK_SCUTIL_DNS:-}"
    fi
elif printf '%s\n' "$INPUT" | grep -q 'State:/Network/Service/SVC-123/DNS'; then
    if [ "${MOCK_SCUTIL_SEMANTIC_FAIL:-0}" = "1" ]; then
        exit 0
    fi
    if printf '%s\n' "$INPUT" | grep -q '^remove '; then
        rm -f "$SCUTIL_STATE"
    else
        ADDRS=$(printf '%s\n' "$INPUT" | sed -n 's/^d\.add ServerAddresses \* //p' | head -n 1)
        {
            echo '<dictionary> {'
            echo '  ServerAddresses : <array> {'
            local_i=0
            for a in $ADDRS; do
                echo "    $local_i : $a"
                local_i=$((local_i + 1))
            done
            echo '  }'
            echo '}'
        } > "$SCUTIL_STATE"
    fi
fi
MOCK
chmod +x "$MOCK_SCUTIL"
export SCUTIL_BIN="$MOCK_SCUTIL"
export SCUTIL_LOG
export SCUTIL_STATE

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
rm -f "$SCUTIL_STATE"
cat > "$RUN_DIR/dns.backup" << 'BACKUP'
SERVICE_ID=SVC-123
SERVERS=8.8.8.8 1.1.1.1
BACKUP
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

# 3. restore_dns deletes dns.backup only after scutil succeeds AND read-back matches.
export MOCK_SCUTIL_FAIL=0
rm -f "$SCUTIL_STATE"
restore_dns
if [ -f "$RUN_DIR/dns.backup" ]; then
    echo "FAIL: restore_dns did not delete dns.backup after successful restore" >&2
    exit 1
fi
if ! grep -q 'd.add ServerAddresses \* 8.8.8.8 1.1.1.1' "$SCUTIL_LOG"; then
    echo "FAIL: restore_dns did not send expected ServerAddresses to scutil" >&2
    exit 1
fi

# 3b. scutil may return 0 while ignoring the semantic command; read-back must catch it.
cat > "$RUN_DIR/dns.backup" << 'BACKUP'
SERVICE_ID=SVC-123
SERVERS=9.9.9.9
BACKUP
cat > "$SCUTIL_STATE" << 'STATE'
<dictionary> {
  ServerAddresses : <array> {
    0 : 127.0.0.1
  }
}
STATE
export MOCK_SCUTIL_SEMANTIC_FAIL=1
if restore_dns; then
    echo "FAIL: restore_dns accepted semantic scutil failure without read-back" >&2
    exit 1
fi
if [ ! -f "$RUN_DIR/dns.backup" ]; then
    echo "FAIL: restore_dns deleted backup despite read-back mismatch" >&2
    exit 1
fi
export MOCK_SCUTIL_SEMANTIC_FAIL=0

# 3c. EMPTY restore must not treat a failed read-back as proof of removal.
cat > "$RUN_DIR/dns.backup" << 'BACKUP'
SERVICE_ID=SVC-123
SERVERS=EMPTY
BACKUP
rm -f "$SCUTIL_STATE"
export MOCK_SCUTIL_SHOW_SERVICE_FAIL=1
if restore_dns; then
    echo "FAIL: restore_dns accepted failed scutil show as EMPTY success" >&2
    exit 1
fi
if [ ! -f "$RUN_DIR/dns.backup" ]; then
    echo "FAIL: restore_dns deleted backup after failed show read-back" >&2
    exit 1
fi
export MOCK_SCUTIL_SHOW_SERVICE_FAIL=0

# 4. backup_and_set_dns must preserve legitimate local/loopback resolvers.
rm -f "$RUN_DIR/dns.backup" "$SCUTIL_STATE"
export MOCK_SCUTIL_DNS=$'<dictionary> {\n  ServerAddresses : <array> {\n    0 : 127.0.0.1\n    1 : ::1\n    2 : 9.9.9.9\n  }\n}'
backup_and_set_dns
assert_eq "$(grep '^SERVERS=' "$RUN_DIR/dns.backup")" "SERVERS=127.0.0.1 ::1 9.9.9.9" "local resolvers preserved in backup"

# 5. backup_and_set_dns with a local loopback resolver preserves it.
rm -f "$RUN_DIR/dns.backup" "$SCUTIL_STATE"
export MOCK_SCUTIL_DNS=$'<dictionary> {\n  ServerAddresses : <array> {\n    0 : 127.0.0.1\n  }\n}'
backup_and_set_dns
assert_eq "$(grep '^SERVERS=' "$RUN_DIR/dns.backup")" "SERVERS=127.0.0.1" "local loopback resolver preserved"

# 5a. Truly empty DNS stores EMPTY.
rm -f "$RUN_DIR/dns.backup" "$SCUTIL_STATE"
export MOCK_SCUTIL_DNS='<dictionary> {'
backup_and_set_dns
assert_eq "$(grep '^SERVERS=' "$RUN_DIR/dns.backup")" "SERVERS=EMPTY" "empty DNS saved as EMPTY"

# 5b. Corrupt backup is quarantined so it cannot block future sessions.
rm -f "$RUN_DIR/dns.backup" "$RUN_DIR"/dns.backup.invalid.* "$SCUTIL_STATE"
printf 'garbage\n' > "$RUN_DIR/dns.backup"
backup_and_set_dns
if [ ! -f "$RUN_DIR/dns.backup" ] || ! is_valid_dns_backup_file "$RUN_DIR/dns.backup"; then
    echo "FAIL: corrupt dns.backup was not replaced with a valid one" >&2
    exit 1
fi
if ! ls "$RUN_DIR"/dns.backup.invalid.* >/dev/null 2>&1; then
    echo "FAIL: corrupt dns.backup was not quarantined" >&2
    exit 1
fi

# 5c. Lifecycle lock serializes and releases.
rm -rf "$RUN_DIR/lifecycle.lock"
acquire_lifecycle_lock
if [ ! -f "$RUN_DIR/lifecycle.lock/pid" ]; then
    echo "FAIL: lifecycle lock pid file missing" >&2
    exit 1
fi
release_lifecycle_lock
if [ -d "$RUN_DIR/lifecycle.lock" ]; then
    echo "FAIL: lifecycle lock was not released" >&2
    exit 1
fi

# 6. stop_watchdog terminates a real watchdog-shaped process.
bash -c 'while true; do sleep 1; done' __watchdog >/dev/null 2>&1 &
FAKE_WD=$!
echo "$FAKE_WD" > "$RUN_DIR/tun.watchdog.pid"
stop_watchdog
if kill -0 "$FAKE_WD" 2>/dev/null; then
    kill -9 "$FAKE_WD" 2>/dev/null || true
    wait "$FAKE_WD" 2>/dev/null || true
    echo "FAIL: stop_watchdog did not terminate watchdog pid $FAKE_WD" >&2
    exit 1
fi
wait "$FAKE_WD" 2>/dev/null || true
if [ -f "$RUN_DIR/tun.watchdog.pid" ]; then
    echo "FAIL: stop_watchdog did not remove tun.watchdog.pid" >&2
    exit 1
fi

# 6b. A reused/unrelated pid is never signalled (even if command mentions tun-runner.sh).
bash -c 'while true; do sleep 1; done' unrelated >/dev/null 2>&1 &
UNRELATED=$!
echo "$UNRELATED" > "$RUN_DIR/tun.watchdog.pid"
stop_watchdog
if ! kill -0 "$UNRELATED" 2>/dev/null; then
    echo "FAIL: stop_watchdog killed an unrelated pid $UNRELATED" >&2
    exit 1
fi
kill "$UNRELATED" 2>/dev/null || true

bash -c 'while true; do sleep 1; done' fake-tun-runner.sh >/dev/null 2>&1 &
FAKE_RUNNER=$!
echo "$FAKE_RUNNER" > "$RUN_DIR/tun.watchdog.pid"
stop_watchdog
if ! kill -0 "$FAKE_RUNNER" 2>/dev/null; then
    echo "FAIL: stop_watchdog killed a non-watchdog process matching tun-runner.sh ($FAKE_RUNNER)" >&2
    exit 1
fi
kill "$FAKE_RUNNER" 2>/dev/null || true
wait "$FAKE_RUNNER" 2>/dev/null || true

# 7. restore_dns read-back must match exact DNS addresses, not substrings (1.1.1.1 != 1.1.1.10).
cat > "$RUN_DIR/dns.backup" << 'BACKUP'
SERVICE_ID=SVC-123
SERVERS=1.1.1.1
BACKUP
cat > "$SCUTIL_STATE" << 'STATE'
<dictionary> {
  ServerAddresses : <array> {
    0 : 1.1.1.10
  }
}
STATE
export MOCK_SCUTIL_SEMANTIC_FAIL=1
if restore_dns; then
    echo "FAIL: restore_dns matched substring 1.1.1.1 inside 1.1.1.10" >&2
    exit 1
fi
if [ ! -f "$RUN_DIR/dns.backup" ]; then
    echo "FAIL: restore_dns deleted backup on substring read-back mismatch" >&2
    exit 1
fi
export MOCK_SCUTIL_SEMANTIC_FAIL=0

# 8. acquire_lifecycle_lock recovers from a stale lock directory missing its pid file.
rm -rf "$RUN_DIR/lifecycle.lock"
mkdir -p "$RUN_DIR/lifecycle.lock"
touch -t 202001010000 "$RUN_DIR/lifecycle.lock"
acquire_lifecycle_lock
if [ "$(cat "$RUN_DIR/lifecycle.lock/pid" 2>/dev/null || true)" != "$$" ]; then
    echo "FAIL: acquire_lifecycle_lock did not recover stale pid-less lock" >&2
    exit 1
fi
release_lifecycle_lock

echo "PASS: macOS DNS lifecycle tests"
