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
        printf '%s\n' "${MOCK_SCUTIL_DNS:-No such key}"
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

# 3d. A failed initial DNS read must leave the live configuration untouched.
rm -f "$RUN_DIR/dns.backup" "$SCUTIL_STATE"
: > "$SCUTIL_LOG"
export MOCK_SCUTIL_SHOW_SERVICE_FAIL=1
if backup_and_set_dns; then
    echo "FAIL: DNS setup accepted a failed initial read" >&2
    exit 1
fi
if [ -f "$RUN_DIR/dns.backup" ] || grep -q '^set State:' "$SCUTIL_LOG"; then
    echo "FAIL: DNS setup wrote configuration after a failed initial read" >&2
    exit 1
fi
export MOCK_SCUTIL_SHOW_SERVICE_FAIL=0

# scutil can print an error from show while exiting zero.
export MOCK_SCUTIL_DNS='Permission denied'
if backup_and_set_dns; then
    echo "FAIL: DNS setup accepted error text as an empty initial state" >&2
    exit 1
fi
if [ -f "$RUN_DIR/dns.backup" ] || grep -q '^set State:' "$SCUTIL_LOG"; then
    echo "FAIL: DNS setup wrote configuration after a semantic show error" >&2
    exit 1
fi

# 3e. A zero exit from set is insufficient if it did not switch DNS.
export MOCK_SCUTIL_DNS=$'<dictionary> {\n  ServerAddresses : <array> {\n    0 : 9.9.9.9\n  }\n}'
export MOCK_SCUTIL_SEMANTIC_FAIL=1
if backup_and_set_dns; then
    echo "FAIL: DNS setup accepted a successful command without applying DNS" >&2
    exit 1
fi
assert_eq "$(grep '^SERVERS=' "$RUN_DIR/dns.backup")" "SERVERS=9.9.9.9" "failed install preserved original DNS"
export MOCK_SCUTIL_SEMANTIC_FAIL=0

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

# 5c. Restart clears stale routes before attempting to restore the prior DNS.
route_command() {
    printf 'ROUTE:%s\n' "$*" >> "$SCUTIL_LOG"
}
cat > "$RUN_DIR/dns.backup" << 'BACKUP'
SERVICE_ID=SVC-123
SERVERS=8.8.8.8
BACKUP
printf '192.0.2.1\n' > "$RUN_DIR/tun.gw"
printf '192.0.2.2\n' > "$RUN_DIR/tun.server_ip"
: > "$SCUTIL_LOG"
export MOCK_SCUTIL_FAIL=1
if prepare_tun_restart 2>"$TMP_DIR/restart.error"; then
    echo "FAIL: restart accepted a failed DNS recovery" >&2
    exit 1
fi
if [ ! -f "$RUN_DIR/dns.backup" ] || [ -e "$RUN_DIR/tun.gw" ] || [ -e "$RUN_DIR/tun.server_ip" ]; then
    echo "FAIL: restart did not preserve DNS backup and clear stale routing state" >&2
    exit 1
fi
assert_eq "$(sed -n '1p' "$SCUTIL_LOG")" "ROUTE:-q delete -net 0.0.0.0/1 10.0.85.1" "restart clears routes before restoring DNS"
grep -Fxq 'ROUTE:-q delete -inet6 8000::/1 ::1' "$SCUTIL_LOG"
grep -Fxq 'ROUTE:-q delete -host 192.0.2.2 192.0.2.1' "$SCUTIL_LOG"
export MOCK_SCUTIL_FAIL=0
export MOCK_SCUTIL_DNS='No such key'
prepare_tun_restart
if [ -e "$RUN_DIR/dns.backup" ]; then
    echo "FAIL: successful restart did not consume the prior DNS backup" >&2
    exit 1
fi
grep -Fxq '    0 : 8.8.8.8' "$SCUTIL_STATE"
unset -f route_command

# 5d. Explicit orphan recovery cannot overwrite DNS of a live tunnel.
# A watchdog may recover only the session it started with.
cat > "$RUN_DIR/dns.backup" << 'BACKUP'
SERVICE_ID=SVC-123
SERVERS=9.9.9.9
BACKUP
printf '%s\n' "$$" > "$RUN_DIR/tun.pid"
: > "$SCUTIL_LOG"
acquire_lifecycle_lock
restore_orphaned_dns
restore_watchdog_dns 1
release_lifecycle_lock
if [ ! -f "$RUN_DIR/dns.backup" ] || [ -s "$SCUTIL_LOG" ]; then
    echo "FAIL: orphan recovery or prior watchdog changed the active session DNS" >&2
    exit 1
fi
acquire_lifecycle_lock
restore_watchdog_dns "$$"
release_lifecycle_lock
if [ -f "$RUN_DIR/dns.backup" ]; then
    echo "FAIL: the watchdog did not restore its session DNS" >&2
    exit 1
fi
rm -f "$RUN_DIR/tun.pid"

# 5e. Recovery must not delete another caller's replacement reap directory.
legacy_lock="$RUN_DIR/lifecycle.lock"
legacy_reap="$legacy_lock.reap"
mkdir -p "$legacy_lock" "$legacy_reap"
touch -t 202001010000 "$legacy_lock" "$legacy_reap"
stat() {
    command stat "$@"
    if [ "$3" = "$legacy_reap" ]; then
        mv "$legacy_reap" "$legacy_reap.previous"
        mkdir "$legacy_reap"
        touch "$legacy_reap/replacement"
    fi
}
# The production lock ignores both legacy directories. The stat stub
# models a second caller replacing the stale reap while it is inspected.
touch "$legacy_reap/replacement"
acquire_lifecycle_lock
release_lifecycle_lock
unset -f stat
if [ ! -f "$legacy_reap/replacement" ]; then
    echo "FAIL: lifecycle recovery deleted a replacement reap directory" >&2
    exit 1
fi

# 5f. A waiting caller can enter only after the owner dies.
wait_for_file() {
    local file="$1"
    for _ in $(seq 1 50); do
        [ ! -f "$file" ] || return 0
        sleep 0.1
    done
    echo "FAIL: timed out waiting for $file" >&2
    return 1
}

bash -c '
    set -e
    source "$1"
    acquire_lifecycle_lock
    : > "$RUN_DIR/lock-owner-ready"
    while :; do sleep 0.1 9>&-; done
' bash "$RUNNER" &
LOCK_OWNER=$!
wait_for_file "$RUN_DIR/lock-owner-ready"

bash -c '
    set -e
    source "$1"
    : > "$RUN_DIR/lock-waiter-ready"
    acquire_lifecycle_lock
    : > "$RUN_DIR/lock-waiter-entered"
    release_lifecycle_lock
' bash "$RUNNER" &
LOCK_WAITER=$!
trap 'kill -KILL "$LOCK_OWNER" "$LOCK_WAITER" 2>/dev/null || true; rm -rf "$TMP_DIR"' EXIT
wait_for_file "$RUN_DIR/lock-waiter-ready"
sleep 0.2
if [ -f "$RUN_DIR/lock-waiter-entered" ]; then
    echo "FAIL: second caller entered while the lifecycle lock was held" >&2
    exit 1
fi
kill -KILL "$LOCK_OWNER"
wait "$LOCK_OWNER" 2>/dev/null || true
wait_for_file "$RUN_DIR/lock-waiter-entered"
wait "$LOCK_WAITER"
trap 'rm -rf "$TMP_DIR"' EXIT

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

echo "PASS: macOS DNS lifecycle tests"
