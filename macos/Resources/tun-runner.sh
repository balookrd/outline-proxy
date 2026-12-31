#!/bin/bash
set -e

# tun-runner.sh: Privileged helper script managing root-privileged utun process and routing on macOS.
# Used by Outline Proxy macOS client for TUN (Full VPN) mode.
#
# SECURITY INVARIANTS:
# 1. The binary path is strictly fixed to root-owned /Library/Application Support/OutlineProxy/outline-client.
# 2. The run directory is strictly fixed to root-owned /var/run/outline-proxy (mode 0755, root-writable only).
# 3. Arbitrary binary paths or run directories from CLI arguments are strictly rejected.
# 4. Host parameters and config links are sanitized (leading `-` forbidden) to prevent option/command injection.
# 5. IPv6 traffic is rejected via loopback during TUN session to prevent IPv6 VPN leaks with instant IPv4 fallback.

if [ "${TUN_RUNNER_LIB_ONLY:-0}" = "1" ]; then
    SYSTEM_BIN="${SYSTEM_BIN:-/Library/Application Support/OutlineProxy/outline-client}"
    RUN_DIR="${RUN_DIR:-/var/run/outline-proxy}"
    SCUTIL_BIN="${SCUTIL_BIN:-/usr/sbin/scutil}"
else
    SYSTEM_BIN="/Library/Application Support/OutlineProxy/outline-client"
    RUN_DIR="/var/run/outline-proxy"
    SCUTIL_BIN="/usr/sbin/scutil"
fi

is_valid_host() {
    local candidate="${1:-}"
    [ -n "$candidate" ] && printf '%s\n' "$candidate" | grep -Eq '^[a-zA-Z0-9][a-zA-Z0-9.:-]*$'
}

is_valid_ipv4() {
    local candidate="${1:-}"
    [ -n "$candidate" ] && printf '%s\n' "$candidate" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'
}

extract_ipv4_dns_servers() {
    awk '/nameserver\[[0-9]+\][[:space:]]*:/ { print $3 }' \
        | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' \
        | grep -Ev '^(127\.|10\.0\.85\.)' \
        | sort -u || true
}

extract_valid_hosts() {
    local cfg="${1:-}"
    local extra_host="${2:-}"
    local raw_hosts=""
    local sq="'"

    if [ -n "$cfg" ] && [ -f "$cfg" ]; then
        local link_hosts url_hosts addr_hosts
        link_hosts=$(grep -E '^[[:space:]]*link[[:space:]]*=' "$cfg" 2>/dev/null \
            | sed -E 's/[?#].*//' \
            | sed -E "s/.*@\[?([^]:/?#\"${sq}[:space:]]+)\]?.*/\1/" || true)
        url_hosts=$(grep -E '^[[:space:]]*(owf_url|(tcp_|udp_|vless_|ss_)?(ws|xhttp)_url)[[:space:]]*=' "$cfg" 2>/dev/null \
            | sed -E "s/.*:\/\/\[?([^]:/?#\"${sq}[:space:]]+)\]?.*/\1/" || true)
        addr_hosts=$(grep -E '^[[:space:]]*server_addr[[:space:]]*=' "$cfg" 2>/dev/null \
            | sed -E "s/^[^=]*=[[:space:]]*[\"${sq}]\[?([^]:/?#\"${sq}[:space:]]+)\]?.*/\1/" || true)
        raw_hosts=$(printf '%s\n%s\n%s\n' "$link_hosts" "$url_hosts" "$addr_hosts")
    fi

    if [ -n "$extra_host" ]; then
        raw_hosts=$(printf '%s\n%s\n' "$raw_hosts" "$extra_host")
    fi

    while IFS= read -r candidate; do
        [ -z "$candidate" ] && continue
        if is_valid_host "$candidate"; then
            printf '%s\n' "$candidate"
        fi
    done <<< "$raw_hosts" | sort -u
}

is_valid_service_id() {
    local candidate="${1:-}"
    [ -n "$candidate" ] && printf '%s\n' "$candidate" | grep -Eq '^[A-Za-z0-9._-]+$'
}

is_loopback_dns() {
    local addr="${1:-}"
    local lower
    lower=$(printf '%s' "$addr" | tr 'A-F' 'a-f')
    case "$lower" in
        127.*|::1|0:0:0:0:0:0:0:1|::ffff:127.*) return 0 ;;
        *) return 1 ;;
    esac
}

is_valid_dns_backup_file() {
    local f="${1:-}"
    [ -f "$f" ] || return 1
    local sid servers
    sid=$(sed -n 's/^SERVICE_ID=//p' "$f" | head -n 1)
    servers=$(sed -n 's/^SERVERS=//p' "$f" | head -n 1)
    is_valid_service_id "$sid" || return 1
    [ -n "$servers" ] || return 1
    if [ "$servers" != "EMPTY" ]; then
        local addr
        for addr in $servers; do
            printf '%s\n' "$addr" | grep -Eq '^[0-9A-Fa-f:.]+$' || return 1
        done
    fi
    return 0
}

acquire_lifecycle_lock() {
    local lock="$RUN_DIR/lifecycle.lock"
    local reap="$lock.reap"
    local tries=0
    while ! mkdir "$lock" 2>/dev/null; do
        # Only one process may inspect/remove a stale lock at a time; otherwise
        # two reapers can race and remove a fresh lock created by one of them.
        if mkdir "$reap" 2>/dev/null; then
            local stale=0
            if [ -f "$lock/pid" ]; then
                local owner
                owner=$(cat "$lock/pid" 2>/dev/null || true)
                if [ -n "$owner" ] && ! kill -0 "$owner" 2>/dev/null; then
                    stale=1
                fi
            else
                local lock_mtime now_ts
                lock_mtime=$(stat -f '%m' "$lock" 2>/dev/null || echo 0)
                now_ts=$(date +%s)
                if [ "$lock_mtime" -gt 0 ] && [ $((now_ts - lock_mtime)) -ge 5 ]; then
                    stale=1
                fi
            fi
            if [ "$stale" -eq 1 ]; then
                rm -rf "$lock"
            fi
            rm -rf "$reap"
            sleep 0.05
        else
            local reap_mtime now_ts
            reap_mtime=$(stat -f '%m' "$reap" 2>/dev/null || echo 0)
            now_ts=$(date +%s)
            if [ "$reap_mtime" -gt 0 ] && [ $((now_ts - reap_mtime)) -ge 5 ]; then
                rm -rf "$reap"
            fi
        fi
        tries=$((tries + 1))
        if [ "$tries" -ge 100 ]; then
            echo "WARNING: timed out waiting for lifecycle lock $lock" >> "$RUN_DIR/tun.log"
            return 1
        fi
        sleep 0.1
    done
    echo "$$" > "$lock/pid"
}

release_lifecycle_lock() {
    local lock="$RUN_DIR/lifecycle.lock"
    local owner
    owner=$(cat "$lock/pid" 2>/dev/null || true)
    if [ "$owner" = "$$" ]; then
        rm -rf "$lock"
    fi
}

stop_watchdog() {
    local wd_pid_file="$RUN_DIR/tun.watchdog.pid"
    [ -f "$wd_pid_file" ] || return 0
    local wd_pid cmd
    wd_pid=$(cat "$wd_pid_file" 2>/dev/null || true)
    if [ -n "$wd_pid" ] && [ "$wd_pid" -gt 1 ] 2>/dev/null; then
        cmd=$(ps -p "$wd_pid" -o command= 2>/dev/null || true)
        case "$cmd" in
            *__watchdog*)
                if kill -0 "$wd_pid" 2>/dev/null; then
                    kill -TERM "$wd_pid" 2>/dev/null || true
                    for _ in $(seq 1 10); do
                        kill -0 "$wd_pid" 2>/dev/null || break
                        sleep 0.1
                    done
                    if kill -0 "$wd_pid" 2>/dev/null; then
                        kill -9 "$wd_pid" 2>/dev/null || true
                    fi
                fi
                ;;
            *)
                echo "WARNING: refusing to signal non-watchdog pid $wd_pid ($cmd)" >> "$RUN_DIR/tun.log"
                ;;
        esac
    fi
    rm -f "$wd_pid_file"
}

backup_and_set_dns() {
    local dns_backup_file="$RUN_DIR/dns.backup"
    local primary_service
    primary_service=$(printf 'show State:/Network/Global/IPv4\n' | "$SCUTIL_BIN" 2>/dev/null | awk '/PrimaryService/ {print $3}' | head -n 1 || true)
    if ! is_valid_service_id "$primary_service"; then
        echo "WARNING: unable to determine PrimaryService for DNS management" >> "$RUN_DIR/tun.log"
        return 0
    fi

    # Never overwrite an existing valid backup (e.g. from an unclean prior exit
    # where system DNS may still be pointed at 127.0.0.1). Quarantine a corrupt
    # or half-written file so it cannot block every future session forever.
    if [ -f "$dns_backup_file" ] && ! is_valid_dns_backup_file "$dns_backup_file"; then
        local quarantine="$dns_backup_file.invalid.$(date +%s).$$"
        mv -f "$dns_backup_file" "$quarantine" 2>/dev/null || true
        echo "WARNING: quarantined invalid dns.backup as $quarantine" >> "$RUN_DIR/tun.log"
    fi
    if [ ! -f "$dns_backup_file" ]; then
        local existing_servers
        existing_servers=$(printf 'show State:/Network/Service/%s/DNS\n' "$primary_service" | "$SCUTIL_BIN" 2>/dev/null \
            | awk '/ServerAddresses : <array>/ {in_arr=1; next} in_arr && /}/ {exit} in_arr && /:/ {print $3}' || true)

        local filtered_servers=""
        for addr in $existing_servers; do
            if printf '%s\n' "$addr" | grep -Eq '^[0-9A-Fa-f:.]+$'; then
                filtered_servers="${filtered_servers:+$filtered_servers }$addr"
            fi
        done

        local backup_tmp="$dns_backup_file.tmp.$$"
        {
            echo "SERVICE_ID=$primary_service"
            if [ -n "$filtered_servers" ]; then
                echo "SERVERS=$filtered_servers"
            else
                echo "SERVERS=EMPTY"
            fi
        } > "$backup_tmp"
        chmod 0644 "$backup_tmp" 2>/dev/null || true
        mv -f "$backup_tmp" "$dns_backup_file"
    fi

    # Loopback avoids resolver interface pinning to en0 and interception by
    # third-party DNS filters (e.g. AdGuard network extension); the built-in
    # DNS proxy in outline-client listens on 127.0.0.1:53.
    if ! printf 'd.init\nd.add ServerAddresses * 127.0.0.1\nset State:/Network/Service/%s/DNS\n' "$primary_service" \
        | "$SCUTIL_BIN" >/dev/null 2>&1; then
        echo "WARNING: failed to set tunnel DNS 127.0.0.1 for service $primary_service" >> "$RUN_DIR/tun.log"
    fi
}

restore_dns() {
    local dns_backup_file="$RUN_DIR/dns.backup"
    [ -f "$dns_backup_file" ] || return 0

    if ! is_valid_dns_backup_file "$dns_backup_file"; then
        local quarantine="$dns_backup_file.invalid.$(date +%s).$$"
        mv -f "$dns_backup_file" "$quarantine" 2>/dev/null || true
        echo "WARNING: invalid dns.backup quarantined as $quarantine" >> "$RUN_DIR/tun.log"
        return 1
    fi

    local service_id=""
    local servers=""
    while IFS='=' read -r k v; do
        case "$k" in
            SERVICE_ID) service_id="$v" ;;
            SERVERS) servers="$v" ;;
        esac
    done < "$dns_backup_file"

    local safe_servers=""
    for addr in $servers; do
        if printf '%s\n' "$addr" | grep -Eq '^[0-9A-Fa-f:.]+$'; then
            safe_servers="${safe_servers:+$safe_servers }$addr"
        fi
    done

    local scutil_ok=0
    if [ "$servers" = "EMPTY" ] || [ -z "$servers" ] || [ -z "$safe_servers" ]; then
        if printf 'remove State:/Network/Service/%s/DNS\n' "$service_id" | "$SCUTIL_BIN" >/dev/null 2>&1; then
            local removed_state
            if removed_state=$(printf 'show State:/Network/Service/%s/DNS\n' "$service_id" | "$SCUTIL_BIN" 2>/dev/null); then
                if ! printf '%s\n' "$removed_state" | grep -q 'ServerAddresses'; then
                    scutil_ok=1
                fi
            fi
        fi
    else
        if printf 'd.init\nd.add ServerAddresses * %s\nset State:/Network/Service/%s/DNS\n' "$safe_servers" "$service_id" \
            | "$SCUTIL_BIN" >/dev/null 2>&1; then
            local restored_state restored_addrs
            if restored_state=$(printf 'show State:/Network/Service/%s/DNS\n' "$service_id" | "$SCUTIL_BIN" 2>/dev/null); then
                restored_addrs=$(printf '%s\n' "$restored_state" \
                    | awk '/ServerAddresses : <array>/ {in_arr=1; next} in_arr && /}/ {exit} in_arr && /:/ {print $3}' || true)
                scutil_ok=1
                local addr
                for addr in $safe_servers; do
                    if ! printf '%s\n' "$restored_addrs" | grep -Fixq -- "$addr"; then
                        scutil_ok=0
                        break
                    fi
                done
            fi
        fi
    fi

    if [ "$scutil_ok" -eq 1 ]; then
        rm -f "$dns_backup_file"
        return 0
    fi
    echo "WARNING: scutil failed or state read-back did not match while restoring DNS; preserving $dns_backup_file for retry" >> "$RUN_DIR/tun.log"
    return 1
}

if [ "${TUN_RUNNER_LIB_ONLY:-0}" = "1" ]; then
    return 0 2>/dev/null || exit 0
fi

ACTION="${1:-}"

check_binary() {
    if [ ! -f "$SYSTEM_BIN" ]; then
        echo "ERROR: System binary not found: $SYSTEM_BIN" >&2
        echo "Please install or reinstall the privileged helper from Outline Proxy settings." >&2
        exit 1
    fi

    # Verify ownership is root (uid 0)
    BIN_UID=$(stat -f '%u' "$SYSTEM_BIN" 2>/dev/null || echo -1)
    if [ "$BIN_UID" -ne 0 ]; then
        echo "ERROR: $SYSTEM_BIN is not owned by root (UID $BIN_UID)" >&2
        exit 1
    fi

    if [ ! -x "$SYSTEM_BIN" ]; then
        echo "ERROR: $SYSTEM_BIN is not executable" >&2
        exit 1
    fi
}

init_run_dir() {
    mkdir -p "$RUN_DIR"
    chmod 0755 "$RUN_DIR"
    chown root:wheel "$RUN_DIR" 2>/dev/null || true
}

case "$ACTION" in
    start)
        check_binary
        init_run_dir
        acquire_lifecycle_lock || exit 1
        trap 'release_lifecycle_lock' EXIT

        CONFIG="${2:-}"
        RAW_SERVER_HOST="${3:-}"

        if [ -z "$CONFIG" ]; then
            echo "Usage: $0 start <config_path> [server_host]" >&2
            exit 1
        fi

        if [ ! -f "$CONFIG" ]; then
            echo "ERROR: Config file not found: $CONFIG" >&2
            exit 1
        fi

        # Sanitize server_host: only permit RFC 1123 domain names / IP addresses without leading '-'
        SERVER_HOST=""
        if [ -n "$RAW_SERVER_HOST" ]; then
            if is_valid_host "$RAW_SERVER_HOST"; then
                SERVER_HOST="$RAW_SERVER_HOST"
            else
                echo "WARNING: server_host contains invalid characters, ignoring: $RAW_SERVER_HOST" >&2
            fi
        fi

        PID_FILE="$RUN_DIR/tun.pid"
        GW_FILE="$RUN_DIR/tun.gw"
        SERVER_IP_FILE="$RUN_DIR/tun.server_ip"
        LOG_FILE="$RUN_DIR/tun.log"
        STATE_FILE="$RUN_DIR/tun.state.toml"

        # 1. Stop any prior watchdog before killing old outline-client so it cannot
        # restore DNS on top of the new session, then restore any leftover DNS backup.
        stop_watchdog
        if [ -f "$PID_FILE" ]; then
            OLD_PID=$(cat "$PID_FILE" 2>/dev/null || true)
            if [ -n "$OLD_PID" ] && [ "$OLD_PID" -gt 1 ] 2>/dev/null; then
                kill -9 "$OLD_PID" 2>/dev/null || true
            fi
            rm -f "$PID_FILE"
        fi
        if ! restore_dns; then
            if [ -f "$RUN_DIR/dns.backup" ]; then
                echo "ERROR: unable to restore leftover DNS; preserving backup and refusing to start" >&2
                exit 1
            fi
            echo "WARNING: invalid leftover dns.backup quarantined before start" >> "$LOG_FILE"
        fi
        /sbin/route -q delete -net 0.0.0.0/1 10.0.85.1 >/dev/null 2>&1 || true
        /sbin/route -q delete -net 128.0.0.0/1 10.0.85.1 >/dev/null 2>&1 || true
        /sbin/route -q delete -inet6 ::/1 ::1 >/dev/null 2>&1 || /sbin/route -q delete -inet6 ::/1 >/dev/null 2>&1 || true
        /sbin/route -q delete -inet6 8000::/1 ::1 >/dev/null 2>&1 || /sbin/route -q delete -inet6 8000::/1 >/dev/null 2>&1 || true

        # 2. Determine default physical gateway before TUN routes are installed
        DEFAULT_GW=$(/sbin/route -n get default 2>/dev/null | awk '/gateway:/ {print $2}')
        if ! is_valid_ipv4 "$DEFAULT_GW"; then
            DEFAULT_GW=$(netstat -rn -f inet 2>/dev/null | awk '/^default/ {print $2}' | head -n 1)
        fi
        if ! is_valid_ipv4 "$DEFAULT_GW"; then
            echo "ERROR: Unable to determine valid IPv4 default gateway (got: '$DEFAULT_GW')" >&2
            exit 1
        fi
        echo "$DEFAULT_GW" > "$GW_FILE"

        # Clean prior host routes if leftover
        if [ -f "$SERVER_IP_FILE" ]; then
            while IFS= read -r OLD_IP; do
                if is_valid_ipv4 "$OLD_IP"; then
                    /sbin/route -q delete -host "$OLD_IP" "$DEFAULT_GW" >/dev/null 2>&1 \
                        || /sbin/route -q delete -host "$OLD_IP" >/dev/null 2>&1 || true
                fi
            done < "$SERVER_IP_FILE"
            rm -f "$SERVER_IP_FILE"
        fi

        : > "$LOG_FILE"
        chmod 0644 "$LOG_FILE" 2>/dev/null || true

        # 3. Resolve all server host endpoints and set host routes to prevent routing loops
        ALL_HOSTS=$(extract_valid_hosts "$CONFIG" "$SERVER_HOST")

        : > "$SERVER_IP_FILE"
        while IFS= read -r HOST; do
            [ -z "$HOST" ] && continue
            if ! is_valid_host "$HOST"; then
                continue
            fi

            HOST_IPS=""
            if is_valid_ipv4 "$HOST"; then
                HOST_IPS="$HOST"
            else
                HOST_IPS=$( {
                    dscacheutil -q host -a name "$HOST" 2>/dev/null | awk '/^ip_address:/ {print $2}'
                    dig +short A "$HOST" 2>/dev/null
                } | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u || true )
            fi

            for IP in $HOST_IPS; do
                if is_valid_ipv4 "$IP"; then
                    if ! grep -Fxq "$IP" "$SERVER_IP_FILE" 2>/dev/null; then
                        /sbin/route -q delete -host "$IP" >/dev/null 2>&1 || true
                        if /sbin/route -n add -host "$IP" "$DEFAULT_GW" >/dev/null 2>&1; then
                            echo "$IP" >> "$SERVER_IP_FILE"
                        else
                            echo "WARNING: failed to add host bypass route for $IP via $DEFAULT_GW" >> "$LOG_FILE"
                        fi
                    fi
                fi
            done
        done <<< "$ALL_HOSTS"

        # 3b. Add host bypass routes ONLY for bootstrap DNS servers used to
        # resolve VPN uplink hostnames (original system DNS from scutil
        # excluding tunnel_dns 1.1.1.1/8.8.8.8, plus disjoint Cloudflare/Google
        # secondary IPs 1.0.0.1 and 8.8.4.4). Never add 1.1.1.1/8.8.8.8 here:
        # outline-tun uses those IPs as tunnel_dns, so /32 bypass routes would
        # leak ALL ordinary DNS queries outside utun.
        # On macOS XNU, IP_BOUND_IF without an ifscoped default or /32 route
        # returns ENETUNREACH against 0.0.0.0/1 + 128.0.0.0/1 utun routes.
        DNS_SERVERS=$( {
            /usr/sbin/scutil --dns 2>/dev/null | extract_ipv4_dns_servers
            printf '%s\n' 1.0.0.1 8.8.4.4
        } | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | grep -Ev '^(1\.1\.1\.1|8\.8\.8\.8)$' | sort -u || true )
        for IP in $DNS_SERVERS; do
            if is_valid_ipv4 "$IP"; then
                if ! grep -Fxq "$IP" "$SERVER_IP_FILE" 2>/dev/null; then
                    /sbin/route -q delete -host "$IP" >/dev/null 2>&1 || true
                    if /sbin/route -n add -host "$IP" "$DEFAULT_GW" >/dev/null 2>&1; then
                        echo "$IP" >> "$SERVER_IP_FILE"
                    else
                        echo "WARNING: failed to add DNS bypass route for $IP via $DEFAULT_GW" >> "$LOG_FILE"
                    fi
                fi
            fi
        done

        # 4. Launch outline-client in background from fixed root-owned path with isolated STATE_PATH
        STATE_PATH="$STATE_FILE" "$SYSTEM_BIN" --config "$CONFIG" >> "$LOG_FILE" 2>&1 &
        WS_PID=$!
        echo "$WS_PID" > "$PID_FILE"
        chmod 0644 "$PID_FILE" "$LOG_FILE" 2>/dev/null || true

        # 5. Wait for utun device initialization (up to 3 seconds)
        READY=0
        for _ in $(seq 1 30); do
            if ! kill -0 "$WS_PID" 2>/dev/null; then
                echo "ERROR: outline-client terminated unexpectedly. Log:" >&2
                cat "$LOG_FILE" >&2
                exit 1
            fi
            if ifconfig | grep -q "10.0.85.2"; then
                READY=1
                break
            fi
            sleep 0.1
        done

        if [ "$READY" -ne 1 ]; then
            echo "WARNING: utun device with 10.0.85.2 not detected within 3 seconds, applying routes anyway..." >&2
        fi

        # 6. Add default sub-routes via utun point-to-point peer (10.0.85.1)
        /sbin/route -n add -net 0.0.0.0/1 10.0.85.1 >/dev/null
        /sbin/route -n add -net 128.0.0.0/1 10.0.85.1 >/dev/null

        # 7. Mitigate IPv6 VPN leak: reject non-link-local IPv6 traffic for instant IPv4 fallback
        /sbin/route -q add -inet6 ::/1 ::1 -reject >/dev/null 2>&1 || true
        /sbin/route -q add -inet6 8000::/1 ::1 -reject >/dev/null 2>&1 || true

        # 8. Save original DNS and switch active service DNS to local tunnel proxy
        backup_and_set_dns

        # 9. Watchdog: if outline-client exits unexpectedly, restore DNS automatically
        # only if this session is still the active one. Runs as a separate
        # process so it can write its own PID and only remove its own pidfile.
        "$0" __watchdog "$WS_PID" >/dev/null 2>&1 &
        WD_PID=$!
        for _ in $(seq 1 20); do
            if [ -f "$RUN_DIR/tun.watchdog.pid" ] \
                && [ "$(cat "$RUN_DIR/tun.watchdog.pid" 2>/dev/null || true)" = "$WD_PID" ]; then
                break
            fi
            sleep 0.05
        done

        echo "SUCCESS: TUN VPN active (PID: $WS_PID)"
        ;;

    stop)
        init_run_dir
        acquire_lifecycle_lock || exit 1
        trap 'release_lifecycle_lock' EXIT
        PID_FILE="$RUN_DIR/tun.pid"
        GW_FILE="$RUN_DIR/tun.gw"
        SERVER_IP_FILE="$RUN_DIR/tun.server_ip"

        # 1. Stop watchdog first, then terminate process
        stop_watchdog
        if [ -f "$PID_FILE" ]; then
            PID=$(cat "$PID_FILE" 2>/dev/null || true)
            if [ -n "$PID" ] && [ "$PID" -gt 1 ] 2>/dev/null; then
                kill -TERM "$PID" 2>/dev/null || true
                sleep 0.5
                kill -9 "$PID" 2>/dev/null || true
            fi
            rm -f "$PID_FILE"
        fi

        # 2. Delete routing table entries
        /sbin/route -q delete -net 0.0.0.0/1 10.0.85.1 >/dev/null 2>&1 || true
        /sbin/route -q delete -net 128.0.0.0/1 10.0.85.1 >/dev/null 2>&1 || true

        # 3. Clear IPv6 reject/blackhole routes
        /sbin/route -q delete -inet6 ::/1 ::1 >/dev/null 2>&1 || /sbin/route -q delete -inet6 ::/1 >/dev/null 2>&1 || true
        /sbin/route -q delete -inet6 8000::/1 ::1 >/dev/null 2>&1 || /sbin/route -q delete -inet6 8000::/1 >/dev/null 2>&1 || true

        # 4. Clear host routes
        if [ -f "$SERVER_IP_FILE" ]; then
            GW=""
            if [ -f "$GW_FILE" ]; then
                GW=$(cat "$GW_FILE" 2>/dev/null || true)
            fi
            while IFS= read -r IP; do
                if is_valid_ipv4 "$IP"; then
                    if is_valid_ipv4 "$GW"; then
                        /sbin/route -q delete -host "$IP" "$GW" >/dev/null 2>&1 \
                            || /sbin/route -q delete -host "$IP" >/dev/null 2>&1 || true
                    else
                        /sbin/route -q delete -host "$IP" >/dev/null 2>&1 || true
                    fi
                fi
            done < "$SERVER_IP_FILE"
            rm -f "$SERVER_IP_FILE" "$GW_FILE"
        fi

        # 5. Restore original DNS configuration
        if ! restore_dns; then
            echo "ERROR: TUN VPN stopped and routes cleared, but DNS restore failed; backup preserved" >&2
            exit 1
        fi

        echo "SUCCESS: TUN VPN stopped and routes cleared."
        ;;

    restore-dns)
        init_run_dir
        acquire_lifecycle_lock || exit 1
        trap 'release_lifecycle_lock' EXIT
        if ! restore_dns; then
            echo "ERROR: DNS restore failed; backup preserved or quarantined" >&2
            exit 1
        fi
        echo "SUCCESS: DNS restored."
        ;;

    __watchdog)
        WS_PID="${2:-}"
        WD_PID_FILE="$RUN_DIR/tun.watchdog.pid"
        PID_FILE="$RUN_DIR/tun.pid"
        if [ -z "$WS_PID" ]; then
            exit 1
        fi
        echo "$$" > "$WD_PID_FILE"
        chmod 0644 "$WD_PID_FILE" 2>/dev/null || true
        cleanup_watchdog() {
            local current
            current=$(cat "$WD_PID_FILE" 2>/dev/null || true)
            if [ "$current" = "$$" ]; then
                rm -f "$WD_PID_FILE"
            fi
        }
        trap 'cleanup_watchdog; release_lifecycle_lock; exit 0' TERM INT
        while kill -0 "$WS_PID" 2>/dev/null; do
            sleep 1
        done
        if acquire_lifecycle_lock; then
            CURRENT_PID=""
            if [ -f "$PID_FILE" ]; then
                CURRENT_PID=$(cat "$PID_FILE" 2>/dev/null || true)
            fi
            # Only the still-active session restores DNS. If `stop` or a newer
            # `start` already replaced/removed tun.pid, it owns DNS restoration;
            # an old watchdog must never restore on top of a newer session.
            if [ -n "$CURRENT_PID" ] && [ "$CURRENT_PID" = "$WS_PID" ]; then
                restore_dns || true
            fi
            release_lifecycle_lock
        fi
        cleanup_watchdog
        ;;

    status)
        PID_FILE="$RUN_DIR/tun.pid"
        if [ -f "$PID_FILE" ]; then
            PID=$(cat "$PID_FILE" 2>/dev/null || true)
            if [ -n "$PID" ] && [ "$PID" -gt 1 ] 2>/dev/null && ps -p "$PID" >/dev/null 2>&1; then
                echo "running:$PID"
                exit 0
            fi
        fi
        echo "stopped"
        ;;

    *)
        echo "Unknown action: $ACTION" >&2
        echo "Usage: $0 {start|stop|status}" >&2
        exit 1
        ;;
esac
