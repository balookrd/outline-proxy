#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
GUARDIAN_DIR="${GUARDIAN_DIR:-$REPO_DIR/../k3s-local/ops/fleet-guardian}"

export DPI_STAND_RUNTIME_IMAGE="${DPI_STAND_RUNTIME_IMAGE:-outline-dpi-stand-runtime:local}"
export DPI_STAND_VM_IMAGE="${DPI_STAND_VM_IMAGE:-victoriametrics/victoria-metrics@sha256:f60dc268b54ecf87f6e09d740c2b732838aa9193090cc741417c9f6386a130df}"
export GUARDIAN_DIR

SRV_BIN=""
CLI_BIN=""
USER_CUT_TCP_BYTES="${CUT_TCP_BYTES:-}"
USER_CUT_UDP_BYTES="${CUT_UDP_BYTES:-}"
USER_CUT_UDP_SECONDS="${CUT_UDP_SECONDS:-}"

arch_target() {
  case "$(uname -m)" in
    arm64|aarch64) echo "aarch64-unknown-linux-musl" ;;
    x86_64|amd64)  echo "x86_64-unknown-linux-musl" ;;
    *)
      echo "Unsupported host architecture: $(uname -m)" >&2
      exit 1
      ;;
  esac
}

free_port() {
  python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

build_bins() {
  local target
  target="$(arch_target)"
  SRV_BIN="$REPO_DIR/target/$target/release/outline-server"
  CLI_BIN="$REPO_DIR/target/$target/release/outline-client"
  echo "Building stand binaries for $target (client: test-tls)..."
  (cd "$REPO_DIR" && cargo zigbuild --release -p outline-server --target "$target")
  (cd "$REPO_DIR" && cargo zigbuild --release -p outline-client --features test-tls --target "$target")
  export SRV_BIN CLI_BIN
}

resolve_bins() {
  local target
  target="$(arch_target)"
  SRV_BIN="$REPO_DIR/target/$target/release/outline-server"
  CLI_BIN="$REPO_DIR/target/$target/release/outline-client"
  [ -x "$SRV_BIN" ] || { echo "Missing $SRV_BIN (run '$0 test' without --skip-build)" >&2; exit 1; }
  [ -x "$CLI_BIN" ] || { echo "Missing $CLI_BIN (run '$0 test' without --skip-build)" >&2; exit 1; }
  export SRV_BIN CLI_BIN
}

compose_cmd() {
  local scenario="$1"
  shift
  local files=(-f "$SCRIPT_DIR/docker-compose.yml")
  case "$scenario" in
    idle|udp-cutoff)
      files+=(-f "$SCRIPT_DIR/docker-compose.tun.yml")
      ;;
  esac
  docker compose "${files[@]}" --project-name dpi-stand "$@"
}

compose_down_all() {
  compose_cmd idle down -v --remove-orphans >/dev/null 2>&1 || true
  docker network rm dpi-stand-net >/dev/null 2>&1 || true
}

wait_vm_scrape() {
  local port="$1" timeout="${2:-30}"
  python3 - "$port" "$timeout" <<'PY'
import json, sys, time, urllib.parse, urllib.request
port, timeout = sys.argv[1], float(sys.argv[2])
base = f"http://127.0.0.1:{port}"
deadline = time.time() + timeout
while time.time() < deadline:
    try:
        vals = []
        for job in ("dpi-cli", "dpi-srv"):
            q = urllib.parse.urlencode({"query": f'sum(up{{job="{job}"}})'})
            with urllib.request.urlopen(f"{base}/api/v1/query?{q}", timeout=2) as r:
                res = json.load(r)["data"]["result"]
            vals.append(float(res[0]["value"][1]) if res else 0.0)
        if all(v >= 1.0 for v in vals):
            sys.exit(0)
    except Exception:
        pass
    time.sleep(0.5)
print("timeout waiting for VictoriaMetrics to scrape cli and srv", file=sys.stderr)
sys.exit(1)
PY
}

start_stack() {
  local scenario="${1:-smoke}"
  [ -d "$GUARDIAN_DIR" ] || { echo "Guardian dir not found: $GUARDIAN_DIR (set GUARDIAN_DIR)" >&2; return 1; }
  export CLIENT_CONFIG
  export CUT_TCP_BYTES=0 CUT_TCP_SECONDS=0 CUT_UDP_BYTES=0 CUT_UDP_SECONDS=0
  case "$scenario" in
    smoke)
      CLIENT_CONFIG="client-h2.toml"
      ;;
    tcp-cutoff)
      CLIENT_CONFIG="client-h2.toml"
      export CUT_TCP_BYTES="${USER_CUT_TCP_BYTES:-65536}"
      ;;
    udp-cutoff)
      CLIENT_CONFIG="client-h3-tun.toml"
      export CUT_UDP_BYTES="${USER_CUT_UDP_BYTES:-262144}"
      export CUT_UDP_SECONDS="${USER_CUT_UDP_SECONDS:-2}"
      ;;
    idle)
      CLIENT_CONFIG="client-idle.toml"
      ;;
    *)
      echo "Unknown scenario: $scenario" >&2
      exit 1
      ;;
  esac
  export VM_PORT="$(free_port)"

  compose_down_all
  echo "Building stand runtime image..."
  compose_cmd "$scenario" build echo >/dev/null
  if ! compose_cmd "$scenario" up -d --wait --wait-timeout 90; then
    echo "docker compose up failed for $scenario" >&2
    compose_cmd "$scenario" logs --tail 80 --no-color >&2 || true
    compose_down_all
    return 1
  fi
  wait_vm_scrape "$VM_PORT" 30 || {
    compose_cmd "$scenario" logs --tail 60 vm >&2 || true
    compose_down_all
    return 1
  }
  echo "stand $scenario up: vm=127.0.0.1:$VM_PORT (in-network http://vm:8428)"
}

echo_ip() {
  local scenario="$1"
  local cid
  cid="$(compose_cmd "$scenario" ps -q echo)"
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$cid"
}

dump_logs() {
  local scenario="$1"
  compose_cmd "$scenario" logs --tail 80 --no-color injector cli srv >&2 || true
}

run_scenario() {
  local scenario="$1"
  if ! start_stack "$scenario"; then
    return 1
  fi
  local echo_ip rc=0
  echo_ip="$(echo_ip "$scenario")"
  echo "==> echo_ip=$echo_ip"
  compose_cmd "$scenario" exec -T cli python3 /scenarios.py \
    --scenario "$scenario" \
    --vm-url "http://vm:8428" \
    --socks-host 127.0.0.1 \
    --socks-port 1080 \
    --echo-ip "$echo_ip" \
    --guardian-dir /guardian || rc=$?
  if [ "$rc" -ne 0 ]; then
    dump_logs "$scenario"
  fi
  compose_down_all
  return "$rc"
}

cmd_test() {
  local skip_build=0
  local scenarios=()
  while [ $# -gt 0 ]; do
    case "$1" in
      --skip-build) skip_build=1; shift ;;
      *) scenarios+=("$1"); shift ;;
    esac
  done
  if [ "${#scenarios[@]}" -eq 0 ]; then
    scenarios=(smoke tcp-cutoff udp-cutoff idle)
  fi
  if [ "$skip_build" -eq 0 ]; then
    build_bins
  else
    resolve_bins
  fi
  local s
  for s in "${scenarios[@]}"; do
    echo "==> scenario: $s"
    if ! run_scenario "$s"; then
      echo "FAILED scenario: $s" >&2
      exit 1
    fi
  done
  echo "==> all DPI stand scenarios passed"
}

cmd_up() {
  local scenario="${1:-smoke}"
  resolve_bins
  start_stack "$scenario"
  echo "stopped with '$0 down'; containers are up via docker compose (project dpi-stand)"
  echo "echo_ip=$(echo_ip "$scenario") vm=127.0.0.1:$VM_PORT"
}

cmd_down() {
  compose_down_all
  echo "dpi stand stopped"
}

main() {
  local sub="${1:-test}"
  shift || true
  case "$sub" in
    test) cmd_test "$@" ;;
    up) cmd_up "$@" ;;
    down) cmd_down ;;
    *)
      echo "Usage: $0 {test [--skip-build] [scenario...]|up [scenario]|down}" >&2
      exit 1
      ;;
  esac
}

main "$@"
