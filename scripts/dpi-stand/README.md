# DPI Threshold Stand

> **Русская версия:** [`README.ru.md`](README.ru.md)

Native Docker Desktop stand (no Lima/VM) for the OWF threshold-DPI contract. It proves that a byte/time threshold cut is classified as a carrier failure on both sides and caught by Fleet Guardian, while an idle local UDP close stays `client_cancel`/`client_reset` and raises no DPI findings.

## Layout

`docker-compose.yml` brings up the stand network `dpi-stand-net`:

| Service | Role |
|---------|------|
| `echo` | TCP (`19001`) + UDP (`19002`) echo target |
| `srv` | `outline-server` with OWF endpoint `/owf`, TLS + H3 on `8443` (TCP/UDP), metrics `9091` |
| `injector` | `injector.py` TCP/UDP threshold proxy in front of `srv:8443` |
| `vm` | VictoriaMetrics scraping `cli:9092` and `srv:9091` every 1 s, published on `127.0.0.1:$VM_PORT` |
| `cli` | `outline-client` (`test-tls` build trusting `certs/ca.der`), SOCKS `1080`, metrics `9092`, uplink `srv-bad` via `injector:8443` |

`certs/` contains test-only CA/leaf (`DNS:srv,DNS:injector,DNS:localhost,IP:127.0.0.1`). `configs/` has server/client profiles and the VM scrape config. `scenarios.py` runs inside the `cli` container and drives SOCKS/TUN traffic, VictoriaMetrics queries and the Guardian contract (`ops/fleet-guardian/dpi_stand_contract.py` from the sibling `k3s-local` checkout).

## Run

Requirements: Docker Desktop with Compose v2, Python 3, `cargo-zigbuild` + `zig`, and a sibling `k3s-local` checkout (override with `GUARDIAN_DIR`).

```bash
./scripts/dpi-stand/stand.sh test              # build musl binaries + run all scenarios
./scripts/dpi-stand/stand.sh test --skip-build # reuse built binaries
./scripts/dpi-stand/stand.sh test --skip-build tcp-cutoff idle
```

`stand.sh` builds `outline-server` and `outline-client` (the client with `--features test-tls`), then for each scenario runs `docker compose build echo`, `docker compose up -d --wait`, the scenario, and `docker compose down -v`.

Manual debugging:

```bash
./scripts/dpi-stand/stand.sh up tcp-cutoff
docker compose -f scripts/dpi-stand/docker-compose.yml --project-name dpi-stand ps
docker compose -f scripts/dpi-stand/docker-compose.yml --project-name dpi-stand logs -f
./scripts/dpi-stand/stand.sh down
```

`idle` and `udp-cutoff` use `docker-compose.tun.yml`, which adds `--device /dev/net/tun` and `CAP_NET_ADMIN` to `cli` (Docker Desktop's Linux VM exposes `/dev/net/tun`; on plain Linux ensure the device and capability are available).

`docker-compose.yml` defaults `SRV_BIN`/`CLI_BIN` to the `aarch64-unknown-linux-musl` build paths. On an x86_64 host, export the `x86_64-unknown-linux-musl` paths before running `docker compose` directly (or use `stand.sh`, which selects the host architecture).

## Injector thresholds

`injector.py` is configured via environment (`docker-compose.yml` passes `${CUT_*}`):

| Variable | Default | Meaning |
|----------|---------|---------|
| `CUT_TCP_BYTES` | `0` (cutoff: `65536`) | close both TCP sockets with RST after this many connection bytes |
| `CUT_TCP_SECONDS` | `0` | close the TCP connection after this lifetime |
| `CUT_UDP_BYTES` | `0` (cutoff: `262144`) | stop forwarding a UDP flow (both directions) after this many flow bytes |
| `CUT_UDP_SECONDS` | `0` (cutoff: `2`) | stop forwarding a UDP flow after this lifetime |
| `CONTROL_PORT` | `0` (compose: `8444`) | optional TCP control port; `blackhole-udp\n` drops all UDP until the injector restarts |

`0` disables that cut. TCP counts bytes in both directions; UDP tracks one flow per client source address (a QUIC connection). The injector logs each cut to stderr (`dpi-injector: CUT ...`) and `BLACKHOLE udp all flows` when latched.

## Scenarios

- **`smoke`** — one OWF TCP and one OWF UDP echo through the injector; checks `outline_ws_owf_dial_total{stage="ok",source="traffic"}` and `dropped=0`.
- **`tcp-cutoff`** — `srv-bad` over `xhttp_h2` (`mode_downgrade_secs=0`); two warmup streams seed the first labelled Prometheus samples, then 58 streams send 256 KiB each and are RST-cut at 64 KiB. Asserts client `carrier_broken|protocol_reset`, server `carrier_broken|silent_eof|protocol_error`, total/broken counts over Guardian thresholds, `dropped=0`, and the Guardian contract: `OWF_DPI_STREAM_CUTOFF` attributed to `srv-bad` + client-confirmed `OWF_SERVER_SESSION_CUTOFF`.
- **`udp-cutoff`** — `srv-bad` over `xhttp_h3` through TUN UDP flows (40 concurrent flows, 4 KiB each); the injector drops each QUIC flow after 256 KiB/2 s. Asserts client/server broken counts, `dropped=0`; then sends `blackhole-udp` to `injector:8444` and runs one follow-up flow so the h3 dial fails and records an `h3 -> h2` fallback, followed by the Guardian cutoff contract.
- **`idle`** — one TUN UDP flow with `[tun] idle_timeout_secs=5`, no further traffic. Asserts client `client_cancel`, server `client_reset`, `dropped=0`, no server carrier-break causes, and the Guardian idle contract (no live DPI findings; synthetic idle-like server cutoff yields only informational `OWF_SERVER_SESSION_IDLE_CLOSE` with score 0.2).

## Notes

- `increase()` over a fresh labelled counter only counts growth after the first scraped sample, hence the explicit warmup phase in the cutoff scenarios.
- The TUN UDP idle sweep runs every 30 s (`TUN_FLOW_CLEANUP_INTERVAL`), so the `idle` scenario can take up to ~35 s even with `[tun] idle_timeout_secs=5`.
- The test CA/key are not secrets and are used only inside the stand; never reuse them outside it.
- The stand is not part of the default CI gate (it needs Docker); unit tests for the injector run with `python3 -m unittest discover -s scripts/dpi-stand -p 'test_*.py'`.
