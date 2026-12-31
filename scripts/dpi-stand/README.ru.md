# Стенд порогового DPI

> **English version:** [`README.md`](README.md)

Нативный Docker-стенд (Docker Desktop, без Lima и виртуальных машин) для проверки контракта порогового DPI в OWF. Он доказывает, что сброс по порогу байт/время классифицируется как обрыв носителя на обеих сторонах и ловится Fleet Guardian, а локальное закрытие простаивающего UDP-потока остаётся `client_cancel`/`client_reset` и не поднимает DPI-находок.

## Состав

`docker-compose.yml` поднимает сеть стенда `dpi-stand-net`:

| Сервис | Роль |
|--------|------|
| `echo` | TCP (`19001`) + UDP (`19002`) echo-цель |
| `srv` | `outline-server` с OWF-эндпоинтом `/owf`, TLS + H3 на `8443` (TCP/UDP), metrics `9091` |
| `injector` | `injector.py` — TCP/UDP-прокси с порогом перед `srv:8443` |
| `vm` | VictoriaMetrics скрейпит `cli:9092` и `srv:9091` раз в 1 с, публикует `127.0.0.1:$VM_PORT` |
| `cli` | `outline-client` (сборка с `test-tls`, доверяет `certs/ca.der`), SOCKS `1080`, metrics `9092`, uplink `srv-bad` через `injector:8443` |

В `certs/` лежат только тестовые CA/leaf (`DNS:srv,DNS:injector,DNS:localhost,IP:127.0.0.1`). В `configs/` — профили сервера и клиента и конфиг скрейпа VM. `scenarios.py` работает внутри контейнера `cli`: гоняет SOCKS/TUN-трафик, запрашивает VictoriaMetrics и запускает контракт Guardian (`ops/fleet-guardian/dpi_stand_contract.py` из соседнего репозитория `k3s-local`).

## Запуск

Нужны: Docker Desktop с Compose v2, Python 3, `cargo-zigbuild` + `zig` и соседний checkout `k3s-local` (переопределяется `GUARDIAN_DIR`).

```bash
./scripts/dpi-stand/stand.sh test              # собрать musl-бинари и прогнать все сценарии
./scripts/dpi-stand/stand.sh test --skip-build # переиспользовать собранные бинари
./scripts/dpi-stand/stand.sh test --skip-build tcp-cutoff idle
```

`stand.sh` собирает `outline-server` и `outline-client` (клиент — с `--features test-tls`), затем для каждого сценария выполняет `docker compose build echo`, `docker compose up -d --wait`, сценарий и `docker compose down -v`.

Ручная отладка:

```bash
./scripts/dpi-stand/stand.sh up tcp-cutoff
docker compose -f scripts/dpi-stand/docker-compose.yml --project-name dpi-stand ps
docker compose -f scripts/dpi-stand/docker-compose.yml --project-name dpi-stand logs -f
./scripts/dpi-stand/stand.sh down
```

Сценарии `idle` и `udp-cutoff` подключают `docker-compose.tun.yml`: он добавляет `--device /dev/net/tun` и `CAP_NET_ADMIN` контейнеру `cli` (в Linux-VM Docker Desktop `/dev/net/tun` есть; на обычном Linux проверьте наличие устройства и capability).

`docker-compose.yml` по умолчанию берёт `SRV_BIN`/`CLI_BIN` из путей сборки `aarch64-unknown-linux-musl`. На x86_64-хосте экспортируйте пути `x86_64-unknown-linux-musl` перед ручным запуском `docker compose` (или используйте `stand.sh`, который выбирает архитектуру хоста).

## Пороги инжектора

`injector.py` настраивается переменными окружения (`docker-compose.yml` прокидывает `${CUT_*}`):

| Переменная | По умолчанию | Значение |
|------------|--------------|----------|
| `CUT_TCP_BYTES` | `0` (в сценарии `65536`) | закрыть оба TCP-сокета RST после стольких байт соединения |
| `CUT_TCP_SECONDS` | `0` | закрыть TCP-соединение по времени жизни |
| `CUT_UDP_BYTES` | `0` (в сценарии `262144`) | перестать пересылать UDP-поток (в обе стороны) после стольких байт |
| `CUT_UDP_SECONDS` | `0` (в сценарии `2`) | перестать пересылать UDP-поток по времени жизни |
| `CONTROL_PORT` | `0` (в compose `8444`) | опциональный TCP-порт управления; `blackhole-udp\n` дропает весь UDP до перезапуска инжектора |

`0` отключает соответствующий порог. TCP считает байты в обе стороны; UDP ведёт поток на адрес клиента (QUIC-соединение). Каждый обрыв пишется в stderr (`dpi-injector: CUT ...`), а при включении blackhole — `BLACKHOLE udp all flows`.

## Сценарии

- **`smoke`** — один OWF TCP- и один OWF UDP-echo через инжектор; проверяет `outline_ws_owf_dial_total{stage="ok",source="traffic"}` и `dropped=0`.
- **`tcp-cutoff`** — `srv-bad` по `xhttp_h2` (`mode_downgrade_secs=0`); два прогревочных потока создают первые размеченные сэмплы счётчиков, затем 58 потоков шлют по 256 КиБ и получают RST на 64 КиБ. Проверяются клиентские `carrier_broken|protocol_reset`, серверные `carrier_broken|silent_eof|protocol_error`, пороги Guardian по количеству/доле, `dropped=0` и контракт Guardian: `OWF_DPI_STREAM_CUTOFF` с `uplink="srv-bad"` + подтверждённый клиентом `OWF_SERVER_SESSION_CUTOFF`.
- **`udp-cutoff`** — `srv-bad` по `xhttp_h3` через TUN UDP-потоки (40 параллельных потоков по 4 КиБ); инжектор дропает каждый QUIC-поток после 256 КиБ/2 с. Проверяются обрывы на клиенте и сервере, `dropped=0`; затем в `injector:8444` отправляется `blackhole-udp`, и один контрольный поток заставляет h3-дозвон упасть и записать откат `h3 -> h2`, после чего проверяется тот же контракт cutoff Guardian.
- **`idle`** — один TUN UDP-поток с `[tun] idle_timeout_secs=5`, без дальнейшего трафика. Проверяются клиентский `client_cancel`, серверный `client_reset`, `dropped=0`, отсутствие серверных причин обрыва носителя и idle-контракт Guardian (нет живых DPI-находок; синтетический idle-обрыв на сервере даёт только информационный `OWF_SERVER_SESSION_IDLE_CLOSE` со score 0.2).

## Примечания

- `increase()` по новому размеченному счётчику считает только прирост после первого сэмпла, поэтому в cutoff-сценариях есть явная прогревочная фаза.
- Очистка простаивающих TUN UDP-потоков идёт раз в 30 с (`TUN_FLOW_CLEANUP_INTERVAL`), поэтому сценарий `idle` может занимать до ~35 с даже при `[tun] idle_timeout_secs=5`.
- Тестовые CA/ключ не являются секретами и используются только внутри стенда; не переносите их за его пределы.
- Стенд не входит в стандартный CI-гейт (нужен Docker); unit-тесты инжектора запускаются командой `python3 -m unittest discover -s scripts/dpi-stand -p 'test_*.py'`.
