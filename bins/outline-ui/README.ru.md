# outline-ui

English version: [README.md](README.md).

В примерах конфигурации используются демонстрационные имена узлов и адреса (RFC 2606 / RFC 5737): `fleet.example` — домен парка; `relay-a`…`relay-d` — промежуточные узлы; `198.51.100.0/24` — тестовая локальная подсеть. При развёртывании укажите ваши реальные адреса узлов.

Web-UI парка. Отдаёт клиентский и серверный дашборды и больше ничего: ни
аплинков, ни листенеров для проксируемого трафика, ни трафика.

Оба дашборда — HTTP-клиенты control API инстансов: браузер обращается к
`outline-ui`, а `outline-ui` пересылает каждый вызов API на `control_url`
инстанса с токеном этого инстанса.

| Путь | Дашборд | Источник |
|---|---|---|
| `/ws` | аплинки, маршрутизация, группы, настройки, топология, потери носителя | control API клиента (`:9191` на парке) |
| `/ss` | пользователи, топология сервера, mesh-кластер, настройки сервера | control API сервера (`:9190` на парке) |
| `/` | Overview: ссылки на оба дашборда и опциональные графики нагрузки кластеров | `victoria_metrics` (опционально) |

Состояния сервис не держит и на диск ничего не пишет. Из секретов у него только
собственный токен и токены инстансов, на которые указывает конфиг.

## Дашборд сервера (`/ss`)

На `/ss` в панели инструментов работает единый селектор таргета для переключения
между настроенным/обнаруженным кластером (`cluster:<name>`) и отдельным сервером
(`instance:<name>`):

- Пользователи (`/ss`): создание, правка, блокировка/разблокировка, клонирование и
  удаление ключей доступа (Shadowsocks AEAD / VLESS / OWF `owf_secret`) на одном
  сервере или синхронно по всему кластеру (pre-flight проверка дубликатов `409`,
  откат при частичном сбое `POST`, идемпотентный `DELETE` при `404`, бейдж
  статуса синхронизации `Synced` / `Partial` / `Drift`, бейджи `OWF`
  и BLAKE3-отпечатки секретов `password_fp` / `vless_id_fp` / `owf_secret_fp`).
  Встроено модальное окно **Access links & subscriptions** (`<dialog>`) с
  локальной генерацией SVG QR-кодов (Happ/Xray `.json`,
  App Config `.toml`, список Share Links включая `owf://`) и перегенерацией
  подписок с очисткой удалённых (`--prune`).
- Топология (`/ss/topology`): все настроенные серверы сгруппированы по
  заданным или обнаруженным кластерам; одиночные серверы показаны отдельно.
  Страница показывает число активных аутентифицированных сессий OWF, VLESS
  и Shadowsocks по пользователю, протоколу, входящему носителю, типу трафика
  (`TCP`, `UDP` или `MUX`) и hash устройства OWF (`device_id`; прочерк для
  не-OWF сессий и клиентов без него). Заголовки кластеров и серверов сворачиваются,
  легенда цепочек совпадает с клиентской топологией. Сессия VLESS MUX учитывается один раз и может
  одновременно передавать трафик TCP и UDP. RTT указан в миллисекундах, потери
  пакетов QUIC и ретрансляции TCP — в процентах. Прочерк означает, что замера
  нет. Метка **Partial snapshot** означает, что сервер вернул неполные данные.
- Mesh-кластер (`/ss/cluster`): управление секцией `[cluster]` — локальный shard ID
  (0..15), адрес прослушивания mesh, адрес пира для mesh (`mesh_addr`), бюджет
  релея (мс), ротация PSK кластера (через BLAKE3 из него выводятся mTLS-идентичность
  и ключ обфускации шарда), симметричный список пиров. В режиме кластера
  отображаются проверки здоровья `mesh_health` (`all_reachable`, `psk_match`,
  `shards_unique`, `peers_symmetric`, `restart_pending_nodes`); узлы с общим
  `psk_fingerprint` и `cluster.enabled = true` также обнаруживаются автоматически,
  если не перечислены в `[[ss.clusters]]`.
- Настройки сервера (`/ss/settings`): 5 горизонтальных вкладок
  (`Carriers & Endpoints`, `Network & TLS`, `Resumption & Camouflage`,
  `Subscriptions`, `Tuning & System`), валидация после взаимодействия, sticky
  save-bar, бейджи расхождений кластера (`drift`) с поузловым сравнением и
  выравниванием, а также баннер `restart_pending` / перегенерации подписок:
  - `[[endpoint]]` CRUD (`path`, `kind`, `padded`, а также `cookie_name` для
    `kind = "owf"`): только XHTTP SS/VLESS и OWF;
    `[shadowsocks].method`, `[http_root]` (`auth`, `realm`);
  - per-node и shared-параметры TCP/TLS и HTTP/3 (`listen`, `cert_path`,
    `key_path`, `[[server.certs]]`, `max_connections_per_ip`, `h3_listen`,
    `h3_cert_path`, `h3_key_path`, `[[server.h3.certs]]`, `h3_alpn`,
    `h3_udp_datagrams`, `h3_initial_mtu`, `h3_mtu_first_probe`, `[outbound]`);
  - `[session_resumption]`, все 11 полей `[padding]`, `[http_fallback]` и
    `[sni_fallback]` с динамическими бэкендами;
  - `[access_keys]` (`public_host`, `public_scheme`, `url_base`,
    `write_dir`, `nodes`) — применяются сразу без рестарта
    сервера;
  - `tuning_profile` (`small`, `medium`, `large`), все 23 переопределения
    `[tuning]` и read-only сводка `[metrics]` / `[control]`.
- Версия UI: запрашивается из `GET /api/meta` и отображается в подвале левого
  сайдбара (и в мобильном topbar на экранах `<= 900px`), вместе с флагом
  `victoria_metrics`, который включает блок **Cluster load** на `/` (графики
  трафика, активных сессий и памяти процесса RSS / heap за `1h` / `6h` / `24h`
  по узлам кластера через `/ss/dashboard/api/overview/metrics`, а также тогл для
  одиночных узлов).

## Дашборд клиента (`/ws`)

- Топология (`/ws`): активные пути (wires, компонент `WireChain` отображает
  бейдж `owf/h3`, `owf/h2`, `owf/h1` наряду с `vless/xhttp/*` и `ss/xhttp/*`),
  RTT, доля
  потерь пакетов носителя по каждому плечу со стрелкой динамики роста/снижения
  (отслеживается на стороне `outline-ui` в фоне, поэтому тренд виден сразу при
  открытии страницы), ручной выбор активного аплинка. Заголовки экземпляров
  сворачиваются той же стрелкой, что и в серверной топологии.
- Аплинки (`/ws/uplinks`): редактор `[[outline.uplinks]]` и их цепочек
  резервных путей (fallbacks, включая share-ссылки `owf://`, `vless://`, `ss://`
  или явные XHTTP/OWF-поля `owf_url`, `owf_secret`, `owf_mode`,
  `owf_cookie_name`):
  порядок, `ipv4_only` / `ipv6_first` на уровне пути (не задано / true / false),
  `shuffle_wires`, `shuffle_timer`, переопределение `padding` на уровне
  аплинка.
- Маршрутизация (`/ws/routing`): правила `[[route]]` — создание, правка,
  удаление, перестановка (first match wins); применяются без рестарта.
- Группы аплинков (`/ws/groups`): редактор `[[uplink_group]]` (mode, routing
  scope, reselect, тёплый резерв, cluster resume, параметры
  scoring/failover/keepalive).
- Настройки клиента (`/ws/settings`):
  - `[probe]`: интервалы, таймауты, порог сбоев (min failures), попытки, лимит
    параллельных проб, предпроверка эндпоинта, HTTP URL, TLS-цели, DNS/TCP-тесты.
  - Сеть: глобальные `ipv4_only`, `ipv6_first`, `direct_ipv6_prefix_interface`,
    буферы UDP-сокетов носителя (`udp_recv_buf_bytes`, `udp_send_buf_bytes`).
  - Вход: адрес прослушивания и учётные данные `[socks5]` (один пользователь
    или `[[socks5.users]]`); устройство `[tun]`, MTU, лимит флоу, маршрутизация
    по SNI, сниффинг QUIC, обход IPsec, PMTUD, offload Linux GSO/GRO/USO;
    `[tun.tcp]` (сниффинг полезной нагрузки, direct re-resolve, миграция
    носителя, лимиты скорости downlink, буферы).
  - Дозвон и отпечаток: таймаут `[dial]`, профиль TLS-отпечатка (`off`,
    `stable`, `random`), direct fwmark, приоритет публичного IPv6-источника,
    `[padding]` (min/max байт, джиттер cover-трафика, реакция на троттлинг).
  - Транспорт: окна приёма и keepalive `[quic]`, размеры окон и ping keepalive
    `[h2]`, `[tcp_timeouts]`.
  - **Apply now** применяет изменения на месте; если изменился параметр сокета
    или TUN-устройства, страница вместо этого сообщает, что нужен рестарт.

## Вынос UI из боевых бинарей

Раньше дашборды жили внутри `outline-client` и `outline-server`. Это давало
три проблемы:

- Web-поверхность на боевых узлах. Достучаться до листенера дашборда
  равносильно владению всеми токенами инстансов, с которыми он настроен: токены
  подставляются на стороне сервера при каждом проксируемом запросе. Эти
  полномочия висели на том же процессе, что и data plane.
- Правка UI стоила рестарта. HTML дашборда попадал в бинари через
  `include_str!`, поэтому косметическая правка означала пересборку и раскатку
  боевого бинаря с рестартом, а рестарт рвёт все флоу узла.
- UI не мог переехать в кластер k3s, где работают Grafana и VictoriaMetrics.

Теперь дашборды из обоих бинарей удалены; бинари отдают только листенеры метрик
и control. С версии `0.2.0` UI — SPA на Svelte, а не серверный HTML.

## Два гейта, оба до маршрутизации

Оба гейта — middleware-слои на весь `Router` (`main.rs`), поэтому срабатывают
до матчинга маршрутов, и добавленный позже маршрут обойти их не может. Ни один
не заменяет другой.

Credentials (`auth.rs`) решают, кто может работать с панелью. `Bearer <токен>`
для скриптов, `Basic` для браузера (имя любое, пароль — токен); сравнение
constant-time. Отклонённый запрос получает `401` с
`WWW-Authenticate: Basic realm="outline-ui"`, и браузер показывает форму входа.

Origin policy (`origin.rs`) решает, откуда может прийти запрос. Одних
credentials против CSRF мало: браузер сам прикладывает закэшированные
Basic-креды к межсайтовому запросу. Три проверки:

1. `Host` входит в `allowed_hosts`; иначе `403`.
2. `Origin`, если есть, принадлежит самой панели; иначе `403`.
3. Любой метод с телом объявляет `Content-Type: application/json`; иначе
   `415`.

Отсутствующий `Origin` разрешён намеренно: curl его не шлёт, а страница
подавить его не может.

`[server].token` (или `token_file`) обязателен: без него бинарь не стартует. В
поде листенер на `0.0.0.0`, и без токена он отдал бы все настроенные токены
инстансов любому, кто до него дотянется.

## Конфигурация

Путь к конфигу — `--config` или `OUTLINE_UI_CONFIG`, по умолчанию
`/etc/outline-ui/config.toml`.

```toml
[server]
listen = "0.0.0.0:9000"
# token_file лучше inline-токена: секрет приезжает смонтированным файлом, поэтому
# ConfigMap остаётся без секретов, а ротация не требует правки конфига.
token_file = "/etc/outline-ui/secrets/ui-token"
# За ingress браузерный Host — публичное имя, а не адрес, на котором слушает под.
# Service-DNS тоже нужен, иначе любая проверка изнутри кластера получит 403 от
# origin policy.
allowed_hosts = ["ui.k3s.fleet.example", "outline-ui.monitoring"]
request_timeout_secs = 10   # необязательно, по умолчанию 10
refresh_interval_secs = 5   # необязательно, по умолчанию 5

[[ws.instances]]
name = "gateway-a"
control_url = "http://198.51.100.12:9191"
token_file = "/etc/outline-ui/secrets/ws-gateway-a"

[[ss.instances]]
name = "relay-a"
control_url = "https://relay-a.fleet.example/rust-ss-exporter"
token_file = "/etc/outline-ui/secrets/ss-relay-a"
public_host = "relay-a.fleet.example"     # опционально: публичный хост для кластера/подписок
mesh_addr = "198.51.100.11:9443"          # опционально: peer-адрес для настройки mesh-кластера
metrics_instance = "relay-a"              # опционально: метка `instance` в VictoriaMetrics (по умолчанию `name`)

[[ss.instances]]
name = "relay-b"
control_url = "https://relay-b.fleet.example/rust-ss-exporter"
token_file = "/etc/outline-ui/secrets/ss-relay-b"
public_host = "relay-b.fleet.example"
mesh_addr = "198.51.100.12:9443"

[[ss.clusters]]                           # опционально; дополняет или перекрывает автообнаружение по psk_fingerprint
name = "cloud"
members = ["relay-a", "relay-b"]
subscription_nodes = ["relay-a.fleet.example", "relay-b.fleet.example"]

[victoria_metrics]                        # опционально; включает графики Cluster load на `/`
url = "http://victoria-metrics.monitoring:8428"
# token_file = "/etc/outline-ui/secrets/vm-token"
```

| Ключ | По умолчанию | Что делает |
|---|---|---|
| `[server] listen` | — (обязателен) | Адрес прослушивания |
| `[server] token` / `token_file` | — (нужен один из них) | Токен панели для `Bearer`/`Basic` |
| `[server] allowed_hosts` | `[]` | Значения `Host`, которые принимает origin policy |
| `[server] request_timeout_secs` | `10` | Таймаут вызова control API инстанса |
| `[server] refresh_interval_secs` | `5` | Интервал опроса в дашбордах |
| `[[ws.instances]]` / `[[ss.instances]]` `name`, `control_url` | — (обязательны) | Имя инстанса и базовый URL его control API |
| `[[ws.instances]]` / `[[ss.instances]]` `token` / `token_file` | — (нужен один из них) | Control-токен инстанса |
| `[[ss.instances]]` `public_host` | нет | Публичный хост для подписок этого SS-сервера |
| `[[ss.instances]]` `mesh_addr` | нет | Адрес пира `host:port` для mesh-конфигурации кластера |
| `[[ss.instances]]` `metrics_instance` | `name` | Переопределение метки `instance`, с которой узел скрейпится в VictoriaMetrics |
| `[[ss.clusters]]` `name`, `members` | `[]` | Явный SS-кластер и список имён инстансов (`>= 2` участника) |
| `[[ss.clusters]]` `subscription_nodes` | `[]` | Хосты балансера, передаваемые при перегенерации подписок кластера |
| `[victoria_metrics] url` | нет (секция опциональна) | Базовый URL VictoriaMetrics; включает графики нагрузки кластеров на Overview |
| `[victoria_metrics] token` / `token_file` | нет | Опциональный bearer-токен для запросов к VictoriaMetrics |

Любой токен задаётся либо строкой `token`, либо файлом `token_file`, но не
обоими сразу. Хвостовые пробельные символы из файла срезаются: секрет-маунты и
`echo` добавляют перевод строки, а попав в заголовок `Authorization`, он
превращает каждый запрос в 401.

Базовый путь из `control_url` сохраняется, поэтому инстанс за reverse-proxy
(`https://host/rust-ws-exporter`) доступен по этому пути.

## Запуск локально

```bash
mkdir -p /tmp/ui && printf '%s' 'devtoken' > /tmp/ui/token
cat > /tmp/ui/config.toml <<'EOF'
[server]
listen = "127.0.0.1:9500"
token_file = "/tmp/ui/token"
allowed_hosts = ["127.0.0.1:9500"]
EOF
cargo run -p outline-ui -- --config /tmp/ui/config.toml
```

Проверьте:

```bash
curl -H 'Authorization: Bearer devtoken' http://127.0.0.1:9500/
```

Без заголовка ответ — 401. С ним `/` отдаёт оболочку SPA: заглушку «assets not
embedded», если бинарь не собран с `--features embed-assets` поверх
`pnpm build`-нутого `frontend/dist` (см. «Разработка фронтенда»). JSON API
обоих дашбордов доступны так же, например `/ws/dashboard/api/instances`.

## Разработка фронтенда

UI дашборда — SPA на Svelte 5 + TypeScript в [`frontend/`](frontend), собирается
Vite и Tailwind и проверяется двумя уровнями тестов вместе с `pnpm check`
(`svelte-check` + `tsc`), компонентными/юнит-тестами Vitest и браузерными
E2E-тестами Playwright по собранному `dist/` под боевым CSP:

```bash
cd bins/outline-ui/frontend
pnpm check                     # svelte-check + tsc-node (включая e2e/)
pnpm test                      # юнит- и компонентные UI-тесты Vitest (happy-dom)
pnpm build && pnpm test:e2e    # браузерные E2E Playwright в Chromium по dist/
```

Запустите два процесса рядом:

```bash
# терминал 1: JSON API, слушает :9500 (см. «Запуск локально»)
cargo run -p outline-ui -- --config /tmp/ui/config.toml

# терминал 2: SPA с горячей перезагрузкой
cd bins/outline-ui/frontend
pnpm install
pnpm dev   # http://localhost:5173
```

`vite.config.ts` проксирует `/api`, `/ss/dashboard/api` и `/ws/dashboard/api` на
`127.0.0.1:9500`: dev-сервер отдаёт SPA со своего origin, а её запросы к API
уходят в бэкенд-процесс и через него — на `control_url` из его `config.toml`.
Запросам по-прежнему нужны `Bearer`/`Basic` credentials: dev-сервер не обходит
`auth.rs`/`origin.rs`.

`pnpm build` собирает SPA в `frontend/dist/`: хэшированные имена файлов
(`assetsInlineLimit: 0`, чтобы шрифты и изображения грузились с `'self'` под
`Content-Security-Policy`, а не как `data:` URI), и `index.html` ссылается на
них под абсолютным префиксом `/ui-assets/` (`base: '/ui-assets/'` в
`vite.config.ts`). Rust-сборка читает этот каталог, только если включена
cargo-фича `embed-assets`, поэтому обычным `cargo build` и `cargo test` Node не
нужен, и Rust-джобы CI работают без него.

Джоб `frontend` в `.github/workflows/ci.yml` запускается на каждый pull request
и push в `main`: `pnpm install --frozen-lockfile`, `pnpm check`,
`pnpm exec vitest run`, `pnpm build`, `playwright install --with-deps chromium`,
`pnpm test:e2e`, затем `cargo build -p outline-ui --features embed-assets`
поверх свежего `dist`. Это единственный джоб CI, который собирает эту фичу.

## Как два UI уживаются на одном порту

Один `Router` (`main.rs`) отвечает на три вида запросов, все за одними и теми же
двумя гейтами:

- `/ui-assets/*` — хэшированные JS/CSS/шрифты (`assets::asset`). Vite кладёт
  ресурсы под этот префикс, чтобы они не пересекались с API-деревом ни одного
  из дашбордов.
- `/api/meta` — метаданные панели (`{ "version": "<CARGO_PKG_VERSION>" }`, `Cache-Control: no-store`).
- `/ws/dashboard/api/...` и `/ss/dashboard/api/...` — JSON API обоих
  дашбордов (включая `/ss/dashboard/api/clusters` и `/ss/dashboard/api/clusters/{cluster}/...`),
  каждое `.nest`-ится под `/ws`/`/ss` (`ws::router`/`ss::router`).
- Всё остальное — `/`, глубокая ссылка вроде `/ws/uplinks`, опечатка — отдаёт
  ту же оболочку `index.html` (`assets::spa_index`), включая `.fallback`
  внутри вложенных роутеров `/ws` и `/ss`.

Страница топологии опрашивает каждый сервер с интервалом `refresh_interval_secs`
через `GET /ss/dashboard/api/topology?instance=<name>`. `outline-ui` пересылает
запрос на `GET /control/topology` с токеном сервера. Для страницы не нужен
VictoriaMetrics. При ответе сервера `404` появляется **Old Control API**,
при сбое подключения — **No response**. Если `sessions` пуст и `truncated: false`,
страница показывает **No active sessions.** Результат каждого сервера отображается
отдельно.

После загрузки оболочки
[`router.svelte.ts`](frontend/src/lib/router.svelte.ts) читает
`location.pathname` и выбирает вид `ws`, `ss` или `landing`. Серверной
подстановки нет: один и тот же `index.html` отдаётся на любой маршрут.

## Раскатка

Запускается в Kubernetes / k3s (например, namespace `monitoring`, за `ui.k3s.fleet.example`).
Пример ниже собран под кластерные ноды aarch64 (`--platform linux/arm64`).

Релизный бинарь несёт собранный SPA внутри, поэтому соберите фронтенд первым и
явно попросите Rust-сборку встроить результат. `<version>` ниже — `[workspace.package].version` из
корневого `Cargo.toml`; тот же тег пропишите в поле `image:` в
`outline-ui.yaml` до `kubectl apply`.

```bash
pnpm -C bins/outline-ui/frontend install
pnpm -C bins/outline-ui/frontend build                        # → frontend/dist/
cargo zigbuild --release -p outline-ui --features embed-assets \
  --target aarch64-unknown-linux-musl
# --provenance=false --sbom=false: без них buildx кладёт образ как
# OCI-image-index (arch-манифест + attestation-манифест), и тогда weekly
# registry-gc --delete-untagged сносит дочерние манифесты (на них нет тегов)
# → образ перестаёт пуллиться на нодах без локального кеша.
docker build --provenance=false --sbom=false --platform linux/arm64 \
  -f bins/outline-ui/Dockerfile \
  -t registry.k3s.fleet.example/outline-ui:<version> .
docker push registry.k3s.fleet.example/outline-ui:<version>
kubectl apply -f path/to/outline-ui.yaml
kubectl -n monitoring rollout restart deploy/outline-ui
```

Проверка: `kubectl -n monitoring rollout status deploy/outline-ui`, затем
откройте `https://ui.k3s.fleet.example/`. Заглушка «assets not embedded» на
странице значит, что бинарь собран без фронтенда.

`Dockerfile` — один `COPY` файла
`target/aarch64-unknown-linux-musl/release/outline-ui` в `scratch` с запуском от
`65534:65534`, не multi-stage: бинарь кросс-компилируется вне Docker
(`cargo zigbuild`, как и `outline-server`/`outline-client`). На этапе сборки
ничего не проверяет, что `frontend/dist` свежий или что передан
`--features embed-assets`; пропустите любой из шагов — образ всё равно
соберётся, но на `/` будет заглушка.

Cargo-алиас `cargo ui-release-musl-aarch64` не передаёт
`--features embed-assets`; используйте полную команду выше. Включённая по
умолчанию фича `jemalloc` (`tikv-jemallocator` с `background_thread:true` и
`calloc_madvise_threshold:0`) предотвращает удержание освобождённых слабов в
`SmpAllocator` из Zig musl при кросс-сборке через `cargo zigbuild`; 4-КиБ
страница (`LG_PAGE=12`) для `aarch64-unknown-linux-musl` закреплена в корневом
`.cargo/config.toml`.

В отличие от systemd-узлов `outline-server`/`outline-client`, `outline-ui`
поставляется как контейнерный образ. Команды выше — вся процедура раскатки.

Конфиг читается один раз при старте, поэтому правка ConfigMap применяется только
после рестарта пода.

### Известные проблемы

- Реестр за basic-auth. Без `imagePullSecrets` образ не тянется:
  `no basic auth credentials`, под висит в `ImagePullBackOff`. Секрет
  `registry-creds` должен существовать в namespace `monitoring`.
- `allowed_hosts` обязан включать Service-DNS, а не только публичное имя. Иначе
  запрос изнутри кластера с валидным токеном получает 403 — выглядит как отказ
  авторизации, но приходит от origin policy.
- Liveness-пробы намеренно нет. Все маршруты за гейтом credentials, поэтому
  неаутентифицированная проба получала бы 401, и kubelet перезапускал бы
  здоровый под в цикле. Для пробы сначала нужен health-роут без авторизации.
- Алиасы `ui-release-musl-*` в `.cargo/config.toml` не включают
  `embed-assets`. Бинарь, собранный голым алиасом, отдаёт заглушку «assets not
  embedded»; после `pnpm build` передавайте `--features embed-assets`, как это
  делают релизный workflow (`.github/workflows/_ui-release-build.yml`) и
  процедура выше.
