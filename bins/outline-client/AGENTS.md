# AGENTS.md

## Обзор проекта

> **Монорепо `outline-proxy`.** Этот файл описывает бинарь `outline-client`
> (`bins/outline-client/`). Общая структура, команды и монорепо-инварианты —
> в корневом [`AGENTS.md`](../../AGENTS.md), он имеет приоритет. Учитывай: крейты
> `crates/*` и vendored — на уровне workspace; сборка — `cargo … -p outline-client`;
> rustls-провайдер — `aws-lc-rs`, в графе зависимостей должен оставаться ровно
> один `CryptoProvider`. Описание «workspace» ниже относится к историческому
> раздельному репо — теперь workspace это `outline-proxy`.

`outline-client` — Rust 2024 workspace для production-ориентированного прокси.
Верхнеуровневый пакет собирает бинарь `outline-client`, принимает локальный
SOCKS5 и опциональный TUN-трафик и отправляет его через Outline-совместимые
WebSocket-транспорты, direct Shadowsocks или VLESS-транспорты.

Этот репозиторий чувствителен к производительности и эксплуатационному
поведению. Считайте transport fallback, совместимость конфигурации, метрики и
feature gates частью публичного поведения.

## Общение

- По умолчанию общайтесь с пользователем на русском языке и все рассуждения веди на нем же.
- Пишите кратко и по делу, но не теряйте важные технические детали.
- Имена файлов, команд, переменных, протоколов, feature flags и публичных API
  оставляйте в исходном написании.
- Если пользователь явно попросил другой язык или готовый англоязычный текст для
  документации, коммита или релиза, следуйте этому запросу.
- **План перед реализацией изменений.** Перед началом любых изменений обязательно
  составлять структурированный план реализации (Implementation Plan) на русском
  языке: цели, точный перечень затронутых файлов и архитектурных решений, план
  верификации (тесты, CI-гейт), порядок и безопасность выкатки. Приступать к правкам
  кода только после формирования плана.
- **Выкатка на хосты (deploy) — СТРОГО только с явного разрешения владельца.**
  Не деплоить, не менять файлы конфигурации и не перезапускать сервисы на удалённых
  хостах автоматически, пока владелец явно об этом не попросит.
- **Парк раскатывать строго по одному узлу за раз.** Деплой выполнять через
  внешний скрипт деплоя парка:
  внешний инструмент деплоя парка.
- **Linux-специфику проверять в Docker до коммита.** macOS компилятор молча
  пропускает `#[cfg(target_os = "linux")]`.
- **Аллокатор — только `jemalloc`.** Весь боевой парк работает на `jemalloc`
  (`heap_mode = "exact"`, инспекция кучи через `GET /control/alloc`). Не включать
  `mimalloc` и другие альтернативные аллокаторы.

## Локальный контекст

- Не используйте `.claude/`, `.idea/` и `*.iml` как источник проектного
  контекста и не просматривайте их без явной просьбы пользователя.
- Эти пути относятся к локальным настройкам инструментов и не должны влиять на
  архитектурные решения, стиль кода или итоговые изменения.

## Структура репозитория

- `src/main.rs` и `src/lib.rs`: верхнеуровневые entry point'ы бинаря и
  библиотеки.
- `src/bootstrap/`: запуск приложения, binding listener'ов и persisted state
  store.
- `src/config/`: CLI/config schema, загрузка, совместимость, валидация и тесты
  миграций.
- `src/config/load/uplinks/`: загрузка uplink'ов, включая source precedence,
  credentials, wire-shape validation и fallback resolution.
- `src/proxy/`: SOCKS5 TCP/UDP ingress, dispatch, direct paths, failover и
  связка с routing. Phased TCP dial machinery живёт в
  `src/proxy/tcp/connect/` и разнесена по модулям `failover_step`,
  `first_chunk`, `pinned_relay`, `chunk0_failover`, `replay`, `retry`,
  `attribution`.
- `src/http/`: metrics endpoint, control plane и HTTP serving helpers (дашборд
  вынесен в `bins/outline-ui`). Общий accept-loop — `serve.rs`, bounded-чтение
  тела запроса для обеих плоскостей — `body.rs`.
- `src/accept.rs`: общий для SOCKS5-ingress и HTTP-листенеров хелпер ожидания
  свободного слота соединения, наблюдающий shutdown.
- `crates/outline-transport/`: WebSocket, HTTP/2, HTTP/3, VLESS,
  XHTTP, direct Shadowsocks transport logic, resume caches и HTTP-family dial
  planning в `dial_plan.rs`.
- `crates/outline-uplink/`: выбор uplink'ов, probes, standby pools, penalties,
  sticky routing, fallback wires и состояние manager'а. Active-wire / shuffle
  state живёт в `manager/active_wire.rs`, carrier descent — в
  `manager/mode_downgrade.rs`, per-wire failure attribution — в
  `manager/failures.rs`, watch-канал активного uplink'а — в `manager/state.rs`
  и `manager/candidates.rs`.
- `crates/outline-tun/`: TUN UDP/TCP relay engines, разбор пакетов, TCP state
  machine, fragmentation и ICMP handling. ICMP PTB / Frag-Needed синтез на
  oversize-drop пути живёт в `crates/outline-tun/src/icmp.rs` с pure-policy
  helpers под unit-тесты.
- `crates/outline-net/`: protocol-agnostic socket helpers (TCP connect с
  fwmark/keepalive, UDP bind с buffer sizing, inbound tuning). Не знает ни
  про Shadowsocks, ни про WebSocket — transport-специфика навешивается
  поверх вызывающим crate'ом.
- `crates/outline-metrics/`: регистрация Prometheus плюс snapshot/session data
  types. Поведение stub-реализации должно компилироваться при отключенных
  metrics.
- `crates/outline-routing/`: CIDR routing table и routing config primitives.
- `crates/socks5-proto/`: SOCKS5 handshake, target, UDP и reassembly helpers.
- `crates/shadowsocks-crypto/`: Shadowsocks AEAD crypto helpers (SS2022-типы
  фреймирования живут в `crates/outline-wire`).
- `crates/outline-wire/`: общий с сервером wire-кодек (`CipherKind`,
  `TargetAddr`, SS2022-заголовки, VLESS/mux). `socks5-proto`,
  `shadowsocks-crypto` и `outline-transport` реэкспортируют его типы —
  wire-форматы правятся там (это затрагивает и `outline-server`).
- `tests/`: интеграционные тесты. Real upstream tests включаются явно через env
  vars.
- `docs/`, `README.md`, `README.ru.md`: пользовательское поведение и config docs.
- `config.toml`: пример клиентской конфигурации.
- `vendor/h3`: patched vendored dependency. При изменении vendored patches
  обновляйте корневые `PATCHES.md` / `PATCHES.ru.md` (единый источник истины).
- `vendor/sockudo-ws`: vendored path dependency, явно перечисленный в workspace
  из-за in-tree path dependency. Относитесь к vendor-коду как к внешнему
  upstream-коду: не меняйте его без явной причины и следите, чтобы workspace
  checks не превращали vendor в основную область рефакторинга.

## Команды разработки

Полезные локальные проверки:

```bash
cargo fmt --all
cargo check
cargo test
```

Если изменение затрагивает feature gates или опциональный код
metrics/dashboard/TUN/H3, дополнительно проверьте сборку с отключёнными
дефолтными фичами:

```bash
cargo check --no-default-features
```

Для изменений в transport, metrics, control/dashboard или workspace layout
полезны более узкие проверки:

```bash
cargo check -p outline-client --all-targets
cargo check -p outline-transport --all-targets
cargo check -p outline-transport --features metrics --all-targets
```

Если `cargo check --workspace --all-targets` падает на явно устаревших
incremental artifacts, сначала перепроверьте в чистом target-dir, а уже потом
диагностируйте исходники:

```bash
cargo check --workspace --all-targets --target-dir /private/tmp/outline-client-check-target
```

Точечные интеграционные тесты:

```bash
cargo test --test group_routing -- --nocapture
cargo test --test standby_validation -- --nocapture
```

Ручные real-upstream тесты требуют credentials и намеренно включаются только
явно:

```bash
RUN_REAL_SERVER_H2=1 \
OUTLINE_TCP_WS_URL='wss://example.com/SECRET/tcp' \
OUTLINE_UDP_WS_URL='wss://example.com/SECRET/udp' \
SHADOWSOCKS_PASSWORD='Secret0' \
cargo test --test real_server_h2 -- --nocapture

RUN_REAL_SERVER_H3=1 \
OUTLINE_TCP_WS_URL='wss://example.com/SECRET/tcp' \
OUTLINE_UDP_WS_URL='wss://example.com/SECRET/udp' \
SHADOWSOCKS_PASSWORD='Secret0' \
cargo test --test real_server_h3 -- --nocapture
```

Алиасы для release/cross-build находятся в `.cargo/config.toml` и используют
`cargo-zigbuild`, например:

```bash
cargo client-release-musl-x86_64
cargo client-release-musl-aarch64
```

## Правила разработки

- Сначала следуйте существующим границам модулей и локальным паттернам; новые
  абстракции добавляйте только при реальной необходимости.
- Держите async paths неблокирующими. Аккуратно работайте с locks,
  backpressure, retry loops, standby pools и горячими TCP/UDP relay paths.
- Сохраняйте transport fallback semantics:
  - `ws_h3 -> ws_h1` (и `ws_h2 -> ws_h1`; H2 `SETTINGS` сервера выровнен со штатным Caddy без RFC 8441)
  - `xhttp_h3 -> xhttp_h2 -> xhttp_h1` (на H2/H3 по умолчанию `stream-one`)
  - `owf_h3 -> owf_h2 -> owf_h1` (`transport = "owf"`, TCP + multi-target UDP с RFC 9297 `H3 DATAGRAM` / `0x06 UDP`, встроенным сквозным TCP/UDP `Resume` `owf_h3 <-> owf_h2 <-> owf_h1` в `OPEN`/`OPEN_OK` и кластерным `shared_resume` / `home_affinity`)
  - per-uplink fallback wires через `[[outline.uplinks.fallbacks]]`
- Сохраняйте cross-transport resume behavior (`X-Outline-Resume-Capable`,
  `X-Outline-Session`, `X-Outline-Resume`), если изменение явно не нацелено на
  этот механизм.
- При добавлении новых failure modes держите error classification согласованной
  между `src/error_class.rs`, `outline-transport`, `outline-uplink` и TUN-кодом.
- При добавлении config fields обновляйте schema/types/loaders, compatibility
  или migration code при необходимости, tests, примеры в `config.toml`, а также
  английскую и русскую документацию, если option видим пользователю.
- Для пользовательских TOML-секций предпочитайте `#[serde(deny_unknown_fields)]`
  или явно документированный compatibility path. Молчаливое игнорирование
  неизвестных полей опасно для production config.
- Держите control request bodies ограниченными по размеру. Не
  используйте `collect().await.to_bytes()` на входящих HTTP body без лимита;
  читайте тело через общий helper `crate::http::body::read_limited_body`
  (`src/http/body.rs`, `MAX_REQUEST_BODY_BYTES` = 1 MiB, 413 на превышение).
  Новые эндпоинты заводите сразу через него.
- Браузерный UI вынесен из этого бинаря в отдельный сервис `bins/outline-ui` (k3s);
  здесь остаётся только control-плоскость `[control]` (`src/http/control`).
  Секция `[dashboard]` в конфигурации клиента упразднена.
- Ожидание пермита в accept-loop'ах идёт через
  `crate::accept::acquire_permit_or_shutdown` (`src/accept.rs`): голый
  `acquire_owned().await` под насыщением делает цикл глухим к SIGTERM, пока
  не завершится какое-нибудь долгоживущее соединение.
- Для записи persisted state и live config используйте durable atomic write:
  sibling temp file, restrictive permissions для файлов с secrets, `sync_all`
  перед `rename` и, где уместно, синхронизацию parent directory.
- Синхронизируйте control CRUD, `/control/apply`, TOML schema и документацию.
  Если код пишет `[[outline.uplinks]]`, комментарии и README не должны ссылаться
  на старые формы вроде `[[uplink_group.uplinks]]` или обещать обязательный
  restart, когда есть hot apply.
- Опциональный код закрывайте существующими feature flags:
  `h3`, `metrics`, `control`, `env-filter`, `multi-thread`, `jemalloc`,
  `tun`, `socks5` (и `mimalloc` как исторический откат).
- Не добавляйте в коммиты secrets, реальные proxy URLs, passwords, tokens,
  generated logs или build artifacts.

## Архитектурные зоны внимания

- `src/bootstrap/` должен оставаться composition root. Не переносите туда
  бизнес-логику выбора uplink'ов, transport dialing, routing или HTTP handlers.
- `src/config/load/uplinks/` намеренно разделен по ответственностям:
  `source_precedence`, `credentials`, `wire_shape` и `fallback_resolution`.
  При расширении держите новые правила рядом с соответствующим модулем, а
  `mod.rs` оставляйте тонким orchestration layer.
- `crates/outline-transport/src/lib.rs` является публичным facade; держите его
  тонким. HTTP-family dial planning живет в
  `crates/outline-transport/src/dial_plan.rs` через `TransportDialOptions`,
  `DialNetworkOptions`, `DialResumeOptions` и `connect_transport`. Новые
  transport branches, downgrade planning и resume/fallback plumbing добавляйте
  рядом с этим планировщиком, не возвращая длинные positional args в facade.
- Горячие TCP/UDP/TUN paths должны избегать лишних allocations, глобальных locks
  и O(n) scans. Если линейный обход остается, он должен быть ограничен холодным
  путем, лимитом или понятным backpressure.
- Carrier-очереди ограничены БАЙТАМИ, а не числом сообщений:
  `crates/outline-transport/src/carrier_queue.rs` (`CARRIER_QUEUE_BYTES`, плюс
  `CARRIER_QUEUE_SLOTS` как вторичный guard против флуда мелких фреймов). Через
  него идут WS data-канал (SS/VLESS/датаграммы) и обе XHTTP-очереди
  (inbound/outbound + request-body канал stream-one). Причина: SS/VLESS
  `send_chunks` коалесцирует запись до `FRAME_SOFT_CAP` (256 KiB) на сообщение,
  поэтому слотовый bound (256) означал ~64 MB на очередь на сессию ровно тогда,
  когда носитель congested. Продюсер берёт permit'ы по байтам; потребитель
  освобождает их ТОЛЬКО после того, как фрейм ушёл в носитель (в XHTTP permit
  едет вместе с POST-таском / боди-фреймом, поэтому бюджет покрывает и in-flight
  байты). Не возвращай слотовый bound, не дропай permit на dequeue и не заводи
  вторую копию `FRAME_SOFT_CAP` — она намеренно одна на оба writer'а.
- Буферы чтения в relay-циклах идут через `outline_net::RelayReadBuf`
  (`crates/outline-net/src/relay_buf.rs`), а не через `Vec::with_capacity(...)`
  на каждой итерации: одна аллокация переиспользуется, пока флоу активен, и
  освобождается, когда парковка переживает `RELAY_BUF_IDLE_GRACE` — простаивающая
  сессия по-прежнему не держит буфер. Две формы неслучайны: `fixed` для датаграмм
  (короткое окно → ядро молча УСЕКАЕТ датаграмму, поэтому окно всегда
  `MAX_RECV_UDP_DATAGRAM_SIZE` = 65_535, покрывая и IPv6-максимум 65_527) и
  `adaptive` для стримов (короткое окно стоит лишней итерации, не данных, поэтому
  старт 16 KiB с удвоением до `SHADOWSOCKS_MAX_PAYLOAD`). Не возвращай
  per-iteration 64 KiB-аллокацию и не сужай UDP-окно до IPv4-потолка 65_507:
  oversize-пакеты отбраковываются WARN'ом ПОСЛЕ чтения
  (`MAX_UDP_RELAY_PACKET_SIZE` / `MAX_CLIENT_UDP_PACKET_SIZE`), а не усечением
  внутри него.
- Метрики, tracing и dashboard helpers не должны менять поведение relay paths
  при выключенных feature flags. Stub-реализации обязаны компилироваться и
  сохранять публичные типы там, где они используются другими crates.
- TLS cert-expiry check: проверка срока сертификатов endpoint'ов аплинков
  закрыта feature `cert-check`. Низкоуровневый хелпер (accept-any TLS
  handshake + X.509 `notAfter` парсер на `x509-cert`) живёт в
  `crates/outline-transport/src/cert_check.rs`; периодический луп (раз в 6 ч,
  плюс старт и reload) — в `crates/outline-uplink/src/manager/cert_check.rs`,
  пишет `UplinkStatus.cert_not_after_unix_ms`. Значение течёт через
  `UplinkSnapshot` в control-топологию, gauge
  `outline_ws_uplink_cert_expiry_timestamp_seconds` и dashboard-чип.
  `cert-check` включается транзитивно из `metrics` и top-level `dashboard`, но
  НЕ из `control` — `x509-cert` не должен попадать в сборку только с `control`
  (проверка:
  `cargo tree -e features --no-default-features --features control | grep x509`
  должна быть пустой). Это отдельный путь от data-path пробы
  `[outline.probe.tls]`, которая валидирует внешний SNI через туннель.
- Active-wire shuffle живёт на двух осях: `shuffle_wires` переставляет цепочку
  `[primary, fallbacks…]` один раз при загрузке конфига (и обязан давать
  collision-free перестановки внутри одной группы — см.
  `shuffle_wire_chains_per_group`, применяется и в legacy `load_uplinks`, и в
  новом `load_groups`), а `shuffle_timer` периодически рероллит `active_wire`
  для обоих транспортов. При наличии `shuffle_timer` probe-driven early-failback
  в `record_transport_success` должен быть подавлен, иначе следующий успех
  primary-пробы немедленно отменит реролл. Любая модификация active-wire,
  mode_downgrade или probe outcome машинерии обязана сохранять эти
  инварианты и обновлять JSON snapshot / dashboard round state соответственно.
- Возраст замера RTT — часть замера. Слоты `PerTransportStatus::rtt_ewma` /
  `fallback_rtt_ewma` держат `crate::rtt::RttEwma` (значение + момент
  последнего изменения), и ранжирование в `base_latency_with` взвешивает
  каждое звено цепочки на `0.5^(age / rtt_ewma_halflife)`, отдавая остаток
  веса следующему звену (слот активного wire → EWMA primary → последний
  probe-сэмпл). Причина: слот fallback-wire никто не освежает регулярно —
  проба по нему шла только при провале primary, а реальный дайл туда
  попадает лишь после того, как балансировщик уже выбрал этот wire, поэтому
  замер, снятый на сломанном носителе, ранжировал аплинк вечно и сам себе не
  давал обновиться (2026-08-10, exit-e). Инварианты, которые нельзя ломать:
  затухание ведёт к другому ИЗМЕРЕННОМУ звену, а не к нулю (иначе устаревание
  делало бы аплинк лучше, чем он измерен), звено без следующего сохраняет
  полный вес (иначе аплинк выпадает из ранжирования целиком), каждое звено
  инфлируется потерями СВОЕГО wire до блендинга (пара latency↔loss из
  `base_latency_and_wire_loss` не должна разъезжаться), а `record` при
  `sample = None` не двигает и отметку времени. Парная половина —
  `active_wire_rtt_needs_refresh` в `manager/probe/scheduler.rs`: она гоняет
  `run_fallback_wire_probe` ещё и на здоровом primary, когда слоту активного
  wire исполнился один период полураспада. Наблюдаемость: сырое значение
  (`*_active_wire_rtt_ewma_ms`, гаснет только на полном истечении), возраст
  (`*_active_wire_rtt_age_ms`) и ранжируемое значение
  (`*_inflated_latency_ms`) — три разные величины, не схлопывай их в одну.
- Per-wire failure attribution: failures, зафиксированные на не-активном wire,
  трактуются как session-local churn и не должны накапливать penalty / cooldown
  на родительском uplink'е. TCP redial (mid-session retry, chunk-0 same-uplink
  recovery) обязан дайлить тот wire, который менеджер сейчас считает активным,
  а не безусловно primary. Расширяя retry / failover / pinned-relay код,
  пропускайте новые точки через `report_runtime_failure_for_wire` и
  `record_wire_outcome`, single-wire uplink'и сохраняют legacy bit-for-bit
  поведение. Carrier-спуск, вызванный failure'ом на конкретном wire, обязан
  идти через `extend_mode_downgrade_for_wire` (wire 0 → primary `descent`,
  wire ≥ 1 → `fallback_mode_downgrades[wire - 1]`), а НЕ через
  `extend_mode_downgrade` напрямую: слот primary читается каждым wire-0
  дайлом (`effective_tcp_mode`), поэтому кэп от сломанного fallback'а тянет
  primary вниз, а пустой per-wire слот держит `wire_is_at_carrier_floor`
  ниже пола и намертво стопорит shuffle_wires-ротацию с этого wire. Слот
  каждого wire питается СВОИМИ probe-стриками (`ModeDowngradeSlot::probe_*`):
  `PerTransportStatus::consecutive_*` принадлежат primary-пробе, и переиспользовать
  их — та же кросс-wire зараза, только через descent-гейт. Fallback-wire проба
  (`run_fallback_wire_probe`) обязана дайлить **effective** режим своего wire и
  гнать исход через `note_fallback_wire_carrier_outcome`: спуск строго по
  `*_carrier_ok` (site-reachability `*_ok` носитель НЕ роняет — это
  7196a62d), иначе каскад не дойдёт до пола и ротация не отпустится. У
  fallback-wire нет recovery-пробы по сконфигурированному носителю (она
  primary-only), поэтому кэп поднимается пошагово через
  `walk_up_mode_downgrade_for_wire`, а последний шаг на configured — за TTL
  `mode_downgrade_secs`.
- Payload-integrity ≠ отказ носителя: ошибка расшифровки/парсинга payload
  (`CryptoError::DecryptFailed`, `CryptoError::UdpPacketTooShort`,
  `Ss2022Error::DuplicateOrOutOfOrderUdpPacket`) говорит о БАЙТАХ, а не о
  носителе, который их доставил. Такие ошибки распознаёт
  `outline_transport::payload_integrity_cause` и уводит в
  `report_payload_integrity_failure`: только счётчик
  `outline_ws_uplink_payload_integrity_errors_total{cause}`, без cooldown,
  penalty, streak'а runtime-провалов и без carrier-спуска. `report_runtime_failure*`
  гейтит их первым делом, до любой мутации статуса, — это единственная точка,
  через которую отчитываются все ingress'ы (TUN UDP, TUN TCP, SOCKS5), поэтому
  новый вызывающий не может вернуть мисатрибуцию. Рвётся только пострадавший
  flow (TUN UDP: причина `payload_error`), SOCKS5 UDP-downlink дропает
  датаграмму и сохраняет транспорт. Классификатор строго типизированный:
  строковый матч по «decrypt/decryption failed» ловил бы и ошибки
  TLS/QUIC-хендшейка, а это КАК РАЗ отказ носителя, и failover бы молча умер.
  Третий случай того же класса, что 7196a62d (`carrier_ok` vs `transport_ok`)
  и 95844368 (per-wire атрибуция спуска).
- Strict-mode active-uplink switch: в `active_passive` манёвр manual control /
  probe-driven failover, который сдвигает активный uplink с in-flight сессии,
  обязан рвать TCP-сессию SOCKS5 с RST (`SO_LINGER {l_onoff=1, l_linger=0}`) и
  будить UDP downlink через `subscribe_active_uplinks` watch. Это зеркалит
  TUN strict-mode и должно сохраняться при любых правках `pinned_relay`,
  `udp::group::run_group_downlink` или `set_active_uplink_index_for_transport`.
- Carrier-downgrade opt-out: при `[[outline.uplinks]] carrier_downgrade = false`
  `extend_mode_downgrade` обязан немедленно возвращаться, а
  `wire_is_at_carrier_floor` — всегда репортить «на полу». Это намеренно
  сворачивает вертикальный carrier-каскад в прямую wire→wire ротацию (полезно в
  паре с `shuffle_wires` при DPI, который дропает весь upstream независимо от
  HTTP-версии); не вводите обходных путей, восстанавливающих descent при
  выключенном флаге.
- TUN PMTUD: oversize UDP drop на TUN-путях синтезирует ICMPv4 Fragmentation
  Needed / ICMPv6 Packet Too Big с per-flow throttle (1 PTB/с) и обязан
  подавлять PTB ниже family-specific QUIC Initial minimum (1200 для v4,
  1280 для v6), иначе compliant QUIC-стек отключит QUIC для destination'а.
  Operator-override — `tun.pmtud_emit_below_quic_initial = true` (default
  `false`); политику суппрессии держите в pure helper'ах под unit-тестами,
  а не в async путях. Протокольные клампы 576/1280 в самих ICMP-билдерах
  остаются неизменными.
- TUN ICMP echo health-gate: per-group флаг `tun_suppress_icmp_reply_when_down`
  (поле `LoadBalancingConfig`, default `false`) подавляет локальный echo reply
  в `tun_read_loop`, когда destination пакета резолвится в группу без единого
  здорового uplink'а — критерий тот же `has_any_healthy` по обоим транспортам,
  что и у route-fallback решения в `TunRouting::materialize_target`; держите их
  согласованными. Gate (`echo_reply_suppressed_for_down_group` в `engine.rs`)
  срабатывает только на `TunRoute::Group`: Direct/Drop-маршруты и пакеты без
  парсибельного destination (`icmp_echo_destination`, pure-хелпер в `icmp.rs`
  под unit-тестами) отвечаются как раньше. Подавленные запросы считаются как
  `outcome="icmp_reply_suppressed"` на `outline_ws_tun_packets_total`.
- Group-level bypass: per-group флаг `bypass_when_down` (поле
  `LoadBalancingConfig`, default `false`) диспатчит трафик упавшей группы в
  `direct` (с `direct_fwmark`) на обоих ingress. Критерий «группа лежит»
  наследует route-fallback каждого пути: per-transport `has_any_healthy` на
  SOCKS5 (`apply_fallback_strategy` в `dispatcher.rs`, плюс no-router ветки
  `resolve_dispatch` / `resolve_udp_packet_route`), оба транспорта на TUN
  (`materialize_target` / `group_bypasses_when_down` в `routing.rs`). Явный
  route-fallback выигрывает; подменённый fallback-таргет переоценивается на
  bypass ровно на один уровень (`bypass_substituted_group` ≡ TUN-рекурсия) —
  не вводите цепочки глубже. SOCKS5 UDP: `direct_udp_possible` обязан
  преаллоцировать direct-сокет, когда хоть одна группа opted-in, иначе
  bypass-датаграммы молча дропаются в `send_udp_direct`. Включённый bypass
  намеренно «гасит» ICMP-gate (маршрут становится `TunRoute::Direct`, пинги
  отвечаются — путь жив); это контрактное поведение под тестом
  `replies_when_down_group_bypasses_to_direct`. Наблюдаемость живёт на
  снапшоте: `UplinkManagerSnapshot.{bypass_when_down,bypass_active_tcp,
  bypass_active_udp}` считаются в `manager/snapshot.rs` тем же
  `has_any_healthy`, что и dispatch (не дублируйте критерий в потребителях);
  оттуда поле течёт в gauge `outline_ws_group_bypass_active{group,
  transport}` (публикуется ТОЛЬКО для opted-in групп — отсутствие серии =
  опция выключена), в `/control/topology` (групповые поля скрываются при
  `false` через `skip_serializing_if`) и в чип `groupBypassChip` в
  `dashboard.html`; в `outline-client-dashboard.json` (внешний репозиторий мониторинга парка) — панели
  Direct Bypass (id 230/231) в секции Routing Policy.
- TUN IPsec bypass: `tun.ipsec_bypass = true` short-circuits UDP/{500,4500} в
  `TunRoute::Direct` ещё до policy-routing, переиспользуя `direct_fwmark` /
  `direct_dscp` для выхода из TUN routing loop. Прямые UDP/4500-флоу при
  этом шлют RFC 3948 §2.3 NAT-keepalive (`0xff`, 1 байт раз в 20 с простоя,
  без сдвига `last_seen`) и имеют per-flow `idle_timeout = max(3600 с,
  tun.idle_timeout_secs)`. Не оптимизируйте этот fast-path так, чтобы он
  скрывал отсутствие `direct_fwmark`/`direct_dscp` на Linux — стартовое
  предупреждение об этой комбинации должно сохраняться.
- TUN direct egress без DNS: TUN ingress всегда несёт литеральный IP-таргет
  (`wire::ip_to_target` никогда не возвращает `Domain`), поэтому ветка
  `TunRoute::Direct` в `spawn_upstream_connect` обязана строить `SocketAddr`
  синхронно через `wire::target_socket_addr` и НЕ прогонять таргет через
  `resolve_host_with_preference`. Ресолв уже готового IP стрингификацией в
  `"<ip>:<port>"` упирался в дефолтный resolver-таймаут (glibc `RES_TIMEOUT`
  5 с) и добавлял ~5 с латентности на каждый direct-flow (видно на TUN, но не
  на SOCKS5 `relay_tcp_direct`, который таргет-IP не ресолвит). `Domain`-таргет
  на этом пути — невозможен; маппер отдаёт `None`, вызывающий рвёт flow RST'ом.
  Маппинг держите pure и под unit-тестами в `wire/tests`. Симметрично:
  SOCKS5 (`src/proxy/tcp/direct.rs`) и TUN direct обязаны оставаться
  согласованными — IP-таргеты не ресолвятся ни на одном из путей.
- Два параллельных ingress, общая routing-логика: SOCKS5 (`src/proxy/`) и TUN
  (`crates/outline-tun/`) — независимые точки входа, но сходятся на одном
  `dispatch.resolve(target)` и на трёх исходах (`direct` / tunneled-`group` /
  `drop`). Различие ingress по своей природе: SOCKS5 принимает уже
  терминированный TCP (target может быть `Domain`), TUN сам терминирует TCP в
  userspace и всегда несёт литеральный IP-таргет. Меняя поведение direct или
  tunneled пути, держите оба ingress согласованными по семантике (resolve,
  failover, strict-mode teardown, backpressure) — расхождение между ними
  проявляется как баг «видно на TUN, не видно на SOCKS5» (или наоборот). Для
  пер-ingress-специфики используйте существующие развилки (`TunRoute` против
  `Route`), не дублируя routing-решение.
- SS-UDP-over-WS liveness, H3-aware: на H3-carrier UDP datagram-канал едет по
  QUIC-стриму, у которого уже есть keep_alive (10 с) и `max_idle_timeout`.
  Поэтому `UdpWsTransport::from_websocket` на H3 (`TransportStream::is_h3()`,
  чистый хелпер `ws_datagram_liveness`) отключает и WS read-idle watchdog
  (`WS_READ_IDLE_TIMEOUT`, 300 с), и клиентский keepalive Ping
  (`udp_ws_keepalive_secs`), полагаясь на живость QUIC-слоя. Не возвращайте
  WS-Ping/watchdog на H3: сервер не может доставить reactive Pong на тихом
  H3-datagram-стриме, не рискуя connection-level `H3_INTERNAL_ERROR`, поэтому
  доказывать живость по входящим WS-фреймам = спурьёзно рвать здоровую сессию.
  На h1/h2 общего QUIC keep_alive нет — watchdog и Ping там сохраняются.
  Серверная половина фикса (`outline-server`) дренит застрявший reactive Pong
  таймерным `WsSocket::flush`, а не шлёт server-originated Ping. Тот же выбор
  несущей вынесен в `frame_io_ws::carrier_liveness` и применяется на всех
  WS-over-* путях: SS-UDP / VLESS-UDP / VLESS-TCP (через `carrier_liveness`),
  а SS-TCP-over-WS reader снимает 300-секундный watchdog на H3 по `diag.mode`
  (`tcp_transport/reader/transport.rs`). Не возвращай WS-watchdog/Ping на H3 ни
  на одном из них — H3/QUIC keepalive не виден как WS-фрейм, и сервер на H3 не
  пингует, так что watchdog мог бы только ложно сработать на тихой живой сессии.
- UDP cross-node resume/migration: под `shared_resume` UDP делит групповой
  resume-scope наравне с TCP — `resume_scope` в `manager/active_wire.rs` больше
  НЕ исключает `udp` (прежний per-uplink workaround снят). Групповой resume id
  несёт home-shard, поэтому UDP-wire, попавший на чужой edge, релеится на home;
  серверная ветка здорова (per-session NAT scope на home; VLESS-UDP едет по
  VlessTcp-носителю). SS-UDP гоняет все назначения через один `<group>#udp` id в
  `global_resume_cache`; VLESS-UDP держит durable per-target id в отдельном
  `global_vless_udp_resume_cache` (ключ `<group>#<target>`), прокинутом в mux
  через `VlessUdpSessionMux::with_resume_scope`, — так каждый target мигрирует
  сам по себе. OWF-UDP (`OwfUdpTransport`) также хранит `OwfUdpResumeEntry`
  (`session_id` + `default_target`) в `global_resume_cache` и возобновляет
  сессию в `OPEN(Resume)` / `OPEN_OK(RESUME_HIT)` с сохранением
  `home_affinity` и серверного `Parked::OwfUdp`. НЕ возвращай UDP к per-uplink scope и НЕ давай VLESS-UDP один
  общий id на все target'ы: первое убивает cross-node (Local вместо relay),
  второе ломает home (registry keyed строго по SessionId → wrong-target adoption
  / cross-shape reject на `Parked::VlessUdpSingle`). Клиент не кодирует shard
  (это делает сервер через cluster-PSK); он лишь переиспользует server-issued,
  shard-несущие id'ы дольше жизни одного mux.
- WS message-size cap (клиент): каждый клиентский WS-диал ограничивает одно
  входящее сообщение `crate::WS_MAX_MESSAGE_SIZE` (1 MiB) — h1/h2 через
  `crate::ws_client_config()` (`WebSocketConfig`), h3 через
  `max_message_size`/`max_frame_size` на sockudo `Config` в
  `h3::vendored::client_ws_stream`. Без капа tungstenite/sockudo дефолтят на
  64 MiB, и битый/враждебный upstream мог заставить WS-слой буферизовать один
  фрейм много больше любого легитимного (датаграммный downlink паркует до слота
  таких). tungstenite отбраковывает фрейм с завышенной заявленной длиной на
  разборе заголовка, до чтения тела. Зеркалит серверный `WS_MAX_MESSAGE_SIZE`
  (`apply_ws_limits` / `build_h3_ws_config`); 1 MiB с запасом над потолком
  SS/VLESS-фрейма (`FRAME_SOFT_CAP` 256 KiB, датаграмма ≤ 65 KiB). НЕ передавай
  `None`/дефолтный конфиг на новом WS-диале — заводи его через `ws_client_config`
  (tungstenite) или те же два сеттера (sockudo).

## Форматирование

Проект использует `rustfmt.toml`: ширина 100 колонок, Unix newlines, отступы по
четыре пробела, reordered imports/modules и Rust 2021 rustfmt settings, хотя
crate edition — Rust 2024. Перед завершением Rust-изменений запускайте
`cargo fmt --all`.
- `cargo fmt --all` может затронуть vendored path dependencies. Не включайте
  format-only изменения в `vendor/*` в обычные коммиты; после форматирования
  проверяйте `git status --short vendor` и откатывайте такие изменения, если
  vendor-код не был явной целью задачи.

## Ожидания по документации

Пользовательское поведение обычно должно отражаться и в `README.md`, и в
`README.ru.md`. Детали transport/config относятся в
`docs/UPLINK-CONFIGURATIONS.md` и `docs/UPLINK-CONFIGURATIONS.ru.md`, если они
влияют на uplink setup или runtime operations. Поведение TUN PMTUD / ICMP PTB
синтеза и связанные operator-override'ы документируются в `docs/TUN-PMTUD.md`
и `docs/TUN-PMTUD.ru.md`. Держите примеры синхронизированными с TOML schema
и tests.
- Обновляйте `AGENTS.md`, когда меняются рабочие соглашения, структура проекта,
  рекомендуемые команды, feature gates, архитектурные зоны ответственности или
  другие инструкции, которые должны сохраняться между задачами.
