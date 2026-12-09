# План реализации `OWF`: Фаза 1b (`owf_h1` `packet-up` + семафор `6` флоу) и Фаза 2 (UDP поверх `H3 DATAGRAM` и потокового кадра `0x06 UDP`)

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Достроить аварийную третью ступень лестницы носителей `OWF` на HTTP/1.1 (`owf_h1` в режиме `packet-up` с созданием сессии строго через `GET`, проверкой `accept_tag` до `POST /0` и клиентским пер-серверным семафором `OWF_H1_MAX_CONCURRENT_FLOWS = 6` — Фаза 1b) и реализовать полноценную поддержку multi-target UDP в `OWF` поверх RFC 9297 `H3 DATAGRAM` (`DatagramDemux` + `DatagramGate`) с бесшовным откатом крупных пакетов и `owf_h2` / `owf_h1` в потоковые кадры `0x06 UDP` (Фаза 2).

**Architecture:** В Фазе 1b на сервере вводится изолированный реестр `OwfH1Registry` (`GET <base_path>/{stream_id}` + `POST <base_path>/{stream_id}/{seq}` без VLESS/SS-наследия `x-outline-*` и без прокси-кодов `409`/`410`/`503`/`x-padding`: любой промах куки, версии HTTP, владельца `user_id` или капа уходит в `unmatched_route_response`), а на клиенте — двухсокетный `connect_owf_h1` с браузерным регистром заголовков (`hyper_vendored::set_h1_header_case`), отключённым `c→s` дроблением `EarlyShaper` между `POST` и пер-серверным семафором на `6` живых потоков (`12` сокетов < `max_connections_per_ip`), замыкающим лестницу `owf_h3 → owf_h2 → owf_h1`. В Фазе 2 в `outline-wire::owf` добавляется строгий контроль `is_udp` в `OwfStreamDecoder` и кодек `owf/datagram.rs` (`quarter_stream_id ‖ dgram_flags ‖ [pad_len] ‖ [TargetAddr] ‖ payload ‖ [pad]`), на сервере — `owf/relay_udp.rs` с endpoint-independent пер-сессионным `UdpSocket` (`bind_nat_udp_socket` + `UdpRecvBuf` zero-idle-buffer) и `0 мс` удержанием `OPEN_OK`, а на клиенте — `OwfUdpTransport` (`UdpSessionTransport::Owf`) с неблокирующим `try_read_packet()` под USO/GSO батчинг `outline-tun`, пробами `WarmUdpProbe::Owf` и полной лестницей `owf_h3 → owf_h2 → owf_h1`.

**Tech Stack:** Rust 2024, Tokio, `axum` / `hyper` (HTTP/1.1, HTTP/2), `quinn` + vendored `h3` (HTTP/3 + RFC 9297 `DATAGRAM`), `blake3`, `bytes`, `dashmap`, `proptest`.

**Спецификация:** [2026-12-08-owf-framing-design.md](file:///Users/mvmalykh/IdeaProjects/outline-proxy/docs/superpowers/specs/2026-12-08-owf-framing-design.md) (ревизия `v2.5`, разделы §3.1–§3.3, §4, §7, §9).

---

## Global Constraints

- **Спецификация-источник истины:** [2026-12-08-owf-framing-design.md](file:///Users/mvmalykh/IdeaProjects/outline-proxy/docs/superpowers/specs/2026-12-08-owf-framing-design.md) (`v2.5`). Точно соблюдать все байтовые раскладки, флаги `OPEN` (`IS_UDP = 0x01`, `DGRAM_CAPABLE = 0x10`) / `OPEN_OK` (`DGRAM_OK = 0x04`), формат H3-датаграммы (`HAS_ADDR = 0x01` только для `IPv4`/`IPv6`, `HAS_PAD = 0x02`, `bits 2..=7 == 0`), константы (`MAX_FRAME_LEN = 16_383`, `H2_DATA_PAYLOAD_MAX = 16_375`, `OWF_H1_MAX_CONCURRENT_FLOWS = 6`, очередь слота `2 с`, удержание `OPEN_OK` `0 мс` для `IS_UDP`) и неотключаемый паддинг `0..=256 Б`.
- **Монорепо-инварианты (`AGENTS.md`):** единый `rustls` на `aws-lc-rs` (никакого `ring`), обращения к патчам `h3` / `sockudo_ws` / `quinn-proto` / `rustls` / `hyper` строго через модули-гейты `*/vendored.rs`, `jemalloc` с 4-КиБ страницами, отсутствие секретов в логах, low-cardinality метрики.
- **Размещение тестов и язык кода:** все новые тесты — строго в подкаталогах `tests/` рядом с модулем (`<dir>/tests/<name>.rs`), без inline `#[cfg(test)] mod tests {}`; код и комментарии в коде — на английском языке.
- **Двуязычная документация:** пары `*.md` и `*.ru.md` обновлять синхронно в одном коммите, без калек («носитель», «гейт»).
- **Индекс Git и очистка диска:** перед каждым коммитом проверять `git status --short` и `git diff --cached --name-only`; коммитить строго через `git commit -m "..." -- <paths>`. После тестовых прогонов подчищать промежуточные debug-артефакты, не допуская разрастания `target/`. Деплой и `git push` без явной команды владельца запрещены.

---

## Карта создаваемых и изменяемых файлов

- **Фаза 1b — Сервер (`bins/outline-server`):**
  - Modify: `bins/outline-server/src/config/validation.rs` (запрет `path == "/"` и завершающего `'/'` для `EndpointKind::Owf`)
  - Create: `bins/outline-server/src/server/transport/owf/h1_packet_up.rs` (`OwfH1Registry`, `OwfH1Session`, `owf_h1_get_handler`, `owf_h1_post_handler`)
  - Modify: `bins/outline-server/src/server/{state.rs,services.rs,periodic.rs,bootstrap/axum.rs}` (подключение `OwfH1Registry`, `evict_idle()` и sub-router `<base>`, `<base>/{stream_id}`, `<base>/{stream_id}/{seq}`)
  - Modify: `bins/outline-server/src/server/transport/owf/{mod.rs,h2_axum.rs,h3.rs,relay_tcp.rs}` (замена `is_h2: bool` на `protocol: Protocol`, `s→c` `EarlyShaper` на `XhttpH2` и `XhttpH1`)
  - Test: `bins/outline-server/src/server/tests/owf.rs`
- **Фаза 1b — Клиент (`outline-transport`, `outline-uplink`, `outline-client`):**
  - Create: `crates/outline-transport/src/owf/h1.rs` (пер-серверный семафор `OWF_H1_MAX_CONCURRENT_FLOWS = 6` с таймаутом `2 с`, `OwfH1FlowLifetime`, `OwfH1FlowCapReached`, двухсокетный `connect_owf_h1` с `hyper_vendored::set_h1_header_case`)
  - Modify: `crates/outline-transport/src/owf/{mod.rs,tcp.rs}` и `crates/outline-transport/src/lib.rs` (встраивание `WriterSink::H1` / `ReaderSource::H1` и лестницы `XhttpH3 → XhttpH2 → XhttpH1`)
  - Modify: `crates/outline-uplink/src/manager/{carrier_descent.rs,failures.rs,probe/outcome.rs}` (пол `XhttpH1` для `Owf`, восстановление носителя с `XhttpH1`, игнорирование локального капа `OwfH1FlowCapReached` в штрафах здоровья аплинка)
  - Modify: `bins/outline-client/src/config/load/uplinks/{wire_shape.rs,fallback_resolution.rs}` (разрешение `owf_mode = "xhttp_h1"`)
  - Test: `crates/outline-transport/src/owf/tests/mod.rs`, `crates/outline-uplink/src/manager/tests/carrier_descent.rs`
- **Фаза 2 — Кодек (`crates/outline-wire`):**
  - Modify: `crates/outline-wire/src/owf/frames.rs` (контроль `is_udp` в `OwfStreamDecoder` + `new_for_response(is_udp)`, `udp_frame_body_len`, `OwfFrameEncoder::pack_h2_frames`)
  - Create: `crates/outline-wire/src/owf/datagram.rs` (RFC 9297 OWF QUIC DATAGRAM кодек `encode_owf_h3_datagram` / `decode_owf_h3_datagram_payload`)
  - Modify: `crates/outline-wire/src/owf/mod.rs`
  - Create: `crates/outline-wire/src/owf/tests/datagram.rs` и Modify: `crates/outline-wire/src/owf/tests/{mod.rs,frames.rs}`
- **Фаза 2 — Сервер (`bins/outline-server`):**
  - Modify: `bins/outline-server/src/server/h3/http.rs` и `bins/outline-server/src/server/transport/owf/h3.rs` (передача `H3ConnectionDatagrams` и `request_quarter_stream_id`)
  - Modify: `bins/outline-server/src/server/nat/table.rs` (геттер `idle_timeout(&self) -> Duration`)
  - Create: `bins/outline-server/src/server/transport/owf/relay_udp.rs` (multi-target UDP relay поверх `H3 DATAGRAM` + потока H3/H2/H1 с `0 мс` удержанием `OPEN_OK`, `reserve_user_slot` и `UdpRecvBuf`)
  - Modify: `bins/outline-server/src/server/transport/owf/{mod.rs,relay_tcp.rs}`
  - Test: `bins/outline-server/src/server/tests/owf.rs`
- **Фаза 2 — Клиент (`outline-transport`, `outline-uplink`, `outline-client`, документация):**
  - Create: `crates/outline-transport/src/owf/udp.rs` (`OwfUdpTransport`, `OwfUdpDialOptions`, `ConnectedOwfUdp`, `connect_owf_udp` с `DatagramGate`, `DatagramRegistration` и неблокирующим `try_read_packet`)
  - Modify: `crates/outline-transport/src/{owf/mod.rs,udp_transport.rs,lib.rs}` (`UdpSessionTransport::Owf`)
  - Modify: `crates/outline-uplink/src/{config.rs,manager/mode_downgrade.rs,manager/standby/mod.rs,manager/snapshot.rs,manager/probe/warm_udp.rs,probe/dns.rs,probe/mod.rs}`
  - Modify: `bins/outline-client/src/proxy/udp/transport.rs` (снятие заглушек Фазы 1a)
  - Modify: `bins/outline-client/tests/e2e_owf_tcp.rs` и Create: `bins/outline-client/tests/e2e_owf_udp.rs`
  - Modify: `AGENTS.md`, `README.md`, `README.ru.md`, `bins/outline-server/README.md`, `bins/outline-server/README.ru.md`, `bins/outline-client/README.md`, `bins/outline-client/README.ru.md`

---

### Задача 1 (Фаза 1b.1): Серверный `owf_h1` (`packet-up`) с `GET`-first владением сессией и мгновенным фолбэком без `409`/`410`/`503`

**Files:**
- Modify: `bins/outline-server/src/config/validation.rs`
- Create: `bins/outline-server/src/server/transport/owf/h1_packet_up.rs`
- Modify: `bins/outline-server/src/server/{state.rs,services.rs,periodic.rs,bootstrap/axum.rs}`
- Modify: `bins/outline-server/src/server/transport/owf/{mod.rs,h2_axum.rs,h3.rs,relay_tcp.rs}`
- Test: `bins/outline-server/src/server/tests/owf.rs`

- [ ] **Шаг 1: Написать падающие серверные тесты на `owf_h1` и зондирование H1-путей**

В `bins/outline-server/src/server/tests/owf.rs` добавить тесты:
1. `owf_config_rejects_root_or_trailing_slash_path`: валидатор конфига отвергает `[[endpoint]] kind = "owf"` с `path = "/"` или `path = "/api/"`.
2. `owf_h1_packet_up_roundtrip_and_half_close`: HTTP/1.1 клиент открывает `GET /api/v1/sync/<stream_id>` с валидной `Cookie` (привязанной к каноническому `base_path = "/api/v1/sync"`), получает `200 OK` без `x-padding` и первый chunk с валидным маркером `PAD(accept_tag)`, затем отправляет `POST /api/v1/sync/<stream_id>/0` (`OPEN + DATA + PAD`), `POST /1` (`FIN + PAD`), получает `200 OK` (`Content-Length: 0`) на каждый `POST` и полный ответ цели + `FIN` в теле `GET`.
3. `owf_h1_rejects_post_before_get_wrong_user_duplicate_get_and_bad_seq_via_fallback`:
   - `POST /api/v1/sync/<stream_id>/0` **без** предварительного `GET` (даже с валидной `Cookie`),
   - `POST /api/v1/sync/<stream_id>/0` с валидной `Cookie` **другого** `user_id` (не владельца открытого `GET`),
   - повторный `GET /api/v1/sync/<stream_id>` к уже открытому `stream_id`,
   - нечисловой `POST /api/v1/sync/<stream_id>/abc` или невалидный `stream_id`,
   - `GET /api/v1/sync/<stream_id>` по HTTP/2 или по HTTP/3
   — **ни один** из этих запросов не возвращает `400`/`409`/`410`/`503`/`505` и не ставит `x-padding`, а отдаёт побайтово тот же ответ, что и `[http_fallback]` / `unmatched_route_response`.

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-server owf`
Expected: FAIL.

- [ ] **Шаг 3: Реализовать `OwfH1Registry`, H1-хендлеры и sub-router**

1. В `bins/outline-server/src/config/validation.rs`: для `ep.kind == EndpointKind::Owf` запретить `ep.path == "/"` и `ep.path.ends_with('/')`.
2. В `bins/outline-server/src/server/transport/owf/h1_packet_up.rs`:
   - реализовать `OwfH1Registry` (с теми же `XhttpRegistryLimits`: `max_sessions`, `max_sessions_per_ip` с RAII `PerIpGuard`, `relay_semaphore`, `evict_idle()` в `periodic.rs` по `session_idle_eviction()`), ключ `(Arc<str> /* base_path */, Arc<str> /* stream_id */)`;
   - реализовать `OwfH1Session`: хранит `owner_user_id: Arc<str>`, `uplink: Mutex<OwfH1UplinkState>` (`expected_seq: u64`, `ready: VecDeque<Bytes>` с капом `256 КиБ`, `reorder: BTreeMap<u64, Bytes>` с капом `MAX_GAP = 16` и `256 КиБ`, ожидание освобождения места `UPLINK_ROOM_PATIENCE = 10 с`), `closed: AtomicBool`, `last_progress_nanos`;
   - `owf_h1_get_handler`: проверяет `Method::GET && Version::HTTP_11`, `outline_wire::xhttp::is_valid_session_id(&stream_id)` и `verify_request_cookie(headers, &route, authority, &state.base_path)`. Атомарно создаёт слот в `OwfH1Registry` и берёт `relay_permit` (при коллизии или исчерпании лимитов инкрементирует `record_xhttp_session_rejected(Protocol::XhttpH1, reason)` и возвращает `unmatched_route_response`). Синхронно формирует `accept_marker`, собирает streaming body `once(marker).chain(rx)` с drop-guard'ом (закрывающим `OwfH1Session` и удаляющим её из реестра при обрыве `GET`), ставит заголовки Caddy (`server: Caddy`, `content-type: application/octet-stream`) и спавнит `run_owf_session`;
   - `owf_h1_post_handler`: принимает `Path((stream_id, seq_str)): Path<(String, String)>`, **до чтения тела** проверяет `Method::POST && Version::HTTP_11`, `is_valid_session_id(&stream_id)`, `seq = seq_str.parse::<u64>().ok()`, `verify_request_cookie(..., &state.base_path)` и наличие живой сессии с `session.owner_user_id == user.id` (при любом несовпадении передаёт нетронутый `request` в `unmatched_route_response`). Вычитывает тело до `MAX_POST_BYTES = 256 КиБ` под `POST_BODY_READ_TIMEOUT = 30 с`, передаёт в `session.ingest_uplink(...)` и возвращает пустой `200 OK` (`server: Caddy`, `content-length: 0`).
3. В `bootstrap/axum.rs` подключить маршруты `<base>`, `<base>/{stream_id}` и `<base>/{stream_id}/{seq}` через `OwfAxumState`; в `owf/relay_tcp.rs` заменить `is_h2: bool` на `protocol: Protocol` (`EarlyShaper` `s→c` включать для `Protocol::XhttpH2 | Protocol::XhttpH1`, добавив `OwfUplinkSource::H1(Arc<OwfH1Session>)`).

- [ ] **Шаг 4: Прогнать тесты `outline-server` и закоммитить**

Run:
```bash
cargo test -p outline-server owf && cargo test -p outline-server fallback && cargo clippy -p outline-server --all-targets --no-deps -- -D warnings
git status --short
git commit -m "feat(server): implement OWF HTTP/1.1 packet-up endpoint with GET-first session ownership" -- \
  bins/outline-server/
```

---

### Задача 2 (Фаза 1b.2): Клиентский `owf_h1`, семафор `OWF_H1_MAX_CONCURRENT_FLOWS = 6` и замыкание лестницы `owf_h3 → owf_h2 → owf_h1`

**Files:**
- Create: `crates/outline-transport/src/owf/h1.rs`
- Modify: `crates/outline-transport/src/owf/{mod.rs,tcp.rs}`
- Modify: `crates/outline-transport/src/lib.rs`
- Modify: `crates/outline-uplink/src/manager/{carrier_descent.rs,failures.rs,probe/outcome.rs}`
- Modify: `bins/outline-client/src/config/load/uplinks/{wire_shape.rs,fallback_resolution.rs}`
- Test: `crates/outline-transport/src/owf/tests/mod.rs`, `crates/outline-uplink/src/manager/tests/carrier_descent.rs`

- [ ] **Шаг 1: Написать падающие unit-тесты на `connect_owf_h1`, семафор `6` флоу и лестницу до `XhttpH1`**

1. В `crates/outline-transport/src/owf/tests/mod.rs`:
   - `owf_h1_tcp_streams_with_browser_header_case_and_single_initial_post`: проверка двухсокетного `connect_owf_tcp(mode: XhttpH1)` к тестовому HTTP/1.1 серверу — `GET <base>/<id>` несёт `Cookie` на браузерной позиции и браузерный регистр заголовков (`Host`, `User-Agent`, `Cookie`), `POST <base>/<id>/0` отправляется **строго после** проверки `accept_tag`, несёт весь первый крупный чанк (`2000 Б`, без `c→s` дробления `EarlyShaper` на несколько `POST`), не содержит `Content-Type` и `x-*`, а `Content-Length` стоит на браузерной позиции.
   - `owf_h1_wrong_accept_tag_rejects_before_sending_post_0`: если сервер на `GET` вернул `200 OK` с HTML от фолбэка, клиент возвращает `OwfConfigRejected`, и ни одного `POST` на сервер не приходит.
   - `owf_h1_semaphore_caps_concurrent_flows_at_6_per_server_and_holds_until_reader_drops`: открытие 6 потоков к одному `(host, port)` успешно (не более 12 TCP-соединений); 7-й параллельный поток ждёт не дольше `2 с` и завершается ошибкой с маркером `OwfH1FlowCapReached`; при half-close (`drop(writer)`) слот удерживается, пока жив `reader`, и освобождается сразу после `drop(reader)`.
2. В `crates/outline-uplink/src/manager/tests/carrier_descent.rs`:
   - обновить тест лестницы `Owf`: `XhttpH3 → XhttpH2 → XhttpH1 → None`, плюс проверить, что `is_owf_h1_flow_cap_reached` не штрафует здоровье аплинка в `UplinkManager`.

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-transport owf && cargo test -p outline-uplink`
Expected: FAIL.

- [ ] **Шаг 3: Реализовать `owf/h1.rs` и обновить лестницу до `XhttpH1`**

1. В `crates/outline-transport/src/owf/h1.rs`:
   - завести `pub const OWF_H1_MAX_CONCURRENT_FLOWS: usize = 6;` и `pub const OWF_H1_FLOW_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);`, типизированный маркер `pub struct OwfH1FlowCapReached` + `is_owf_h1_flow_cap_reached(&anyhow::Error) -> bool`;
   - реестр пер-серверных семафоров по ключу `(Arc<str> /* lower host */, u16 /* port */, Option<u32> /* fwmark */)` (для `DialSource::Traffic`; при `DialSource::Probe` также уважать семафор, чтобы проба не пробивала серверный `max_connections_per_ip`);
   - `OwfH1FlowLifetime` (держит `OwnedSemaphorePermit`, `AbortOnDrop` задач `down_conn` и `up_conn` и общий `tokio::sync::Mutex<OwfH1UplinkSender>` для сериализованных `POST /<seq>` и отправки `OwfFrame::Reset` из читателя), клонируется и в `WriterSink::H1`, и в `ReaderSource::H1`;
   - на `owf_h1` клиентский `c→s` `EarlyShaper` отключён (`shaper: None`), браузерный регистр заголовков выставляется через `crate::hyper_vendored::set_h1_header_case`.
2. В `crates/outline-transport/src/owf/tcp.rs`: убрать зажим `XhttpH1 -> XhttpH2`, добавить `connect_owf_h2_or_fallback` (не спускаться на H1 при `OwfConfigRejected` и `L4ConnectError`, не перезаписывать `record_success(XhttpH2)` при fallback-визите с H3).
3. В `crates/outline-uplink/src/manager/{carrier_descent.rs,failures.rs,probe/outcome.rs}` и `bins/outline-client/src/config/load/uplinks/{wire_shape.rs,fallback_resolution.rs}`: включить `TransportMode::XhttpH1` для `UplinkTransport::Owf` и игнорировать `is_owf_h1_flow_cap_reached` в `report_runtime_failure_for_wire`.

- [ ] **Шаг 4: Прогнать тесты и закоммитить**

Run:
```bash
cargo test -p outline-transport -p outline-uplink -p outline-client
git status --short
git commit -m "feat(transport,uplink,client): add OWF H1 packet-up client with 6-flow semaphore and full H3->H2->H1 ladder" -- \
  crates/outline-transport/ crates/outline-uplink/ bins/outline-client/
```

---

### Задача 3 (Фаза 2.1): Кодек `outline-wire::owf` — изоляция `DATA`/`UDP` в `OwfStreamDecoder` и RFC 9297 `H3 DATAGRAM` (`owf/datagram.rs`)

**Files:**
- Modify: `crates/outline-wire/src/owf/frames.rs`
- Create: `crates/outline-wire/src/owf/datagram.rs`
- Modify: `crates/outline-wire/src/owf/mod.rs`
- Modify: `crates/outline-wire/src/owf/tests/{mod.rs,frames.rs}`
- Create: `crates/outline-wire/src/owf/tests/datagram.rs`

- [ ] **Шаг 1: Написать падающие unit-тесты и `proptest` в `crates/outline-wire/src/owf/tests/`**

1. В `tests/frames.rs`:
   - `decoder_rejects_data_on_udp_stream_and_udp_on_tcp_stream`: после `OPEN(is_udp = true)` кадр `OwfFrame::Data` вызывает `Err(OwfDecodeError::ProtocolViolation(_))`; после `OPEN(is_udp = false)` кадр `OwfFrame::Udp` вызывает `Err(OwfDecodeError::ProtocolViolation(_))`; аналогично для `OwfStreamDecoder::new_for_response(true)` / `new_for_response(false)` после `OPEN_OK`.
   - `udp_frame_body_len_and_pack_h2_frames_respect_limits`: проверка `udp_frame_body_len` на границе `MAX_FRAME_LEN = 16_383` (без паники на `20_000 Б`) и разбиения `OwfFrameEncoder::pack_h2_frames` на чанки `<= H2_DATA_PAYLOAD_MAX = 16_375`, обратно собираемые `OwfStreamDecoder`.
2. В `tests/datagram.rs`:
   - `owf_h3_datagram_overhead_is_2_to_3_bytes_without_addr_or_pad`: пакет `1250 Б` без `target` и с `pad_range = (0, 0)` кодируется ровно в **`1252 Б`** при `quarter_stream_id = 0` и **`1253 Б`** при `quarter_stream_id = 64`.
   - `owf_h3_datagram_roundtrip_with_ipv4_ipv6_and_clamped_pad`: round-trip через `decode_datagram` + `decode_owf_h3_datagram_payload` с `IPv4`, `IPv6` и паддингом, урезанным под `max_datagram_size`.
   - `owf_h3_datagram_rejects_domain_target_reserved_flags_and_truncated_input`: `Some(TargetAddr::Domain(..))` при кодировании возвращает `Err(OwfDatagramEncodeError::DomainTargetNotAllowed)`; при декодировании доменный тип `0x03`, ненулевые `bits 2..=7` в `dgram_flags` или усечённый `pad_len`/`TargetAddr` возвращают `Err(OwfDecodeError::ProtocolViolation(_))` (и fuzz `proptest` на произвольных байтах не паникует).

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-wire owf`
Expected: FAIL.

- [ ] **Шаг 3: Реализовать доработки `frames.rs` и новый `datagram.rs`**

1. В `crates/outline-wire/src/owf/frames.rs`:
   - хранить `stream_is_udp: Option<bool>` в `OwfStreamDecoder` (`new()` ставит `None` и заполняет из `OwfOpenMode` при декодировании `FRAME_OPEN`; `pub const fn new_for_response(is_udp: bool) -> Self` задаёт `Some(is_udp)` для клиентской стороны `s→c`), запрещая `FRAME_DATA` при `Some(true)` и `FRAME_UDP` при `Some(false)`;
   - добавить `pub fn udp_frame_body_len(target: Option<&TargetAddr>, payload_len: usize) -> Option<usize>` (возвращает `Some(len)` только если `len <= MAX_FRAME_LEN`) и `OwfFrameEncoder::pack_h2_frames(frames: &[OwfFrame], pad_len: usize) -> Vec<BytesMut>`.
2. В `crates/outline-wire/src/owf/datagram.rs`: реализовать `encode_owf_h3_datagram` и `decode_owf_h3_datagram_payload` строго по раскладке §4 спецификации `v2.5`.

- [ ] **Шаг 4: Прогнать тесты `outline-wire` (включая `proptest`) и закоммитить**

Run:
```bash
cargo test -p outline-wire && cargo clippy -p outline-wire --all-targets --no-deps -- -D warnings
git status --short
git commit -m "feat(wire): enforce OWF TCP/UDP frame isolation and add RFC 9297 H3 datagram codec" -- \
  crates/outline-wire/
```

---

### Задача 4 (Фаза 2.2): Серверный multi-target UDP relay в `outline-server` (`H3 DATAGRAM` + поток H3/H2/H1)

**Files:**
- Modify: `bins/outline-server/src/server/h3/http.rs`
- Modify: `bins/outline-server/src/server/nat/table.rs`
- Create: `bins/outline-server/src/server/transport/owf/relay_udp.rs`
- Modify: `bins/outline-server/src/server/transport/owf/{mod.rs,h1_packet_up.rs,h2_axum.rs,h3.rs,relay_tcp.rs}`
- Test: `bins/outline-server/src/server/tests/owf.rs`

- [ ] **Шаг 1: Написать падающие серверные тесты на OWF UDP**

В `bins/outline-server/src/server/tests/owf.rs` добавить тесты:
1. `owf_h3_udp_negotiates_datagrams_with_zero_hold_and_preserves_single_nat_port_across_targets`: клиент открывает OWF-стрим на H3 с `OPEN { is_udp: true, dgram_capable: true, target: echo1 }`:
   - `OPEN_OK { status: Ok, dgram_ok: true }` приходит немедленно (`< 100 мс`, без 1500-мс hold даже при молчащей цели);
   - пакеты к `echo1` (`HAS_ADDR = 0`) и `echo2` (`HAS_ADDR = 1`) через QUIC DATAGRAM доходят до обеих целей с **одного и того же** внешнего UDP source-порта сервера, ответы возвращаются в QUIC DATAGRAM;
   - битая H3-датаграмма с зарезервированным флагом `0x80` отбрасывается со счётчиком `Malformed`, не обрывая сессию.
2. `owf_h3_udp_falls_back_to_stream_for_oversized_response_and_works_on_h2_and_h1`:
   - ответ цели размером `3000 Б` (`> max_datagram_size()`) на `owf_h3` автоматически доставляется клиенту потоковым кадром `OwfFrame::Udp`;
   - UDP round-trip через потоковые кадры `0x06 UDP` работает на `owf_h2` и `owf_h1` (`dgram_ok == false`);
   - запрещённый `OutboundFilter` адрес цели в `OPEN { is_udp: true }` возвращает `OPEN_OK(TargetDeniedOrUnreachable)` без утечки пакетов.

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-server owf`
Expected: FAIL.

- [ ] **Шаг 3: Реализовать `owf/relay_udp.rs` и проброс `H3ConnectionDatagrams`**

1. В `bins/outline-server/src/server/h3/http.rs` передать `datagrams` в `owf_h3_handle`, а в `owf/h3.rs` получить `quarter_stream_id = request_quarter_stream_id(&stream)` до `stream.split()` и передать `Option<OwfH3DatagramCtx>` в `run_owf_session`. В `nat/table.rs` добавить `pub(in crate::server) fn idle_timeout(&self) -> Duration`.
2. В `owf/relay_tcp.rs` в `read_initial_open` разрешить начальные `OwfFrame::Udp` при `OPEN(is_udp = true)` (декодер из Задачи 3 сам проверит соответствие `DATA` vs `UDP`!) и диспетчеризовать `OwfOpenMode::Fresh { is_udp: true, .. }` в `relay_udp::run_owf_udp_session`.
3. В `bins/outline-server/src/server/transport/owf/relay_udp.rs`:
   - резолвить `default_addr` через `resolve_udp_target` под `OWF_CONNECT_BUDGET = 10 с`;
   - резервировать слот `udp_ctx.nat_table.reserve_user_slot(&user.id)` с RAII-guard'ом на `Drop`, открывать несвязанный `UdpSocket` через `bind_nat_udp_socket` + `apply_fwmark_if_needed(&socket, user.fwmark)` (и лениво открывать второй сокет другого IP-семейства при dual-stack multi-target пакетах);
   - если `dgram_capable` и `h3_datagrams` активен (`connection.max_datagram_size().is_some()`), вызывать `demux.register(quarter_stream_id)` **строго до** отправки `OPEN_OK(dgram_ok = true)`;
   - немедленно (`0 мс` hold) отправлять `OPEN_OK + PAD`, пересылать начальные UDP-кадры и запускать `tokio::select!` между потоком, `DatagramRegistration::recv()`, `socket.readable()` (через пул `UdpRecvBuf::take()`) и `nat_table.idle_timeout()`, обновляя per-user UDP метрики `AppProtocol::Owf`. На ответах опускать адрес (`HAS_ADDR = 0` / `addr_flag = 0x00`), когда `src == default_addr`, и прикладывать `socket_addr_to_target(src)` при `src != default_addr`; при `TooLarge` для `max_datagram_size()` автоматически отправлять пакет потоковым `OwfFrame::Udp`.

- [ ] **Шаг 4: Прогнать тесты сервера и закоммитить**

Run:
```bash
cargo test -p outline-server owf && cargo clippy -p outline-server --all-targets --no-deps -- -D warnings
git status --short
git commit -m "feat(server): implement OWF multi-target UDP relay over H3 DATAGRAM and H3/H2/H1 streams" -- \
  bins/outline-server/
```

---

### Задача 5 (Фаза 2.3): Клиентский `OwfUdpTransport` (`UdpSessionTransport::Owf`) с `DatagramGate` и неблокирующим `try_read_packet`

**Files:**
- Create: `crates/outline-transport/src/owf/udp.rs`
- Modify: `crates/outline-transport/src/owf/{mod.rs,tcp.rs}`
- Modify: `crates/outline-transport/src/udp_transport.rs`
- Modify: `crates/outline-transport/src/lib.rs`
- Test: `crates/outline-transport/src/owf/tests/mod.rs`

- [ ] **Шаг 1: Написать падающие unit-тесты на `OwfUdpTransport` в `crates/outline-transport/src/owf/tests/mod.rs`**

1. `owf_udp_h3_gates_early_packets_to_stream_then_switches_to_datagrams_and_falls_back_on_mtu`:
   - 1-й пакет (`send_packet`) до получения `OPEN_OK` уходит одним буфером `OPEN(is_udp = true, dgram_capable = true) + UDP + PAD` в H3-поток;
   - после чтения `OPEN_OK(dgram_ok = true)` через `read_packet()` открывается `DatagramGate`, следующие мелкие пакеты (и к `default_target`, и ко второму IPv4-адресу) идут через QUIC DATAGRAM, пакет к `TargetAddr::Domain` (отличному от `default_target`) и крупный пакет `3000 Б` автоматически уходят потоковым кадром `0x06 UDP`, а пакет `> MAX_FRAME_LEN` возвращает типизированный `OversizedUdpDatagram`.
2. `owf_udp_try_read_packet_drains_ready_datagrams_and_stream_frames_non_blockingly`: проверка синхронного `try_read_packet()` для пачки пришедших датаграмм и потоковых кадров (контракт USO/GSO `outline-tun`), а также возврата `WsClosed` при получении `OwfFrame::Fin`.
3. `owf_udp_ladder_falls_back_h3_to_h2_to_h1`: проверка `connect_owf_udp` на `XhttpH2` и `XhttpH1` (с удержанием слота семафора `OWF_H1_MAX_CONCURRENT_FLOWS = 6` внутри `OwfUdpTransport` до его закрытия/дропа).

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-transport owf`
Expected: FAIL.

- [ ] **Шаг 3: Реализовать `OwfUdpTransport` и подключить `UdpSessionTransport::Owf`**

1. В `crates/outline-transport/src/owf/udp.rs`:
   - реализовать `connect_owf_udp(options: OwfUdpDialOptions<'_>) -> Result<ConnectedOwfUdp>` под `fingerprint_profile::with_dial_profile` по полной лестнице `owf_h3 → owf_h2 → owf_h1` (переиспользуя общие хелперы рукопожатия/проверки `accept_tag` из `owf/tcp.rs` и `owf/h1.rs`), регистрируя `quarter_stream_id` в `DatagramDemux` на H3 до отправки `OPEN`;
   - реализовать `OwfUdpTransport` (`&self`-методы `send_packet`, `read_packet`, `try_read_packet`, `close`, `with_uplink_binding`):
     - `OwfStreamDecoder::new_for_response(true)`;
     - `OPEN_OK_TIMEOUT = 14 с` запускается с момента отправки `OPEN` первым `send_packet` (через `OnceLock<Instant>` + `Notify`), чтобы открытый заранее транспорт не тайм-аутился до первого пакета;
     - ранние H3-датаграммы до `OPEN_OK` отбрасываются с `record_udp_h3_datagram_dropped("early")`, битые — с `"malformed"`, без разрыва транспорта;
     - при `OwfFrame::Fin` возвращается `Err(anyhow::Error::from(crate::WsClosed))`.
2. В `crates/outline-transport/src/udp_transport.rs`: добавить вариант `UdpSessionTransport::Owf(crate::owf::OwfUdpTransport)` и делегировать `send_packet`, `read_packet`, `try_read_packet`, `close`.

- [ ] **Шаг 4: Прогнать тесты `outline-transport` и закоммитить**

Run:
```bash
cargo test -p outline-transport && cargo clippy -p outline-transport --all-targets --no-deps -- -D warnings
git status --short
git commit -m "feat(transport): add OwfUdpTransport over H3 DATAGRAM and H3/H2/H1 streams" -- \
  crates/outline-transport/
```

---

### Задача 6 (Фаза 2.4): Интеграция OWF UDP в `outline-uplink` / `outline-client` / `outline-tun` и E2E-тесты на реальных бинарях

**Files:**
- Modify: `crates/outline-uplink/src/{config.rs,manager/mode_downgrade.rs,manager/standby/mod.rs,manager/snapshot.rs,manager/probe/warm_udp.rs,probe/dns.rs,probe/mod.rs}`
- Modify: `bins/outline-client/src/proxy/udp/transport.rs`
- Modify: `bins/outline-client/tests/e2e_owf_tcp.rs`
- Create: `bins/outline-client/tests/e2e_owf_udp.rs`

- [ ] **Шаг 1: Написать E2E-тесты реальных бинарей (`e2e_owf_tcp.rs` для H1 и новый `e2e_owf_udp.rs`) и unit-тесты `outline-uplink`**

1. В `bins/outline-client/tests/e2e_owf_tcp.rs` добавить:
   - `owf_full_ladder_h3_to_h2_to_h1_and_h1_6_flow_cap`: проверка работы `owf_mode = "xhttp_h1"` (и фолбэка до H1) и того, что при 7 одновременных удерживаемых SOCKS5-потоках на `owf_h1` первые 6 работают параллельно, 7-й быстро отвергается через ~`2 с`, а после закрытия одного из 6 потоков новый поток сразу проходит (при этом здоровье аплинка остаётся `healthy`).
2. Создать `bins/outline-client/tests/e2e_owf_udp.rs` (`#![cfg(feature = "test-tls")]`, под `RUN_E2E_FAILOVER=1`):
   - `owf_h3_udp_multi_target_datagrams_preserve_nat_port_and_fallback_oversized_to_stream`: через одну SOCKS5 `UDP ASSOCIATE` сессию клиента на `owf_mode = "xhttp_h3"` отправить датаграммы к **двум разным** локальным UDP-серверам (возвращающим в ответе адрес `peer_addr`, с которого пришёл пакет от `outline-server`) — убедиться, что оба сервера увидели **один и тот же** внешний UDP-порт `outline-server`, а следом отправить и получить крупную UDP-датаграмму `4096 Б` (`> max_datagram_size()`), прозрачно прошедшую потоковым кадром `0x06 UDP`.
   - `owf_udp_works_across_h3_h2_and_h1_and_passes_dns_probe`: проверка UDP эхо-обмена при блокировке UDP-порта H3 (автоматический спуск на `owf_h2`), прямого режима `owf_mode = "xhttp_h1"` и успешного прохождения штатной клиентской `[outline.probe.dns]` пробы на `transport = "owf"`.

- [ ] **Шаг 2: Убедиться, что новые тесты падают до подключения `outline-uplink` / `outline-client`**

Run: `cargo test -p outline-uplink && RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test e2e_owf_udp -- --test-threads=1`
Expected: FAIL.

- [ ] **Шаг 3: Подключить OWF UDP в `outline-uplink` и `outline-client`**

1. В `crates/outline-uplink/src/config.rs`: вернуть `self.owf_url.as_ref()` в `UplinkConfig::udp_dial_url` и `FallbackTransport::udp_dial_url` для `UplinkTransport::Owf`.
2. В `crates/outline-uplink/src/manager/mode_downgrade.rs`: разрешить `supports_carrier_downgrade` для `UplinkTransport::Owf` и на `Tcp`, и на `Udp`.
3. В `crates/outline-uplink/src/manager/standby/mod.rs` (`acquire_udp_on_wire`): добавить ветку `UplinkTransport::Owf`, вызывающую `connect_owf_udp` с `effective_udp_mode_for_wire`, регистрацией `loss_probe`, `report_connection_latency_for_wire`, `note_silent_transport_fallback_for_wire` и `with_uplink_binding`.
4. В `crates/outline-uplink/src/manager/probe/warm_udp.rs`, `probe/dns.rs` и `probe/mod.rs`:
   - добавить `WarmUdpProbe::Owf { transport: OwfUdpTransport, mode: TransportMode }`;
   - реализовать DNS-пробу для `UplinkTransport::Owf` в `probe/dns.rs`, **не сохраняя** транспорт в `warm_slot` при `effective_udp_mode == TransportMode::XhttpH1` (чтобы фоновая тёплая проба никогда не занимала 1 из 6 слотов семафора `OWF_H1_MAX_CONCURRENT_FLOWS`!);
   - в `run_udp_probe` (`probe/mod.rs`) поддержать `UplinkTransport::Owf` (как с `dns`-пробой, так и с `ws`-only `run_owf_carrier_probe`).
5. В `crates/outline-uplink/src/manager/snapshot.rs`: отображать `udp_mode`, `udp_mode_effective` и `udp_xhttp_submode` для `UplinkTransport::Owf` (обновить соответствующий unit-тест в `manager/tests/snapshot.rs`).
6. В `bins/outline-client/src/proxy/udp/transport.rs`: удалить заглушки Фазы 1a (`"OWF UDP transport is not implemented yet"`).

- [ ] **Шаг 4: Прогнать unit-тесты и E2E-тесты реальных бинарей и закоммитить**

Run:
```bash
cargo test -p outline-uplink -p outline-tun -p outline-client
RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test e2e_owf_tcp --test e2e_owf_udp -- --test-threads=1
git status --short
git commit -m "feat(uplink,client): wire OWF UDP end-to-end across H3/H2/H1 with DNS probes and e2e suite" -- \
  crates/outline-uplink/ bins/outline-client/
```

---

### Задача 7: Двуязычная документация EN/RU, полный CI-гейт, проверка Linux + `tcpdump`/`tshark` в Docker и очистка артефактов

**Files:**
- Modify: `AGENTS.md`
- Modify: `README.md` и `README.ru.md`
- Modify: `bins/outline-server/README.md` и `bins/outline-server/README.ru.md`
- Modify: `bins/outline-client/README.md` и `bins/outline-client/README.ru.md`

- [ ] **Шаг 1: Синхронно обновить EN и RU документацию**

Отразить в обеих языковых версиях:
- полную лестницу носителей `OWF`: `owf_h3 → owf_h2 → owf_h1` (`stream-one` на H3/H2 и `packet-up` на H1 с пер-серверным капом `6` конкурентных потоков);
- поддержку TCP и multi-target UDP в `OWF` (RFC 9297 `H3 DATAGRAM` с автоматическим откатом крупных пакетов и H2/H1 в потоковые кадры `0x06 UDP`);
- оставить явную пометку, что кросс-транспортный `resume` (`SessionId` / `OrphanTable`) и формат ссылки `owf://` относятся к следующим Фазам 3 и 4. Проверить отсутствие калек («носитель», «гейт»).

- [ ] **Шаг 2: Прогнать полный обязательный CI-гейт из `AGENTS.md` и Linux-сборку**

Run:
```bash
cargo fmt --check -p outline-server -p outline-client -p outline-ui \
  -p outline-metrics -p outline-net -p outline-routing -p outline-transport \
  -p outline-tun -p outline-uplink -p outline-wire \
  -p shadowsocks-crypto -p socks5-proto
cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings
cargo test --workspace --exclude sockudo-ws --exclude outline-windows
RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test 'e2e_*' -- --test-threads=1
cargo check -p outline-server --no-default-features
cargo check -p outline-server --features test-hooks
cargo check -p outline-client --no-default-features
cargo check -p outline-ui --no-default-features
(cd android/rust && cargo fmt --check && cargo clippy --no-deps -- -D warnings)
.github/scripts/check-served-key-path.sh
.github/scripts/check-install-scripts.sh
AR="zig ar" RANLIB="zig ranlib" cargo zigbuild -p outline-server --target aarch64-unknown-linux-musl
AR="zig ar" RANLIB="zig ranlib" cargo zigbuild -p outline-client --features test-tls --target aarch64-unknown-linux-musl
```
Expected: все команды завершаются с кодом `0` и без предупреждений.

- [ ] **Шаг 3: Выполнить контрольный пакетный захват (`tcpdump -i lo` в Docker `rust:bookworm` + хостовый `tshark`)**

На собранных Linux-бинарях снять короткий `.pcap` для:
1. `owf_h1`: убедиться через `tshark`, что `GET <base>/<stream_id>` и `POST <base>/<stream_id>/0` не содержат ни одного заголовка `x-*` / `Content-Type`, используют браузерный регистр заголовков, а `POST /0` отправляется строго после получения первого chunk-а тела `GET` с `accept_tag`.
2. `owf_h3` UDP: убедиться, что после `OPEN_OK` UDP-обмен идёт в QUIC `DATAGRAM`-фреймах без раздувания сверх MTU.

- [ ] **Шаг 4: Закоммитить документацию и очистить промежуточные debug-артефакты**

```bash
git status --short
git commit -m "docs: document OWF Phase 1b H1 packet-up fallback and Phase 2 multi-target UDP" -- \
  AGENTS.md README.md README.ru.md \
  bins/outline-server/README.md bins/outline-server/README.ru.md \
  bins/outline-client/README.md bins/outline-client/README.ru.md
rm -rf target/debug target/aarch64-unknown-linux-musl android/rust/target/debug
git status --short
```
