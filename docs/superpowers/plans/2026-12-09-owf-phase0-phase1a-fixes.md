# План стабилизации `OWF`: исправления по итогам ревью Фазы 0 и Фазы 1a

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Закрыть все баги, краевые случаи и расхождения со спецификацией `v2.5`, выявленные при построчном код-ревью коммитов `c2df513d..498482f7` (Фаза 0 + Фаза 1a): исключить дублирование уже отправленного `DATA` и срезку `OPEN_OK_TIMEOUT` в SOCKS5 `chunk0_failover`, устранить утечку серверных апстрим-сокетов при обрыве стрима без `FIN`, перестать маскировать обрыв HTTP-носителя под чистый `EOF` на клиенте, отправлять `RESET(Abort)` + `RST_STREAM` при таймауте `OPEN_OK`, добавить пул соединений `h2_pool` для `owf_h2`, довести лестницу `WsH3 → WsH1` и интеграцию `UplinkTransport::Owf` в `outline-uplink` и синхронизировать валидацию `owf_secret` в Control API.

**Architecture:** Исправления сгруппированы снизу вверх по слоям workspace: (1) чистый синхронный кодек `outline-wire::owf` (фаза `AfterFin`, случайное тело `PAD`, константа `FRAME_PAD` и 120-секундное квантование `ts_sec` в кэше куки); (2) серверный `outline-server` (жёсткое закрытие апстрима при обрыве без `FIN`, idle-таймаут, `RESET(PROTOCOL_ERROR)`, маппинг сокетного таймаута в `ConnectTimeout`, заголовок `Date` на H3, метрики и защита инварианта `owf_secret` в Control API); (3) клиентский транспорт `outline-transport::owf` (ошибка на `END_STREAM` до `FIN`, отправка `RESET(Abort)` + настоящий `RST_STREAM` на H2/H3 и пул мультиплексируемых соединений `h2_pool`); (4) менеджер аплинков `outline-uplink` (`WsH3 ↔ WsH1` в `carrier_descent`, подключение `Owf` к `mode_downgrade` с полом `XhttpH2`, `CarrierLossProbe`, пробам и `snapshot`); (5) клиентский SOCKS5 `chunk0_failover` и расширенный набор E2E-тестов `e2e_owf_tcp.rs` на реальных бинарях.

**Tech Stack:** Rust 2024, Tokio, `axum` / `hyper` (HTTP/2), `quinn` + vendored `h3` (HTTP/3), `blake3`, `lru`, `bytes`, `rand`. Все монорепо-инварианты из `AGENTS.md` (единый `rustls` на `aws-lc-rs`, обращения к патчам строго через `*/vendored.rs`, `jemalloc` с 4-КиБ страницами, тесты в подкаталогах `tests/`, синхронная EN/RU документация без калек) обязательны.

**Спецификация:** [2026-12-08-owf-framing-design.md](file:///Users/mvmalykh/IdeaProjects/outline-proxy/docs/superpowers/specs/2026-12-08-owf-framing-design.md) (ревизия `v2.5`).
**Базовый план Фазы 0 + 1a:** [2026-12-09-owf-phase0-and-phase1a.md](file:///Users/mvmalykh/IdeaProjects/outline-proxy/docs/superpowers/plans/2026-12-09-owf-phase0-and-phase1a.md).

---

## Карта затрагиваемых файлов

### 1. Крейт `outline-wire` и кэш `Cookie`
- **Modify:** `crates/outline-wire/src/owf/frames.rs` — добавить `DecoderPhase::AfterFin` (запрет `DATA` / `UDP` и повторного `FIN` после `FIN` с `OwfDecodeError::ProtocolViolation`), заполнять тело `OwfFrame::Pad(len)` случайными байтами вместо нулей (`rand::RngCore::fill_bytes`), сделать константу `pub(crate) const FRAME_PAD: u8 = 0x01` доступной модулю `cookie.rs`.
- **Modify:** `crates/outline-wire/src/owf/cookie.rs` — использовать `FRAME_PAD` вместо `OWF_VERSION` для первого байта стартового маркера принятия `PAD`.
- **Modify:** `crates/outline-wire/src/owf/tests/frames.rs` — unit-тесты на отклонение `DATA`/`UDP`/`FIN` после `FIN` (при пропуске `PAD` и `RESET`) и ненулевое случайное заполнение крупных `PAD`-кадров.
- **Modify:** `crates/outline-transport/src/owf/cookie_cache.rs` и `crates/outline-transport/src/owf/tests/mod.rs` — квантовать `ts_sec` в куке строго к началу 120-секундного бакета (`((now_unix_sec / 120) * 120) as u32` по §3.2 спеки).

### 2. Сервер `bins/outline-server`
- **Modify:** `bins/outline-server/src/server/transport/owf/relay_tcp.rs` —
  1. При получении `Some(Err(())) | None` из `uplink.next_chunk()` без предшествующего `OwfFrame::Fin` (как в цикле удержания до `OPEN_OK`, так и в основном цикле relay) немедленно завершать сессию (`return;`), закрывая апстрим без `tcp_write.shutdown()` и без зависания на `tcp_read`.
  2. После декодирования `OwfFrame::Fin` дочитывать оставшиеся байты уже принятого `uplink_buf` через `decoder.decode` (в фазе `AfterFin`), чтобы приклеенный в том же чанке `DATA` после `FIN` вызывал `send_reset_and_finish(sink, OwfResetCode::ProtocolError)`.
  3. В `read_initial_open` различать тихий EOF пустого стрима (закрытие без ответа), `UnsupportedVersion` (`OPEN_OK(UnsupportedVersion)`) и ошибки протокола / истечение `OPEN_READ_TIMEOUT = 10 с` (`send_reset_and_finish(sink, OwfResetCode::ProtocolError)`).
  4. В `map_connect_error` маппить `io::ErrorKind::TimedOut` и пер-сокетный 5-секундный таймаут `connect_tcp_target` (`"timed out"`) в `OwfOpenStatus::ConnectTimeout`.
  5. Добавить idle-таймаут сессии (`ws_keepalive_interval() * WS_PONG_DEADLINE_MULTIPLIER`), сбрасываемый при любом трафике `c→s` или `s→c`, и подключить `TcpUpstreamGuard` + per-user TCP-счётчики из `services.tcp_server.metrics`.
  6. В `OwfDownlinkSink` на H3 помечать send-side как `Poisoned` при ошибке `send_data`, чтобы `finish()` не вызывал `send_half.finish()` поверх сбойного стрима.
- **Modify:** `bins/outline-server/src/server/transport/owf/{auth.rs,h3.rs}` и `bins/outline-server/src/server/mod.rs` — проставлять заголовок `date` в `200 OK` на `owf_h3` (`httpdate::fmt_http_date`) и логировать `owf_paths` / число OWF-пользователей в стартовой `INFO`-строке сервера.
- **Modify:** `bins/outline-server/src/server/control/{manager.rs,handlers.rs,persist.rs}` —
  1. Запретить через Control API удаление или отключение последнего `enabled` пользователя с `owf_secret`, если среди сконфигурированных эндпоинтов есть `EndpointKind::Owf` (согласованно со стартовым `Config::validate`).
  2. Добавить `owf_secret: FieldPatch<String>` в `UpdateRequest` / `UserPatch`, поля `has_owf_secret: bool` и `owf_secret_fp: Option<String>` в `UserView`, а в `patch_endpoints` сохранять непустой `cookie_name` (если он отличается от дефолта или явно задан).
- **Modify:** `bins/outline-server/src/server/transport/owf/tests/mod.rs` и тесты `control` — регрессионные тесты на обрыв стрима до и после `OPEN_OK`, `RESET(PROTOCOL_ERROR)` до `OPEN`, маппинг `ConnectTimeout`, заголовок `date` на H3 и защиту последнего `owf_secret` в `UserManager`.

### 3. Клиентский транспорт `crates/outline-transport`
- **Create:** `crates/outline-transport/src/owf/h2_pool.rs` — пул мультиплексируемых HTTP/2-соединений для `owf_h2` на базе `crate::shared_cache` (`MIN = 2`, `CAP = 32`, `MAX = 8`, `REAP_KEEP_WARM = 1`, `REAP_AFTER_SWEEPS = 24`), хранящий клонируемый `http2::SendRequest<OwfH2Body>` и `CarrierLossProbe`, с бюджетом проверки `accept_tag` на переиспользуемом носителе и прозрачным `redial` при обрыве TCP/TLS-соединения (аналогично `xhttp::h3_pool`).
- **Modify:** `crates/outline-transport/src/owf/{mod.rs,tcp.rs}` и `crates/outline-transport/src/owf/tests/mod.rs` —
  1. В `OwfTcpReader::read_chunk`: `None` из `recv_raw_chunk()` до получения `OwfFrame::Fin` возвращает `Err(anyhow!("OWF response stream ended before FIN"))` при `closed_cleanly() == false`; чистый `Ok(None)` разрешён только по кадру `OwfFrame::Fin` (с дочитыванием хвоста `read_buf` в фазе `AfterFin`).
  2. При `OPEN_OK_TIMEOUT` и протокольных сбоях до `OPEN_OK`: отправлять best-effort `OwfFrame::Reset(OwfResetCode::Abort)` в uplink, после чего рвать стрим настоящим HTTP stream reset (`Some(Err(...))` из `StreamBody` на H2 → `RST_STREAM`, `finish_send_side_without_grease` + `stop_sending` на H3), а не чистым `END_STREAM`.
  3. Перевести `connect_owf_h2` на `owf::h2_pool` и возвращать из `connect_owf_tcp` структуру `ConnectedOwfTcp { writer, reader, downgraded_from: Option<TransportMode>, loss_probe: Option<CarrierLossProbe> }`.

### 4. Менеджер аплинков `crates/outline-uplink`
- **Modify:** `crates/outline-uplink/src/manager/carrier_descent.rs` и `tests/carrier_descent.rs` — исправить лестницу WebSocket Фазы 0 на прямой переход `WsH3 ↔ WsH1` (`one_step_down(WsH3) => Some(WsH1)`, `one_step_up(WsH1) => Some(WsH3)`), сохранив `XhttpH3 ↔ XhttpH2 ↔ XhttpH1`; добавить учёт пола носителя для `UplinkTransport::Owf` в Фазе 1a (`XhttpH2`, пока `owf_h1` не введён в Фазе 1b).
- **Modify:** `crates/outline-uplink/src/manager/{mode_downgrade.rs,standby/mod.rs,snapshot.rs}` и `crates/outline-uplink/src/probe/{mod.rs,transport.rs}` —
  1. Подключить `UplinkTransport::Owf` к `mode_downgrade` и `register_carrier_loss_probe`.
  2. В `probe/transport.rs` сохранять `UpstreamTransportGuard` живым на время выполнения пробы (не дропать `lifetime` в `connect_probe_tcp_inner`).
  3. В `probe/mod.rs` при отсутствии `http`/`tcp`/`tls` app-проб и включённой только `[outline.probe.ws]` выполнять для `UplinkTransport::Owf` проверку рукопожатия OWF (`accept_tag` / `OPEN_OK` к probe target или явный probe dial), а не возвращать безусловный `tcp_ok = true` с `latency = None`.
  4. В `snapshot.rs` вычислять `xhttp_submode` с учётом `TransportMode` (`"stream-one"` по умолчанию на `XhttpH2`/`XhttpH3`) и выставлять `WireSnapshot::udp_mode = None` для `UplinkTransport::Owf`.

### 5. Клиентский SOCKS5 / TUN и E2E-тесты
- **Modify:** `bins/outline-client/src/proxy/tcp/connect/{chunk0_failover.rs,first_chunk.rs}`, `bins/outline-client/src/proxy/tcp/failover.rs` (и проверить `crates/outline-tun`) —
  1. Немедленно прекращать `chunk0_failover` без ретраев и без записи `deferred_failures`, если ошибка содержит `TargetConnectRejected` или `OwfConfigRejected`.
  2. Для потоков без подтверждённого `SessionId` на `UplinkTransport::Owf` запретить повторную отправку (`redial_current_uplink_and_replay` / `replay_after_failover`), если клиент уже отправил байты в аплинк (`!replay.is_empty()`); для server-first соединений с пустым `replay` failover остаётся разрешённым.
  3. При `can_failover == true` расширять `initial_attempt_timeout` минимум до `OPEN_OK_TIMEOUT + 1 с` (`15 с`) на `UplinkTransport::Owf`, чтобы 10-секундный `tcp_chunk0_failover_timeout` не обрезал штатное 14-секундное окно `OPEN_OK_TIMEOUT`.
- **Modify:** `bins/outline-client/tests/e2e_owf_tcp.rs` — перевести проверку неверного `owf_secret` на `"xhttp_h3"` (доказав отсутствие каскадного спуска на `owf_h2`), добавить E2E-тест с 2 аплинками на отсутствие дублирования отправленных байт и отсутствие перебора аплинков при `CONNECT_REFUSED`, а также проверку мультиплексирования потоков на `owf_h2`.
- **Modify:** `README.md` и `README.ru.md` — убрать устаревшее упоминание ответа `505` на H1 `stream-one`.

---

### Задача 1: Доводка кодека `outline-wire::owf` (`AfterFin`, случайный `PAD`, `FRAME_PAD` и 120-секундные бакеты `Cookie`)

**Files:**
- Modify: `crates/outline-wire/src/owf/frames.rs`
- Modify: `crates/outline-wire/src/owf/cookie.rs`
- Modify: `crates/outline-wire/src/owf/tests/frames.rs`
- Modify: `crates/outline-transport/src/owf/cookie_cache.rs`
- Modify: `crates/outline-transport/src/owf/tests/mod.rs`

- [ ] **Шаг 1: Написать падающие unit-тесты на фазу `AfterFin`, ненулевой шум `PAD` и квантование `ts_sec`**

В `crates/outline-wire/src/owf/tests/frames.rs` добавить тесты:
1. `decoder_rejects_data_udp_and_second_fin_after_fin`: после декодирования `OwfFrame::Fin` кадр `OwfFrame::Pad(8)` и `OwfFrame::Reset(OwfResetCode::Abort)` допускаются, но `OwfFrame::Data`, `OwfFrame::Udp` или повторный `OwfFrame::Fin` возвращают `Err(OwfDecodeError::ProtocolViolation(_))`.
2. `pad_frame_payload_is_random_not_all_zeros`: кодирование `OwfFrame::Pad(64)` даёт буфер длины `66` Б, в котором 64-байтовое тело не состоит целиком из нулей (`payload.iter().any(|&b| b != 0)`).

В `crates/outline-transport/src/owf/tests/mod.rs` добавить тест:
3. `cookie_cache_quantizes_timestamp_to_120s_bucket_floor`: при запросе куки в момент `now_unix_sec = 1_700_000_095` декодированное поле `ts_sec` внутри base64url-токена равно `((1_700_000_095 / 120) * 120) as u32`, а не `1_700_000_095`.

- [ ] **Шаг 2: Убедиться, что новые тесты падают**

Run:
```bash
cargo test -p outline-wire owf && cargo test -p outline-transport owf
```
Expected: FAIL на трёх новых тестах.

- [ ] **Шаг 3: Реализовать изменения в `frames.rs`, `cookie.rs` и `cookie_cache.rs`**

1. В `crates/outline-wire/src/owf/frames.rs`:
   - расширить `DecoderPhase` вариантом `AfterFin`; при декодировании `FRAME_FIN` переводить фазу в `DecoderPhase::AfterFin`, а в `DecoderPhase::AfterFin` принимать только `FRAME_PAD` и `FRAME_RESET` (любой иной кадр → `Err(OwfDecodeError::ProtocolViolation("frame not allowed after FIN"))`);
   - в `encode_frame_into` для `OwfFrame::Pad(len)` при `*len > 0` резервировать байты и заполнять их через `rand::RngCore::fill_bytes(&mut rand::rng(), slice)` вместо `out.put_bytes(0, *len)`;
   - сделать `pub(super) const FRAME_PAD: u8 = 0x01;`.
2. В `crates/outline-wire/src/owf/cookie.rs`: использовать `super::frames::FRAME_PAD` вместо `OWF_VERSION` при записи и проверке первого байта стартового маркера `PAD`.
3. В `crates/outline-transport/src/owf/cookie_cache.rs`: вычислять `let bucket_ts_sec = (now_unix_sec / COOKIE_ROTATION_SECS) * COOKIE_ROTATION_SECS;` и передавать `u32::try_from(bucket_ts_sec)` в `encode_cookie_value`.

- [ ] **Шаг 4: Прогнать тесты и закоммитить**

Run:
```bash
cargo test -p outline-wire owf && cargo test -p outline-transport owf
git status --short
git commit -m "fix(wire,transport): enforce OWF AfterFin state, random PAD bytes, and 120s cookie timestamp floor" -- \
  crates/outline-wire/src/owf/ crates/outline-transport/src/owf/
```

---

### Задача 2: Серверный `outline-server` — закрытие апстрима при обрыве без `FIN`, `RESET(PROTOCOL_ERROR)`, таймауты, метрики, `Date` на H3 и валидация `owf_secret` в Control API

**Files:**
- Modify: `bins/outline-server/src/server/transport/owf/relay_tcp.rs`
- Modify: `bins/outline-server/src/server/transport/owf/auth.rs`
- Modify: `bins/outline-server/src/server/transport/owf/h3.rs`
- Modify: `bins/outline-server/src/server/mod.rs`
- Modify: `bins/outline-server/src/server/control/{manager.rs,handlers.rs,persist.rs}`
- Modify: `bins/outline-server/src/server/transport/owf/tests/mod.rs`

- [ ] **Шаг 1: Написать падающие серверные тесты**

В `bins/outline-server/src/server/transport/owf/tests/mod.rs` добавить тесты:
1. `server_closes_upstream_immediately_when_client_aborts_before_open_ok`: клиент отправляет `OPEN + DATA` к молчащей цели (чтобы сервер вошёл в 1500-мс окно `FIRST_RESPONSE_HOLD_WITH_DATA`) и сразу рвёт стрим без `OwfFrame::Fin`. Проверить, что сервер закрывает TCP-сокет к цели (`read == 0` на стороне цели) быстрее чем за `300 мс`, не дожидаясь истечения 1500-мс окна и не оставаясь висеть на `tcp_read`.
2. `server_closes_upstream_when_client_ends_stream_without_fin_after_open_ok`: после `OPEN_OK` клиент закрывает тело запроса без `OwfFrame::Fin` → сервер закрывает соединение с целью (не путая обрыв носителя с half-close).
3. `server_sends_protocol_error_reset_on_invalid_pre_open_frame_and_data_after_fin`: отправка `DATA` до `OPEN` либо `FIN` + `DATA` в одном чанке возвращает клиенту `OwfFrame::Reset(OwfResetCode::ProtocolError)`.
4. `map_connect_error_maps_socket_timeout_to_connect_timeout`: ошибка с `io::ErrorKind::TimedOut` и строковая ошибка `connect_tcp_target` `"tcp connect to 198.51.100.1:443 timed out after 5s"` маппятся в `OwfOpenStatus::ConnectTimeout`.

В тестах `control` (`bins/outline-server/src/server/control/`):
5. `cannot_remove_or_disable_last_owf_user_when_owf_endpoint_configured`: попытка удалить или отключить единственного `enabled` пользователя с `owf_secret` при наличии `EndpointKind::Owf` отклоняется ошибкой валидации (как при старте), а `PATCH` пользователя умеет обновлять/очищать `owf_secret`.

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run:
```bash
cargo test -p outline-server owf && cargo test -p outline-server control
```
Expected: FAIL.

- [ ] **Шаг 3: Внести серверные исправления**

1. В `bins/outline-server/src/server/transport/owf/relay_tcp.rs`:
   - заменить в обоих `tokio::select!` ветку `Some(Err(())) | None` от `uplink.next_chunk()` (при `!client_fin`) на немедленный выход `return;` (дроп `tcp_read`/`tcp_write` сразу закроет апстрим-сокет);
   - после декодирования `OwfFrame::Fin` не прерывать разбор `uplink_buf` до `Ok(None)`: выполнить `let _ = tcp_write.shutdown().await; client_fin = true;` и продолжить крутить `decoder.decode(&mut uplink_buf)` (в фазе `AfterFin`), чтобы любой запрещённый кадр следом сразу отправил `RESET(ProtocolError)` и закрыл сессию;
   - в `read_initial_open` возвращать типизированный `enum InitialOpenError { SilentEof, UnsupportedVersion, ProtocolError }`: пустой стрим до первого байта → `SilentEof` (`sink.finish()`), `UnsupportedVersion` → `OPEN_OK(UnsupportedVersion)`, а превышение `MAX_PRE_OPEN_PAD_BYTES`, кадр не `PAD`/`OPEN`, битый TLV или таймаут `OPEN_READ_TIMEOUT` → `ProtocolError` (`send_reset_and_finish(sink, OwfResetCode::ProtocolError)`);
   - в `map_connect_error` проверять `io::ErrorKind::TimedOut` в `err.chain()` и подстроку `"timed out"` → `OwfOpenStatus::ConnectTimeout`;
   - добавить idle-таймер `ws_keepalive_interval() * WS_PONG_DEADLINE_MULTIPLIER` в основной цикл `run_owf_session` (обновлять дедлайн на каждом принятом чанке от цели или клиента) и учёт `TcpUpstreamGuard` + байтовых счётчиков пользователя в `services.tcp_server.metrics`;
   - в `OwfDownlinkSink::H3` хранить флаг `poisoned: bool` (выставлять при ошибке `send_data`), при `poisoned == true` в `finish()` вызывать `finish_send_side_without_grease(&mut send_half)` через `crate::server::h3::vendored` вместо `send_half.finish().await`.
2. В `bins/outline-server/src/server/transport/owf/h3.rs` (или общем конструкторе ответа в `auth.rs`): добавлять заголовок `http::header::DATE` со значением `httpdate::fmt_http_date(std::time::SystemTime::now())` в `200 OK` на H3; в `bins/outline-server/src/server/mod.rs` добавить `owf_paths` и счётчик OWF-пользователей в стартовый `INFO`-лог.
3. В `bins/outline-server/src/server/control/{manager.rs,handlers.rs,persist.rs}`:
   - вынести/повторить инвариант из `Config::validate`: если `self.endpoints.iter().any(|e| e.kind == EndpointKind::Owf)`, среди `users` обязан оставаться хотя бы один `enabled` пользователь с `owf_secret.is_some()`;
   - добавить `owf_secret: FieldPatch<String>` в `UpdateRequest` и `UserPatch` (с валидацией 32 байт base64url), добавить `has_owf_secret` и `owf_secret_fp` (`b"outline-user-owf-fp\0"`) в `UserView`, и сохранять `cookie_name` в `persist::patch_endpoints`.

- [ ] **Шаг 4: Прогнать тесты сервера и закоммитить**

Run:
```bash
cargo test -p outline-server owf && cargo test -p outline-server control && cargo clippy -p outline-server --all-targets --no-deps -- -D warnings
git status --short
git commit -m "fix(server): harden OWF stream abort teardown, timeouts, H3 Date header, and control validation" -- \
  bins/outline-server/
```

---

### Задача 3: Клиентский `outline-transport::owf` — ошибка при `END_STREAM` без `FIN`, `RESET(Abort)` + `RST_STREAM` и пул `h2_pool`

**Files:**
- Create: `crates/outline-transport/src/owf/h2_pool.rs`
- Modify: `crates/outline-transport/src/owf/mod.rs`
- Modify: `crates/outline-transport/src/owf/tcp.rs`
- Modify: `crates/outline-transport/src/owf/tests/mod.rs`

- [ ] **Шаг 1: Написать падающие unit-тесты в `crates/outline-transport/src/owf/tests/mod.rs`**

1. `reader_treats_end_of_http_stream_without_fin_as_error`: сервер присылает `accept_tag`, `OPEN_OK(Ok)` и `DATA("part-1")`, после чего закрывает HTTP response body (`END_STREAM`) **без** кадра `OwfFrame::Fin`. Первый `read_chunk()` отдаёт `"part-1"`, второй `read_chunk()` обязан вернуть `Err(...)`, а `reader.closed_cleanly()` обязан оставаться `false`.
2. `open_ok_timeout_emits_reset_abort_and_resets_h2_stream`: сервер присылает `200 OK` + `accept_tag`, но не присылает `OPEN_OK`. По истечении укороченного для теста бюджета ожидания `OPEN_OK` серверная сторона фиксирует получение `OwfFrame::Reset(OwfResetCode::Abort)` и ошибку чтения тела запроса (`RST_STREAM`), а не чистый `END_STREAM`.
3. `owf_h2_multiplexes_concurrent_streams_over_pooled_connection`: 4 параллельных вызова `connect_owf_tcp` на `TransportMode::XhttpH2` к локальному H2-серверу со счётчиком `accept()` открывают не более `MIN` (`<= 2`) TCP-соединений вместо 4.

- [ ] **Шаг 2: Убедиться, что новые тесты падают**

Run:
```bash
cargo test -p outline-transport owf
```
Expected: FAIL.

- [ ] **Шаг 3: Реализовать исправления стрима и `owf::h2_pool`**

1. В `crates/outline-transport/src/owf/tcp.rs`:
   - при `recv_raw_chunk() == Ok(None)` в цикле после `OPEN_OK` возвращать `bail!("OWF response stream ended before FIN")` (не выставляя `closed_cleanly = true`); при декодировании `OwfFrame::Fin` докручивать `self.decoder.decode(&mut self.read_buf)` до `Ok(None)`, выставлять `self.eof = true; self.closed_cleanly = true;` и возвращать `Ok(None)`;
   - поменять тип ошибки элемента `StreamBody` на H2 с `Infallible` на `std::io::Error` (`BoxBody<Bytes, std::io::Error>` / локальный `OwfH2Body`): при срабатывании `abort_rx` отдавать `Some(Err(std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "OWF stream aborted")))`, чтобы `hyper`/`h2` отправлял `RST_STREAM`, а не пустой `DATA(END_STREAM)`;
   - дать `OwfTcpReader` клон канала записи / дескриптора send-half (или общий `AbortHandle`), чтобы `abort_stream_with_reset(OwfResetCode::Abort)` перед сигналом `RST_STREAM` клал закодированный `OwfFrame::Reset(OwfResetCode::Abort)` через неблокирующий `try_send` (H2) и сбрасывал send-side без GREASE (H3).
2. В `crates/outline-transport/src/owf/h2_pool.rs`:
   - реализовать пул поверх `crate::shared_cache::{SharedConnectionRegistry, CachedEntry, CarrierIdleState, ConnLife}` по образцу `crate::xhttp::h3_pool` (`OWF_H2_CARRIER_MIN = 2`, `OWF_H2_CARRIER_CAP = 32`, `OWF_H2_CARRIER_MAX = 8`, `REAP_AFTER_SWEEPS = 24`, `REAP_KEEP_WARM = 1`), хранящий `http2::SendRequest<OwfH2Body>`, драйвер соединения `AbortOnDrop` и `CarrierLossProbe`;
   - в `connect_owf_h2` брать носитель через `h2_pool::acquire(...)`: если носитель переиспользован (`reused.is_some()`), ограничивать ожидание `200 OK` + `accept_tag` коротким бюджетом (как на `connect_owf_h3`) и при мёртвом соединении (`!send_req.is_ready()` / transport error до `accept_tag`, но **не** при `OwfConfigRejected`) прозрачно вызывать `h2_pool::redial(...)`.
3. Возвращать из `connect_owf_tcp` структуру `ConnectedOwfTcp`, несущую `(writer, reader, downgraded_from, loss_probe)`.

- [ ] **Шаг 4: Прогнать тесты `outline-transport` и закоммитить**

Run:
```bash
cargo test -p outline-transport && cargo clippy -p outline-transport --all-targets --no-deps -- -D warnings
git status --short
git commit -m "fix(transport): pool OWF H2 connections, reject stream EOF before FIN, and send RESET(Abort)" -- \
  crates/outline-transport/
```

---

### Задача 4: Доводка `outline-uplink` — лестница `WsH3 ↔ WsH1` (Фаза 0) и полная интеграция `UplinkTransport::Owf`

**Files:**
- Modify: `crates/outline-uplink/src/manager/carrier_descent.rs`
- Modify: `crates/outline-uplink/src/manager/tests/carrier_descent.rs`
- Modify: `crates/outline-uplink/src/manager/mode_downgrade.rs`
- Modify: `crates/outline-uplink/src/manager/standby/mod.rs`
- Modify: `crates/outline-uplink/src/manager/snapshot.rs`
- Modify: `crates/outline-uplink/src/probe/{mod.rs,transport.rs}`

- [ ] **Шаг 1: Написать падающие unit-тесты в `outline-uplink`**

1. В `crates/outline-uplink/src/manager/tests/carrier_descent.rs`:
   - `one_step_down(TransportMode::WsH3) == Some(TransportMode::WsH1)` и `one_step_up(TransportMode::WsH1) == Some(TransportMode::WsH3)`;
   - для `UplinkTransport::Owf` в Фазе 1a: `one_step_down_for_transport(UplinkTransport::Owf, TransportMode::XhttpH3) == Some(TransportMode::XhttpH2)` и `one_step_down_for_transport(UplinkTransport::Owf, TransportMode::XhttpH2) == None` (пол — `XhttpH2`).
2. Тест `snapshot` для `XhttpH3`/`XhttpH2` с bare URL без `?mode=` показывает `xhttp_submode == Some("stream-one")`, а для `UplinkTransport::Owf` поле `WireSnapshot::udp_mode` равно `None`.
3. Тест пробы `UplinkTransport::Owf` при включённой только `[outline.probe.ws]`: проба реально проверяет доступность OWF-аплинка (не возвращает слепой `tcp_ok = true` на мёртвом порту).

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run:
```bash
cargo test -p outline-uplink
```
Expected: FAIL.

- [ ] **Шаг 3: Обновить `carrier_descent`, `mode_downgrade`, `probe` и `snapshot`**

1. В `carrier_descent.rs`: переключить WS-цепочку на `WsH3 ↔ WsH1` и добавить транспортно-зависимые хелперы `one_step_down_for(transport, mode)` / `is_carrier_floor_mode_for(transport, mode)` (где для `UplinkTransport::Owf` пол равен `TransportMode::XhttpH2`).
2. В `mode_downgrade.rs` и `standby/mod.rs`: включить `UplinkTransport::Owf` в обработку `downgraded_from`, окна деградации (с полом `XhttpH2`) и регистрацию `loss_probe` из `ConnectedOwfTcp`.
3. В `probe/transport.rs`: хранить `UpstreamTransportGuard` внутри обёртки probe-стрима до конца пробы (убрать ранний дроп `let _lifetime = lifetime;`). В `probe/mod.rs`: если для `UplinkTransport::Owf` не задана `http`/`tcp`/`tls` app-проба, но включена `ws`-проба, выполнять проверочный `connect_owf_tcp` (проверяющий TLS/QUIC + `Cookie` + `200 OK` + валидный `accept_tag` с занесением RTT в `latency`) вместо пропуска пробы с `tcp_ok = true`.
4. В `snapshot.rs`: вычислять `xhttp_submode` с учётом `TransportMode` (`XhttpH2 | XhttpH3` без `?mode=` → `"stream-one"`, `XhttpH1` → `"packet-up"`) и ставить `WireSnapshot::udp_mode = None` для `UplinkTransport::Owf`.

- [ ] **Шаг 4: Прогнать все тесты `outline-uplink` и `outline-tun` и закоммитить**

Run:
```bash
cargo test -p outline-uplink && cargo test -p outline-tun && cargo clippy -p outline-uplink -p outline-tun --all-targets --no-deps -- -D warnings
git status --short
git commit -m "fix(uplink): align WsH3->WsH1 descent and integrate OWF into mode downgrade, probes, and snapshots" -- \
  crates/outline-uplink/ crates/outline-tun/
```

---

### Задача 5: Клиентский SOCKS5 `chunk0_failover` — запрет дублирования `DATA`, бюджет `OPEN_OK_TIMEOUT` и выход при `TargetConnectRejected` / `OwfConfigRejected`

**Files:**
- Modify: `bins/outline-client/src/proxy/tcp/failover.rs`
- Modify: `bins/outline-client/src/proxy/tcp/connect/first_chunk.rs`
- Modify: `bins/outline-client/src/proxy/tcp/connect/chunk0_failover.rs`

- [ ] **Шаг 1: Написать падающие unit-тесты на политику `chunk0_failover` для OWF**

Проверить три инварианта спецификации `v2.5` (§3.1 З1, П2 и §3.3):
1. Ошибка с `TargetConnectRejected` или `OwfConfigRejected` завершает `chunk0_failover` немедленно на первой попытке без вызова `failover_to_next_candidate` и без штрафа аплинку в `deferred_failures`.
2. Если активный транспорт не поддерживает переотправку неподтверждённых данных (`!active.supports_unacked_data_replay()`, т.е. `Owf` в Фазе 1a) и `!replay.is_empty()`, сбой чтения первого чанка **не** вызывает `redial_current_uplink_and_replay` и `replay_after_failover`, возвращая ошибку клиенту (при записи runtime failure на сбойный транспорт, но без повторной отправки тела на цель). Если `replay.is_empty()` (server-first), переключение на резервный аплинк работает штатно.
3. При `can_failover == true` на `Owf` `initial_attempt_timeout` составляет не менее `15 с` (`>= OPEN_OK_TIMEOUT = 14 с`), даже если глобальный `tcp_chunk0_failover_timeout` равен `10 с`.

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run:
```bash
cargo test -p outline-client
```
Expected: FAIL.

- [ ] **Шаг 3: Внести правки в `failover.rs`, `first_chunk.rs` и `chunk0_failover.rs`**

1. Добавить у `ActiveTcpUplink` (через тип транспорта/writer) методы `supports_unacked_data_replay(&self) -> bool` (`false` для `Owf`) и `min_chunk0_attempt_timeout(&self) -> Option<Duration>` (`Some(Duration::from_secs(15))` для `Owf`).
2. В `chunk0_failover.rs`:
   - расширить `initial_attempt_timeout` через `.max(...)` с `active.min_chunk0_attempt_timeout()`;
   - в начале `Err(e)` проверять `outline_transport::is_target_connect_rejected(&e)` и `outline_transport::is_owf_config_rejected(&e)` → сразу `return Err(e)`;
   - если `!active.supports_unacked_data_replay() && !replay.is_empty()`, сразу репортить `uplinks.report_runtime_failure_for_wire(...)` для текущего аплинка и возвращать `Err(chunk0_error)` без ретраев и переотправки `replay`.

- [ ] **Шаг 4: Прогнать тесты `outline-client` и закоммитить**

Run:
```bash
cargo test -p outline-client && cargo clippy -p outline-client --all-targets --no-deps -- -D warnings
git status --short
git commit -m "fix(client): prevent OWF chunk0 body resend, honor 14s OPEN_OK budget, and stop retry on target reject" -- \
  bins/outline-client/
```

---

### Задача 6: Расширение E2E-тестов `e2e_owf_tcp.rs` на реальных бинарях

**Files:**
- Modify: `bins/outline-client/tests/e2e_owf_tcp.rs`

- [ ] **Шаг 1: Расширить `bins/outline-client/tests/e2e_owf_tcp.rs`**

1. В `owf_wrong_secret_hits_http_fallback_and_rejects_without_leaking_target_bytes` переключить `owf_mode` клиента с `"xhttp_h2"` на `"xhttp_h3"` и проверить по счётчику запросов `LocalHttpFallback` (и логу клиента), что при ответе `200 OK` от fallback-сервера клиент отвергает соединение по `accept_tag`, пишет `WARN` и **не делает** повторного каскадного запроса по `owf_h2`.
2. Добавить тест `owf_multi_uplink_never_resends_sent_client_bytes_and_skips_failover_on_refused`:
   - группа `active_passive` из **двух** реальных `outline-server` (`up-owf-1`, `up-owf-2`), `can_failover == true`;
   - кейс A (`CONNECT_REFUSED` на закрытый локальный порт): соединение быстро завершается ошибкой, оба аплинка остаются здоровыми;
   - кейс B (целевой TCP-сервер принимает соединение, вычитывает первый запрос `"POST /charge 100"`, считает число принятых подключений `AtomicUsize` и намеренно не отвечает / сервер `up-owf-1` убивается после доставки байт цели до `OPEN_OK`): SOCKS5-клиент получает ошибку, а счётчик подключений на целевом сервере равен **ровно `1`** (`up-owf-2` не переотправил запрос!).
3. Добавить проверку параллельных потоков на `owf_h2` (4 одновременных SOCKS5-потока по `128 КиБ` проходят без ошибок поверх `owf::h2_pool`).

- [ ] **Шаг 2: Прогнать `e2e_owf_tcp` и закоммитить**

Run:
```bash
RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test e2e_owf_tcp -- --test-threads=1
git status --short
git commit -m "test(client): cover OWF H3 wrong-secret no-cascade, H2 pooling, and multi-uplink no-resend in e2e" -- \
  bins/outline-client/tests/e2e_owf_tcp.rs
```

---

### Задача 7: Синхронизация документации EN/RU, полный CI-гейт, проверка Linux в Docker и очистка артефактов

**Files:**
- Modify: `README.md`
- Modify: `README.ru.md`

- [ ] **Шаг 1: Исправить оставшееся упоминание `505` в `README.md` и `README.ru.md`**

В `README.md` (около строки 90) и `README.ru.md` (около строки 90) заменить устаревшую фразу про ответ `505` на H1 для `stream-one` на фактическое поведение Фазы 0: на H1 клиент всегда выбирает `packet-up`, а прямой H1-запрос `stream-one` к серверу уходит в `[http_fallback]` / `unmatched_route_response` без `505` и без `x-padding`. Проверить отсутствие калек («носитель», «гейт»).

- [ ] **Шаг 2: Прогнать весь обязательный CI-гейт из `AGENTS.md`**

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
```
Expected: все команды завершаются с кодом `0` и без единого предупреждения.

- [ ] **Шаг 3: Проверить Linux-таргет и мультиплексирование `owf_h2` в Docker (`tcpdump` + `tshark`)**

1. Выполнить проверку Linux-специфики (`AR="zig ar" RANLIB="zig ranlib" cargo zigbuild` под `aarch64-unknown-linux-musl` или `cargo clippy` внутри контейнера `rust:bookworm`).
2. В одноразовом контейнере `rust:bookworm` с `tcpdump -i lo` прогнать 4 параллельных запроса через `outline-client` (`owf_mode = "xhttp_h2"`) к `outline-server` и убедиться через `tshark`, что потоки мультиплексируются внутри пуловых TLS/H2-соединений `owf::h2_pool` (с HPACK-сжатием `cookie` на повторных стримах), а форма записей сохраняет коалесцирование `200 OK + PAD` и отсутствие пар `16401 + 26`.

- [ ] **Шаг 4: Закоммитить документацию и очистить промежуточные debug-артефакты**

```bash
git status --short
git commit -m "docs(readme): remove stale 505 mention on H1 stream-one fallback" -- \
  README.md README.ru.md
rm -rf target/debug target/aarch64-unknown-linux-musl android/rust/target/debug
git status --short
```
