# План доводки `OWF` (Фаза 1b + Фаза 2 Polish): закрытие 6 замечаний приёмочного ревью

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Устранить 6 дефектов, выявленных при построчной приёмке коммитов `bddfbf74..b23d65ad` (Фаза 1b + Фаза 2): восстановить failover и спуск по лестнице на TUN UDP (убрать ложный `.context(WsClosed)` на аварийных ошибках и `Ok(None)` при EOF до `FIN`), запретить кэширование `WarmUdpProbe::Owf` на `XhttpH1`, добавить лимиты `NatTable` / `nat_table.idle_timeout()` / `OWF_CONNECT_BUDGET` в серверный `relay_udp.rs`, гарантировать потолок `H2_DATA_PAYLOAD_MAX = 16_375` в `pack_h2_frames`, закрыть утечку `400 Bad Request` на `%FF` в подпутях `owf_h1` и исключить потерю последнего USO/GSO-батча и 1-RTT задержку стартовой пачки в `OwfUdpTransport`.

**Architecture:** В `outline-wire` упаковщик `pack_h2_frames` режет итоговый TLV-буфер через `even_piece_lens(..., max_record_bytes)`. На сервере `h1_packet_up.rs` переходит на `Option<Path<...>>`, а `relay_udp.rs` берёт RAII-слот `NatTable` (с отказом `OwfResetCode::ResourceLimit` при переполнении), бюджет `OWF_CONNECT_BUDGET = 10 с` и `nat_table.idle_timeout()`. На клиенте `connect_owf_udp` открывает HTTP-стрим (`200 OK` + `accept_tag`) жадно при выборе аплинка, а чтение `OPEN_OK` выносится в фоновый `_reader_task`, благодаря чему стартовая пачка UDP-пакетов уходит без ожидания 1 RTT, `try_read_packet()` сохраняет собранный USO/GSO-батч, а аварийные обрывы корректно триггерят failover и спуск носителя.

**Спецификация:** [2026-12-08-owf-framing-design.md](file:///Users/mvmalykh/IdeaProjects/outline-proxy/docs/superpowers/specs/2026-12-08-owf-framing-design.md) (`v2.5`).

---

### Задача 1: `outline-wire` и `outline-server` — потолок `H2_DATA_PAYLOAD_MAX` в `pack_h2_frames`, `Option<Path>` в `owf_h1` и `Bounded resources` в `relay_udp.rs`

**Files:**
- Modify: `crates/outline-wire/src/owf/frames.rs`
- Modify: `crates/outline-wire/src/owf/tests/frames.rs`
- Modify: `bins/outline-server/src/server/nat/table.rs`
- Modify: `bins/outline-server/src/server/transport/owf/h1_packet_up.rs`
- Modify: `bins/outline-server/src/server/transport/owf/relay_udp.rs`
- Modify: `bins/outline-server/src/server/tests/owf.rs`

- [ ] **Шаг 1: Написать падающие тесты в `outline-wire` и `outline-server`**

1. В `crates/outline-wire/src/owf/tests/frames.rs`:
   - `pack_h2_frames_splits_max_sized_udp_frame_within_h2_data_payload_max`: одиночный `OwfFrame::Udp` с `payload.len() = 16_380` (`<= MAX_FRAME_LEN = 16_383`, но закодированный TLV-кадр `16_384 Б > H2_DATA_PAYLOAD_MAX = 16_375`) при вызове `OwfFrameEncoder::pack_h2_frames(&[frame], H2_DATA_PAYLOAD_MAX, 64)` возвращает записи, **каждая** из которых имеет `rec.len() <= H2_DATA_PAYLOAD_MAX`, а `OwfStreamDecoder` собирает из них исходный `OwfFrame::Udp`.
2. В `bins/outline-server/src/server/tests/owf.rs`:
   - `owf_h1_invalid_percent_encoded_subpaths_route_to_fallback_without_400`: запросы `GET /api/v1/sync/%FF` и `POST /api/v1/sync/%FF/0` возвращают побайтово тот же ответ `[http_fallback]` / `unmatched_route_response`, что и `/unknown/%FF`, а не `400 Bad Request`.
   - `owf_udp_enforces_per_user_nat_limit_and_outbound_filter`: при `NatLimits { max_entries: 0, max_entries_per_user: 1 }` вторая параллельная OWF UDP-сессия того же пользователя отклоняется с `OwfFrame::Reset(OwfResetCode::ResourceLimit)` (после закрытия первой новая сессия проходит); при запрещённом `OutboundFilter` адресе цели возвращается `OPEN_OK(TargetDeniedOrUnreachable)`, а битая H3-датаграмма с зарезервированным флагом `0x80` отбрасывается со счётчиком `Malformed` без обрыва сессии.

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-wire owf && cargo test -p outline-server owf`
Expected: FAIL.

- [ ] **Шаг 3: Внести исправления в `frames.rs`, `h1_packet_up.rs`, `nat/table.rs` и `relay_udp.rs`**

1. В `crates/outline-wire/src/owf/frames.rs`:
   - в `udp_frame_body_len` заменить сложение на `saturating_add`;
   - в `OwfFrameEncoder::pack_h2_frames`: если закодированный кадр (или буфер с `PAD`) превышает `max_record_bytes`, нарезать байты через `even_piece_lens(len, max_record_bytes)` так, чтобы каждый выходной `BytesMut` строго удовлетворял `rec.len() <= max_record_bytes`.
2. В `bins/outline-server/src/server/transport/owf/h1_packet_up.rs`:
   - принимать `path_opt: Option<Path<String>>` в `owf_h1_get_handler` и `path_opt: Option<Path<(String, String)>>` в `owf_h1_post_handler`; при `None` сразу возвращать `unmatched_route_response(&state.parent, peer_addr, uri, req).await`.
3. В `bins/outline-server/src/server/nat/table.rs` и `bins/outline-server/src/server/transport/owf/relay_udp.rs`:
   - добавить в `NatTable` геттер `pub(in crate::server) fn idle_timeout(&self) -> Duration` и RAII-резервирование слота `try_reserve_session_slot(&self, user_id: &Arc<str>, metrics: &Metrics) -> Option<NatSessionSlotGuard>` (учитывающее `limits.max_entries` через счётчик активных сессий + `entries.len()` и `reserve_user_slot` с автоматическим освобождением в `Drop`);
   - в `run_owf_udp_session`: резервировать `NatSessionSlotGuard` (при `None` отправлять `send_reset_and_finish(sink, OwfResetCode::ResourceLimit)`), оборачивать `resolve_udp_target` в `tokio::time::timeout(OWF_CONNECT_BUDGET, ...)` (при таймауте — `OwfOpenStatus::ConnectTimeout`), брать `idle_timeout = udp_ctx.nat_table.idle_timeout()`, при `client_fin == true` из стартового буфера завершать сессию сразу после отправки `initial_udps` (`send_fin_and_finish`) и удалить холостой вызов `rand` в конце файла.

- [ ] **Шаг 4: Прогнать тесты и закоммитить**

Run:
```bash
cargo test -p outline-wire && cargo test -p outline-server owf && cargo clippy -p outline-wire -p outline-server --all-targets --no-deps -- -D warnings
git status --short
git commit -m "fix(wire,server): cap pack_h2_frames, route bad UTF-8 H1 paths to fallback, and bound OWF UDP NAT slots" -- \
  crates/outline-wire/ bins/outline-server/
```

---

### Задача 2: `outline-transport::owf` — честная классификация обрывов UDP, сохранение USO/GSO-батча, жадный дозвон без 1-RTT задержки пачки и метрики H3-датаграмм

**Files:**
- Modify: `crates/outline-transport/src/owf/tcp.rs`
- Modify: `crates/outline-transport/src/owf/udp.rs`
- Modify: `crates/outline-transport/src/owf/mod.rs`
- Modify: `crates/outline-transport/src/owf/tests/udp.rs`

- [ ] **Шаг 1: Написать падающие unit-тесты в `crates/outline-transport/src/owf/tests/udp.rs`**

1. `owf_udp_abrupt_stream_eof_or_reset_surfaces_non_clean_error_without_ws_closed`: если сервер закрывает HTTP-ответ UDP-сессии **без** `OwfFrame::Fin` или присылает `OwfFrame::Reset(UpstreamReset)`, `read_packet().await` возвращает `Err(err)`, для которой `!crate::is_clean_ws_close(&err)` (нет `WsClosed` в цепочке); только штатный `OwfFrame::Fin` возвращает `WsClosed`.
2. `owf_udp_try_read_packet_returns_ok_none_on_fin_so_uso_batch_is_not_dropped`: в очереди лежат 2 датаграммы и следом `OwfFrame::Fin`. Первый `read_packet().await` отдаёт пакет 1, первый `try_read_packet()` отдаёт `Ok(Some(pkt2))`, второй `try_read_packet()` отдаёт **`Ok(None)`** (не `Err(WsClosed)`!), а следующий `read_packet().await` отдаёт `Err(WsClosed)`.
3. `owf_udp_sends_initial_packet_burst_to_stream_without_waiting_for_open_ok_rtt`: сервер задерживает отправку `OPEN_OK` на `200 мс`; клиент подряд вызывает `send_packet(pkt1)` и `send_packet(pkt2)` — оба вызова завершаются быстрее чем за `80 мс` (не блокируясь на ожидании `OPEN_OK`), и сервер получает оба пакета в потоке до отправки `OPEN_OK`.

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-transport owf`
Expected: FAIL.

- [ ] **Шаг 3: Перестроить `OwfUdpTransport` и `read_next_udp_frame`**

1. В `crates/outline-transport/src/owf/tcp.rs` (`read_next_udp_frame`):
   - при `recv_raw_chunk().await? == None` до `OwfFrame::Fin` возвращать `bail!("OWF UDP response stream ended before FIN")` (не выставляя `self.eof = true`);
   - при `Ok(Some(OwfFrame::Fin))` дочитывать возможный фрагментированный хвостовой `OwfFrame::Pad` до `END_STREAM` (аналогично `read_chunk`), после чего ставить `self.eof = true; return Ok(None);`.
2. В `crates/outline-transport/src/owf/udp.rs`:
   - добавить жадный конструктор `pub async fn connect_owf_udp(options: OwfUdpDialOptions<'_>) -> Result<ConnectedOwfUdp>` (открывающий HTTP-стрим с проверкой `200 OK` + `accept_tag`, регистрацией `DatagramDemux` и возвращающий `{ transport: OwfUdpTransport, downgraded_from, loss_probe }`, где `OPEN` ещё не отправлен);
   - на первом `send_packet` фиксировать `default_target` (в общем `OnceLock<TargetAddr>` + `Notify` для `_reader_task`), записывать `OPEN(is_udp = true, dgram_capable) + первый UDP + PAD` и **сразу отпускать `tx_mutex`** (последующие пакеты до прихода `OPEN_OK` видят `dgram_gate.load(Acquire) == false` и сразу уходят в поток `0x06 UDP`);
   - перенести `reader.read_open_ok_udp().await` в фоновый `_reader_task` (запускающий 14-секундный дедлайн `OPEN_OK_TIMEOUT` с момента сигнала о записи `OPEN`; ранние H3-датаграммы до `OPEN_OK` дропать со счётчиком `record_udp_h3_datagram_dropped("early")`), при `open_ok.dgram_ok` включать `dgram_gate.store(true, Ordering::Release)`;
   - в `spawn_owf_udp_reader` убрать `.context(WsClosed)` из ветки `Err(err)` (строка `370`), оставив `WsClosed` только для ветки чистого `Ok(None)` после `FIN`;
   - в `try_read_packet()` возвращать `Ok(None)` на `Empty | Disconnected`, а при вычитывании `Ok(Err(err))` класть ошибку в `pending_err: SyncMutex<Option<anyhow::Error>>` (которую первым делом забирает `read_packet().await`) и возвращать `Ok(None)`;
   - подключить клиентские метрики H3-датаграмм (`record_udp_h3_datagram`, `record_udp_h3_datagram_fallback`, `record_udp_h3_datagram_dropped("malformed")`).

- [ ] **Шаг 4: Прогнать тесты `outline-transport` и закоммитить**

Run:
```bash
cargo test -p outline-transport && cargo clippy -p outline-transport --all-targets --no-deps -- -D warnings
git status --short
git commit -m "fix(transport): eagerly dial OWF UDP carrier, preserve USO batch on FIN, and propagate dirty errors" -- \
  crates/outline-transport/
```

---

### Задача 3: `outline-uplink`, `e2e_owf_*` и документация — запрет `keep_warm` на `XhttpH1`, жадный `acquire_udp_on_wire` и усиление E2E

**Files:**
- Modify: `crates/outline-uplink/src/probe/dns.rs`
- Modify: `crates/outline-uplink/src/manager/standby/mod.rs`
- Modify: `crates/outline-uplink/src/manager/wire_dial.rs`
- Modify: `bins/outline-client/tests/{e2e_owf_tcp.rs,e2e_owf_udp.rs}`
- Modify: `bins/outline-client/AGENTS.md`, `README.md`, `README.ru.md`

- [ ] **Шаг 1: Написать падающие unit- и E2E-тесты**

1. Unit-тест в `outline-uplink`: DNS-проба на `UplinkTransport::Owf` с `effective_udp_mode == TransportMode::XhttpH1` проходит успешно (`Ok((true, None))`), но **не** оставляет транспорт в `warm_slot` (`warm_slot.lock().is_none()`), освобождая слот семафора `OWF_H1_MAX_CONCURRENT_FLOWS`.
2. В `bins/outline-client/tests/e2e_owf_udp.rs`:
   - проверить на двух локальных UDP-серверах (возвращающих в ответе текстовый/бинарный `peer_addr`, с которого пришёл пакет), что оба сервера в рамках одной `UDP ASSOCIATE` сессии видят **один и тот же** внешний UDP source-порт `outline-server`;
   - проверить автоматический спуск UDP `owf_h3 → owf_h2` при недоступном H3 UDP-порте и успешное прохождение `[outline.probe.dns]` на `transport = "owf"`.
3. В `bins/outline-client/tests/e2e_owf_tcp.rs`:
   - проверить удержание 6 параллельных открытых SOCKS5-потоков на `owf_mode = "xhttp_h1"`: 7-й параллельный поток получает отказ через ~`2 с`, а после закрытия одного из 6 потоков следующий поток успешно проходит и аплинк остаётся `healthy`.

- [ ] **Шаг 2: Убедиться, что новые тесты падают**

Run: `cargo test -p outline-uplink`
Expected: FAIL.

- [ ] **Шаг 3: Внести правки в `outline-uplink` и документацию**

1. В `crates/outline-uplink/src/probe/dns.rs`: добавить `&& effective_udp_mode != TransportMode::XhttpH1` в условие `keep_warm` для `UplinkTransport::Owf` и перевести дозвон на `connect_owf_udp`.
2. В `crates/outline-uplink/src/manager/standby/mod.rs` (`acquire_udp_on_wire`): вызывать жадный `connect_owf_udp` с замером `started.elapsed()`, вызовом `report_connection_latency_for_wire`, `register_carrier_loss_probe` и `note_silent_transport_fallback_for_wire`.
3. В `crates/outline-uplink/src/manager/wire_dial.rs`: не записывать `record_wire_outcome(..., false)` при `is_target_connect_rejected`, `is_owf_config_rejected` и `is_owf_h1_flow_cap_reached`.
4. Обновить устаревшую строку в `bins/outline-client/AGENTS.md:189` (`owf_h3 -> owf_h2 -> owf_h1`, TCP + multi-target UDP) и добавить в `README.md` / `README.ru.md` краткую пометку, что кросс-транспортный `resume` и формат ссылки `owf://` запланированы на Фазы 3 и 4.

- [ ] **Шаг 4: Прогнать тесты и закоммитить**

Run:
```bash
cargo test -p outline-uplink -p outline-tun -p outline-client
RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test e2e_owf_tcp --test e2e_owf_udp -- --test-threads=1
git status --short
git commit -m "fix(uplink,client,docs): skip warm OWF UDP slot on H1, record UDP dial latency, and expand OWF e2e" -- \
  crates/outline-uplink/ bins/outline-client/ README.md README.ru.md
```

---

### Задача 4: Полный CI-гейт, проверка Linux-таргета и очистка артефактов

- [ ] **Шаг 1: Прогнать полный обязательный CI-гейт из `AGENTS.md` и кросс-сборку Linux**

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
Expected: все команды завершаются с кодом `0` и без единого предупреждения.

- [ ] **Шаг 2: Очистить промежуточные debug-артефакты компиляции**

```bash
rm -rf target/debug target/aarch64-unknown-linux-musl android/rust/target/debug
git status --short
```
