# План устранения замечаний повторного аудита OWF (Раунд 2)

> **Для исполняющей сессии:** Используй подход **superpowers:executing-plans** / **test-driven-development**: для каждого бага сначала пиши падающий тест, убеждайся в падении, вноси минимальный чистый фикс без дублирования логики и проверяй прохождение тестов. Строго следуй правилам корневого `AGENTS.md` (без inline `#[cfg(test)] mod tests {}`, не трогать `vendor/*` через `cargo fmt --all`, обновлять EN/RU документацию попарно, чистить `target/debug` после проверок). Базовая ревизия: `09a25f97` (ветка `main`).

**Цель:** Устранить все подтверждённые проблемы уровней **High**, **Medium** и значимые **Low** из повторного аудита протокола OWF (`09a25f97`), не ломая обратную совместимость `v2.5` (включая `u16` length prefix в `cookie.rs`, восстановленный в `09a25f97`).

**Архитектура и волны:**
- **Волна 1 (High — безопасность, DoS/утечки и наблюдаемость):** SSRF-обход `OutboundFilter` в OWF multi-target UDP; вечное зависание и утечка `OwfH1RelayPermit` на OWF H1 `GET`; потеря `mode_downgrade` для `owf`/`ss` в `/control/topology`; удержание `self.session` mutex и потеря EOF в `OwfUdpTransport`; cancel-safety `drain_post_fin` и H2 `StreamBody` `Active`; dual-stack / `EndpointUnreachable` в `Step::Redial` и при таймаутах пула.
- **Волна 2 (Medium — производительность, пулы, пробы, wire-hardening и mesh):** батчинг `send_chunks` для H1/H3; фантомное паркование на `home` при отмене fresh `home_affinity` до `FreshOk`; синхронный DNS `initial_udps` без таймаута; cookie alloc/parse DoS и `debug_assert!` энкодеров `outline-wire`; коллизия `carrier_id` H2/H3 в `cookie_cache.rs`, legacy `xhttp_mode_cache`, H2 `GOAWAY` / H3 `closed`, потеря `OwfUdpResumeEntry` при сетевой ошибке, OWF UDP-пробы и `?`/`#` в `owf_share_link`.
- **Волна 3 (Low, UI/клиенты, документация и финальный гейт):** zero-copy/shrink мелочи (`relay_udp.rs`, `splice_owf_udp.rs`, `codec_io.rs`, `frames.rs`), legacy `PATCH /control/config`, load-time валидация явного `owf_url`, GUI/мобильная консистентность (`Windows`, `macOS`, `Android`, `outline-ui`), синхронизация EN/RU документации и полный CI-гейт на macOS + Linux Docker.

---

## Волна 1: Критичные и High-исправления (безопасность, DoS, конкурентность, API)

### Задача 1: Устранение SSRF-обхода `OutboundFilter`, DNS HoL в `initial_udps` и лишних копирований в `relay_udp.rs` / `splice_owf_udp.rs`

**Files:**
- Modify: `bins/outline-server/src/server/connect.rs:23-66`
- Modify: `bins/outline-server/src/server/transport/owf/relay_udp.rs:155-260,840-854,910-927`
- Modify: `bins/outline-server/src/server/transport/mesh_relay/splice_owf_udp.rs:67-88,324-337`
- Modify: `bins/outline-server/src/server/tests/owf.rs`
- Modify: `bins/outline-server/src/server/transport/mesh_relay/tests/owf_mesh.rs`

**Interfaces:**
- В `bins/outline-server/src/server/connect.rs` вынести или открыть `pub(super) fn resolve_literal_udp_target(target: &TargetAddr, prefer_ipv4_upstream: bool, outbound_filter: &OutboundFilter) -> Option<Result<SocketAddr>>` (для `IpV4`/`IpV6` применяет `literal_ip_addr` + `outbound_filter.check_ip(addr.ip())`, для `Domain` возвращает `None`).
- В `relay_udp.rs`: и `send_udp_to_upstream`, и `UdpResolveQueue::dispatch` используют единый `resolve_literal_udp_target`, отклоняя приватные/запрещённые IP и соблюдая `prefer_ipv4_upstream` для всех multi-target `IpV4`/`IpV6` пакетов.

- [ ] **Шаг 1: Написать падающие тесты**
  1. В `bins/outline-server/src/server/tests/owf.rs`:
     - `owf_udp_multi_target_literal_ip_respects_outbound_filter_and_prefer_ipv4`: поднять OWF UDP сессию с `outbound_filter = OutboundFilter::new(true, &[])` и публичным (или whitelisted) `default_target`. Отправить вторым пакетом `TargetAddr::IpV4(127.0.0.1, echo_port)` и проверить, что пакет **не доходит** до локального echo-сокета; затем повторить с `whitelist = ["127.0.0.1/32"]` и `prefer_ipv4_upstream = true` для `IpV6(::1)` — проверить, что IPv6 отклонён.
     - `owf_udp_initial_domain_packets_do_not_stall_loop_beyond_timeout`: отправить вместе с `OPEN` несколько `initial_udps` на медленный несуществующий домен и на разрешённый локальный IPv4 — сессия отправляет/завершается без последовательной блокировки сверх `OWF_UDP_PACKET_RESOLVE_TIMEOUT`.
  2. В `bins/outline-server/src/server/transport/mesh_relay/tests/owf_mesh.rs`:
     - `owf_mesh_udp_home_blocks_literal_private_ip_by_outbound_filter`: аналогичная проверка на `home` в `splice_owf_udp_home`.

- [ ] **Шаг 2: Убедиться, что тесты падают**
  Run: `cargo test -p outline-server --lib owf_udp_multi_target_literal_ip`
  Expected: FAIL (пакет на `127.0.0.1` проходит несмотря на `OutboundFilter`).

- [ ] **Шаг 3: Внести исправления**
  1. В `connect.rs`: выделить `resolve_literal_udp_target` и переиспользовать внутри `resolve_udp_target`.
  2. В `relay_udp.rs`:
     - В `send_udp_to_upstream` (`L163-182`) и `UdpResolveQueue::dispatch` (`L218-255`) для `Some(TargetAddr::IpV4 | IpV6)` вызывать `resolve_literal_udp_target(&target, udp_ctx.prefer_ipv4_upstream, &udp_ctx.outbound_filter)` (при `Err` логировать и возвращать `false`/`None`, не отправляя пакет).
     - В `run_owf_udp_session` (`L840-865`): перенести инициализацию `let mut resolve_queue = UdpResolveQueue::new();` выше цикла `initial_udps` и диспатчить `initial_udps` через `resolve_queue.dispatch(...)` вместо блокирующего `send_udp_to_upstream(...).await` (и дочитывать `resolve_queue.recv()` в основном `select!`).
     - На `relay_udp.rs:917`: убрать `Bytes::copy_from_slice(&decoded.payload)` и передавать `decoded.payload` напрямую (zero-copy `Bytes`).
  3. В `splice_owf_udp.rs:67-88` (`write_owf_mesh_udp_datagram`): перевести кодирование на единичную преаллокацию `BytesMut` (без отдельного `to_wire_bytes()` + `Vec`), либо переиспользуемый `encode_buf: &mut BytesMut` в `relay_owf_udp_via_mesh` / `splice_owf_udp_home`.

- [ ] **Шаг 4: Проверить и закоммитить**
  Run: `cargo test -p outline-server --lib owf`

---

### Задача 2: Защита OWF H1 `GET` от зависания / утечки `OwfH1RelayPermit` и закрытие фантомного парка на `home`

**Files:**
- Modify: `bins/outline-server/src/server/transport/owf/h1_packet_up.rs:223-236,334-365,620-642`
- Modify: `bins/outline-server/src/server/transport/owf/relay_tcp.rs:103-145`
- Modify: `bins/outline-server/src/server/bootstrap/axum.rs:1120-1155`
- Modify: `bins/outline-server/src/server/transport/mesh_relay/splice_owf_tcp.rs:434-465`
- Modify: `bins/outline-server/src/server/transport/mesh_relay/splice_owf_udp.rs:483-520`
- Modify: `bins/outline-server/src/server/resumption/registry.rs:710-720`
- Modify: `bins/outline-server/src/server/control/{handlers.rs,persist.rs}`
- Modify: `bins/outline-server/src/server/tests/owf.rs`, `bins/outline-server/src/server/control/tests/handlers.rs`

**Interfaces:**
- В `OwfH1Session`: добавить сигнал закрытия для downlink (`close_signal: tokio::sync::watch::Sender<bool>` или `CancellationToken`), срабатывающий внутри `OwfH1Session::close()`.
- В `OwfDownlinkSink::H1::send_bytes`: делать `tokio::select! { biased; _ = session.cancelled() => Err(()), res = tx.send(data) => res.map_err(|_| ()) }`, а `session.touch_progress()` вызывать **только после** успешного `tx.send(...)` (либо только при успешной постановке в канал, чтобы застрявший consumer не откладывал `evict_idle()`).
- В `axum.rs` (поток тела ответа OWF H1 `GET`): слушать `session.cancelled()` в `poll_recv` / стриме ответа `Body`, чтобы при `close()` / `evict_idle()` `hyper` завершил H1-соединение и отпустил `OwfH1GetGuard` (`_source_ip_guard`) и `tx`.

- [ ] **Шаг 1: Написать падающие тесты**
  1. `owf_h1_slow_get_consumer_evicted_and_releases_relay_permit`: подключить OWF H1 `GET` + `POST` к эхо/blaster TCP-цели, заполнить буфер `mpsc(64)` и TCP-окно (не читать `GET` ответ), вызвать `registry.evict_idle()` / `session.close()` (или `shutdown`) — задача `run_owf_session` завершается за `< 1s`, `relay_semaphore` полностью возвращается.
  2. В `owf_mesh.rs`: `owf_mesh_edge_abort_during_pre_open_await_does_not_park_phantom_session_on_home`: если `edge` получает обрыв/невалидный фрейм во время `await_with_pre_open_uplink`, когда `home` уже ответил `FreshOk` и пошёл в splice, `edge` шлёт `Reset`, а `home` **не** оставляет запись в `orphan_registry`.
  3. В `control/tests/handlers.rs`: `patch_config_legacy_endpoints_rejects_invalid_owf_padded_and_non_owf_cookie`.

- [ ] **Шаг 2: Убедиться, что тесты падают**
  Run: `cargo test -p outline-server --lib owf_h1_slow_get_consumer`
  Expected: FAIL (задача релея висит в `tx.send(data).await`, пермит не возвращается).

- [ ] **Шаг 3: Внести исправления**
  1. `h1_packet_up.rs` + `relay_tcp.rs` + `bootstrap/axum.rs`: реализовать отмену `send_bytes` по `OwfH1Session::close()`, перенести `touch_progress()` после успешной записи в `tx`, закрывать H1 `GET` response stream при `session.is_closed()`.
  2. `h1_packet_up.rs:626,636`: перед `unmatched_route_response` в `owf_h1_post_handler` удалять `header::CONTENT_LENGTH` и `header::TRANSFER_ENCODING` из `parts.headers`.
  3. `splice_owf_tcp.rs` / `splice_owf_udp.rs`: в ветке `Err(err)` после `await_with_pre_open_uplink` вызывать `let _ = write_owf_mesh_frame(&mut mesh_send, &OwfFrame::Reset(OwfResetCode::Abort), ...).await;` (TCP) или `write_owf_mesh_udp_reset(&mut mesh_send, OwfResetCode::Abort, ...).await;` (UDP) перед `mesh_send.finish()` (при отмене/ошибке до `OPEN_OK`, т.к. клиент не знает `issued_session`).
  4. `resumption/registry.rs:713-717`: в `detach_from_per_user` удалять ключ при `ids.is_empty()`.
  5. `control/handlers.rs` + `persist.rs`: в legacy-ветке `endpoints` нормализовать `.trim()`, сверять с текущим `EndpointKind` из конфига и отвергать `padded: false` на `Owf` / `cookie_name` на не-`Owf` через `400 Bad Request`; выровнять проверку потолка `downlink_buffer_bytes` с `MAX_MESH_REPLAY_BYTES` (или документировать/зафиксировать лимит).

- [ ] **Шаг 4: Проверить и закоммитить**
  Run: `cargo test -p outline-server --lib owf && cargo test -p outline-server --lib control`

---

### Задача 3: Исправление `/control/topology` `effective_mode()` для `owf`/`ss`

**Files:**
- Modify: `bins/outline-client/src/http/control/topology.rs:293-313`
- Modify: `bins/outline-client/src/http/control/tests/topology.rs` (или существующий тестовый файл модуля `control`)

- [ ] **Шаг 1: Написать падающий тест**
  - Добавить unit-тест `effective_mode_applies_downgrade_for_owf_and_ss_uplinks`: сконструировать `UplinkSnapshot` с `transport: UplinkTransport::Owf` (и `Ss`), `tcp_mode = Some(XhttpH3)`, `tcp_downgrade_active = true`, `tcp_mode_effective = Some("xhttp_h2")`, вызвать `build_group_topology`, проверить `tcp_mode_effective == Some("xhttp_h2")`.

- [ ] **Шаг 2: Убедиться, что тест падает**
  Run: `cargo test -p outline-client effective_mode_applies_downgrade`
  Expected: FAIL (`"xhttp_h3"` вместо `"xhttp_h2"`).

- [ ] **Шаг 3: Внести исправление**
  - В `topology.rs:300`: заменить `matches!(transport, "ws" | "vless")` на `matches!(transport, "ss" | "vless" | "owf" | "ws")` (либо убрать неверное ограничение по имени транспорта, опираясь на `downgrade_active && capped_to`).

- [ ] **Шаг 4: Проверить**
  Run: `cargo test -p outline-client topology`

---

### Задача 4: Конкурентность `OwfUdpTransport`, cancel-safety `codec_io`/`h2_dialer`, батчинг `send_chunks` и пулы

**Files:**
- Modify: `crates/outline-transport/src/owf/udp.rs:250-485,567-617,800-850`
- Modify: `crates/outline-transport/src/owf/h2_dialer.rs:166-195,313-394`
- Modify: `crates/outline-transport/src/owf/h3_dialer.rs:304-387`
- Modify: `crates/outline-transport/src/owf/codec_io.rs:343-485,630-700,1076-1135,1218-1375`
- Modify: `crates/outline-transport/src/h3_session_pool.rs:420-440`
- Modify: `crates/outline-transport/src/owf/tests/{mod.rs,udp.rs,h3_pool.rs}`

**Interfaces:**
- В `OwfUdpTransport`: разделить состояние инициализации/закрытия и блокировку `OwfTcpWriter`. Хранить активную сессию как `Arc<ActiveOwfUdp>`, где `writer: Mutex<OwfTcpWriter>`, `default_target: OnceLock<TargetAddr>`, `h3_dgram: Option<(Arc<quinn::Connection>, u64)>`, `dgram_gate: Arc<AtomicBool>`, `open_notify: Arc<Notify>`. `self.session` (или короткий `SyncMutex`/`Mutex` только на lazy dial & take) **не** удерживается во время `h3_dgram` (`conn.send_datagram`) и во время `.await` `writer.send_udp_frame(...)`.
- В `send_chunks`: на H1 разрешить упаковку чанков крупными батчами до `MAX_H1_POST_PAYLOAD` (без принудительного дробления по `16 KiB`), а для H2/H3 сохранить `H2_DATA_PAYLOAD_MAX - 3`.

- [ ] **Шаг 1: Написать падающие тесты**
  1. В `owf/tests/udp.rs`:
     - `owf_udp_concurrent_h3_dgram_send_not_blocked_by_stalled_stream_fallback` + `owf_udp_lazy_second_packet_error_closes_downlink_rx`.
     - `owf_udp_transient_resume_dial_error_preserves_resume_entry`: при транспортной ошибке/таймауте диала до `OPEN_OK` запись не теряется из `UdpResumeStore` (в отличие от `ResumeMiss`).
     - `owf_udp_post_fin_error_during_h3_dgram_select_does_not_abort_inside_select`.
  2. В `owf/tests/mod.rs`:
     - `owf_h2_stream_body_stays_cancellable_after_active_control_watch`.
     - `owf_send_chunks_coalesces_large_batches_for_h1_without_16k_splitting`.
     - `owf_redial_retries_remaining_dual_stack_addresses_and_handles_timeout`.

- [ ] **Шаг 2: Убедиться, что тесты падают**
  Run: `cargo test -p outline-transport --features test-tls owf`
  Expected: FAIL.

- [ ] **Шаг 3: Реализовать исправления**
  1. `udp.rs`:
     - Убрать длительное удержание `self.session` mutex через lock-free `Arc<ActiveOwfUdp>` (охватывающий `writer: tokio::sync::Mutex<OwfTcpWriter>`). Первоначальный lazy dial (под `dial_lock`) и `first_packet` инициализация (под коротким флагом или захватом `writer` при `!initialized`) сериализуют только первый пакет; последующие `h3_dgram` идут полностью без мьютекса.
     - На ошибке 2+ пакета (`send_udp_frame`) для lazy-сессии сбрасывать активную сессию и звать `drop(self.down_tx.lock().take())`.
     - На resume-пути `open_active_owf_udp`: если диалер/ожидание `OPEN_OK` завершилось до прихода `OPEN_OK` (сетевая ошибка/таймаут), возвращать исходный `OwfUdpResumeEntry` обратно (если в `store` не появилась более новая запись).
  2. `h2_dialer.rs:186-188`: в ветке `H2StreamControl::Active` продолжать цикл с новым `tokio::select!` (`poll` заново через helper/loop), не теряя `abort.changed()`. Также в `connect_owf_h2` распознавать `GOAWAY` на `reused` и направлять в `Step::Redial`.
  3. `h2_dialer.rs` / `h3_dialer.rs`: передавать срез `addrs` в `Step::Redial` (перебирая альтернативные IP после `stale`), ставить `tag_endpoint_unreachable_if_l4` на финальном отказе `redial`, и продолжать перебор `addrs` при таймауте пула `fresh_connect_timeout`.
  4. `codec_io.rs`:
     - Вынести `abort_stream_with_reset` из `drain_post_fin` (возвращая ошибку/причину и вызывая reset снаружи `select!` в `finish_udp_read_error`), вызывать `maybe_shrink_read_buf()` в `read_next_udp_frame_no_abort`.
     - Заменить `Bytes::copy_from_slice` на `encode_data_frame_into(slice, &mut out)` в `send_h1_chunk` и `send_h3_chunk`.
     - В `send_chunks` выбирать `batch_cap` по виду `WriterSink` (`MAX_H1_POST_PAYLOAD` для `H1`, `H2_DATA_PAYLOAD_MAX - 3` для `H2`/`H3`).
     - При `OwfFrame::Reset` в `read_chunk`/`read_next_udp_frame_no_abort` вызывать `abort_stream_no_reset()`; в `finish()` при ошибке `flush_pending_open()` делать `self.sink.take()`; в `consume_ack_prefix_with_timeout`/`consume_downlink_replay_with_timeout` вызывать `self.terminal.wait_open_sent().await`; поправить формат таймаута в `wait_for_open_ok_with_deadline` и комментарий в `retire_for_migration`.
  5. `h3_session_pool.rs:425-437`: выставлять `carrier.closed.store(true, Ordering::Release)` при завершении `driver_task`.

- [ ] **Шаг 4: Проверить и закоммитить**
  Run: `cargo test -p outline-transport --all-features && cargo clippy -p outline-transport --all-targets --no-deps -- -D warnings`

---

## Волна 2: Устойчивость `xhttp_mode_cache`, `cookie_cache`, проб `outline-uplink`, `OwfShareLink` и hardening `outline-wire`

### Задача 5: Изоляция `cookie_cache`, `xhttp_mode_cache`, `http_date`, `outline-uplink` (пробы и `owf_share_link`)

**Files:**
- Modify: `crates/outline-transport/src/owf/cookie_cache.rs:24-32,206-209`
- Modify: `crates/outline-transport/src/xhttp_mode_cache.rs:269-277`
- Modify: `crates/outline-transport/src/owf/http_date.rs:40-52`
- Modify: `crates/outline-uplink/src/owf_share_link.rs:205-210,322-350`
- Modify: `crates/outline-uplink/src/probe/{mod.rs,dns.rs}`
- Modify: `crates/outline-uplink/src/tests/owf_share_link.rs`, `crates/outline-uplink/src/probe/tests/dns.rs`

- [ ] **Шаг 1: Написать падающие тесты**
  1. `owf_cookie_cache_separates_h2_and_h3_carrier_ids`: для одинакового `id = 1` H2 и H3 получают разные `cookie_nonce`.
  2. `xhttp_mode_cache_legacy_h1_success_does_not_clear_h1_cap`: при `weighting.enabled == false` после downgrade до `XhttpH1` вызов `record_success_for(..., XhttpH1)` сохраняет кэш-ограничение `XhttpH1`.
  3. `owf_share_link_rejects_unencoded_question_or_hash_in_path_param`.
  4. `owf_probe_h1_flow_cap_with_dns_probe_preserves_transport_ok` + `owf_dns_probe_warm_timeout_closes_stale_and_preserves_downgraded_from`.

- [ ] **Шаг 2: Убедиться, что тесты падают**
  Run: `cargo test -p outline-transport owf && cargo test -p outline-uplink`
  Expected: FAIL.

- [ ] **Шаг 3: Внести исправления**
  1. `cookie_cache.rs`: добавить `carrier_family` (`OwfCookieCarrierKind::{H2, H3}` или `u8`) в `CookieCacheKey`.
  2. `xhttp_mode_cache.rs:269-277`: в `record_success_legacy` не удалять запись при `mode == max_mode` (удалять только если успех получен на более высоком ранге, или не удалять для `XhttpH1` при `max_mode == XhttpH1`, пока TTL не истечёт).
  3. `http_date.rs`: перевести `days_from_civil` и `days * 86_400` на `checked_*`, возвращая `None` при переполнении.
  4. `owf_share_link.rs:322-350`: в `validate_raw_path` отклонять неэкранированные `'?'` и `'#'`.
  5. `probe/mod.rs` + `probe/dns.rs`: унифицировать обработку `OwfH1FlowCapReached` (через `forced_transport_ok = Some(true)` даже при app-пробе); при таймауте тёплой `OWF` пробы вызывать `transport.close()`, учитывать адекватный бюджет для свежего OWF-диала и пробрасывать `downgraded_from` в результат даже при последующем провале DNS.

- [ ] **Шаг 4: Проверить и закоммитить**
  Run: `cargo test -p outline-transport --all-features && cargo test -p outline-uplink`

---

### Задача 6: Hardening `outline-wire` (`cookie.rs`, `frames.rs`, `varint.rs`, `datagram.rs`, `padding_frames.rs`, `h3_datagram.rs`)

**Files:**
- Modify: `crates/outline-wire/src/owf/cookie.rs:152-195,265-301`
- Modify: `crates/outline-wire/src/owf/frames.rs:229-231,300,321,448-450,728-745`
- Modify: `crates/outline-wire/src/varint.rs:18-30`
- Modify: `crates/outline-wire/src/owf/datagram.rs:85-95,136,153`
- Modify: `crates/outline-wire/src/padding_frames.rs:397-411`
- Modify: `crates/outline-wire/src/lib.rs:9`
- Modify: `crates/outline-wire/src/owf/tests/{cookie.rs,frames.rs,datagram.rs}`

**Важно:** В `cookie.rs` сохранить `u16` length prefix для совместимости с `v2.5` (как закреплено коммитом `09a25f97`)!

- [ ] **Шаг 1: Написать падающие тесты**
  1. `cookie.rs`: стековый разбор и игнорирование крошек `token.len() != 38` и избыточных `sid=` крошек сверх лимита (без аллокаций `Vec`); отклонение мусорного суффикса `[::1]foo` / `[::1]:abc` в `normalize_authority`.
  2. `frames.rs` / `datagram.rs`:
     - `try_encode_frame_into` возвращает `Err(OwfEncodeError::...)` вместо `debug_assert!` при `dgram_capable && !is_udp` и при varint `> MAX_VARINT`;
     - `clamp_pad_len` с `max_datagram_size = usize::MAX` и большим `pad_range` не паникует и ограничивает до `MAX_VARINT`;
     - тесты покрытия `MAX_AFTER_FIN_PAD_FRAMES`, `MeshAfterOpen`, запрещённых комбинаций флагов и неканонических varint в `OPEN`/`OPEN_OK`;
     - `try_frame_datagram_into` с `data.len() > MAX_PADDING_SEGMENT` возвращает `false` без паники.

- [ ] **Шаг 2: Убедиться, что тесты падают**
  Run: `cargo test -p outline-wire`
  Expected: FAIL.

- [ ] **Шаг 3: Внести исправления**
  1. `cookie.rs`: проверять `token.len() != 38` до декодирования, декодировать в `[u8; 28]` через `URL_SAFE_NO_PAD.decode_slice`, ограничить число проверяемых `sid`-крошек (`MAX_COOKIE_CRUMBS = 16`), поправить `normalize_authority` для `[::1]foo`/`[::1]:abc`/`host:443.`.
  2. `frames.rs` + `varint.rs` + `datagram.rs`: заменить `debug_assert!` в `try_encode_frame_into` и проверять `MAX_VARINT` с возвратом `Err`; заменить `split_to().freeze()` на `advance` для `FRAME_PAD`; проверять `cur.len() <= H2_DATA_PAYLOAD_MAX` в `pack_h2_record_with_rng`; убрать лишнюю аллокацию `to_wire_bytes()` при `d.is_empty()` в `encode_udp_frame_into`; исправить `checked_add` в `clamp_pad_len`.
  3. `padding_frames.rs`: в `try_frame_datagram_into` добавить `if data.len() > MAX_PADDING_SEGMENT { return false; }`.
  4. `lib.rs:9`: поправить комментарий `ring` → `aws-lc-rs`. (Для `h3_datagram.rs:25` проверить, не ломает ли `decode_canonical_varint` RFC 9297 клиентов — при необходимости явно документировать или согласовать с `decode_owf_h3_datagram`.)

- [ ] **Шаг 4: Проверить и закоммитить**
  Run: `cargo test -p outline-wire && cargo clippy -p outline-wire --all-targets --no-deps -- -D warnings`

---

## Волна 3: Клиенты, GUI/мобильные обёртки, документация (EN/RU) и финальная верификация

### Задача 7: Load-time валидация `owf_url`, выравнивание GUI/мобильных клиентов и актуализация документации

**Files:**
- Modify: `bins/outline-client/src/config/load/uplinks/{wire_shape.rs,fallback_resolution.rs}`
- Modify: `bins/outline-client/src/{status.rs,config/schema.rs,config/load/uplinks/source_precedence.rs}`
- Modify: `bins/outline-ui/frontend/src/features/ws/Uplinks.svelte:278`
- Modify: `bins/outline-windows/src/profile_store.rs:341-377`, `bins/outline-windows/frontend/src/App.svelte:186,263`
- Modify: `macos/Sources/OutlineProxy/Core/Models/ServerProfile.swift:123-151`, `macos/Sources/OutlineProxy/UI/MainWindowController.swift:1217`
- Modify: `android/app/src/main/java/com/outline/proxy/{MainActivity.kt,ConfigFetcher.kt,TcpOnlyConfig.kt}`
- Modify (строго попарно EN/RU):
  - `README.md` & `README.ru.md`
  - `bins/outline-client/README.md` & `bins/outline-client/README.ru.md`
  - `bins/outline-client/docs/UPLINK-CONFIGURATIONS.md` & `bins/outline-client/docs/UPLINK-CONFIGURATIONS.ru.md`
  - `bins/outline-client/AGENTS.md` & `bins/outline-server/AGENTS.md`

- [ ] **Шаг 1: Load-time валидация `owf_url` + UI/мобильные исправления**
  1. В `wire_shape.rs` / `fallback_resolution.rs`: при явном `owf_url` (без `link`) валидировать схему (`http`/`https`), непустой нормализованный путь и `?fp=` с unit-тестами.
  2. В `Uplinks.svelte:278`: обернуть `decodeURIComponent(u.pathname)` в `try/catch`.
  3. В `bins/outline-windows` (`profile_store.rs`, `App.svelte`) и `macos` (`ServerProfile.swift`, `MainWindowController.swift`) выровнять строгую валидацию `owf://` с правилами `owf_share_link.rs`, убрать `'powf'`, отображать `OWF/H2` при `security=none` по умолчанию; в `android/.../TcpOnlyConfig.kt` вырезать только `h3` из `alpn=h3,h1` (как на Windows/macOS) и поддержать переписывание `transport = "xhttp_h3"`, добавить базовую проверку `owf://` при импорте.

- [ ] **Шаг 2: Синхронизировать документацию (EN и RU одновременно)**
  1. `bins/outline-client/README.md` + `README.ru.md`: уточнить `mode_downgrade_secs` (`ss`, `vless` и `owf`).
  2. `bins/outline-client/docs/UPLINK-CONFIGURATIONS.md` + `.ru.md`: описать все строгие правила `owf://` (`:0`, дубли/неизвестные query, IP в `sni=`, `alpn=h3` + `security=none`, `base_path`, `?path=`, `?host=`).
  3. `bins/outline-client/AGENTS.md` (добавить OWF-UDP к UDP cross-node resume) и `bins/outline-server/AGENTS.md` (исправить `ring` → `aws-lc-rs`, добавить `owf` в `[[endpoint]] kind`).
  4. `README.md` + `README.ru.md` (вводный абзац про OWF и Windows-клиент), а также мелкие doc-комментарии в `status.rs`, `schema.rs`, `source_precedence.rs`.

- [ ] **Шаг 3: Прогнать полный CI-гейт на macOS и в Linux Docker + очистить debug-артефакты**
  ```bash
  cargo fmt --check -p outline-server -p outline-client -p outline-ui \
    -p outline-metrics -p outline-net -p outline-routing -p outline-transport \
    -p outline-tun -p outline-uplink -p outline-wire \
    -p shadowsocks-crypto -p socks5-proto
  cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings
  cargo test --workspace --exclude sockudo-ws --exclude outline-windows
  RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test 'e2e_*' -- --test-threads=1
  cargo check -p outline-server --no-default-features
  cargo check -p outline-client --no-default-features
  cargo check -p outline-ui --no-default-features
  (cd android/rust && cargo fmt --check && cargo clippy --no-deps -- -D warnings)
  .github/scripts/check-served-key-path.sh
  ```
  Плюс прогон Linux-тестов в Docker (`rust:bookworm` + `cmake` + `zig 0.15.1` с `CARGO_TARGET_DIR=/tmp/target`) и удаление промежуточного `target/debug` (а после финального `git push` по команде владельца — `cargo clean`).
