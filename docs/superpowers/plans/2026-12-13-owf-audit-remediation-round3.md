# План исправлений по итогам проверки коммитов 12–13 декабря (OWF Раунд 3, TDD)

> **Для исполняющей сессии:** ОБЯЗАТЕЛЬНЫЙ СУБ-СКИЛЛ: используй `superpowers:subagent-driven-development` (рекомендуется) или `superpowers:executing-plans` в строгом цикле **TDD (`superpowers:test-driven-development`)**: **RED** (падающий тест) → **Verify RED** (убедиться, что тест падает именно по нужной причине) → **GREEN** (минимальный фикс) → **Verify GREEN** (прогон тестов) → **REFACTOR** (при необходимости) → **Commit**. Отмечай шаги чекбоксами `- [ ]`.

**Цель:** Устранить все 5 критичных/серьёзных проблем и подтверждённые средние недоделки, выявленные при ревью коммитов `60e56818..e4b6c3db` (OWF Раунды 1–2 и пост-релизный `e4b6c3db`), строго через RED→GREEN TDD без регрессий.

**Архитектура:** Исправления разделены на 6 независимых задач по границам крейтов (`outline-uplink` → `outline-server/mesh_relay` → `outline-transport` → `outline-server/owf` → `outline-wire` + `outline-client`) и финальную задачу полного CI-гейта. Каждая задача имеет собственный TDD-цикл и собственный атомарный коммит.

**Стек:** Rust Edition 2024, Tokio, `outline-wire`, `outline-transport`, `outline-uplink`, `outline-server`, `outline-client`.

## Global Constraints

- **Железное правило TDD:** никакой production-код не пишется до того, как новый тест написан и подтверждённо упал (RED) по ожидаемой причине.
- **Расположение тестов:** только в подкаталогах `tests/` рядом с модулем (`<dir>/tests/<basename>.rs`), **без** inline `#[cfg(test)] mod tests {}`.
- **Чистота рабочего дерева:** в рабочем дереве могут находиться параллельные незакоммиченные правки (в частности, по `owf-device-id-tracking`). Коммитить строго через `git commit -- <exact paths>`, не делать `git add -A` и не трогать чужие файлы.
- **Форматирование и `vendor/*`:** не запускать `cargo fmt --all` на `vendor/*`; для проверки использовать явный список пакетов из `AGENTS.md`.
- **Без `panic = "abort"` в data plane:** не добавлять `.unwrap()`/`.expect()` на сетевых/протокольных данных.
- **Очистка артефактов:** после проверок и тестов каждой задачи подчищать `target/debug/`, после финального `git push` — `cargo clean`.
- **Язык:** план и отчёты на русском, код/комментарии/коммиты на английском.

---

## Волна 1: Критичные и серьёзные проблемы

### Задача 1: Активировать warm probe slots для OWF в `UplinkManager` и исправить `owf_carrier_confirmed` при non-2xx/3xx ответе

**Files:**
- Modify: `crates/outline-uplink/src/manager/probe/scheduler.rs:352-368`
- Modify: `crates/outline-uplink/src/probe/http.rs:89-165`
- Modify: `crates/outline-uplink/src/manager/probe/warm_tcp.rs:13-17`
- Test: `crates/outline-uplink/src/manager/probe/tests/scheduler.rs`
- Test: `crates/outline-uplink/src/probe/tests/http.rs`

**Interfaces:**
- Produces: `pub(super) fn uplink_uses_warm_probe_slots(transport: crate::config::UplinkTransport) -> bool` в `crates/outline-uplink/src/manager/probe/scheduler.rs` (возвращает `true` для `Vless`, `Ss`, `Owf`).
- Consumes: `owf_carrier_confirmed: Option<Arc<AtomicBool>>` в `crates/outline-uplink/src/probe/http.rs::run_http_probe`.

- [ ] **Шаг 1 (RED): Написать падающий тест для `scheduler.rs`**

В `crates/outline-uplink/src/manager/probe/tests/scheduler.rs` добавить тест:

```rust
#[test]
fn owf_uplink_receives_warm_probe_slots_in_scheduler() {
    assert!(super::uplink_uses_warm_probe_slots(
        crate::config::UplinkTransport::Vless
    ));
    assert!(super::uplink_uses_warm_probe_slots(
        crate::config::UplinkTransport::Ss
    ));
    assert!(super::uplink_uses_warm_probe_slots(
        crate::config::UplinkTransport::Owf
    ));
}
```

- [ ] **Шаг 2 (RED): Написать падающий тест для `probe/http.rs`**

В `crates/outline-uplink/src/probe/tests/http.rs` (используя существующий тестовый харнесс для OWF warm TCP probe в этом файле) добавить тест `owf_warm_tcp_probe_non_2xx_response_still_confirms_carrier`:
- Подготовить тёплый слот `WarmTcpProbe::Owf` поверх mock/loopback HTTP-сервера, который отвечает `HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n`.
- Вызвать `run_http_probe(..., Some(&warm_slot), Some(Arc::clone(&carrier_confirmed)))`.
- Проверить:
  - проба вернула `Err(...)` или `status_ok == false` (HTTP 500 не считается 2xx/3xx);
  - `carrier_confirmed.load(Ordering::Acquire)` равен **`true`** (потому что HTTP-ответ дошёл по живому тёплому OWF-носителю).

- [ ] **Шаг 3 (Verify RED): Убедиться, что оба теста падают**

Run:
```bash
cargo test -p outline-uplink --lib owf_uplink_receives_warm_probe_slots_in_scheduler
cargo test -p outline-uplink --lib owf_warm_tcp_probe_non_2xx_response_still_confirms_carrier
```
Expected:
- Первый тест падает с ошибкой компиляции (функция ещё не выделена) или `assertion failed` если выделить со старым `matches!`.
- Второй тест падает на `assert!(carrier_confirmed.load(Ordering::Acquire))` (получено `false`).

- [ ] **Шаг 4 (GREEN): Внести минимальные исправления**

1. В `crates/outline-uplink/src/manager/probe/scheduler.rs:352-368`:
```rust
pub(super) fn uplink_uses_warm_probe_slots(transport: crate::config::UplinkTransport) -> bool {
    matches!(
        transport,
        crate::config::UplinkTransport::Vless
            | crate::config::UplinkTransport::Ss
            | crate::config::UplinkTransport::Owf,
    )
}
```
И заменить `if matches!(uplink.transport, ...)` на `if uplink_uses_warm_probe_slots(uplink.transport)`. Обновить комментарий над блоком и в `crates/outline-uplink/src/manager/probe/warm_tcp.rs:15`.

2. В `crates/outline-uplink/src/probe/http.rs` сразу после `let mut result = exchange_http_probe(...).await;` (перед блоком `if result.is_err() && !dialed_fresh`):
```rust
    if result.is_ok()
        && !dialed_fresh
        && let Some(flag) = owf_carrier_confirmed.as_ref()
    {
        flag.store(true, Ordering::Release);
    }
```

- [ ] **Шаг 5 (Verify GREEN): Прогнать тесты и подчистить debug-артефакты**

Run:
```bash
cargo test -p outline-uplink --lib probe
```
Expected: PASS (все тесты `probe`, включая оба новых).

- [ ] **Шаг 6 (Commit):**
```bash
git commit -m "fix(uplink): enable OWF warm probe slots in scheduler and confirm carrier on warm non-2xx HTTP" -- \
  crates/outline-uplink/src/manager/probe/scheduler.rs \
  crates/outline-uplink/src/manager/probe/warm_tcp.rs \
  crates/outline-uplink/src/manager/probe/tests/scheduler.rs \
  crates/outline-uplink/src/probe/http.rs \
  crates/outline-uplink/src/probe/tests/http.rs
```

---

### Задача 2: Исправить протокольный рассинхрон и потерю resume в `splice_owf_udp.rs`

**Files:**
- Modify: `bins/outline-server/src/server/transport/mesh_relay/splice_owf_udp.rs:558-566,604-610,633-660`
- Test: `bins/outline-server/src/server/transport/mesh_relay/tests/owf_mesh.rs`

**Interfaces:**
- Контракт `splice_owf_udp_home` (`is_resume == true`): после отправки `OwfMeshReply::ResumeUdpHit` `home` читает **1 байт** (`read_resume_open_ok_ack`: `0u8` = `NotDelivered`, `1u8` = `Delivered`).
- Контракт `relay_owf_udp_via_mesh` после отправки `OPEN_OK`: сбой mesh QUIC-потока завершает клиентский sink без `OwfFrame::Reset` (`CarrierBroken`), сохраняя возможность client-side resume.

- [ ] **Шаг 1 (RED): Написать два падающих теста в `owf_mesh.rs`**

В `bins/outline-server/src/server/transport/mesh_relay/tests/owf_mesh.rs` добавить:
1. `owf_mesh_udp_resume_pre_open_abort_sends_single_byte_nack`:
   - Смоделировать вызов `relay_owf_udp_via_mesh` в режиме `OwfUdpEdgeMode::Resume`, где клиентский uplink обрывается/присылает невалидный фрейм во время `await_with_pre_open_uplink` (пока `home` задерживает `ResumeUdpHit`).
   - Прочитать всё, что edge записал в `mesh_send` (до `FIN`).
   - Проверить `assert_eq!(written_after_header, &[0u8])` (ровно 1 байт `NotDelivered`, а не 5 байт `[0, 0, 0, 0, 5]`).
2. `owf_mesh_udp_initial_packet_mesh_write_failure_after_open_ok_omits_reset`:
   - Смоделировать `relay_owf_udp_via_mesh` с непустым `initial_udps`, где `home` отвечает `FreshOk` и сразу закрывает/сбрасывает свой recv-поток (`stop_sending`), так что запись `initial_udps` в `mesh_send` падает после отправки `OPEN_OK`.
   - Прочитать фреймы из клиентского downlink sink: первым должен прийти `OwfFrame::OpenOk`, далее — чистый EOF **без** `OwfFrame::Reset(UpstreamReset)`.

- [ ] **Шаг 2 (Verify RED): Убедиться, что оба теста падают**

Run:
```bash
cargo test -p outline-server --lib owf_mesh_udp_resume_pre_open_abort_sends_single_byte_nack
cargo test -p outline-server --lib owf_mesh_udp_initial_packet_mesh_write_failure_after_open_ok_omits_reset
```
Expected:
- Первый тест падает: получено `[0, 0, 0, 0, 5]` вместо `[0]`.
- Второй тест падает: получен `OwfFrame::Reset(UpstreamReset)` вместо EOF.

- [ ] **Шаг 3 (GREEN): Внести минимальные исправления в `splice_owf_udp.rs`**

1. На строках `558-566` (ветка `OwfUdpEdgeMode::Resume`, `Err(err)` из `await_with_pre_open_uplink`):
```rust
                Err(err) => {
                    let _ = mesh_send.write_all(&[0u8]).await;
                    let _ = mesh_send.finish();
                    finish_pre_open_await_error(sink, err).await;
                    return;
                },
```
2. На строках `604-609`: заменить `.expect("OPEN_OK fits within MAX_FRAME_LEN")` на:
```rust
    let Ok(init_records) = OwfFrameEncoder::pack_h2_frames(
        &[open_ok],
        outline_wire::owf::H2_DATA_PAYLOAD_MAX,
        draw_owf_pad_len(),
    ) else {
        if is_resume {
            let _ = mesh_send.write_all(&[0u8]).await;
        } else {
            let _ =
                write_owf_mesh_udp_control(&mut mesh_send, OWF_MESH_UDP_TAG_RESET, budget).await;
        }
        let _ = mesh_send.finish();
        sink.finish().await;
        return;
    };
```
3. На строках `633-660` (ошибки записи `initial_udps` и `client_fin` в `mesh_send` после `OPEN_OK`): заменить `send_reset_and_finish(sink, OwfResetCode::UpstreamReset).await;` на:
```rust
            let _ = mesh_send.finish();
            sink.finish().await;
            return;
```

- [ ] **Шаг 4 (Verify GREEN): Прогнать тесты**

Run:
```bash
cargo test -p outline-server --lib owf_mesh
```
Expected: PASS.

- [ ] **Шаг 5 (Commit):**
```bash
git commit -m "fix(owf-server): send 1-byte resume nack on pre-open abort and preserve resume on mesh write failure" -- \
  bins/outline-server/src/server/transport/mesh_relay/splice_owf_udp.rs \
  bins/outline-server/src/server/transport/mesh_relay/tests/owf_mesh.rs
```

---

### Задача 3: Продолжать перебор dual-stack `addrs` при таймауте пула `fresh_connect_timeout` в OWF H2/H3

**Files:**
- Modify: `crates/outline-transport/src/owf/h2_pool.rs:293-303`
- Modify: `crates/outline-transport/src/h3_session_pool.rs:364-393`
- Modify: `crates/outline-transport/src/owf/h2_dialer.rs:318-391,412-441`
- Modify: `crates/outline-transport/src/owf/h3_dialer.rs:300-375,395-430`
- Test: `crates/outline-transport/src/owf/tests/mod.rs`
- Test: `crates/outline-transport/src/owf/tests/h3_pool.rs`

**Interfaces:**
- Ошибки таймаута `fresh_connect_timeout()` в `h2_pool::dial` и `h3_session_pool::dial` должны быть обёрнуты в `crate::L4ConnectError` (`.context(crate::L4ConnectError)`), чтобы цикл по `addrs` в `h2_dialer.rs` / `h3_dialer.rs` переходил к следующему адресу.
- Внешний бюджет `timeout` в `h2_dialer.rs` / `h3_dialer.rs` не должен совпадать с одиночным `fresh_connect_timeout()` при `addrs.len() > 1`: вынести чистый helper `pub(super) fn dual_stack_dial_budget(per_addr: Duration, addr_count: usize) -> Duration` (`per_addr * addr_count.clamp(1, 4) as u32`).

- [ ] **Шаг 1 (RED): Написать падающие тесты**

1. В `crates/outline-transport/src/owf/tests/mod.rs`:
   - `owf_h2_pool_timeout_is_tagged_as_l4_connect_error`: с переопределённым коротким `fresh_connect_timeout` (или подключением к не отвечающему локальному/blackhole сокету с `set_fresh_connect_timeout_for_test` если есть, иначе mock/тестовый listener, который принимает TCP но не завершает TLS/H2 handshake) проверить, что ошибка `h2_pool::acquire` содержит `find_typed::<crate::L4ConnectError>(&err).is_some()`.
   - `dual_stack_dial_budget_scales_for_multiple_addresses`: проверить, что для `addr_count == 2` бюджет строго больше `per_addr` (и ограничен сверху `4 * per_addr`).
2. В `crates/outline-transport/src/owf/tests/h3_pool.rs`:
   - `owf_h3_pool_timeout_is_tagged_as_l4_connect_error`: аналогичная проверка для `h3_session_pool::acquire` на молчащем UDP-сокете (который не отвечает на QUIC Initial).

- [ ] **Шаг 2 (Verify RED): Убедиться, что тесты падают**

Run:
```bash
cargo test -p outline-transport --lib owf_h2_pool_timeout_is_tagged_as_l4_connect_error
cargo test -p outline-transport --lib owf_h3_pool_timeout_is_tagged_as_l4_connect_error
```
Expected: FAIL (`find_typed::<L4ConnectError>(&err)` возвращает `None`).

- [ ] **Шаг 3 (GREEN): Внести минимальные исправления**

1. В `crates/outline-transport/src/owf/h2_pool.rs:298-303`:
```rust
    .map_err(|_| {
        anyhow::anyhow!(
            "OWF h2 fresh connect timed out after {}s to {server_addr}",
            fresh_connect_timeout().as_secs()
        )
        .context(crate::L4ConnectError)
    })??;
```
2. В `crates/outline-transport/src/h3_session_pool.rs:387-393`:
```rust
            .map_err(|_| {
                anyhow!(
                    "{} fresh connect timed out after {}s to {server_addr}",
                    self.policy.conn_life_mode,
                    fresh_connect_timeout().as_secs()
                )
                .context(crate::L4ConnectError)
            })??;
```
3. В `h2_dialer.rs` и `h3_dialer.rs`:
   - В `first` и `retry` использовать `timeout(dual_stack_dial_budget(fresh_connect_timeout(), addrs_len), ...)` (где `addrs` резолвится до `first`, чтобы знать `addrs.len()`, либо использовать `MAX_DUAL_STACK_BUDGET = fresh_connect_timeout() * 2` для типового v6+v4, и `addrs.len().clamp(1, 4)` после DNS).

- [ ] **Шаг 4 (Verify GREEN): Прогнать тесты**

Run:
```bash
cargo test -p outline-transport --lib owf
```
Expected: PASS.

- [ ] **Шаг 5 (Commit):**
```bash
git commit -m "fix(owf-transport): tag pool connect timeouts as L4ConnectError and scale dual-stack dial budget" -- \
  crates/outline-transport/src/owf/h2_pool.rs \
  crates/outline-transport/src/h3_session_pool.rs \
  crates/outline-transport/src/owf/h2_dialer.rs \
  crates/outline-transport/src/owf/h3_dialer.rs \
  crates/outline-transport/src/owf/tests/mod.rs \
  crates/outline-transport/src/owf/tests/h3_pool.rs
```

---

## Волна 2: Средние баги, конкурентность и edge cases

### Задача 4: Гонка `OwfUdpTransport::close()`, сброс `down_tx` на `terminal` и legacy H2 cap в `xhttp_mode_cache`

**Files:**
- Modify: `crates/outline-transport/src/owf/udp.rs:262-302`
- Modify: `crates/outline-transport/src/xhttp_mode_cache.rs:267-278`
- Test: `crates/outline-transport/src/owf/tests/udp.rs`
- Test: `crates/outline-transport/src/tests/xhttp_mode_cache.rs`

- [ ] **Шаг 1 (RED): Написать 3 падающих теста**

1. В `crates/outline-transport/src/owf/tests/udp.rs`:
   - `owf_udp_close_during_lazy_dial_does_not_leak_session`: запустить ленивый `send_packet` на медленный/блокируемый mock-сервер, вызвать `transport.close().await` пока `dial_lazy` в полёте, затем отпустить сервер; проверить, что `send_packet` вернул `WsClosed` и `transport.test_has_active_session()` (или повторная проверка состояния) равна `false`, а соединение закрыто.
   - `owf_udp_terminal_send_drops_down_tx_for_reader_eof`: установить `active.terminal`, завершить `reader_task`, вызвать `send_packet` (получит ошибку) и проверить, что `read_packet()` немедленно получает EOF (а `test_clone_down_tx().is_none()`).
2. В `crates/outline-transport/src/tests/xhttp_mode_cache.rs`:
   - `legacy_record_success_at_h2_preserves_h2_downgrade_cap_until_ttl`: записать `record_downgrade(ns, url, XhttpH2)` при `weighting.enabled = false`, вызвать `record_success(ns, url, XhttpH2)` и проверить, что `effective_mode(ns, url, XhttpH3)` всё ещё равен `XhttpH2` (cap не сброшен), а после `record_success(ns, url, XhttpH3)` — cap снят и возвращается `XhttpH3`.

- [ ] **Шаг 2 (Verify RED): Убедиться, что тесты падают**

Run:
```bash
cargo test -p outline-transport --lib owf_udp_close_during_lazy_dial_does_not_leak_session
cargo test -p outline-transport --lib owf_udp_terminal_send_drops_down_tx_for_reader_eof
cargo test -p outline-transport --lib legacy_record_success_at_h2_preserves_h2_downgrade_cap_until_ttl
```
Expected: все 3 FAIL.

- [ ] **Шаг 3 (GREEN): Внести минимальные исправления**

1. В `crates/outline-transport/src/owf/udp.rs:276-279`:
```rust
        let active = Arc::new(self.dial_lazy(cfg).await?);
        let closed = {
            let mut slot = self.session.lock();
            if self.closed.load(Ordering::Acquire) {
                true
            } else {
                *slot = Some(Arc::clone(&active));
                false
            }
        };
        if closed {
            let mut writer = active.writer.lock().await;
            writer.abort_without_open().await;
            bail!(WsClosed);
        }
        Ok(active)
```
2. В `crates/outline-transport/src/owf/udp.rs:295-301`: добавить `drop(self.down_tx.lock().take());` рядом с `self.clear_session_if_same(&active);`.
3. В `crates/outline-transport/src/xhttp_mode_cache.rs:269-278`: заменить условие `rank(succeeded) >= rank(entry.max_mode) && !(succeeded == TransportMode::XhttpH1 && entry.max_mode == TransportMode::XhttpH1)` на строгое `rank(succeeded) > rank(entry.max_mode)` (убедиться, что существующие тесты в `xhttp_mode_cache.rs` согласованы с этим правилом).

- [ ] **Шаг 4 (Verify GREEN): Прогнать тесты**

Run:
```bash
cargo test -p outline-transport --lib owf::tests::udp
cargo test -p outline-transport --lib xhttp_mode_cache
```
Expected: PASS.

- [ ] **Шаг 5 (Commit):**
```bash
git commit -m "fix(transport): close OWF UDP session raced with lazy dial, drop down_tx on terminal, and preserve legacy H2 cap" -- \
  crates/outline-transport/src/owf/udp.rs \
  crates/outline-transport/src/owf/tests/udp.rs \
  crates/outline-transport/src/xhttp_mode_cache.rs \
  crates/outline-transport/src/tests/xhttp_mode_cache.rs
```

---

### Задача 5: Серверные пробелы data plane (`relay_udp.rs`, `splice_owf_tcp.rs`, shrink `uplink_buf`/`mesh_buf`)

**Files:**
- Modify: `bins/outline-server/src/server/transport/mesh_relay/splice_owf_tcp.rs:712-758`
- Modify: `bins/outline-server/src/server/transport/owf/relay_udp.rs:180-243,823-865`
- Modify: `bins/outline-server/src/server/transport/owf/relay_tcp.rs` (helper `maybe_shrink_buf`)
- Modify: `bins/outline-server/src/server/transport/mesh_relay/splice_owf_udp.rs` (shrink `mesh_buf`/`uplink_buf`)
- Test: `bins/outline-server/src/server/tests/owf.rs`
- Test: `bins/outline-server/src/server/transport/mesh_relay/tests/owf_mesh.rs`

- [ ] **Шаг 1 (RED): Написать падающие тесты**

1. В `bins/outline-server/src/server/tests/owf.rs`:
   - `owf_udp_open_domain_and_fin_in_same_chunk_delivers_packet`: отправить в одном чанке `OPEN` + `UDP(TargetAddr::Domain("localhost", echo_port), payload)` + `FIN` на OWF UDP relay и проверить, что echo-сокет действительно получил `payload` до завершения relay.
2. В `bins/outline-server/src/server/transport/mesh_relay/tests/owf_mesh.rs`:
   - `owf_mesh_tcp_resume_cancels_promptly_when_client_drops`: запустить `relay_owf_tcp_resume_via_mesh` с зависшим `home` (не отвечающим на `read_owf_mesh_reply`), оборвать клиентский `uplink`, и проверить, что задача завершается за `< 500ms` (а не ждёт `ack_wait`).

- [ ] **Шаг 2 (Verify RED): Убедиться, что оба теста падают**

Run:
```bash
cargo test -p outline-server --lib owf_udp_open_domain_and_fin_in_same_chunk_delivers_packet
cargo test -p outline-server --lib owf_mesh_tcp_resume_cancels_promptly_when_client_drops
```
Expected: оба FAIL.

- [ ] **Шаг 3 (GREEN): Внести минимальные исправления**

1. В `bins/outline-server/src/server/transport/owf/relay_udp.rs`:
   - В `run_owf_udp_session` на ветке `if client_fin` перед выходом дождаться завершения всех in-flight задач `resolve_queue` (`while let Some(...) = resolve_queue.recv().await { ... }`, когда очередь активна, закрыв внутренний tx или отслеживая счётчик `pending > 0`).
   - В ветке `resolve_queue.recv()` (L855-861) при `dgram_ok` инкрементировать `record_udp_h3_datagram_fallback("up", ...)`, аналогично literal IP.
   - В `UdpResolveQueue::dispatch`: если у `DnsCache` есть синхронный cache-lookup, использовать его без `tokio::spawn` на cache-hit.
2. В `bins/outline-server/src/server/transport/mesh_relay/splice_owf_tcp.rs:712-758`:
   - Обернуть ожидание `read_owf_mesh_reply` в `await_with_pre_open_uplink`, аналогично `relay_owf_tcp_fresh_via_mesh`.
3. Добавить общий helper `pub(crate) fn maybe_shrink_buf(buf: &mut BytesMut)` (`if buf.is_empty() && buf.capacity() > 64 * 1024 { *buf = BytesMut::new(); }`) и вызывать его после циклов декодирования в `relay_tcp.rs`, `relay_udp.rs`, `splice_owf_tcp.rs`, `splice_owf_udp.rs`.

- [ ] **Шаг 4 (Verify GREEN): Прогнать тесты**

Run:
```bash
cargo test -p outline-server --lib owf
```
Expected: PASS.

- [ ] **Шаг 5 (Commit):**
```bash
git commit -m "fix(owf-server): drain pending UDP domain resolves on client_fin, cancel TCP resume on drop, and shrink peak buffers" -- \
  bins/outline-server/src/server/transport/owf/relay_udp.rs \
  bins/outline-server/src/server/transport/owf/relay_tcp.rs \
  bins/outline-server/src/server/transport/mesh_relay/splice_owf_tcp.rs \
  bins/outline-server/src/server/transport/mesh_relay/splice_owf_udp.rs \
  bins/outline-server/src/server/tests/owf.rs \
  bins/outline-server/src/server/transport/mesh_relay/tests/owf_mesh.rs
```

---

### Задача 6: Валидация `:0` в `validate_owf_dial_url`, чистка `OwfDecodeError` и устаревших комментариев

**Files:**
- Modify: `bins/outline-client/src/config/load/uplinks/wire_shape.rs:141-165`
- Modify: `crates/outline-wire/src/owf/frames.rs:220-235`
- Modify: `crates/outline-transport/src/owf/codec_io.rs:694-702`
- Modify: `bins/outline-client/src/config/load/uplinks/source_precedence.rs:38-44`
- Modify: `bins/outline-client/src/config/schema.rs:48-55,470-478`
- Test: `bins/outline-client/src/config/load/uplinks/tests/mod.rs`

- [ ] **Шаг 1 (RED): Написать падающий тест для `:0` в `validate_owf_dial_url`**

В `bins/outline-client/src/config/load/uplinks/tests/mod.rs` добавить тест `explicit_owf_url_rejects_port_zero`:
- Загрузить минимальный TOML конфиг uplink с `transport = "owf"`, `owf_url = "https://example.com:0/api/v1/sync"`, валидным `owf_secret`.
- Проверить `assert!(err.to_string().contains("port"))` (загрузка должна завершиться ошибкой).

- [ ] **Шаг 2 (Verify RED): Убедиться, что тест падает**

Run:
```bash
cargo test -p outline-client --lib explicit_owf_url_rejects_port_zero
```
Expected: FAIL (конфиг с портом `:0` принят без ошибки).

- [ ] **Шаг 3 (GREEN): Внести минимальные исправления**

1. В `validate_owf_dial_url` (`bins/outline-client/src/config/load/uplinks/wire_shape.rs`):
```rust
    if url.port() == Some(0) {
        bail!("{context}: `owf_url` port must be in 1..=65535");
    }
```
2. В `crates/outline-wire/src/owf/frames.rs`: удалить 3 неиспользуемых варианта `OwfDecodeError`: `DgramCapableRequiresUdp`, `VarintOutOfRange(u64)`, `H2RecordTooLarge(usize)` (предварительно убедившись через `ast-grep` / `cargo check --workspace`, что на них нет `match`-веток в тестах или коде).
3. Обновить устаревшие комментарии:
   - `crates/outline-transport/src/owf/codec_io.rs:694-699` (заменить упоминание `frame_tx` в `OwfTcpReader` на `abort_tx` / `watch::Sender<H2StreamControl>`);
   - `bins/outline-client/src/config/load/uplinks/source_precedence.rs:40` (`/// Optional share-link URI (`owf://`, `vless://`, or `ss://`).`);
   - `bins/outline-client/src/config/schema.rs:50,474` (добавить `"OWF share-link URIs"` в ссылки).

- [ ] **Шаг 4 (Verify GREEN): Прогнать тесты**

Run:
```bash
cargo test -p outline-wire --lib
cargo test -p outline-client --lib explicit_owf_url_rejects_port_zero
```
Expected: PASS.

- [ ] **Шаг 5 (Commit):**
```bash
git commit -m "fix(wire,client): reject port 0 in owf_url, drop dead OwfDecodeError variants, and sync comments" -- \
  bins/outline-client/src/config/load/uplinks/wire_shape.rs \
  bins/outline-client/src/config/load/uplinks/tests/mod.rs \
  crates/outline-wire/src/owf/frames.rs \
  crates/outline-transport/src/owf/codec_io.rs \
  bins/outline-client/src/config/load/uplinks/source_precedence.rs \
  bins/outline-client/src/config/schema.rs
```

---

## Волна 3: Полный CI-гейт и очистка

### Задача 7: Прогон CI-гейта, e2e-тестов и очистка артефактов

- [ ] **Шаг 1: Прогнать полный CI-гейт из `AGENTS.md`**

```bash
cargo fmt --check -p outline-server -p outline-client -p outline-ui \
  -p outline-metrics -p outline-net -p outline-routing -p outline-transport \
  -p outline-tun -p outline-uplink -p outline-wire \
  -p shadowsocks-crypto -p socks5-proto
cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings
cargo test --workspace --exclude sockudo-ws --exclude outline-windows
RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test 'e2e_*' -- --test-threads=1
(cd android/rust && cargo fmt --check && cargo clippy --no-deps -- -D warnings)
cargo check -p outline-server --no-default-features
cargo check -p outline-client --no-default-features
```

- [ ] **Шаг 2: Подчистить промежуточные debug-артефакты**

```bash
rm -rf target/debug android/rust/target/debug
```
(А после финального `git push` — `cargo clean` и проверка статуса CI через `gh run list`.)

---

## Вне рамок этого плана (опционально отдельной задачей)

- Выравнивание глубокой UI-валидации `owf://` в Android (`ServerProfile.kt`), Windows (`profile_store.rs`, `App.svelte`) и macOS (`ServerProfile.swift`, `MainWindowController.swift`) по параметрам `?host=`/`?cookie=` и cleartext `owf_url = "http://..."` (Rust-ядро уже валидирует строго).
- Удаление неиспользуемых `vless_ws_uri` / `ss_ws_uri` в `access-keys/uri.py`.
