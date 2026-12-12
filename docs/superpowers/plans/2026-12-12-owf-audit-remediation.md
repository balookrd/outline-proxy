# План устранения архитектурных, кодовых и производительных проблем протокола `OWF`

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Устранить все критические, высокие и средние дефекты, выявленные при полном аудите протокола `OWF` (версия `v2.5`): закрыть DoS-векторы (`PAD(0)` CPU-DoS, `O(users × candidates)` BLAKE3-амплификацию, безлимитный `collect()` на H1, DNS HoL в серверном UDP-релее), устранить падение всего QUIC/H3-соединения при отмене `send_data` и обрыв всей UDP-сессии при одном oversize-пакете, починить H2 `abort_tx`/`frame_tx`/пулы/пробы/round-trip `owf://`/валидацию Control API, перевести горячие очереди и буферы на `CarrierQueue` и `RelayReadBuf`, убрать лишние `memcpy`/аллокации и декомпозировать перегруженные модули.

**Architecture:** Работы разбиты на 3 последовательные волны снизу вверх по слоям workspace (`outline-wire` → `outline-transport` → `outline-uplink` → `outline-server`), где каждая волна завершается прогоном тестов и коммитом. Внутри задач соблюдается TDD: сначала пишется падающий unit/интеграционный тест в каталоге `tests/`, затем минимальная чистая реализация без дублирования, затем прогон тестов и `clippy`. Все изменения на проводе сохраняют совместимость `v2.5` для штатных клиентов (остаётся та же раскладка `Cookie`, `accept_tag`, TLV `0x00..=0x06`, `OPEN`/`OPEN_OK`, H3 `DATAGRAM`).

**Tech Stack:** Rust 2024, Tokio, `axum` / `hyper` (HTTP/1.1, HTTP/2), `quinn` + vendored `h3` (HTTP/3), `blake3`, `subtle`, `lru`, `bytes`, `rand`, `url`.

## Global Constraints

- Язык общения, планов и комментариев к задачам — русский; код, коммиты и EN-документация — английский; в русских текстах для `carrier` и `gate` запрещены кальки («карьер», «ворота»).
- Единый `CryptoProvider` для `rustls` — только `aws-lc-rs`; `ring` запрещён.
- Прямые обращения к патчам `vendor/*` разрешены только через `crates/outline-transport/src/{h3/vendored.rs,quic/vendored.rs,tls_vendored.rs,hyper_vendored.rs}` и `bins/outline-server/src/server/h3/vendored.rs`. Не прогонять `cargo fmt` на `vendor/*`.
- Тесты размещать строго в подкаталогах `tests/` рядом с модулями (`<dir>/tests/<basename>.rs`), без inline `#[cfg(test)] mod tests {}`.
- Каждый `unsafe`-блок (если появится) обязан сопровождаться конкретным комментарием `// SAFETY:`.
- При обновлении пользовательского поведения или параметров конфига/share-link синхронно обновлять EN и RU документацию (`*.md` и `*.ru.md`).
- Всегда выполнять чистку промежуточных debug-артефактов после проверок и `cargo clean` после финального `git push`; `Linux`-специфику проверять в Docker до коммита.
- Выкатка на хосты парка запрещена без явной команды владельца.

---

## Карта затрагиваемых файлов и связей

### Волна 1 — Критические дефекты безопасности и устойчивости (Задачи 1–3)
- `crates/outline-wire/src/owf/mod.rs`, `frames.rs`, `cookie.rs`, `tests/{frames.rs,cookie.rs}` — запрет `PAD(0)`, учёт `header_len` + счётчика кадров в `BeforeOpen`/`AfterFin`, `MAX_COOKIE_CANDIDATES = 4`, замена `assert!`/`expect` на `Result<_, OwfEncodeError>`.
- `crates/outline-transport/src/owf/{tcp.rs,udp.rs,h1.rs}`, `crates/outline-transport/src/owf/tests/{mod.rs,udp.rs}` — `guard.take()` для `H3SendHalf`, сохранение `ActiveOwfUdp` на `OversizedUdpDatagram`, `http_body_util::Limited` + проверка ошибки тела в `owf/h1.rs::send_post`.
- `bins/outline-server/src/server/transport/owf/{relay_tcp.rs,relay_udp.rs}`, `bins/outline-server/src/server/transport/mesh_relay/{splice_owf_tcp.rs,splice_owf_udp.rs}`, `bins/outline-server/src/server/tests/owf.rs` — неблокирующий DNS-резолв пакетов в UDP relay без заморозки `tokio::select!`, отмена `connect_tcp_target`/`read_owf_mesh_reply` по `uplink`/`shutdown`, корректный `OwfResetCode` / `CarrierBroken` в `splice_owf_udp.rs`.

### Волна 2 — Надёжность H2/H3, пулы, пробы, `Cookie`, `OwfShareLink` и Control API (Задачи 4–6)
- `crates/outline-transport/src/owf/{tcp.rs,udp.rs,h1.rs,cookie_cache.rs}`, `crates/outline-transport/src/owf/tests/{mod.rs,udp.rs}` — фикс `biased` `select!` и второго `frame_tx` на H2; таймаут `drain_post_fin`; старт `OPEN_OK_TIMEOUT` после отправки `OPEN` и сохранение `pending_open`/`OwfCarrierBroken`; буферизация ранних H3-датаграмм и атомарная работа с `ResumeCache`; изоляция `OwfCookieCache` (без кэширования на H1/`security=none`, per-session/per-carrier ключ на H2/H3).
- `crates/outline-transport/src/owf/{h2_pool.rs,h3_pool.rs,tcp.rs,h1.rs}`, `crates/outline-transport/src/{h3_session_pool.rs,shared_cache.rs,lib.rs,xhttp_mode_cache.rs}` — обработка `GOAWAY` на H3 и `is_alive()` на H2; перевыбор слота после `connect_lock`; отдельный `owf_mode_cache` / `EndpointUnreachable` / перебор dual-stack адресов; `gc()` для `ConnectLocks` и `H1_FLOW_SEMAPHORES` (`+ dscp`); параллельный TLS-диал `GET + POST` в `owf/h1.rs`.
- `crates/outline-uplink/src/probe/{mod.rs,dns.rs}`, `crates/outline-uplink/src/owf_share_link.rs`, `crates/outline-wire/src/owf/{cookie.rs,frames.rs,datagram.rs}`, `crates/outline-wire/src/varint.rs`, `bins/outline-server/src/server/transport/owf/{h2_axum.rs,h3.rs}`, `bins/outline-server/src/server/control/handlers.rs` — фикс `warm_udp` / `owf_carrier_flag` в пробах; round-trip `OwfShareLink` без double-decode и строгая валидация query/SNI/порта; лимит `max_relay_tasks` на `owf_h2`/`owf_h3`; проверка `path` для `kind = "owf"` в Control API; `subtle::ConstantTimeEq` и `u64` длина в `cookie.rs`; роли `Client`/`Server`, `Poisoned` фаза, канонический `varint` и строгие флаги в `OwfStreamDecoder` и `datagram.rs`.

### Волна 3 — Память (`CarrierQueue`, `RelayReadBuf`), zero-copy и декомпозиция (Задачи 7–10)
- `crates/outline-wire/src/{lib.rs,padding_frames.rs,owf/{mod.rs,frames.rs,datagram.rs}}` — zero-copy `decode_owf_h3_datagram_body(Bytes)` и прямой `encode_owf_h3_datagram_bytes` → `Bytes`; прямой энкодер `OwfFrame::Udp` / `encode_data_frame_into`; `OutboundFrames` в `OwfFrameEncoder`; быстрый `R: Rng` без предварительного `memset(..., 0)`.
- `crates/outline-transport/src/owf/{tcp.rs,udp.rs}`, `bins/outline-server/src/server/transport/owf/{h1_packet_up.rs,relay_tcp.rs,relay_udp.rs}`, `bins/outline-server/src/server/transport/mesh_relay/{splice_owf_tcp.rs,splice_owf_udp.rs}` — байтовый `carrier_queue::channel` в H2-писателе и UDP downlink; `RelayReadBuf` с `.park()` и выходом без разделяемых `BytesMut` refcount; устранение `Bytes::copy_from_slice` и `Arc<str>` в `OwfH1Registry::get`.
- `crates/outline-transport/src/owf/` и `bins/outline-server/src/server/transport/owf/` + `mesh_relay/` — распил `owf/tcp.rs` (2 221 строка) на сфокусированные подмодули, добавление пакетного `send_chunks(&[Bytes])`, унификация общих петель релея/парковки между локальным `relay_*` и кластерным `splice_owf_*`.
- Финальный прогон полного CI-гейта, Linux Docker-проверка и `cargo clean`.

---

## Волна 1: Критические исправления безопасности и устойчивости

### Задача 1: Защита кодека `outline-wire::owf` от DoS и паник (`PAD(0)`, `MAX_COOKIE_CANDIDATES`, удаление `assert!`/`expect`)

**Files:**
- Modify: `crates/outline-wire/src/owf/mod.rs:18-21,44-52`
- Modify: `crates/outline-wire/src/owf/frames.rs:135-285,410-505`
- Modify: `crates/outline-wire/src/owf/cookie.rs:1-15,210-299`
- Modify: `crates/outline-wire/src/owf/tests/frames.rs`
- Modify: `crates/outline-wire/src/owf/tests/cookie.rs`
- Modify: callers of `encode_frame_into` / `pack_h2_record` / `pack_h2_frames` if return type changes, OR keep infallible wrapper? **Architectural choice:** `encode_frame_into` меняет сигнатуру на `pub fn try_encode_frame_into(frame: &OwfFrame, out: &mut BytesMut) -> Result<(), OwfEncodeError>` и проверяет инварианты без `assert!`/`expect`, а для существующих внутренних потребителей с уже провалидированными длинами `OwfFrameEncoder::pack_h2_record` / `pack_h2_frames` возвращают `Result<Vec<BytesMut>, OwfEncodeError>` (или паникуют только если явно невозможно? Нет: по правилам `rust-pro` и `MED-7`, публичный библиотечный API не должен паниковать при `panic = "abort"`, поэтому даём `try_encode_frame_into` + прокидываем ошибки из `TargetAddr::to_wire_bytes()`, а для `OwfFrame::Pad(0)` в энкодере не генерируем пустой кадр).

**Interfaces:**
- `pub const MAX_PRE_OPEN_PAD_FRAMES: usize = 16;`
- `pub const MAX_AFTER_FIN_PAD_FRAMES: usize = 4;`
- `pub const MAX_COOKIE_CANDIDATES: usize = 4;`
- `pub enum OwfEncodeError` (`InvalidDataLength(usize)`, `PadExceedsMaxFrameLen(usize)`, `UdpExceedsMaxFrameLen(usize)`, `TargetAddr(#[from] TargetAddrError)`).
- `pub fn try_encode_frame_into(frame: &OwfFrame, out: &mut BytesMut) -> Result<(), OwfEncodeError>` (плюс обновление вызовов в `owf/tcp.rs`, `relay_tcp.rs`, `relay_udp.rs`, `splice_owf_tcp.rs`, `splice_owf_udp.rs`).

- [ ] **Шаг 1: Написать падающие unit-тесты в `crates/outline-wire/src/owf/tests/{frames.rs,cookie.rs}`**

Добавить в `crates/outline-wire/src/owf/tests/frames.rs`:
```rust
#[test]
fn decoder_rejects_empty_pad_and_counts_header_in_pre_open_budget() {
    let mut dec = OwfStreamDecoder::new();
    let mut buf = BytesMut::from(&[0x01u8, 0x00][..]);
    let err = dec.decode(&mut buf).expect_err("empty PAD [0x01, 0x00] must be rejected");
    assert!(matches!(err, OwfDecodeError::ProtocolViolation(_)));

    // 17 small PAD frames (<= 16_384 total bytes, > MAX_PRE_OPEN_PAD_FRAMES = 16) must fail.
    let mut dec2 = OwfStreamDecoder::new();
    let mut flood = BytesMut::new();
    for _ in 0..17 {
        flood.extend_from_slice(&[0x01, 0x01, 0xaa]);
    }
    let mut rejected = false;
    loop {
        match dec2.decode(&mut flood) {
            Ok(Some(OwfFrame::Pad(_))) => continue,
            Err(OwfDecodeError::ProtocolViolation(_)) => {
                rejected = true;
                break;
            },
            other => panic!("unexpected decode result during pre-open PAD flood: {other:?}"),
        }
    }
    assert!(rejected);

    // Pre-open budget must charge header_len + body_len.
    let mut dec3 = OwfStreamDecoder::new();
    let mut exact = BytesMut::new();
    for _ in 0..4 {
        try_encode_frame_into(&OwfFrame::Pad(4095), &mut exact).unwrap();
    }
    // 4 * (3 + 4095) = 16_392 > 16_384 -> 4th frame must trip pre-open budget.
    let mut err_budget = false;
    while let Ok(Some(_)) = dec3.decode(&mut exact) {}
    if dec3.decode(&mut exact).is_err() {
        err_budget = true;
    }
    assert!(err_budget);
}

#[test]
fn try_encode_frame_rejects_oversize_domain_udp_without_panicking() {
    let long_domain = format!("{}.example", "a".repeat(260));
    let frame = OwfFrame::Udp {
        target: Some(TargetAddr::Domain(long_domain, 443)),
        payload: Bytes::from_static(b"hi"),
    };
    let mut out = BytesMut::new();
    assert!(try_encode_frame_into(&frame, &mut out).is_err());
}
```
Добавить в `crates/outline-wire/src/owf/tests/cookie.rs`:
```rust
#[test]
fn verify_cookie_headers_caps_candidate_count_per_request() {
    let secret = OwfSecret::from_bytes([0x22; 32]);
    let auth_key = OwfAuthKey::derive(&secret);
    let now = 1_700_000_000u64;
    let valid = encode_cookie_token(&auth_key, [9; 8], 1_700_000_040, "example.com", "/sync");
    let fake = encode_cookie_token(
        &OwfAuthKey::derive(&OwfSecret::from_bytes([0x11; 32])),
        [1; 8],
        1_700_000_040,
        "example.com",
        "/sync",
    );
    let mut cookie_str = String::new();
    for _ in 0..8 {
        cookie_str.push_str(&format!("sid={fake}; "));
    }
    cookie_str.push_str(&format!("sid={valid}"));
    let mut headers = HeaderMap::new();
    headers.insert(COOKIE, HeaderValue::from_str(&cookie_str).unwrap());
    assert_eq!(
        verify_cookie_headers(&headers, "sid", "example.com", "/sync", now, [&auth_key]),
        None,
        "candidates past MAX_COOKIE_CANDIDATES must be ignored to prevent BLAKE3 amplification"
    );
}
```

- [ ] **Шаг 2: Убедиться, что новые тесты падают**

Run: `cargo test -p outline-wire owf`
Expected: FAIL (отсутствует `try_encode_frame_into`, `[0x01, 0x00]` декодируется как `Ok(Some(OwfFrame::Pad(0)))`, `verify_cookie_headers` принимает 9-го кандидата).

- [ ] **Шаг 3: Реализовать исправления в `outline-wire/src/owf/` и обновить вызовы `try_encode_frame_into`**

1. В `crates/outline-wire/src/owf/mod.rs`:
   - добавить `pub const MAX_PRE_OPEN_PAD_FRAMES: usize = 16;` и `pub const MAX_AFTER_FIN_PAD_FRAMES: usize = 4;`;
   - экспортировать `OwfEncodeError` и `try_encode_frame_into`.
2. В `crates/outline-wire/src/owf/frames.rs`:
   - заменить `DecoderPhase::BeforeOpen { pre_open_pad_bytes }` на `BeforeOpen { pre_open_pad_bytes: usize, pre_open_pad_frames: usize }` и `AfterFin { pad_frames: usize }`;
   - в `OwfStreamDecoder::decode`:
     - запретить `frame_type == FRAME_PAD && body_len == 0` (`OwfDecodeError::ProtocolViolation("empty PAD frame")`);
     - в `BeforeOpen` для `FRAME_PAD` проверять `pre_open_pad_frames + 1 > MAX_PRE_OPEN_PAD_FRAMES` и `pre_open_pad_bytes + header_len + body_len > MAX_PRE_OPEN_PAD_BYTES`, инкрементировать оба счётчика на `header_len + body_len` и `1`;
     - в `AfterFin` для `FRAME_PAD` проверять `pad_frames + 1 > MAX_AFTER_FIN_PAD_FRAMES`;
   - добавить `#[derive(Debug, Error, Clone, PartialEq, Eq)] pub enum OwfEncodeError` и `pub fn try_encode_frame_into(frame: &OwfFrame, out: &mut BytesMut) -> Result<(), OwfEncodeError>`, где:
     - `OwfFrame::Data`: ошибка при `data.is_empty() || data.len() > MAX_FRAME_LEN`;
     - `OwfFrame::Pad(0)`: ошибка `OwfEncodeError::EmptyPadFrame` (или no-op в упаковщиках при `pad_len == 0`), при `*len > MAX_FRAME_LEN` — ошибка;
     - `OwfFrame::Open` и `OwfFrame::Udp`: проброс ошибки из `target.to_wire_bytes()?` и проверка `body_len <= MAX_FRAME_LEN` без `assert!`/`expect`.
   - сохранить `encode_frame_into` только как обёртку в `#[cfg(test)]` либо перевести все call-site'ы в `outline-transport` и `outline-server` на `try_encode_frame_into` (предпочтительно перевести call-site'ы на `try_encode_frame_into` и убрать паникующий публичный `encode_frame_into`, либо сделать `pack_h2_record`/`pack_h2_frames` возвращающими `Result` / игнорирующими `Pad(0)` с проверкой длин до вызова). Конкретно: `pack_h2_record` / `pack_h2_frames` пропускают `Pad(0)` когда `pad_len == 0` и возвращают `Result<Vec<BytesMut>, OwfEncodeError>` (что сразу обрабатывается существующими `.is_err()`/`?` в `tcp.rs`, `relay_tcp.rs`, `relay_udp.rs`).
3. В `crates/outline-wire/src/owf/cookie.rs`:
   - добавить `pub const MAX_COOKIE_CANDIDATES: usize = 4;`;
   - в `verify_cookie_headers` при `candidates.len() >= MAX_COOKIE_CANDIDATES { break; }` (внешний цикл также прерывается при достижении `MAX_COOKIE_CANDIDATES`);
   - в `build_accept_marker_frame`: возвращать `Result<Bytes, OwfEncodeError>` (или `try_build_accept_marker_frame`), убирая `assert!`.

- [ ] **Шаг 4: Проверить тесты и закоммитить**

Run:
```bash
cargo test -p outline-wire && cargo check --workspace --exclude sockudo-ws --exclude outline-windows
git status --short
git commit -m "fix(wire): reject empty OWF PAD frames, bound pre-open/post-fin PAD, cap cookie candidates, and remove encoder panics" -- \
  crates/outline-wire/ crates/outline-transport/ bins/outline-server/
```

---

### Задача 2: Устранение критических багов `outline-transport::owf` (отмена `H3SendHalf`, падение `OwfUdpTransport` на oversize-пакете и безлимитный `collect()` в `owf/h1.rs`)

**Files:**
- Modify: `crates/outline-transport/src/owf/tcp.rs:205-225,570-587,658-675,710-740,968-978`
- Modify: `crates/outline-transport/src/owf/udp.rs:280-296,365-373`
- Modify: `crates/outline-transport/src/owf/h1.rs:1-25,157-175`
- Modify: `crates/outline-transport/src/owf/tests/mod.rs`
- Modify: `crates/outline-transport/src/owf/tests/udp.rs`

**Interfaces:**
- Внутренний метод `H3StreamLifetime::with_send_half` или паттерн `let Some(mut send_half) = guard.take() else { ... }` во всех H3-операциях `OwfTcpWriter` и `OwfTcpReader`.
- В `OwfUdpTransport::send_packet`: сохранять сессию при `is_dropped_oversized_udp_error(&err)` без обнуления `*guard` и без закрытия `down_tx`.

- [ ] **Шаг 1: Написать падающие тесты в `crates/outline-transport/src/owf/tests/{udp.rs,mod.rs}`**

1. В `crates/outline-transport/src/owf/tests/udp.rs`:
   - `owf_udp_oversized_datagram_drops_single_packet_without_killing_shared_session`:
     Поднять мок-OWF-сервер (или loopback H2), отправить через один `OwfUdpTransport` пакет #1 (`b"ping1"`, 5 Б), затем пакет #2 размером `17_000` Б (`> MAX_FRAME_LEN`), затем пакет #3 (`b"ping3"`, 5 Б). Проверить, что вызов с 17 000 Б возвращает `Err(e)` с `is_dropped_oversized_udp_error(&e) == true`, а пакет #3 **успешно отправляется и получает эхо-ответ** по той же сессии `OwfUdpTransport`. То же самое проверить, когда oversize-пакет идёт **первым** (до фиксации `default_target` в `active.default_target`): после отказа следующий нормальный пакет фиксирует `default_target` и доходит до сервера.
2. В `crates/outline-transport/src/owf/tests/mod.rs`:
   - `owf_h1_post_rejects_oversized_response_body_without_oom`: мок H1-сервер отвечает на `POST /0` статусом `200 OK` с потоковым телом размером `128 KiB` (превышающим `H1_MAX_POST_RESPONSE_BYTES = 16 KiB`), `send_post` завершается ошибкой до вычитки всего тела без OOM.
   - `owf_h3_cancelled_send_data_does_not_trigger_connection_internal_error` (под `#[cfg(feature = "h3")]`): два потока делят один `owf::h3_pool` слот; первый начинает `send_chunk` при заполненном окне QUIC-стрима и отменяется (через `tokio::select!` / короткий timeout), после чего вызывается `abort_stream_with_reset` / `retire_for_migration`. Второй поток на том же QUIC-соединении продолжает нормально работать (соединение не разорвано с `H3_INTERNAL_ERROR`).

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-transport --features test-tls owf`
Expected: FAIL.

- [ ] **Шаг 3: Внести минимальные исправления в `tcp.rs`, `udp.rs`, `h1.rs`**

1. В `crates/outline-transport/src/owf/tcp.rs`:
   - Во всех 4 точках работы с `h3_guard.send_half` (`send_h3_chunk` `L573-585`, `send_udp_frame` H3 `L660-672`, `finish` H3 `L712-739`, `abort_stream_with_reset` H3 `L970-975`):
     ```rust
     let mut guard = h3_guard.send_half.lock().await;
     let Some(mut send_half) = guard.take() else {
         return Err(self.terminal.writer_error("OWF H3 writer sink closed", None));
     };
     let send_res = send_half.send_data(buf).await;
     match send_res {
         Ok(()) => {
             *guard = Some(send_half);
             Ok(())
         },
         Err(err) => {
             let _ = crate::h3::vendored::finish_send_side_without_grease(&mut send_half).await;
             Err(self.terminal.writer_error("OWF H3 send_data failed", Some(anyhow!(err))))
         },
     }
     ```
     Если фьючерс отменится на `.await`, `send_half` дропнется локально (один стрим сбросится через QUIC `RESET_STREAM`), а `guard` останется `None` — повторный `send_data` поверх грязного `writing`-состояния станет невозможен.
   - То же самое для `send_half.send_data(fin_bytes).await` + `send_half.finish().await` в `finish()` (`L721-731`).
2. В `crates/outline-transport/src/owf/udp.rs`:
   - В `send_packet` (`L282-295`): до вызова `active.writer.set_open_target(...)` и `active.default_target.set(...)` предварительно проверить `outline_wire::owf::udp_frame_body_len(None, payload.len()) > outline_wire::owf::MAX_FRAME_LEN` (возвратив `OversizedUdpDatagram` до мутации `default_target` и пробуждения `open_notify`);
   - В обеих ветках обработки ошибки `send_udp_frame` (`L290-294` и `L369-372`):
     ```rust
     Err(err) if crate::is_dropped_oversized_udp_error(&err) => return Err(err),
     Err(err) => {
         *guard = None;
         // в первой ветке также drop(self.down_tx.lock().take());
         return Err(err);
     },
     ```
3. В `crates/outline-transport/src/owf/h1.rs`:
   - Определить `const H1_MAX_POST_RESPONSE_BYTES: usize = 16 * 1024;`;
   - В `send_post` (`L164`) заменить `let _ = resp.into_body().collect().await;` на:
     ```rust
     let limited = http_body_util::Limited::new(resp.into_body(), H1_MAX_POST_RESPONSE_BYTES);
     limited
         .collect()
         .await
         .map_err(|e| anyhow!("OWF H1 POST seq={seq} response body failed: {e}"))?;
     ```
     (проверка `status.is_success()` остаётся перед чтением/после чтения в зависимости от необходимости: лучше сначала проверить `if !status.is_success() { bail!(...); }`, а затем дочитать ограниченное тело `Limited::new(..., H1_MAX_POST_RESPONSE_BYTES).collect().await`, чтобы серверное закрытие соединения при `200 OK` не маскировалось).

- [ ] **Шаг 4: Проверить тесты и закоммитить**

Run:
```bash
cargo test -p outline-transport --all-features && cargo clippy -p outline-transport --all-targets --no-deps -- -D warnings
git status --short
git commit -m "fix(transport): prevent H3SendHalf cancel-corruption, preserve OWF UDP on oversize packet, and bound H1 POST response" -- \
  crates/outline-transport/src/owf/
```

---

### Задача 3: Серверный OWF relay и `mesh_relay` — устранение DNS HoL, отмена `connect`/`mesh_reply` и корректная атрибуция сбоев `mesh_send`

**Files:**
- Modify: `bins/outline-server/src/server/transport/owf/relay_tcp.rs:543-648`
- Modify: `bins/outline-server/src/server/transport/owf/relay_udp.rs:128-167,748-866`
- Modify: `bins/outline-server/src/server/transport/mesh_relay/splice_owf_tcp.rs:421-440`
- Modify: `bins/outline-server/src/server/transport/mesh_relay/splice_owf_udp.rs:316-328,483-536,670-728`
- Modify: `bins/outline-server/src/server/tests/owf.rs`

**Interfaces:**
- В `relay_udp.rs`: кэшированная / неблокирующая диспетчеризация `TargetAddr::Domain` с таймаутом `OWF_UDP_PACKET_RESOLVE_TIMEOUT = Duration::from_secs(3)` и вынесением `Domain`-резолва в ограниченную по конкурентности фоновую задачу (`JoinSet` / `tokio::spawn` с `Semaphore` на сессию, например `MAX_INFLIGHT_UDP_RESOLVES_PER_SESSION = 8`), чтобы `tokio::select!` не замораживался при одном подвисшем домене.

- [ ] **Шаг 1: Написать падающие тесты в `bins/outline-server/src/server/tests/owf.rs` и `mesh_relay/tests/owf_mesh.rs`**

1. В `bins/outline-server/src/server/tests/owf.rs`:
   - `owf_udp_domain_dns_stall_does_not_block_concurrent_ip_targets`: в OWF UDP сессии отправить пакет #1 на `TargetAddr::Domain("slow.nonexistent.invalid", 5353)` и сразу следом пакет #2 на локальный IPv4 UDP echo-сервер (`TargetAddr::IpV4`). Ответ от IPv4 echo-сервера должен вернуться клиенту быстрее чем за `300 мс`, не дожидаясь таймаута DNS-резолва первого домена.
   - `owf_tcp_client_abort_during_slow_connect_cancels_connect_without_waiting_full_budget`: клиент шлёт `OPEN` на чёрную дыру (или listener без `accept` / slow connect) и через `50 мс` обрывает соединение; серверная задача завершается существенно раньше `OWF_CONNECT_BUDGET` (`< 1 с`).
2. В `bins/outline-server/src/server/transport/mesh_relay/tests/owf_mesh.rs`:
   - `owf_udp_edge_mesh_write_error_closes_as_carrier_broken_without_upstream_reset`: если QUIC-поток `mesh_send` падает при пересылке UDP-датаграммы от клиента к `home`, `edge` закрывает клиентский `sink` без `OwfFrame::Reset(UpstreamReset)` (чтобы клиент пошёл в `resume` на другой `edge`, где `home` припаркует сессию).

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-server owf`
Expected: FAIL.

- [ ] **Шаг 3: Реализовать исправления в `relay_tcp.rs`, `relay_udp.rs`, `splice_owf_tcp.rs`, `splice_owf_udp.rs`**

1. В `bins/outline-server/src/server/transport/owf/relay_udp.rs`:
   - Для `TargetAddr::IpV4` / `TargetAddr::IpV6` и `None` (`default_resolved`) отправлять в сокет синхронно без DNS.
   - Для `Some(TargetAddr::Domain(..))`:
     - сначала проверять быстрый lookup в `udp_ctx.dns_cache` (если резолв мгновенный/в кэше — либо вводить fast-path `dns_cache.get_cached(...)`);
     - при cache-miss не `.await` внутри `tokio::select!`, а спавнить ограниченную задачу (через `tokio::sync::Semaphore` на 8 слотов и таймаут `Duration::from_secs(3)`), которая разрешает адрес, вызывает `sockets.get_or_bind` / либо возвращает `(SocketAddr, Bytes)` в локальный `mpsc`-канал `resolved_tx` (`cap = 16`), откуда основная петля `tokio::select!` отправляет пакет через `sockets.get_or_bind(dst)` и `sock.send_to(...)`. Аналогичный паттерн вынести в общую функцию модуля `relay_udp.rs` и переиспользовать в `splice_owf_udp.rs::splice_owf_udp_home` (`L316`).
   - В `relay_udp.rs::send_downlink_udp_target`: передавать `dgram_encode_buf: &mut Vec<u8>` напрямую, а для `OwfUdpMode::Resume` на `L704` дренить `queued_packets` (ограниченные 32 пакетами) без блокирующего игнорирования отмены `shutdown`.
2. В `bins/outline-server/src/server/transport/owf/relay_tcp.rs`:
   - Обернуть `open_edge_relay` (`L543`) и `connect_tcp_target` (`L589-600`) в `tokio::select!` с `shutdown.cancelled()` и `uplink.next_chunk()` (читая `PAD` / отслеживая `Reset` / EOF на носителе до `OPEN_OK`: при `Reset` или EOF сразу закрывать без продолжения `connect_tcp_target`, при приходе ранних `DATA`/`FIN` — складывать в `initial_data` / обновлять `client_fin`).
3. В `bins/outline-server/src/server/transport/mesh_relay/{splice_owf_tcp.rs,splice_owf_udp.rs}`:
   - В `splice_owf_tcp.rs:422` и `splice_owf_udp.rs:484` также слушать `shutdown.cancelled()` и закрытие клиентского `uplink` во время ожидания `read_owf_mesh_reply`;
   - В `splice_owf_udp.rs:674-684` и `L707-718`: при ошибке `write_owf_mesh_udp_datagram` (сбой mesh-потока до `home`) переходить на `EdgeUdpExit::CarrierBroken` вместо `EdgeUdpExit::RemoteReset`, чтобы не слать клиенту ложный `OwfResetCode::UpstreamReset`.

- [ ] **Шаг 4: Проверить тесты и закоммитить**

Run:
```bash
cargo test -p outline-server owf && cargo clippy -p outline-server --all-targets --no-deps -- -D warnings
git status --short
git commit -m "fix(server): avoid UDP DNS HoL in OWF relay, cancel pending connect on client drop, and preserve resume on mesh write failure" -- \
  bins/outline-server/
```

---

## Волна 2: Надёжность транспорта, пулов, проб, изоляции `Cookie` и валидации

### Задача 4: Клиентский H2 `abort_tx`/`frame_tx`, таймаут `drain_post_fin`, старт `OPEN_OK_TIMEOUT`, UDP `ResumeCache` и изоляция `OwfCookieCache`

**Files:**
- Modify: `crates/outline-transport/src/owf/tcp.rs:223-245,440-455,680-775,940-1005,1125-1148,1245-1385,1918-2035`
- Modify: `crates/outline-transport/src/owf/udp.rs:530-590,740-798`
- Modify: `crates/outline-transport/src/owf/h1.rs:256-268`
- Modify: `crates/outline-transport/src/owf/cookie_cache.rs`
- Modify: `crates/outline-transport/src/resume_store.rs` (добавить атомарный `take_owf_udp` или `compare_and_forget_owf_udp`)
- Modify: `crates/outline-transport/src/owf/tests/{mod.rs,udp.rs}`

**Interfaces:**
- В `OwfTcpReader` (`tcp.rs`): хранить `h2_abort_tx: Option<watch::Sender<bool>>` и убрать владение вторым `frame_tx: H2BodyFrameTx` (в `ReaderSource::H2` не держать `frame_tx`; вместо `frame_tx.try_send(Reset)` для H2 reader завести отдельный одноэлементный сигнал или `h2_reset_tx: oneshot::Sender<Bytes>` / `watch::Sender<Option<Bytes>>`, который проверяется в `StreamBody` **до** или **в приоритете над** `rx.recv()`).
- В `OwfCookieCache` / `cookie_cache.rs`: добавить флаг `cacheable: bool` / `connection_scope_id: u64` (для H2/H3 передавать `carrier.id()` конкретного `PooledH2Session` / `PooledCarrier` вместо глобального ключа, а для H1 и `use_tls == false` вообще не кэшировать — генерировать свежий 8-байтный `nonce` на поток).

- [ ] **Шаг 1: Написать падающие unit-тесты в `crates/outline-transport/src/owf/tests/{mod.rs,udp.rs}`**

1. В `crates/outline-transport/src/owf/tests/mod.rs`:
   - `owf_h2_half_close_sends_end_stream_while_reader_remains_open`: клиент по `owf_h2` вызывает `writer.finish().await` и продолжает держать `reader` открытым; сервер получает `END_STREAM` (наблюдает `uplink.next_chunk() == None`) немедленно после `FIN`, а не после закрытия ответа.
   - `owf_h2_abort_unblocks_full_send_queue`: забить `frame_tx` (256 слотов) на заблокированном H2-окне, вызвать `abort_stream_with_reset` и проверить, что `StreamBody` немедленно отдаёт `Err(ConnectionAborted)` без вычитки 256 буферов.
   - `owf_drain_post_fin_times_out_if_peer_keeps_stream_open`: сервер шлёт `OwfFrame::Fin` на UDP-потоке и удерживает тело HTTP открытым; клиент завершает `drain_post_fin` по короткому `POST_FIN_DRAIN_TIMEOUT` (например, `2 s`) вместо вечного зависания.
   - `owf_h1_and_cleartext_never_reuse_cookie_nonce_across_streams`: два последовательных дайла на `owf_h1` (и на `http://` `owf_h2`) отправляют разные `cookie_nonce` и принимают разные `accept_tag`.
2. В `crates/outline-transport/src/owf/tests/udp.rs`:
   - `owf_udp_buffers_reordered_early_h3_datagram_until_open_ok`: (под `h3`) эмуляция прихода датаграммы до `OPEN_OK` или проверка того, что при приходе `OPEN_OK(Ok)` без `ResumeHit::Udp` в resume-режиме битый `session_id` удаляется из `UdpResumeStore`.
   - `owf_udp_concurrent_dials_do_not_reuse_same_resume_session_id`: два параллельных вызова с одним `resume_key` — только первый берёт кэшированный `session_id` (`take_owf_udp`), второй идёт как `Fresh`.

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-transport --features test-tls owf`
Expected: FAIL.

- [ ] **Шаг 3: Внести исправления в `tcp.rs`, `udp.rs`, `h1.rs`, `cookie_cache.rs`, `resume_store.rs`**

1. В `crates/outline-transport/src/owf/tcp.rs`:
   - **H2 `frame_tx` и `abort_tx`:** убрать `frame_tx` из `ReaderSource::H2`. В `connect_owf_h2` передать в `StreamBody` канал `abort_rx: watch::Receiver<Option<Bytes>>`:
     - если `*abort_rx.borrow() == Some(reset_bytes)` — `StreamBody` выдаёт `Some(Ok(Frame::data(reset_bytes)))` (с переходом состояния в `aborted = true`), а на следующем полле — `Some(Err(ConnectionAborted))` (именно в **обратном** порядке приоритета: проверять `abort_rx.changed()` **до** `rx.recv()` в `biased; select!`, чтобы при полной очереди `rx` отмена прорывалась немедленно!).
     - в `OwfTcpWriter::retire_for_migration()` на H2 отправить `abort_tx` сигнал без `FIN` (либо закрыть запрос `Err(ConnectionAborted)` → `RST_STREAM`), чтобы сервер мгновенно узнал об обрыве старого H2-носителя.
   - **`drain_post_fin`:** ограничить `self.recv_raw_chunk().await` общим таймаутом `POST_FIN_DRAIN_TIMEOUT = Duration::from_secs(2)`; по истечении — считать поток завершённым чисто (`self.eof = true; return Ok(());`) либо при `wait_for_stream_end == false` вернуть ошибку при непустом `read_buf`.
   - **Старт `OPEN_OK_TIMEOUT` и ошибки в `tcp.rs`:** добавить `open_sent: Arc<Notify>` (или `Instant` в `shared` состоянии между `Writer` и `Reader`), чтобы `OPEN_OK_TIMEOUT` в `OwfTcpReader` начинался после отправки `OPEN` (аналогично `udp.rs`); на путях EOF/таймаута до `OPEN_OK` (`L1132, L1140`) и при чтении replay (`L1250, L1255`) оборачивать ошибку в `.context(OwfCarrierBroken)`; при ошибке записи первого чанка в `send_chunk` / `send_udp_frame` не терять инвариант — помечать `writer` как `terminal` и в `finish()` при незаписанном `OPEN` делать `abort_without_open` вместо отправки голого `FIN`.
2. В `crates/outline-transport/src/owf/udp.rs` и `resume_store.rs`:
   - Добавить `take_owf_udp(&self, key: &str) -> Option<OwfUdpResumeEntry>` в `resume_store.rs` и использовать его в `open_active_owf_udp` (`L537`) с коротким таймаутом для `resume_res` (`Duration::from_secs(4)`). При любой ошибке или неожиданном `OPEN_OK` очищать/не возвращать битый `session_id` (`forget_owf_udp` уже не нужен после `take`, просто не класть обратно).
   - В `udp.rs:748-757` (Phase 2): убрать ветку, выбрасывающую `recv_client_h3_datagram` как `"early"`, — оставить `h3_dgram` нетронутым в очереди `DatagramRegistration` (`1 MiB` bounded), чтобы вычитать переупорядоченные ответы сразу в Phase 3 после прихода `OPEN_OK` (если `dgram_ok == false`, дропнуть `h3_dgram` на `L791`).
   - В `udp.rs:809-814`: вынести `abort_stream_with_reset` за пределы отменяемого `select!` (возвращать из `read_next_udp_frame` типизированное действие/ошибку, выполняя отправку `RESET` уже после выхода из `select!`).
3. В `crates/outline-transport/src/owf/{cookie_cache.rs,h1.rs,tcp.rs}`:
   - В `OwfCookieCache`: добавить `carrier_id: u64` в `CookieCacheKey` (для H2 — `carrier.id()`, для H3 — `carrier.id()`), а также функцию `fresh_cookie_header(auth_key, authority, base_path, cookie_name)` без кэша — использовать её в `owf/h1.rs` и при `!parsed.use_tls` (`security=none`). На H2/H3 получать куку **после** `acquire` слота пула, передавая `carrier.id()` в `open_on` / `open_h2_on`.

- [ ] **Шаг 4: Проверить тесты и закоммитить**

Run:
```bash
cargo test -p outline-transport --all-features && cargo clippy -p outline-transport --all-targets --no-deps -- -D warnings
git status --short
git commit -m "fix(transport): fix H2 abort/half-close, drain_post_fin timeout, UDP early datagrams, resume race, and cookie isolation" -- \
  crates/outline-transport/
```

---

### Задача 5: Пулы соединений (`h3_pool`, `h2_pool`), кэш режимов OWF, `EndpointUnreachable`, dual-stack и параллельный `owf_h1`

**Files:**
- Modify: `crates/outline-transport/src/owf/tcp.rs:1470-1630,1800-1890,2060-2145`
- Modify: `crates/outline-transport/src/owf/h1.rs:59-84,220-260`
- Modify: `crates/outline-transport/src/owf/h2_pool.rs:181-250`
- Modify: `crates/outline-transport/src/h3_session_pool.rs:236-295`
- Modify: `crates/outline-transport/src/shared_cache.rs:261-274,424-450`
- Modify: `crates/outline-transport/src/xhttp_mode_cache.rs` (или отдельный namespace / ключ протокола)
- Modify: `crates/outline-transport/src/lib.rs:596-608`
- Modify: `crates/outline-transport/src/owf/tests/{mod.rs,h3_pool.rs}`

**Interfaces:**
- В `xhttp_mode_cache.rs`: добавить метод или префикс namespace (`ModeNamespace::{Xhttp, Owf}`) чтобы OWF и fallback `xhttp` на одном `host:port` не делили деградации, и в `owf/tcp.rs` вызывать `record_success` и для `XhttpH1` (или следовать общему контракту `dial_plan.rs`, не сбрасывая `H3` downgrade при успешном `H2` fallback).
- В `SharedConnectionRegistry::gc` (`shared_cache.rs`): очищать неиспользуемые записи в `locks` (`Arc::strong_count(lock) == 1` и ключа нет в кэше), плюс вызвать `h1::gc_semaphores()` из `gc_shared_connections()`.

- [ ] **Шаг 1: Написать падающие тесты**

1. В `crates/outline-transport/src/owf/tests/h3_pool.rs`:
   - `owf_h3_pool_redials_when_server_sends_goaway`: мок-сервер отправляет H3 `GOAWAY` на первом QUIC-соединении; следующий клиентский дайл переподключается через `h3_pool::redial` на том же H3 без падения в H2.
   - `owf_h2_pool_burst_spreads_across_min_slots_without_exceeding_cap`: 40 одновременных задач вызывают `h2_pool::acquire` на холодном пуле (`MIN = 2, CAP = 32`); проверяется, что открываются 2 соединения (`slot 0` и `slot 1`), ни одно не получает `> 32` потоков.
2. В `crates/outline-transport/src/owf/tests/mod.rs`:
   - `owf_h2_reused_stream_error_does_not_evict_live_carrier_with_active_streams`: когда `reused.is_alive() == true`, единичная ошибка открытия одного стрима не сносит весь `SharedOwfH2Connection` из `h2_pool`.
   - `owf_dial_falls_back_across_dual_stack_addresses_and_tags_endpoint_unreachable`: если DNS вернул `[::1]:dead_port` и `127.0.0.1:live_port`, OWF пробует второй адрес и соединяется; если оба мертвы — ошибка помечена `EndpointUnreachable` (как в `dial_plan.rs`).
   - `owf_h1_separates_semaphores_by_dscp_and_gc_cleans_dead_entries`: ключи с разным `dscp` получают отдельные семафоры, а `gc_shared_connections()` вычищает мёртвые `Weak`.

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-transport --all-features owf`
Expected: FAIL.

- [ ] **Шаг 3: Реализовать исправления**

1. **Перевыбор слота при холодном бурсте (`h2_pool.rs`, `h3_session_pool.rs`):**
   После пробуждения под `connect_lock` проверять текущую нагрузку выбранного `slot`: если `carrier.active() >= CARRIER_CAP` ИЛИ другой слот `< CARRIER_MIN` ещё пуст — перевыбирать слот через `pick_slot` и подключаться под его замком (ограничивая число итераций `MAX`).
2. **H3 `GOAWAY` и H2 `is_alive()` (`owf/tcp.rs`):**
   - В `connect_owf_h3`: определять `GOAWAY` / stream rejection от `h3::SendRequest` даже при `reused.connection_alive() == true` (например, если `send_request` отклонён локально как closing/goaway), отправляя на `Step::Redial`;
   - В `connect_owf_h2`: при `Ok(Err(err))` на `reused.is_alive() == true` возвращать `Err(err)`, не вызывая `h2_pool::redial` поверх живого H2-носителя с другими потоками (аналогично ветке H3 `L1850`).
3. **Изоляция `xhttp_mode_cache` + dual-stack + `EndpointUnreachable`:**
   - Вынести в `dial_plan.rs` общий хелпер перебора `addrs` (или переиспользовать логику `EndpointUnreachable` + dual-stack попыток) в `owf/tcp.rs` и `owf/h1.rs`;
   - Разделить кэш режимов OWF и legacy XHTTP по префиксу/протоколу в `xhttp_mode_cache.rs` и исправить вызов `record_success` при `via_h3_fallback` и `XhttpH1`.
4. **Очистка словарей и параллельный H1 диал:**
   - В `shared_cache.rs`: в `gc()` удалять осиротевшие `locks` (`Arc::strong_count == 1`).
   - В `owf/h1.rs`: добавить `dscp: Option<u8>` в `OwfH1ServerKey`, завести `pub(crate) fn gc_semaphores()` (вызывать из `lib.rs::gc_shared_connections()`), а в `connect_owf_h1_with_kind` открывать TCP+TLS для `GET` и `POST` параллельно через `tokio::try_join!` и отпускать `up_conn` после `writer.finish()`.

- [ ] **Шаг 4: Проверить тесты и закоммитить**

Run:
```bash
cargo test -p outline-transport --all-features && cargo clippy -p outline-transport --all-targets --no-deps -- -D warnings
git status --short
git commit -m "fix(transport): handle H3 GOAWAY/H2 alive check, balance cold burst slots, isolate OWF mode cache, and bound lock/semaphore maps" -- \
  crates/outline-transport/
```

---

### Задача 6: Пробы OWF, `OwfShareLink`, серверный Control API, крипто-жёсткость `cookie.rs` и строгий конечный автомат `OwfStreamDecoder`

**Files:**
- Modify: `crates/outline-uplink/src/probe/{mod.rs,dns.rs}`
- Modify: `crates/outline-uplink/src/probe/tests/{mod.rs,dns.rs}`
- Modify: `crates/outline-uplink/src/owf_share_link.rs`
- Modify: `crates/outline-uplink/src/tests/owf_share_link.rs`
- Modify: `crates/outline-wire/src/owf/{cookie.rs,frames.rs,datagram.rs}`
- Modify: `crates/outline-wire/src/owf/tests/{cookie.rs,frames.rs,datagram.rs}`
- Modify: `crates/outline-wire/src/varint.rs`
- Modify: `bins/outline-server/src/server/control/handlers.rs:1217-1270`
- Modify: `bins/outline-server/src/server/transport/owf/{h2_axum.rs,h3.rs}`
- Modify: `bins/outline-server/src/server/tests/owf.rs`

- [ ] **Шаг 1: Написать падающие тесты**

1. В `crates/outline-uplink/src/probe/tests/dns.rs`:
   - `owf_dns_probe_failure_on_warm_slot_retries_or_preserves_carrier_ok_vs_real_drop`: при наличии тёплого `WarmUdpProbe::Owf` в слоте, если первый запрос по тёплому сокету падает или цель DNS молчит, `probe_udp` сбрасывает протухший тёплый слот и делает свежий диал (либо не роняет `carrier_ok`, если свежий диал установил OWF carrier).
2. В `crates/outline-uplink/src/tests/owf_share_link.rs`:
   - `owf_share_link_preserves_percent_encoded_path_on_roundtrip`: ссылка `owf://<secret>@example.com:443/api%2561/v1?sni=example.com&fp=chrome` проходит `parse -> to_uri -> parse` с побайтово идентичным `owf_url.path()`.
   - `owf_share_link_rejects_port_zero_duplicates_unknown_params_and_ip_sni`: тесты на отказ для `:0`, `?sni=a.com&sni=b.com`, `?cookies=x`, `?alpn=h3,bad`, `?sni=1.2.3.4`, `?sni=[[[example.com]]]`, и успех для `?host=example.com:8443` + сохранность `\t` / пустого фрагмента.
3. В `crates/outline-wire/src/owf/tests/{cookie.rs,frames.rs,datagram.rs}`:
   - тест на `OwfStreamDecoder::new_for_request()` (отклоняет `OPEN_OK`) и `new_for_response()` (отклоняет `OPEN`), poisoned-состояние после `Reset`/`Err`, запрет `OPEN_OK_FLAG_DGRAM_OK` на TCP, запрет `RESUME_CAPABLE` при `HAS_RESUME`, запрет неканонических 4/8-байтовых `varint` для `<= 16_383`, запрет `DGRAM_FLAG_HAS_PAD` при `pad_len == 0`;
   - тест на нормализацию `:443`/`:80`, IPv6, trailing dot в `normalize_authority` и `u64`-длины в `compute_cookie_mac`.
4. В `bins/outline-server/src/server/control/tests/handlers.rs`:
   - `patch_config_rejects_root_or_trailing_slash_owf_endpoint_path`: `PATCH /control/config` с `{ "path": "/api/", "kind": "owf" }` возвращает `400 Bad Request`.

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-wire owf && cargo test -p outline-uplink && cargo test -p outline-server control`
Expected: FAIL.

- [ ] **Шаг 3: Реализовать исправления**

1. **Пробы OWF (`crates/outline-uplink/src/probe/{mod.rs,dns.rs}`):**
   - В `run_dns_probe` (`dns.rs:466-512`) при ошибке на `WarmUdpProbe::Owf` (когда `dialed_fresh == false`) закрывать протухший тёплый слот и выполнять свежий редиал (зеркаля поведение `warm_tcp` / VLESS DNS probe), выставляя `owf_carrier_confirmed` при успехе свежего `connect_owf_udp`.
2. **`OwfShareLink` (`crates/outline-uplink/src/owf_share_link.rs`):**
   - Не декодировать reserved percent-триплеты пути (`%25`, `%2F`, `%20`, `%3F`, `%23`) перед `owf_url.set_path`: валидировать raw percent-encoding по RFC 3986 и сохранять канонизированный raw path;
   - Запретить `port == 0`, дублирующиеся и неизвестные query-ключи, мусор после запятой в `alpn`, IP-литералы и скобки в `sni`; допускать `host=<authority_with_port>`; нормализовать IPv6 при сравнении `sni`/`host`.
3. **Серверный Control API и лимит задач (`bins/outline-server`):**
   - В `control/handlers.rs:1217-1269` добавить проверку `trimmed == "/" || trimmed.ends_with('/')` для `ep.kind == Some(EndpointKind::Owf)` (feature-equivalence с `config/validation.rs:90`);
   - В `h2_axum.rs` и `h3.rs` проверять и удерживать пермит `max_relay_tasks` (аналогично `h1_packet_up.rs:466`, но на H2/H3 при нехватке пермитов закрывать/отклонять без `x-padding` через `unmatched_route_response` или `reject_to_h3_fallback` / `GOAWAY`).
4. **Кодек `outline-wire` (`cookie.rs`, `frames.rs`, `datagram.rs`, `varint.rs`):**
   - `cookie.rs`: использовать `subtle::ConstantTimeEq` (добавить `subtle.workspace = true` в `crates/outline-wire/Cargo.toml`), сканировать всех `users` без раннего выхода, кодировать длины `norm_authority` и `base_path` как `u64::to_be_bytes()`, нормализовать `:443`/`:80`, IPv6 (через `std::net::Ipv6Addr`) и trailing dot в `normalize_authority`, и перебирать `value.as_bytes()` (с учётом optional `DQUOTE` по RFC 6265);
   - `varint.rs`: добавить `decode_canonical_varint` (или проверку `len == varint_len(val)` в `OwfStreamDecoder` и `datagram.rs`);
   - `frames.rs`: задать направление `DecoderRole::{Request, Response, MeshAfterOpen}`, состояние `DecoderPhase::Poisoned`, проверять `OPEN_OK_FLAG_DGRAM_OK` только при `stream_is_udp == Some(true)` и `!resume_capable` при `HAS_RESUME`;
   - `datagram.rs`: отклонять `DGRAM_FLAG_HAS_PAD` с `pad_len == 0` и убрать `Domain` из `owf_h3_datagram_overhead`.

- [ ] **Шаг 4: Проверить тесты и закоммитить**

Run:
```bash
cargo test -p outline-wire && cargo test -p outline-uplink && cargo test -p outline-server
cargo clippy -p outline-wire -p outline-uplink -p outline-server --all-targets --no-deps -- -D warnings
git status --short
git commit -m "fix(wire,uplink,server): harden OWF probes, share-link roundtrip, Control API validation, and cookie/TLV state machine" -- \
  crates/outline-wire/ crates/outline-uplink/ bins/outline-server/
```

---

## Волна 3: Память, производительность (`CarrierQueue`, `RelayReadBuf`, zero-copy) и декомпозиция

### Задача 7: Zero-copy кодек `outline-wire::owf` (H3-датаграммы, `OwfFrame::Udp`, `encode_data_frame_into`, `R: Rng`)

**Files:**
- Modify: `crates/outline-wire/src/lib.rs`, `crates/outline-wire/src/padding_frames.rs` (общий `H2_DATA_PAYLOAD_MAX` и `OutboundFrames`)
- Modify: `crates/outline-wire/src/owf/{mod.rs,frames.rs,datagram.rs}`
- Modify: `crates/outline-wire/src/owf/tests/{frames.rs,datagram.rs}`

**Interfaces:**
- `pub fn encode_owf_h3_datagram_bytes<R: rand::Rng + ?Sized>(quarter_stream_id: u64, target: Option<&TargetAddr>, payload: &[u8], pad_range: (usize, usize), max_datagram_size: usize, rng: &mut R) -> Result<Bytes, OwfDatagramEncodeError>` (1 аллокация `BytesMut::with_capacity(total_len)` → `.freeze()`).
- `pub fn decode_owf_h3_datagram_body(quarter_stream_id: u64, raw: Bytes) -> Result<OwfDecodedDatagram, OwfDatagramDecodeError>` (zero-copy `raw.slice(pos..raw.len() - pad_len)`).
- `pub fn encode_data_frame_into(data: &[u8], out: &mut BytesMut) -> Result<(), OwfEncodeError>` и прямая запись `OwfFrame::Udp` без промежуточного `body: BytesMut` и `Vec<u8>`.
- Заполнение `PAD` через `rng.fill_bytes(dst)` без предварительного `out.resize(..., 0)` (использование `spare_capacity_mut()` или `put_bytes` без двойного прохода).

- [ ] **Шаг 1: Написать падающие unit-тесты в `crates/outline-wire/src/owf/tests/{frames.rs,datagram.rs}`**

1. `decode_owf_h3_datagram_body_is_zero_copy_slice`: проверить, что указатель `decoded.payload.as_ptr()` лежит ровно внутри диапазона исходного `raw: Bytes` (`raw.as_ptr()..raw.as_ptr() + raw.len()`).
2. `encode_owf_h3_datagram_bytes_roundtrips_with_deterministic_rng` и `encode_data_frame_into_matches_owf_frame_data`.
3. `pack_h2_record_preallocates_single_buffer_for_typical_chunk`.

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-wire owf`
Expected: FAIL.

- [ ] **Шаг 3: Реализовать zero-copy API в `outline-wire` и переключить потребителей**

1. Перенести единую константу `H2_DATA_PAYLOAD_MAX` в `outline-wire/src/padding_frames.rs` и реэкспортировать в `owf/mod.rs`.
2. Реализовать `encode_owf_h3_datagram_bytes`, `decode_owf_h3_datagram_body(Bytes)` (zero-copy через `raw.slice(...)`), `encode_data_frame_into`, `encode_udp_frame_into`, а в `OwfFrameEncoder::pack_h2_record` преаллоцировать `BytesMut::with_capacity(expected_len)` (убирая промежуточные `Vec`/`tmp: BytesMut` в `pack_h2_frames`).
3. Заменить `resize(..., 0)` + `rand::rng()` на `rng.fill_bytes` в `spare_capacity_mut()` (или без двойного `memset`) с передачей `rng: &mut R` (`R: rand::Rng + ?Sized`).

- [ ] **Шаг 4: Проверить тесты и закоммитить**

Run:
```bash
cargo test -p outline-wire && cargo check --workspace --exclude sockudo-ws --exclude outline-windows
git status --short
git commit -m "perf(wire): zero-copy H3 datagram decode, single-pass OWF UDP/DATA encoding, and RNG injection" -- \
  crates/outline-wire/ crates/outline-transport/ bins/outline-server/
```

---

### Задача 8: Байтовые `CarrierQueue`, `RelayReadBuf` и устранение лишних `memcpy`/`Arc<str>` в `outline-transport` и `outline-server`

**Files:**
- Modify: `crates/outline-transport/src/owf/{tcp.rs,udp.rs}`
- Modify: `bins/outline-server/src/server/transport/owf/{h1_packet_up.rs,relay_tcp.rs,relay_udp.rs}`
- Modify: `bins/outline-server/src/server/transport/mesh_relay/{splice_owf_tcp.rs,splice_owf_udp.rs}`
- Modify: `crates/outline-transport/src/owf/tests/{mod.rs,udp.rs}`

**Interfaces:**
- В `owf/tcp.rs` (`connect_owf_h2`) и `owf/udp.rs` (`OwfUdpTransport`): заменить голый `mpsc::channel(256)` на `crate::carrier_queue::channel::<...>()` (`BudgetedSender` + `Queued`), удерживая `permit` до фактической записи фрейма в поток/отправки.
- В `OwfTcpReader` (`owf/tcp.rs`) и `relay_tcp.rs`: читать в `outline_net::RelayReadBuf` с `.park(...)`, чтобы простаивающие сессии освобождали буфер, и сбрасывать/перевыделять `uplink_buf: BytesMut`, если `capacity > 64 KiB` и он опустел, чтобы устранить вечное удержание пиковых буферов из-за `split_to().freeze()`.
- В `OwfH1Registry::get` (`h1_packet_up.rs`): использовать borrowed key lookup или `Arc::from` только при создании, либо составной `Borrow`-ключ, убирая 2 кучные аллокации `Arc<str>` на каждый `POST`.

- [ ] **Шаг 1: Написать тесты в `crates/outline-transport/src/owf/tests/{mod.rs,udp.rs}` и `bins/outline-server/src/server/tests/owf.rs`**

1. `owf_h2_and_udp_queues_enforce_carrier_queue_bytes_budget`: при заполнении `CARRIER_QUEUE_BYTES` (`4 MiB`) мелкие или 16-КиБ фреймы создают backpressure без превышения лимита.
2. `owf_reader_releases_idle_read_buf_after_grace`: после парковки свыше `idle_grace` (через `tokio::time::pause()`) буфер освобождается.

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-transport owf`
Expected: FAIL.

- [ ] **Шаг 3: Внедрить `CarrierQueue`, `RelayReadBuf` и убрать горячие `Bytes::copy_from_slice`**

1. Заменить `mpsc::channel` в `owf/tcp.rs` (H2 `StreamBody`) и `owf/udp.rs` (`down_tx`) на `carrier_queue::channel()`.
2. Перевести `relay_tcp.rs` (и `splice_owf_tcp.rs`) на `RelayReadBuf::adaptive(16_384, 65_536)` с `.park(tcp_read.read_buf(...))`, а `OwfTcpReader` — сбрасывать `read_buf` при опустошении если `read_buf.capacity() > 64 * 1024` (и возвращать `Bytes::copy_from_slice`? Нет: если буфер пуст, копировать/резать только выданный `Data` при необходимости или использовать `RelayReadBuf` для входящего стрима, чтобы не блокировать reclaim).
3. В `owf/udp.rs`: использовать `encode_owf_h3_datagram_bytes`, отпустить `self.session.lock().await` после чтения fast-path `h3_dgram` (`Arc<QuinnConn>` + `qsid`) — `conn.send_datagram(...)` не требует блокировать `Mutex` на время `.await` потокового fallback'а; перевести `socks5_udp_pack` на одноразовую аллокацию `BytesMut::with_capacity(addr_len + payload.len()).freeze()`.
4. В `relay_udp.rs` / `splice_owf_udp.rs`: переключиться на `encode_owf_h3_datagram_bytes` и `decode_owf_h3_datagram_body(raw)` (zero-copy `Bytes`), убрать `Bytes::copy_from_slice(dgram_encode_buf)`; в `h1_packet_up.rs::get` убрать аллокации `Arc<str>` (использовать индексный ключ `Borrow` в `DashMap` через обёртку `(&str, &str)`).

- [ ] **Шаг 4: Проверить тесты и закоммитить**

Run:
```bash
cargo test -p outline-transport --all-features && cargo test -p outline-server owf
cargo clippy -p outline-transport -p outline-server --all-targets --no-deps -- -D warnings
git status --short
git commit -m "perf(transport,server): enforce CarrierQueue byte caps, use RelayReadBuf, and eliminate hot-path OWF copies" -- \
  crates/outline-transport/ bins/outline-server/
```

---

### Задача 9: Декомпозиция `crates/outline-transport/src/owf/tcp.rs`, пакетный `send_chunks` и устранение дублирования `mesh_relay`

**Files:**
- Create: `crates/outline-transport/src/owf/{error.rs,accept_tag.rs,http_date.rs,codec_io.rs,h2_dialer.rs,h3_dialer.rs}`
- Modify: `crates/outline-transport/src/owf/{mod.rs,tcp.rs,h1.rs}`
- Modify: `crates/outline-tun/src/tcp/engine/tasks/upstream/pump.rs` / `crates/outline-transport/src/tcp_transport/` (подключить `OwfTcpWriter::send_chunks(&[Bytes])`, если `TcpWriter::Owf` используется в batch-режиме)
- Modify: `bins/outline-server/src/server/transport/owf/relay_tcp.rs`, `bins/outline-server/src/server/transport/mesh_relay/splice_owf_tcp.rs` (вынести общий цикл декодирования/обработки `OwfFrame` для uplink в shared helper)

- [ ] **Шаг 1: Проверить публичный фасад и текущие тесты до рефакторинга**

Run: `cargo test -p outline-transport --all-features && cargo test -p outline-tun && cargo test -p outline-server owf`
Expected: PASS.

- [ ] **Шаг 2: Декомпозировать `crates/outline-transport/src/owf/tcp.rs` без изменения поведения**

Разнести 2 221-строчный `tcp.rs` строго по зонам ответственности:
- `error.rs`: `OwfTerminalCause`, `OwfTerminalState`, `peer_reset_error`, общие ошибки `Owf*`.
- `accept_tag.rs`: единая `async fn read_and_verify_accept_marker(...)` поверх trait/адаптера чанков, используемая в `h1.rs`, `h2_dialer.rs` и `h3_dialer.rs` (удаляются 3 дубликата цикла проверки `accept_tag`).
- `http_date.rs`: парсер `Date` и clock-skew коррекция.
- `codec_io.rs`: `OwfTcpWriter`, `OwfTcpReader`, `OwfOpenInit`, `WriterSink`, `ReaderSource`, пакетный `send_chunks(&[Bytes])` (склеивающий мелкие чанки в один `H2_DATA_PAYLOAD_MAX` / TLV фрейм).
- `h2_dialer.rs` и `h3_dialer.rs`: пуловые диалеры `connect_owf_h2` и `connect_owf_h3`.
- `tcp.rs`: тонкий публичный фасад `connect_owf_tcp` / `connect_owf_udp_stream` / `ConnectedOwfTcp`.

- [ ] **Шаг 3: Вынести общий uplink-обработчик `OwfFrame` в `outline-server` (`relay_tcp.rs` ↔ `splice_owf_tcp.rs`)**

Выделить в `bins/outline-server/src/server/transport/owf/relay_tcp.rs` (или `uplink_loop.rs`) общий хелпер вычитки `OwfUplinkSource` + `OwfStreamDecoder` (с общим `PAD` обработчиком, `Data`, `Fin`, `Reset`, ошибками) и переиспользовать его как в локальном `relay_tcp.rs`, так и на edge в `splice_owf_tcp.rs`.

- [ ] **Шаг 4: Проверить тесты, clippy и закоммитить**

Run:
```bash
cargo test -p outline-transport --all-features && cargo test -p outline-tun && cargo test -p outline-server owf
cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings
git status --short
git commit -m "refactor(transport,server): split monolithic owf/tcp.rs, add send_chunks, and deduplicate accept_tag/uplink loops" -- \
  crates/outline-transport/ crates/outline-tun/ bins/outline-server/
```

---

### Задача 10: Финальная верификация полного CI-гейта, Linux-специфики в Docker, синхронизация документации и очистка

**Files:**
- Check/Modify (если изменились CLI/конфиг/share-link правила): `README.md`, `README.ru.md`, `docs/OWF-ROLLOUT.md`, `docs/OWF-ROLLOUT.ru.md`, `bins/outline-client/AGENTS.md`

- [ ] **Шаг 1: Прогнать полный локальный CI-гейт монорепозитория из `AGENTS.md`**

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
(cd android/rust && cargo fmt --check && cargo clippy --no-deps -- -D warnings)
```
Expected: все команды завершаются с кодом `0`, все тесты `e2e_owf_*` проходят.

- [ ] **Шаг 2: Проверить Linux-специфику (`#[cfg(target_os = "linux")]`) в Docker и инварианты**

```bash
cargo tree -i 'rustls@0.23' -e features | grep 'rustls feature "ring"' # должно быть пусто
.github/scripts/check-served-key-path.sh
# В Linux-контейнере (если Docker запущен):
docker run --rm -v "$PWD:/src" -w /src rust:1.86 cargo check --workspace --exclude sockudo-ws --exclude outline-windows --all-targets
```

- [ ] **Шаг 3: Очистить debug-артефакты (`target/debug/`) и проверить `git status`**

```bash
rm -rf target/debug
git status --short
```
(После финального `git push`, когда владелец подтвердит отправку, выполнить `cargo clean` согласно правилу в `AGENTS.md`.)

---

## Self-Review по спецификации и результатам аудита

- **Волна 1** закрывает 100% критичных дефектов (`H3SendHalf` cancel corruption, `PAD(0)` + `pre_open_pad_bytes` обход, уничтожение `ActiveOwfUdp` на `OversizedUdpDatagram`, безлимитный `collect()` в `owf/h1.rs`, DNS HoL в `relay_udp.rs`/`splice_owf_udp.rs`, отмену `connect_tcp_target`, неверную атрибуцию сбоев `mesh_send`, `O(users × candidates)` BLAKE3-амплификацию, паники `assert!`/`expect` при `panic = "abort"`).
- **Волна 2** закрывает все высокие/средние баги корректности (`biased` `select!` + второй `frame_tx` на H2, таймаут `drain_post_fin`, старт `OPEN_OK_TIMEOUT`, переупорядоченные H3-датаграммы и гонки `ResumeCache`, `OwfCookieCache` для H1/`security=none`, H3 `GOAWAY`/H2 `is_alive()`, холодный бурст слотов пулов, `xhttp_mode_cache` изоляция + dual-stack + `EndpointUnreachable`, `warm_udp` пробы, round-trip `OwfShareLink`, валидация Control API, `subtle` + `u64` длины в `cookie.rs`, строгий `OwfStreamDecoder` и `HAS_PAD(0)`).
- **Волна 3** закрывает инварианты памяти (`CarrierQueue`, `RelayReadBuf`), все горячие `memcpy`/аллокации и архитектурное раздувание/дублирование `owf/tcp.rs` и `mesh_relay`.
