# План реализации `OWF`: Фаза 0 и Фаза 1a (попутные правки маскировки + ядро TCP на `owf_h3` / `owf_h2`)

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Закрыть попутные расхождения маскировки текущих носителей со штатным Caddy (Фаза 0: отключить `SETTINGS_ENABLE_CONNECT_PROTOCOL` на H2, вывести `ws_h2` из лестницы `ws_h3`, включить `xhttp stream-one` по умолчанию на H2/H3, убрать утечку `505` + `x-padding` на H1) и реализовать ядро однослойного протокола `OWF` для TCP поверх `stream-one` (`owf_h3 → owf_h2`) с `Cookie`-аутентификацией до чтения тела, синхронным маркером принятия `accept_tag` и удержанием `OPEN_OK` (Фаза 1a).

**Architecture:** В Фазе 0 выравнивается профиль HTTP/2 `SETTINGS` сервера под Go/Caddy и дефолтный подрежим `xhttp` на H2/H3 переключается на полнодуплексный `stream-one`. В Фазе 1a в `crates/outline-wire/src/owf/` создаётся чистый синхронный TLV-кодек (`Cookie`, `accept_tag`, кадры `DATA`/`PAD`/`OPEN`/`OPEN_OK`/`FIN`/`RESET`/`UDP` с `MAX_FRAME_LEN = 16_383`), в `request_headers.rs` добавляется браузерный слот `Field::Cookie`, на сервере (`outline-server`) поднимается `EndpointKind::Owf` с 0-мс отсевом чужих запросов в `unmatched_route_response`/`h3_fallback_handle` и бюджетом дозвона `OWF_CONNECT_BUDGET = 10 с`, а на клиенте (`outline-transport`, `outline-uplink`, `outline-tun`, `outline-client`) — `UplinkTransport::Owf` с лестницей `XhttpH3 → XhttpH2`, проверкой `accept_tag` и `OPEN_OK_TIMEOUT = 14 с` без повторной отправки тела.

**Tech Stack:** Rust (Edition 2024), `blake3`, `bytes`, `http`, `axum`/`hyper`/`h2`, vendored `h3` (через модули-гейты `h3/vendored.rs`), `quinn`, `tokio`, `proptest`. Спецификация: `docs/superpowers/specs/2026-12-08-owf-framing-design.md` (ревизия `v2.4`).

## Global Constraints

- **Спецификация-источник истины:** `docs/superpowers/specs/2026-12-08-owf-framing-design.md` (ревизия `v2.4`) — не отклоняться от раскладок байтов, констант (`MAX_FRAME_LEN = 16_383`, `MAX_PRE_OPEN_PAD_BYTES = 16_384`, `OPEN_READ_TIMEOUT = 10 с`, `OWF_CONNECT_BUDGET = 10 с`, `FIRST_RESPONSE_HOLD_WITH_DATA = 1500 мс`, `SERVER_FIRST_HOLD = 50 мс`, `OPEN_OK_TIMEOUT = 14 с`, окно `Cookie` `±300 с` с ротацией `120 с`, длина стартового маркера `PAD` `16..=63 Б`) и правил парковки/ошибок.
- **Монорепо-инварианты (`AGENTS.md`):** только `aws-lc-rs` для TLS/крипто (не тянуть `ring`), не обращаться к vendored `h3`/`sockudo_ws`/`quinn_proto`/`rustls`/`hyper` мимо гейт-модулей `*/vendored.rs`, не логировать `owf_secret`/ключи/токены, держать метрики low-cardinality.
- **Размещение тестов:** строго в подкаталогах `tests/` рядом с модулем (`<dir>/tests/<name>.rs`), без inline `#[cfg(test)] mod tests {}`.
- **Двуязычная документация:** любые правки пользовательской документации вносить синхронно в пары `*.md` и `*.ru.md`.
- **Индекс Git и очистка диска:** перед каждым коммитом проверять `git status --short` и `git diff --cached --name-only`; коммитить строго свои пути через `git commit -m "..." -- <paths>`. После тестовых прогонов каждой задачи подчищать тяжёлые промежуточные тестовые бинарники в `target/debug/deps/` (`cargo clean -p <crate>` или удаление `target/debug/deps/<test-*>`), чтобы не забивать диск.
- **Деплой запрещён:** ничего не выкатывать и не перезапускать на боевых узлах без отдельной явной команды владельца.

---

## Карта создаваемых и изменяемых файлов

- **Фаза 0:**
  - Modify: `bins/outline-server/src/server/bootstrap/axum.rs` (удаление безусловного `.enable_connect_protocol()` на H2)
  - Modify: `crates/outline-transport/src/ws_mode_cache.rs` и `crates/outline-transport/src/dial_plan.rs` (лестница `WsH3 → WsH1` без `WsH2`)
  - Modify: `crates/outline-wire/src/xhttp.rs` и `crates/outline-transport/src/xhttp/mod.rs` (`StreamOne` по умолчанию на H2/H3 при отсутствии `?mode=packet-up`)
  - Modify: `bins/outline-server/src/server/transport/xhttp/handlers.rs` (замена `505` в `xhttp_stream_one` на `unmatched_xhttp_response`)
  - Test: `bins/outline-server/src/server/tests/fallback.rs`, `bins/outline-server/src/server/tests/xhttp.rs`, `crates/outline-transport/src/tests/`
- **Фаза 1a (`outline-wire`):**
  - Create: `crates/outline-wire/src/owf/mod.rs`
  - Create: `crates/outline-wire/src/owf/cookie.rs`
  - Create: `crates/outline-wire/src/owf/frames.rs`
  - Create: `crates/outline-wire/src/owf/tests/mod.rs`
  - Create: `crates/outline-wire/src/owf/tests/cookie.rs`
  - Create: `crates/outline-wire/src/owf/tests/frames.rs`
  - Modify: `crates/outline-wire/src/lib.rs`
- **Фаза 1a (`outline-transport`):**
  - Modify: `crates/outline-transport/src/request_headers.rs` и `crates/outline-transport/src/tests/request_headers.rs` (слот `Field::Cookie` и `CarrierSlots::cookie`)
  - Create: `crates/outline-transport/src/owf/mod.rs`
  - Create: `crates/outline-transport/src/owf/cookie_cache.rs`
  - Create: `crates/outline-transport/src/owf/tcp.rs`
  - Create: `crates/outline-transport/src/owf/tests/mod.rs`
  - Modify: `crates/outline-transport/src/xhttp/{mod.rs,h2.rs,h3.rs}` и `crates/outline-transport/src/lib.rs`
- **Фаза 1a (`outline-server`):**
  - Modify: `bins/outline-server/src/config/{endpoint.rs,file.rs,user_entry.rs,validation.rs,resolved.rs}` и `bins/outline-server/src/server/auth.rs` (публикация `ROOT_HTTP_AUTH_COOKIE_NAME` внутри крейта)
  - Create: `bins/outline-server/src/server/transport/owf/mod.rs`
  - Create: `bins/outline-server/src/server/transport/owf/auth.rs`
  - Create: `bins/outline-server/src/server/transport/owf/relay_tcp.rs`
  - Create: `bins/outline-server/src/server/transport/owf/h2_axum.rs`
  - Create: `bins/outline-server/src/server/transport/owf/h3.rs`
  - Create: `bins/outline-server/src/server/tests/owf.rs`
  - Modify: `bins/outline-server/src/server/transport/mod.rs`, `bins/outline-server/src/server/bootstrap/axum.rs`, `bins/outline-server/src/server/h3/mod.rs`
- **Фаза 1a (`outline-uplink`, `outline-tun`, `outline-client`, документация):**
  - Modify: `crates/outline-uplink/src/{config.rs,wire_spec.rs,error_classify.rs,probe/transport.rs,probe/dns.rs,manager/mode_downgrade.rs,manager/standby/mod.rs,manager/standby/keepalive.rs,manager/standby/refill.rs,manager/snapshot.rs,manager/probe/outcome.rs,manager/probe/keepalive.rs,manager/probe/scheduler.rs,probe/mod.rs}`
  - Modify: `crates/outline-tun/src/tcp/{mod.rs,engine/connect.rs}`
  - Modify: `bins/outline-client/src/{config/schema.rs,config/load/uplinks/,proxy/tcp/}`
  - Create: `bins/outline-client/tests/e2e_owf_tcp.rs`
  - Modify: `AGENTS.md`, `README.md`, `README.ru.md`, `bins/outline-server/README.md`, `bins/outline-server/README.ru.md`, `bins/outline-client/README.md`, `bins/outline-client/README.ru.md`

---

### Задача 1 (Фаза 0.1): Сверка с Caddy, отключение `SETTINGS_ENABLE_CONNECT_PROTOCOL` на H2 и переход лестницы `WsH3 → WsH1`

**Files:**
- Modify: `bins/outline-server/src/server/bootstrap/axum.rs:1035-1063`
- Modify: `crates/outline-transport/src/ws_mode_cache.rs:60-220`
- Modify: `crates/outline-transport/src/dial_plan.rs:325-415`
- Test: `bins/outline-server/src/server/tests/` (тесты H2 `SETTINGS` / WS-H2) и `crates/outline-transport/src/tests/`

**Interfaces:**
- Consumes: существующий `HyperBuilder` в `axum.rs`, `TransportMode` в `outline-transport`.
- Produces:
  - Серверный HTTP/2 listener по умолчанию **не** вызывает `.enable_connect_protocol()` (вспомогательный тестовый билдер может принимать `enable_h2_connect: bool` только для изолированных unit-тестов `connect_websocket_h2`, в production `false`).
  - Лестница `TransportMode::WsH3` в `dial_plan.rs` и `ws_mode_cache.rs` при сбое H3 спускается напрямую на `TransportMode::WsH1` (`WsH3 → WsH1`), минуя `WsH2`. Лестница `XhttpH3 → XhttpH2 → XhttpH1` остаётся без изменений.

- [ ] **Шаг 1: Проверить живой Caddy в Docker на отсутствие `ENABLE_CONNECT_PROTOCOL` (0x08) в H2 `SETTINGS`**

Запустить одноразовый контейнер `caddy:2` (или локальный скрипт из `scripts/fingerprint-drift`) и проверить кадр HTTP/2 `SETTINGS`:

```bash
bash -c 'docker run --rm -d --name caddy-h2-check -p 18443:443 caddy:2 caddy respond --listen :443 --body "ok" >/dev/null && sleep 2 && python3 -c "
import socket, ssl
ctx = ssl._create_unverified_context()
ctx.set_alpn_protocols([\"h2\"])
with socket.create_connection((\"127.0.0.1\", 18443), timeout=5) as sock:
    with ctx.wrap_socket(sock, server_hostname=\"localhost\") as tls:
        tls.sendall(b\"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\")
        hdr = tls.recv(9)
        length, ftype = int.from_bytes(hdr[:3], \"big\"), hdr[3]
        body = tls.recv(length)
        params = [(int.from_bytes(body[i:i+2], \"big\"), int.from_bytes(body[i+2:i+6], \"big\")) for i in range(0, len(body), 6)]
        print(\"ftype=\", ftype, \"params=\", params)
        assert all(pid != 0x08 for pid, _ in params), \"Caddy unexpectedly advertised ENABLE_CONNECT_PROTOCOL\"
" ; docker rm -f caddy-h2-check >/dev/null 2>&1 || true'
```
Ожидается: `ftype= 4` (`SETTINGS`), список параметров без `0x08` (`SETTINGS_ENABLE_CONNECT_PROTOCOL`). (Если Docker недоступен или версия Go в образе изменила поведение — остановиться и доложить владельцу перед правкой кода).

- [ ] **Шаг 2: Написать падающие тесты на отсутствие `ENABLE_CONNECT_PROTOCOL` у сервера и фолбэк `WsH3 → WsH1`**

В серверном тесте H2-профиля Caddy проверить, что сырой кадр `SETTINGS` от нашего TLS H2-листенера не содержит параметра `0x0008`:

```rust
#[tokio::test]
async fn h2_server_settings_omit_enable_connect_protocol_like_caddy() -> anyhow::Result<()> {
    // Поднять штатный TLS listener outline-server, отправить H2 client preface
    // "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", прочитать первый SETTINGS кадр и убедиться,
    // что ни один 6-байтовый слот (id: u16, val: u32) не имеет id == 0x0008.
    // ...
    assert!(
        !setting_ids.contains(&0x0008),
        "server H2 SETTINGS must not advertise ENABLE_CONNECT_PROTOCOL (0x08): {setting_ids:?}"
    );
    Ok(())
}
```

В `crates/outline-transport/src/tests/` добавить тест `ws_h3_failure_downgrades_directly_to_ws_h1`, проверяющий, что `ws_mode_cache::record_failure(&url, TransportMode::WsH3)` зажимает `effective_mode(&url, TransportMode::WsH3)` сразу в `TransportMode::WsH1`.

- [ ] **Шаг 3: Запустить новые тесты и убедиться, что они падают**

Run: `cargo test -p outline-transport ws_h3_failure_downgrades_directly_to_ws_h1 && cargo test -p outline-server h2_server_settings_omit_enable_connect_protocol_like_caddy`
Expected: FAIL (сервер шлёт `0x0008`, `ws_mode_cache` спускает `WsH3` в `WsH2`).

- [ ] **Шаг 4: Убрать `.enable_connect_protocol()` из `axum.rs` и перевести лестницу `WsH3` на `WsH3 → WsH1`**

В `bins/outline-server/src/server/bootstrap/axum.rs`:
```rust
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(H2_CADDY_MAX_CONCURRENT_STREAMS)
        .max_frame_size(H2_CADDY_MAX_FRAME_SIZE)
        .max_header_list_size(H2_CADDY_MAX_HEADER_LIST_SIZE)
        .initial_stream_window_size(Some(profile.h2_stream_window_bytes))
        .initial_connection_window_size(Some(profile.h2_connection_window_bytes))
        .max_send_buf_size(profile.h2_max_send_buf_size)
        .keep_alive_interval(Some(Duration::from_secs(45)))
        .keep_alive_timeout(Duration::from_secs(20));
```

В `crates/outline-transport/src/ws_mode_cache.rs` и `crates/outline-transport/src/dial_plan.rs`:
```rust
    let new_max = match failed {
        TransportMode::WsH3 | TransportMode::WsH2 => TransportMode::WsH1,
        _ => return,
    };
```
И в `dial_plan.rs::connect_ws_h3_with_fallback` (и `connect_ws_h3_without_feature`) при ошибке H3 сразу вызывать `connect_websocket_http1(options)` с `fallback = "http1"`. Обновить существующие тесты сервера/клиента, которые ранее рассчитывали на `ws_h2` через штатный `build_http_server_builder`.

- [ ] **Шаг 5: Прогнать тесты затронутых пакетов и закоммитить**

Run: `cargo test -p outline-transport && cargo test -p outline-uplink && cargo test -p outline-server`
Expected: PASS.

```bash
git status --short
git commit -m "feat(transport,server): omit H2 ENABLE_CONNECT_PROTOCOL and drop ws_h2 from ws_h3 ladder" -- \
  bins/outline-server/ crates/outline-transport/ crates/outline-uplink/
```

---

### Задача 2 (Фаза 0.2): `xhttp stream-one` по умолчанию на H2/H3 и устранение утечки `505` + `x-padding` на H1

**Files:**
- Modify: `crates/outline-transport/src/xhttp/mod.rs:206-252`
- Modify: `bins/outline-server/src/server/transport/xhttp/handlers.rs:300-318, 605-620`
- Test: `crates/outline-transport/src/xhttp/tests/`, `bins/outline-server/src/server/tests/{xhttp.rs,fallback.rs}`

**Interfaces:**
- Consumes: `outline_wire::xhttp::XhttpSubmode`, `unmatched_xhttp_response` в `handlers.rs`.
- Produces:
  - На клиенте URL без явного `?mode=...` на `TransportMode::XhttpH2` и `TransportMode::XhttpH3` использует `XhttpSubmode::StreamOne` по умолчанию (явный `?mode=packet-up` выбирает `PacketUp`; `TransportMode::XhttpH1` всегда зажимается в `PacketUp`; при сбое `stream-one` `xhttp_submode_cache` по-прежнему переключает хост на `packet-up`).
  - На сервере запрос `POST <base>` (или `?mode=stream-one`) по `HTTP/1.1` / `HTTP/1.0` не возвращает `505 HTTP Version Not Supported` с `x-padding`, а уходит в `unmatched_xhttp_response` (`unmatched_route_response`).

- [ ] **Шаг 1: Написать падающие тесты на дефолт `StreamOne` для H2/H3 и на отсутствие `505` + `x-padding` при H1 `POST`**

В `crates/outline-transport/src/xhttp/` добавить тест:
```rust
#[tokio::test]
async fn bare_xhttp_url_defaults_to_stream_one_on_h2_and_h3_and_packet_up_on_h1() {
    let bare = url::Url::parse("https://example.com/xh").unwrap();
    assert_eq!(resolve_effective_submode(&bare, TransportMode::XhttpH3).await, XhttpSubmode::StreamOne);
    assert_eq!(resolve_effective_submode(&bare, TransportMode::XhttpH2).await, XhttpSubmode::StreamOne);
    assert_eq!(resolve_effective_submode(&bare, TransportMode::XhttpH1).await, XhttpSubmode::PacketUp);

    let explicit_pkt = url::Url::parse("https://example.com/xh?mode=packet-up").unwrap();
    assert_eq!(resolve_effective_submode(&explicit_pkt, TransportMode::XhttpH3).await, XhttpSubmode::PacketUp);
}
```

В `bins/outline-server/src/server/tests/fallback.rs` добавить кейс `POST <base>` и `POST <base>/<session>?mode=stream-one` по **HTTP/1.1**: ответ обязан побайтово совпадать с `unknown` (`cover-site` / `unmatched_route_response`) и **не** содержать заголовка `x-padding` и статуса `505`.

- [ ] **Шаг 2: Запустить тесты и убедиться, что они падают**

Run: `cargo test -p outline-transport bare_xhttp_url_defaults_to_stream_one && cargo test -p outline-server fallback`
Expected: FAIL (`resolve_effective_submode` возвращает `PacketUp`; сервер на H1 `POST <base>` отдаёт `505` с `x-padding`).

- [ ] **Шаг 3: Реализовать выбор `StreamOne` на клиенте и уход в `unmatched_xhttp_response` на H1 в сервере**

В `crates/outline-transport/src/xhttp/mod.rs` добавить разбор явного `?mode=packet-up` (`packet_up`):
```rust
pub fn submode_from_url_for_mode(url: &Url, mode: TransportMode) -> XhttpSubmode {
    if matches!(mode, TransportMode::XhttpH1) {
        return XhttpSubmode::PacketUp;
    }
    if let Some(q) = url.query() {
        for pair in q.split('&') {
            if let Some(val) = pair.strip_prefix("mode=") {
                return match val {
                    "packet-up" | "packet_up" => XhttpSubmode::PacketUp,
                    "stream-one" | "stream_one" => XhttpSubmode::StreamOne,
                    _ => XhttpSubmode::StreamOne,
                };
            }
        }
    }
    XhttpSubmode::StreamOne
}
```
В `bins/outline-server/src/server/transport/xhttp/handlers.rs` проверить `HTTP_09 | HTTP_10 | HTTP_11` на входе ветки `stream-one` **до** потери исходного `XhttpHttpRequest`, вызывая `return unmatched_xhttp_response(&state, request).await;` вместо `short_status(StatusCode::HTTP_VERSION_NOT_SUPPORTED)`. Обновить старый unit-тест в `tests/xhttp.rs:531`, если он проверял статус `505` на H1.

- [ ] **Шаг 4: Прогнать тесты и закоммитить Фазу 0**

Run: `cargo test -p outline-wire && cargo test -p outline-transport && cargo test -p outline-server`
Expected: PASS.

```bash
git status --short
git commit -m "feat(xhttp): default H2/H3 to stream-one and route H1 stream-one probes to fallback" -- \
  crates/outline-transport/ bins/outline-server/
```

---

### Задача 3 (Фаза 1a.1): Чистый кодек `outline_wire::owf` (`Cookie`, `accept_tag`, TLV-кадры, `OPEN`/`OPEN_OK`)

**Files:**
- Create: `crates/outline-wire/src/owf/mod.rs`
- Create: `crates/outline-wire/src/owf/cookie.rs`
- Create: `crates/outline-wire/src/owf/frames.rs`
- Create: `crates/outline-wire/src/owf/tests/mod.rs`
- Create: `crates/outline-wire/src/owf/tests/cookie.rs`
- Create: `crates/outline-wire/src/owf/tests/frames.rs`
- Modify: `crates/outline-wire/src/lib.rs`

**Interfaces:**
- Consumes: `blake3`, `base64::engine::general_purpose::URL_SAFE_NO_PAD`, `bytes::{Bytes, BytesMut}`, `http::{HeaderMap, HeaderValue, header::COOKIE}`, `crate::target::{TargetAddr, parse_target_addr}`, `crate::resume::SessionId`, `zeroize::{Zeroize, ZeroizeOnDrop}`.
- Produces (в `outline_wire::owf`):
  - Константы: `OWF_VERSION: u8 = 0x01`, `DEFAULT_COOKIE_NAME: &str = "sid"`, `COOKIE_ROTATE_BUCKET_SECS: u64 = 120`, `COOKIE_MAX_SKEW_SECS: i64 = 300`, `ACCEPT_MARKER_MIN_LEN: usize = 16`, `ACCEPT_MARKER_MAX_LEN: usize = 63`, `ACCEPT_TAG_LEN: usize = 16`, `MAX_FRAME_LEN: usize = 16_383`, `MAX_PRE_OPEN_PAD_BYTES: usize = 16_384`, `H2_DATA_PAYLOAD_MAX: usize = 16_375`.
  - Ключи и куки (`cookie.rs`):
    - `pub struct OwfSecret([u8; 32])` (`ZeroizeOnDrop`, `from_base64url(&str) -> Result<Self, OwfKeyError>`, `to_base64url(&self) -> String`)
    - `pub struct OwfAuthKey([u8; 32])` (`OwfAuthKey::derive(secret: &OwfSecret) -> Self` с контекстом `"owf v1 user cookie key"`)
    - `pub fn normalize_authority(raw: &str) -> String` (`trim().to_ascii_lowercase()`)
    - `pub fn encode_cookie_token(auth_key: &OwfAuthKey, nonce: [u8; 8], ts_sec: u32, authority: &str, base_path: &str) -> String` (`28 Б` → `38` символов `URL_SAFE_NO_PAD`)
    - `pub fn verify_cookie_headers<I>(headers: &HeaderMap, cookie_name: &str, authority: &str, base_path: &str, now_unix_sec: u64, users: I) -> Option<(usize, [u8; 8])>` где `I: IntoIterator<Item = &OwfAuthKey>` — обходит **все** `headers.get_all(COOKIE)`, режет каждый по `';'`, проверяет `|now - ts| <= 300`, сравнивает 16-байтовый MAC в константное время (`u128` XOR-аккумулятор без раннего выхода по байтам) и возвращает `(user_index, cookie_nonce)`.
    - `pub fn compute_accept_tag(auth_key: &OwfAuthKey, cookie_nonce: &[u8; 8]) -> [u8; 16]` (`BLAKE3::keyed_hash(key, "owf-accept-v1" || cookie_nonce)[0..16]`)
    - `pub fn build_accept_marker_frame(auth_key: &OwfAuthKey, cookie_nonce: &[u8; 8], extra_pad: &[u8]) -> Bytes` (`extra_pad.len() <= 47`, кадр `[0x01, (16 + extra_pad.len()) as u8, tag[16], extra_pad...]`)
    - `pub enum AcceptMarkerCheck { NeedMore, Verified { consumed: usize }, Rejected }` + `pub fn verify_accept_marker_prefix(buf: &[u8], expected_tag: &[u8; 16]) -> AcceptMarkerCheck` (мгновенно возвращает `Rejected`, если `buf[0] != 0x01` или `buf.len() >= 2 && !(16..=63).contains(&buf[1])`, никогда не ждёт больше `65` байт).
  - Кадры (`frames.rs`):
    - `pub enum OwfOpenMode { Fresh { is_udp: bool, resume_capable: bool, dgram_capable: bool, target: TargetAddr, home_affinity: Option<SessionId> }, Resume { is_udp: bool, dgram_capable: bool, session_id: SessionId, down_acked: u64 } }`
    - `pub enum OwfOpenStatus { Ok = 0x00, ConnectRefused = 0x01, ConnectTimeout = 0x02, DnsNxdomain = 0x03, TargetDeniedOrUnreachable = 0x04, ResumeMiss = 0x05, UnsupportedVersion = 0x06, ResumeTruncated = 0x07 }`
    - `pub struct OwfOpenOk { pub status: OwfOpenStatus, pub issued_session: Option<SessionId>, pub resume_hit: Option<OwfResumeHit>, pub dgram_ok: bool }` (`OwfResumeHit { Tcp { up_acked: u64, replay_len: u64 }, Udp }`)
    - `pub enum OwfResetCode { Abort = 0x00, ProtocolError = 0x01, UpstreamReset = 0x02, ResourceLimit = 0x03 }`
    - `pub enum OwfFrame { Data(Bytes), Pad(usize), Open(OwfOpenMode), OpenOk(OwfOpenOk), Fin, Reset(OwfResetCode), Udp { target: Option<TargetAddr>, payload: Bytes } }`
    - Функции кодирования `encode_frame_into(&OwfFrame, &mut BytesMut)` и потоковый декодер `OwfStreamDecoder` (отслеживающий фазу `BeforeOpen { pre_open_pad_bytes }` / `AfterOpen`, отвергающий кадры `> MAX_FRAME_LEN`, пустой `DATA`, повторный `OPEN` или `DATA` до `OPEN` ошибкой `OwfDecodeError::ProtocolViolation`).

- [ ] **Шаг 1: Написать unit-тесты и `proptest` в `crates/outline-wire/src/owf/tests/{mod.rs,cookie.rs,frames.rs}`**

Покрыть:
1. `cookie_roundtrip_and_multi_header_crumbs` (несколько заголовков `cookie` в `HeaderMap` на H2/H3, лишние куки рядом с `sid`, разный регистр `Authority`).
2. `cookie_rejects_wrong_authority_wrong_base_path_and_expired_skew` (`±300 с` проходит, `301 с` — `None`).
3. `accept_marker_rejects_html_empty_and_binary_0x01_blobs_within_65_bytes` (проверка на `b""`, `b"<html>..."`, `[0x01, 0x00]`, `[0x01, 0x80, 0x00, 0x10, 0x00]`, `[0x01, 20, 0u8; 20]` с чужим тегом → везде `AcceptMarkerCheck::Rejected`).
4. `proptest` round-trip для всех вариантов `OwfFrame` (`OPEN` fresh/resume TCP/UDP, `OPEN_OK` всех статусов, `DATA` `1..=16_383`, `PAD` `0..=16_383`, `FIN`, `RESET`, `UDP` с адресом и без) при произвольной побайтовой нарезке входного потока.
5. `decoder_enforces_max_frame_len_and_pre_open_pad_budget` (`len = 16_384` → ошибка; `> 16_384` байт `PAD` до `OPEN` → ошибка).

- [ ] **Шаг 2: Запустить `cargo test -p outline-wire` и убедиться в ошибке компиляции (модуля `owf` ещё нет)**

Run: `cargo test -p outline-wire`
Expected: FAIL (`unresolved module owf`).

- [ ] **Шаг 3: Реализовать `crates/outline-wire/src/owf/{mod.rs,cookie.rs,frames.rs}` и подключить `pub mod owf;` в `lib.rs`**

Ключевые детали реализации:
- Для `quic_varint` вынести общие чистые хелперы `encode_varint` / `decode_varint` (сейчас часть живёт в `h3_datagram.rs`) без дублирования кода:
```rust
pub fn varint_len(v: u64) -> usize {
    match v {
        0..=63 => 1,
        64..=16_383 => 2,
        16_384..=1_073_741_823 => 4,
        _ => 8,
    }
}
```
- В `verify_cookie_headers` сравнение 16-байтового MAC делать без раннего выхода:
```rust
fn ct_eq_16(a: &[u8; 16], b: &[u8]) -> bool {
    if b.len() != 16 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
```
- В `OwfFrameEncoder::pack_h2_record` гарантировать, что суммарный размер буфера (`[OPEN/OPEN_OK] + DATA + [PAD]`) не превышает `H2_DATA_PAYLOAD_MAX = 16_375`, используя `crate::padding_frames::even_piece_lens` для крупных `DATA`.

- [ ] **Шаг 4: Запустить тесты `outline-wire` и закоммитить**

Run: `cargo test -p outline-wire`
Expected: PASS (все unit и `proptest` зелёные).

```bash
git status --short
git commit -m "feat(wire): add OWF single-layer TLV codec, cookie auth, and accept_tag" -- \
  crates/outline-wire/
```

---

### Задача 4 (Фаза 1a.2): Слот `Field::Cookie` в таблицах `request_headers.rs` со сверкой позиции в браузерах

**Files:**
- Modify: `crates/outline-transport/src/request_headers.rs`
- Test: `crates/outline-transport/src/tests/` (тесты `request_headers`)

**Interfaces:**
- Consumes: существующие таблицы `CHROMIUM_FETCH_*`, `FIREFOX_FETCH_*`, `SAFARI_FETCH_*` в `request_headers.rs`.
- Produces:
  - Новое поле `pub(crate) cookie: Option<HeaderValue>` в `CarrierSlots` (по умолчанию `None`).
  - Вариант `Field::Cookie` в `FETCH`-таблицах (`H1`, `H2`, `H3`) для Chromium, Firefox и Safari на измеренной позиции браузера. При `slots.cookie == None` заголовок пропускается (существующие запросы `xhttp` и `ws` не меняются ни на байт).

- [ ] **Шаг 1: Проверить позицию заголовка `cookie` у `fetch()` в браузерах**

Проверить по эталонам `scripts/fingerprint-drift/baseline/*.json` (или одноразовым захватом в браузерном образе `browsers:local` с установленным `document.cookie = "sid=test"` перед `fetch('/api', { method: 'POST', body: new Uint8Array([1]) })`), на какой позиции относительно `Accept-Language` / `Sec-Fetch-*` / `Priority` стоят `cookie` в Chromium (после `Accept-Encoding` / перед `Accept-Language` или после `Referer` — зафиксировать по замеру), Firefox (после `Connection`/`Origin` или перед `Sec-Fetch-Dest`) и Safari.

- [ ] **Шаг 2: Написать падающие тесты на `CarrierSlots::cookie`**

Добавить тесты:
1. При `CarrierSlots { cookie: None, .. }` порядок и состав заголовков для Chromium/Firefox/Safari на `H1`/`H2`/`H3` идентичен текущему; `Content-Type` для `FetchPost` отсутствует.
2. При `CarrierSlots { cookie: Some(HeaderValue::from_static("sid=abc")), .. }` заголовок `cookie` (и `Cookie` в `h1_wire_name`) присутствует ровно один раз на измеренной позиции профиля браузера, а при `Strategy::None` (без браузерного профиля) всё равно добавляется в `HeaderMap`, чтобы аутентификация `owf` работала и с отключённым профилем отпечатка!

- [ ] **Шаг 3: Запустить тесты `outline-transport` и убедиться, что они не компилируются**

Run: `cargo test -p outline-transport request_headers`
Expected: FAIL (`CarrierSlots` has no field `cookie`).

- [ ] **Шаг 4: Добавить `Field::Cookie` и `CarrierSlots::cookie` в `request_headers.rs`**

Учесть важный крайний случай: когда `profile == None` (`Strategy::None`), `browser_headers` возвращает только обязательные протокольные слоты (`Host`, `Content-Length`, `Cookie`, `Sec-WebSocket-Key`), чтобы `owf`-запрос никогда не терял `Cookie` при `fingerprint_profile = "none"`.

- [ ] **Шаг 5: Запустить тесты и закоммитить**

Run: `cargo test -p outline-transport`
Expected: PASS.

```bash
git status --short
git commit -m "feat(transport): add browser-positioned Cookie slot to request_headers" -- \
  crates/outline-transport/
```

---

### Задача 5 (Фаза 1a.3): Серверный `[[endpoint]] kind = "owf"` на `stream-one` (H2 и H3), мгновенный fallback и TCP-relay

**Files:**
- Modify: `bins/outline-server/src/server/auth.rs:16` (расширить видимость `ROOT_HTTP_AUTH_COOKIE_NAME` до `pub(crate)`)
- Modify: `bins/outline-server/src/config/{endpoint.rs,file.rs,user_entry.rs,validation.rs,resolved.rs}`
- Create: `bins/outline-server/src/server/transport/owf/mod.rs`
- Create: `bins/outline-server/src/server/transport/owf/auth.rs`
- Create: `bins/outline-server/src/server/transport/owf/relay_tcp.rs`
- Create: `bins/outline-server/src/server/transport/owf/h2_axum.rs`
- Create: `bins/outline-server/src/server/transport/owf/h3.rs`
- Modify: `bins/outline-server/src/server/transport/mod.rs`, `bins/outline-server/src/server/bootstrap/axum.rs`, `bins/outline-server/src/server/h3/mod.rs`
- Test: `bins/outline-server/src/config/tests/`, `bins/outline-server/src/server/tests/owf.rs`

**Interfaces:**
- Consumes: `outline_wire::owf::*`, `connect_tcp_target` из `server/connect.rs`, `unmatched_route_response` и `h3_fallback_handle` из `server/transport/fallback/`.
- Produces:
  - В `UserEntry`: `pub owf_secret: Option<String>` (скрыто как `<redacted>` в `Debug`; также поддерживается в `POST /control/users`, если `UserEntry` общий).
  - В `EndpointKind`: вариант `Owf` (`#[serde(rename = "owf")]`; `is_ss()` возвращает `false` для `Owf` — проверить ВСЕ вызовы `is_ss()` в `bins/outline-server`, чтобы `is_ss()` был `matches!(self, WsSs | WsSsTcp | WsSsUdp | XhttpSs | XhttpSsTcp | XhttpSsUdp)`, а НЕ `!self.is_vless()`!).
  - В `EndpointSection` и `EndpointConfig`:
    - изменить `EndpointSection::padded` с `bool` на `Option<bool>`: для старых `EndpointKind` сохраняется `padded.unwrap_or(false)`, а для `EndpointKind::Owf` значение **`padded = false` недоступно и отвергается валидатором конфига** (`"endpoint kind = \"owf\" is always padded; padded = false is not supported"`), при отсутствии `padded` или `padded = true` эндпоинт `Owf` всегда работает с включённым паддингом (`0..=256 Б` по умолчанию, даже если секция `[padding]` не задана в конфиге сервера, либо с диапазоном из `[padding]` при `max_bytes > 0`) и `EarlyShaper`;
    - добавить `pub cookie_name: Option<String>` (в `EndpointConfig` разрешается в `String`, по умолчанию `"sid"`, валидатор отвергает пустую строку, пробелы/разделители RFC 6265 и совпадение с `ROOT_HTTP_AUTH_COOKIE_NAME`; также требует хотя бы одного enabled-пользователя с `owf_secret`, если настроен `EndpointKind::Owf`).
  - Константы `owf`-сервера: `OPEN_READ_TIMEOUT = Duration::from_secs(10)`, `OWF_CONNECT_BUDGET = Duration::from_secs(10)`, `FIRST_RESPONSE_HOLD_WITH_DATA = Duration::from_millis(1500)`, `SERVER_FIRST_HOLD = Duration::from_millis(50)`.
  - Обработчики `owf_h2_handler` (`axum`) и `owf_h3_handle` (H3 accept-loop):
    1. Проверяют `method == Method::POST`, версию (`HTTP_2` на axum; `HTTP_3` на H3) и `verify_cookie_headers` по `headers.get_all(COOKIE)` **до чтения тела**. При любом несовпадении — немедленный вызов `unmatched_route_response` (на TCP listener) или `h3_fallback_handle` (на H3 listener).
    2. Строят синхронный маркер `build_accept_marker_frame(&user.auth_key, &cookie_nonce, &random_extra_pad)` (`extra_pad` `0..=47` Б) и отправляют `200 OK` (`server: Caddy`, `content-type: application/octet-stream`, без `x-padding` и без `x-outline-*`) в один flush с маркером (`futures_util::stream::once(std::future::ready(Ok(Frame::data(marker)))).chain(rx_stream)` на H2; `stream.send_response(resp).await` и тут же синхронно `send_half.send_data(marker).await` до `tokio::spawn` на H3).
    3. В `relay_tcp.rs`: читают первый `OwfFrame::Open` под `OPEN_READ_TIMEOUT = 10 с` и `MAX_PRE_OPEN_PAD_BYTES = 16_384` (в Фазе 1a при `is_udp == true` или `HAS_RESUME` пока возвращают `OPEN_OK(TargetDeniedOrUnreachable / ResumeMiss)` — они реализуются в Фазах 2 и 3), плюс захватывают уже пришедший в том же первом чанке `OwfFrame::Data` (если клиент прислал его вместе с `OPEN`).
    4. Вызывают `tokio::time::timeout(OWF_CONNECT_BUDGET, connect_tcp_target(...))`: маппят таймаут в `OwfOpenStatus::ConnectTimeout`, `ConnectionRefused` в `ConnectRefused`, ошибки DNS (`dns lookup`) в `DnsNxdomain`, ошибки `OutboundFilter`/прочие в `TargetDeniedOrUnreachable`; при `status != Ok` шлют `OPEN_OK(status) + PAD(40..160 Б)` и закрывают поток.
    5. После успешного `connect`: если был начальный `DATA` — пишут его в `TcpStream` и ждут первый чанк от цели до `FIRST_RESPONSE_HOLD_WITH_DATA = 1500 мс`; если начального `DATA` не было — ждут до `SERVER_FIRST_HOLD = 50 мс`. Склеивают `OPEN_OK(Ok) + [первый чанк цели (всегда через EarlyShaper на H2)] + [PAD]` в один буфер с соблюдением `H2_DATA_PAYLOAD_MAX = 16_375` и переходят в двунаправленный цикл `DATA` / `PAD` / half-close `FIN` (`TcpStream::shutdown`) / `RESET`.

- [ ] **Шаг 1: Написать тесты конфигурации и серверные интеграционные тесты `bins/outline-server/src/server/tests/owf.rs`**

Обязательные тесты:
1. Валидация конфига: `padded = false` на `kind = "owf"` отвергается валидатором, а без поля `padded` разрешается в `padded == true` с активным диапазоном `0..=256` даже без секции `[padding]`; `cookie_name = "auth_attempts"` отвергается; `owf_secret` редактируется в `Debug`; `EndpointKind::Owf.is_ss() == false` и `is_vless() == false`.
2. Активное зондирование (H2 и H3 с настроенным `[http_fallback]` cover-site): запросы на `/api/v1/sync` без куки, с битой кукой, с кукой для другого `authority` или другого `base_path`, с просроченным `ts_sec` (`now - 305`), методом `GET`, а также `POST` по **HTTP/1.1** возвращают ответ, побайтово равный запросу на `/unknown-path` (статус, заголовки без `x-padding`, тело cover-site).
3. Полный TCP round-trip через `owf` на H2 и H3 (эхо-апстрим): проверка, что первый кадр ответа — `PAD` длиной `16..=63` с валидным `accept_tag`, затем `OPEN_OK(Ok)` склеен в один фрейм тела с первым ответом эхо-сервера (`EarlyShaper`), работает half-close `FIN` (`c→s` закрылся, `s→c` досылает хвост и шлёт свой `FIN`), а при закрытом порту цели приходит `OPEN_OK(ConnectRefused) + PAD` и `END_STREAM`.
4. Проверка на уровне сырого TLS-сокета H2: `HEADERS (200 OK)` и стартовый маркер `PAD` уходят **одной TLS-записью** (нет второй мелкой записи на маркер).

- [ ] **Шаг 2: Запустить `cargo test -p outline-server owf` и убедиться, что тесты не компилируются**

Run: `cargo test -p outline-server owf`
Expected: FAIL.

- [ ] **Шаг 3: Реализовать конфиг и серверный модуль `server/transport/owf/*`**

Особое внимание при правке `EndpointKind::is_ss` в `bins/outline-server/src/config/endpoint.rs`:
```rust
    pub fn is_ss(self) -> bool {
        matches!(
            self,
            EndpointKind::WsSs
                | EndpointKind::WsSsTcp
                | EndpointKind::WsSsUdp
                | EndpointKind::XhttpSs
                | EndpointKind::XhttpSsTcp
                | EndpointKind::XhttpSsUdp
        )
    }

    pub fn is_owf(self) -> bool {
        matches!(self, EndpointKind::Owf)
    }
```

- [ ] **Шаг 4: Запустить все тесты `outline-server` и закоммитить**

Run: `cargo test -p outline-server`
Expected: PASS.

```bash
git status --short
git commit -m "feat(server): implement OWF stream-one endpoint on H2/H3 with instant cookie fallback" -- \
  bins/outline-server/
```

---

### Задача 6 (Фаза 1a.4): Клиентский транспорт `outline_transport::owf` (`owf_h3 → owf_h2`, кэш кук, `accept_tag`, `OPEN_OK_TIMEOUT = 14 с`)

**Files:**
- Create: `crates/outline-transport/src/owf/mod.rs`
- Create: `crates/outline-transport/src/owf/cookie_cache.rs`
- Create: `crates/outline-transport/src/owf/tcp.rs`
- Create: `crates/outline-transport/src/owf/tests/mod.rs`
- Modify: `crates/outline-transport/src/xhttp/{mod.rs,h2.rs,h3.rs}` и `crates/outline-transport/src/lib.rs`

**Interfaces:**
- Consumes: `outline_wire::owf::*`, пул `xhttp::h3_pool`, H2 пул/коннектор, `reused_h3_open_budget`, `request_headers::CarrierSlots`.
- Produces (в `outline_transport`):
  - Типизированные маркеры ошибок в `anyhow`-цепочке (`lib.rs`):
    - `pub struct OwfConfigRejected;` — ошибка проверки стартового маркера `accept_tag` (`200 OK` от `[http_fallback]` из-за часов/секрета): **не** помечает пуловый носитель мёртвым, **не** вызывает `xhttp_mode_cache::record_failure` и **не** спускается с `XhttpH3` на `XhttpH2`;
    - `pub struct TargetConnectRejected(pub outline_wire::owf::OwfOpenStatus);` — сервер вернул `OPEN_OK(status != Ok)`: классифицируется в `outline-uplink` так же, как `TryAgain` (персональный отказ цели, без штрафа здоровью аплинка).
  - `OwfCookieCache` (`cookie_cache.rs`): потокобезопасный кэш `HeaderValue` на ключ `(authority, base_path, cookie_name, ts_bucket_120s)` с сохранением соответствующего `cookie_nonce: [u8; 8]` для вычисления `expected_accept_tag`. Ограничен по размеру (например, LRU до 64 записей — guardrail `Bounded resources`).
  - `pub async fn connect_owf_tcp(...) -> Result<(OwfTcpWriter, OwfTcpReader)>`:
    1. На `TransportMode::XhttpH3` берёт тёплый носитель из `h3_pool` (в пределах `reused_h3_open_budget`): отправляет `POST <base_path>` с `Cookie` (без `?mode=stream-one` и без `x-*`), дожидается `200 OK` **и** читает первые байты тела до `AcceptMarkerCheck::Verified` в рамках того же `reused_h3_open_budget`!
       - Если на тёплом пуловом носителе сработал таймаут/транспортный обрыв **до** получения ответа — выполняет штатный `h3_pool::redial()` (как в `80f59d5b`), а при неудаче свежего H3 — спускается на `owf_h2` (`XhttpH2`)!
       - Если пришёл ответ без валидного `accept_tag` (`AcceptMarkerCheck::Rejected` или не-`200` статус) — логирует громкий `WARN` (сверяя заголовок `Date` ответа с системным временем клиента и подсказывая проверить системные часы и `owf_secret`) и немедленно возвращает ошибку с маркером `OwfConfigRejected` **без** редиала и **без** спуска на `XhttpH2`.
    2. Сразу после `AcceptMarkerCheck::Verified` предоставляет `(OwfTcpWriter, OwfTcpReader)`:
       - паддинг (`0..=256 Б` по умолчанию) и `EarlyShaper` (`covers_allowed = true` на H2) включены **безусловно всегда** без опций отключения; первый вызов `OwfTcpWriter::send_chunk` (или `flush_pending_open` по 50-мс таймеру для server-first протоколов) упаковывает `[cover PAD] + OPEN + [куски DATA по EarlyShaper на H2] + [PAD]` (с капом `H2_DATA_PAYLOAD_MAX = 16_375` на H2) и пишет в стрим;
       - `OwfTcpReader` ждёт `OwfFrame::OpenOk` не дольше `OPEN_OK_TIMEOUT = Duration::from_secs(14)`: при `status != Ok` возвращает ошибку с `TargetConnectRejected(status)`; при таймауте или обрыве после отправки `DATA` шлёт `RESET(Abort)` / сбрасывает стрим и завершает флоу ошибкой без повторной отправки тела.

- [ ] **Шаг 1: Написать тесты `crates/outline-transport/src/owf/tests/mod.rs`**

Покрыть:
1. `cookie_cache_reuses_identical_header_within_120s_bucket_and_rotates_on_next_bucket` (гарантия сжатия HPACK/QPACK и отсутствия протухания на 6-минутном пуле).
2. `fallback_200_ok_html_empty_or_0x01_blob_aborts_before_sending_open_and_skips_h2_fallback` (поддельный сервер отвечает `200 OK` с `b"<html>ok</html>"`, пустым телом и `[0x01, 20, 0xaa; 20]`: проверить по захваченным байтам запроса на сервере, что тело `POST` от клиента **пустое** — `OPEN` и `ClientHello` не утекли! — ошибка содержит `OwfConfigRejected`, и счётчик обращений к H2 равен `0`).
3. `slow_target_connect_4s_on_warm_h3_pool_does_not_trigger_stale_redial_or_duplicate_data` (прогреть `h3_pool`, затем подключиться через `owf_h3` к цели, чей `accept` задерживается на `4 с > reused_h3_open_budget`: соединение проходит с 1 раза, цель получает первые байты ровно 1 раз).
4. `open_ok_timeout_aborts_without_resending_client_data`.

- [ ] **Шаг 2: Запустить `cargo test -p outline-transport owf` и убедиться, что тесты не компилируются**

Run: `cargo test -p outline-transport owf`
Expected: FAIL.

- [ ] **Шаг 3: Реализовать `crates/outline-transport/src/owf/*` и экспортировать API в `lib.rs`**

Убедиться, что при сборке `outline-transport` с `--no-default-features` (без фичи `h3`) модуль `owf` чисто компилируется и при запросе `XhttpH3` штатно спускается на `XhttpH2`.

- [ ] **Шаг 4: Запустить тесты `outline-transport` (включая `--no-default-features`) и закоммитить**

Run: `cargo test -p outline-transport && cargo check -p outline-transport --no-default-features`
Expected: PASS.

```bash
git status --short
git commit -m "feat(transport): add client OWF TCP transport over H3/H2 stream-one" -- \
  crates/outline-transport/
```

---

### Задача 7 (Фаза 1a.5): Интеграция `UplinkTransport::Owf` в `outline-uplink`, `outline-tun` и `outline-client` + E2E тесты

**Files:**
- Modify: `crates/outline-uplink/src/{config.rs,wire_spec.rs,error_classify.rs,probe/mod.rs,probe/transport.rs,probe/dns.rs}` и `crates/outline-uplink/src/manager/{mode_downgrade.rs,snapshot.rs,standby/mod.rs,standby/keepalive.rs,standby/refill.rs,probe/outcome.rs,probe/keepalive.rs,probe/scheduler.rs}`
- Modify: `crates/outline-tun/src/tcp/{mod.rs,engine/connect.rs}`
- Modify: `bins/outline-client/src/config/{schema.rs,load/uplinks/}` и `bins/outline-client/src/proxy/tcp/`
- Create: `bins/outline-client/tests/e2e_owf_tcp.rs`

**Interfaces:**
- Consumes: `outline_wire::owf::OwfSecret`, `outline_transport::owf::{OwfTcpReader, OwfTcpWriter, OwfConfigRejected, TargetConnectRejected}`.
- Produces:
  - `UplinkTransport::Owf` (`"owf"`): поля в `UplinkConfig` / `FallbackTransport` / `WireSpec`: `owf_secret: Option<OwfSecret>`, `owf_url: Option<Url>`, `owf_mode: TransportMode` (в Фазе 1a допустимы `XhttpH3` и `XhttpH2`, по умолчанию `XhttpH3`), `owf_cookie_name: String` (по умолчанию `"sid"`).
  - В `error_classify.rs`: `TargetConnectRejected` и `OwfConfigRejected` классифицируются без наложения штрафа живости на носитель/аплинк (по аналогии с `TryAgain`).
  - В `outline-uplink/src/probe/`: TCP/HTTP проба живости работает через `OwfTcpWriter`/`OwfTcpReader` (UDP-пробы на `UplinkTransport::Owf` в Фазе 1a пропускаются до Фазы 2, возвращая neutral/TCP-only health, аналогично TCP-only аплинкам).
  - В `outline-tun` (`TcpWriter::Owf`, `TcpReader::Owf`) и `outline-client` (SOCKS5 TCP relay): полноценная прокачка TCP-потоков с пробросом half-close (`FIN`).

- [ ] **Шаг 1: Написать E2E-тест `bins/outline-client/tests/e2e_owf_tcp.rs` на реальных бинарях `outline-server` и `outline-client`**

Тест (под гейтом `RUN_E2E_FAILOVER=1`, по образцу существующих `bins/outline-client/tests/e2e_tls_carriers.rs`):
1. Поднимает реальный процесс `outline-server` с TLS + H3, `[http_fallback]` на локальный HTTP-сервер, `[[users]]` с `owf_secret` и `[[endpoint]] kind = "owf", path = "/api/v1/sync"` (без `padded` — паддинг активен по умолчанию).
2. Поднимает `outline-client` (SOCKS5) с `transport = "owf", owf_mode = "xhttp_h3"`: проверяет передачу больших (`> 128 КиБ`, проверка отсутствия обрывов на `MAX_FRAME_LEN`) и мелких TCP-потоков, half-close и отказ цели (`CONNECT_REFUSED`) без деградации статуса аплинка.
3. Проверяет автоматический фолбэк `owf_h3 → owf_h2` при блокировке UDP-порта H3.
4. Проверяет `owf`-клиент с неверным `owf_secret`: запрос получает `200 OK` от `[http_fallback]`, клиент отклоняет его по `accept_tag`, не сливает байты цели в fallback-сервер и пишет `WARN`.

- [ ] **Шаг 2: Убедиться, что E2E-тест не компилируется до реализации `UplinkTransport::Owf`**

Run: `cargo check -p outline-client --features test-tls --test e2e_owf_tcp`
Expected: FAIL.

- [ ] **Шаг 3: Прокинуть `UplinkTransport::Owf` через `outline-uplink`, `outline-tun` и `outline-client`**

В `bins/outline-client/src/proxy/udp/transport.rs` для `UplinkTransport::Owf` в Фазе 1a возвращать явную ошибку `"OWF UDP transport is not implemented yet (scheduled for Phase 2)"`, чтобы поведение было предсказуемым до Фазы 2.

- [ ] **Шаг 4: Запустить unit-тесты и E2E-тест на реальных бинарях и закоммитить**

Run:
```bash
cargo test -p outline-uplink && cargo test -p outline-tun && cargo test -p outline-client
RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test e2e_owf_tcp -- --test-threads=1
```
Expected: PASS.

```bash
git status --short
git commit -m "feat(client,uplink,tun): wire UplinkTransport::Owf TCP end-to-end over H3/H2" -- \
  crates/outline-uplink/ crates/outline-tun/ bins/outline-client/
```

---

### Задача 8 (Фаза 1a.6): Двуязычная документация, полный CI-гейт, проверка Linux в Docker и очистка артефактов

**Files:**
- Modify: `AGENTS.md` (актуализация заметки про `ws_h3 → ws_h1` в разделе `Transport fallback / resume`)
- Modify: `README.md` и `README.ru.md`
- Modify: `bins/outline-server/README.md` и `bins/outline-server/README.ru.md`
- Modify: `bins/outline-client/README.md` и `bins/outline-client/README.ru.md`

**Interfaces:**
- Синхронное описание в EN и RU:
  1. Фаза 0: `xhttp` на H2/H3 по умолчанию использует `stream-one`; `ws_h3` при отказе QUIC спускается напрямую на `ws_h1` (так как H2 `SETTINGS` сервера выровнен со штатным Caddy без RFC 8441).
  2. Фаза 1a: новый серверный эндпоинт `kind = "owf"` (`owf_secret`, `cookie_name`) и клиентский `transport = "owf"` (TCP поверх `owf_h3 → owf_h2`; пометка, что H1-ступень и UDP идут в Фазах 1b и 2).

- [ ] **Шаг 1: Обновить EN и RU документацию в одном изменении**

Проверить отсутствие калек («носитель» вместо «карьер», «гейт» вместо «ворота») и целостность перекрёстных ссылок.

- [ ] **Шаг 2: Прогнать полный обязательный CI-гейт монорепо (`AGENTS.md`)**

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
cargo check -p outline-client --no-default-features
cargo check -p outline-ui --no-default-features
(cd android/rust && cargo fmt --check && cargo clippy --no-deps -- -D warnings)
.github/scripts/check-served-key-path.sh
```
Expected: все команды завершаются с кодом `0` и без единого предупреждения.

- [ ] **Шаг 3: Проверить Linux-сборку и clippy в Docker + замер формы начала сессии (`tshark`)**

Run (проверка `#[cfg(target_os = "linux")]` веток):
```bash
docker run --rm -v "$PWD":/work -w /work rust:1.86-bookworm bash -c '
  apt-get update -qq && apt-get install -y -qq cmake clang pkg-config >/dev/null &&
  cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings
'
```
И снять короткий контрольный дамп `tshark` на `owf_h2` (где паддинг и `EarlyShaper` активны безусловно): убедиться в отсутствии пар `16401 + 26`, отсутствии вложенной мелкой `DATA`-записи перед flight цели и отправке стартового маркера `PAD` в одной TLS-записи с `HEADERS (200 OK)`.

- [ ] **Шаг 4: Закоммитить документацию и очистить промежуточные debug-артефакты**

```bash
git status --short
git commit -m "docs: document Phase 0 masking defaults and OWF Phase 1a TCP endpoint" -- \
  AGENTS.md README.md README.ru.md \
  bins/outline-server/README.md bins/outline-server/README.ru.md \
  bins/outline-client/README.md bins/outline-client/README.ru.md
rm -rf target/debug/deps target/debug/incremental android/rust/target/debug
```
