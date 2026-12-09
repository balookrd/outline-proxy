# План доводки `OWF` (Фаза 0 + 1a Polish): закрытие 5 замечаний приёмочного ревью

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Устранить 5 точечных дефектов, выявленных при приёмке коммитов `535b09c0..71fda80c`: обернуть `connect_owf_tcp` в `fingerprint_profile::with_dial_profile`, дочитывать фрагментированный хвостовой `PAD` после `OwfFrame::Fin`, перевести H3 `[http_fallback]` с 50-мс буферизации на потоковый `StreamBody` (`0 мс`), включать прикладной idle-таймер в серверном `owf/relay_tcp.rs` только в half-closed состоянии (`client_fin == true`) и довести стыки `xhttp_mode_cache` / `h3_recovery` / `outline-tun`.

**Architecture:** В `outline-transport::owf` корень дозвона `connect_owf_tcp` выравнивается с `DialPlan::connect` (единый скоуп `with_dial_profile`, зажатие пола кэша на `XhttpH2`, корректный `downgraded_from` и обход кэша для `DialSource::Probe`), а чтение хвоста после `FIN` переводится на асинхронное дочитывание чанков. На сервере `fallback/h3_stream.rs` разделяет `H3Stream` через `server::h3::vendored` и стримит тело запроса в `hyper` без 50-мс паузы и без обрезания `Content-Length`, а `owf/relay_tcp.rs` опирается на транспортные H2/QUIC keep-alive при открытом клиентском стриме и ограничивает таймером только half-closed фазу.

**Спецификация:** [2026-12-08-owf-framing-design.md](file:///Users/mvmalykh/IdeaProjects/outline-proxy/docs/superpowers/specs/2026-12-08-owf-framing-design.md) (`v2.5`).

---

### Задача 1: `outline-transport::owf` — скоуп `with_dial_profile`, фрагментированный `PAD` после `FIN` и `xhttp_mode_cache`

**Files:**
- Modify: `crates/outline-transport/src/owf/tcp.rs`
- Modify: `crates/outline-transport/src/owf/tests/mod.rs`

- [ ] **Шаг 1: Написать падающие unit-тесты в `crates/outline-transport/src/owf/tests/mod.rs`**

1. `connect_owf_tcp_binds_dial_profile_for_tls_and_h2_pool_key`: при установке стратегии профиля `Firefox` (через `fingerprint_profile::with_strategy_override`) вызов `connect_owf_tcp` кладёт соединение в `owf::h2_pool` под ключом `TlsFingerprint::Firefox` (а не дефолтным `Chromium`), и HTTP-заголовки совпадают с тем же профилем.
2. `reader_drains_fragmented_trailing_pad_after_fin_cleanly`: сервер отправляет `OPEN_OK(Ok)`, `DATA("ok")`, а затем `FIN + PAD(120)`, разрезанные на **два** отдельных HTTP/2 `DATA`-фрейма (первый несёт `FIN` и первые 10 Б `PAD`, второй — оставшиеся байты `PAD` и `END_STREAM`). `read_chunk()` отдаёт `"ok"`, следующий `read_chunk()` возвращает `Ok(None)` без ошибки `"truncated bytes after FIN"`, и `reader.closed_cleanly()` равен `true`.
3. `connect_owf_tcp_clamps_xhttp_h1_cache_floor_to_h2_and_marks_downgraded_from`: если в `xhttp_mode_cache` для хоста записан спуск до `XhttpH1`, вызов `connect_owf_tcp` с `mode = XhttpH3` для `DialSource::Traffic` не падает с `"unsupported transport mode: xhttp_h1"`, а подключается по `XhttpH2` и возвращает `downgraded_from == Some(TransportMode::XhttpH3)`; при `DialSource::Probe` кэш обходится и проверяется запрошенный `XhttpH3`.

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-transport owf`
Expected: FAIL.

- [ ] **Шаг 3: Внести исправления в `crates/outline-transport/src/owf/tcp.rs`**

1. Обернуть тело `connect_owf_tcp` в `crate::fingerprint_profile::with_dial_profile(options.url, Box::pin(async move { ... })).await` (по образцу `DialPlan::connect` в `crates/outline-transport/src/dial_plan.rs:233-251`), чтобы TLS `ClientHello`, H2 `SETTINGS`, QUIC transport parameters, ключ `TlsFingerprint` пулов и HTTP-заголовки использовали один зафиксированный профиль дозвона.
2. В `connect_owf_tcp` для `options.source == DialSource::Probe` не применять спуск из `xhttp_mode_cache` (`effective_mode = requested_mode`), а для `DialSource::Traffic` зажимать `TransportMode::XhttpH1 => TransportMode::XhttpH2` и выставлять `downgraded_from = (actual_mode != requested_mode).then_some(requested_mode)`.
3. В `OwfTcpReader::read_chunk` в ветке `Ok(Some(OwfFrame::Fin))`: крутить цикл `match self.decoder.decode(&mut self.read_buf)` — пропускать `OwfFrame::Pad(_)`, при `OwfFrame::Reset` или `Err` вызывать `abort_stream_with_reset(ProtocolError)` и возвращать ошибку, а при `Ok(None)`:
   - если `self.read_buf.is_empty()`, дочитать оставшиеся чанки до `END_STREAM` (на случай, если второй `PAD` целиком лежит в следующем чанке) либо завершить чистым `self.eof = true; self.closed_cleanly = true; return Ok(None);` когда `recv_raw_chunk().await?` вернул `None` при пустом `self.read_buf`;
   - если `!self.read_buf.is_empty()`, дочитывать `self.recv_raw_chunk().await?` и возвращать `bail!("OWF stream ended with truncated bytes after FIN")` **только** если `recv_raw_chunk()` вернул `None` при непустом `self.read_buf`.
4. Перевести комментарий на строках `445-446` на английский язык.

- [ ] **Шаг 4: Прогнать тесты и закоммитить**

Run:
```bash
cargo test -p outline-transport && cargo clippy -p outline-transport --all-targets --no-deps -- -D warnings
git status --short
git commit -m "fix(transport): bind dial profile in connect_owf_tcp, drain split trailing PAD, and clamp mode cache" -- \
  crates/outline-transport/
```

---

### Задача 2: `outline-server` — потоковый H3 `[http_fallback]` без 50-мс паузы и half-close-only таймер в `owf/relay_tcp.rs`

**Files:**
- Modify: `bins/outline-server/src/server/h3/vendored.rs` (если нужен хелпер `split` для fallback `H3Stream`)
- Modify: `bins/outline-server/src/server/transport/fallback/h3_stream.rs`
- Modify: `bins/outline-server/src/server/tests/fallback.rs`
- Modify: `bins/outline-server/src/server/transport/owf/relay_tcp.rs`
- Modify: `bins/outline-server/src/server/tests/owf.rs`

- [ ] **Шаг 1: Написать падающие серверные тесты**

1. В `bins/outline-server/src/server/tests/fallback.rs`:
   - `h3_fallback_streams_delayed_post_body_with_content_length_in_full`: H3-клиент отправляет `POST /submit` с `Content-Length: 32`, ждёт **`120 мс`** (> бывших `50 мс`) и отправляет 32 байта тела; echo-бэкенд вычитывает всё тело запроса и возвращает его длину/содержимое — ответ обязан быть `200 OK` с полными 32 байтами без обрезания и зависания.
   - Убедиться, что существующий `h3_fallback_rejects_oversized_request_body` (с бэкендом, читающим тело запроса, и/или `Content-Length > MAX_FALLBACK_BODY_BYTES`) по-прежнему возвращает `413 PAYLOAD_TOO_LARGE`.
2. В `bins/outline-server/src/server/tests/owf.rs`:
   - `owf_bidirectional_idle_session_survives_past_half_close_idle_window`: пока клиентский стрим открыт (`!client_fin`), двусторонняя тихая TCP-сессия **не** обрывается сервером с `OwfResetCode::Abort` по прикладному таймеру, но после получения `OwfFrame::Fin` от клиента (`client_fin == true`) молчащая цель закрывается по half-close таймеру.

- [ ] **Шаг 2: Убедиться, что новые тесты падают**

Run: `cargo test -p outline-server fallback && cargo test -p outline-server owf`
Expected: FAIL.

- [ ] **Шаг 3: Перевести `fallback/h3_stream.rs` на `StreamBody` и ограничить таймер в `owf/relay_tcp.rs`**

1. В `bins/outline-server/src/server/transport/fallback/h3_stream.rs`:
   - удалить `FALLBACK_BODY_IDLE_TIMEOUT = 50 мс` и предварительное чтение в `BytesMut`;
   - сохранить быструю проверку заголовка `Content-Length > MAX_FALLBACK_BODY_BYTES` → `413 PAYLOAD_TOO_LARGE` до подключения к бэкенду;
   - разделить `stream` на `(send_half, recv_half)` (через `server::h3::vendored`) и обернуть `recv_half` в потоковый `StreamBody` с подсчётом переданных байт и общим `AtomicBool` флагом `overflowed`: если сумма байт превысила `MAX_FALLBACK_BODY_BYTES`, вызывать `stop_sending` на `recv_half`, выставлять `overflowed = true` и возвращать ошибку тела в `hyper` (если `send_request(...).await` завершился ошибкой при `overflowed == true` до отправки заголовков клиенту — отвечать в `send_half` статусом `413 PAYLOAD_TOO_LARGE`). В тесте `h3_fallback_rejects_oversized_request_body` убедиться, что тестовый upstream вычитывает входящее тело перед отправкой `200 OK` (как реальный upload-хендлер), чтобы превышение `256 КиБ` детерминированно возвращало `413`.
2. В `bins/outline-server/src/server/transport/owf/relay_tcp.rs`:
   - в основном `tokio::select!` включать ветку `_ = tokio::time::sleep_until(idle_deadline), if client_fin =>` **только** когда `client_fin == true` (сбрасывая `idle_deadline` при установке `client_fin = true` и на каждом прочитанном чанке из `tcp_read`). Пока `!client_fin`, живость соединения контролируют серверный HTTP/2 PING (`45 + 20 = 65 с`) и QUIC keep-alive (`10 / 120 с`).

- [ ] **Шаг 4: Прогнать тесты `outline-server` и закоммитить**

Run:
```bash
cargo test -p outline-server && cargo clippy -p outline-server --all-targets --no-deps -- -D warnings
git status --short
git commit -m "fix(server): stream H3 fallback request bodies without 50ms timeout and scope OWF idle timer to half-close" -- \
  bins/outline-server/
```

---

### Задача 3: `outline-uplink`, `outline-tun`, `outline-client` и `e2e_owf_tcp.rs` — репроба H3 и паритет TUN

**Files:**
- Modify: `crates/outline-uplink/src/manager/probe/h3_recovery.rs`
- Modify: `crates/outline-uplink/src/manager/failures.rs`
- Modify: `crates/outline-tun/src/tcp/engine/connect.rs`
- Modify: `bins/outline-client/src/proxy/tcp/failover.rs`
- Modify: `bins/outline-client/tests/e2e_owf_tcp.rs`

- [ ] **Шаг 1: Написать падающие unit-тесты в `outline-uplink`**

1. Репроба восстановления `XhttpH3` в `h3_recovery.rs` **не** засчитывает успех, если `outcome` вернул `tcp_ok == true`, но `tcp_downgraded_from == Some(TransportMode::XhttpH3)` (т.е. H3 всё ещё мёртв и сработал внутренний откат на H2).
2. Вызов `report_runtime_failure_for_wire` с ошибкой, содержащей `TargetConnectRejected` или `OwfConfigRejected`, **не** увеличивает `consecutive_runtime_failures` и не переводит `status.tcp.healthy` в `Some(false)` даже после `>= min_failures` подряд отказов `CONNECT_REFUSED`.

- [ ] **Шаг 2: Убедиться, что тесты падают**

Run: `cargo test -p outline-uplink`
Expected: FAIL.

- [ ] **Шаг 3: Внести исправления и усилить E2E-ассёрт**

1. В `crates/outline-uplink/src/manager/probe/h3_recovery.rs:94-98`: проверять `matches!(&outcome, Ok(r) if r.tcp_ok && r.tcp_downgraded_from.is_none())` (и аналогично `r.udp_downgraded_from.is_none()` для UDP).
2. В `crates/outline-uplink/src/manager/failures.rs`: если ошибка классифицирована как `outline_transport::is_target_connect_rejected(error)` или `outline_transport::is_owf_config_rejected(error)`, выходить до инкремента `consecutive_runtime_failures` и до опрокидывания `healthy = Some(false)`.
3. Навесить `.with_lifetime(Some(lifetime))` (`UpstreamTransportGuard`) на боевые `OwfTcpWriter` / `OwfTcpReader` в `crates/outline-tun/src/tcp/engine/connect.rs` и `bins/outline-client/src/proxy/tcp/failover.rs` (симметрично `probe/transport.rs`).
4. В `bins/outline-client/tests/e2e_owf_tcp.rs` (`owf_h2_multiplexes_four_concurrent_128kib_streams`): запустить клиент с `RUST_LOG=info` и проверить по `client.log`, что число строк `"owf_h2s connection opened"` не превышает `2`.

- [ ] **Шаг 4: Прогнать тесты и закоммитить**

Run:
```bash
cargo test -p outline-uplink -p outline-tun -p outline-client
RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test e2e_owf_tcp -- --test-threads=1
git status --short
git commit -m "fix(uplink,tun,client): require un-downgraded H3 recovery, ignore target rejects in health streak, and assert H2 pooling" -- \
  crates/outline-uplink/ crates/outline-tun/ bins/outline-client/
```

---

### Задача 4: Полный CI-гейт, проверка Linux-таргета и очистка артефактов

- [ ] **Шаг 1: Прогнать полный обязательный CI-гейт из `AGENTS.md`**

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
