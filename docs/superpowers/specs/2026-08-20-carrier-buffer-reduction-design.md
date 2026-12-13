# Снижение per-flow RSS: буферы WS-носителя

**Дата:** 2026-08-20
**Статус:** дизайн утверждён, реализация не начата
**Повод:** cgroup-OOM `outline-ws-rust` на `home-b` 2026-08-20 14:53:18 MSK

## Проблема

`home-b` (ARM64 SBC, Debian 13, cgroup-лимит 700 MiB) живёт на грани: за 14 дней
медиана RSS 217 MiB, p90 309 MiB, p99 449 MiB, максимум 639 MiB. Выше 500 MiB
процесс проводит 0.4% времени, выше 600 MiB — 0.02%. Смерть приходит не плавным
ростом, а редкими скачками **+300…+426 MiB за пять минут**.

У каждого туннельного флоу — свой носитель, то есть отдельная WS-сессия. В
скачках взлетают именно туннельные флоу: 2026-08-16 17:00 UTC UDP 22→256 (упёрлось
ровно в `max_carrier_flows`) плюс TCP 36→129, итого +426 MiB. Разложение RSS по
типу флоу: `tcp_tunn` R²=0.193 (1274 KiB/флоу), `udp_tunn` R²=0.127
(608 KiB/флоу), тогда как `tcp_direct` R²=0.012 и `udp_direct` R²=0.003.

Каждая WS-сессия на tungstenite-путях эагерно резервирует буфер чтения 128 KiB и
лениво добирает буфер записи до 128 KiB — клиент дефолты не переопределяет.

## Что уже отвергнуто замерами (не переоткрывать)

Эти версии проверены и закрыты; повторное расследование — потерянное время.

- **Downlink-буферы не при чём.** `outline_ws_tun_tcp_pending_server_bytes` за
  14 дней: пик 6.3 MiB, медиана часовых пиков 0.0, в момент OOM ровно 0.0.
  Глобальный бюджет `pending_server_budget_bytes = 64 MiB` на `home-b` прописан и
  работает.
- **Фрагментация от накопленного трафика** — R²=0.004.
- **Гистерезис** (RSS следует за пиком нагрузки за 1 ч / 6 ч) — R² 0.043 / 0.008,
  хуже текущей нагрузки.
- **Модель «burst × 2.5 MiB на carrier-флоу»** — неверна: экстраполяция до
  cap 256 даёт 566 MiB, а OOM случился при 35 carrier-флоу.

## Решение

Два изменения, обоих объединяет один принцип: убрать эагерный резерв, который
платится на **каждой** сессии, включая простаивающие.

### 1. tungstenite-путь (h1 / h2) — `ws_client_config()`

`crates/outline-transport/src/lib.rs:356`

```rust
WebSocketConfig::default()
    .max_message_size(Some(WS_MAX_MESSAGE_SIZE))
    .max_frame_size(Some(WS_MAX_MESSAGE_SIZE))
    .read_buffer_size(32 * 1024)   // было 128 KiB, эагерно на каждую сессию
    .write_buffer_size(0)          // паритет с сервером
```

`read_buffer_size` — единственная крупная эагерная аллокация на сессию, поэтому
экономия 96 KiB достаётся и простаивающим сессиям. `write_buffer_size(0)`
повторяет то, что сервер уже делает у себя
(`bins/outline-ss-rust/src/server/transport/mod.rs:384`): writer'ы SS/VLESS и так
коалесцируют запись до `FRAME_SOFT_CAP` (256 KiB), вторая буферизация под ними
не нужна.

При наблюдавшихся пиках порядка 574 одновременных сессий это до ~125 MiB — при
лимите 700 MiB и пиках 639 MiB ровно та разница, что отделяет выживание от OOM.

### 2. vendored sockudo-ws (h3) — четвёртый логический патч

`vendor/sockudo-ws/src/stream/transport_stream.rs`: `BytesMut::with_capacity(64 *
1024)` → `32 * 1024` в двух конструкторах:

- `from_h3_client` (строка 478) — путь клиента `outline-ws-rust`
  (`crates/outline-transport/src/h3/vendored.rs:68`);
- `from_h3_server` (строка 460) — путь сервера `outline-ss-rust`
  (`bins/outline-ss-rust/src/server/h3/vendored.rs:79`).

`from_h2` (строка 190) и `from_quic` (строка 439) **остаются upstream-vanilla**:
data plane их не инстанцирует. Это тот же принцип, по которому уже сделан
`fix-h3-poll-write` — он живёт ровно в `Http3StreamInner::{Server,Client}`, а
неиспользуемые обёртки оставлены нетронутыми. Патч не добавляет новых файлов к
трём уже патченным.

Функционально безопасно: `BytesMut::with_capacity` задаёт начальную ёмкость, а
не потолок — буфер дорастает под крупное сообщение сам. Меняется только объём
эагерного резерва, ценой редкой реаллокации на простаивающих стримах.

## Что намеренно НЕ делается

- **`max_write_buffer_size` остаётся `usize::MAX`.** Ограничить его — значит
  сменить поведение при заторе с «буфер растёт» на `WriteBufferFull` и разрыв
  сессии. Доказательств, что write-буфер вообще раздувается, нет (метрики на него
  тоже нет), а backpressure уже обеспечивает `carrier_queue` (4 MiB на
  направление). Чинить недоказанное — ровно та ошибка, из-за которой день начался
  с версии про downlink-буферы.
- **Дыра `max_carrier_flows` для TCP-пути** (`crates/outline-tun/src/tcp/engine/
  flow_ops.rs:195` знает только `max_flows`, лимит применяется лишь к UDP в
  `crates/outline-tun/src/udp/lifecycle.rs:167`) — отдельная задача.
- **Амплификация в `direct_reader`** (`Vec::with_capacity(16_384)` → `Bytes` без
  усечения, до 160×, плюс `charge_pending_server` считает логические байты, из-за
  чего метрика pending структурно недосчитывает) — отдельная задача.
- **Метрика `CARRIER_FLOW_MEMORY_ESTIMATE_BYTES`** (`crates/outline-metrics/src/
  tun.rs:86`) — захардкоженная константа 292_552, снятая один раз против голого
  `ws://` без TLS; занижает в 7–20 раз. Отдельная задача.

## Затрагиваемые файлы

| Файл | Изменение |
|---|---|
| `crates/outline-transport/src/lib.rs` | `ws_client_config()` + комментарий с обоснованием |
| `crates/outline-transport/src/tests/mod.rs` | тест на значения буферов |
| `vendor/sockudo-ws/src/stream/transport_stream.rs` | два `with_capacity` 64→32 KiB |
| `sockudo-ws-1.7.5.patch` | регенерация артефакта |
| `PATCHES.md` / `PATCHES.ru.md` | четвёртый логический патч в списке |
| `AGENTS.md` (корневой) | «ровно три логических патча» → четыре |
| `bins/outline-ws-rust/CHANGELOG{,.ru}.md` | запись в `[Unreleased]` |
| `bins/outline-ss-rust/CHANGELOG{,.ru}.md` | запись в `[Unreleased]` — vendored-патч меняет и серверный h3-путь |

Двуязычность документации обязательна: `PATCHES.md` / `PATCHES.ru.md` и обе пары
CHANGELOG обновляются в одном изменении. Серверный бинарь попадает в изменение
только через vendored-патч (`from_h3_server`) — его собственный код не трогается.

## Тестирование

- Unit-тест рядом с существующими в `crates/outline-transport/src/tests/mod.rs`
  (там уже есть тесты `ws_client_config`): проверяет `read_buffer_size == 32 KiB`
  и `write_buffer_size == 0`. Пишется до правки (TDD) и падает на текущем коде.
- CI-гейт целиком и в порядке: `fmt` (явный список пакетов) → `clippy
  --workspace --exclude sockudo-ws --all-targets --no-deps -D warnings` → `test
  --workspace --exclude sockudo-ws`. `fmt` падает первым и маскирует clippy.
- `cargo fmt` не должен затронуть `vendor/*`: после форматирования проверить
  `git status --short vendor` и откатить format-only diff.
- Сверка vendored с upstream по процедуре из `PATCHES.ru.md`: клон тега `v1.7.5`,
  `git apply sockudo-ws-1.7.5.patch`, `diff -r` двух деревьев `src/` — обязаны
  совпасть побайтово, кроме `src/bin/`.

## Верификация на проде

Раскатка только с явного согласия владельца, по одному узлу, через
`ops/deploy/deploy-binary.sh`. После раскатки на `home-b` сравнить с теми же
рядами, что сняты сегодня (кластерная VictoriaMetrics в k3s,
`job="rust-ws-exporter"`, `instance="debian"`):

- `outline_ws_process_resident_memory_bytes` — медиана, p90, p99 за сутки против
  сегодняшних 217 / 309 / 449 MiB;
- CPU процесса — контроль риска лишних syscall'ов;
- отсутствие новых `oom-kill` в `journalctl -u outline-ws-rust`.

Судить по установившемуся темпу, а не по первым минутам после рестарта:
всплеск WARN и RSS сразу после старта — норма, не регрессия.

## Риски и откат

- **Больше syscall'ов на чтении.** На кадре 256 KiB станет 8 `read()` вместо 2.
  На `home-b` (2 ядра, KERNEL-bound) это самый заметный из рисков — контролируется
  метрикой CPU после раскатки.
- **Расхождение vendored с upstream растёт.** Смягчено минимальностью патча (две
  константы в уже патченном файле) и обязательной регенерацией артефакта.
- **Откат тривиален:** обе правки — значения констант; откат бинаря штатной
  процедурой деплоя с автооткатом.
