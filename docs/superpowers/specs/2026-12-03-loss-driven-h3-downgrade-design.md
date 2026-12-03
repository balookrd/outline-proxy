# Дизайн: Loss-driven понижение носителя H3 → H2 с экспоненциальным backoff

**Дата:** 2026-12-03
**Область:** `crates/outline-uplink`, `bins/outline-client`
**Статус:** Одобрено к реализации

## 1. Контекст и проблема

При частичном шейпинге или потере пакетов UDP/QUIC (например, 7–22% потерь на участке ISP → exit) QUIC продолжает ретрансмитить пакеты и формально остаётся «живым»:
1. `mode_downgrade` (`H3 → H2`) срабатывает только на жёстких ошибках/таймаутах соединения или пробы, но не на устойчивых потерях пакетов (`carrier_loss_ratio`).
2. Даже при реальном таймауте H3 и установке cap на `mode_downgrade_secs = 60`, лёгкие фоновые пробы `h3_recovery` каждые ~10 с успешно проскакивают через шейпер и досрочно снимают cap обратно на H3.
3. При наличии нескольких fallback-wire'ов и активного `shuffle_timer` ротация переводит трафик на соседний H3-wire того же маршрута, у которого нет cap.

## 2. Цели

- Автоматически переводить QUIC/H3-носители (`WsH3`, `XhttpH3`) на H2 (`WsH2`, `XhttpH2`) при устойчивых потерях пакетов.
- Применять понижение ко всем H3-wire'ам этого аплинка (в рамках данного транспорта `Tcp`/`Udp`), чтобы `shuffle_timer` не возвращал трафик на соседний H3-wire того же маршрута.
- Исключить быстрый флаппинг `H2 ↔ H3` через подавление досрочных `h3_recovery`-проб на время loss-окна и экспоненциальный backoff длительности окна при повторяющихся эпизодах.
- Сохранить полную обратную совместимость: новые параметры конфигурации строго opt-in (по умолчанию выключены).

## 3. Конфигурация (`LoadBalancingConfig`)

В `[load_balancing]` и `[[uplink_group]]` добавляются 3 опции:

| Ключ TOML | Поле `LoadBalancingConfig` | Тип | Дефолт | Валидация |
|---|---|---|---|---|
| `loss_downgrade_ratio` | `loss_downgrade_ratio` | `f64` | `0.0` (выкл.) | конечное число в `[0.0, 1.0]` |
| `loss_downgrade_secs` | `loss_downgrade_duration` | `Option<Duration>` | `None` (`0` = выкл.) | `>= 0` |
| `mode_downgrade_max_secs` | `mode_downgrade_max_duration` | `Duration` | `mode_downgrade_secs * 15` | `>= mode_downgrade_secs` (если `0` или меньше — ошибка валидации при явном задании `< mode_downgrade_secs`) |

## 4. Архитектура и поток данных

### 4.1. Отслеживание эпизода потерь (`status.rs`, `loss_sampler.rs`)
- В `PerTransportStatus` добавляется поле `loss_downgrade_elevated_since: Option<Instant>`, независимое от `loss_elevated_since` (чтобы `loss_downgrade` и `loss_failover` могли иметь разные пороги и включаться независимо).
- В `apply_loss_collection` обновляются оба эпизода по единой дисциплине свежести (`loss_is_fresh(max_staleness, now)`).
- В `sample_carrier_loss_once` после `apply_loss_collection` проверяется каждый `(uplink, transport)`:
  - `loss_downgrade_ratio > 0.0` и `loss_downgrade_duration` задан;
  - `uplink.carrier_downgrade == true`;
  - `loss_downgrade_elevated_since` длится `>= loss_downgrade_duration`;
  - текущий эффективный режим активного wire — QUIC/H3 (`TransportMode::WsH3 | TransportMode::XhttpH3`).
- Если условие выполнено — вызывается `UplinkManager::downgrade_h3_wires_on_loss(index, transport, observed_ratio)`.

### 4.2. Понижение всех H3-wire'ов и анти-флаппинг (`carrier_descent_state.rs`, `mode_downgrade.rs`)
- В `CarrierDescentState` добавляются поля:
  - `loss_escalation: u32` — текущий уровень экспоненциального backoff (`0, 1, 2, ...`);
  - `last_loss_window_until: Option<Instant>` — дедлайн последнего loss-окна;
  - `last_loss_window_duration: Option<Duration>` — длительность последнего loss-окна.
- Метод `CarrierDescentState::apply_loss_downgrade(now, base_duration, max_duration, new_cap)`:
  - Если `last_loss_window_until` задан и `now <= last_loss_window_until + 2 * last_loss_window_duration`, `loss_escalation` увеличивается на 1 (с насыщением); иначе сбрасывается в `0`.
  - Длительность окна: `min(base_duration * 2^loss_escalation, max_duration)` (с защитой от переполнения).
  - Устанавливается/продлевается окно `until = max(prev_until, now + duration)` и cap (`new_cap` монотонно вниз).
  - `recovery_probe_cooldown_until` паркуется до `until` (не укорачивая), чтобы `probe/scheduler.rs` не запускал `run_h3_recovery_probes` до истечения окна.
  - Сбрасываются `recovery_probe_success_streak`, `post_recovery_grace_descent_attempts`, `last_recovery_success_at`.
  - Возвращает фактическую длительность окна, новый дедлайн и уровень эскалации.
- В `UplinkManager::downgrade_h3_wires_on_loss(index, transport, observed_ratio)`:
  - Определяет `new_cap` для каждого H3-wire'а (`WsH3 -> WsH2`, `XhttpH3 -> XhttpH2`).
  - Для wire `0` (если его `configured_mode` — H3): применяет `apply_loss_downgrade(...)` на `per.descent`.
  - Для каждого fallback-wire `1..=N` (если его `configured_mode` — H3): устанавливает/продлевает cap `one_step_down(configured_mode)` в `per.fallback_mode_downgrades[slot_idx]` до того же дедлайна `new_until` (не поднимая существующий более глубокий cap и не укорачивая дедлайн).
  - Если wire `0` сам не H3, но активный fallback-wire — H3: вычисляет backoff-длительность на `per.descent` (обновляя `loss_escalation` / `last_loss_window_*` без установки cap на не-H3 primary) и применяет дедлайн ко всем H3 fallback-wire'ам.
  - Сбрасывает `loss_downgrade_elevated_since = None`, инвалидирует тёплые probe-транспорты (если затронут активный/primary wire) и пишет `WARN`-лог.

## 5. Взаимодействие с существующими механизмами
- **`shuffle_timer` (`active_wire.rs`):** при ротации wire'а во время активного loss-окна (`descent.loss_window_active(now)`) cap'ы `descent` и `fallback_mode_downgrades` **сохраняются**, чтобы ротация не сбрасывала маршрутное H3→H2 ограничение.
- **Метрики и UI:** существующие `outline_ws_uplink_mode_downgrade_capped_to_info` и `outline_ws_uplink_mode_downgrade_remaining_seconds` автоматически отражают активный cap и оставшееся время окна.
- **`carrier_degraded_failover`:** при наличии здорового H3-соседа трафик переключится на него; если все аплинки на H2 — лишнего churn не возникает.
- **TCP-потери на H2/H1:** триггер проверяет, что эффективный режим активного wire — H3, поэтому потери на H2 никогда не роняют `XhttpH2 → XhttpH1`.

## 6. План верификации
- Unit-тесты `CarrierDescentState`: первый loss-downgrade, экспоненциальный backoff (`1× → 2× → 4× → max`), сброс эскалации после чистой работы `> 2× prev_duration`, парковка `recovery_probe_cooldown_until == until`.
- Unit-тесты `UplinkManager` (`loss_sampler` + `mode_downgrade`): срабатывание на H3-wire, cap всех H3-wire'ов (primary + fallbacks) с сохранением не-H3 wire'ов, игнорирование на H2/H1, уважение `carrier_downgrade = false`, сброс `loss_downgrade_elevated_since` после срабатывания.
- Тесты загрузчика конфига (`balancing.rs`): дефолты, валидация границ `loss_downgrade_ratio` и `mode_downgrade_max_secs`.
- Полный CI-гейт: `cargo fmt --check`, `cargo clippy --all-targets --no-deps -- -D warnings`, `cargo test`, `android/rust`.
