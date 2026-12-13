# План реализации `latency_failover` (автоматический софтсвич по задержке)

> **Для агентов:** Следуем `superpowers:executing-plans` и TDD (`test-driven-development`). Задачи выполняются последовательно с проверкой тестов на каждом шаге.

**Цель:** Добавить в режим `active_passive` автоматический мягкий failover (`SwitchIntent::Failover`) при длительном проигрыше активного аплинка по задержке относительно лучшего здорового и стабильного соседа, с метриками Prometheus, конфигурацией TOML/Control API, документацией EN/RU и панелью Grafana.

**Архитектура:** По образцу `loss_failover` и `carrier_degraded_failover`: три новых параметра в `LoadBalancingConfig` (выключены по умолчанию), поле `latency_elevated_since: Option<Instant>` в `PerTransportStatus`, оценка эпизода в конце цикла `probe_all` перед `reselect_strict_active_after_probe()`, проверка и переключение в `strict_transport_candidates` через `latency_failover_switch_target`, метрики `outline_ws_uplink_latency_elevated_seconds` и `outline_ws_uplink_latency_failovers_total`, а также панель Grafana в `<infra-repo>`.

**Стек:** Rust (Edition 2024), `outline-metrics`, `outline-uplink`, `outline-client`, Grafana JSON (`<infra-repo>`).

## Глобальные ограничения
- Выкатка на боевые хосты и кластер k3s — **СТРОГО** только после явного разрешения владельца.
- Все пользовательские/проектные спецификации и планы в `docs/superpowers/**` — на русском языке; код, коммиты и EN-доки — на английском.
- Тесты размещать в `tests/` рядом с модулем (без inline `#[cfg(test)] mod tests {}`).
- Документация обновляется синхронно в обеих версиях (`*.md` и `*.ru.md`).
- Перед коммитом в `outline-proxy` прогонять полный CI-гейт: `cargo fmt --check`, `cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings`, `cargo test --workspace --exclude sockudo-ws --exclude outline-windows`, и `(cd android/rust && cargo fmt --check && cargo clippy --no-deps -- -D warnings)`.

---

### Задача 1: Метрики и снапшот в `outline-metrics`

**Файлы:**
- `crates/outline-metrics/src/registration/uplink.rs`
- `crates/outline-metrics/src/registration/mod.rs`
- `crates/outline-metrics/src/lib.rs`
- `crates/outline-metrics/src/transport.rs`
- `crates/outline-metrics/src/stub.rs`
- `crates/outline-metrics/src/snapshot_types.rs`
- `crates/outline-metrics/src/snapshot.rs`
- `crates/outline-metrics/src/tests/mod.rs`

**Интерфейсы:**
- Создаёт:
  - `pub fn record_latency_failover(transport: &'static str, group: &str, from_uplink: &str, to_uplink: &str)`
  - Поля в `UplinkMetricsSnapshot`: `pub tcp_latency_elevated_ms: Option<u128>`, `pub udp_latency_elevated_ms: Option<u128>`
  - Метрики Prometheus: `outline_ws_uplink_latency_failovers_total` (`["transport", "group", "from_uplink", "to_uplink"]`) и `outline_ws_uplink_latency_elevated_seconds` (`["group", "transport", "uplink"]`).

- [ ] **Шаг 1: Написать падающие тесты в `crates/outline-metrics/src/tests/mod.rs`**
  - Добавить `tcp_latency_elevated_ms: None, udp_latency_elevated_ms: None` в хелпер `empty_uplink_snapshot`.
  - Добавить тесты по аналогии с `loss_elevated_seconds_*` и `record_loss_failover_*`:
    - `latency_elevated_seconds_is_rendered_per_uplink_and_transport`
    - `an_uplink_with_no_latency_failover_armed_publishes_no_latency_elevated_series`
    - `render_prometheus_clears_a_disabled_latency_elevated_series`
    - `record_latency_failover_increments_a_dedicated_counter`
- [ ] **Шаг 2: Проверить, что тесты не компилируются / падают**
  - Команда: `cargo test -p outline-metrics`
- [ ] **Шаг 3: Реализовать метрики и поля снапшота**
  - Зарегистрировать `uplink_latency_failovers_total` и `uplink_latency_elevated_seconds` в `registration/uplink.rs` и прокинуть в `registration/mod.rs` и `lib.rs`.
  - Добавить `record_latency_failover` в `transport.rs`, `stub.rs` и реэкспорт в `lib.rs`.
  - Добавить `tcp_latency_elevated_ms` / `udp_latency_elevated_ms` в `UplinkMetricsSnapshot` (`snapshot_types.rs`) и сброс/обновление в `snapshot.rs` (строго по контракту `loss_elevated_ms`: `reset()` перед циклом, публикация только при `Some`).
- [ ] **Шаг 4: Запустить тесты `outline-metrics`**
  - Команда: `cargo test -p outline-metrics`
  - Ожидается: PASS.

---

### Задача 2: Конфигурация `LoadBalancingConfig` и поля в `outline-uplink`

**Файлы:**
- `crates/outline-uplink/src/config.rs`
- `crates/outline-uplink/src/manager/status.rs`
- `crates/outline-uplink/src/manager/snapshot.rs`
- Все тестовые фикстуры `LoadBalancingConfig` в `crates/` и `bins/` (где структура конструируется литералом).

**Интерфейсы:**
- В `LoadBalancingConfig`:
  - `pub latency_failover_delta: Option<Duration>`
  - `pub latency_failover_ratio: f64`
  - `pub latency_failover_duration: Option<Duration>`
  - Хелпер `pub(crate) fn latency_failover_armed(&self) -> bool` (`self.latency_failover_delta.is_some() && self.latency_failover_duration.is_some()`)
- В `PerTransportStatus` (`status.rs`):
  - `pub(crate) latency_elevated_since: Option<Instant>`
  - Метод `pub(crate) fn update_latency_elevated_since(&mut self, elevated: bool, now: Instant)`
- В `TransportSelectionView` (`status.rs`):
  - `pub(crate) latency_elevated_since: Option<Instant>`
  - `pub(crate) base_latency_fresh: bool` (было ли `base_latency` свежим на момент `selection_view` — определяется через `active_wire_rtt_slot().value_if_unexpired(rtt_halflife, now).is_some()` или `base_latency.is_some()`, причём `base_latency` в `selection_view` уже учитывает `rtt_ewma_halflife` и падает до `None` при истечении!).

- [ ] **Шаг 1: Добавить поля в `LoadBalancingConfig`, `PerTransportStatus`, `TransportSelectionView` и `UplinkManager::snapshot`**
  - Обновить все struct-литералы `LoadBalancingConfig` и `UplinkMetricsSnapshot` по workspace (`latency_failover_delta: None`, `latency_failover_ratio: 1.0`, `latency_failover_duration: None`, `tcp_latency_elevated_ms: None`, `udp_latency_elevated_ms: None`).
  - В `snapshot.rs` заполнять `tcp_latency_elevated_ms` и `udp_latency_elevated_ms` аналогично `loss_elevated_ms` (если `latency_failover_armed()` и аплинк enabled: `Some(elapsed_ms)` или `Some(0)`, иначе `None`).
- [ ] **Шаг 2: Проверить компиляцию workspace**
  - Команда: `cargo check --workspace --exclude sockudo-ws --exclude outline-windows --tests`
  - Ожидается: PASS.

---

### Задача 3: Логика эпизода `latency_failover` и переключения в `outline-uplink`

**Файлы:**
- `crates/outline-uplink/src/manager/candidates.rs`
- `crates/outline-uplink/src/manager/probe/scheduler.rs`
- `crates/outline-uplink/src/tests/mod.rs`
- `crates/outline-uplink/src/manager/tests/snapshot.rs`

**Логика:**
1. В `candidates.rs` вынести общий чистый хелпер сравнения RTT:
   `fn latency_gap_exceeds(active_rtt: Duration, best_rtt: Duration, delta: Duration, ratio: f64) -> bool`
   Проверяет: `active_rtt >= best_rtt.saturating_add(delta)` И `active_rtt.as_secs_f64() >= best_rtt.as_secs_f64() * ratio`.
2. В `UplinkManager` добавить `pub(crate) async fn evaluate_latency_failover_episodes(&self, now: Instant)`:
   - Если `mode != ActivePassive` или `!self.inner.load_balancing.latency_failover_armed()`, сбрасывает `latency_elevated_since = None` у всех аплинков и выходит.
   - Для каждого `gate_transport` (в `Global` — только `Tcp`; в `PerUplink` — `Tcp` и `Udp`):
     - Берёт текущий `active_index` для `gate_transport`.
     - Строит срез `candidates` через `build_candidate_states(gate_transport, now)`.
     - Находит `active` в `candidates` (`c.healthy` и `c.status.of(gate_transport).base_latency` = `Some(active_rtt)`), и лучшего допущенного кандидата (`c.index != active_index`, `c.healthy`, `weight >= active_weight`, `consecutive_successes >= min_failures`, `base_latency` = `Some(best_rtt)` — выбирается минимум по `best_rtt`).
     - Определяет `elevated = latency_gap_exceeds(active_rtt, best_rtt, delta, ratio)`.
     - Под lock (`with_status_mut`) у `active_index` обновляет `update_latency_elevated_since(elevated, now)`, а у всех остальных индексов сбрасывает `latency_elevated_since = None`.
3. В `probe/scheduler.rs` в конце `probe_all`, прямо перед `self.reselect_strict_active_after_probe().await;`:
   вызвать `self.evaluate_latency_failover_episodes(Instant::now()).await;`.
4. В `candidates.rs` добавить `fn latency_failover_switch_target(&self, candidates: &[CandidateState], active_index: usize, gate_transport: TransportKind, now: Instant) -> Option<(usize, Duration, Duration)>` и вызвать её в `strict_transport_candidates` сразу после `loss_failover_switch_target`:
   - Проверяет `delta = latency_failover_delta?`, `duration = latency_failover_duration?`, `ratio = latency_failover_ratio`.
   - Проверяет `elevated_since = active.status.of(gate_transport).latency_elevated_since?` и `now.saturating_duration_since(elevated_since) >= duration`.
   - Находит лучшего допущенного кандидата по минимальному `base_latency` (`best_rtt`), проверяет `latency_gap_exceeds(active_rtt, best_rtt, delta, ratio)`.
   - При срабатывании и `commit_selection`:
     - вызывает `outline_metrics::record_latency_failover(...)`;
     - вызывает `self.set_active_uplink_index_for_transport(transport, target.index, reason, SwitchIntent::Failover).await` + `store_sticky_route`;
     - сбрасывает `latency_elevated_since = None` на старом и новом активном аплинке.

- [ ] **Шаг 1: Написать падающие unit-тесты в `crates/outline-uplink/src/tests/mod.rs` и `manager/tests/snapshot.rs`**
  - `latency_failover_moves_to_fastest_healthy_sibling_after_duration` (проверяет `SwitchIntent::Failover` и сброс `latency_elevated_since`)
  - `latency_failover_does_not_move_before_duration_threshold`
  - `latency_failover_clears_episode_when_active_recovers_or_all_degrade`
  - `latency_failover_ignores_unstable_or_lower_weight_candidates`
  - `latency_failover_enforces_both_delta_and_ratio`
  - `latency_failover_ignores_expired_rtt`
  - `snapshot_reports_zero_when_latency_failover_armed_and_elapsed_during_episode`
- [ ] **Шаг 2: Проверить, что тесты падают**
  - Команда: `cargo test -p outline-uplink latency_failover`
- [ ] **Шаг 3: Реализовать `evaluate_latency_failover_episodes`, `latency_failover_switch_target` и вызов в `probe/scheduler.rs`**
- [ ] **Шаг 4: Проверить тесты `outline-uplink`**
  - Команда: `cargo test -p outline-uplink`
  - Ожидается: PASS.

---

### Задача 4: Конфигурация, валидация, Control API (`groups_crud`) и снапшот в `outline-client`

**Файлы:**
- `bins/outline-client/src/config/schema.rs`
- `bins/outline-client/src/config/load/balancing.rs`
- `bins/outline-client/src/config/load/groups.rs`
- `bins/outline-client/src/http/control/groups_crud/payload.rs` (и маппинг при необходимости)
- `bins/outline-client/src/config/load/tests/balancing.rs`
- `bins/outline-client/src/config/load/tests/groups.rs`

- [ ] **Шаг 1: Написать падающие тесты в `config/load/tests/balancing.rs` и `groups.rs`**
  - Дефолты выключены (`None`, `1.0`, `None`).
  - `0` для `latency_failover_delta_ms` и `latency_failover_secs` интерпретируется как `None` (выкл.).
  - `latency_failover_ratio < 1.0`, `NaN`, `inf` отвергаются ошибкой.
  - Проброс всех трёх полей через `[[uplink_group]]`.
- [ ] **Шаг 2: Запустить тесты и убедиться, что падают**
  - Команда: `cargo test -p outline-client latency_failover`
- [ ] **Шаг 3: Добавить поля в `schema.rs`, `balancing.rs`, `groups.rs`, `groups_crud/payload.rs`**
- [ ] **Шаг 4: Запустить тесты `outline-client`**
  - Команда: `cargo test -p outline-client`
  - Ожидается: PASS.

---

### Задача 5: Документация EN/RU и панель Grafana

**Файлы:**
- `outline-proxy`: `bins/outline-client/docs/UPLINK-CONFIGURATIONS.md` и `UPLINK-CONFIGURATIONS.ru.md`
- `<infra-repo>`: `ops/grafana/dashboards/outline-client-dashboard.json`

- [ ] **Шаг 1: Обновить `UPLINK-CONFIGURATIONS.md` и `UPLINK-CONFIGURATIONS.ru.md`**
  - Описать `latency_failover_delta_ms`, `latency_failover_ratio`, `latency_failover_secs`, `outline_ws_uplink_latency_elevated_seconds`, `outline_ws_uplink_latency_failovers_total`.
- [ ] **Шаг 2: Добавить панель `Latency Failover: episode age and switches` в `ops/grafana/dashboards/outline-client-dashboard.json`**
  - Разместить рядом с `Loss Failover: episode age and switches` (id свободный, аккуратно по `gridPos`).
- [ ] **Шаг 3: Прогнать полный CI-гейт `outline-proxy` и `./fleet.sh test` в `<infra-repo>`**
  - В `outline-proxy`: `cargo fmt --check ...`, `cargo clippy ...`, `cargo test ...`, `android/rust` check.
  - В `<infra-repo>`: `./fleet.sh test`.
  - Почистить `target/debug/` / тестовые бинарники после проверок.
