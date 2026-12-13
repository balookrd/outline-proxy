# Автоматический софтсвич по задержке (`latency_failover`) в `active_passive`

**Дата:** 2026-11-29
**Статус:** На согласовании
**Область:** `outline-uplink`, `outline-metrics`, `outline-client` (конфиг, Control API `groups_crud`, снапшот), документация EN/RU, панель Grafana (в инфраструктурном репозитории).

---

## 1. Проблема и мотивация

В режиме `mode = "active_passive"` с `auto_failback = false` (типовая схема парка с `shared_resume = true`) активный аплинк удерживает трафик, пока не сработает один из трёх механизмов:

1. **Проба / runtime-ошибки** (`probe.min_failures`, `chunk0_failure_window`, `runtime_failure_window`) — когда аплинк перестал отвечать.
2. **Деградация носителя (`carrier_degraded_failover`)** — когда активный аплинк непрерывно скатился ниже настроенного транспорта (например `ws_h3 → ws_h2`).
3. **Потери пакетов (`loss_failover_ratio` / `loss_failover_secs`)** — когда `carrier_loss_ratio` непрерывно выше порога.

**Пробел:** если канал активного аплинка деградирует по **задержке / bufferbloat / джиттеру** (например, RTT вырастает с 60–100 мс до 250–780 мс при стабильном альтернативном плече ~100–130 мс), но пробы продолжают проходить, носитель остаётся на H3, а потери пакетов низкие (~0.2%), то ни один из трёх механизмов не срабатывает. Клиент остаётся привязан к медленному аплинку до планового `reselect_at` или ручного переключения.

Цель — добавить ортогональный четвёртый механизм **latency-driven soft-failover**, полностью согласованный по дисциплине с `carrier_degraded_failover` и `loss_failover`:
- **относительный критерий** (сравнение активного аплинка с лучшим здоровым и стабильным соседом, чтобы не хлопать при общей деградации сети и не подбирать абсолютный порог под каждую локацию);
- **непрерывный эпизод** (защита от кратковременных пиков под нагрузкой);
- **мягкое переключение (`SwitchIntent::Failover`)** — при `shared_resume = true` живые TCP/UDP-сессии мигрируют без обрыва;
- **инертность по умолчанию** — без явного включения в конфиге поведение не меняется.

---

## 2. Конфигурация

Новые поля в `[load_balancing]` и `[[uplink_group]]` (а также в Control API `groups_crud` payload и `LoadBalancingSnapshot`):

| Поле TOML | Поле `LoadBalancingConfig` | Тип / Default | Валидация | Назначение |
|---|---|---|---|---|
| `latency_failover_delta_ms` | `latency_failover_delta` | `Option<Duration>`, default `None` (`0` = выкл.) | `u64`, `0` → `None` | Минимальный абсолютный проигрыш активного аплинка лучшему кандидату (`active_rtt >= best_rtt + delta`) |
| `latency_failover_ratio` | `latency_failover_ratio` | `f64`, default `1.0` | `is_finite() && >= 1.0` | Опциональный относительный множитель (`active_rtt >= best_rtt * ratio`). При `1.0` не ограничивает (работает только `delta`) |
| `latency_failover_secs` | `latency_failover_duration` | `Option<Duration>`, default `None` (`0` = выкл.) | `u64`, `0` → `None` | Длительность **непрерывного** эпизода отставания до переключения |

**Условие активности фичи:** обе ручки заданы (`latency_failover_delta.is_some()` и `latency_failover_duration.is_some()`). Если хотя бы одна выключена — механизм полностью инертен, эпизод не стартует, метрика `latency_elevated_seconds` отсутствует.

---

## 3. Алгоритм и инварианты

### 3.1. Источник RTT и транспорт-гейт
- Механизм работает только в `mode = "active_passive"` и оценивается по `gate_transport` (в `routing_scope = "global"` это `TransportKind::Tcp`, в `PerUplink` — каждый транспорт отдельно; 1-в-1 с `loss_failover` и `carrier_degraded_failover`).
- Для каждого аплинка используется `base_latency` из `PerTransportStatus::base_latency_with` (с учётом `rtt_ewma_halflife` decay, без `failure_penalty` и без деления на `weight`).
- Если у активного аплинка нет свежего (не истёкшего по `rtt_ewma_halflife`) RTT (`None`), эпизод сбрасывается в `None` — переключение вслепую запрещено.

### 3.2. Отбор кандидатов
Кандидат `c` допускается к сравнению и переключению только если одновременно выполнены все условия (те же guardrails, что у `loss_failover_switch_target`):
1. `c.index != active_index`
2. `c.healthy == true` и `admin_enabled(c.index)`
3. `uplink[c.index].weight >= uplink[active_index].weight`
4. `c.status.of(gate_transport).consecutive_successes >= probe.min_failures` (исключает мёртвый/bootstrap standby)
5. У кандидата есть свежий `base_latency` (`Some(cand_rtt)`)

Среди допущенных кандидатов выбирается лучший — с минимальным `cand_rtt` (`best_rtt`). Если допущенных кандидатов нет — эпизод сбрасывается в `None`.

### 3.3. Критерий деградации и непрерывный эпизод
Условие деградации активно в момент `now`, если:
```text
active_rtt >= best_rtt + delta
  AND active_rtt.as_secs_f64() >= best_rtt.as_secs_f64() * ratio
```

В `PerTransportStatus` добавляется поле:
```rust
pub(crate) latency_elevated_since: Option<Instant>,
```
(и прокидывается в `TransportStatusView` / `UplinkTransportSnapshot`).

Правила обновления (`UplinkManager::evaluate_latency_failover_episode(gate_transport, now)`):
- Если фича выключена, или активного аплинка нет, или активный не здоров / без свежего RTT, или нет допущенного кандидата, или условие деградации **не** выполняется → `latency_elevated_since = None`.
- Если условие деградации выполняется:
  - при `None` → `latency_elevated_since = Some(now)`;
  - при `Some(t)` → сохраняем `Some(t)` (эпизод продолжается).
- У всех неактивных аплинков `latency_elevated_since` сбрасывается в `None` (эпизод отслеживается только для текущего активного аплинка).

### 3.4. Когда обновляется и когда срабатывает
1. **В конце каждого probe-цикла** (`probe::loop` / `run_probe_cycle`): вызывается `evaluate_latency_failover_episode`, чтобы `latency_elevated_since` и Prometheus-gauge `outline_ws_uplink_latency_elevated_seconds` обновлялись на регулярной сетке (`probe.interval_secs`), даже если новых подключений нет.
2. **В `strict_transport_candidates`** ([candidates.rs](file:///Users/mvmalykh/IdeaProjects/outline-proxy/crates/outline-uplink/src/manager/candidates.rs#L1039)) сразу после `loss_failover_switch_target`:
   - вызывается `latency_failover_switch_target(&candidates, active_index, gate_transport, now)`;
   - проверяется, что `latency_elevated_since` задано, `now.saturating_duration_since(elevated_since) >= duration`, и прямо сейчас существует лучший допущенный кандидат `best`, для которого условие деградации по-прежнему выполняется;
   - при срабатывании:
     - логируется `INFO` (`latency-driven failover: switching strict active uplink`, `from`, `to`, `active_rtt_ms`, `best_rtt_ms`, `delta_ms`, `ratio`);
     - вызывается `outline_metrics::record_latency_failover(gate_transport, group, from, to)`;
     - вызывается `set_active_uplink_index_for_transport(transport, target.index, reason, SwitchIntent::Failover)` и обновляется sticky-маршрут;
     - `latency_elevated_since` сбрасывается в `None` на старом и новом активном аплинке (защита от немедленного пинг-понга: новый аплинк получает полный интервал `latency_failover_secs`).

---

## 4. Метрики и наблюдаемость

1-в-1 с `loss_failover`:

### `outline-metrics`
- **Counter:** `outline_ws_uplink_latency_failovers_total{group, from_uplink, to_uplink, transport}`
  Количество переключений активного аплинка, вызванных `latency_failover`. Метка `transport` — `gate_transport` (в `Global` scope всегда `"tcp"`, без двойного счёта).
- **Gauge:** `outline_ws_uplink_latency_elevated_seconds{group, uplink, transport}`
  Длительность текущего непрерывного эпизода превышения задержки в секундах; отсутствует (или 0 — строго по контракту `outline_ws_uplink_loss_elevated_seconds`), когда эпизод не идёт.
- Функция `record_latency_failover(transport, group, from_uplink, to_uplink)` в `transport.rs`, `stub.rs` и реэкспорт в `lib.rs`.

### Снапшот (`UplinkTransportSnapshot` / `LoadBalancingSnapshot`)
- В `UplinkTransportSnapshot`: `latency_elevated_secs: Option<f64>`.
- В `LoadBalancingSnapshot`: `latency_failover_delta_ms: Option<u64>`, `latency_failover_ratio: f64`, `latency_failover_secs: Option<u64>`.

### Панель Grafana (в инфраструктурном репозитории `<infra-repo>`)
- В `ops/grafana/dashboards/outline-client-dashboard.json` рядом с панелью `Loss failover` добавить аналогичную панель **Latency failover**:
  - линия: `outline_ws_uplink_latency_elevated_seconds{job=~"$job",instance=~"$instance",group=~"$group"}`
  - столбцы: `sum by (instance, from_uplink, to_uplink) (increase(outline_ws_uplink_latency_failovers_total{job=~"$job",instance=~"$instance",group=~"$group"}[$__rate_interval]))`

---

## 5. План тестирования и верификации

1. **Unit-тесты `outline-uplink`:**
   - переключение на самого быстрого кандидата после пересечения `latency_failover_duration` (и проверка `SwitchIntent::Failover`);
   - отсутствие переключения до истечения `latency_failover_duration`;
   - сброс эпизода при восстановлении RTT активного аплинка или при деградации всех соседей (общая просадка сети);
   - отказ от переключения на нестабильного / bootstrap кандидата (`consecutive_successes < min_failures`) или кандидата с меньшим `weight`;
   - учёт обоих условий (`delta` и `ratio`), включая `ratio = 1.0` (только `delta`);
   - отсутствие переключения при истёкшем/отсутствующем RTT у активного или кандидата;
   - сброс `latency_elevated_since` после переключения (защита от пинг-понга).
2. **Unit-тесты конфига `outline-client`:**
   - дефолты выключены (`None` / `1.0` / `None`);
   - `0` для `delta_ms` и `secs` отключает фичу;
   - валидация `latency_failover_ratio < 1.0` / `NaN` / `inf` отвергается;
   - проброс всех трёх полей через `[[uplink_group]]` и `groups_crud`.
3. **Unit-тест `outline-metrics`:**
   - `record_latency_failover` инкрементирует `outline_ws_uplink_latency_failovers_total`;
   - экспорт `outline_ws_uplink_latency_elevated_seconds` из снапшота.
4. **Документация:** синхронное обновление EN и RU версий документации (`docs/*.md` / `docs/*.ru.md`).
5. **CI-гейт `outline-proxy`:** `cargo fmt --check`, `cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings`, `cargo test --workspace --exclude sockudo-ws --exclude outline-windows`, плюс проверка `android/rust`.
6. **Тест `<infra-repo>`:** `./fleet.sh test` после добавления панели в `outline-client-dashboard.json`.
