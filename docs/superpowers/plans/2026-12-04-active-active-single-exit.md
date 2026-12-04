# План реализации: Единая точка выхода в mesh-кластере при `active_active` балансировке (`single_exit`)

**Спецификация:** [2026-12-04-active-active-single-exit-design.md](../specs/2026-12-04-active-active-single-exit-design.md)
**Дата:** 2026-12-04

## Цель

Реализовать режим `single_exit` для клиентских групп `outline-client` в mesh-кластере (`mode = "active_active"` + `shared_resume = true`), при котором входящие потоки распределяются по всем доступным живым аплинкам, а выходной точкой в интернет остаётся один выбранный сервер кластера (до падения выходной ноды либо явного переключения оператором/`reselect`), с полной поддержкой `warm_standby` пулов на стороне клиента и сервера.

## Затрагиваемые компоненты

- `bins/outline-server/src/server/transport/upstream_source.rs`, `mesh_relay/edge.rs`, `mesh_relay/home.rs`, `tcp.rs`, `udp.rs`, `vless/tcp.rs`, `vless_udp.rs`
- `crates/outline-uplink/src/config.rs`, `manager/state.rs`, `manager/mod.rs`, `manager/candidates.rs`, `manager/sticky.rs`, `manager/reselect.rs`, `manager/standby/mod.rs`, `manager/standby/refill.rs`
- `bins/outline-client/src/config/schema.rs`, `config/load/balancing.rs`, `config/load/groups.rs`, `http/control/groups_crud/payload.rs`
- `bins/outline-client/tests/e2e_exit_affinity.rs` и тестовые конструкторы `LoadBalancingConfig`
- `bins/outline-client/docs/UPLINK-CONFIGURATIONS.{md,ru.md}`, `bins/outline-client/README.{md,ru.md}`

## Пошаговый план

### Задача 1. Серверная поддержка `warm_standby` для `x-outline-home-affinity` (`bins/outline-server`)
1. В `upstream_source.rs`:
   - Добавить структуру `HomeAffinityReconnect { cluster: ClusterCtx, shard: ShardId, header: OpenHeader }` (или хранить необходимые параметры открытия) и поля `opened_at: std::time::Instant`, `fresh_reconnect: Option<HomeAffinityReconnect>` в `MeshUpstreamSetup`.
   - Задать `HOME_AFFINITY_REUSE_WINDOW = Duration::from_secs(3)`.
   - В `attach_with_fresh` и `attach_datagrams_with_fresh`: если `fresh_kind.is_some()` и `fresh_reconnect.is_some()`, при `opened_at.elapsed() >= HOME_AFFINITY_REUSE_WINDOW` закрывать старый стрим и переоткрывать свежий `PooledRelay` через `cluster.pool.open_relay(shard, &header)` + `await_ack(ack_wait)`. При ошибке `Self::exchange` на свежем стриме выполнять один прозрачный реконнект.
2. В `edge.rs`:
   - При `advert.home_affinity == true` пробрасывать `HomeAffinityReconnect` в `MeshUpstreamSetup`.
3. В `home.rs` (`serve_home_affinity_fresh`):
   - Таймаут `USER_FRAME_WAIT` или чистый обрыв до `UserFrame` обрабатывать без записи метрик ошибок `bad_setup` / `error`.
4. В `vless_udp.rs`:
   - Смягчить `debug_assert_eq!(setup.shape(), MeshShape::VlessUdpSingle, ...)` до допуска `setup.is_home_affinity()`.
5. В `tcp.rs` (и при необходимости в `vless/tcp.rs`, `vless_udp.rs`, `udp.rs`):
   - При ошибке `attach_fresh` на `setup.is_home_affinity()` (если `Home` умер за время простоя коннекта в пуле) прозрачно откатываться на локальный выход на `Edge` (`connect_fresh_upstream` и аналоги).
6. Прогнать `cargo test -p outline-server`.

### Задача 2. Конфигурация `single_exit` (`crates/outline-uplink`, `bins/outline-client`)
1. Добавить `pub single_exit: bool` в `LoadBalancingConfig` и метод `single_exit_enabled(&self) -> bool`.
2. Добавить `pub single_exit: Option<bool>` в `LoadBalancingSection`, `UplinkGroupSection` и `GroupPayload`, пробросить в `groups.rs` и `balancing.rs`.
3. Реализовать валидацию в `load_balancing_config`: авто-включение при `ActiveActive + shared_resume`, запрет `single_exit = true` без этого условия, разрешение `reselect_at` / `reselect_interval` / `reselect_sync` при `single_exit = true`.
4. Обновить все литералы `LoadBalancingConfig { ... }` в тестах по всему workspace (`single_exit: false`).

### Задача 3. Логика `single_exit` в `UplinkManager` (`crates/outline-uplink`)
1. В `candidates.rs`:
   - Добавить `single_exit_uplink(&self)` и `has_global_active_slot(&self)`.
   - Обновить `global_active_uplink_index`, `active_uplink_index_for_transport`, `confirm_selected_uplink_for`, `set_active_uplink_by_name`, `set_active_uplink_index_for_transport`.
   - В `ordered_candidates` добавить взвешенно-случайную перестановку здоровых кандидатов для `single_exit_uplink()`.
2. В `sticky.rs`:
   - Удерживать живой `sticky.index` в `preferred_sticky_index` без перескока по `hysteresis` в `single_exit_uplink()`.
3. В `mod.rs`:
   - Инициализация начального `active.global` в `new_with_state` (первый `admin_enabled` аплинк с макс. весом) и `home_affinity_active` при `single_exit_enabled()`.
   - Поддержка `has_global_active_slot()` в `initialize_strict_active_selection` и новый `reselect_single_exit_after_probe` (без `auto_failback`).
4. В `state.rs`, `standby/mod.rs`, `standby/refill.rs`:
   - Реализовать `record_issued_session_id_for_uplink` с защитой от гонки холодного старта (`uplink_can_seed_exit_affinity`) и очисткой `standby_pools` других хостов при первичном захвате `pinned_home_id`.
   - Не сбрасывать `home_affinity_active` в `false` в `clear_home_affinity` при `single_exit_uplink()`.
   - Отбрасывать в `StandbyCtx::try_pool_dialed_stream` соединения, открытые к не-выходному хосту без `home_affinity`, если `pinned_home_id` успел появиться к концу дозвона.
5. В `reselect.rs`:
   - Разрешить `spawn_reselect_timer_loops`, `reselect_active_uplink_with_rng` при `single_exit_uplink()`, исключать весь текущий `primary_host` в `draw_reselect_candidate` и не перезаписывать `sticky_routes` входных потоков в `reselect_global`.

### Задача 4. Тесты и документация
1. Unit-тесты в `crates/outline-uplink` и `bins/outline-client` на все аспекты `single_exit`.
2. E2E-тест `active_active_single_exit_enters_via_all_uplinks_and_exits_from_one_node` в `bins/outline-client/tests/e2e_exit_affinity.rs`.
3. Обновление `bins/outline-client/docs/UPLINK-CONFIGURATIONS.{md,ru.md}` и `bins/outline-client/README.{md,ru.md}`.

### Задача 5. Полный CI-гейт и очистка артефактов
1. `cargo fmt --check`, `cargo clippy --workspace ... -- -D warnings`, `cargo test --workspace ...`, `e2e_exit_affinity`, `(cd android/rust && cargo fmt --check && cargo clippy ...)`.
2. Очистка промежуточных debug-артефактов сборки.
