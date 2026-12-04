# Спецификация: Единая точка выхода в mesh-кластере при `active_active` балансировке (`single_exit`)

Дата: 2026-12-04
Статус: Утверждено

## 1. Контекст и постановка задачи

В распределённой инфраструктуре с несколькими входными каналами (например, несколько провайдеров до разных серверов mesh-кластера) клиент `outline-client` может работать в режиме `mode = "active_active"` с общей идентификацией кластера (`shared_resume = true`).

Однако при обычной конфигурации `active_active`:
1. Каждое соединение к серверу `A` выходит в интернет с IP сервера `A`, а соединение к серверу `B` — с IP сервера `B`. Смена внешнего IP-адреса между параллельными или последовательными потоками ломает сессии, anti-fraud проверки, CDN/стриминг и авторизацию, привязанные к одному IP клиента.
2. Более того, `ordered_candidates` в `active_active` ранее сортировал аплинки строго детерминированно по `score = (EWMA + penalty) / weight`, из-за чего практически весь трафик залипал на одном самом быстром по RTT аплинке вместо реального распределения по всем доступным аплинкам.
3. На серверной стороне уже реализован механизм `X-Outline-Home-Affinity: <SessionId>`, но ранее он включался на клиенте только после аварийного фейловера в `active_passive`, а серверный `warm_standby` путь для `home_affinity` упирался в `USER_FRAME_WAIT = 5s` на `Home`-сервере.

**Цель фичи:** дать возможность включить на клиенте полноценный `active_active` вход по всем доступным живым аплинкам при сохранении **одной фиксированной точки выхода (одного выходного хоста кластера)** для всех потоков — за исключением случаев, когда сама выходная нода падает или оператор (либо расписание `reselect`) явно переключает выход.

---

## 2. Архитектура решения

### 2.1. Конфигурация и область действия (`single_exit`)
- В `LoadBalancingConfig` (`crates/outline-uplink/src/config.rs`), `LoadBalancingSection` / `UplinkGroupSection` (`bins/outline-client/src/config/schema.rs`) и `GroupPayload` (`/control/uplink_groups`) добавляется опциональное поле `single_exit: Option<bool>` (в загруженном `LoadBalancingConfig` — `pub single_exit: bool`).
- Правила загрузки (`load_balancing_config` в `bins/outline-client/src/config/load/balancing.rs`):
  - При `mode = "active_active"` и `shared_resume = true` флаг `single_exit` по умолчанию автоматически равен `true`.
  - Оператор может явно отключить поведение через `single_exit = false`.
  - Явное `single_exit = true` при `mode != "active_active"` или `shared_resume = false` отклоняется при валидации конфига с понятной ошибкой.
  - Разрешается использование `reselect_at`, `reselect_interval` и `reselect_sync` в режиме `mode = "active_active"` при `single_exit = true`.
- Вспомогательный метод `LoadBalancingConfig::single_exit_enabled(&self) -> bool` возвращает `true` только при одновременном выполнении `mode == ActiveActive && shared_resume && single_exit`.

### 2.2. Вход (Ingress): распределение по всем аплинкам
В `UplinkManager::ordered_candidates`:
- При активном `single_exit`:
  - Если для ключа `routing_key` (`per_flow`, `per_client`, `per_uplink`) в `sticky_routes` уже есть живая запись — она переносится в начало списка кандидатов без перескока по `hysteresis` (симметрично `ActivePassive` в `preferred_sticky_index`, чтобы потоки одной цели/клиента не дёргались от флуктуаций RTT).
  - Если живого sticky-маршрута нет (новый поток, истёкший `sticky_ttl_secs`, в т.ч. `0`, или падение старого входного аплинка): здоровые кандидаты перемешиваются взвешенно-случайно (`weighted_permutation_with_rng`) пропорционально:
    $$W_i = \max(0, \text{weight}_i) \times \text{penalty\_weight}_i \times \text{loss\_factor}_i$$
    где $\text{loss\_factor}_i = \max(\text{health\_weight\_floor}, 1.0 - \text{loss\_ratio}_i)$ при свежем замере потерь (и `1.0` иначе).
    Небольшая разница в RTT между здоровыми аплинками равного веса не создаёт перекоса — все доступные аплинки равномерно несут входящий трафик. Нездоровые кандидаты остаются в хвосте списка (на случай, если живых вообще нет).

### 2.3. Выход (Egress): единая точка выхода через `active_uplinks.global` и `X-Outline-Home-Affinity`
- Слот `active_uplinks.global` в режиме `single_exit` представляет собой **текущий целевой выходной аплинк (выходной хост)**.
  - На старте (`new_with_state`), если `state_store` не восстановил `initial_global`, выбирается первый `admin_enabled` аплинк с максимальным `weight` (уточняется после первых проб в `initialize_strict_active_selection` / `reselect_sync`).
  - `home_affinity_active` в `single_exit` всегда включён (`true`), включая сбросы в `clear_home_affinity()`.
  - Заходящие потоки (`confirm_selected_uplink_for`) **не перезаписывают** `active_uplinks.global`, если он уже задан.
- **Защита от гонки холодного старта (`pinned_home_id` seeding):**
  - Пока `pinned_home_id` равен `None` (холодный старт, либо сразу после ручного switch / `reselect`), засевать `pinned_home_id` при дозвоне без `X-Outline-Home-Affinity` (`sent_home_affinity.is_none()`) разрешено только соединениям к выбранному выходному хосту (`uplink_can_seed_exit_affinity`: `primary_host` совпадает с `primary_host` текущего `active.global`, либо у выходного хоста в данный момент нет ни одного здорового аплинка).
  - Как только выходной хост выдаёт первый `X-Outline-Session-Id`, он фиксируется в `pinned_home_id`, а `standby_pools` остальных хостов (которые могли превармиться без `X-Outline-Home-Affinity`) очищаются.
  - После этого все новые дозвоны (on-demand и `standby/refill`) на **всех** аплинках передают `X-Outline-Home-Affinity: <pinned_home_id>`:
    - аплинки, ведущие на сам выходной хост, распознают собственный шард и выходят в интернет локально;
    - аплинки, ведущие на другие хосты кластера, пробрасывают сессии по QUIC-mesh (`9443/udp`) на выходной хост.

### 2.4. Падение каналов, падение выходной ноды и управление выходом
1. **Падение прямого аплинка к выходному хосту при живом mesh:**
   - Входящий трафик распределяется по оставшимся живым аплинкам (в том числе через соседние серверы кластера).
   - Поскольку выходная нода жива в mesh, соседний `Edge` успешно открывает релей на её шард и возвращает `SessionId` с тем же шардом. Точка выхода не меняется.
   - `reselect_strict_active_after_probe`: если текущий `active.global` перестал быть здоровым, но есть другой живой аплинк на том же `primary_host`, `active.global` переключается на него (выходной хост сохраняется).
2. **Падение самой выходной ноды (недоступна и по mesh):**
   - Соседний `Edge` за `HOME_AFFINITY_ACK_WAIT` (`1.2s`) понимает, что `Home` недоступен, прозрачно фоллбэчится на локальный выход и возвращает `X-Outline-Session-Id` со **своим** шардом.
   - Клиент принимает этот `SessionId` (у дозвонов, передававших `sent_home_affinity.is_some()`, обновление `pinned_home_id` разрешено всегда) и при отсутствии живых аплинков старого выходного хоста переводит `active.global` на живой аплинк нового выходного хоста с `SwitchIntent::Failover`.
   - **Без `auto_failback`:** когда старая выходная нода поднимается обратно, клиент не возвращает выход обратно автоматически — текущий выход остаётся активным, пока жив.
3. **Ручной switch и `reselect` (`reselect_at` / `reselect_interval` / `reselect_sync`):**
   - В `active_active + single_exit` разрешены `set_active_uplink_by_name`, `reselect_active_uplink` и таймеры `reselect`.
   - Так как `active_active` не вооружает `strict-abort watcher` в SOCKS5/TUN, смена точки выхода не рвёт существующие активные сессии — новые сессии начинают выходить через новую ноду.
   - При переключении точки выхода (ручном или `reselect`) сбрасывается `pinned_home_id` (`clear_home_affinity()`), очищаются `standby_pools` всех аплинков, а `sticky_routes` входящих потоков **не трогаются**, чтобы вход продолжал идти по всем аплинкам.
   - В `draw_reselect_candidate` для `single_exit` при исключении текущего активного аплинка исключаются все аплинки с тем же `primary_host` (если есть здоровые кандидаты на других хостах), чтобы реселект менял именно выходной сервер, а не только канал до него.

### 2.5. Серверная поддержка долгоживущих `warm_standby` пулов для `X-Outline-Home-Affinity` (`bins/outline-server`)
При `warm_standby_tcp > 0` / `warm_standby_udp > 0` клиент держит открытые соединения к не-выходным серверам (`Edge`), отправляя `X-Outline-Home-Affinity` уже на этапе HTTP/H3 upgrade (до прихода первого зашифрованного фрейма от клиента).

Ранее `Edge` открывал `MeshStream` к `Home` уже в Фазе 1, а `Home` в `serve_home_affinity_fresh` ждал `UserFrame + FreshSessionKind` максимум `USER_FRAME_WAIT = 5s`, после чего закрывал стрим. В результате соединение, пролежавшее в `warm_standby` пуле > 5 с, получало сломанный upstream.

Решение в `bins/outline-server` (без изменения wire-протокола mesh):
1. `MeshUpstreamSetup` запоминает `opened_at: Instant` и `fresh_reconnect: Option<HomeAffinityReconnect>` (`cluster`, `shard`, `header`).
2. При вызове `attach_fresh` / `attach_fresh_datagrams`:
   - Если прошло `>= HOME_AFFINITY_REUSE_WINDOW` (`3s`) с момента открытия, либо `Self::exchange` на предсозданном стриме вернул ошибку, `Edge` закрывает старый `MeshStream` и прозрачно открывает свежий `PooledRelay` к `Home` через `cluster.pool.open_relay(...)` + `await_ack(ack_wait)` и сразу выполняет `Self::exchange`.
3. На `Home` в `serve_home_affinity_fresh` таймаут `USER_FRAME_WAIT` или чистый обрыв до прихода `UserFrame` считается нормальным вытеснением idle-предзаказа из пула и не увеличивает счётчики ошибок `bad_setup` / `error`.
4. На `Edge` в `tcp.rs` (и при отказе `Home` во время `attach_fresh`): если `setup.is_home_affinity()` и `Home` оказался мёртв к моменту прихода первого клиентского фрейма, `Edge` не возвращает клиенту `1013 Try Again`, а откатывается к локальному выходу (`connect_fresh_upstream`), чтобы клиент не терял соединение из пула. (Аналогично в `vless_udp.rs` исправляется `debug_assert_eq!` на `setup.shape()` при `home_affinity`.)

---

## 3. Тестирование и верификация

1. **Unit-тесты (`crates/outline-uplink`, `bins/outline-client`, `bins/outline-server`):**
   - Загрузка и валидация конфига `single_exit`, авто-включение, запрет некорректных комбинаций, разрешение `reselect_*` в `active_active + single_exit`.
   - Равномерное/взвешенное распределение `ordered_candidates` при `single_exit`, удержание sticky без `hysteresis`-скачков.
   - Гонка `record_issued_session_id_for_uplink` при холодном старте.
   - Отсутствие `auto_failback`, поведение probe-failover, ручной switch и `reselect` со сменой `primary_host`.
   - Переоткрытие протухшего `MeshUpstreamSetup` и локальный фоллбэк на `Edge` при `home_affinity`.
2. **E2E-тест на реальных бинарях (`bins/outline-client/tests/e2e_exit_affinity.rs`):**
   - Сценарий с 2 серверами в mesh (`server_a`, `server_b`) и клиентом в `active_active + shared_resume`: подтвердить, что входящие соединения распределяются по обоим серверам, но весь исходящий трафик на `EchoUpstream` выходит строго с IP одного выходного сервера; при остановке выходной ноды выход переключается на живую ноду.
3. **CI-гейт:**
   - Полный прогон `fmt`, `clippy`, workspace-тестов, `e2e_exit_affinity` и `android/rust`.
