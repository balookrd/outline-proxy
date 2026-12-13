# План реализации: персистентный `device_id` в OWF для разделения устройств на графиках

> **Статус:** готов к выполнению в отдельной сессии.  
> **Контекст:** Первый этап перед внедрением одноразовых ссылок/профилей. Позволяет невидимо для пользователя и DPI различать разные устройства (телефоны/ПК), работающие под одной учётной записью, в метриках `outline-server` и в Control API.

---

## 1. Цели и ограничения

1. **Протокольная скрытность:** передавать `device_id` только внутри зашифрованного OWF-канала (во фрейме `OPEN`), не добавляя открытых HTTP-заголовков и не меняя TLS/QUIC-отпечаток.
2. **Персистентность и непереносимость без проблем с хранилищем:** каждое клиентское приложение (`Android`, `macOS`, `Windows`) детерминированно вычисляет 8-байтный `device_id` как доменно-разделённый хэш от системного идентификатора устройства (`SHA-256("outline-owf-device-id-v1:" || raw_host_id)[0..8]` → 16 lowercase hex). Это исключает PII в wire/метриках, обеспечивает непереносимость «из коробки» (при переносе бэкапа или файлов приложения на другое устройство ID меняется), переживает переустановку на том же устройстве и не требует Keychain/entitlements на ad-hoc macOS, deprecated `security-crypto` на Android или DPAPI/`unsafe` на Windows.
3. **Защита от взрыва кардинальности в Prometheus / VictoriaMetrics:** не дробить детальные матрицы `PerUserCounters` по `device_id` и **не** регистрировать per-device серии в `PrometheusRecorder` (он не вытесняет counter/gauge-серии по idle-timeout); вести отдельный bounded LRU-трекер устройств на пользователя с жёстким лимитом слотов и рендерить его метрики напрямую при скрапе.
4. **Безопасная выкатка (backward/forward compatibility):** текущая реализация `outline-server` отклоняет неизвестные reserved-флаги в `OPEN`. Поэтому **сначала** раскатывается `outline-server` по одному узлу на весь парк, и **только после этого** — клиенты (`outline-client`, `Android`, `macOS`, `Windows`).

---

## 2. Архитектурные решения

### 2.1. Wire-формат (`crates/outline-wire`)
- В `crates/outline-wire/src/owf/frames.rs` в байте флагов `OPEN` (`0x02`) есть 3 зарезервированных бита (`OPEN_FLAGS_RESERVED_MASK = 0xe0`).
- Выделяем флаг:
  ```rust
  const OPEN_FLAG_HAS_DEVICE_ID: u8 = 0x20;
  // OPEN_FLAGS_RESERVED_MASK обновляется до 0xc0
  ```
- Вводим `#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)] pub struct OwfDeviceId(pub [u8; 8])` с методами `to_hex(&self) -> String` (lowercase, 16 символов) и `from_hex(&str) -> Result<Self, ...>` (принимает 16 hex-символов в любом регистре, нормализует).
- Когда `OPEN_FLAG_HAS_DEVICE_ID` установлен, в конец тела `OPEN` (как в `OwfOpenMode::Fresh`, так и в `OwfOpenMode::Resume`) дописываются ровно 8 байт `device_id`.
- **Выбранный API:** добавляем поле `device_id: Option<OwfDeviceId>` напрямую в оба варианта `OwfOpenMode::Fresh` и `OwfOpenMode::Resume` (по аналогии с уже существующим `home_affinity: Option<SessionId>`) + вспомогательный метод `OwfOpenMode::device_id(&self) -> Option<OwfDeviceId>`. (Потребует механически дописать `device_id: None` в существующих конструкторах `OwfOpenMode` в тестах.)

### 2.2. Проброс в `outline-client`, `outline-uplink`, `outline-transport`
- **Конфигурация (`bins/outline-client/src/config/`):**
  - Добавить `device_id: Option<String>` в `ConfigFile` (верхний уровень `schema.rs`) и в `OutlineSection` (с пробросом через `compat.rs` в `from_top_level` / `merge_top_level_into`).
  - **Важно для `compat.rs`:** присутствие `device_id` на верхнем уровне `ConfigFile` **не должно** включать `top_level_uplink_fields_present` и deprecation-warning! Тогда клиентские приложения смогут безопасно вставлять `device_id = "<16hex>"` в начало любого TOML (`cachedToml` подписки, `rawTomlOverride`, сгенерированный конфиг) до первой `[section]`, не рискуя создать дубликат таблицы `[outline]`.
  - Валидация при загрузке (`load/`): 16 hex-символов → `Option<OwfDeviceId>`; при отсутствии — `None`.
- **Проброс в транспорт:**
  - `crates/outline-uplink/src/config.rs` (`UplinkConfig`, `FallbackUplinkConfig`) → `crates/outline-uplink/src/wire_spec.rs` (`WireSpec`) → `crates/outline-uplink/src/manager/standby/mod.rs` (`connect_owf_tcp_on_wire_inner`, `connect_owf_udp_on_wire`).
  - `crates/outline-transport/src/owf/`: добавить `pub device_id: Option<OwfDeviceId>` в `OwfDialOptions` (`tcp.rs`), `OwfUdpDialOptions` (`udp.rs`) и `OwfOpenInit` (`codec_io.rs`), пробросить через `h1.rs`, `h2_dialer.rs`, `h3_dialer.rs`.
  - **Фоновые пробы (`DialSource::Probe`):** в `crates/outline-uplink/src/probe/{mod.rs, transport.rs, dns.rs}` явно передавать `device_id: None`, чтобы служебные пробы не держали устройство «активным» на графиках в простое.
  - Если `device_id == None`, клиент не ставит бит `0x20` (100% совместимость со старыми серверами и тестовыми стендами).

### 2.3. Учёт на `outline-server`, метрики и Control API
- Новый модуль `bins/outline-server/src/metrics/device_tracker.rs`:
  - Потокобезопасный per-user bounded LRU-реестр (например, `MAX_DEVICES_PER_USER = 16`, окно активности `ACTIVE_WINDOW = 300s`, также предусмотреть глобальный верхний предел пользователей или очистку пустых записей).
  - На каждое устройство хранит: `device_id: OwfDeviceId`, `first_seen_unix: u64`, `last_seen_unix: AtomicU64`, `bytes_up: AtomicU64`, `bytes_down: AtomicU64`, `last_transport: AtomicU8` (или `&'static str`).
  - Метод `record_or_get(user: &Arc<str>, device_id: OwfDeviceId, protocol: Protocol) -> Arc<DeviceEntry>` возвращает кэшированный handle; на hot-path инкрементируются только `bytes_up` / `bytes_down` через `AtomicU64::fetch_add(..., Ordering::Relaxed)` без аллокаций и локов.
  - При переполнении LRU у пользователя вытесняется самое старое по `last_seen` устройство (при повторном появлении его счётчик стартует с `0`, что корректно обрабатывается Prometheus `rate()`/`increase()`).
- **Рендеринг метрик (`bins/outline-server/src/metrics/render.rs`):**
  - **Не** регистрировать эти метрики через `metrics::counter!` / `gauge!` в `PrometheusRecorder` (иначе вытесненные из LRU `device_id` останутся в рекордере навсегда).
  - Рендерить их вручную в конце `render_prometheus` по аналогии с `process_memory::append_to_prometheus_output` (с заголовками `# HELP` / `# TYPE` и корректным экранированием label-значения `user`):
    - `outline_ss_device_payload_bytes_total{user="<user>",device="<16hex>",direction="up|down"}` (`counter`) — трафик конкретного устройства;
    - `outline_ss_user_active_devices{user="<user>"}` (`gauge`) — количество устройств пользователя, активных за последние `ACTIVE_WINDOW` (300 с).
- **Места перехвата на сервере:**
  - `bins/outline-server/src/server/transport/owf/relay_tcp.rs` и `relay_udp.rs`: из `OPEN` (`Fresh` и `Resume`) извлекается `device_id`, регистрируется в `DeviceTracker`, handle сохраняется в `parked`-сессии (чтобы не терять привязку при парковке и локальном `Resume`) и обновляется на hot-path рядом с `PerUserCounters`.
  - `bins/outline-server/src/server/transport/mesh_relay/splice_owf_tcp.rs` и `splice_owf_udp.rs`: учитывать `device_id` и байты также на ветках кластерного `shared_resume` / `home_affinity`, где обновляются `PerUserCounters`.
- **Control API (`bins/outline-server/src/server/control/`):**
  - Прокинуть `metrics: Arc<Metrics>` (или `Arc<DeviceTracker>`) в `spawn_control_server` и `ControlState` (`server.rs`, `handlers.rs`).
  - Добавить `GET /control/devices` (и опционально `GET /control/users/{id}/devices`) — возвращает JSON-снимок устройств по пользователям для диагностики и `outline-ui`.

### 2.4. Клиентские приложения (`Android`, `macOS`, `Windows`)
Общая формула на всех платформах:
```text
device_id = hex_lower(SHA-256("outline-owf-device-id-v1:" || raw_host_id)[0..8])
```
Общее правило инъекции TOML на всех платформах: вставлять `device_id = "<16hex>"` в **начало** итогового TOML (до первой `[section]`, если в конфиге ещё нет строки `device_id =`), охватывая **все три ветки**: подписки (`cachedToml`), `rawTomlOverride` и сгенерированный профиль.

- **Android (`android/app/src/main/java/com/outline/proxy/`):**
  - Создать `DeviceIdStore.kt`: читать `Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)` и хешировать через `MessageDigest.getInstance("SHA-256")` (без новых Gradle-зависимостей и без новых разрешений).
  - Fallback: если `ANDROID_ID` пустой или равен известному дефектному значению эмулятора `9774d56d682e549c`, один раз сгенерировать 8 байт (`SecureRandom`) и сохранить в приватный `SharedPreferences`.
  - Инжектить `device_id` в итоговый TOML перед передачей в `outline_android` (`ServerProfile.toToml()` / `OutlineVpnService.kt`) для всех трёх веток (`cachedToml`, `rawTomlOverride`, сгенерированный профиль).
- **macOS (`macos/Sources/OutlineProxy/Core/Services/`):**
  - Создать `DeviceIdStore.swift`: читать `IOPlatformUUID` из `IOPlatformExpertDevice` через `IOKit` и хешировать через `CryptoKit.SHA256` (работает с ad-hoc подписью `codesign --sign -`, без Keychain и без промптов пароля при автообновлении).
  - Fallback: если `IOPlatformUUID` недоступен — 8 случайных байт в `~/Library/Application Support/OutlineProxy/device_id` (`0600`, `isExcludedFromBackup = true`).
  - Инжектить `device_id` в `ConfigGenerator.swift` во всех трёх ветках (`cachedToml`, `rawTomlOverride`, сгенерированный TOML).
- **Windows (`bins/outline-windows/src/`):**
  - Создать `device_id.rs`: читать `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` через уже подключённый `winreg` и хешировать через уже подключённый `sha2` (без DPAPI, без новых фич `windows-sys` и без `unsafe`).
  - Fallback: если ключ реестра недоступен — 8 случайных байт (`rand`) в файл в каталоге данных приложения.
  - Инжектить `device_id` в `config_generator.rs` во всех трёх ветках (`cached_toml`, `raw_toml_override`, сгенерированный TOML).

---

## 3. Пошаговый порядок выполнения

### Шаг 1. `crates/outline-wire`
- [ ] Добавить `OwfDeviceId` и `OPEN_FLAG_HAS_DEVICE_ID = 0x20` в `crates/outline-wire/src/owf/frames.rs`, реэкспортировать в `crates/outline-wire/src/owf/mod.rs`.
- [ ] Добавить `device_id: Option<OwfDeviceId>` в `OwfOpenMode::Fresh` и `OwfOpenMode::Resume`, обновить кодирование/декодирование `OPEN` и существующие конструкторы в тестах.
- [ ] Написать unit-тесты в `crates/outline-wire/src/owf/tests/frames.rs` (round-trip `Fresh`/`Resume` с `device_id` и без него, ошибка при усечённом хвосте, валидация `OwfDeviceId::from_hex`).
- [ ] Проверить: `cargo test -p outline-wire`.

### Шаг 2. `outline-server` (трекер устройств, relay + mesh, метрики, Control API)
- [ ] Реализовать `DeviceTracker` (bounded LRU на пользователя + ручной Prometheus-рендер) в `bins/outline-server/src/metrics/device_tracker.rs` + подключить в `metrics/mod.rs` и `metrics/render.rs`.
- [ ] Подключить `DeviceTracker` в `bins/outline-server/src/server/transport/owf/{relay_tcp.rs, relay_udp.rs}` (включая `parked`-сессии) и в `bins/outline-server/src/server/transport/mesh_relay/{splice_owf_tcp.rs, splice_owf_udp.rs}`.
- [ ] Прокинуть `metrics`/`device_tracker` в `ControlState` и добавить `GET /control/devices` в `bins/outline-server/src/server/control/{server.rs, handlers.rs}`.
- [ ] Написать тесты в `bins/outline-server/src/metrics/tests/` (LRU eviction, atomic counters, ручной Prometheus render с экранированием `user`, отсутствие утечки серий в `PrometheusRecorder`) и `bins/outline-server/src/server/control/tests/` (`/control/devices`).
- [ ] (Опционально) Прокинуть `GET /dashboard/api/devices` в `bins/outline-ui/src/ss/{mod.rs, api.rs}`.
- [ ] Проверить: `cargo test -p outline-server`.

### Шаг 3. `outline-transport`, `outline-uplink`, `outline-client`
- [ ] Добавить `device_id: Option<String>` в `ConfigFile` и `OutlineSection` (`bins/outline-client/src/config/{schema.rs, compat.rs, types.rs, load/}`), без deprecation-warning при top-level `device_id`, провалидировать формат (16 hex → `OwfDeviceId`).
- [ ] Пробросить `Option<OwfDeviceId>` через `crates/outline-uplink/src/{config.rs, wire_spec.rs, manager/standby/mod.rs}` в `crates/outline-transport/src/owf/{tcp.rs, udp.rs, codec_io.rs, h1.rs, h2_dialer.rs, h3_dialer.rs}`; в `crates/outline-uplink/src/probe/{mod.rs, transport.rs, dns.rs}` явно передавать `None`.
- [ ] Написать тесты конфига (`bins/outline-client/src/config/tests/`, включая top-level `device_id` рядом с секцией `[outline]` и без deprecation-warning) и интеграционный/e2e тест `outline-client ↔ outline-server`, проверяющий регистрацию устройства в `DeviceTracker`, метриках и `/control/devices`.
- [ ] Проверить: `cargo test -p outline-transport -p outline-uplink -p outline-client`.

### Шаг 4. Клиентские приложения (`Android`, `macOS`, `Windows`)
- [ ] **Android:** `DeviceIdStore.kt` (`ANDROID_ID` + SHA-256 + fallback) + безопасная инъекция `device_id` в TOML для всех 3 веток (`ServerProfile.kt` / `OutlineVpnService.kt`) + unit-тест.
- [ ] **macOS:** `DeviceIdStore.swift` (`IOPlatformUUID` + SHA-256 + fallback) + инъекция `device_id` в `ConfigGenerator.swift` для всех 3 веток + unit-тест и сборка (`swift build` / `./macos/scripts/package-app.sh`).
- [ ] **Windows:** `bins/outline-windows/src/device_id.rs` (`MachineGuid` через `winreg` + `sha2` + fallback) + инъекция `device_id` в `config_generator.rs` для всех 3 веток + unit-тесты в `bins/outline-windows/src/tests/`.

### Шаг 5. Документация и финальная верификация
- [ ] Обновить документацию (обе версии EN/RU): `bins/outline-server/docs/SESSION-RESUMPTION{.md,.ru.md}` и `docs/OWF-ROLLOUT{.md,.ru.md}` — зафиксировать флаг `0x20`, формат `device_id`, поле `device_id` в конфиге клиента и новые метрики/эндпоинт `/control/devices`.
- [ ] Прогнать полный CI-гейт из `AGENTS.md`:
  ```bash
  cargo fmt --check -p outline-server -p outline-client -p outline-ui \
    -p outline-metrics -p outline-net -p outline-routing -p outline-transport \
    -p outline-tun -p outline-uplink -p outline-wire \
    -p shadowsocks-crypto -p socks5-proto
  cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings
  cargo test --workspace --exclude sockudo-ws --exclude outline-windows
  RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test 'e2e_*' -- --test-threads=1
  (cd android/rust && cargo fmt --check && cargo clippy --no-deps -- -D warnings)
  ```
- [ ] Проверить Linux-специфику в Docker при наличии изменений под `#[cfg(target_os = "linux")]`.
- [ ] Подчистить промежуточные debug-артефакты (`target/debug/`) после проверок и выполнить `cargo clean` после финального `git push`.

---

## 4. Порядок выкатки на боевой парк (после завершения кода)

> **Важно:** деплой выполняется **только по явной команде владельца**, строго по одному узлу за раз (через внешний инфраструктурный репозиторий).

1. Выкатить обновлённый `outline-server` на все серверные узлы парка по одному за раз (сверять актуальный список с инвентарём внешнего репозитория деплоя).
2. Убедиться, что старые клиенты работают без сбоев, и метрики `outline_ss_*` в норме.
3. Выпустить обновления клиентских приложений (`Android`, `macOS`, `Windows`) и `outline-client`.
4. Проверить появление `outline_ss_device_payload_bytes_total` и `outline_ss_user_active_devices` в VictoriaMetrics/Grafana и ответа `GET /control/devices`.
