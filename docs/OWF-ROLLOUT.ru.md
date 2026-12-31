# Runbook раскатки и отката OWF

*English version: [OWF-ROLLOUT.md](OWF-ROLLOUT.md)*

Операционный порядок внедрения OWF (Outline Wire Format,
`[[endpoint]] kind = "owf"`, share-ссылки `owf://`, `transport = "owf"`) на парк
серверов `outline-server` и клиентов `outline-client`, панель `outline-ui`
и приложения для `Android`, `macOS` и `Windows` без простоев, с параллельным
сохранением `VLESS`/`SS` и откатом клиента менее чем за 30 секунд.

Все имена хостов и пути в документе условные (`relay-a.fleet.example`,
`exit-a.fleet.example`, `example.com`, `<keys-dir>`, `__KEYS_PREFIX__`).

---

## 1. Предварительные условия

Перед включением `OWF` на любом узле проверьте три обязательных требования
по всему парку:

1. **Единая свежая сборка `outline-server` и `outline-client`.**
   - На всех серверах и клиентах должна стоять сборка Фазы 4, чтобы обе стороны
     поддерживали кодек OWF (`OPEN` / `OPEN_OK`, `H3 DATAGRAM`, `owf://`),
     а узлы кластера совпадали по `OPEN_VERSION = 5` в `mesh_relay`
     (`bins/outline-server/src/server/cluster/mesh/frame.rs`).
   - Смешанные версии в mesh-кластере отвергают релей на этапе установления, не
     теряя трафик: такие сессии обслуживаются локально на edge.
2. **Синхронизация системного времени по NTP.**
   - Для `Cookie`-токена `OWF` действует окно допуска **`±300 с`**.
   - При рассинхроне часов сверх `±300 с` сервер отвергает куку и отдаёт
     ответ `[http_fallback]` / `unmatched_route_response`. Клиент, получив
     `200 OK` без валидного маркера `accept_tag`, пишет `WARN` с подсказкой
     проверить `owf_secret` и системные часы и **не** спускается каскадно на
     `owf_h2` / `owf_h1`.
   - Перед раскаткой проверьте `timedatectl status` (или `chronyc tracking`) на
     всех узлах.
3. **Включённый `[session_resumption]` на серверах.**
   - Чтобы кросс-транспортный `Resume` (`owf_h3 ↔ owf_h2 ↔ owf_h1`)
     и кластерный `shared_resume` отдавали хвост downstream без дыр в потоке,
     на серверах должна быть активна парковка с кольцом 64 КиБ:
     ```toml
     [session_resumption]
     enabled = true
     downlink_buffer_bytes = 65536
     ```

---

## 2. Этап 1 — Поузловое обновление серверов (`outline-server`)

Обновляйте **строго по одному серверному узлу за раз** (например, сначала
`exit-a.fleet.example`, затем `relay-a.fleet.example`). Одновременный рестарт
нескольких узлов во взаимной топологии рвёт смежные каналы.

### 2.1. Генерация `owf_secret` для `[[users]]`

Сгенерируйте 32-байтовый секрет в base64url без padding (43 символа) для
каждой учётной записи:

```bash
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n'; echo
```

Добавьте поле `owf_secret` в существующие записи `[[users]]`, **полностью
сохранив действующие `vless_id` и `password`**, чтобы параллельно продолжали
работать `VLESS` и `SS`:

```toml
[[users]]
id = "alice"
password = "<existing-ss-password>"
vless_id = "<existing-vless-uuid>"
owf_secret = "<43-char-base64url-secret>"
```

- В кластере (`[cluster]`) поле `id` пользователя должно совпадать на всех
  узлах (по нему `mesh_relay` ключует парковки). Секрет `owf_secret` может быть
  как единым на весь кластер, так и индивидуальным для каждого узла.

### 2.2. Добавление `[[endpoint]] kind = "owf"` рядом с XHTTP-эндпоинтами

Добавьте эндпоинт `OWF` рядом с настроенными XHTTP-эндпоинтами:

```toml
[[endpoint]]
path = "/api/v1/sync"
kind = "owf"
cookie_name = "sid"   # опционально; по умолчанию "sid"
```

- **Не указывайте `padded = false`** для `kind = "owf"` — TLV-паддинг
  `0..=256` Б и `EarlyShaper` включены всегда, а явный `padded = false`
  отвергается валидатором конфига при старте сервера.
- `cookie_name` должен быть корректным токеном RFC 6265 и не совпадать
  с зарезервированным именем куки root-авторизации.

### 2.3. Обновление `/opt/outline/access-keys/` и генерация подписок

Обновите скрипты в `/opt/outline/access-keys/`, сначала выполните пробный
прогон, затем боевую генерацию:

```bash
sudo python3 -B /opt/outline/access-keys/generate_keys.py --dry-run
sudo python3 -B /opt/outline/access-keys/generate_keys.py --prune
```

Убедитесь в корректности результата (не выводите файлы целиком через `cat`,
чтобы не засветить секреты):

- `<user>.json` содержит `VLESS` поверх `XHTTP` (`xhttp-h3`, `xhttp-h2` в
  `stream-one` и `xhttp-h1` в `packet-up`) для сторонних клиентов `Happ` / `Xray`.
- `<user>.toml` ставит `owf://` первым носителем в цепочке каждого аплинка
  с `shuffle_wires = false`, чтобы `OWF` оставался закреплённым основным
  носителем, а в резерве (`[[outline.uplinks.fallbacks]]`) оставляет только
  XHTTP (`vless-xhttp` и `ss-xhttp`)
  (переключатель `[padding] enabled` определяется только не-OWF носителями;
  OWF со встроенным паддингом остаётся в цепочке всегда).
- `<user>.txt` получает ссылку `owf://` рядом с share-ссылками `ss://` и
  `vless://` для XHTTP.

### 2.4. Проверка каждого обновлённого сервера до перехода к следующему

Перезапустите `outline-server` на текущем узле и проведите три проверки перед
тем, как переходить к следующему узлу:

1. **Состояние сервиса:**
   ```bash
   systemctl is-active outline-server
   ```
2. **Проверка маскировки (неавторизованный запрос без куки):**
   ```bash
   curl -isk https://relay-a.fleet.example/api/v1/sync
   ```
   Убедитесь, что:
   - код и тело ответа побайтово совпадают с `[http_fallback]` /
     `unmatched_route_response`;
   - в заголовках нет `x-padding` и прокси-кодов `409`, `410`, `503`, `505`.
3. **Соседние узлы:** проверьте логи и метрики смежных узлов — не должно быть
   просадок и лишних переключений.

---

## 3. Этап 2 — Поузловое переключение клиентов парка (`outline-client`)

К Этапу 2 переходите **только после готовности всех серверов**. Переключайте
**строго по одному клиентскому узлу за раз**.

### 3.1. Резервная копия рабочего конфига

Перед правкой сохраните копию рабочего `config.toml`:

```bash
cp -a /etc/outline-client/config.toml /etc/outline-client/config.toml.pre-owf
```

### 3.2. Перевод аплинков на `owf://`

Переведите аплинки на каноническую ссылку `owf://`. На период наблюдения
Фазы 4 допускается оставить `vless://` в `[[outline.uplinks.fallbacks]]`:

```toml
[[outline.uplinks]]
name = "relay-a"
group = "main"
weight = 1.0
link = "owf://<secret>@relay-a.fleet.example:443/api/v1/sync?sni=relay-a.fleet.example#relay-a"

  # Опционально на период наблюдения Фазы 4:
  [[outline.uplinks.fallbacks]]
  link = "vless://<uuid>@relay-a.fleet.example:443?type=xhttp&security=tls&alpn=h3&mode=stream-one&path=%2Flegacy%2Fxhttp"
```

- Параметр `?cookie=<name>` добавляйте только тогда, когда на серверном
  эндпоинте задано имя куки, отличное от `"sid"`.
- Параметры `?pad=` и `?padding=` в `owf://` запрещены и отклоняются на старте.

### 3.3. Горячее применение и чеклист телеметрии

Примените конфиг через control API (`POST /control/apply` горячо перезагружает
`[[outline.uplinks]]`, `[[uplink_group]]` и `[[route]]`; если менялись параметры
сокетов, TUN или глобальная секция `[padding]`, перезапустите сервис):

```bash
curl -fsS -X POST http://127.0.0.1:9191/control/apply \
  -H "Authorization: Bearer <control-token>"
```

Перед переходом к следующему клиенту проверьте телеметрию:

1. **Топология (`GET /control/topology`):**
   - `transport: "owf"`, `tcp_mode_effective: "xhttp_h3"` (или `"xhttp_h2"`,
     если на канале режется UDP 443).
2. **Память (`GET /control/alloc`):**
   - убедитесь в отсутствии роста RSS `jemalloc` на рабочем трафике.
3. **Логи и Prometheus-метрики:**
   - нет `WARN` о рассинхроне часов, неверном `owf_secret` или отклонении
     `accept_tag`;
   - стабильное значение потерь носителя
     (`outline_ws_uplink_carrier_loss_ratio` / `tcp_carrier_loss_ratio` в
     `/control/topology`);
   - серверный счётчик вытеснения запаркованного UDP
     (`outline_ss_orphan_udp_dropped_total`) на нуле или в пределах штатных
     единичных всплесков при миграции.

---

## 4. Этап 3 — Обновление `outline-ui` в k3s и клиентских приложений (`Android`, `macOS`, `Windows`)

### 4.1. Сборка и развёртывание `outline-ui`

1. Соберите фронтенд (Svelte 5):
   ```bash
   pnpm -C bins/outline-ui/frontend build
   ```
2. Кросс-скомпилируйте бинарь `aarch64-unknown-linux-musl` со встроенными
   ассетами (`cargo ui-release-musl-aarch64` **не** передаёт
   `--features embed-assets`; при сборке на macOS укажите
   `AR="zig ar" RANLIB="zig ranlib"`):
   ```bash
   cargo zigbuild --release -p outline-ui --features embed-assets \
     --target aarch64-unknown-linux-musl
   ```
3. Соберите одноархитектурный образ `linux/arm64` по `bins/outline-ui/Dockerfile`
   **строго с `--provenance=false --sbom=false`** (иначе OCI-image-index сносит
   еженедельный `registry-gc --delete-untagged`):
   ```bash
   docker build --provenance=false --sbom=false --platform linux/arm64 \
     -f bins/outline-ui/Dockerfile \
     -t <registry>/outline-ui:<tag> .
   docker push <registry>/outline-ui:<tag>
   ```
4. Обновите деплой в k3s и проверьте на `/ss` управление `owf_secret`,
   эндпоинтами `kind = "owf"` (`cookie_name`), ссылками и QR-кодами `owf://`
   в диалоге **Access links & subscriptions**, а на `/ws` — бейджи `owf/h3` в
   `WireChain` и редактирование `owf://`-аплинков.

### 4.2. Обновление приложений (`Android`, `macOS`, `Windows`)

1. Обновите клиентские приложения `Android`, `macOS` и `Windows` до сборки
   Фазы 4.
2. Обновите подписки `.toml` / `.txt` на устройствах или импортируйте ссылки
   `owf://` напрямую из буфера обмена / QR-кода.
3. В сетях с блокировкой UDP 443 убедитесь, что переключатель **Только TCP**
   переписывает `owf_mode = "xhttp_h3"` → `"xhttp_h2"` (в том числе
   в структурных таблицах OWF, где `owf_mode` был опущен) и подставляет
   `alpn=h2` в ссылки `owf://`, сохраняя встроенный фреймовый паддинг OWF.

### 4.3. Учёт устройств (`device_id`, флаг `0x20`)

1. **Порядок выкатки:** сначала обновите `outline-server` на всех узлах парка
   по одному за раз (старые серверы отклоняют неизвестный флаг `0x20` в `OPEN`),
   и только после этого выпускайте обновления клиентов (`outline-client`,
   `Android`, `macOS`, `Windows`).
2. **Wire-формат и конфиг клиента:** при наличии `device_id` (16 hex-символов,
   верхний уровень TOML или `[outline].device_id`) клиент ставит флаг
   `HAS_DEVICE_ID` (`0x20`) в зашифрованном фрейме `OPEN` (`Fresh` и `Resume`)
   и дописывает 8 байт `OwfDeviceId` в конец тела кадра. Фоновые пробы
   (`DialSource::Probe`) передают `device_id: None`. Клиентские приложения
   вычисляют ID детерминированно как
   `hex_lower(SHA-256("outline-owf-device-id-v1:" || raw_host_id)[0..8])`
   (`ANDROID_ID`, `IOPlatformUUID`, `MachineGuid`) с локальным random-fallback.
3. **Метрики и Control API:** сервер ведёт bounded LRU-трекер (`MAX_DEVICES_PER_USER = 16`,
   окно активности `300 с`), отдаёт вручную отрендеренные метрики
   `outline_ss_device_payload_bytes_total{user,device,direction}` (`counter`) и
   `outline_ss_user_active_devices{user}` (`gauge`), а также JSON-снимок на
   `GET /control/devices`. Строки `GET /control/topology` и таблица сессий
   `/ss/topology` в `outline-ui` дополнительно показывают `device_id` OWF-сессии
   отдельным столбцом.

### 4.4. Диагностика DPI и телеметрия OWF

На аплинках с основным OWF переход на резерв запускает отдельную случайную выдержку от 180 до 300 секунд для этого аплинка и отдельно для TCP и UDP. Новые потоки могут переходить между резервами во время выдержки и проверок восстановления основного носителя. При таких переходах сохраняются срок выдержки и число успешных проверок основного носителя. Основной OWF возвращается в порядок подключения после выдержки и двух последовательных успешных проверок OWF на том же транспорте. Неудачная проверка сбрасывает серию. Открытые потоки сохраняют свои носители. Выдержка действует отдельно от таймера понижения H3/H2/H1.

В журнале `split_health` значение `dns_failed` появляется, когда DNS-проверка отправила запрос и не получила корректный ответ. При таймауте ожидания разрешения на подключение или открытия носителя результат DNS-проверки остаётся неизвестным.

Перед выпуском клиента с CancelResume обновите оба узла mesh. На старых узлах паркинг завершится по обычному TTL. Подробнее в [описании возобновления сессий](../bins/outline-server/docs/SESSION-RESUMPTION.ru.md#cancelresume-для-owf-tcp).

На доставку диагностического батча отводится 32 секунды. Клиент перебирает основной и резервные носители в порядке настройки и делит остаток времени между носителями, которые ещё предстоит проверить. Для попытки через OWF действует предел 12 секунд, через Shadowsocks или VLESS — восемь секунд.

**Совместимость флагов OWF `OPEN` `0x40` и `0x80`.** Оба флага передаются в зашифрованном кадре `OPEN` при `OWF_VERSION = 0x01` без изменения версии; старый peer отвергает зарезервированные биты и закрывает этот поток. Поэтому порядок раскатки — **сначала серверы (все узлы mesh), затем клиенты**:

- `0x40` (`CancelResume`): если клиент отправляет его старому серверу, поток отмены закрывается; паркинг не отменяется сразу и живёт до обычного истечения orphan TTL, а пользовательская сессия клиента не страдает.
- `0x80` (`Diagnostics`): при отправке старому серверу диагностический носитель завершается ошибкой; батч остаётся в очереди и повторяется после восстановления связи, пользовательский трафик не затрагивается. Ошибка только диагностики не должна вызывать carrier descent или массовый сброс.

При откате серверов при уже обновлённых клиентах ожидайте задержанные отмены и повторы диагностики, а не видимый пользователю обрыв туннеля.

При закрытии сессии OWF с `protocol_error` сервер пишет предупреждение с носителем, меткой учётки, этапом `stage` и причиной `reason`. При ошибке отправки VLESS UDP предупреждение содержит транспорт, цепочку ошибок и числовой `errno`, если его вернула ОС. Эти предупреждения не содержат адресов, путей запросов и содержимого кадров.

Для анализа DPI-блокировок, активного зондирования и тюнинга маскировки OWF
экспортирует low-cardinality метрики на обеих сторонах:

- **Клиент (`outline-client`):**
  - `outline_ws_owf_dial_total{carrier,fp,stage,uplink,source}` — исход дозвона по носителю
    (`h3`/`h2`/`h1`), профилю отпечатка (`chrome`/`firefox`/`safari`/`default`),
    фазе отказа (`ok`, `l4`, `tls`, `http_status`, `accept_tag`, `open_ok`,
    `h1_cap`, `timeout`, `other`), аплинку-владельцу (`<name>` или `unknown`) и
    источнику дозвона (`traffic` или `probe`).
  - `outline_ws_owf_fallback_total{from,to,reason,uplink,source}` — переходы по лестнице
    носителей (`h3→h2`, `h2→h1`) с причиной (`timeout`, `l4`, `tls`, `goaway`,
    `accept_tag`, `other`), аплинком-владельцем и источником дозвона.
  - `outline_ws_owf_config_rejected_total{carrier,reason,status_class,uplink,source}` —
    разделение отказов `http_status` (с классом кода `2xx`/`3xx`/`4xx`/`5xx`) и
    `accept_tag_mismatch`/`accept_tag_eof`/`config` по аплинку и источнику дозвона; в
    `outline_ws_uplink_runtime_failure_signatures_total` им соответствуют
    отдельные сигнатуры `owf_http_rejected`, `owf_accept_tag_mismatch`,
    `owf_accept_tag_eof` и `owf_config_rejected`.
  - `outline_ws_owf_stream_close_total{carrier,cause,transport,uplink}`
    (transport — `tcp` или `udp`, uplink — имя аплинка-владельца или
    `unknown`), `outline_ws_owf_broken_stream_bytes{carrier,direction,uplink}` и
    `outline_ws_owf_broken_stream_duration_seconds{carrier,uplink}` — причины закрытия
    потоков и распределение объёма/времени жизни до аварийного обрыва
    (`carrier_broken`/`protocol_reset`) для выявления пороговых сбросов DPI.
  - `outline_ws_owf_h2_pool_carriers{state}`,
    `outline_ws_owf_h2_carriers_dialed_total{result}`,
    `outline_ws_owf_h2_redials_total{reason,uplink,source}` — состояние пула `owf_h2`.
  - `outline_ws_owf_h1_flow_cap_rejected_total{uplink,source}`,
    `outline_ws_owf_h1_flow_wait_seconds` и
    `outline_ws_owf_h1_post_errors_total{reason,uplink,source}` — диагностика `owf_h1`
    (`packet-up`).
  - `outline_ws_h3_pool_carriers{kind,state}`,
    `outline_ws_h3_carriers_dialed_total{kind}`,
    `outline_ws_h3_carriers_reaped_total{kind}`,
    `outline_ws_h3_pool_active_streams{kind}` и
    `outline_ws_h3_carrier_streams{kind,stat}` (`stat="opened"` — сколько всего
    потоков обслужил carrier за жизнь, `stat="peak"` — пик одновременных) —
    оборот и fan-out носителей пула HTTP/3 для `owf_h3` и `xhttp_h3`.
  - Дозвоны-пробы (`source="probe"`) отделены от пользовательского трафика во
    всех метриках dial/fallback/config/redial/H1; DPI-правила Guardian и vmalert
    фильтруют `source="traffic"`. OWF UDP DNS-пробы дозваниваются внутри
    `dial_in_uplink_scope`, поэтому их метрики несут имя аплинка, а при
    таймауте/ошибке поток отменяется через `Reset(Abort)` (`client_cancel` /
    серверный `client_reset`), а не дропается reader. Тот же cancellation-safe
    teardown применяется к OWF `tls`/`http`/`tcp`-пробам и тёплым probe-слотам
    при таймауте или очистке; carrier-only OWF проба шлёт `Reset(Abort)` до
    `OPEN`, не создавая серверный `silent_eof`.
  - `outline_ws_owf_frame_bytes_total{carrier,direction,kind}` и
    `outline_ws_owf_record_size_bytes{carrier,direction}` — соотношение байт
    `payload`/`pad`/`cover` (включая `EarlyShaper` и UDP-фреймы) и распределение
    размеров wire-записей для тюнинга маскировки.
- **Сервер (`outline-server`):**
  - `outline_ss_active_websocket_sessions{transport,protocol,app_protocol="owf"}`
    (вместе с `outline_ss_websocket_upgrades_total`,
    `outline_ss_websocket_disconnects_total{reason}` и
    `outline_ss_websocket_session_duration_seconds`) — живые OWF TCP- и
    UDP-сессии по носителю (`xhttp_h3`, `xhttp_h2`, `xhttp_h1`), на основе
    которых строятся график **Cluster load → Active sessions** в `outline-ui` и
    панели Grafana.
  - `outline_ss_owf_auth_reject_total{carrier,reason}` — отброшенные до старта
    сессии запросы (`method`, `version`, `authority`, `cookie`, `stream_id`,
    `capacity`, `h1_session`), ушедшие в HTTP-fallback (сигнал активного
    зондирования или порчи заголовков).
  - `outline_ss_owf_session_close_total{carrier,cause,transport}` (transport —
    `tcp` или `udp`), `outline_ss_owf_broken_session_bytes{carrier,direction,transport}`
    и `outline_ss_owf_broken_session_duration_seconds{carrier,transport}` —
    причины и характеристики аварийного завершения сессий (`silent_eof`,
    `protocol_error`, `carrier_broken` и др.).
  - `outline_ss_owf_user_session_close_total{carrier,cause,user,transport}`
    учитывает `silent_eof`, `protocol_error` и `carrier_broken` для
    аутентифицированных сессий с разбивкой по учёткам и транспорту.
  - `outline_ss_owf_frame_bytes_total{carrier,direction,kind}` и
    `outline_ss_owf_record_size_bytes{carrier,direction}` — учёт байт
    `payload`, `pad` (включая `accept_marker` и UDP) и `cover`, а также
    распределение размеров wire-записей. Для TCP cover используйте метку
    `kind="cover"`. В счётчик входят записи перед `OPEN_OK` и через mesh relay.

---

## 5. Процедура мгновенного отката на `VLESS` (< 30 секунд)

Поскольку серверы на протяжении всей Фазы 4 продолжают обслуживать `VLESS`
и `SS` параллельно с `OWF`, откат любого проблемного клиентского узла **не
требует касаться серверов**:

### Откат узла `outline-client`

```bash
cp -a /etc/outline-client/config.toml.pre-owf /etc/outline-client/config.toml
curl -fsS -X POST http://127.0.0.1:9191/control/apply \
  -H "Authorization: Bearer <control-token>"
# Обязательно, если одновременно менялись глобальный [padding], сокеты или TUN:
systemctl restart outline-client
```

Убедитесь через `GET /control/topology`, что прежние аплинки `vless` / `ss`
поднялись и здоровы.

### Мобильные и десктопные клиенты (`Android`, `macOS`, `Windows`)

- Переключите активный профиль обратно на `vless://`-ссылку или прежний
  профиль без изменений на стороне серверов.

---

## 6. Гейт перехода к Фазе 5

Переход к Фазе 5 (удаление устаревших протоколов `SS2022`, `VLESS`,
`ORSM`/`ORDR` и `x-outline-*` из клиентского кода) разрешён **только при
выполнении всех условий**:

- **100 % серверов и клиентов парка** стабильно проработали на `OWF` не менее
  **2–4 недель**.
- Нет регрессий по потерям пакетов (`outline_ws_uplink_carrier_loss_ratio`),
  переключениям (`outline_ss_orphan_udp_dropped_total`), нагрузке CPU и RSS
  `jemalloc`.
- Процедура отката конфига на `VLESS` за `< 30 с` проверена на живом узле.


## Обрывы носителя после установления

Ошибка оборванного потока OWF содержит фактический HTTP-носитель.
Менеджер аплинков использует его при выборе следующего режима.
Поздний обрыв H3 не переводит уже выбранный H2 на H1. Обрыв H2 позволяет
перейти на H1. Штатный FIN, сброс целевого соединения и отказ конфигурации
не создают этот сигнал. Ограничение действует на новые подключения в пределах
настроенного окна перехода и правил восстановления.
