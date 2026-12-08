# Единый HTTP-нативный фрейминг под маскировку (`OWF` — Outline Web Framing) — дизайн

**Дата:** 2026-12-08. **Статус:** согласован с владельцем, ждёт ревью спеки перед планом реализации.

## 1. Цель и мотивация

Спроектировать собственный единый протокол фрейминга и HTTP-носителя **`owf` (Outline Web Framing)** для пары `outline-client` ↔ `outline-server` (включая роутеры, VPS, Android, macOS и Windows) на замену четырёхслойной связке `(ss | ss2022 | vless) × (ws | xhttp)`.

Текущая многослойная схема (`HTTP/WS → Padding/EarlyShape → Resume ORSM/ORDR → SS2022/VLESS`) накопила структурные трения с маскировкой под штатный веб-сервер Caddy (Go 1.26):

1. **`ws_h2` расходится со штатным Caddy.** В `golang.org/x/net/http2` параметр `SETTINGS_ENABLE_CONNECT_PROTOCOL` (RFC 8441) по умолчанию выключен (`disableExtendedConnectProtocol = true`), поэтому сама поддержка Extended CONNECT на HTTP/2 выделяет сервер относительно стандартной инсталляции Caddy. На HTTP/1.1 переход `101 Switching Protocols` переводит соединение в отдельный легко профилируемый класс долгоживущих сокетов.
2. **Кастомные HTTP-заголовки и URL-шаблоны.** Заголовки `x-outline-resume*`, `x-outline-session`, `x-outline-home-affinity`, `x-outline-udp-records`, `x-outline-udp-datagram`, `x-xhttp-seq`, `x-padding` и пути `/<base>/<id>/<seq>` раздувают сжатые блоки HPACK/QPACK HEADERS и полностью открыты любому L7 reverse-proxy перед сервером.
3. **Побочные записи `xhttp packet-up`.** Лавина uplink-запросов `POST` порождает ответные `200 OK` с заголовками на каждый сегмент — снаружи это даёт паразитные записи `s→c` (`760–2400 Б`) за ~1 RTT до реального ответа цели и требует сложного окна переупорядочивания.
4. **Избыточность `SS2022` и `VLESS`.** `SS2022` выполняет второй AEAD поверх уже зашифрованного внешнего TLS 1.3 / QUIC (`+34 Б` на каждый чанк и лишняя нагрузка на CPU роутеров и телефонов; в UDP поверх H3 DATAGRAM оверхед ~62 Б съедает запас PMTU 1476). `VLESS` избегает двойного шифрования, но несёт открытый заголовок, отдельный ответ `[VER, 0]` и чужеродный `vless_mux`.

Цель `owf` — объединить аутентификацию, адресацию, встроенный паддинг, нарезку начала сессии (`EarlyShaper`), миграцию потоков (`resume` + кластерный `home_affinity`), UDP-датаграммы и фолбэк на HTTP/1.1 в **один плоский замаскированный слой внутри тела обычных HTTP-запросов**.

Старые протоколы (`ss`/`vless` поверх `ws`/`xhttp`) сохраняются на сервере как параллельные типы `[[endpoint]]` там, где нужна совместимость со сторонними клиентами (Happ / Xray), а также для плавной поузловой миграции парка.

---

## 2. Отличие от существующих и ранее отклонённых носителей

| Критерий | Существующие `ws_*` + `ss/vless` | Существующие `xhttp_*` + `ss/vless` | Отклонённые `ss/quic`, `vless/quic` (`3313c142`) | Новый `owf` (`owf_h3`, `owf_h2`, `owf_h1`) |
|---|---|---|---|---|
| **ALPN и рукопожатие** | Стандартные `h3`, `h2`, `http/1.1` | Стандартные `h3`, `h2`, `http/1.1` | Свой ALPN, сырой QUIC **без HTTP/3** (причина удаления) | Строго стандартные `h3`, `h2`, `http/1.1`; клиентские профили браузеров и серверный профиль Caddy сохраняются без изменений |
| **HTTP-слой на проводе** | `Upgrade: websocket` (h1) или `CONNECT :protocol=websocket` (h2/h3) + `x-outline-*` | Серия `POST /<path>/<id>/<seq>` + `GET`, заголовки `x-xhttp-*`, `x-padding`, `x-outline-*` | Отсутствует (нет H3 SETTINGS и control-стримов) | Обычные браузерные `fetch`-запросы (`POST` на `h2`/`h3`; пара `POST` + `GET` с `Cookie` на `h1`) на рядовые URI без единого `x-*` заголовка |
| **Маскировка под штатный Caddy** | На `h2` нарушает профиль (требует RFC 8441) | Совместим с Caddy, но заметен ритмом `POST → 200 OK` в `packet-up` | Несовместим с веб-сервером | 100 % совместим со штатным Caddy на `h3`, `h2` и `h1` и проходит через стримящие reverse-proxy (Caddy/Nginx без буферизации тела) |
| **Внутренний фрейминг и оверхед** | 4 слоя: WS → Padding (4 Б) → ORSM/ORDR → SS2022 (+34 Б) / VLESS | 3–4 слоя: HTTP body → Padding (4 Б) → ORSM/ORDR → SS2022 / VLESS / `udp_records` | QUIC stream → SS2022 / VLESS | **1 слой**: AEAD-пролог сессии, далее кадры с 3-байтовым (5 Б с паддингом) заголовком под `BLAKE3 XOF` (`0 Б` MAC на bulk-данных по умолчанию, опциональный `E2E_AEAD`) |
| **H3 DATAGRAM (UDP 1250 Б)** | ~1312 Б на проводе (впритык к лимиту отправки 1322 Б) | ~1312 Б на проводе | Голая QUIC-датаграмма без H3 | **~1258 Б** на проводе (экономия ~54 Б на каждом пакете — свободный запас под PMTU 1476 и паддинг датаграмм) |

---

## 3. HTTP-конверт, режимы транспорта и защита от зондирования

### 3.1. Режим `owf_h3` и `owf_h2` (`single-flow`)

На мультиплексированных транспортах `owf` не строит собственный мультиплексор поверх потоков QUIC и HTTP/2, чтобы исключить межпотоковую блокировку очереди (Head-of-Line blocking) и не дублировать буферы управления потоком:

* **Один прокси-флоу (TCP или UDP) = один полнодуплексный `POST <path>`** внутри общего тёплого пула H3/H2-соединений (с сохранением текущих капов потоков на носитель и реапера пула).
* **URI:** `[[endpoint]]` задаёт список или префикс обычных путей сайта (например, `/api/v1/sync`, `/data/events`). Клиент выбирает путь из списка эндпоинта.
* **Заголовки запроса:** формируются строго по активному браузерному профилю клиента (`Chrome` / `Firefox` / `Safari` из `fingerprint_profile`): `:method: POST`, `:scheme: https`, `:authority`, `:path`, `user-agent`, `accept: */*`, `accept-encoding`, `accept-language`, `content-type: application/octet-stream`, `cache-control: no-cache`, `sec-fetch-dest: empty`, `sec-fetch-mode: cors`, `sec-fetch-site: same-origin`, `origin`, `priority: u=1, i`. Поле `content-length` не ставится (потоковое тело из `DATA`-фреймов). Кастомные заголовки `x-*` запрещены.
* **Ответ сервера:** `200 OK`, `server: Caddy` (плюс `alt-svc` согласно настройкам узла), `content-type: application/octet-stream`, `cache-control: no-store`.
  * На **свежем TCP-флоу** отправка `200 OK` и `ServerPrologue` удерживается до прихода первого чанка от цели либо до истечения `SERVER_FIRST_HOLD = 50 мс` (для протоколов, где первым говорит целевой сервер, таких как SSH/SMTP). За счёт этого `ServerPrologue` и первые данные цели уходят одним склеенным ответом без отдельной мелкой записи.
  * На **UDP-сессии** и при **попадании в `resume`** (`RESUME_HIT`) ответ `200 OK` с `ServerPrologue` (и случайным `init_pad` внутри пролога до браузерного размера `80–320 Б`, если нет готовых данных цели) отправляется сразу, чтобы клиент немедленно узнал `up_acked` или разрешение `UDP_H3_DGRAM_OK`.

### 3.2. Режим `owf_h1` (`mux` split-stream fallback)

Поскольку HTTP/1.1 и промежуточные reverse-proxy не гарантируют полнодуплексный стриминг одного `POST`, на H1 поднимается **один мультиплексированный канал** из пары обычных HTTP/1.1-соединений (порядок и регистр заголовков пишутся через `HeaderCaseMap` под браузерный профиль):

1. **Uplink (`POST <path>`, `Transfer-Encoding: chunked`):** начинается со стандартного `ClientPrologue` с режимом `MUX_INIT` и случайным `channel_id: [u8; 16]`, после чего несёт мультиплексированные кадры всех активных флоу клиента.
   * **Бесшовная ротация `POST`:** если промежуточный прокси ограничивает длительность или объём одного HTTP/1.1-запроса (либо соединение закрывается по EOF), клиент открывает следующий chunked-`POST` с прологом режима `MUX_CONT`, передавая тот же `channel_id` и монотонный `post_generation: u32`. Ключевой поток `k_mask_c2s` нового `POST` выводится от свежего `client_nonce` этого запроса, поэтому обрыв предыдущего `POST` не вызывает рассинхронизации `BLAKE3 XOF`.
2. **Downlink (`GET <path>`):** несёт стандартную сессионную куку `Cookie: __Host-sid=<base64url_no_pad(BindToken)>` и получает `200 OK` (`Transfer-Encoding: chunked`) с `ServerPrologue` и потоком кадров `s→c`.

### 3.3. Защита от активного зондирования (Active Probing)

Сервер никогда не возвращает прокси-специфичных HTTP-кодов (`400`, `401`, `403`, `409`, `503`) при ошибках аутентификации или парсинга пролога:

* При поступлении запроса на путь `owf`-эндпоинта сервер читает префикс тела (для `POST`) или куку `__Host-sid` (для `GET`) с таймаутом чтения `PROLOGUE_READ_TIMEOUT = 10 с`.
* Если метод не `POST`/`GET`, тело короче минимального пролога (`66 Б`), не совпал ни один `user_tag`, `masked_body_len` вышел за пределы `24..=1024`, не сошёлся AEAD-тег, `timestamp_sec` вышел за окно `±90 с` или сработал `ReplayFilter`:
  * уже прочитанные байты тела оборачиваются в `PrefixedBody` (цепочка `once(prefix) + rest_stream`);
  * запрос целиком передаётся в настроенный `[http_fallback]` (реальный бэкенд сайта), а если `[http_fallback]` не задан — завершается штатным пустым ответом Caddy (`200 OK`, `Content-Length: 0`).
* Снаружи прокси-URI не отличается от любого соседнего пути на этом сервере ни кодом ответа, ни заголовками, ни поведением при повторе перехваченного пакета.

---

## 4. Криптография пролога, ключи и защита от повторов

Используются только уже присутствующие в workspace криптопримитивы: **`blake3`** (KDF, быстрый поиск пользователя, потоковая маскировка `XOF` и stateless-маска датаграмм) и **`ChaCha20-Poly1305`** из **`aws-lc-rs`** (AEAD прологов и опционального режима `E2E_AEAD`).

### 4.1. Ключевая иерархия

У каждого пользователя один 32-байтовый мастер-ключ `user_master_key: [u8; 32]` (для существующих пользователей `outline-server` он может детерминированно выводиться через `BLAKE3::derive_key("owf v1 master from user secret", raw_secret)`, сохраняя единую базу пользователей и `POST /control/users`).

Предвычисляемые ключи пользователя (хранятся в памяти при загрузке конфига):
* `user_lookup_key = BLAKE3::derive_key("owf v1 user lookup", &user_master_key)` — для тега идентификации `POST`-пролога;
* `user_cookie_key = BLAKE3::derive_key("owf v1 h1 cookie", &user_master_key)` — для `BindToken` в `GET`-куке на H1.

На каждый `POST` клиент генерирует `client_nonce: [u8; 16]` (CSPRNG) и выводит `session_seed = BLAKE3::keyed_hash(&user_master_key, &client_nonce)`. Из `session_seed` одним XOF-чтением `BLAKE3::derive_key("owf v1 session keys", session_seed.as_bytes())` нарезаются независимые 32-байтовые ключи сессии:

| Смещение в XOF | Ключ | Назначение |
|---|---|---|
| `0..32` | `k_prologue_c2s` | Ключ `ChaCha20-Poly1305` для `ClientPrologue` (`nonce = [0u8; 12]`) |
| `32..64` | `k_prologue_s2c` | Ключ `ChaCha20-Poly1305` для `ServerPrologue` (`nonce = [0u8; 12]`) |
| `64..96` | `k_mask_c2s` | Ключ потокового `BLAKE3 XOF` для маскировки заголовков кадров `c→s` |
| `96..128` | `k_mask_s2c` | Ключ потокового `BLAKE3 XOF` для маскировки заголовков кадров `s→c` |
| `128..160` | `k_dgram_c2s` | Ключ маскировки (или `E2E_AEAD`) H3-датаграмм `c→s` |
| `160..192` | `k_dgram_s2c` | Ключ маскировки (или `E2E_AEAD`) H3-датаграмм `s→c` |
| `192..224` | `k_e2e_c2s` | Ключ `ChaCha20-Poly1305` для кадров `c→s` при флаге `E2E_AEAD` |
| `224..256` | `k_e2e_s2c` | Ключ `ChaCha20-Poly1305` для кадров `s→c` при флаге `E2E_AEAD` |

Первые 2 байта `BLAKE3 XOF(k_mask_c2s)` маскируют длину `ClientPrologue`, следующие байты того же XOF маскируют заголовки кадров `c→s` по порядку. Аналогично `BLAKE3 XOF(k_mask_s2c)` маскирует сначала 2 байта длины `ServerPrologue`, затем заголовки кадров `s→c`.

### 4.2. Поиск пользователя и `ReplayFilter`

* `user_tag = BLAKE3::keyed_hash(&user_lookup_key, &client_nonce)[0..8]`.
* Сервер хранит компактный срез `Arc<[( [u8; 32], UserId )]>` в непрерывной памяти (для 100 пользователей — `3,6 КиБ`, целиком в L1-кэше; скан занимает ~4,5 мкс на ARM64 Cortex-A55). На проводе нет ни статического, ни минутного идентификатора пользователя; `ChaCha20-Poly1305` вызывается ровно **один раз** для найденного пользователя.
* **`ReplayFilter` (bounded resource):** защищает окно `±90 с` от повторной отправки перехваченного `ClientPrologue` или H1 `BindToken`. Реализован как два сменяемых каждые 90 секунд хэш-множества `([u8; 16])` (текущий и предыдущий интервалы) с жёстким потолком `MAX_NONCES_PER_BUCKET = 65_536` (~2 МиБ RAM на весь процесс). При достижении лимита старейший интервал ротируется досрочно; нонс записывается в фильтр **только после** успешной проверки AEAD-тега и `timestamp_sec`, поэтому мусорный трафик сканеров фильтр не заполняет.

### 4.3. Раскладка `ClientPrologue` (`POST`)

Внешний конверт на проводе (`26 + N + 16` байт, минимум `66 Б`):

```text
+0     client_nonce       16 B   CSPRNG
+16    user_tag            8 B   BLAKE3_keyed(user_lookup_key, client_nonce)[0..8]
+24    masked_body_len     2 B   (N as u16 BE) ^ xof_c2s.read_2()   [допустимо 24..=1024]
+26    encrypted_body      N B   ChaCha20-Poly1305.encrypt(k_prologue_c2s, nonce=0, aad=bytes[0..26])
+26+N  aead_tag           16 B   Poly1305 tag
```

Раскладка `plaintext` внутри `encrypted_body` (`N` байт):

```text
+0     version             1 B   0x01
+1     flags               1 B   биты:
                                   bits 0..=1 (mode):
                                     0b00 = TCP_FLOW
                                     0b01 = UDP_FLOW
                                     0b10 = MUX_INIT (H1 uplink старт)
                                     0b11 = MUX_CONT (H1 uplink ротация POST)
                                   bit 2 (0x04) = E2E_AEAD
                                   bit 3 (0x08) = RESUME_CAPABLE
                                   bit 4 (0x10) = HAS_RESUME
                                   bit 5 (0x20) = HAS_HOME_AFFINITY
                                   bit 6 (0x40) = PADDING_ENABLED
                                   bit 7 (0x80) = зарезервирован (должен быть 0)
+2     timestamp_sec       6 B   u48 BE, Unix-время в секундах (проверка |now - ts| <= 90)
+8     mode_fields       var B   зависят от mode и флагов:
         - TCP_FLOW / UDP_FLOW без HAS_RESUME:
             target: TargetAddr (формат outline_wire::TargetAddr: 0x01 IPv4 / 0x03 Domain / 0x04 IPv6 + u16 port)
             [если HAS_HOME_AFFINITY]: affinity_id: [u8; 16]
         - TCP_FLOW / UDP_FLOW с HAS_RESUME (несовместим с HAS_HOME_AFFINITY):
             session_id: [u8; 16]
             down_acked: quic_varint (u64, для UDP_FLOW всегда 0)
         - MUX_INIT:
             channel_id: [u8; 16]
         - MUX_CONT:
             channel_id: [u8; 16]
             post_generation: u32 BE (строго возрастает: 1, 2, …)
+...   init_pad_len        1 B   L (0..=128)
+...   init_pad            L B   случайные байты (добивают минимальный размер body до >= 24 Б и размывают длину)
```

### 4.4. Токен привязки `BindToken` для H1 `GET`-половины

Значение куки `__Host-sid` — `base64url_no_pad` от **64 байт**:

```text
+0   cookie_nonce      16 B   CSPRNG
+16  user_cookie_tag    8 B   BLAKE3_keyed(user_cookie_key, cookie_nonce)[0..8]
+24  encrypted_bind    24 B   ChaCha20-Poly1305.encrypt(k_cookie_aead, nonce=0, aad=bytes[0..24],
                                plaintext = version(1 B) || timestamp_sec(6 B) || channel_id(16 B) || flags(1 B))
+48  aead_tag          16 B   Poly1305 tag
```

Ключи `GET`-половины выводятся независимо от поискового `user_cookie_key`: `cookie_seed = BLAKE3::keyed_hash(&user_master_key, &cookie_nonce)`, из которого `BLAKE3::derive_key("owf v1 h1 get keys", cookie_seed.as_bytes())` выдаёт `k_cookie_aead (0..32)`, `k_mask_s2c (32..64)` и `k_e2e_s2c (64..96)`. Это позволяет серверу найти пользователя без утечки ключевого материала в тег, проверить `ReplayFilter` и привязать `GET`-ответ к `MUX`-каналу `channel_id`.

### 4.5. Раскладка `ServerPrologue` (начало тела `200 OK`)

Внешний конверт (`2 + M + 16` байт):
```text
+0     masked_body_len     2 B   (M as u16 BE) ^ xof_s2c.read_2()   [допустимо 4..=512]
+2     encrypted_body      M B   ChaCha20-Poly1305.encrypt(k_prologue_s2c, nonce=0, aad=bytes[0..2])
+2+M   aead_tag           16 B   Poly1305 tag
```

Внутри `encrypted_body`:
```text
+0     version             1 B   0x01
+1     status_flags        1 B   биты:
                                   bit 0 (0x01) = SESSION_ISSUED   (далее идёт session_id: [u8; 16])
                                   bit 1 (0x02) = RESUME_HIT       (далее идут up_acked: quic_varint, replay_len: quic_varint)
                                   bit 2 (0x04) = REPLAY_TRUNCATED (валиден только вместе с RESUME_HIT)
                                   bit 3 (0x08) = UDP_H3_DGRAM_OK  (сервер готов принимать RFC 9297 H3 DATAGRAM)
                                   bits 4..=7   = 0
+2     optional_fields   var B   поля согласно status_flags (в порядке битов 0 → 1)
+...   init_pad_len        1 B   L (0..=255)
+...   init_pad            L B   случайные байты
```
При `RESUME_HIT` с `replay_len > 0` первые `replay_len` байт последующих кадров `DATA` содержат недостающий суффикс из серверного `ReplayRing`, после чего без швов продолжается живой поток от цели. Отдельные кадры `"ORSM"` и `"ORDR"` не используются.

---

## 5. Бинарный формат кадров, паддинг, `EarlyShaper` и H1 Micro-Mux

### 5.1. Заголовок кадра в потоке

Все байты заголовка кадра XOR-ятся с потоком `xof_c2s` / `xof_s2c`. Старший бит первого байта `0x80` (`HAS_PAD`) задаёт наличие встроенного хвоста паддинга в этом же кадре:

```text
Режим single-flow (h3 / h2):
  HAS_PAD = 0 (3 Б):  [type: 7b | 0][payload_len: u16 BE]
  HAS_PAD = 1 (5 Б):  [type: 7b | 1][payload_len: u16 BE][pad_len: u16 BE]

Режим MUX (h1 fallback) — для всех типов кадров, кроме PAD (0x02):
  сразу после поля payload_len (или после pad_len при HAS_PAD = 1) добавляется
  замаскированный тем же XOF [substream_id: u16 BE] (+2 Б: итого 5 Б без паддинга, 7 Б с паддингом).
```

За заголовком на проводе следуют:
* при `E2E_AEAD = 0` (по умолчанию): `payload (payload_len Б) || random_pad (pad_len Б)` — без копирования в промежуточный шифрбуфер и без 16-байтового тега;
* при `E2E_AEAD = 1`: `ChaCha20-Poly1305.encrypt(k_e2e, nonce = frame_seq_u64_be, aad = raw_masked_header, plaintext = payload || random_pad)` + `16 Б tag` (счётчик `frame_seq` стартует с `0` для первого кадра после пролога и увеличивается на `1` на каждый кадр данного HTTP-стрима).

### 5.2. Каталог типов кадров (`type = first_byte & 0x7F`)

| Код | Имя | Допустимый режим | Полезная нагрузка (`payload`) |
|---|---|---|---|
| `0x01` | `DATA` | `single-flow`, `MUX` | Байты TCP-потока (`0..=65535`). Пустой `DATA` без `HAS_PAD` запрещён (используется `PAD`). |
| `0x02` | `PAD` | `single-flow`, `MUX` | Чистый cover / keepalive шум. Всегда кодируется с `HAS_PAD = 0` и без `substream_id`: все `payload_len` байт — случайный шум, который получатель отбрасывает. |
| `0x03` | `DGRAM` | `single-flow`, `MUX` | UDP-пакет в потоке: `[0x00] || pkt` (адрес совпадает с `target` пролога/субпотока) либо `[0x01] || TargetAddr || pkt`. |
| `0x04` | `FIN` | `single-flow`, `MUX` | Штатное завершение потока к цели: `reason: u8` (`0x00 = EOF`, `0x01 = ConnectReset / TargetClosed`). Отличает нормальное закрытие сокета от обрыва HTTP-носителя. |
| `0x10` | `MUX_OPEN` | только `MUX` (`c→s`) | `sub_flags: u8` (`bit 0 = UDP`, `bit 1 = RESUME_CAPABLE`, `bit 2 = HAS_RESUME`, `bit 3 = HAS_HOME_AFFINITY`), далее `TargetAddr` (+ опц. `affinity_id`) либо `session_id (16 B) + down_acked (quic_varint)`, а остаток `payload` — **первые байты начального `DATA`-чанка** (`0-RTT` открытие субпотока). |
| `0x11` | `MUX_OPEN_ACK` | только `MUX` (`s→c`) | `status_flags: u8` (`SESSION_ISSUED`, `RESUME_HIT`, `REPLAY_TRUNCATED` + соответствующие поля, идентично `ServerPrologue`). |
| `0x12` | `MUX_CREDIT` | только `MUX` (`c↔s`) | `delta_bytes: u32 BE` — пополнение окна приёма субпотока. Начальное окно каждого субпотока `256 КиБ`, отправка `MUX_CREDIT` при освобождении `>= 128 КиБ`. |

### 5.3. Нарезка начала сессии (`EarlyShaper`) и потолок HTTP/2

* **`EarlyShaper`** (`outline_wire::early_shape`) применяется ко всем TCP-сессиям `owf` на `h2` и `h1` при `PADDING_ENABLED = 1`:
  * в окне первых `6–10` сообщений / `16–24 КиБ` клиентские записи крупнее `900 Б` (вложенный TLS `ClientHello`) режутся на части `300–850 Б` с `HAS_PAD = 1`, а первый кусок склеивается в один `Bytes` с `ClientPrologue`;
  * серверные записи крупнее `1500 Б` (сертификатный flight цели) режутся на части `600–2800 Б` с `HAS_PAD = 1`, а первый кусок склеивается с `ServerPrologue`.
* **Точный потолок `H2_DATA_PAYLOAD_MAX` (`16384 - 9 = 16375 Б`):** на `owf_h2` максимальный размер `payload` одного кадра ограничивается `16375 - frame_header_len - pad_len - e2e_tag_len`, а крупные буферы делятся функцией `even_piece_lens`. Каждый HTTP/2 `DATA`-фрейм вместе со своим 9-байтовым заголовком уходит ровно в одну 16-КиБ TLS-запись без хвостовых пар `16401 + 26`.
* **Keepalive на `h3`:** в соответствии с протокольным guardrail `H3-keepalive` сервер никогда не шлёт пингов и не рвёт H3-носитель по прикладному pong-дедлайну; живость QUIC-соединения поддерживает штатный QUIC keep-alive клиента, а `PAD`-кадры используются только для cover-jitter и H1/H2 idle-трафика.

---

## 6. UDP поверх H3 DATAGRAM и миграция сессий (`Resume` + Cluster Mesh)

### 6.1. Формат H3 DATAGRAM в `owf`

Используется RFC 9297 (`varint(quarter_stream_id) || owf_dgram`) поверх общего `outline_wire::h3_datagram::DatagramDemux` (лимиты `1 МиБ` на регистрацию, `4 МиБ` на соединение, `TOMBSTONE_TTL = 10 с`).

Поскольку датаграммы могут теряться и приходить не по порядку, их заголовок маскируется **stateless-маской** от 32-битного номера пакета `dgram_seq: u32 BE`:

```text
+0     dgram_seq           4 B   монотонный счётчик отправителя (0, 1, 2, …)
+4     masked_hdr        2..25 B XOR с первыми байтами BLAKE3::keyed_hash(k_dgram, dgram_seq):
         flags: 1 B (bit 0 = HAS_ADDR, bit 7 = HAS_PAD)
         [если HAS_PAD]: pad_len: 1 B (0..=255)
         [если HAS_ADDR = 0]: адрес цели = target из пролога (0 дополнительных байт)
         [если HAS_ADDR = 1]: TargetAddr
+...   udp_payload         P B   полезная нагрузка UDP
+...   random_pad       0..255 B случайный хвост (в пределах datagram_pad_budget до PMTU)
[+16]  aead_tag         0 / 16 B только при E2E_AEAD = 1: ChaCha20-Poly1305 над (udp_payload || random_pad)
                                 с nonce = [0u8; 8] || dgram_seq и aad = bytes[0..4 + masked_hdr_len]
```

Для типичного QUIC-пакета браузера (`1250 Б`) с адресом из пролога и `quarter_stream_id < 64` суммарный размер QUIC DATAGRAM payload составляет `1 + 4 + 1 + 1250 = 1256 Б` (или `1257–1258 Б` с `HAS_PAD` / 2-байтовым `quarter_stream_id`), что на **~54 байта компактнее** нынешнего `SS2022-UDP` и свободно проходит в узкие пути с PMTU 1476.

**Правило выбора канала на каждый пакет:**
* пока клиент ещё не получил `ServerPrologue` с битом `UDP_H3_DGRAM_OK` (`0-RTT` старт), либо если `datagram_bytes > quic_conn.max_datagram_size()`, либо на `owf_h2` / `owf_h1` — пакет немедленно уходит потоковым кадром `0x03 DGRAM`;
* как только `UDP_H3_DGRAM_OK` получен и размер укладывается в текущий `max_datagram_size()`, пакеты отправляются через `send_datagram`. Приёмник читает оба канала параллельно.

### 6.2. Cross-Transport Resume и кластерный `mesh_relay`

* Идентификатор `SessionId` (128 бит со встроенным `ShardId`, обфусцированным `ObfuscationKey`) полностью разделяется с существующими `outline_wire::cluster` и `OrphanTable`.
* Клиент ведёт счётчики отправленных (`up_sent`) и полученных (`down_acked`) байт полезного потока `DATA`. При обрыве носителя (без полученного кадра `FIN`) клиент открывает новый запрос на любом доступном носителе лестницы `owf_h3 ↔ owf_h2 ↔ owf_h1` с флагом `HAS_RESUME`, `session_id` и `down_acked`:
  * сервер находит живой слот в локальной `OrphanTable` (или переносит/проксирует поток к home-узлу кластера через существующий `mesh_relay` `9443/udp` по `ShardId`), возвращает в `ServerPrologue` (или `MUX_OPEN_ACK` на H1) `RESUME_HIT` с `up_acked` и `replay_len`, досылает `replay_len` байт из `ReplayRing` кадрами `DATA`, а клиент досылает хвост своего буфера отправки начиная с `up_acked`;
  * если `SessionId` на сервере уже вытеснен, запрос не может быть продолжен с середины TCP-потока: сервер закрывает поток кадром `FIN(ConnectReset)` (не выдавая HTTP-ошибку наружу), а клиент обрабатывает это штатной политикой `mid_session_retry`.
* При создании **новых** потоков после автоматического переключения аплинка (`SwitchIntent::Failover`) клиент передаёт последний известный `SessionId` в поле `affinity_id` (`HAS_HOME_AFFINITY`), сохраняя выходной IP через `mesh_relay` кластера без HTTP-заголовка `x-outline-home-affinity`.

---

## 7. Архитектура модулей, конфигурация и этапы реализации

### 7.1. Декомпозиция по этапам (Scope)

Чтобы первый план реализации оставался компактным и независимо проверяемым на стенде, работа делится на две фазы:

* **Фаза 1 (предмет первого плана реализации):**
  1. **`crates/outline-wire/src/owf/`** — чистый синхронный кодек без `tokio` и без прямой зависимости от `aws-lc-sys`: деривация ключей `BLAKE3`, поиск `user_tag`, bounded `ReplayFilter`, кодирование/декодирование `ClientPrologue`, `BindToken`, `ServerPrologue`, потоковых кадров (`DATA`, `PAD`, `DGRAM`, `FIN`, `MUX_*`), stateless-кодек H3-датаграмм и интеграция с `EarlyShaper` / `H2_DATA_PAYLOAD_MAX`. AEAD абстрагирован узким трейтом `OwfAead` (`seal_in_place` / `open_in_place`), его реализация на `aws-lc-rs` (`ChaCha20-Poly1305`) размещается в `crates/shadowsocks-crypto`.
  2. **`crates/outline-transport/src/owf/`** — клиентский транспорт с лестницей `owf_h3 → owf_h2 → owf_h1`, общим пулом H3/H2-носителей, `DatagramDemux`, H1 `MUX`-клиентом с ротацией `POST` (`MUX_CONT`) и поддержкой share-link `owf://` + TOML-конфига аплинка.
  3. **`bins/outline-server/src/server/transport/owf/`** — серверный `[[endpoint]]` (`protocol = "owf"`, `paths = [...]`), `PrefixedBody`-передача невалидных запросов в `[http_fallback]` / пустой Caddy `200 OK`, подключение к `OrphanTable`, `ReplayRing`, `mesh_relay` и метрикам с низкой кардинальностью.
  4. **Полный набор unit/`proptest` и `e2e_*` тестов** (см. § 8).
* **Фаза 2 (отдельный последующий план после стендового замера Фазы 1):**
  * поддержка `owf://` в генераторе ключей (`access-keys`), отображение в `outline-ui`, проброс в оболочки `Android`, `macOS` и `Windows`, двуязычная пользовательская документация (`*.md` / `*.ru.md`) и поузловая раскатка на парк.

### 7.2. Формат конфигурации и share-link (Фаза 1)

На сервере (`outline-server`):
```toml
[[endpoint]]
protocol = "owf"
paths = ["/api/v1/sync", "/api/v1/events"]
padding = { min = 0, max = 256 } # включает PADDING_ENABLED и EarlyShaper на h2/h1
```
Пользователи берутся из существующего списка `[[users]]` (мастер-ключ `owf` выводится из секрета пользователя либо задаётся полем `secret`).

На клиенте (`outline-client`):
* Share-link: `owf://<base64url(user_secret)>@example.com:443/api/v1/sync?sni=example.com&fp=chrome&pad=1` (параметр `e2e=1` включает `E2E_AEAD`).

---

## 8. Верификация и критерии приёмки

1. **Unit и `proptest` (`crates/outline-wire/src/owf/tests/`):**
   * round-trip всех комбинаций флагов `ClientPrologue`, `BindToken`, `ServerPrologue`, потоковых кадров (`single-flow` и `MUX`) и H3-датаграмм (в обоих режимах: `E2E_AEAD = 0` и `E2E_AEAD = 1`);
   * мутационный тест пролога: переворот любого бита в первых `26 + N + 16` байтах, выход `timestamp_sec` за `±90 с` или повторная подача того же `client_nonce` в `ReplayFilter` всегда возвращают `PrologueOutcome::Fallback`, а не ошибку соединения;
   * проверка отсутствия переполнения и утечек в `ReplayFilter` при подаче `> 2 * MAX_NONCES_PER_BUCKET` записей;
   * проверка инварианта `H2_DATA_PAYLOAD_MAX`: ни один сформированный `owf`-кадр на H2 не превышает `16375 Б`.
2. **Интеграционные и `e2e_*` тесты (`RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test 'e2e_*'`):**
   * прохождение TCP и UDP трафика через `owf_h3`, `owf_h2` и `owf_h1` (включая параллельные субпотоки и ротацию `MUX_CONT` на H1);
   * автоматический фолбэк `owf_h3 → owf_h2 → owf_h1` при блокировке UDP / H2;
   * cross-transport `resume` живого TCP-потока (`owf_h3 → owf_h2 → owf_h1`) с проверкой побайтовой целостности данных в обе стороны;
   * UDP поверх H3 DATAGRAM с автоматическим уходом крупных пакетов (`> PMTU`) в потоковые кадры `DGRAM`;
   * тесты активного зондирования: произвольные `GET`/`POST`, пустые/оборванные тела и replay валидного `ClientPrologue` отдают ответ `[http_fallback]` / `200 OK` (`server: Caddy`, `Content-Length: 0`) без единого `4xx`/`5xx` от прокси-слоя.
3. **CI-гейт монорепо:** `cargo fmt --check`, `cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings`, `cargo test`, `android/rust` check и проверка Linux-специфики в Docker.
