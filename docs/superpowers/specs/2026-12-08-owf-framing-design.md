# Однослойный HTTP-нативный фрейминг `OWF` (Outline Web Framing) — дизайн

**Дата:** 2026-12-09. **Статус:** ревизия v2.1 (учтены замечания повторного ревью Н1–Н8), готов к плану реализации.

## 1. Исходная мысль и мотивация

`outline-server` сам терминирует внешний TLS 1.3 и QUIC (с клиентскими отпечатками браузеров `Chrome` / `Firefox` / `Safari` и серверной эмуляцией штатного Caddy / Go 1.26), поэтому **конфиденциальность, целостность и защита от повторов на канале уже обеспечены внешним TLS/QUIC**.

Сейчас внутри этого уже зашифрованного канала живёт четырёхслойная «матрёшка» (`WS или xhttp + x-outline-* → Padding (4 Б) → Resume ORSM/ORDR → SS2022 AEAD (+34 Б) / VLESS`), а при анализе текущего кода выявились конкретные точки трения с маскировкой и производительностью:

1. **`ws_h2` расходится со штатным Caddy.** В [axum.rs](file:///Users/mvmalykh/IdeaProjects/outline-proxy/bins/outline-server/src/server/bootstrap/axum.rs#L1053) безусловно включён `.enable_connect_protocol()` (`SETTINGS_ENABLE_CONNECT_PROTOCOL`, RFC 8441), тогда как штатный Caddy на базе Go `x/net/http2` его по умолчанию не анонсирует — это видит любой активный зонд при чтении HTTP/2 `SETTINGS`.
2. **Побочные записи `xhttp packet-up` и утечки при зондировании известного пути.** В режиме `packet-up` ответы `200 OK` на каждый uplink-`POST` создают паразитные записи `s→c` за ~1 RTT до ответа цели. А в текущем `xhttp_stream_one` ([handlers.rs](file:///Users/mvmalykh/IdeaProjects/outline-proxy/bins/outline-server/src/server/transport/xhttp/handlers.rs#L605-L695)) защита от активного зонда держится только на секретности пути: при обращении к известному `base_path` без ключа пользователя сервер отдаёт `505` (с `x-padding`) на HTTP/1.1 и сразу отвечает `200 OK` с `content-type: text/event-stream` и заголовком `x-padding` на H2/H3 до проверки VLESS/SS2022.
3. **Лишние слои и оверхед на клиентах.** `SS2022` крутит второй AEAD поверх TLS/QUIC (`+34 Б` AEAD + `4 Б` `padding_frames` = `+38 Б` на чанк и лишняя нагрузка на CPU роутеров и смартфонов), метаданные `resume` и кластера размазаны между кастомными HTTP-заголовками `x-outline-*` и магическими внутрипотоковыми кадрами `"ORSM"` / `"ORDR"`, а ошибки подключения к цели неотличимы от обрыва носителя.

Внутренний протокол должен решать **только четыре задачи, которые внешний TLS не решает**, не изобретая второй криптографии внутри тела (которая невидима пассивному ТСПУ, но порождает криптоошибки с нонсами, масками и replay-фильтрами):

1. **Кто** — аутентификация клиента по HTTP-заголовкам и мгновенный (0 мс) уход чужих запросов в `[http_fallback]`.
2. **Куда** — адрес цели и тип потока (`TCP` / `UDP`).
3. **Границы и сигналы** — встроенный паддинг, UDP-пакеты, half-close (`FIN`), аварийный сброс (`RESET`) и явный статус подключения к цели (`OPEN_OK`).
4. **Живучесть** — миграция TCP- и UDP-потоков (`resume`) и кластерная привязка (`home_affinity`).

```mermaid
flowchart LR
    subgraph now["Сейчас"]
        A1["TLS 1.3 / QUIC"] --> A2["WS или xhttp + x-outline-* + x-padding"] --> A3["Padding (4 Б)"] --> A4["ORSM / ORDR"] --> A5["SS2022 AEAD / VLESS"] --> A6["данные"]
    end
    subgraph owf["Предлагается (OWF v2)"]
        B1["TLS 1.3 / QUIC (без изменений)"] --> B2["fetch: stream-one (H2/H3) или packet-up (H1) + Cookie"] --> B3["Плоский TLV: OPEN / DATA / PAD / FIN / RESET / UDP"] --> B4["данные"]
    end
```

Старые протоколы (`VLESS` / `SS2022` поверх `ws` / `xhttp`) остаются только на сервере параллельными `[[endpoint]]` там, где нужна совместимость со сторонними клиентами (Happ / Xray). Все наши клиенты работают на единой лестнице `owf_h3 → owf_h2 → owf_h1` с одним секретом и сквозным `resume`.

---

## 2. Сравнение с существующими, отклонёнными и черновиком `OWF v1`

| Критерий | Существующие `ws_*` / `xhttp_*` + `ss/vless` | Отклонённые `ss/quic`, `vless/quic` (`3313c142`) | Черновик `OWF v1` (отвергнут на ревью) | Итоговый `OWF v2` (`owf_h3`, `owf_h2`, `owf_h1`) |
|---|---|---|---|---|
| **ALPN и рукопожатие** | Стандартные `h3`, `h2`, `http/1.1` | Кастомный ALPN, сырой QUIC без HTTP/3 | Стандартные `h3`, `h2`, `http/1.1` | Строго стандартные `h3`, `h2`, `http/1.1` (клиент — браузерные профили, сервер — Caddy) |
| **HTTP-носитель** | WS CONNECT/Upgrade или `xhttp` (`packet-up` / `stream-one`) + `x-outline-*`, `x-padding` | Нет HTTP-слоя | Новый транспорт + самодельный `H1 chunked-MUX` (небраузерный на H1, теряет данные при ротации) | Переиспользует **`stream-one`** на H2/H3 и готовый браузерный **`packet-up`** (`GET` + `POST` с `Content-Length`) на H1 — без `x-*` и без `x-padding` |
| **Отсев активного зонда** | На известном пути `xhttp` выдаёт `505` (H1) или `200 OK` + `x-padding` до проверки ключа | Выдаёт себя на первом пакете QUIC | Чтение префикса тела (`PrefixedBody` + тайм-аут 10 с создавал временной различитель) | Проверка `Cookie` **по заголовкам до чтения тела**: чужой запрос за `0 мс` уходит в `[http_fallback]` на всех трёх ступенях |
| **Фрейминг внутри тела** | 3–4 слоя (`Padding` + `ORSM/ORDR` + `SS2022`/`VLESS`) | QUIC stream + `SS2022`/`VLESS` | AEAD-пролог + `BLAKE3 XOF`-маски + `ReplayFilter` (лишний CPU и дефекты К3–К5 внутри TLS) | **Чистый TLV** (`type: u8 ‖ len: varint ‖ body`), всегда **2–3 Б** на чанк (`MAX_FRAME_LEN = 16_383`), 0 проходов внутреннего шифрования |
| **H3 DATAGRAM (пакет 1250 Б)** | `SS2022`: ~1312 Б; `VLESS`: 1253–1254 Б (только 1 target на сессию) | Голая QUIC-датаграмма | 1256–1260 Б + лишний счётчик и маска | **1252–1253 Б** (при 1–2 Б `quarter_stream_id`), без счётчиков, с поддержкой multi-target NAT |

---

## 3. Конструкция протокола

### 3.1. Носитель: `stream-one` на H2/H3 и `packet-up` на H1

`owf` не изобретает новый HTTP-транспорт и не строит собственный мультиплексор: он работает как единый селектор полезной нагрузки тела (`ss | vless | owf`) поверх двух уже отлаженных в монорепо режимов доставки байтового потока:

* **На `h3` и `h2` (`owf_h3`, `owf_h2` — `stream-one`):** один прокси-флоу (TCP или UDP) — один полнодуплексный запрос `POST <base_path>` на общем тёплом пуле соединений (`xhttp_h3` pool + H2 pool) с существующими капами потоков, реапером `REAP_KEEP_WARM`, `CarrierLossProbe` и `DatagramDemux`.
* **На `http/1.1` (`owf_h1` — `packet-up` fallback):** когда и H3, и H2 заблокированы, переиспользуется готовый двухсокетный H1-драйвер из [h1.rs](file:///Users/mvmalykh/IdeaProjects/outline-proxy/crates/outline-transport/src/xhttp/h1.rs) и серверный `XhttpSession`:
  * **Downlink:** долгоживущий `GET <base_path>/<stream_id>` (`Transfer-Encoding: chunked`);
  * **Uplink:** строго сериализованные конечные `POST <base_path>/<stream_id>/<seq>` (`seq = 0, 1, …`) с известным `Content-Length` (соответствует реальному браузерному `fetch()` по HTTP/1.1, который никогда не шлёт потоковый `chunked`-upload).
  * Поскольку `SessionId`, `resume` и кластерная маршрутизация живут внутри TLV-кадров `OPEN`/`OPEN_OK`, HTTP-слой `XhttpSession` на `owf_h1` не занимается разбором `x-outline-*` и `xhttp_edge`, а просто склеивает `GET` и `POST /<seq>` в двунаправленный байтовый поток для `owf`-обработчика. Завершение потока передаётся TLV-кадрами `FIN`/`RESET` (заголовок `x-xhttp-fin` не используется).
* **Заголовки запросов клиента:** строятся через таблицы [request_headers.rs](file:///Users/mvmalykh/IdeaProjects/outline-proxy/crates/outline-transport/src/request_headers.rs) (`FetchPost` на H2/H3; `FetchGet` + `FetchPost` с `HeaderCaseMap` на H1):
  * бинарный `fetch()` `POST` **не отправляет** `Content-Type`; на `stream-one` нет `Content-Length`, на H1 `packet-up` `Content-Length` стоит в браузерном слоте `CarrierSlots::content_length`;
  * во все `FETCH`-таблицы (`H1`, `H2`, `H3` для Chromium, Firefox и Safari) добавляется слот `Field::Cookie` на измеренной позиции браузера (в стенде `browsers:local` дополнительно проверяется, дробит ли браузер куки на crumbs на H2/H3; при `cookie: None` для старых носителей поле пропускается);
  * ни один кастомный заголовок (`x-outline-*`, `x-xhttp-*`, `x-padding`) на `owf` не отправляется.
* **Заголовки ответов сервера (`200 OK`):** повторяют набор штатного Caddy `reverse_proxy` (`server: Caddy`, `date`, `alt-svc` на TCP по настройке узла, `content-type: application/octet-stream` на потоке ответа; на H1 `POST /<seq>` — пустой ответ с `Content-Length: 0`), **без** `x-padding`, **без** `text/event-stream` и **без** `x-outline-*`.

### 3.2. Аутентификация в `Cookie` до чтения тела

Решение «свой клиент / посторонний запрос» принимается по заголовкам до чтения тела и до выделения слота в `XhttpSessionRegistry`:

```text
Cookie: <cookie_name>=<base64url_no_pad(nonce: 8 B ‖ ts_sec: u32 BE ‖ mac: 16 B)>
mac = BLAKE3::keyed_hash(
    user_auth_key,
    "owf-cookie-v1"
        ‖ nonce
        ‖ ts_sec
        ‖ (authority.len() as u16 BE) ‖ authority.as_bytes()
        ‖ (base_path.len() as u16 BE) ‖ base_path.as_bytes()
)[0..16]
```

* **Доменная и путевая привязка (`authority` + `base_path`):** `authority` нормализуется в нижний регистр из `:authority` (H2/H3) или `Host` (H1), `base_path` — канонический путь эндпоинта без суффикса `/<stream_id>/<seq>`. Узлы одного кластера с общей базой пользователей не принимают токены друг друга, а внутри одного узла один и тот же токен подходит и к `POST <base_path>` (`owf_h3` / `owf_h2`), и к `GET <base_path>/<stream_id>` + `POST <base_path>/<stream_id>/<seq>` (`owf_h1`).
* **Ключ пользователя:** у каждого пользователя задаётся отдельный 32-байтовый случайный секрет `owf_secret` (не выводится из `VLESS UUID`, который открыто лежит в Happ/Xray-подписках, и не делит материал с паролем `SS`). При старте вычисляется `user_auth_key = BLAKE3::derive_key("owf v1 user cookie key", &owf_secret)`.
* **Имя и разбор куки (RFC 9113 §8.2.3 / RFC 9114):**
  * имя задаётся в `[[endpoint]]` (`cookie_name`, по умолчанию `"sid"`); валидатор конфига запрещает совпадение с константой `ROOT_HTTP_AUTH_COOKIE_NAME` (`"auth_attempts"` из [auth.rs](file:///Users/mvmalykh/IdeaProjects/outline-proxy/bins/outline-server/src/server/auth.rs#L16)), чтобы исключить пересечение с `[http_root]`;
  * на H2 и H3 браузеры и прокси вправе передавать куки несколькими заголовками `cookie` (crumbs), поэтому сервер обязан обходить **все** значения `headers.get_all(header::COOKIE)`, разбирая каждое по `';'`, а не только `headers.get(header::COOKIE)`.
* **Жизненный цикл токена на тёплом пуле и HPACK/QPACK-сжатие:**
  * клиент вычисляет `ts_sec = ((unix_now / 120) * 120) as u32` и кэширует готовый `HeaderValue` куки на кортеж `(uplink, authority, base_path, ts_sec)`;
  * внутри каждого **2-минутного интервала** все запросы отправляют побайтово идентичный заголовок `Cookie`, поэтому на H2/H3 динамическая таблица HPACK/QPACK сжимает его в **1–2 байта**;
  * раз в 2 минуты токен мягко обновляется, благодаря чему долгоживущие носители пула (`REAP_KEEP_WARM = 6 мин` и многочасовые соединения) никогда не протухают;
  * сервер принимает `|server_unix_now - i64::from(ts_sec)| <= 300` (окно `±5 мин`) и ищет пользователя линейным сканом `BLAKE3::keyed_hash` по массиву активных пользователей с constant-time сравнением 16-байтового `mac`. На `owf_h1` владелец созданной `XhttpSession` фиксируется при первом запросе (`GET`), и последующие `POST /<seq>` к этому `<stream_id>` обязаны принадлежать тому же `user_id`;
  * для роутеров без аппаратных часов (RTC) клиент при необходимости может корректировать оценку времени по заголовку `Date` HTTP-ответов сервера.
* **Мгновенный fallback при зондировании:** если кука отсутствует, повреждена, просрочена или не подошла ни к одному пользователю, либо форма запроса не соответствует режиму HTTP-версии (например, `POST <base_path>` без `/<stream_id>/<seq>` по HTTP/1.1 или неизвестный метод) — нетронутый запрос **без чтения тела, без создания сессии в реестре, без вырезания заголовков и без задержки** передаётся напрямую в `[http_fallback]` (заголовок `Cookie` не модифицируется для полного совпадения с Caddy `reverse_proxy`; риск попадания невалидного токена в собственный локальный бэкенд статики принят), а при отсутствии `[http_fallback]` обрабатывается общим хелпером `unmatched_route_response` (как `unmatched_xhttp_response`). Неавторизованный зонд не может ни вызвать `503`/`409`/`505`, ни отличить `owf`-путь от неизвестного URI сервера.

### 3.3. Потоковый TLV-фрейминг внутри тела

Все кадры в обоих направлениях кодируются без масок и без внутреннего шифрования:

```text
frame = type: u8 ‖ len: quic_varint ‖ body[len]
```

где `quic_varint` — переменное целое по RFC 9000 §16 (1 Б для `0..=63`, 2 Б для `64..=16_383`). Максимально допустимый `len` одного кадра на **всех** носителях (`h3`, `h2`, `h1`) ограничен константой **`MAX_FRAME_LEN = 16_383`** (превышение → `RESET(PROTOCOL_ERROR)`). Благодаря этому поле `len` никогда не требует 4-байтового `varint`, а заголовок любого TLV-кадра гарантированно занимает **2 или 3 байта** на любом носителе. На `owf_h2` суммарный размер одного HTTP/2 `DATA`-кадра дополнительно ограничен `H2_DATA_PAYLOAD_MAX = 16_375 Б` (`len <= 16_372`).

**Охрана ресурсов до `OPEN`:** на аутентифицированном потоке до получения первого кадра `OPEN` разрешено не более `MAX_PRE_OPEN_PAD_BYTES = 16_384` суммарных байт кадров `PAD`, а время ожидания полного кадра `OPEN` ограничено `OPEN_READ_TIMEOUT = 10 с`. Превышение любого из двух порогов завершает поток отправкой `RESET(PROTOCOL_ERROR)` и закрытием стрима.

| Тип | Имя | Напр. | Формат `body` и правила |
|---|---|---|---|
| `0x00` | `DATA` | `↔` | Байты полезного TCP-потока (`1..=MAX_FRAME_LEN`). Пустой `DATA` (`len == 0`) запрещён; на UDP-потоке запрещён. |
| `0x01` | `PAD` | `↔` | `0..=MAX_FRAME_LEN` случайных байт, отбрасываются получателем. Разрешён в любой позиции потока (до `OPEN` — в пределах `MAX_PRE_OPEN_PAD_BYTES`, а также рядом и после `OPEN`/`OPEN_OK`/`DATA`/`UDP`/`FIN`). |
| `0x02` | `OPEN` | `c→s` | Первый не-`PAD` кадр запроса (повторный `OPEN` или `DATA`/`UDP` до `OPEN` → `RESET(PROTOCOL_ERROR)`). Раскладка ниже. |
| `0x03` | `OPEN_OK` | `s→c` | Первый не-`PAD` кадр ответа. Несёт явный `status` подключения к цели и поля `resume` / `dgram_ok`. Раскладка ниже. |
| `0x04` | `FIN` | `↔` | `len = 0` (2 Б на проводе: `[0x04, 0x00]`). Half-close своего направления (`shutdown(SHUT_WR)` на TCP; штатное закрытие сессии на UDP). После отправки `FIN` кадры `DATA`/`UDP` в этом направлении запрещены. |
| `0x05` | `RESET` | `↔` | `len = 1`, `code: u8` (`0x00 = ABORT`, `0x01 = PROTOCOL_ERROR`, `0x02 = UPSTREAM_RESET`, `0x03 = RESOURCE_LIMIT`). Немедленное аварийное закрытие флоу в обе стороны; удаляет сессию из `OrphanTable`. |
| `0x06` | `UDP` | `↔` | `addr_flag: u8` (`0x00` = адрес из `OPEN.target`; `0x01` = далее `TargetAddr`), затем байты одной UDP-датаграммы. Разрешён только при `OPEN.IS_UDP == 1`; усечённая длина → `RESET(PROTOCOL_ERROR)`. |

Неизвестный код `type` трактуется как нарушение протокола и завершает поток отправкой `RESET(PROTOCOL_ERROR)`.

#### Раскладка `OPEN` (`0x02`, `c→s`)

```text
+0   ver          1 B   0x01 (при неизвестной версии сервер отвечает OPEN_OK(UNSUPPORTED_VERSION) + END_STREAM)
+1   flags        1 B   биты:
                          bit 0 (0x01) = IS_UDP            (0 = TCP, 1 = UDP)
                          bit 1 (0x02) = RESUME_CAPABLE    (запрос SessionId для TCP или UDP)
                          bit 2 (0x04) = HAS_RESUME        (миграция TCP- или UDP-флоу; несовместим с HAS_HOME_AFFINITY)
                          bit 3 (0x08) = HAS_HOME_AFFINITY (привязка нового флоу к home-узлу кластера)
                          bit 4 (0x10) = DGRAM_CAPABLE     (готовность к H3 DATAGRAM; валиден только с IS_UDP на H3)
                          bits 5..=7   = 0 (ненулевые биты → RESET(PROTOCOL_ERROR))
+2   fields     var B:
       - если HAS_RESUME == 0:
           target: TargetAddr (outline_wire::TargetAddr: 0x01 IPv4 / 0x03 Domain / 0x04 IPv6 + u16 BE port)
           [если HAS_HOME_AFFINITY == 1]: affinity_id: [u8; 16]
       - если HAS_RESUME == 1 и IS_UDP == 0 (TCP-resume):
           session_id: [u8; 16]
           down_acked: quic_varint (u64)
       - если HAS_RESUME == 1 и IS_UDP == 1 (UDP-resume):
           session_id: [u8; 16]
```

Клиент формирует первый буфер отправки как `[PAD (cover, опц.)] + OPEN + [первый кусок DATA или UDP] + [PAD]` и передаёт его в тело `POST` одной записью (`0-RTT` старт).

#### Раскладка `OPEN_OK` (`0x03`, `s→c`)

```text
+0   status       1 B   0x00 = OK
                        0x01 = CONNECT_REFUSED
                        0x02 = CONNECT_TIMEOUT
                        0x03 = DNS_NXDOMAIN
                        0x04 = TARGET_DENIED_OR_UNREACHABLE
                        0x05 = RESUME_MISS
                        0x06 = UNSUPPORTED_VERSION
                        0x07 = RESUME_TRUNCATED (кольцо сервера ушло вперёд down_acked; апстрим закрыт)
+1   ok_flags     1 B   (при status != OK всегда 0x00):
                          bit 0 (0x01) = SESSION_ISSUED   (далее session_id: [u8; 16])
                          bit 1 (0x02) = RESUME_HIT       (для TCP далее up_acked: quic_varint, replay_len: quic_varint;
                                                           для UDP — 0 доп. байт, сокет/NAT перепривязан)
                          bit 2 (0x04) = DGRAM_OK         (сервер готов принимать H3 DATAGRAM на этом потоке)
                          bits 3..=7   = 0
+2   fields     var B   опциональные поля согласно ok_flags в порядке битов 0 → 1
```

* **Поведение клиента при `status != OK` (`0-RTT` и здоровье аплинка):**
  * сервер отправляет один буфер `OPEN_OK(status) + PAD(40..160 Б)` и сразу закрывает тело ответа (`END_STREAM`);
  * при `0-RTT` старте (когда TUN уже завершил локальное TCP-рукопожатие, а SOCKS5 оптимистично ответил `0x00 Succeeded`, чтобы получить первый пакет приложения до `OPEN_OK`) клиент закрывает локальный сокет / посылает TCP `RST`; точный код отказа SOCKS5 отдаётся только на потоках, где клиент ожидает `OPEN_OK` до подтверждения SOCKS5;
  * коды `CONNECT_REFUSED`, `DNS_NXDOMAIN` и `TARGET_DENIED_OR_UNREACHABLE` характеризуют конкретную цель и **не штрафуют здоровье аплинка** (не вызывают ложного каскада ретраев по лестнице носителей). Системная деградация внешнего канала exit-узла (массовые `CONNECT_TIMEOUT`) продолжает штатно обнаруживаться активными пробами `uplink-manager`.

#### Удержание первого ответа, `EarlyShaper` и `H2_DATA_PAYLOAD_MAX`

* **Умное удержание `OPEN_OK` (отсчёт строго после завершения `connect`):**
  1. На свежем TCP-флоу сервер сначала дожидается завершения `connect_tcp_target` в пределах штатного таймаута дозвона до цели. Если `connect` завершился ошибкой или таймаутом — немедленно уходит `OPEN_OK(status != OK) + PAD + END_STREAM` (`OPEN_OK(OK)` никогда не отправляется до завершения `connect`).
  2. **Если клиент прислал `OPEN` вместе с `DATA` (`client-first` TCP — TLS и основной трафик):** сразу после успешного `connect` сервер записывает принятый `DATA` в цель и запускает таймер `FIRST_RESPONSE_HOLD_WITH_DATA = 1500 мс` ожидания **первого байта ответа цели** (на `stream-one` H2/H3 удерживается отправка `200 OK` + `OPEN_OK`; на H1 `packet-up`, где `GET` открывается до `POST /0`, заголовки `200 OK` у `GET` отдаются сразу после проверки `Cookie`, чтобы не блокировать `open_h1_get`, а удерживается первый chunk тела `GET`). Когда цель отвечает, `OPEN_OK(OK)` склеивается с первым чанком `DATA` (`600–2800 Б` по `EarlyShaper`) и кадром `PAD` в одну запись. По истечении `1500 мс` молчания уже подключённой цели отправляется `OPEN_OK(OK) + PAD`.
  3. **Если клиент прислал `OPEN` без `DATA` на свежем TCP (`server-first`, например SSH):** после успешного `connect` ожидание первого байта от цели ограничено `SERVER_FIRST_HOLD = 50 мс`, после чего уходит `OPEN_OK(OK) + PAD`.
  4. **Режимы `IS_UDP` и `HAS_RESUME`:** удержание `0 мс` — `OPEN_OK + PAD` отправляется сразу после привязки UDP-сокета или проверки `OrphanTable`, чтобы немедленно открыть `DatagramGate` или передать результат `resume`.
* **Нарезка и бюджет HTTP/2:** существующие `EarlyShaper`, cover-таймеры и `H2_DATA_PAYLOAD_MAX = 16_375 Б` (`16384 - 9`) переиспользуются напрямую (`EarlyShaper` активен на `owf_h2` и `owf_h1`). На `owf_h2` каждый отправляемый HTTP/2 `DATA`-кадр собирается так, чтобы сумма заголовков TLV, `DATA` и `PAD` не превышала `16_375 Б` (`even_piece_lens` для крупных буферов), исключая хвостовые записи `16401 + 26`.
* **Guardrail `H3-keepalive` и `GOAWAY`:** на `owf_h3` сервер не использует прикладные ping-таймеры и pong-reaping (живость держит QUIC keep-alive). При `GOAWAY` / дренаже соединения живые TCP- и UDP-потоки с выданным `SessionId` закрываются на уровне транспорта **без** отправки `FIN`/`RESET`, чтобы клиент штатно перенёс их на новый носитель через `resume`.

---

## 4. UDP поверх H3 DATAGRAM

Переиспользуются существующие `outline_wire::h3_datagram::DatagramDemux` (с bounded-лимитами `1 МиБ` на поток, `4 МиБ` на соединение и `TOMBSTONE_TTL = 10 с`) и клиентский `DatagramGate`.

Формат полезной нагрузки QUIC DATAGRAM (RFC 9297):

```text
quarter_stream_id: quic_varint ‖ dgram_flags: u8 ‖ [pad_len: quic_varint] ‖ [TargetAddr] ‖ payload ‖ [pad]
```

* `dgram_flags`:
  * `bit 0 (0x01) = HAS_ADDR`: присутствует `TargetAddr` — **только `0x01 IPv4` (7 Б) или `0x04 IPv6` (19 Б)** (при необходимости отправить пакет на `Domain`, отличный от `OPEN.target`, пакет отправляется потоковым кадром `0x06 UDP`);
  * `bit 1 (0x02) = HAS_PAD`: присутствует `pad_len: quic_varint`, а последние `pad_len` байт датаграммы содержат случайный шум (в пределах `datagram_pad_budget` до текущего `max_datagram_size()`);
  * `bits 2..=7 = 0` (ненулевые биты или усечённая длина → датаграмма отбрасывается со счётчиком `Malformed`, соединение не рвётся).
* **Оверхед:** для стандартного пакета `1250 Б` на адрес из `OPEN` без паддинга датаграмма занимает **`1252–1253 Б`** (при 1–2 Б `quarter_stream_id`; `1255 Б` после 16 384 потоков на одном носителе). Никаких счётчиков и масок нет: порядок и потери остаются обычной семантикой UDP.
* **Маршрутизация пакетов:** до получения `OPEN_OK` с битом `DGRAM_OK`, на `owf_h2` и `owf_h1`, а также для любых пакетов, превышающих текущий `quic_conn.max_datagram_size()`, пакеты отправляются кадрами `0x06 UDP` внутри байтового потока. Приёмник на H3 читает очередь `DatagramDemux` и поток параллельно.

---

## 5. Встроенный `Resume` (TCP + UDP) и кластер (`shared_resume`, `mesh_relay`)

* **Никаких заголовков `x-outline-*` и кадров `ORSM`/`ORDR`:** все поля перенесены в `OPEN` и `OPEN_OK`. Миграция работает сквозным образом по всей единой лестнице **`owf_h3 ↔ owf_h2 ↔ owf_h1`** в любом направлении как для **TCP-потоков**, так и для **UDP-сессий** (перепривязка припаркованного UDP-сокета / набора `NatKey` в [parked.rs](file:///Users/mvmalykh/IdeaProjects/outline-proxy/bins/outline-server/src/server/resumption/parked.rs#L33-L40) сохраняет внешний UDP-порт на выходе для VoWiFi / IPsec NAT-T / звонков и игр).
* **Жёсткий инвариант владения сессией:** запись в `OrphanTable` хранит `(authed_user_id, WireFamily::Owf, FlowKind::{Tcp, Udp})`. Сервер подтверждает `RESUME_HIT` **только если** совпадают пользователь, `WireFamily::Owf` и тип потока (`IS_UDP`). При несовпадении, отсутствии слота или истечении TTL возвращается `OPEN_OK(RESUME_MISS)`.
* **Единый дискриминатор попадания без дырявых потоков:**
  * успешный `resume` имеет ровно один код: `OPEN_OK` со `status == OK` и поднятым битом `RESUME_HIT`. Для TCP сразу за `OPEN_OK` сервер отдаёт ровно `replay_len` байт из `ReplayRing` кадрами `DATA`, далее идёт живой поток от цели, а клиент досылает свой буфер начиная с `up_acked`;
  * если серверный `ReplayRing` уже ушёл вперёд `down_acked` клиента, продолжение потока с дырой запрещено: сервер закрывает припаркованный апстрим и возвращает `OPEN_OK(RESUME_TRUNCATED)` + `END_STREAM` (сохраняя отдельный диагностический счётчик `downlink_truncated` в метриках клиента и сервера).
* **По-направленное правило half-close и парковки:**
  * получение `END_STREAM` тела запроса (`c→s`) **после** принятого от клиента кадра `FIN` — штатный half-close направления `c→s` (сервер закрывает запись в апстрим `shutdown(SHUT_WR)` и продолжает передавать `s→c` до своего `FIN`, не паркуя сессию);
  * **обрывом носителя** (триггером парковки сессии с выданным `SessionId` в `OrphanTable`) считаются:
    1. `END_STREAM` от клиента **без** предшествующего кадра `FIN` (и без `RESET`);
    2. транспортный сброс или ошибка чтения/записи (`RST_STREAM`, H3 stream reset, разрыв TCP/QUIC-соединения, дренаж по `GOAWAY`) в любом направлении до того, как **оба** направления обменялись `FIN` (и не был получен/отправлен `RESET`).
  * после взаимного обмена `FIN` в обе стороны либо получения/отправки `RESET` сессия закрывается окончательно и в `OrphanTable` не паркуется.
* **Кластер (`mesh_relay` на `9443/udp`):** формат 128-битного `SessionId` со встроенным `ShardId` (`outline_wire::cluster`) сохраняется без изменений. При `HAS_RESUME` или `HAS_HOME_AFFINITY` с чужим `ShardId` edge-узел открывает или восстанавливает поток к home-узлу через существующий `MeshUpstream`.

---

## 6. Конфигурация и share-link

На сервере (`outline-server`):
```toml
[[users]]
id = "alice"
owf_secret = "<base64url-32-bytes>" # отдельный секрет, не пересекается с vless_uuid / ss secret

[[endpoint]]
protocol = "owf"
paths = ["/api/v1/sync", "/api/v1/events"]
cookie_name = "sid"                 # опционально, по умолчанию "sid" (!= ROOT_HTTP_AUTH_COOKIE_NAME)
padding = { min = 0, max = 256 }    # опционально: включает кадры PAD и EarlyShaper на h2/h1
```

На клиенте (`outline-client`, Фаза 4):
* Share-link (один ключ задаёт всю лестницу `owf_h3 → owf_h2 → owf_h1` без второго fallback-wire):
  `owf://<base64url(owf_secret)>@example.com:443/api/v1/sync?sni=example.com&cookie=sid&fp=chrome&pad=1`.

---

## 7. Поэтапный план внедрения и гейты перехода

Реализация разбита на шесть изолированных фаз. Каждая фаза имеет собственный план, коммиты и измеримый гейт перехода:

| Фаза | Объём работ | Гейт перехода к следующей фазе |
|---|---|---|
| **Фаза 0** | **Попутные улучшения маскировки текущих носителей:** сверка `SETTINGS_ENABLE_CONNECT_PROTOCOL` с живым Caddy (Go 1.26); отключение `.enable_connect_protocol()` на H2 в `axum.rs` и вывод `ws_h2` из дефолтной лестницы клиента; переключение `xhttp` на `stream-one` по умолчанию для H2/H3 (включая существующие `VLESS`-ключи); устранение утечки `505` + `x-padding` на H1 для унаследованного `xhttp_stream_one` (отдача `unmatched_xhttp_response` / fallback с безопасным переключением клиента на `packet-up`). | Зелёный CI-гейт + стенд `early-shape` без регрессий; проверка H2 `SETTINGS` и H1 fallback через `tshark`/зонд. |
| **Фаза 1** | **Ядро `OWF` (TCP по всей лестнице `owf_h3 → owf_h2 → owf_h1`):** чистый кодек `crates/outline-wire/src/owf/` (`Cookie`-токен с `authority + base_path`, `get_all(COOKIE)`, TLV-кадры с `MAX_FRAME_LEN = 16_383`, лимиты до `OPEN` и `H2_DATA_PAYLOAD_MAX`); слот `Field::Cookie` во всех `FETCH`-таблицах `request_headers.rs` (`H1`/`H2`/`H3`) со сверкой позиции в реальных браузерах; серверный `[[endpoint]] protocol = "owf"` (`stream-one` на H2/H3 + `packet-up` на H1, мгновенный fallback по `Cookie`, удержание `OPEN_OK` от завершения `connect`); клиентский `owf` TCP с фолбэком `h3 → h2 → h1`. | Стенд `early-shape`: форма начала сессии и отсутствие `16401 + 26` не хуже `stream-one + VLESS + padding`, минус отдельная мелкая запись ответа сервера; E2E фолбэк `h3 → h2 → h1`; тесты активного зондирования; замер CPU/RSS. |
| **Фаза 2** | **UDP в `OWF`:** кадры `0x06 UDP` в потоке (`h3`/`h2`/`h1`) + RFC 9297 H3 DATAGRAM через `DatagramGate` и `DatagramDemux` (включая multi-target `HAS_ADDR` и `HAS_PAD`). | E2E тесты UDP (H3 DATAGRAM + автоматический откат крупных пакетов `> max_datagram_size` в поток + UDP на `owf_h2` и `owf_h1`). |
| **Фаза 3** | **Живучесть (TCP + UDP) и кластер:** встроенный `Resume` (`OPEN` / `OPEN_OK`, `RESUME_TRUNCATED`, по-направленное правило парковки TCP и UDP в `OrphanTable` + `ReplayRing`, инвариант владения `user_id`) по всем ступеням `owf_h3 ↔ owf_h2 ↔ owf_h1` и `home_affinity` через кластерный `mesh_relay`. | E2E cross-transport `resume` (`h3 ↔ h2 ↔ h1`) для TCP (с побайтовой сверкой) и UDP (сохранение NAT-порта на выходе) + кластерные тесты `edge → home` и отказ чужому `user_id`. |
| **Фаза 4** | **Экосистема и раскатка:** парсер `owf://`, генератор ключей `access-keys`, поддержка в `outline-ui`, проброс в `Android` / `macOS` / `Windows`, двуязычная документация (`*.md` / `*.ru.md`); поузловая раскатка на парк (сначала серверы, затем клиенты, строго по одному узлу). | Неделя работы боевого парка по метрикам потерь, переключений, CPU и RSS без регрессий. |
| **Фаза 5** | **Полная очистка клиента:** удаление из клиентского кода всех устаревших протоколов дозвона (`SS2022`, `VLESS`, `ws_*`, `ORSM`/`ORDR`, `x-outline-*`), при сохранении серверных `VLESS`/`SS` эндпоинтов только для сторонних клиентов (Happ / Xray), пока они востребованы. | Зелёный полный CI-гейт монорепо и `android/rust`. |

---

## 8. Границы применимости (что дизайн даёт и чего не даёт)

* **Даёт:** единую лестницу `owf_h3 → owf_h2 → owf_h1` на одном ключе и одном плоском TLV-кодеке вместо четырёх матрёшек; отказ от двойного AEAD (`−35..36 Б` на чанк относительно `Padding (4 Б) + SS2022 (+34 Б)` и экономия CPU на роутерах/телефонах); полное вычищение `SS2022`, `VLESS`, `WS`, `ORSM`/`ORDR` и `x-outline-*` из клиента в Фазе 5; мгновенный и неотличимый по таймингам `[http_fallback]` / `unmatched_route_response` при любом активном зондировании даже известного пути; устранение отдельной мелкой записи первого ответа сервера; явные статусы ошибок подключения к цели и half-close; сквозной TCP и UDP `resume` `h3 ↔ h2 ↔ h1` и кластер; компактный multi-target UDP поверх H3 DATAGRAM (`1252–1253 Б`).
* **Не даёт:** защиты от блокировок по IP/ASN, белых списков SNI и статистических эвристик объёма/длительности многочасовых соединений; также при проходе через буферизующий тело CDN (где внешний TLS терминируется на чужом узле, а не на нашем `outline-server`) содержимое TLV-кадров после терминации TLS открыто для самого CDN.

---

## 9. Верификация и обязательные гейты

1. **Unit-тесты и `proptest` (`crates/outline-wire/src/owf/tests/`):**
   * round-trip и fuzz-устойчивость парсеров `Cookie` (включая множественные заголовки `cookie` crumbs на H2/H3 по RFC 9113 §8.2.3, привязку к `authority` и `base_path`, окно `±300 с`), всех типов TLV-кадров (`MAX_FRAME_LEN = 16_383`), `OPEN` / `OPEN_OK` и H3-датаграмм;
   * проверка охраны ресурсов до `OPEN` (`MAX_PRE_OPEN_PAD_BYTES = 16_384`, `OPEN_READ_TIMEOUT = 10 с`) и потолка `H2_DATA_PAYLOAD_MAX = 16_375 Б`.
2. **Интеграционные тесты активного зондирования (`bins/outline-server`):**
   * запросы на `owf`-пути без куки, с повреждённой/просроченной кукой, с кукой для чужого `authority` или чужого `base_path`, методом `GET` без `<stream_id>` и `POST <base_path>` по HTTP/1.1 возвращают ответ, побайтово идентичный `[http_fallback]` / `unmatched_route_response`, без `x-padding`, без `4xx`/`5xx` от прокси и без записи в `XhttpSessionRegistry`.
3. **E2E на реальных бинарях и матрица фич (CI-гейт из `AGENTS.md`):**
   * `cargo fmt --check` (по списку пакетов workspace) и `cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings`;
   * `cargo test --workspace --exclude sockudo-ws --exclude outline-windows` и проверка `--no-default-features` для бинарей;
   * `RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test 'e2e_*' -- --test-threads=1` (лестница `owf_h3 → owf_h2 → owf_h1`, half-close `FIN` без ложной парковки, TCP и UDP cross-transport `resume`, `RESUME_TRUNCATED`, ошибки подключения к цели `OPEN_OK` без деградации здоровья аплинка);
   * `(cd android/rust && cargo fmt --check && cargo clippy --no-deps -- -D warnings)` и проверка Linux-специфики в Docker до коммита.
