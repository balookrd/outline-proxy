# Конфигурации аплинков и поведение fallback

Описывает четыре поддерживаемых формы блока `[[outline.uplinks]]`: на
каждую — минимальный пример конфига и цепочка fallback на этапе дозвона.

В примерах конфигурации используются демонстрационные имена узлов и адреса (RFC 2606 / RFC 5737): `exit-a`…`exit-e` — условные имена выходных узлов.

Каждый шаг fallback включается только если предыдущий вернул ошибку на
этапе dial / handshake. После провала «продвинутого» режима (`ws_h3`,
`xhttp_h3`) для аплинка открывается окно даунгрейда:
последующие дозвоны в этом окне полностью пропускают сломанный режим.
Окно закрывается, когда явная recovery-проба подтверждает, что
продвинутый режим снова доступен — после этого аплинк возвращается к
сконфигурированному режиму.

*English version: [UPLINK-CONFIGURATIONS.md](UPLINK-CONFIGURATIONS.md)*

---

## 1. Shadowsocks over WebSocket (H3)

WebSocket-носитель на HTTP/1.1, /2 или /3. `ws_h3` (алиас `h3`) — лучший
выбор, когда сервер его поддерживает: H3-дозвон — это один 1-RTT QUIC
handshake, против TCP+TLS+HTTP для H2.

```toml
[[outline.uplinks]]
name = "ss-ws-h3"
group = "main"
transport = "ss"
tcp_ws_url = "wss://example.com/SECRET/tcp"
udp_ws_url = "wss://example.com/SECRET/udp"
tcp_mode = "h3"
udp_mode = "h3"
method = "chacha20-ietf-poly1305"
password = "Secret0"
weight = 1.0
```

- TCP fallback: `ws_h3 → ws_h2 → ws_h1`. Инлайн-fallback внутри
  `connect_transport`. Каждый шаг — это новый handshake на
  тот же `tcp_ws_url`. Провал `ws_h3` дополнительно записывает host-level
  cap в `ws_mode_cache`, поэтому последующие дозвоны в пределах TTL
  кэша пропускают H3 ещё до того, как сработает per-uplink окно
  даунгрейда.
- UDP fallback: `ws_h3 → ws_h2 → ws_h1`. Та же логика на UDP-WS пути.
- Resume: TCP-шный Session ID принадлежит сессии, а не аплинку:
  свежий дозвон не предъявляет `X-Outline-Resume` вовсе — сервер выдаёт
  ему новый ID; предъявить ID может только редайл той же самой сессии
  (mid-session retry, кластерный soft-switch). У UDP остаётся свой слот
  в `global_resume_cache` (`<uplink>#udp`). Инлайн H3→H2→H1 fallback
  внутри `connect_transport` пробрасывает тот `resume_request`, с
  которым дозвон начался, через все три носителя.

## 2. Shadowsocks over XHTTP

`tcp_mode = "xhttp_h3"` (либо `xhttp_h2` / `xhttp_h1`) пускает
Shadowsocks-AEAD-поток по XHTTP-драйверу packet-up / stream-one вместо
WebSocket — тот же носитель, что у VLESS, но с SS-нагрузкой. Базовый URL
кладётся в `tcp_xhttp_url` (не `tcp_ws_url`); per-session id
дописывается при диале одним сегментом пути. Используйте его, когда WebSocket
Upgrade режется на сети, но обычные HTTP POST/GET проходят (CDN-шлюзы,
captive-portal-мидлбоксы).

```toml
[[outline.uplinks]]
name = "ss-xhttp-h3"
group = "main"
transport = "ss"
tcp_xhttp_url = "https://ss.example.com/SECRET/xhttp"
tcp_mode = "xhttp_h3"
# Опционально: пустить и SS-UDP по XHTTP (отдельный base-путь на сервере).
udp_xhttp_url = "https://ss.example.com/SECRET/xhttp-udp"
udp_mode = "xhttp_h3"
method = "chacha20-ietf-poly1305"
password = "Secret0"
weight = 1.0
```

- Носитель против URL: `tcp_mode` выбирает семейство носителя;
  XHTTP-режим диалит `tcp_xhttp_url`, WS-режим — `tcp_ws_url`. Указание
  не того URL для режима (или обоих сразу) отвергается при загрузке
  конфига. Один wire несёт одно семейство — переключение WS↔XHTTP
  делается отдельным fallback-wire.
- TCP fallback-цепочка: `xhttp_h3 → xhttp_h2 → xhttp_h1`, идентично
  спуску VLESS-XHTTP (см. раздел 4). На h1-носителе stream-one
  принудительно сводится к packet-up — ровно как у VLESS.
- Submode: packet-up (по умолчанию) или stream-one, выбирается через
  `?mode=` в `tcp_xhttp_url` — правила те же, что в таблице submode для
  VLESS-XHTTP.
- Сервер: соответствующий серверный эндпоинт — `[[endpoint]]` с
  `kind = "xhttp_ss_tcp"` (у VLESS — `kind = "xhttp_vless"`; один путь
  обслуживает один kind).
- UDP: задайте `udp_xhttp_url` с `udp_mode = xhttp_h*`, чтобы пустить
  и SS-UDP-датаграммы по XHTTP. В отличие от VLESS (который мультиплексит
  TCP + UDP на одном пути), у SS TCP и UDP — на разных base-путях:
  сервер принимает датаграммы на эндпоинте `kind = "xhttp_ss_udp"` —
  то же разделение, что `ws_ss_tcp` / `ws_ss_udp` у WebSocket. У TCP-only
  аплинков UDP-поля не заданы.

### Combined-путь: один URL для TCP и UDP

TCP и UDP можно свести на один base-путь, тогда цензор видит один
endpoint вместо двух. Задайте `ss_xhttp_url` (один URL на обе ноги) и
`ss_mode` вместо раздельных полей `tcp_*` / `udp_*`, а на сервере объявите
один `[[endpoint]]` с `kind = "xhttp_ss"` (`ws_ss` для WebSocket) вместо пары
`xhttp_ss_tcp` + `xhttp_ss_udp`. Клиент тогда кодирует
TCP/UDP-дискриминатор в первый символ session-id — невидимо внутри TLS,
статистически неотличимо от случайного id — и сервер направляет каждый запрос
в нужный relay без второго пути.

```toml
[[outline.uplinks]]
name = "ss-xhttp-combined"
group = "main"
transport = "ss"
ss_xhttp_url = "https://ss.example.com/SECRET/xhttp"   # один URL для TCP + UDP
ss_mode = "xhttp_h2"
method = "chacha20-ietf-poly1305"
password = "Secret0"
weight = 1.0
```

Для WebSocket-носителя задайте вместо этого `ss_ws_url` + WS-`ss_mode`
(дискриминатор тогда поедет в `/{token}`-сегменте URL, который клиент
добавляет при дайле):

```toml
ss_ws_url = "wss://ss.example.com/SECRET/ws"
ss_mode = "ws_h2"
```

`ss_xhttp_url` и `ss_ws_url` взаимоисключающи, а `ss_mode` должен
соответствовать выбранному носителю (XHTTP-`ss_mode` для `ss_xhttp_url`,
WS — для `ss_ws_url`). Combined-поля также взаимоисключающи с раздельными
`tcp_*` / `udp_*` URL — загрузка конфига отвергает их смешивание.

### Share-link URI (`ss://`)

Combined-path SS-аплинк выше можно задать и одной строкой
`ss://BASE64(method:password)@HOST:PORT?...#NAME` — это SS-аналог VLESS
share-link (раздел 5). Вместо ручного заполнения полей `ss_*_url` / `ss_mode` /
`method` / `password` укажи поле `link`:

```toml
[[outline.uplinks]]
name = "ss-share"
group = "main"
link = "ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpTZWNyZXQw@ss.example.com:443?type=ws&security=tls&path=%2Fsecret%2Fss&alpn=h2#edge"
weight = 1.0
```

Userinfo задаётся в формате SIP002 — url-safe base64 от `method:password` (та же
кодировка, что выдают клиенты Outline / Shadowsocks). Загрузчик разворачивает
URI в combined-path поля, поэтому поведение dial / fallback / resume идентично
длинной TOML-форме выше. Поле `transport` указывать не обязательно — `ss://`
`link` подразумевает `transport = "ss"`.

#### Распознаваемые query-параметры

| Элемент URI / параметр             | Во что разворачивается                            |
|------------------------------------|--------------------------------------------------|
| `BASE64(method:password)` (userinfo) | `method` + `password` (SIP002 url-safe base64)  |
| `HOST:PORT` (authority)            | host + port dial-URL (port обязателен)           |
| `type=ws` (по умолчанию)           | `ss_mode = ws_h1` (с `alpn`: `ws_h2`/`ws_h3`), URL → `ss_ws_url` |
| `type=xhttp`                       | `ss_mode = xhttp_h2` (с `alpn=h3`: `xhttp_h3`; с `alpn=h1` / `http/1.1`: `xhttp_h1`), URL → `ss_xhttp_url` |
| `security=tls` / `reality`         | схема URL → `wss://` (ws) или `https://` (xhttp)  |
| `security=none` (или отсутствует)  | схема URL → `ws://` / `http://`                   |
| `path=...`                         | путь URL (percent-decoded; ведущий `/` добавляется) |
| `alpn=h3` / `h2` / `h1` / `h2,h3`  | выбирает вариант режима H1/H2/H3; берётся первый токен |
| `mode=packet-up` / `stream-one`    | пробрасывается как `?mode=` в XHTTP dial-URL      |
| `#NAME`                            | имя аплинка (percent-decoded)                     |

#### Как URI раскладывается по полям конфига (разбор примера)

Возьмём линк из примера выше:

```
ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpTZWNyZXQw@ss.example.com:443?type=ws&security=tls&path=%2Fsecret%2Fss&alpn=h2#edge
```

Он разбирается по частям:

| Часть URI | Декодированное значение | Превращается в |
|-----------|-------------------------|----------------|
| userinfo `Y2hh…cmV0MA` | base64url-decode → `chacha20-ietf-poly1305:Secret0`, split по первому `:` | `method = chacha20-ietf-poly1305`, `password = Secret0` |
| схема `ss://` | — | `transport = "ss"` (combined-path) |
| `type=ws` + `security=tls` | WS-носитель, TLS | схема dial-URL → `wss://`, URL → `ss_ws_url` |
| `alpn=h2` | первый токен | `ss_mode = ws_h2` |
| `ss.example.com:443` | authority | host + port dial-URL |
| `path=%2Fsecret%2Fss` | percent-decode → `/secret/ss` | путь dial-URL |
| `#edge` | percent-decode | `name = edge` |

Итоговый `UplinkConfig` (и полностью эквивалентная длинная TOML-форма):

```toml
[[outline.uplinks]]
name = "edge"
transport = "ss"
ss_ws_url = "wss://ss.example.com:443/secret/ss"   # type=ws → ss_ws_url (ss_xhttp_url остаётся пустым)
ss_mode = "ws_h2"
method = "chacha20-ietf-poly1305"
password = "Secret0"
```

XHTTP-линк (`…?type=xhttp&security=tls&path=%2Fxhttp&alpn=h3&mode=stream-one`)
кладёт URL в `ss_xhttp_url`, схема становится `https://`, а submode едет в query
dial-URL:

```toml
ss_xhttp_url = "https://ss.example.com:443/xhttp?mode=stream-one"   # type=xhttp → ss_xhttp_url
ss_mode = "xhttp_h3"
```

Отдельной dial-логики для линка нет: он заполняет те же combined-path
поля, которые затем проходят через ту же валидацию `combined_ss` и тот же путь
`resolve_primary_credentials`, что и аплинк, написанный руками в TOML.

#### Ограничения и конфликты

- В URI обязателен явный `:port` — дефолта по схеме нет.
- Userinfo должен быть SIP002 base64 от `method:password`; устаревшая форма
  с открытым текстом `ss://method:password@host` (буквальный `:` в authority)
  отвергается.
- `method` должен быть одним из поддерживаемых шифров
  (`chacha20-ietf-poly1305`, `aes-128-gcm`, `aes-256-gcm`, `2022-blake3-*`).
- `link` взаимоисключающ с `method`, `password`, всеми полями `ss_*` /
  `tcp_*` / `udp_*` и полями `vless_*`. Их смешивание — ошибка загрузки;
  используй либо URI, либо явные поля.
- `type=quic` не поддерживается — raw QUIC убран как носитель; используй
  носитель `ws` или `xhttp`.
- `sni=` и `host=` принимаются только если совпадают с host из authority
  (транспортный стек использует host из URL и для SNI, и для HTTP-заголовка
  `Host`) — как и в VLESS share-link.

Это же поле `link` принимают CLI-флаг (`--link` / `--vless-link` /
`OUTLINE_VLESS_LINK`) и REST-эндпоинты `/control/uplinks` (`link`, алиас
`share_link`) — схема (`ss://` против `vless://`) выбирает транспорт.

Для раздельной двухпутёвой раскладки SS (отдельные `tcp_*` и `udp_*` URL)
единой строки-ссылки нет — используй длинную TOML-форму выше.

## 3. VLESS over WebSocket (H3)

WebSocket-носитель с VLESS-фреймингом. VLESS-сервер открывает один
WS-путь (`[[endpoint]]` с `kind = "ws_vless"`), общий для TCP и UDP — VLESS UDP едет по той
же WS-сессии, что и TCP, с mux.cool / XUDP фреймингом.

```toml
[[outline.uplinks]]
name = "vless-ws-h3"
group = "main"
transport = "vless"
vless_ws_url = "wss://vless.example.com/SECRET/vless"
vless_mode = "h3"
vless_id = "11111111-2222-3333-4444-555555555555"
weight = 1.0
```

- TCP fallback: `ws_h3 → ws_h2 → ws_h1`. Инлайн-fallback в
  `connect_transport`, аналогично SS-over-WS.
- UDP fallback: `ws_h3 → ws_h2 → ws_h1`. UDP мультиплексируется в
  той же WS-сессии, что и TCP, так что носитель общий, и маркер
  даунгрейда распространяется на оба направления.
- Resume: TCP-шный Session ID — per-session (предъявляется только
  когда редайлится сама эта сессия). UDP едет по той же WS-сессии и
  неявно следует за переподключениями TCP (отдельного UDP-токена resume
  нет).

## 4. VLESS over XHTTP (H3)

`vless_mode = "xhttp_h3"` выбирает XHTTP packet-up поверх QUIC +
HTTP/3. Драйвер открывает один долгоживущий GET (downlink) и
пайплайнит POST'ы (uplink), упорядоченные через `X-Xhttp-Seq`. Базовый
URL пишется в `vless_xhttp_url` (НЕ `vless_ws_url`); session id
дописывается на этапе дозвона одним path-сегментом после базового
пути. Используйте его, когда WebSocket Upgrade блокируется на сети (CDN-шлюзы,
captive-portal middleboxes).

```toml
[[outline.uplinks]]
name = "vless-xhttp-h3"
group = "main"
transport = "vless"
vless_xhttp_url = "https://vless.example.com/SECRET/xhttp"
vless_mode = "xhttp_h3"
vless_id = "11111111-2222-3333-4444-555555555555"
weight = 1.0
```

- TCP fallback: `xhttp_h3 → xhttp_h2 → xhttp_h1`. Диспетчер
  переиспользует тот же `resume_request` на каждом шаге смены
  носителя, поэтому припаркованный upstream переподключается без
  создания новой VLESS-сессии. h1-носитель — это фолбек последнего
  шанса для путей, где режутся и QUIC, и ALPN h2; throughput строго
  хуже (без мультиплексирования — см. «Форма h1-носителя» ниже),
  зато wire-URL остаётся идентичным (`<base>/<session>/<seq>`), и
  тот же эндпоинт `kind = "xhttp_vless"` обслуживает запросы.
- UDP fallback: `xhttp_h3 → xhttp_h2 → xhttp_h1`. XHTTP — это
  двусторонний packet-up драйвер на той же connection, поэтому UDP
  едет рядом с TCP в одном носителе и даунгрейдится синхронно.
- Resume: собственный токен редайлящейся сессии переиспользуется на
  каждом шаге цепочки `xhttp_h3 → xhttp_h2 → xhttp_h1` — один и тот же
  `resume_request` предъявляется на любом носителе, и сервер
  переподключает припаркованный upstream именно этой сессии вместо
  открытия новой. Первый дозвон не несёт токена вовсе. UDP едет в том же
  XHTTP-носителе и наследует поведение реконнекта от TCP.

#### Форма h1-носителя

В отличие от h2 / h3, HTTP/1.1 не умеет
мультиплексировать стримящийся GET с одновременными POST'ами на
одной connection, поэтому h1-носитель открывает два keep-alive
сокета на сессию: один — под долгоживущий downlink GET (chunked
response body), второй — под строго сериализованные uplink POST'ы
(один in-flight запрос за раз). Pipelining сознательно не
используется — он слишком ненадёжен через CDN/proxy промежутки.
Следствия:

- Throughput ограничен round-trip-временем одного POST'а; ожидайте
  заметного отставания от h2 под нагрузкой.
- Падение единственного POST'а кладёт uplink-сокет, и драйвер
  выходит — upstream видит чистый разрыв сессии, а не частичную
  порчу. Следующий dial реаттачится через resume-токен.
- Stream-one на h1 не пускается на провод — h1 не умеет
  мультиплексировать streaming GET и streaming POST на одном
  соединении, поэтому `?mode=stream-one` с `vless_mode = xhttp_h1`
  (или цепочка, упавшая до h1) тихо приводится к packet-up на
  этапе dial'а. Wire-URL остаётся идентичным (`<base>/<session>/<seq>`).
  Защитный `packet-up only` bail во внутреннем h1-драйвере
  сохранён для прямых вызовов в обход публичного `connect_xhttp`.

## 5. VLESS share-link URIs

VLESS-формы выше (разделы 3–4, включая варианты носителя `ws_h1` /
`ws_h2` / `ws_h3`) можно сконфигурировать одной строкой
`vless://UUID@HOST:PORT?...#NAME` — это share-link формат клиентов
Xray / V2Ray. Используйте поле `link` вместо ручного заполнения
тройки `vless_id` / `vless_*_url` / `vless_mode`:

```toml
[[outline.uplinks]]
name = "vless-share"
group = "main"
link = "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?type=ws&security=tls&path=%2Fsecret%2Fvless&alpn=h3&encryption=none#edge"
weight = 1.0
```

Загрузчик разворачивает URI в те же внутренние поля, которые
порождает длинная TOML-форма, так что поведение dial / fallback /
resume полностью совпадает с соответствующим разделом выше. Поле
`transport` указывать необязательно: `link` неявно подразумевает
`transport = "vless"`.

### Распознаваемые параметры

| Элемент / параметр URI             | Куда мапится                                       |
|------------------------------------|----------------------------------------------------|
| `UUID` (userinfo)                  | `vless_id`                                         |
| `HOST:PORT` (authority)            | host + port dial-URL (порт обязателен)             |
| `type=ws`                          | `vless_mode = ws_h1` (с `alpn`: `ws_h2`/`ws_h3`), URL → `vless_ws_url` |
| `type=xhttp`                       | `vless_mode = xhttp_h2` (с `alpn=h3`: `xhttp_h3`; с `alpn=h1` / `http/1.1`: `xhttp_h1`), URL → `vless_xhttp_url` |
| `security=tls` / `reality`         | scheme URL → `wss://` (ws) или `https://` (xhttp) |
| `security=none` (или отсутствует)  | scheme URL → `ws://` / `http://`                   |
| `path=...`                         | path URL (percent-decoded; ведущий `/` добавляется автоматически) |
| `alpn=h3` / `h2` / `h1` / `h2,h3`  | выбирает H1/H2/H3-вариант режима; учитывается первый токен |
| `mode=packet-up` / `stream-one`    | пробрасывается как `?mode=` в XHTTP dial-URL       |
| `encryption=none` (или отсутствует)| принимается (других режимов encryption у VLESS нет)|
| `#NAME`                            | имя аплинка (percent-decoded)                      |

### Как URI раскладывается по полям конфига (разбор примера)

Возьмём линк из примера выше:

```
vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?type=ws&security=tls&path=%2Fsecret%2Fvless&alpn=h3&encryption=none#edge
```

Он разбирается по частям:

| Часть URI | Декодированное значение | Превращается в |
|-----------|-------------------------|----------------|
| userinfo `11111111-…-555555555555` | проверенный UUID | `vless_id = 11111111-2222-3333-4444-555555555555` |
| схема `vless://` | — | `transport = "vless"` |
| `type=ws` + `security=tls` | WS-носитель, TLS | схема dial-URL → `wss://`, URL → `vless_ws_url` |
| `alpn=h3` | первый токен | `vless_mode = ws_h3` |
| `vless.example.com:443` | authority | host + port dial-URL |
| `path=%2Fsecret%2Fvless` | percent-decode → `/secret/vless` | путь dial-URL |
| `encryption=none` | — | принимается, поля нет (других режимов у VLESS нет) |
| `#edge` | percent-decode | `name = edge` |

Итоговый `UplinkConfig` (и полностью эквивалентная длинная TOML-форма):

```toml
[[outline.uplinks]]
name = "edge"
transport = "vless"
vless_ws_url = "wss://vless.example.com:443/secret/vless"   # type=ws → vless_ws_url (vless_xhttp_url остаётся пустым)
vless_mode = "ws_h3"
vless_id = "11111111-2222-3333-4444-555555555555"
```

XHTTP-линк (`…?type=xhttp&security=tls&path=%2Fxhttp&alpn=h3&mode=stream-one`)
кладёт URL в `vless_xhttp_url`, схема становится `https://`, а submode едет в
query dial-URL:

```toml
vless_xhttp_url = "https://vless.example.com:443/xhttp?mode=stream-one"   # type=xhttp → vless_xhttp_url
vless_mode = "xhttp_h3"
```

Отдельной dial-логики для линка нет: он заполняет те же поля `vless_*`,
которые затем проходят через ту же per-transport валидацию и тот же путь
`resolve_primary_credentials`, что и аплинк, написанный руками в TOML.

### Ограничения и конфликты

- В URI обязателен явный `:port` — у схемы нет дефолта.
- `link` взаимно исключителен с `vless_id`, `vless_ws_url`,
  `vless_xhttp_url` и `vless_mode`. Смешение приводит к ошибке на
  этапе загрузки конфига; используйте либо URI, либо явные поля.
- `flow=...` (xtls-rprx-vision) и любые `encryption=`, отличные от
  `none`, отклоняются — на клиенте этих режимов нет.
- Параметры `sni=` и `host=` принимаются только если они совпадают с
  authority host. Текущий транспорт переиспользует host из URL и
  как SNI, и как HTTP-заголовок `Host`, поэтому расходящиеся значения
  иначе бы тихо терялись — загрузчик предпочитает ошибку.
- `type=tcp` / `type=grpc` / `type=h2` отклоняются — для них нет
  реализации носителя. Ссылка без `type` читается как `type=tcp` и
  тоже отклоняется.
- Reality-параметры (`pbk`, `sid`, `spx`, `fp`) принимаются, но
  игнорируются; пока reality не реализован, считайте
  `security=reality` синонимом `security=tls`.

То же поле `link` принимается:

- CLI-флагом `--link <URI>` (алиас `--vless-link`) / переменной окружения
  `OUTLINE_VLESS_LINK`.
- REST-эндпойнтами `/control/uplinks` — как `link` (алиас
  `share_link`) внутри JSON-объекта `uplink`.

Поле `link` также принимает `ss://` Shadowsocks share-link — см.
«Share-link URI (`ss://`)» в разделе 2. Схема выбирает транспорт.

### Submode: packet-up vs stream-one

Wire-режим выбирается только через query-параметр `?mode=` в
`vless_xhttp_url` — отдельного конфиг-поля нет. `XhttpSubmode`
читается на каждом dial'е, так что менять можно прямо в URL.

| URL                                              | Submode                |
|--------------------------------------------------|------------------------|
| `https://host/path/xhttp`                        | `packet-up` (default)  |
| `https://host/path/xhttp?mode=packet-up`         | `packet-up` (явно)     |
| `https://host/path/xhttp?mode=stream-one`        | `stream-one`           |
| `https://host/path/xhttp?mode=stream_one`        | `stream-one` (alias)   |

- packet-up (default) — один долгоживущий GET (downlink) плюс
  pipeline POST'ов (uplink), упорядоченных через `X-Xhttp-Seq`. Каждый
  uplink-чанк — отдельный короткий запрос. Максимально устойчив к
  CDN'ам и middlebox'ам, которые буферизируют или закрывают
  long-running POST body. Начинать стоит с него.
- stream-one — один bidirectional POST: request body несёт
  uplink, response body — downlink. Меньше overhead'а на чанк и ниже
  latency на мелких пачках. Работает только на `xhttp_h2` / `xhttp_h3`
  и только если путь не буферизирует POST body — прокси, которые ждут
  end-of-request перед форвардом, застрянут на первом байте. На h3
  `RequestStream` разделяется через `split`, так что uplink/downlink
  половинки крутятся в отдельных tasks. На `xhttp_h1` носитель
  тихо использует packet-up (у h1 нет аналогичной формы).

Оба submode'а идут через один и тот же `connect_xhttp` driver, так что
resume, цепочка по h-версии (`xhttp_h3 → xhttp_h2 → xhttp_h1`) и
механика окна даунгрейда у них одинаковые. У самого submode-а
есть собственный одношаговый fallback — см. ниже.

#### Fallback `stream-one → packet-up`

Stream-one — это один долгоживущий POST, и он чувствителен к
middlebox'ам, которые буферизируют или закрывают streaming
request body (CDN'ы, корпоративные прокси, часть мобильных NAT'ов).
Если на dial'е stream-one open падает на `xhttp_h2` / `xhttp_h3`,
носитель ретраит packet-up на той же TCP/TLS/h2 (или QUIC/h3)
connection и записывает фейл в per-host кэш XHTTP-submode'а.
Последующие dial'ы заранее пропускают stream-one на
`mode_downgrade_secs` и идут сразу в packet-up — обречённый
handshake не повторяется на каждом коннекте. Успешный stream-one
dial снимает блок раньше срока.

Оси submode и h-версии независимы: блок stream-one на хосте
не понижает cap по h-версии, а h-версионный даунгрейд не
обновляет stream-one блок.

Состояние submode лежит в snapshot аплинка:

- `tcp_xhttp_submode` / `udp_xhttp_submode` — submode из
  dial-URL (`packet-up` / `stream-one`); `None` вне VLESS.
- `tcp_xhttp_submode_block_remaining_ms` /
  `udp_xhttp_submode_block_remaining_ms` — оставшийся TTL
  per-host блока stream-one; `None`, если блок истёк или
  не выставлялся.

---

## Share-link URI (`owf://`)

Аплинк OWF (`transport = "owf"`) настраивается либо явными полями (`owf_url`,
`owf_secret`, `owf_mode`, `owf_cookie_name`), либо одной канонической
share-ссылкой `owf://`:

```toml
[[outline.uplinks]]
name = "owf-edge"
group = "main"
link = "owf://<43-char-base64url-secret>@example.com:443/api/v1/sync?sni=example.com&fp=chrome#owf-edge"
weight = 1.0
```

Канонический формат:

```text
owf://<base64url(owf_secret)>@HOST:PORT/BASE_PATH?sni=HOST&fp=chrome#NAME
```

### Маппинг элементов URI во внутренние поля

| Элемент / параметр URI | Декодированное / проверенное значение | Куда мапится |
|---|---|---|
| схема `owf://` | — | `transport = "owf"` |
| `<secret>` (userinfo) | 32-байтовый unpadded base64url (43 символа) | `owf_secret` |
| `HOST:PORT` (authority) | хост + явный `:port` (обязателен) | host и port в `owf_url` |
| `/BASE_PATH` (или `?path=...`) | непустой base-путь (хвостовой `/` снимается) | path в `owf_url` |
| `security=tls` (по умолчанию) / `security=none` | TLS или открытый HTTP | схема `owf_url` (`https://` / `http://`) |
| `alpn=h3` (по умолчанию для TLS) / `alpn=h2` (по умолчанию для `security=none`) / `alpn=h1` (`http/1.1`) | первый токен `alpn=` | `owf_mode` (`xhttp_h3`, `xhttp_h2`, `xhttp_h1`) |
| `fp=chrome` / `firefox` / `safari` | опциональный per-uplink пин TLS/HTTP-отпечатка браузера (по умолчанию опускается, чтобы клиент выбирал профиль по своей ОС-зависимой стратегии `process_stable` / `fingerprint_profile_pin`) | пробрасывается как `?fp=` в `owf_url` |
| `cookie=<name>` | токен RFC 6265 (`"sid"`, если опущен) | `owf_cookie_name` |
| `sni=` / `host=` | если задан, обязан совпадать с host из authority | сверяется с `HOST` |
| `#NAME` (фрагмент) | percent-decoded метка | `name` аплинка (в fallback'ах игнорируется) |

Пример разбора в эквивалентный длинный TOML:

```toml
[[outline.uplinks]]
name = "owf-edge"
group = "main"
transport = "owf"
owf_url = "https://example.com:443/api/v1/sync?fp=chrome"
owf_mode = "xhttp_h3"
owf_secret = "<43-char-base64url-secret>"
owf_cookie_name = "sid"
```

### Ограничения и работа в fallback'ах

- **Всегда включённый паддинг:** параметры `?pad=` и `?padding=` в ссылках
  `owf://` **отвергаются**, так как паддинг OWF (`0..=256` Б) и `EarlyShaper`
  активны всегда (на сервере `[[endpoint]] kind = "owf"` также запрещает
  `padded = false`).
- **Явный ненулевой порт и непустой путь:** `:port` (`1..=65535`, `:0`
  отвергается) и непустой нормализованный base-путь (например, `/api/v1/sync` —
  через путь URI или `?path=`) обязательны. Неэкранированные `?` или `#` внутри
  base-пути / `?path=` и битый percent-encoding отвергаются.
- **Строгие query-параметры:** неизвестные или повторяющиеся ключи query
  отвергаются. Допускаются только `sni`, `fp`, `alpn`, `path`, `host`,
  `security` и `cookie`.
- **Валидация `sni=` и `host=`:** `sni=` должен быть именем хоста, совпадающим
  с хостом из authority (IP-литералы и адреса в скобках отвергаются); `?host=`
  (если задан) должен совпадать с хостом и опциональным `:port` из authority.
- **`security=none` и `alpn=h3`:** `alpn=h3` требует TLS и отвергается в
  сочетании с `security=none` (открытый HTTP по умолчанию использует `xhttp_h2`).
- **`security=none` только на loopback:** у кадров OWF нет собственного
  транспортного шифрования, поэтому открытый `http://` `owf_url` (или
  `security=none` в ссылке `owf://`) допустим только для loopback-хостов
  (`127.0.0.1`, `::1`, `localhost`). Непетлевой открытый OWF-аплинк или fallback
  отвергается при загрузке конфига; используйте `https://` / `security=tls`.
- **`cookie=<name>`:** добавляется только если на сервере имя куки отличается
  от `"sid"`, и не может совпадать с зарезервированной root auth cookie.
- **Fallback'и (`[[outline.uplinks.fallbacks]]`):** ссылки `owf://`
  поддерживаются внутри `[[outline.uplinks.fallbacks]]` (в том числе в паре с
  `vless://` или `ss://`, например `link = "owf://..."` как primary и
  `link = "vless://..."` как резервный wire на время наблюдения Фазы 4 — см.
  [`docs/OWF-ROLLOUT.ru.md`](../../../docs/OWF-ROLLOUT.ru.md)).

---

## Цепочки fallback по конфигурациям

| Конфигурация          | TCP цепочка               | UDP цепочка                              | TCP resume        | UDP resume                  |
|-----------------------|---------------------------|------------------------------------------|-------------------|-----------------------------|
| OWF / H3              | `owf_h3 ↔ owf_h2 ↔ owf_h1` | `owf_h3 ↔ owf_h2 ↔ owf_h1`              | да (в `OPEN`)     | да (в `OPEN` + парковка)    |
| SS / WS / H3          | `ws_h3 → ws_h2 → ws_h1`   | `ws_h3 → ws_h2 → ws_h1`                  | да (per-session)  | да (`#udp`)                 |
| VLESS / WS / H3       | `ws_h3 → ws_h2 → ws_h1`   | `ws_h3 → ws_h2 → ws_h1`                  | да (per-session)  | вместе с TCP-носителем      |
| VLESS / XHTTP / H3    | `xhttp_h3 → xhttp_h2 → xhttp_h1` | `xhttp_h3 → xhttp_h2 → xhttp_h1` | да (per-session) | вместе с TCP-носителем      |

## Структура секции `[outline]`

Таблица `[outline]` собирает всё, что относится к проксирующему движку —
транспорты, аплинки, пробинг, балансировку — отдельно от обвязки хоста
(`[socks5]`, `[metrics]`, `[control]`, `[tcp_timeouts]`,
`[tun]`, `[[route]]`). Поддерживаются две формы конфигурации.

### Inline-форма для одного аплинка

Если поля `transport`,
`tcp_ws_url`, `udp_ws_url`, `vless_ws_url`, `vless_xhttp_url`,
`tcp_mode` / `udp_mode` / `vless_mode`, `link`,
`method`, `password`, `fwmark`, `ipv6_first`, `ipv4_only`, `device_id` написаны прямо под
`[outline]` (или, для обратной совместимости, на верхнем уровне) —
описан один неявный аплинк. CLI-флаги (`--tcp-ws-url`, `--password`, …)
работают именно с этой формой. Не сочетается с `[[outline.uplinks]]` /
`[[uplink_group]]`.

```toml
[outline]
transport = "ss"                  # "ss" (по умолчанию; alias "shadowsocks"); "ws"/"websocket" deprecated | "vless"
tcp_ws_url = "wss://example.com/SECRET/tcp"
udp_ws_url = "wss://example.com/SECRET/udp"
tcp_mode = "h3"
udp_mode = "h3"
method = "chacha20-ietf-poly1305"
password = "Secret0"
```

`outline.transport` принимает:

| значение          | форма канала                                                                       |
|-------------------|------------------------------------------------------------------------------------|
| `ss`              | Shadowsocks AEAD-фрейминг внутри WebSocket- или XHTTP-носителя (по умолчанию; alias `shadowsocks`) |
| `ws` / `websocket`| устаревшие алиасы для `ss`, пока принимаются; будут удалены в одном из следующих релизов |
| `vless`           | VLESS поверх WebSocket или XHTTP (h1/h2/h3) — см. §§ 3–4                           |

### Несколько аплинков с группами

Эта форма используется в продакшене. `[[outline.uplinks]]`
объявляет аплинки; `[[uplink_group]]` (на верхнем уровне, *не* под
`[outline]`) объявляет группы; каждый аплинк указывает свою группу через
`group = "..."`. В этой форме у каждого аплинка собственное поле
`transport`, поэтому inline-`outline.transport` не используется.

## Справочник балансировки нагрузки

Две эквивалентные поверхности, выбирается по форме конфига:

- `[outline.load_balancing]` — применяется в inline-форме (когда
  `[[uplink_group]]` не объявлены). При загрузке сворачивается в
  неявную «default» группу (`load_groups` в
  [groups.rs](../src/config/load/groups.rs)).
- Поля прямо под `[[uplink_group]]` — применяются на каждой группе,
  если используются группы (блок `[outline.load_balancing]` в этой
  форме молча игнорируется; `load_balancing_config_from_group` в
  [groups.rs](../src/config/load/groups.rs)).

Имена полей и значения по умолчанию идентичны на обеих поверхностях.
Все поля опциональны; пропущенные подставляются дефолтами из таблицы.

| поле                                 | дефолт             | ед.   | назначение                                                                                       |
|--------------------------------------|--------------------|-------|--------------------------------------------------------------------------------------------------|
| `mode`                               | `"active_active"`  | enum  | `active_active` распределяет нагрузку (per-flow / per-uplink); `active_passive` держит один активным, остальные — резерв |
| `routing_scope`                      | `"per_flow"`       | enum  | `per_flow` (выбор аплинка на сессию) / `per_uplink` (sticky по host:port) / `per_client` (sticky по source IP клиента, только `active_active`) / `global` (один активный на весь инстанс) |
| `shared_resume`                      | `false`            | bool  | пометить аплинки группы как edge-узлы одного серверного `[cluster]` mesh; разделяет состояние resume между аплинками, включает Level 2 Exit Affinity (`X-Outline-Home-Affinity`) и по умолчанию включает `single_exit` в `active_active` |
| `single_exit`                        | `true` при `active_active` + `shared_resume`; иначе `false` | bool | закреплять единый выходной хост по всем аплинкам в `active_active` + `shared_resume`, распределяя вход взвешенно-случайно по всем здоровым аплинкам; допустимо только при `mode = "active_active"` и `shared_resume = true`. Задайте `single_exit = false` для отключения. См. «Двухуровневая Exit Affinity» ниже |
| `sticky_ttl_secs`                    | `300`              | с     | как долго `(host, port)` залипает за выбранным аплинком                                          |
| `hysteresis_ms`                      | `50`               | мс    | минимальный интервал между двумя сменами `active`; гасит флаппинг                                |
| `failure_cooldown_secs`              | `10`               | с     | как долго после провала аплинк исключается из выборки                                            |
| `tcp_chunk0_failover_timeout_secs`   | `10`               | с     | сколько ждать первого байта от origin'а перед тем, как уйти на следующий аплинк                  |
| `auto_failback`                      | `false`            | bool  | возвращаться на исходно-предпочтительный аплинк после восстановления                             |
| `health_weighted_selection`          | `true`             | bool  | ранжировать выбор ноги (субаплинка) и семейства носителя (H3/H2/H1) по живучести — weighted-random с затухающим штрафом, так что нестабильный кандидат выбирается реже, но всё равно пробуется и со временем восстанавливается; `false` возвращает legacy: фиксированный циклический порядок ног + бинарный cap даунгрейда носителя |
| `health_weight_floor`                | `0.05`             | [0,1] | минимальный вес выбора при `health_weighted_selection`, чтобы у постоянно падающей ноги / носителя сохранялась небольшая вероятность ретрая; анти-DPI реролл `shuffle_timer` исключает wire, чей вес просел до этого floor'а, как «не живую альтернативу» (см. ниже) — `1.0` вырожденное, но допустимое значение: любой вес клэмпится к `1.0`, поэтому реролл вместо этого считает кандидатом каждый неактивный wire |
| `warm_standby_tcp`                   | `0`                | int   | сколько прогретых TCP-соединений держать на резервных аплинках                                   |
| `warm_standby_udp`                   | `0`                | int   | то же для UDP                                                                                    |
| `warm_probe_keepalive_secs`          | `20`               | с     | период keepalive для кэшированных warm-probe-каналов (`0` отключает)                             |
| `rtt_ewma_alpha`                     | `0.3`              | (0,1] | коэффициент сглаживания EWMA для per-uplink RTT, используемого в скоринге выбора                 |
| `rtt_ewma_halflife_secs`             | `300`              | с     | период полураспада влияния замера RTT на ранжирование: слот RTT конкретной ноги сохраняет вес `0.5^(возраст / период)`, затухая к следующему замеру в цепочке, и через четыре периода перестаёт считаться измеренным вовсе. Он же взводит refresh-пробу по fallback-ноге, когда слоту активной ноги исполняется один период. `0` отключает и то, и другое. См. «Старение замеров RTT» ниже |
| `loss_latency_penalty_k`             | `0.0`              | ≥0    | сила инфляции латентности от carrier-loss (`latency × (1 + k · loss)`); `0.0` — измеряет, не действуя: выбор не меняется. См. «Потери носителя в выборе аплинка» ниже |
| `loss_latency_inflation_max`         | `4.0`              | [1,100] | потолок этого множителя — ограничивает, насколько одно плохое окно замера может опустить аплинк в ранжировании |
| `loss_sample_interval_secs`          | `30`               | с     | сетка сэмплирования счётчиков carrier-loss, независимая от `probe.interval`; `0` полностью отключает сэмплирование (носители по-прежнему регистрируют пробы, но их никогда не дифференцируют) |
| `loss_sample_min_packets`            | `50`               | int   | минимум пакетов, которые wire должен отправить за одно окно сэмплирования, чтобы окно засчиталось |
| `loss_ewma_alpha`                    | `0.2`              | (0,1] | коэффициент сглаживания EWMA для per-wire carrier-loss                                            |
| `loss_failover_ratio`                | `0.0`              | [0,1] | отношение потерь, выше которого закреплённый активный аплинк считается деградировавшим для loss-driven failover; `0.0` полностью отключает проверку — это единственная часть carrier-loss-фичи, которая двигает трафик без явной просьбы оператора. См. «Loss-driven failover для закреплённого активного аплинка» ниже |
| `loss_failover_secs`                 | не задано (выкл.)  | с     | сколько времени `loss_failover_ratio` должен превышаться непрерывно, прежде чем активный аплинк уступит чистому соседу равного или более высокого веса; один тик с отношением на уровне порога или ниже сбрасывает отсчёт. Не задано — проверка отключена независимо от `loss_failover_ratio`; `0` эквивалентен «не задано» |
| `failure_penalty_ms`                 | `500`              | мс    | стартовый штраф к RTT при свежем runtime-провале                                                 |
| `failure_penalty_max_ms`             | `30000`            | мс    | потолок суммарного штрафа за провалы                                                             |
| `failure_penalty_halflife_secs`      | `60`               | с     | период полураспада экспоненциального затухания штрафа                                            |
| `runtime_failure_window_secs`        | `60`               | с     | окно, в котором подряд идущие data-plane провалы складываются к health flip; `0` = legacy без затухания |
| `mode_downgrade_secs`                | `60`               | с     | cooldown перед повтором настроенного «продвинутого» режима (H3 / `xhttp_h{2,3}`) после фолбэка. Legacy alias: `h3_downgrade_secs` |
| `mode_downgrade_max_secs`            | `15 × mode_downgrade_secs` (`900`) | с | потолок экспоненциального backoff для loss-driven окон понижения H3→H2 (`base → 2× → 4× → … → max`); обязан быть `>= mode_downgrade_secs` |
| `loss_downgrade_ratio`               | `0.0`              | [0,1] | порог потерь, выше которого активный QUIC/H3-носитель считается деградированным для понижения H3→H2; `0.0` выключает проверку независимо от `loss_downgrade_secs` |
| `loss_downgrade_secs`                | не задано (выкл.)  | с     | сколько секунд `loss_downgrade_ratio` должен превышаться непрерывно на активном H3-wire, прежде чем все H3-wire'ы этого аплинка (для того же транспорта) будут закапаны в H2 с экспоненциальным backoff и парковкой `h3_recovery`-проб до конца окна; `0` эквивалентно отсутствию |
| `global_udp_strict_health`           | `false`            | bool  | в `routing_scope = "global"` дополнительно гейтить активный аплинк по UDP-здоровью; по умолчанию мягко — UDP-провалы информативные |
| `udp_ws_keepalive_secs`              | `60`               | с     | период WS Ping на простаивающих UDP-WS-сокетах (`0` отключает; на H3-carrier игнорируется — живость держит QUIC keep-alive, а WS Ping/Pong на тихом H3-datagram-стриме рискует `H3_INTERNAL_ERROR`) |
| `tcp_ws_keepalive_secs`              | `60`               | с     | период WS Ping на простаивающих VLESS-over-WS TCP-сессиях (`0` отключает; SS-over-WS игнорирует) |
| `tcp_ws_standby_keepalive_secs`      | `20`               | с     | период WS Ping на warm-standby TCP-сокетах (`0` отключает)                                       |
| `tcp_active_keepalive_secs`          | `20`               | с     | период SS2022 0-байтного keepalive на активных SOCKS TCP-сессиях (`0` отключает; SS1 игнорирует) |
| `tcp_mid_session_retry_buffer_bytes` | `262144`           | bytes | размер ring-буфера на сессию для Ack-Prefix mid-session retry (`0` отключает retry; см. раздел «Mid-session retry» ниже) |
| `tcp_mid_session_retry_budget`       | `1`                | int   | максимум попыток redial mid-session на одну сессию (`0` отключает retry — эквивалент `tcp_mid_session_retry_buffer_bytes = 0`) |
| `tcp_mid_session_retry_overflow_policy` | `"soft"`        | enum  | поведение при чанке больше cap'а ring-буфера: `"soft"` (дефолт) держит сессию живой и отдаёт `failed_replay` на будущих ретраях; `"hard"` сразу обрывает сессию, чтобы гарантировать ретраебельность остальных |
| `tcp_mid_session_retry_consume_timeout_secs` | `5`            | с     | верхний предел ожидания v1 Ack-Prefix control frame от сервера при resume hit; защищает pinned relay от молчащего/сломанного сервера |
| `tcp_symmetric_replay_enabled`       | `true`             | bool  | opt-in в v2 Symmetric Downlink Replay протокол на retry-redial'ах; `false` подавляет v2-advertise без отключения v1.x retry (например, на время постепенного раскатывания серверной стороны) |
| `tcp_symmetric_replay_max_bytes`     | `1048576`          | байт  | жёсткий cap на принимаемый v2 `replay_len` от сервера; ответы выше этого валят сессию — защита от вредоносного пира, индуцирующего unbounded buffering |
| `tun_suppress_icmp_reply_when_down`  | `false`            | bool  | перестать отвечать на ICMP echo (ping) на TUN для destination'ов, маршрутизируемых в эту группу, пока в группе нет ни одного здорового uplink'а ни по одному транспорту — превращает ping через туннель в liveness-сигнал для внешних watchdog'ов. Ответы также подавлены после старта, пока первая проба (или первый успешный flow) не подтвердит uplink |
| `bypass_when_down`                   | `false`            | bool  | байпасс туннеля, пока в группе нет ни одного здорового uplink'а: трафик, маршрутизируемый в эту группу, уходит `direct` (через сетевой стек хоста, с `direct_fwmark`) вместо отказа на мёртвой группе и возвращается в туннель, как только любой uplink оживает. См. «Байпасс полностью упавшей группы» ниже |
| `vless_udp_max_sessions`             | `256`              | int   | жёсткий лимит на одновременные VLESS UDP-сессии (LRU-вытеснение при переполнении)                |
| `vless_udp_session_idle_secs`        | `60`               | с     | вытеснять VLESS UDP-сессии, простаивавшие дольше этого (`0` отключает вытеснение)                |
| `vless_udp_janitor_interval_secs`    | `15`               | с     | как часто janitor сканирует idle-сессии VLESS UDP                                                |
| `reselect_at`                        | не задано (выкл.)  | list  | wall-clock слоты `"HH:MM"` локального времени для планового взвешенного перевыбора строгого активного аплинка (`active_passive` с `global`/`per_uplink`) или закреплённого выходного хоста (`active_active` с `single_exit`); взаимоисключимо с `reselect_interval`. См. «Плановый перевыбор» ниже |
| `reselect_interval`                  | не задано (выкл.)  | duration | эквивалент `reselect_at` фиксированным периодом (`"90m"`, `"1h30m"`; целое число читается как секунды, поэтому пишите суффикс единицы); минимум `60s`; взаимоисключимо с `reselect_at` |
| `reselect_sync`                      | `false`            | bool  | выводить порядок планового перевыбора детерминированно из имени группы, имён аплинков, локального дня и индекса слота — чтобы независимые узлы с одинаковым конфигом группы выбирали один и тот же аплинк без всякой координации. Требует `reselect_at`. См. «Синхронный перевыбор» ниже |

Для OWF TCP ограничение H3 → H2 действует всё настроенное окно даже при успешных пробах H3. Возобновляемые TCP-сессии тоже используют текущий носитель с учётом ограничения. Параметр `mode_downgrade_secs = 180` задаёт базовое окно в три минуты.

Периоды keepalive выше (`warm_probe_keepalive_secs`, `udp_ws_keepalive_secs`, `tcp_ws_keepalive_secs`, `tcp_ws_standby_keepalive_secs`, `tcp_active_keepalive_secs`) — верхние границы: каждый промежуток выбирается заново в пределах 70–100 % заданного значения, поэтому keepalive на простаивающем соединении не идут с постоянным периодом. То же относится к циклу проб (`[probe] interval_secs`).

Источник дефолтов:
[`src/config/load/balancing.rs`](../src/config/load/balancing.rs); дефолты
`vless_udp_*` — `VlessUdpMuxLimits::default()` в
[`crates/outline-transport/src/vless/udp_mux_core.rs`](../../../crates/outline-transport/src/vless/udp_mux_core.rs).

Шпаргалка по `routing_scope`:

- `per_flow` — дефолт. Каждая новая SOCKS/TUN-сессия
  выбирает аплинк по весу, RTT EWMA и текущим штрафам; существующие
  сессии остаются на своём аплинке весь поток, поэтому сбой одного
  аплинка задевает только закреплённые за ним сессии.
- `per_uplink` — потоки с общим `(host, port)` назначаются на один
  аплинк на `sticky_ttl_secs`. Используйте, когда origin чувствителен к
  смене source IP (анти-фрод, sticky session cookies, привязанные к
  клиентскому IP).
- `per_client` — закрепляет каждого входящего клиента за одним
  выбранным балансировщиком аплинком на `sticky_ttl_secs` (обновляется,
  пока клиент активен), ключуясь по source IP клиента: peer IP SOCKS5
  или IP LAN-устройства за TUN-роутером. Разные клиенты распределяются
  по аплинкам, но любой отдельный клиент держит стабильный egress, а не
  размазывается потоками по всем — аналог `per_flow`, только по source
  IP. При деградации закреплённого аплинка клиент уходит в failover на
  другой. Только `active_active` (в `active_passive` ведёт себя как
  `per_flow`). Клиенты без определимого source IP сводятся к одному
  общему ключу.
- `global` — ровно один аплинк `active` на весь инстанс; failover
  гейтится `hysteresis_ms` + `failure_cooldown_secs`. Используйте на
  устройствах, у которых должен быть один egress (роутеры, домашний
  шлюз).

Взаимодействие mode × scope:

- `active_active` + `per_flow` — единственная комбинация, реально
  использующая взвешенное распределение на уровне отдельных сессий.
- `active_active` + `per_client` — то же взвешенное распределение, но на
  уровне клиентов: каждый клиент садится на один аплинк и остаётся на
  нём, поэтому его egress IP стабилен для всех его потоков.
- `active_passive` + `global` — классический primary/backup: один
  аплинк несёт всё, остальные ждут.
- `active_passive` + `per_flow` допустимо, но смысл скуднее: пассивные
  аплинки работают только как failover-цели, не как взвешенные
  «соседи».

Принудительная реселекция в `active_passive`:

При смене активного аплинка (probe-failover, ручной control-plane
switch, решение `auto_failback`) прокси разрывает сессии, привязанные к ставшему пассивным
аплинку, чтобы трафик не выходил через два egress одновременно — у разных аплинков обычно разные egress IP, и оставление
in-flight сессии на старом аплинке ломало бы любую source-IP-
зависимую логику на destination.

- SOCKS5 TCP: watcher pinned-relay видит switch и принудительно
  закрывает клиентский сокет с TCP RST (`SO_LINGER {l_onoff=1,
  l_linger=0}` + drop). Приложение видит hard reset и переподключается
  через новый активный аплинк. Счётчик:
  `outline_ws_socks_tcp_strict_aborts_total{reason="global_switch"}`.
- SOCKS5 UDP: per-group downlink-loop подписан на тот же сигнал и
  атомарно подменяет transport на switch
  (`reconcile_global_udp_transport`); клиент не видит L4-close (у UDP
  его нет), но следующий датаграмма уже идёт через новый аплинк.
- TUN TCP: симметрично SOCKS5, но на L3 — TUN engine отправляет
  `RST+ACK` сегмент в kernel-TCP приложения. Метрика:
  `outline_ws_tun_tcp_events_total{event="global_switch"}`.

Поведение включается фактом запуска в `active_passive` (любой scope);
`active_active` не затрагивается — там нет понятия «единственного
активного аплинка», от которого можно «отклониться», поэтому strict-
abort watcher не срабатывает. Кому нужна посессионная миграция без
abort — оставайтесь на `active_active` + `per_flow`.

### Soft switch: миграция вместо RST

На кластерной группе
(`shared_resume = true`, т. е. аплинки — это edge'ы одного серверного
mesh-`[cluster]`) операторский *soft*-switch мигрирует живые SOCKS5
TCP-сессии на новый активный аплинк, а не рвёт их. Pinned-relay watcher
при переключении передайливает новый активный edge с групповым
`X-Outline-Resume` id и реплеит недоставленный uplink-хвост (а под v2 —
и downlink-суффикс), поэтому сессия продолжается без reset'а на стороне
клиента — сервер переприкрепляет припаркованный upstream через
mesh-релей. Откат к жёсткому RST-teardown выше — когда switch был
операторским *сливом*, группа не кластерная, mid-session retry выключен
(нет replay-ринга), новый активный аплинк не WS-семейства, либо
resume-редайл провалился.

Гейт — опубликованный `SwitchIntent` (`try_soft_switch_migrate` в
`pinned_relay.rs` читает `snapshot.intent`), а не то, какой механизм
вызвал переключение. Три значения:

| Намерение | Кем ставится | Живые сессии |
| --- | --- | --- |
| `OperatorHard` | `/control/activate {"soft":false}`, жёсткий плановый reselect, любой soft-запрос, зажатый вне кластера | RST |
| `OperatorSoft` | `/control/activate {"soft":true}` на кластерной группе | мигрируют |
| `Failover` | failover по пробе/runtime, auto-failback, carrier-degraded failover, loss-driven failover, начальный выбор | мигрируют на кластере |

Рвёт сессии только операторский слив, и по конкретной причине: под
mesh мигрировавшая сессия релеится обратно на свой *home* — на тот
самый узел, который сливают, — так что миграция сорвала бы слив.
Health-failover — не это решение: никто не выбирал завершать эти
сессии, а аплинк, с которого ушёл указатель, обычно как раз нездоров —
и именно тогда resume стоит попытки: запаркованный upstream живёт на
*сервере*, и mesh достаёт до него с нового edge, минуя сломанный путь
клиента к старому. (Пока значение было булевым, любой машинный
перевыбор публиковал `soft = false` и был неотличим от слива — поэтому
массовая смерть носителей сбрасывала все оставшиеся не у дел сессии,
опережая их собственную миграцию по смерти носителя.)
В дашборде `outline-ui` рядом с кнопкой Activate (hard switch)
на кластерных группах есть кнопка Soft switch (cluster resume) (только при
`cluster_resume_enabled`); она шлёт `soft: true`, который доходит до
`/control/activate`, а поле `soft` в ответе сообщает, была ли миграция
применена или сведена к жёсткому переключению.

### Cross-node миграция UDP

При `shared_resume` UDP тоже делит групповой
resume-scope (раньше он был закреплён per-uplink, чтобы обойти тогда-сломанную
ветку релея). Поэтому soft-switch — и любая переселекция UDP-wire — удерживает
живой UDP-поток на его исходном home, а не переустанавливает его на новом edge:

- SS-UDP прогоняет все назначения через один id с ключом `<group>#udp`.
  Новый edge декодирует home-shard из id и релеит датаграммный носитель на
  home, который переприкрепляет припаркованную NAT-запись — один upstream
  source port переживает переключение.
- VLESS-UDP разворачивает один uplink в множество одно-назначенческих
  сессий, поэтому хранит durable per-target id с ключом `<group>#<target>`.
  Каждый target мигрирует независимо: свежий mux, который менеджер строит для
  нового edge, повторно предъявляет shard-несущий id этого target'а, и home
  ресумит припаркованный per-target сокет. На home VLESS-UDP едет по VLESS-TCP
  mesh-носителю, поэтому отдельного kind для UDP-носителя нет.

Эти ключи именуют слот, и владелец слота важен не меньше самого ключа.
У каждого владельца носителя слот свой (`UdpResumeStore::Private`): один на
туннельный TUN UDP-флоу, один на SOCKS5 UDP-ассоциацию. Процессные кэши, в
которых слоты жили раньше, корректны только там, где на scope существует один
носитель, — SOCKS этому *почти* удовлетворяет, а TUN нет, потому что
дозванивается по одному носителю на флоу. Общий слот означал, что свежий флоу
предъявляет то, что запарковал последний закрывшийся, а попадание по нему —
это не промах resume, а попадание в чужую сессию: сервер перенаправляет
NAT-записи того флоу на этот носитель, а TUN-reader переисточивает каждый ответ
со своего собственного remote, и трафик пира одного флоу приезжал клиенту под
адресом другого.

Дозвону на обоих ingress'ах предшествует закрытие старого носителя. Сервер
паркует датаграммную сессию только после закрытия её стрима, поэтому дозвон,
ушедший раньше, искал бы id против ещё живой сессии, получил бы `miss-unknown`
и свежий upstream на свежем исходящем порту — весь смысл миграции терялся бы на
одном лишь порядке действий.

При `warm_standby_udp > 0` SS-UDP проверяет наличие `SessionId` в своём
`UdpResumeStore` *до* обращения к тёплому пулу. Прогретый сокет в пуле уже
завершил HTTP/H3 upgrade с пустым `X-Outline-Resume` и держит свежий ID от
целевого сервера, поэтому выдача такого сокета мигрирующей или
переподключающейся сессии перезаписала бы её домашний ID и оборвала бы
resume-непрерывность. Если сохранённый ID есть, SS-UDP намеренно обходит пул
(не расходуя прогретый носитель и не записывая
`outline_ws_warm_standby_acquire_total{outcome="miss"}`) и дозванивается по
требованию с заголовком `X-Outline-Resume`. Новые потоки без сохранённого ID
по-прежнему берут 0-RTT носитель из пула и сохраняют выданный сервером
`X-Outline-Session` в свой приватный `UdpResumeStore` для последующих миграций.

Вне кластера (`shared_resume = false`) UDP остаётся per-uplink, и каждый wire
резолвится локально — как и раньше: общий UDP-id между несвязанными home лишь
промахивался бы.

### Плановый перевыбор (`reselect_at` / `reselect_interval`)

Независимо от failover, группа в режиме `active_passive` может по расписанию
ротировать свой строгий активный аплинк — уводя трафик с рабочего
аплинка по таймеру, а не только при сбое:

```toml
# reselect_at = ["03:00", "10:10"]   # wall-clock слоты, локальное время системы
# reselect_interval = "10h"          # ...или фиксированный период ("90m", "1h30m"); минимум 60s
```

- `reselect_interval` использует тот же `parse_human_duration`, что и
  `shuffle_timer`: целое число (например, `"300"`) по-прежнему читается
  как секунды, но для этого ключа пишите суффикс единицы:
  опечатка на один символ (`"10"` вместо `"10h"`) это ровно тот случай,
  который ловит нижний порог 60 с ниже, а вот целое число, случайно
  оказавшееся выше порога (например, `"600"`, задуманное как `"600m"`),
  этот порог не поймает.
- Взаимоисключимы, и оба требуют либо `mode = "active_passive"` с
  `routing_scope = "global"` или `"per_uplink"`, либо `mode = "active_active"`
  с `shared_resume = true` и `single_exit = true` (загрузчик конфига отвергает
  любую другую комбинацию). В `active_passive` перевыбор двигает строгий
  активный слот; в `active_active` + `single_exit` он ротирует закреплённый
  выходной хост (исключая все аплинки с текущим `primary_host` выхода, если
  доступен другой здоровый хост) без сброса активных сессий.
- Выбор — это принудительная ротация. Текущий активный аплинк всегда
  исключается, поэтому каждый тик реально двигает слот (кроме исхода
  `no_candidate` ниже) — гарантированно, а не «может быть». Среди оставшихся
  аплинков, которые административно включены, здоровы и не в
  `failure_cooldown_secs`, один выбирается с вероятностью, пропорциональной
  `penalty_weight × weight` — тот же скор с затухающим штрафом за сбои,
  что использует `health_weighted_selection` в других местах, — с полом
  `health_weight_floor`, чтобы у оштрафованного сейчас аплинка сохранялась
  небольшая вероятность, а не постоянный пропуск. Если ни один кандидат не
  подходит (группа с одним аплинком, либо все остальные аплинки упали,
  выключены или в cooldown'е), тик — no-op (`outcome = "no_candidate"`).
- `routing_scope = "per_uplink"` тянет TCP и UDP независимо — слот
  каждого транспорта гейтится по здоровью/cooldown/штрафу именно этого
  транспорта и исключает только его собственный текущий активный аплинк,
  поэтому по итогам одного тика TCP и UDP законно могут оказаться на
  разных аплинках.
- Расписание. Записи `reselect_at` — это локальные слоты `"HH:MM"`,
  которые загрузчик конфига парсит, сортирует и дедуплицирует.
  Wall-clock цикл опрашивает состояние каждые 30 с и считает слот
  наступившим на протяжении примерно 90 с *после* настроенного времени —
  и никогда раньше; слот, полностью проспанный (suspend хоста, зависший
  процесс), при позднем обнаружении пропускается, а не срабатывает
  задним числом. Этот же цикл засеивает защиту «уже сработало сегодня»
  от часов в момент запуска, поэтому рестарт процесса или hot-apply,
  попавший внутрь окна допуска слота, считает этот слот уже обработанным
  вместо повторного срабатывания. У слота, настроенного в пределах этого
  ~90-секундного окна от локальной полуночи, эффективное окно усекается
  на границе суток вместо переноса в следующие — избегайте настраивать
  слоты так близко к полуночи, если важно полное окно. `reselect_interval`
  устроен иначе и проще: это обычный монотонный sleep-цикл, отсчитываемый
  от старта процесса (или последнего hot-apply через `/control/apply`),
  не связанный с wall-clock временем и без собственной защиты «уже
  сработало» — рестарт или hot-apply обнуляет отсчёт, поэтому следующий
  перевыбор всегда наступает ровно через полный `interval`, отсчитанный
  от момента самого рестарта, не раньше. По сравнению с расписанием,
  которое сложилось бы без рестарта, это может только отодвинуть
  срабатывание позже — на срок вплоть до почти целого лишнего
  `interval` (худший случай: рестарт происходит за миг до того, как
  должен был наступить тик невозмущённого расписания), — но никогда не
  приближает срабатывание.
- Soft switch. Плановая или ручная ротация запрашивает soft
  (сохраняющее resume) переключение — так же, как автоматический
  carrier-degraded failover; на группе без `shared_resume` оно клампится
  до жёсткого, как и `/control/activate`/`/control/reselect`. См. «Soft
  switch» выше.
- Накопленное состояние не сбрасывается. В отличие от чистого сброса,
  который выполняет ручной операторский switch через `/control/activate`,
  плановый или ручной перевыбор оставляет накопленное здоровье/RTT-EWMA/
  штраф-состояние каждого аплинка нетронутым — двигается только активный
  слот.
- Ручной триггер. `POST /control/reselect` выполняет тот же
  взвешенный выбор по требованию («reselect now»), вне расписания — форму
  запроса/ответа см. в справочнике control-plane README.
- Взаимодействие с `auto_failback = true`. `auto_failback` двигает
  активный слот только «вверх»: с probe-здорового активного на кандидата
  со строго большим `weight` (либо равным весом и меньшим индексом в
  конфиге), и только после того, как этот кандидат остаётся
  probe-здоровым `probe.min_failures` подряд успешных циклов пробы —
  иначе он no-op, пока активный остаётся здоровым. У планового перевыбора
  такого приоритетного правила нет: это чистый взвешенный выбор, поэтому
  он может приземлиться на аплинк с *меньшим* весом, чем тот, что
  заменил. Если так и случилось, а `auto_failback = true`, следующая же
  серия подряд здоровых проб на более весомом аплинке запускает failback,
  который молча откатывает плановое перемещение — группа возвращается на
  более весомый аплинк по расписанию `auto_failback`, а не по
  расписанию, настроенному для планового перевыбора. Если плановый
  перевыбор должен реально удерживаться до следующего слота — задайте
  всем аплинкам группы одинаковый `weight`, либо держите `auto_failback`
  выключенным (дефолт), если полагаетесь на эту функцию.
- Метрика: `outline_ws_uplink_reselect_total{group,outcome}` —
  `outcome` равен `switched` (слот сдвинулся), `no_candidate` (кроме
  текущего активного ничего не подошло) либо `skipped` (группа не в
  `active_passive` или без единого строгого активного слота для
  ротации).

### Синхронный перевыбор (`reselect_sync`)

```toml
[[uplink_group]]
name = "main"
mode = "active_passive"
reselect_at = ["03:20"]
reselect_sync = true
```

Два узла, обслуживающих одних и тех же пользователей (например, пара клонов за
одним именем), по умолчанию ротируются независимо: каждый берёт сид розыгрыша
у ОС, поэтому уже после первого слота они сидят на разных аплинках, и клиенты
выходят с разных адресов. `reselect_sync` заменяет розыгрыш функцией от данных,
которые есть у обоих: имя группы, имена аплинков, локальный календарный день и
индекс слота хешируются (BLAKE3) в сид, а он превращается в полный порядок
предпочтения, взвешенный ТОЛЬКО сконфигурированным `weight`. Активным
становится первый элемент этого порядка, здоровый на данном узле.

- Без координации. Между узлами ничего не передаётся; смерть соседа
  никак не влияет на выбор этого узла.
- Здоровье остаётся локальным. Узел, у которого нога умерла, уходит с
  неё сразу и сам. Если отказ видит только один из двух — они разъедутся до
  следующего слота: внутрисуточного схождения нет.
- Ротация сохраняется за счёт исключения *детерминированного* победителя
  предыдущего слота (он считается так же, без фильтра по здоровью, поэтому
  все узлы исключают один и тот же аплинк). Исключение снимается, если из-за
  него не осталось бы ни одного здорового кандидата: сойтись на единственной
  живой ноге важнее.
- Локальные штрафы намеренно не участвуют в порядке — они у каждого узла
  свои и свели бы общий сид на нет. На обычный failover это не влияет: его
  флаг не трогает.
- Старт следует слоту, а не сохранённому состоянию. Перезапущенный узел
  оказывается там же, где только что запущенный, а не возвращается на ногу,
  на которой его остановили: она может быть следом одностороннего failover,
  за которым сосед не пошёл. При старте сначала прогоняется проба, затем
  применяется решение слота.
- `POST /control/reselect` становится идемпотентным внутри слота: он
  переприменяет решение слота (`outcome = "skipped"`, если узел уже стоит
  правильно), а не разыгрывает новое. Нажать его на обоих узлах — самый
  быстрый способ свести их, не дожидаясь следующего слота.

Требования и оговорки: `reselect_at` обязателен — `reselect_interval`
срабатывает относительно старта каждого процесса и согласоваться между узлами
не может, поэтому загрузчик отвергает такую комбинацию. Все узлы одного домена
синхронизации обязаны быть в одной таймзоне: слоты и ключ дня — локальное
время. Список аплинков входит в сид, поэтому лишняя нога на одном узле не
меняет общее решение пары, а переводит этот узел в другой домен синхронизации.
Наконец, порядок выводится из конфигурации, а не из секретов: он воспроизводим
любым, кто знает имена группы и аплинков.

### Байпасс полностью упавшей группы (`bypass_when_down`)

- При `bypass_when_down = true` на группе любой поток или датаграмма,
  чей маршрут резолвится в эту группу, диспатчится `direct` — через
  сетевой стек хоста, ровно как маршрут `via = "direct"` — пока в
  группе нет ни одного здорового uplink'а. Решение переоценивается
  вживую (на каждый TCP-dial, каждую UDP-датаграмму, каждый TUN-flow),
  поэтому трафик возвращается в туннель, как только любой uplink
  группы оживает.
- Критерий здоровья совпадает с существующим route-fallback-решением:
  на SOCKS5-пути он per-transport (`has_any_healthy` по TCP или UDP
  соответственно — группа со здоровым TCP продолжает туннелировать
  TCP, даже если её UDP-сторона полностью лежит), на TUN-пути группа
  должна лежать по обоим транспортам — так же, как у
  `tun_suppress_icmp_reply_when_down`.
- Приоритет: явный `fallback_via` / `fallback_direct` / `fallback_drop`
  на совпавшем правиле `[[route]]` выигрывает. Байпасс затем всё равно
  применяется к группе, в которую привёл fallback (на один уровень
  вглубь), если та тоже включила опцию и лежит. Маршруты без явного
  fallback'а — включая неявный диспатч «всё в дефолтную группу» при
  отсутствии `[[route]]` — получают байпасс напрямую.
- На TUN-хостах (и SOCKS5-хостах, где TUN держит default route)
  задайте `direct_fwmark` и парное `ip rule … lookup …`, чтобы
  байпасс-сокеты выходили из TUN routing loop; на Linux при
  отсутствующей комбинации старт пишет предупреждение. В сочетании с
  `tun_suppress_icmp_reply_when_down` ping'и продолжают отвечаться,
  пока байпасс активен — путь жив, но не туннелирован.
- Замечание: сразу после старта у группы ещё нет вердикта проб, и она
  считается лежащей, поэтому первые мгновения трафик может идти
  direct, пока первая проба (или первый успешный flow) не подтвердит
  uplink. Байпасс-трафик виден в метриках под группой `direct`, как и
  любой policy-direct трафик.
- Наблюдаемость: дашборд `outline-ui` показывает чип в заголовке группы —
  `bypass armed`, пока у каждого транспорта ещё есть здоровый
  uplink, и `bypass: direct`, пока байпасс активен. Состояние
  экспортируется как `outline_ws_group_bypass_active{group,
  transport}` (`1` = идёт direct, `0` = туннелируется; серии есть
  только у opted-in групп) и едет через `/control/topology` полями
  группы `bypass_when_down` / `bypass_active_tcp` /
  `bypass_active_udp` (опускаются, пока `false`). В поставляемом
  Grafana-дашборде — парная stat-панель и таймлайн в секции Routing
  Policy. Пример алерта:
  `max by (group) (outline_ws_group_bypass_active) == 1`.

### Mid-session retry (Ack-Prefix Protocol v1)

- Когда у запинённой SOCKS TCP-сессии mid-stream обрывается upstream
  транспорт (H3 APPLICATION_CLOSE, NAT eviction, server-initiated
  reset и т. п.), relay может прозрачно сделать одну попытку
  re-dial на тот же SS-WS аплинк. Новый dial объявляет
  `X-Outline-Resume-Ack-Prefix: 1`; сервер `outline-server` с
  включённой фичей шлёт 14-байтный control-frame на resume-hit, в
  котором сообщает точный байтовый offset upstream-байт, которые
  он успел отправить наверх. Клиент replay'ит хвост из своего
  uplink-буфера от этого offset'а — upstream видит каждый байт
  ровно один раз.
- `tcp_mid_session_retry_buffer_bytes` задаёт лимит ring-буфера на
  сессию. Дефолт `262144` (256 KiB); при N параллельных сессиях
  худший случай — N × 256 KiB. `0` полностью отключает
  retry (буфер вообще не аллоцируется).
- `tcp_mid_session_retry_budget` ограничивает число попыток redial
  на сессию. Дефолт `1`. Каждая попытка стоит одного
  полного replay'а буфера даже при persistent failure. `0` полностью
  отключает retry (то же, что и `buffer_bytes = 0`).
- `tcp_mid_session_retry_overflow_policy` определяет, что
  происходит если один uplink-чанк больше
  `tcp_mid_session_retry_buffer_bytes`. Такой чанк сам по себе
  нельзя реплейнуть, и retry-контракт сессии с этого момента
  необратимо нарушен. `"soft"` (дефолт) — поднимет метрику
  `outcome="buffer_overflow"`, отправит чанк дальше и продолжит;
  будущие retry на этой сессии вернут `failed_replay`. `"hard"`
  сразу убивает сессию. Бери `"hard"` когда retry-корректность
  для всего деплоя важнее жизни одной outlier-сессии (например,
  интерактивные RPC, где порванный replay испортит state); бери
  `"soft"` (дефолт) для типичного веб-трафика, где живучесть
  сессии — пользовательски видимая метрика.
- `tcp_mid_session_retry_consume_timeout_secs` ограничивает время
  ожидания v1 Ack-Prefix control frame от сервера при успешном
  resume-hit. Сервер шлёт его сразу же; таймаут нужен, чтобы
  сломанная сетевая дорожка или misbehaving сервер не остановили
  pinned relay незаметно. Дефолт `5`.
- v1 sweet spot — HTTP request bodies, идемпотентные RPC. НЕ для
  SSH-подобных downlink-heavy сессий *сама по себе*: v1 не
  replay'ит downlink-направление. Этот gap закрывает протокол v2
  Symmetric Downlink Replay (см. ниже).
- Гейт — `transport = "ss"` или `"vless"` (`retry_eligible` в
  `pinned_relay.rs`), на любом носителе этих транспортов. Других
  транспортов нет, поэтому при ненулевых буфере и бюджете гейт
  проходит любой аплинк.
- Redial идёт на wire, который менеджер сейчас считает активным
  для этого транспорта (`active_wire`), а не безусловно на primary.
  Если ранее dial-loop уже сдвинул `active_wire` на fallback из-за
  поломки primary, retry дёргает именно этот fallback (с тем же
  Ack-Prefix / Symmetric Downlink Replay capability'и, что и primary),
  вместо того чтобы вслепую долбить мёртвый primary URL и накапливать
  runtime-failure стрик на родительский uplink.
- Outcome'ы экспортируются в метрику
  `outline_ws_uplink_mid_session_retries_total{outcome}` со
  значениями `outcome ∈ {success, failed_redial, failed_replay,
  buffer_overflow, downlink_truncated}`. Wire-формат — в
  [`bins/outline-server/docs/SESSION-RESUMPTION.ru.md`](../../outline-server/docs/SESSION-RESUMPTION.ru.md),
  раздел про Ack-Prefix Protocol (v1).

### Symmetric Downlink Replay (v2)

- Опциональное opt-in расширение поверх v1.x. Закрывает
  byte-loss gap в downstream-направлении (server→client),
  который v1 оставляет открытым: байты, которые сервер эмитнул
  в WebSocket, но клиент никогда не наблюдал до того как нижний
  TCP умер, replay'ятся на следующем resume-hit'е, в порядке,
  ДО того как пойдут свежие upstream-байты. Обязателен для SSH
  и других протоколов, рассматривающих байтовый поток как
  единый упорядоченный лог; для протоколов с собственным
  application-layer retry (HTTP request bodies, идемпотентные
  RPC) можно оставить выключенным и полагаться только на v1.
- Wire-side: клиент анонсирует
  `X-Outline-Resume-Symmetric-Replay: 1` И сообщает свой
  текущий `client_acked_offset` через
  `X-Outline-Resume-Down-Acked: <decimal>`. Сервер эмитит
  14-байтный control frame `"ORDR"` + replay payload (байты
  `[client_acked_offset, total_sent_downlink)`) сразу после v1
  кадра `"ORSM"` на resume-hit'е. Сервер гейтит v2 на
  (a) v1 тоже договорён и (b) его конфиг
  `[session_resumption].downlink_buffer_bytes > 0` (default `0`
  = выключено). Полная спека — раздел про Symmetric Downlink
  Replay (v2) того же `SESSION-RESUMPTION.ru.md`.
- `tcp_symmetric_replay_enabled` (default `true`) —
  операторский переключатель. Capability активен в runtime
  только когда (a) v1.x retry включён
  (`tcp_mid_session_retry_buffer_bytes > 0` И
  `tcp_mid_session_retry_budget > 0`), (b) этот knob включён,
  (c) сервер эхо'ит обе capability'и. `false` подавляет
  v2-advertise без отключения v1.x.
- `tcp_symmetric_replay_max_bytes` (default `1048576` = 1 MiB) —
  жёсткий cap на v2 `replay_len`, который клиент примет от
  сервера. Ответы выше этого валят сессию — защита от
  вредоносного пира, индуцирующего unbounded buffering. Сервер с
  `downlink_buffer_bytes` меньше 1 MiB этот cap не задевает.
- Политика truncation: когда сервер выставляет
  `REPLAY_TRUNCATED` (его ring проехал за client-reported
  offset, например очень долгая парковка или очень маленький
  серверный буфер), клиент уважает
  `tcp_mid_session_retry_overflow_policy`: `"soft"` продолжает
  сессию под irrecoverable downstream gap и инкрементирует
  `outline_ws_uplink_mid_session_retries_total{outcome="downlink_truncated"}`;
  `"hard"` обрывает сессию сразу. Используйте то же значение,
  что и для v1 buffer-overflow, чтобы политика была
  консистентной.
- Тот же гейт допуска, что у v1.

### Старение замеров RTT

Замер RTT ранжировал аплинк вечно, каким бы старым он
ни был. Для любой ноги, кроме primary, это самоподдерживающаяся ловушка:
плохой score не даёт балансировщику отправить аплинку трафик, а именно
трафик породил бы новый замер. 10 августа 2026 года узел, которому починили
MTU несколькими часами раньше, всё ещё ранжировался по сэмплу 4,18 с,
снятому в момент поломки: базовая латентность всё это время пробивалась как
0,253 с, потери носителя не измерялись вовсе, а отдельный клиент,
закреплённый ровно на том же носителе, показывал 0,199 с. Лечилось только
удалением аплинка из конфига и повторным apply — потому что именно это
создаёт пустые слоты.

#### Что стареет

EWMA RTT каждой ноги несёт момент последнего изменения. При
ранжировании слот сохраняет вес `0.5^(возраст / rtt_ewma_halflife_secs)`, а
остаток веса уходит следующему звену той же цепочки, которую ранжирование
обходит и сейчас: слот активной ноги, затем EWMA primary, затем последний
probe-сэмпл. После четырёх периодов полураспада слот перестаёт считаться
измеренным вовсе.

#### Чего затухание не делает

Оно никогда не делает аплинк лучше, чем
что-либо реально про него измеренное: устаревший слот затухает к другому
*замеру*, а не к нулю, и слот, за которым в цепочке ничего нет, сохраняет
полный вес независимо от возраста — выбросить его значило бы убрать аплинк
из ранжирования, а это заявление куда сильнее, чем «число старое». Только
что отказавший носитель по-прежнему прижат механизмами, которые по этой
кривой не затухают вовсе: per-wire штрафом за живучесть
(`health_weighted_selection`) и надбавкой к штрафу от окна carrier-descent.
Свежие плохие сэмплы, как и раньше, входят немедленно и с полным весом —
через EWMA.

#### Refresh-проба

Одно только затухание решало бы по предположению, а не по
измерению, поэтому, как только слоту активной ноги исполняется один период
полураспада, проба по fallback-ноге (раньше она запускалась только при
провале primary-пробы) отрабатывает и на этом цикле. Это не более одного
лишнего хендшейка на мультиwire-аплинк за период полураспада; частота
задаётся `rtt_ewma_halflife_secs`, а не `probe.interval`, поэтому уплотнение
расписания проб их не размножает. Аплинки без fallback'ов за это не платят
вовсе — слот primary освежает обычная проба на каждом цикле.

#### Метрики возраста RTT

| серия | смысл |
| ----- | ----- |
| `outline_ws_uplink_active_wire_rtt_ewma_seconds` | что измерено на ноге, несущей трафик; отсутствует, когда слот истёк |
| `outline_ws_uplink_active_wire_rtt_age_seconds`  | сколько этому замеру лет |
| `outline_ws_uplink_latency_inflated_seconds`     | по чему ранжирование действительно решает — после инфляции от потерь и взвешивания по возрасту |

Расхождение первой строки с третьей имеет две причины, и различает их
возраст: большой возраст означает, что ранжирование почти перестало верить
слоту, малый — что свежий замер раздувают потери носителя.
`rtt_ewma_halflife_secs = 0` отключает и затухание, и refresh-пробу, возвращая
поведение до 1.6, где первое звено с любым значением выигрывает безоговорочно.

### Потери носителя в выборе аплинка

Выбор ранжирует аплинки по RTT — а RTT сам по себе
слеп к потерям. 2026-08-02 шлюз просидел шесть с половиной часов на
аплинке, чей путь ронял пакеты, пока его RTT держался ровным EWMA
0.21–0.32 с, лучшим скором в группе, `health = 1` на каждом цикле пробы,
а счётчик runtime-провалов не сдвинулся ни разу. Ничего из того, на что
смотрел выбор, потерь не видело. Эта фича измеряет потери прямо на
носителе (сокете носителя) и позволяет им умножать латентность, по
которой ранжирует выбор. По умолчанию фича выключена: коэффициента,
подходящего любому парку, нет; см. «Выбор
`loss_latency_penalty_k`» ниже.

#### Что измеряется и где

Для wire, который сейчас несёт трафик
(primary либо активный fallback), менеджер сэмплирует OS-уровневые
счётчики потерь сокета носителя по фиксированной сетке
(`loss_sample_interval_secs`, дефолт `30s`): QUIC `PathStats`
(lost/sent пакеты) на H3/QUIC-носителе, `TCP_INFO`
(retransmits/segments-out) на TCP-носителе. Это намеренно не LAN-нога
до локального SOCKS5/TUN-клиента и не соединение пробы — проба
дозванивается по своему короткоживущему сокету и никогда не несёт
пользовательский трафик. Сэмплирование идёт по своему таймеру,
независимому от `probe.interval`: циклы пробы штатно пропускаются для
аплинка, уже несущего реальный трафик (`probe.skip_when_active`), а
дифференцирование кумулятивных счётчиков ядра в отношение требует
ровной сетки сэмплирования вне зависимости от того, прошла ли проба.

#### Только направление отправки

И QUIC-`lost_packets`, и
TCP-`tcpi_total_retrans` считают пакеты, которые отправил именно этот
узел и вынужден был признать потерянными или ретранслировать — никогда
пакеты, которые пир не смог доставить нам. Путь, лоссовый преимущественно
в направлении сервер→клиент (downlink — инцидент 2026-08-02 был про
downlink-видео), попадает в этот сигнал только косвенно, через
задержанные или потерянные ACK, раздувающие счётчик ретрансляций самого
клиента, а не как прямое измерение downlink-потерь. Держите это в уме,
калибруя `loss_latency_penalty_k` или `loss_failover_ratio` под симптом,
проявляющийся на downlink: число, которое вы настраиваете, — это «сколько
переотправил этот узел», а не «сколько потерял другой».

Пять ручек живут под `[outline.load_balancing]` (либо
per-group-эквивалентом — дефолт каждой см. в строке справочной таблицы
выше):

- `loss_latency_penalty_k` (дефолт `0.0`) — сила инфляции.
- `loss_latency_inflation_max` (дефолт `4.0`, допустимый диапазон `[1.0,
  100.0]`) — потолок множителя.
- `loss_sample_interval_secs` (дефолт `30`) — сетка сэмплирования. `0` —
  документированный выключатель: `spawn_loss_sampler_loop` тогда вообще
  не запускает таймер, носители по-прежнему регистрируют пробы, но
  ничто не сводит их в вердикт — способ выкатить проводку проб без
  цены самого цикла сэмплирования, например при поэтапной раскатке
  фичи. Не совсем бесплатно: вытеснение мёртвых/простаивающих проб
  происходит только внутри тика сэмплирования, поэтому с выключенным
  таймером каждая пара (аплинк, transport, wire) может накопить до
  `MAX_PROBES_PER_WIRE` (64) дублированных дескрипторов, прежде чем
  собственный «новейший побеждает» лимит registry начнёт вытеснять
  самые старые на следующем дозвоне. Рост ограничен этим лимитом.
- `loss_sample_min_packets` (дефолт `50`) — минимальный объём на окно, считается в пакетах, которые отправила эта сторона.
- `loss_ewma_alpha` (дефолт `0.2`) — сглаживание per-wire EWMA.

#### По умолчанию: измерять без действий

`loss_latency_penalty_k = 0.0` даёт множитель ровно `1.0`
(`LossEwma::inflation`), поэтому включение фичи с дефолтами не меняет
ничего в том, какой аплинк выбирается — начинает публиковаться только
`outline_ws_uplink_carrier_loss_ratio`. Отношение сэмплируется и
публикуется безусловно, независимо от `loss_latency_penalty_k`;
превращение его в реальный сигнал failover — осознанный второй шаг,
когда вы уже знаете, какой уровень потерь видит именно ваш парк (ниже).

#### `/control/apply` сбрасывает сигнал потерь

Registry carrier-loss у нового менеджера всегда стартует пустым — носители,
дозвоненные под предыдущим менеджером, остаются зарегистрированы там, а
не здесь. Такие носители не дают сигнала потерь, пока их не дозвонят
заново естественным образом (конец сессии, переключение wire, refill
standby), поэтому отношение, сброшенное сразу после apply,
восстанавливается за один цикл дозвона.

#### Метрики потерь

Три gauge, все с лейблами `{group, transport,
uplink}`:

- `outline_ws_uplink_carrier_loss_ratio` — сглаженное отношение потерь
  (EWMA, `loss_ewma_alpha`) для wire, несущего трафик сейчас.
- `outline_ws_uplink_carrier_loss_observed_packets` — пакеты, на
  которых основано это отношение, кумулятивно с последнего сброса
  wire (свежий дозвон либо потеря wire последнего зарегистрированного
  носителя — см. причину 4 ниже), а не с запуска процесса. Он говорит
  *как долго измеряется этот wire*, а не *насколько можно доверять
  текущему значению отношения*: отношение — это EWMA с фиксированной
  памятью примерно на последние десять засчитавшихся окон
  (`loss_ewma_alpha = 0.2`), поэтому wire с миллионом пакетов,
  накопленным за неделю, скорится по тому же объёму недавней истории,
  что и wire с тысячей пакетов за последний час. Используйте этот
  счётчик, чтобы отличить «трафика пока мало» от «измерено» (причина 1
  ниже), а не чтобы судить о том, насколько доверять текущему значению
  отношения.
- `outline_ws_uplink_latency_inflated_seconds` — латентность, по которой
  выбор реально ранжирует после свёртки carrier-loss
  (`base_latency × (1 + loss_latency_penalty_k × loss)`, зажатая
  `loss_latency_inflation_max`), рядом с уже существующим
  `outline_ws_uplink_rtt_ewma_seconds`. При дефолте поставки
  (`loss_latency_penalty_k = 0.0`) он равен обычному RTT EWMA; как
  только `k` задан, сравнение этих двух серий и показывает реально
  применяемый штраф.

Когда обе плоскости сидят на одном wire, `tcp` и `udp` — это одно и
то же измерение дважды, а не два независимых. `CarrierLossRegistry::register`
(`crates/outline-uplink/src/loss.rs`) дедуплицирует пробы по ключу
`(transport, wire, identity)` — `transport` здесь часть ключа, а не
фильтр того, что измеряется. На носителе, который реально общий для
обеих плоскостей (носители `xhttp_h3` парка: одно QUIC-соединение
обслуживает все сессии, и TCP, и UDP), один и тот же `quinn::Connection`
регистрируется дважды — один раз под `transport = "tcp"`, другой раз под
`transport = "udp"`, и каждая регистрация читает весь `PathStats` этого
соединения. Ни одна из серий сама по себе не ошибочна; пара — это один
носитель, посчитанный дважды под двумя лейблами. Применимо ли это к
конкретному аплинку в данный момент, зависит от того, сидят ли его
TCP- и UDP-плоскости на одном *носителе* — а это не тот же вопрос, что
«на одном wire». Совпадение индекса wire необходимо для дублирования,
но не достаточно: VLESS строит свой UDP-мукс на каждое назначение,
отдельно от TCP-соединений, поэтому обе плоскости могут показывать
`active_wire_index = 0` и при этом измерять два разных QUIC-соединения.
Замер на `exit-c`, когда обе плоскости были на wire 0: `tcp` показывал
19.58% потерь на 49 142 пакетах, а `udp` — 0.0038% на 144 167. Разница
в четыре порядка при одном и том же индексе wire. Верный признак —
сами значения: при дублировании обе серии совпадают пакет в пакет,
поэтому равные числа означают один носитель, а расходящиеся — два,
что бы ни показывали индексы.

Замер на парке: пакеты, засэмплированные за 2-минутный интервал на
аплинке `exit-c` (`wire tcp`/`wire udp` — это `active_wire_index` по
каждой плоскости):

```
wire tcp=0 udp=1 | pkts tcp=5133    udp=10504     different
wire tcp=0 udp=1 | pkts tcp=7506    udp=7390      different
wire tcp=3 udp=3 | pkts tcp=14455   udp=14455   ← identical
wire tcp=3 udp=3 | pkts tcp=10796   udp=10796   ← identical
wire tcp=3 udp=3 | pkts tcp=9920    udp=9920    ← identical
wire tcp=1 udp=2 | pkts tcp=50539   udp=16389     different
```

Корреляция точная: одинаковый индекс wire на обеих плоскостях — обе
серии описывают один и тот же носитель, пакет в пакет идентичны; разные
индексы wire — два разных носителя, и серии расходятся. Именно так
дублирование впервые и заметили — оператор наблюдал, как строка потерь
с лейблом `tcp` растёт синхронно с QUIC-видеотрафиком пользователя,
потому что эта строка на самом деле описывала то самое QUIC-соединение,
которое несло видео. Registry, sampler и сами метрики намеренно
оставлены как есть: аплинк, у которого обе плоскости сидят на одном
wire, — это реальная и распространённая конфигурация (дефолт для
парка), а дедупликация пары потребовала бы атрибутировать потери
«носителю», а не «плоскости» — изменение куда крупнее, чем оправдывает
эта оговорка. Читайте строку `tcp` на аплинке с общим wire как
описывающую носитель целиком, включая любой `udp`-трафик, который по
нему едет, — а не как изолированное TCP-only измерение.

Предел этой оговорки: на разных wire обе плоскости — полностью
независимые измерения. Замер несколькими минутами позже на том же
аплинке, с `tcp` на wire 0 и `udp` на wire 3:

```
udp: 463 897 packets, loss 0.56%
tcp: 117 951 packets, loss 1.30%
```

Это узел, стримящий видео по QUIC: UDP-плоскость закономерно несёт
объём примерно в четыре раза больше, чем TCP-плоскость, и оба числа
потерь действительно разные, потому что происходят от двух разных
носителей. Правило для чтения что дашборда, что `/metrics` напрямую:
сравнивайте `outline_ws_uplink_active_wire_index` обеих плоскостей,
прежде чем сравнивать их числа потерь. Совпадающий индекс wire значит
«один и тот же носитель, не считать его за две точки данных»; разный
индекс — «оба числа заслуживают доверия по отдельности».

#### Нет серии — значит не измерено, а не «потерь нет»

Есть четыре разные причины, по которым у wire в конкретный момент может не
быть серии `carrier_loss_ratio`, и ни одна из них не означает «путь
чист»:

1. Он ещё не отправил `loss_sample_min_packets` (дефолт `50`) пакетов
   в пределах одного окна сэмплирования. Этот гейт намеренный: на
   почти простаивающем носителе один потерянный пакет из десяти — это
   не «10 % потерь», это шум округления, и скормить его в EWMA значило
   бы сделать тихий аплинк катастрофически лоссовым на вид. Сверяйтесь
   с `outline_ws_uplink_carrier_loss_observed_packets`, чтобы отличить
   «трафика ещё мало» от «измерено и чисто».
2. Wire — это `xhttp_h1`. Этот носитель дозванивается двумя
   независимыми plain-сокетами — долгоживущим downlink GET и
   сериализованным uplink-POST-сокетом — вместо одного общего
   соединения, поэтому нет единого носителя, к которому можно отнести
   потери. Это семейство носителей никогда не регистрирует loss-пробу —
   так устроено изначально.
3. Wire — это VLESS-UDP. `VlessUdpSessionMux` дозванивается свежим
   носителем лениво, по назначению, в момент первой необходимости — в
   точке, где обычно регистрируется loss-проба, носителя ещё просто
   не существует.
4. Все носители wire исчезли (retired локально, либо standby, который
   перестали дозванивать) и registry это заметил — либо потому что
   носитель реально закрылся, либо потому что он простоял без трафика
   достаточно долго, чтобы быть вытесненным как stale, даже оставаясь
   технически открытым. В любом случае, как только у wire не остаётся
   зарегистрированных носителей, его вердикт сбрасывается в
   «не измерено». Без этого отношение, измеренное пока wire нёс
   реальный трафик, иначе пережило бы его бесконечно — застрявший
   штраф ровно на том standby, на который оператор хотел бы
   переключиться.

Это структурные свойства или свойства жизненного цикла этих путей, а
не повод искать неисправность. Не читайте «серии нет» на `xhttp_h1`,
VLESS-UDP wire или wire, только что потерявшем последний носитель, как
«потерь нет»: вердикт для него не публикуется.

#### Выбор `loss_latency_penalty_k`

Принципиального дефолта не существует — `0.0` это не «маленькое значение», это «выключено».
Выводите значение из чисел собственного парка, а не угадывайте:

1. Соберите `outline_ws_uplink_carrier_loss_ratio` по аплинкам группы за
   представительный период — неделя покрывает большинство суточных и
   недельных колебаний. Сравните разброс между лучшим и худшим
   аплинками; путь из инцидента 2026-08-02 держал 2–3 % потерь на
   плохом отрезке, пока здоровый аплинк той же группы мерил около нуля.
2. `k` управляет тем, сколько потерь нужно, чтобы *инфлированная*
   латентность лоссового пути пересекла *обычную* латентность чистого
   кандидата: `inflated_latency = latency × (1 + k × loss)`, зажатая
   `loss_latency_inflation_max`.
3. Разбор примера: при `k = 20` путь с RTT `210 мс` и
   измеренными `2 %` потерь получает скор
   `210 мс × (1 + 20 × 0.02) = 210 мс × 1.4 = 294 мс` — он всё ещё
   *обгоняет* чистого кандидата на `300 мс`; одних `2 %` потерь при
   таком `k` недостаточно, чтобы его сдвинуть. Пересечение наступает
   при `3 %` потерь: `210 мс × (1 + 20 × 0.03) = 210 мс × 1.6 = 336 мс`
   — это уже *проигрывает* чистому пути на `300 мс`. Если `2 %` для вас
   уже тот уровень потерь, при котором вы хотите failover, `k = 20`
   для этой пары аплинков мал — поднимайте `k`, пока пересечение не
   ляжет туда, куда говорят ваши собственные цифры.
4. Прогоните эту арифметику заново на реальных RTT и измеренных
   отношениях потерь ваших аплинков, прежде чем фиксировать значение в
   `config.toml` — важен тот разброс, что в ваших метриках, а не тот,
   что в этом примере.

`loss_latency_inflation_max` ограничивает вред одного плохого окна.
Множитель `(1 + k × loss)` зажимается этим потолком (дефолт `4.0`,
проверяется при загрузке на `[1.0, 100.0]`) перед применением, поэтому
одно катастрофическое окно сэмплирования не может увести scoring-
латентность аплинка в абсурдное значение. `loss_latency_penalty_k`
никогда не исключает лоссовый аплинк из кандидатов — только
опускает его в ранжировании. Он может быть единственным живым путём в
группе, и жёсткое исключение вывело бы его из ротации целиком вместо
того, чтобы продолжать нести трафик с пониженным приоритетом.

Опустить в ранге — не то же самое, что заставить уступить: это
`loss_failover_ratio` / `loss_failover_secs`, ниже. В `mode =
"active_active"` пониженного ранга достаточно: балансировщик заново
ранжирует кандидатов на каждом выборе, поэтому лоссовый аплинк
проигрывает больше таких выборов своим более чистым соседям. Но
реальная форма парка — `mode = "active_passive"` с `auto_failback =
false`: один аплинк *закреплён* активным, и `strict_transport_candidates`
держит его, как только проба назовёт его здоровым — `score`, а значит
и `loss_latency_penalty_k` — вне зависимости от значения — на этом
пути вообще не читается
(`crates/outline-uplink/src/manager/candidates.rs`, функция
`strict_transport_candidates`). Именно это и произошло 2026-08-02:
здоровый по пробе, с ничем не примечательным RTT, но лоссовый активный
аплинк продержал закреплённый слот шесть с половиной часов, и никакое
значение `k` его бы не сдвинуло.

### Loss-driven failover для закреплённого активного аплинка

`loss_failover_ratio` (дефолт `0.0`, выключено) и `loss_failover_secs`
(дефолт не задано, выключено) — это механизм, который заставляет
закреплённый strict-активный аплинк реально уступить из-за потерь —
аналог `carrier_degraded_failover_secs` (который реагирует на тихий
даунгрейд носителя, например `ws_h3 → ws_h2`), но для сигнала потерь.
Оба параметра должны быть заданы, чтобы проверка заработала, и каждый
отключает её независимо: `loss_failover_ratio = 0.0` (дефолт)
полностью выключает проверку, и `loss_failover_secs` не заданный (или
`0`) делает то же самое вне зависимости от отношения. Это единственная
часть всей carrier-loss-фичи, которая двигает боевой трафик без
явной просьбы оператора, поэтому — как и любой другой knob в этом
разделе — она поставляется выключенной.

#### Требует сэмплирования потерь

`loss_sample_interval_secs = 0` —
документированный выключатель для самого таймера сэмплирования потерь
(см. выше) — вообще не запускает цикл сэмплирования, поэтому эпизод
«повышено с» никогда не поддерживается, и `loss_failover_ratio` /
`loss_failover_secs` молча остаются мертвы вне зависимости от
собственных значений. Если задаёте любой из этих параметров, держите
`loss_sample_interval_secs` на дефолте (`30`) или любом другом ненулевом
значении.

#### Требует проб

Планка устойчивости кандидата,
описанная ниже (`probe.min_failures` подряд успешных проб), считается
исключительно по исходам проб. Если у группы пробы выключены (не настроен ни `[probe.ws]`,
ни `[probe.http]`, ни `[probe.dns]`, ни `[probe.tcp]`, ни `[probe.tls]`),
`consecutive_successes` никогда не уходит от `0`, поэтому ни один
кандидат никогда не преодолеет планку streak'а, и loss-driven failover
никогда не сработает — что бы ни говорили `loss_failover_ratio` /
`loss_failover_secs`. Унаследовано от `carrier_degraded_failover_secs`,
у которого то же требование по той же причине.

#### Правило решения

На каждом тике сэмплирования carrier-loss
(`loss_sample_interval_secs`) менеджер заново сверяет отношение потерь
активного wire у strict-активного аплинка с `loss_failover_ratio` и
поддерживает для аплинка непрерывную метку «повышено с»: тик, чьё
отношение строго выше порога, стартует (или продлевает) эпизод; тик на
уровне порога или ниже сбрасывает эпизод. Это отношение — то же самое
значение, сглаженное `loss_ewma_alpha`, которым эта фича скорит везде в
остальных местах, а не сырое отношение одного окна — поэтому оно не
отражает мгновенно путь, который только что стал чистым. При дефолтном
`loss_ewma_alpha = 0.2`, начиная со сглаженного `0.9`, нужно порядка
десятка с лишним подряд *засчитавшихся* чистых окон, чтобы спуститься
под порог `0.05`, а не одно; пока сглаженное отношение само не
пересечёт порог снизу, каждый тик по-прежнему читается как «повышено»,
и эпизод продолжает стареть, даже когда путь уже восстановился. Тик
заново оценивается только на *свежем* отношении — последнее
*засчитавшееся* измерение wire (набравшее `loss_sample_min_packets`)
должно укладываться в `3 × loss_sample_interval_secs` (`loss_max_staleness`). Без этой проверки
свежести wire, который один раз измерил высокие потери, а затем несёт
только лёгкий трафик ниже объёмного порога (редкие keepalive, ночное
затишье), бесконечно продолжал бы читать своё последнее, уже
неактуальное отношение как непрерывное доказательство. Эпизод «старел»
бы по измерению, которое давно перестали наблюдать, и реально
настроенная оператором длительность потерь
переставала бы значить то, что она обещает. Устаревшее или вовсе
отсутствующее отношение (например, `loss_sample_min_packets` так и не
набран) сбрасывает эпизод так же, как и сглаженно-чистый тик. Как только
этот эпизод непрерывно продержался не меньше `loss_failover_secs`,
активный уступает кандидату, который:

- здоров по пробе, равного или более высокого веса (приоритет оператора
  по-прежнему в силе — это failover, а не failback), и имеет
  `probe.min_failures` подряд успешных проб — та же планка
  устойчивости, что применяет проверка carrier-degraded. Этот пункт
  обязателен: при `routing_scope = "global"` кандидат может
  быть «здоров» чисто по bootstrap-допуску (аплинк с настроенными
  `[[outline.uplinks.fallbacks]]`, который ни разу не подтвердил ни
  одного успешного дозвона, всё равно допускается в кандидатуру, чтобы
  dial-loop активного wire мог попробовать fallback — см. «Sticky
  fallback + auto-failback (active-wire state machine)» ниже). Без
  требования streak'а мёртвый standby именно в таком состоянии — проба
  ни разу не подтверждена, вердикта по потерям тоже нет (неизмеренное
  читается как чистое). Он забрал бы ногу у лоссового, но рабочего
  primary, тут же провалил бы проверку здоровья на следующем dispatch'е,
  откатился бы обратно на лоссовый primary — и на следующем тике сработал
  бы снова: переключение на каждое соединение.
- сам находится на уровне `loss_failover_ratio` или ниже, на свежем
  измерении — та же проверка «последнее засчитавшееся измерение
  укладывается в `3 × loss_sample_interval_secs`», что описана выше для
  активного, применённая к собственному отношению кандидата. Кандидат
  без собственного вердикта по потерям считается чистым:
  отсутствие значит «не измерено», никогда не «потерь нет» и никогда
  не «измерено и лоссово» (см. четыре причины отсутствия серии выше)
  — отказ переключиться на неизмеренного кандидата оставил бы шлюз на
  лоссовом пути без всякой причины. Кандидат, у которого вердикт
  *есть*, но он устарел — standby wire, который пингуют слишком легко,
  чтобы он хоть раз снова набрал `loss_sample_min_packets`, — не
  считается чистым просто потому, что застывшее число читается низким:
  измерение, которое никто не подтвердил заново, не доказывает, что
  кандидат чист *сейчас*, только что он был таким когда-то.

Если такого кандидата нет, активный аплинк остаётся — лоссовый
путь, всё ещё несущий трафик, лучше, чем никакой, а переключение между
двумя одинаково лоссовыми аплинками было бы churn'ом, а не
восстановлением. Переключение публикуется как `SwitchIntent::Failover`
(см. таблицу `SwitchIntent` выше), поэтому на кластерной группе живые
сессии мигрируют на новый активный вместо сброса — точно как при
carrier-degraded failover. И строка лога, и причина в ручном
переключении называют оба аплинка и измеренное отношение потерь,
поэтому решение читается само по себе, без сверки с метриками.

#### Один непрерывный эпизод

Аплинк, дёргающийся
вокруг порога — один тик выше, один тик ниже, и по кругу — никогда не
пересечёт `loss_failover_secs`: самый первый чистый тик сбрасывает
эпизод в «не начат», та же дисциплина, которую
`carrier_degraded_failover_secs` применяет к спускающемуся окну
носителя.

#### Конфликт с `auto_failback = true`

Эта проверка выполняется до
блока weight-driven auto-failback, поэтому может переставить активный
на соседа с тем же весом и более высоким индексом — а собственный
фильтр `auto_failback` не исключает ни лоссового, ни carrier-degraded
кандидата, так что на следующем же dispatch'е может откатиться прямо
обратно. Тот же пробел уже существует для
`carrier_degraded_failover_secs`; этот параметр лишь расширяет область,
где он может проявиться. На парке `auto_failback = false` (дефолт) это
не возникает — несостыковка важна, только если обе фичи включены
одновременно.

#### Выбор значений

Сначала найдите реальный разброс потерь своего
парка по «Выбор `loss_latency_penalty_k`» выше — `loss_failover_ratio`
стоит ставить на уровне или выше того уровня потерь, который вы уже
считаете неприемлемым, а не ниже (слишком низкий порог превращает
обычный шум в триггер failover'а). `loss_failover_secs` должен быть
достаточно большим, чтобы одно плохое окно сэмплирования не могло
сработать в одиночку: берите не меньше нескольких
`loss_sample_interval_secs` — так же, как дефолт `3 × mode_downgrade_secs`, который
`carrier_degraded_failover_secs` использует по той же причине.

#### Метрики до переключения

Ещё две серии, вдобавок к описанным
выше:

- `outline_ws_uplink_loss_elevated_seconds{group, transport, uplink}` —
  сколько времени длится текущий эпизод. Отсутствует, пока эпизод не
  идёт (фича выключена, отношение сейчас не выше порога, либо последнее
  засчитавшееся измерение устарело). Сравнивайте с `loss_failover_secs`,
  чтобы увидеть, насколько близко аплинк подошёл к переключению, ещё до
  того, как оно случится.
- `outline_ws_uplink_loss_failovers_total{transport, group, from_uplink,
  to_uplink}` — считает каждое переключение, вызванное этой проверкой,
  отдельно от `outline_ws_uplink_failovers_total` (data-plane / runtime
  failover'ы, а не это strict-mode переключение активного слота).
  `transport` — это transport, чьё отношение потерь фактически
  обусловило решение, а не обязательно transport dispatch'а, вызвавшего
  переоценку — при `routing_scope = "global"` гейт всегда TCP, поэтому
  UDP-dispatch, вскрывший переключение, вызванное потерями на TCP,
  считается под `transport="tcp"`, а не `"udp"`.

### Latency-driven failover для закреплённого активного аплинка

В `mode = "active_passive"` с `auto_failback = false` активный аплинк, у
которого вырос RTT / bufferbloat при живых пробах и низких потерях пакетов,
иначе остаётся закреплённым до `reselect_at`. Три параметра в
`[outline.load_balancing]` / `[[uplink_group]]` включают непрерывный
мягкий софтсвич по задержке (`SwitchIntent::Failover`):

- `latency_failover_delta_ms` (`u64`, по умолчанию `0` / не задано) —
  минимальный абсолютный проигрыш по RTT (`active_rtt >= best_rtt + delta`)
  относительно самого быстрого здорового и стабильного
  (`consecutive_successes >= probe.min_failures`) соседа с весом
  `>= active_weight`. `0` отключает проверку.
- `latency_failover_ratio` (`f64`, по умолчанию `1.0`, `>= 1.0`) —
  опциональный относительный множитель (`active_rtt >= best_rtt * ratio`),
  проверяемый вместе с `latency_failover_delta_ms`. При `1.0` действует
  только `delta`.
- `latency_failover_secs` (`u64`, по умолчанию `0` / не задано) — сколько
  секунд отставание должно держаться **непрерывно** до переключения на
  самого быстрого подходящего соседа.

Сопутствующие метрики:
- `outline_ws_uplink_latency_elevated_seconds{group, transport, uplink}` —
  длительность текущего эпизода повышенной задержки (`0`, когда механизм
  взведён и эпизода нет; отсутствует, когда выключен).
- `outline_ws_uplink_latency_failovers_total{transport, group, from_uplink,
  to_uplink}` — счётчик переключений, вызванных `latency_failover_*`.

### Пример конфига балансировки

`[outline.load_balancing]` для inline-формы и те же поля,
вынесенные на группу:

```toml
# Inline-форма
[outline.load_balancing]
mode = "active_active"
routing_scope = "per_flow"
sticky_ttl_secs = 300
hysteresis_ms = 50
failure_cooldown_secs = 10
warm_standby_tcp = 1
warm_standby_udp = 1
rtt_ewma_alpha = 0.3
rtt_ewma_halflife_secs = 300
failure_penalty_ms = 500
failure_penalty_max_ms = 30000
failure_penalty_halflife_secs = 60
mode_downgrade_secs = 60
runtime_failure_window_secs = 60
global_udp_strict_health = false
auto_failback = false

# Эквивалент для multi-group формы — те же имена полей прямо на группе:
[[uplink_group]]
name = "main"
mode = "active_active"
routing_scope = "per_flow"
sticky_ttl_secs = 300
hysteresis_ms = 50
warm_standby_tcp = 1
# … и т.д.
```

## Переопределение проб для конкретной группы

`[outline.probe]` — шаблон, который наследует каждая `[[uplink_group]]`.
Любая группа может переопределить параметры проб через
`[uplink_group.probe]`. Эта таблица привязывается к последней объявленной
выше `[[uplink_group]]` — ставьте блок override сразу после нужной
группы и до объявления следующей `[[uplink_group]]`.

Правила слияния:

- Скалярные поля (`interval_secs`, `timeout_secs`, `max_concurrent`,
  `max_dials`, `min_failures`, `attempts`) мержатся пофилдово — поля,
  не указанные в override, наследуются из `[outline.probe]`.
- Саб-таблицы (`ws` / `http` / `dns` / `tcp` / `tls`) заменяются
  целиком. Если группа задаёт `[uplink_group.probe.http]`, шаблонная
  `[outline.probe.http]` для этой группы отбрасывается полностью —
  все нужные поля надо повторить.
- Чтобы пробы запустились, в результирующей (после мержа)
  конфигурации должна остаться хотя бы одна из `ws` / `http` / `dns` /
  `tcp` / `tls`, иначе probe-loop для группы не стартует.
- Application-уровневые саб-пробы взаимоисключающие. В одном цикле
  выполняется только одна из `tls` / `http` / `tcp` — это ограничивает
  количество handshake'ов за цикл. Приоритет: `tls` → `http` → `tcp`:
  если задана `[outline.probe.tls]`, саб-таблицы `http` и `tcp` молча
  пропускаются. `ws` и `dns` всегда работают параллельно с активной
  из трёх.

Пример: группа `backup` пробит реже, использует свой HTTP-таргет, а WS
и DNS-саб-таблицы наследует из шаблона:

```toml
[outline.probe]
interval_secs  = 30
timeout_secs   = 10
max_concurrent = 4
max_dials      = 2

[outline.probe.ws]
enabled = true

[outline.probe.http]
url = "http://example.com/"

[outline.probe.dns]
server = "1.1.1.1"
port   = 53
name   = "example.com"


[[uplink_group]]
name = "main"
mode = "active_active"
# … наследует [outline.probe] без изменений …


[[uplink_group]]
name = "backup"
mode = "active_passive"
routing_scope = "global"

# Override относится к "backup" — последней объявленной выше [[uplink_group]]:
[uplink_group.probe]
interval_secs = 60   # резервный путь пробим реже
min_failures  = 2    # терпимее к одиночному фейлу

# Заменяет [outline.probe.http] целиком для этой группы:
[uplink_group.probe.http]
url = "http://backup-canary.example.net/"

# [uplink_group.probe.ws] / .dns не переопределены, так что группа
# наследует шаблонные саб-таблицы `ws` и `dns` без изменений.
```

#### Выключение типа пробы для одной группы

- `ws`: задайте `[uplink_group.probe.ws] enabled = false` в override —
  у `WsProbeConfig` есть явное поле `enabled`.
- `http` / `dns` / `tcp` / `tls`: выключить per-group нельзя. Мерж
  использует `override.or(template)` (`merge_probe_section` в
  [groups.rs](../src/config/load/groups.rs)), поэтому пропущенная
  саб-таблица наследует значение из шаблона, и способа задать «явное
  None» нет. Если нужно, чтобы одна группа работала без какой-то из
  этих проб, а другая — с ней, уберите саб-таблицу из `[outline.probe]`
  и объявите её только в нужных группах через
  `[uplink_group.probe.<тип>]`.

## TLS-handshake проба data-path (`[outline.probe.tls]`)

Plain HTTP проба гонит `HEAD` через туннель к настроенному
`http://...`-URL — никакого TLS она не делает, так что upstream-фильтр,
тихо режущий `ServerHello` для конкретных SNI, для неё невидим.
User-flow паттерн `chunk0_timeout` (handshake к серверу-uplink прошёл,
ClientHello переслан upstream-цели, ответных байт не приходит) при этом
проходит мимо: `uplink_health` остаётся `1`, streak до
`probe.min_failures` не доходит, per-flow rescue гасит симптом.

`[outline.probe.tls]` покрывает этот случай. Открывает тот же туннель,
что HTTP-проба, и поверх него гонит реальный `ClientHello →
ServerHello / Certificate → Finished → close_notify` к настроенной
паре `(SNI, port)`. Никакого HTTP-обмена после handshake — цель
воспроизвести точно тот же «жду ответных байт» паттерн, чтобы probe
падал на тех же условиях, что user-flow, и runtime-эскалация
(`probe-driven healthy=false → uplink выпадает из selection → global
active съезжает`) реально срабатывала.

```toml
[outline.probe.tls]
# Каждая цель — одна из форм:
#   - полный URL:         "https://www.youtube.com/"
#   - URL с портом:       "https://www.youtube.com:8443/"
#   - host:port:          "www.youtube.com:443"
#   - bare host:          "www.instagram.com"   # → порт 443
#   - IPv6 в скобках:     "[::1]:8443"
# URL-форма принимает только `https://` (TLS-handshake-only проба не
# имеет смысла поверх `http://`). Путь/query/fragment игнорируются —
# проба не шлёт HTTP-запрос, только TLS handshake.
# Probe ротирует список по одной записи за цикл — фильтрация по
# конкретному SNI всплывает наружу, а не маскируется одной
# всегда-доступной целью.
targets = [
  "https://www.youtube.com/",
  "www.instagram.com",
]
```

Как выбирать цели:

- Берите SNI, по которым реально ходит пользовательский трафик
  деплоймента, а не stub-origins типа `example.com`. Probe полезен
  только когда его цель чувствительна к тому же upstream-фильтру,
  что и user-flows.
- Берите две–четыре цели. Проба делает один свежий handshake на аплинк
  за цикл и на каждом цикле берёт следующую цель из списка.
- Не включайте свой собственный uplink-host — outer transport уже
  покрывается WS sub-probe.

Метрики пишутся под label `probe="tls"`. Разделите его от `probe="http"`
/ `probe="ws"` на панели Grafana «Probe Runs (success/error, by sub-probe)». В эпизоде TLS-DPI серия
`probe="tls" result="error"` должна повторять форму
`runtime_failure_signatures_total{signature="chunk0_timeout"}`
у user-flow; если она остаётся плоской на пиках user-flow — выбранные
SNI не попадают под тот же фильтр, нужны другие.

Взаимоисключаются с `[outline.probe.http]` и `[outline.probe.tcp]`
в одном цикле (приоритет: `tls` → `http` → `tcp`). Можно оставить
`[outline.probe.http]` в шаблоне для групп, которые не объявляют
`tls` — цикл выберет блок с наивысшим приоритетом из заданных.

## Механика окна даунгрейда

Записывается в двух слоях:

1. Per-host кэши (короткий TTL, по одному на ось).
   - `ws_mode_cache` — выставляется при падении h3/h2 WS handshake.
     Клампает последующие дозвоны к тому же хосту до записанного
     потолка (`WsH2` после падения `WsH3`, `WsH1` после падения
     `WsH2`).
   - `xhttp_mode_cache` — sibling-кэш для оси h-версии XHTTP.
     Выставляется при падении dial'а `xhttp_h3` или `xhttp_h2`;
     клампает последующие дозвоны до `XhttpH2` / `XhttpH1`
     соответственно. Независим от WS-кэша, чтобы `record_failure`
     одной цепочки не затирал cap другой, когда несколько аплинков
     делят один `(host, port)`, но используют разные транспорты.
   - `xhttp_submode_cache` — ортогональная ось: per-host
     отслеживание падений stream-one. Выставляется при падении
     dial'а `?mode=stream-one` на `xhttp_h2` / `xhttp_h3`; на
     время TTL клампает выбор submode'а до `packet-up`.
     Независим от h-версионного кэша — фейл stream-one не
     обновляет h-версионный cap и наоборот.

   Все три кэша ключатся по назначению `host:port` (dial-URL,
   не local interface), поэтому переживают границы аплинков,
   смотрящих на один и тот же upstream, и смену локального маршрута
   / `fwmark`. Общий knob `mode_downgrade_secs` управляет TTL для
   всех трёх.

2. Per-uplink `mode_downgrade_until` + family-aware
   `mode_downgrade_capped_to`. Выставляется runtime-отказом
   (`report_runtime_failure_for_wire`), отказом пробы или дайлом, который
   тихо зафолбечился (`note_silent_transport_fallback`) — каждый
   атрибутируется тому wire, на котором произошёл. Пока окно открыто,
   `effective_tcp_mode` / `effective_udp_mode` возвращают cap
   (а не configured режим) — пробы, refill standby и прямые дозвоны
   перестают долбиться в сломанный продвинутый режим. Family-aware:
   `WsH3` коллапсирует в `WsH2`, `XhttpH3` — в `XhttpH2`,
   `XhttpH2` — в `XhttpH1`. Многоступенчатые XHTTP-даунгрейды
   (`XhttpH3 → XhttpH2 → XhttpH1`) сходятся за несколько dial'ов —
   каждое наблюдение silent-fallback'а понижает cap на один rank
   внутри активного окна и никогда не повышает обратно.
   Сбрасывается успешной H3-recovery пробой (WS-путь) или
   естественным истечением TTL (XHTTP-путь — recovery пробы нет).
   Cap публикуется через snapshot (`tcp_mode_capped_to` /
   `udp_mode_capped_to`), а поля `tcp_mode_effective` /
   `udp_mode_effective` в `/control/topology` показывают носитель,
   который выберет диспетчер.

Когда оба слоя дают одно и то же ограничение, `effective_*_mode`
авторитетен для роутинга, а host-кэш управляет инлайн-клампом
`connect_transport`.

## Механика session resumption

Session ID выдаётся сервером и принадлежит одной сессии. На
resume-hit'е сервер игнорирует target из нового хендшейка — авторитетен
припаркованный target — и переприкрепляет тот upstream, который
припаркован под предъявленным ID. Поэтому предъявить ID вправе только та
сессия, которой он был выдан.

TCP. Каждый дозвон рекламирует `X-Outline-Resume-Capable: 1`, так что
сервер выдаёт ID и возвращает его в `X-Outline-Session: <hex>`. Клиент
читает этот ID прямо с носителя
(`TransportStream::issued_session_id()`) и хранит его *на сессии*:

- Свежий дозвон не предъявляет `X-Outline-Resume`. Это новая сессия,
  ресумить ей нечего. (Per-uplink кэша, из которого можно было бы взять
  токен, намеренно больше нет: один общий слот на аплинк означал, что
  свежий дозвон сессии B мог предъявить припаркованный ID сессии A и
  оказаться пришитым к её destination'у.)
- Редайл существующей сессии предъявляет её собственный ID — это путь
  mid-session retry (`redial_for_mid_session_retry`) и кластерная
  soft-switch-миграция. На hit'е сервер выдаёт новый ID, который
  заменяет старый на сессии.
- В пределах одного дозвона токен (какой бы ни был — `None` на свежем
  дозвоне) пробрасывается через инлайн-смену носителя: `h3 → h2 → h1`
  на WS-пути, `xhttp_h3 → xhttp_h2 → xhttp_h1` на XHTTP-пути.

`outline_ws_resume_lookup_total{transport="tcp",result}` считает `hit`
для редайла, который нёс ID, и `miss` для дозвона без него.

UDP ключует свои id как `<resume-scope>#udp` (плюс
`<resume-scope>#<target>` для VLESS-UDP), но слот, который эти ключи
именуют, принадлежит владельцу одного носителя — одному туннельному
TUN UDP-флоу, одной SOCKS5 UDP-ассоциации (`UdpResumeStore::Private`).
Процессные кэши, где эти ключи жили раньше, работают по принципу
last-write-wins, что корректно только там, где на scope существует один
носитель. TUN дозванивается по одному носителю на *флоу*, поэтому при
общем слоте свежий флоу предъявлял id, запаркованный предыдущим
закрывшимся, а попадание по нему переприкрепляет upstream того флоу —
сращивание чужих сессий, а не промах resume. При `warm_standby_udp > 0` SS-UDP
обходит тёплый пул, если в слоте уже лежит `SessionId`, чтобы передать
`X-Outline-Resume` на этапе upgrade-рукопожатия; новые потоки с пустым слотом
по-прежнему берут носитель из пула и сохраняют его `X-Outline-Session`. В
конфигурациях, где UDP едет по TCP-носителю (VLESS/WS, VLESS/XHTTP),
UDP-слота нет вовсе — UDP следует за жизненным циклом TCP.

## UDP по HTTP/3 datagram

`ws_h3` и `xhttp_h3` умеют возить клиентский UDP фреймами HTTP/3 DATAGRAM (RFC 9297) вместо потока носителя. Датаграмма привязана к потоку запроса, на котором держится сессия (поток CONNECT у WebSocket, GET или поток stream-one у xhttp), поэтому авторизация, NAT, resume и срок жизни аплинка остаются прежними. На проводе датаграмма — это QUIC varint от `stream_id >> 2` и далее payload; внутри шифрованного QUIC она неотличима от данных потока, отпечаток не меняется.

### Переключатели и согласование

| Сторона | Ключ | По умолчанию |
| --- | --- | --- |
| Клиент | `[quic] udp_datagrams` | `true` |
| Сервер | `[server.h3] udp_datagrams` | `true` |

Клиент предлагает датаграммы заголовком запроса `x-outline-udp-datagram: 1`; сервер соглашается, вернув заголовок в ответе. Клиент предлагает, только если включён `[quic] udp_datagrams`, носитель — `ws_h3` или `xhttp_h3`, план — UDP, а браузерный профиль dial'а объявляет `max_datagram_frame_size` (Chromium, Firefox, без профиля). Safari-профиль его не объявляет и не предлагает никогда. Сервер соглашается, только если его переключатель включён, клиент прислал заголовок и у соединения есть размер датаграммы. Обе стороны шлют в SETTINGS HTTP/3 `H3_DATAGRAM=1` (сервер ещё `ENABLE_CONNECT_PROTOCOL=1`). Без согласия на проводе ничего не меняется.

### Размеры и откат на поток

Решение принимается на каждый пакет: если varint вместе с payload влезают в текущий `max_datagram_size()` соединения, пакет идёт датаграммой, иначе — по потоку. Сразу после подключения MTU клиента 1200 (до PMTUD), поэтому большинство полноразмерных пакетов идёт по потоку, пока PMTUD не расширит место. Максимальный UDP-payload сервера — 1452 (был 1350), стартовый MTU — 1400 (его переопределяет `[server.h3] initial_mtu`; узел, закреплённый на 1200, отправляет около 10 % пакетов по 1200). По замерам QUIC браузера внутри туннеля около 1250 байт, а вместе с SS2022 и id потока около 1312, что влезает на приёме после PMTUD. Буферы датаграмм на отправку и приём — по 1 MiB на обеих сторонах; при заполнении буфера отправки quinn выбрасывает самую старую датаграмму, поэтому `datagrams_total{up}` считает пакеты, переданные в quinn. На пути с паддингом датаграмма несёт паддинг, урезанный до остатка места в ней (из диапазона схемы, обрезанного по этому остатку, возможно меньше `min_bytes`), так что пакет, который влезает без паддинга, не уходит в поток из-за него; поток сохраняет паддинг полного диапазона.

### По протоколам

- Shadowsocks / SS2022: одна датаграмма — один UDP-пакет в том же зашифрованном виде, что и бинарный кадр WebSocket.
- VLESS: только обычная команда UDP; mux и XUDP остаются в потоке. Первый пакет (заголовок VLESS) всегда идёт по потоку, клиент шлёт датаграммы только после заголовка ответа. Сервер шлёт датаграммы вниз только после первой датаграммы вверх, поэтому датаграмма не обгоняет заголовок. Одна запись `len||payload` на датаграмму.
- xhttp: датаграммы привязаны к GET (`packet-up`) или к потоку stream-one и несут голый пакет без записи xhttp. Переподключённый GET пересчитывает согласование; у VLESS нисходящий трафик ждёт на потоке до следующей датаграммы вверх.
- Покрывающий трафик (padding): пока идут датаграммы, сервер придерживает cover-кадры; сам cover датаграммой не ходит.

Неизвестный id потока, битый varint или переполненная очередь приёма потока (`queue_full` при всплеске, `queue_stalled`, если потребитель не читал 50 мс) отбрасывают датаграмму и увеличивают `datagram_dropped_total{reason}`; соединение не рвётся. Датаграммы, которые quinn выбрасывает из собственного буфера отправки, не считаются: `datagrams_total{up}` считает датаграммы, переданные в quinn.

### Метрики датаграмм

Клиент: `outline_ws_udp_h3_datagrams_total{direction,transport,proto}`, `outline_ws_udp_h3_datagram_fallback_total{direction,transport,proto,reason}` (`up`: `unarmed`, `too_large`, `send_failed`; `down`: `stream`), `outline_ws_udp_h3_datagram_dropped_total{reason}` (`unknown_stream`, `closed_stream`, `malformed`, `queue_full`, `queue_stalled`, `early`) и `outline_ws_udp_h3_datagram_sessions_total{transport,state}` (`negotiated` / `declined`; считает потоки-якоря, включая пополнение standby-пула и пробы). Сервер: `outline_ss_udp_h3_datagrams_total{direction,transport,proto}`, `outline_ss_udp_h3_datagram_fallback_total{direction,transport,proto,reason}`, `outline_ss_udp_h3_datagram_dropped_total{reason}` и `outline_ss_udp_h3_datagram_sessions_total{transport,state}`. Здоровая выкатка: `datagrams_total` растёт с обеих сторон, а `sessions_total{state="negotiated"}` заметно больше `declined`. В обоих дашбордах Grafana есть строка «UDP over HTTP/3 datagrams».

### Выкатка и откат

Серверы выкатывать раньше клиентов, чтобы датаграммы могли включиться; любой порядок безопасен, потому что без согласия работает поток, как раньше. Оба переключателя читаются один раз при старте, поэтому изменение действует после перезапуска сервиса. Откат: `udp_datagrams = false` на той стороне, где проблема, и перезапуск этого сервиса (пересборка не нужна).

## Диверсификация браузерного фингерпринта

WS / XHTTP-дозвоны могут подмешивать браузерные заголовки
идентификации (`User-Agent`, `Accept-*`, семейство Sec-CH-UA,
Sec-Fetch-*), чтобы простое DPI-правило вида «WS-upgrade без
User-Agent» больше не отделяло клиент от реального браузерного
трафика. В каталоге шесть профилей: Chrome 159 (macOS, Linux, Android),
Firefox 162 (macOS, Linux), Safari 27 (macOS). Клиента под Windows нет,
поэтому нет и пула Windows.

Профиль выбирается только из пула той ОС, на которой клиент реально
работает: TCP SYN (TTL, раскладка опций) виден DPI рядом с
ClientHello, и hello Safari из Linux-стека — несовместимая пара. macOS —
Chrome, Firefox, Safari; Linux — Chrome, Firefox; Android — Chrome;
любая другая ОС использует пул Linux.
Стратегии ниже работают внутри этого пула. TLS-семейство не зависит от
ОС: Chrome на Android шлёт десктопный ClientHello Chromium, и это
подтверждено замером 2026-10-30 (Chrome Android 156.0.8078.73 на
Android 17 совпадает с десктопным Chrome 156 байт в байт, включая trust
anchors). У Chrome 157 (2026-11-04), Firefox 160 (2026-11-17), Chrome 158 /
Firefox 161 (2026-12-07) и Chrome 159 / Firefox 162 (прогон монитора дрейфа 2026-12-15; в Firefox 162 также убран `Priority: u=4` на запросах `fetch()`) по сравнению с 156/159
поменялись только `User-Agent` и `sec-ch-ua`. 0-RTT с браузерами
не выровнен.

Заголовки повторяют тот запрос, который носитель делает на самом деле, —
так, как его шлют Chrome 156, Firefox 159 (замер 2026-10-30) и Safari 27.0.1
(2026-10-31; запросы same-origin), отдельно для HTTP/1.1, HTTP/2 и HTTP/3:
GET-даунлинк xhttp — это `fetch()` GET, его POST-аплинк — `fetch()` POST, а
носители `ws_*` открывают WebSocket. Поэтому WebSocket Chrome несёт
`Pragma`/`Cache-Control: no-cache`, `Origin` и `Sec-WebSocket-Extensions`, но
без client hints, `Sec-Fetch-*` и `Accept`; fetch — `Accept: */*`, `Referer`,
`Priority` (и `Origin` у POST); Firefox добавляет `te: trailers` на h2 и шлёт
`Sec-Fetch-Dest: empty` у WebSocket. У Safari своя таблица на каждый вид
запроса (GET и POST различаются порядком), `Priority: u=3, i`,
`Accept-Encoding` с `zstd`, а WebSocket по h2 он открывает как extended
CONNECT. На HTTP/3 Chromium шлёт ровно свои h2-заголовки; fetch у Firefox —
его набор h2 без `te: trailers` и с `alt-used: <authority>`. Остаются два
допущения: h3 у Safari не замерен и берёт его таблицы h2, а `alt-used`
замерен на нестандартном порту (для 443 authority пишется без порта).
Имена заголовков HTTP/1.1 уходят в регистре браузера на каждом носителе
(`ws_h1` пишет запрос сам, `xhttp_h1` — через вендоренный hyper, см.
`PATCHES.ru.md`). Тело POST у xhttp бинарное, поэтому `Content-Type` нет —
как у всех трёх браузеров (замерено). При `random` или переопределениях по
wire тёплые и простаивающие H3-носители считаются по (сервер, семейство), так
что на сервер может приходиться до одного тёплого набора на семейство.
Собственные заголовки носителя `X-Outline-*` идут после браузерных. Без
профиля браузерных заголовков нет вовсе.

Доступны две стабильные стратегии. `process_stable`
(рекомендуется) выбирает одну идентичность на старте
процесса и использует её на каждом дозвоне независимо от того, какой
аплинк сработал — ровно так, как реальный пользователь с одним
браузером выглядит для on-path-наблюдателя: один source IP, один
User-Agent. Выбор сидируется из OS-уровня hostname (`gethostname(2)`
на Unix, `%COMPUTERNAME%` из process environment на Windows),
поэтому идентичность стабильна между рестартами на одной машине.
В контейнерах / sandbox-средах, запущенных без явного hostname
(`docker run --hostname=""`, `unshare --uts /bin/sh -c …` и проч.),
syscall не возвращает полезного значения и сид падает на `rand`
при старте процесса — всё ещё стабильно в пределах процесса, но
ротируется при рестарте. Если в контейнере нужна детерминированная
идентичность, оператор должен передать `--hostname` (Docker),
`Hostname=` (systemd) или эквивалентный runtime-knob; чтение
shell-переменной `$HOSTNAME` *не сработает*, потому что демоны её
не наследуют.

`per_host_stable` — это легаси-разрез по пирам: профиль хешится из
`(host, port)`, поэтому каждый пир видит одну консистентную
идентичность, но разные пиры видят разные идентичности
от того же source IP. Используйте только когда пиры полностью
развязаны между наблюдателями (разные AS, разные юрисдикции,
никакого глобального DPI на пути клиента). Для большинства
deployment'ов это сливает «автоматизированный мульти-pseudo-клиент»,
потому что глобальный наблюдатель коррелирует: один и тот же
source IP не должен производить четыре browser identity за 30
секунд против четырёх разных хостов. Предпочтительно
`process_stable`, если нет конкретной причины наоборот.

Значение по умолчанию — `process_stable`: конфиг, в котором ключ не задан,
получает одну браузерную идентичность на весь процесс. Другую стратегию или
отключение заголовков задаёт ключ верхнего уровня `fingerprint_profile` в
`config.toml`:

```toml
# верхний уровень — рядом с [socks5], [metrics], [outline], [[uplink_group]]
fingerprint_profile = "stable"   # алиас `process_stable` — рекомендуется
```

Допустимые значения:

- `"off"` / `"none"` / `"disabled"` — браузерные заголовки не добавляются,
  кроме `X-Outline-Resume-*`. TLS-дозвоны при этом всё равно шлют Chromium
  ClientHello, поэтому запрос за ним идёт без `User-Agent`: тот, кто
  терминирует TLS (CDN, реверс-прокси), видит браузерное рукопожатие и запрос,
  какого браузер не отправляет.
- `"stable"` / `"process"` / `"process_stable"` / `"process-stable"` /
  отсутствие ключа — по умолчанию. Одна идентичность на весь процесс.
- `"per_host_stable"` / `"per-host-stable"` / `"per-host"` — легаси
  per-peer split; см. оговорку выше.
- `"random"` — свежий профиль на каждый дозвон: для тестов
  или когда стабильная идентичность на пир нежелательна.

Короткий `stable` раньше был алиасом `per_host_stable`, теперь он
резолвится в `process_stable`. Чтобы сохранить разрез по пирам,
пропишите `per_host_stable` полностью.

То же значение можно задать через CLI или переменную окружения —
это переопределяет top-level ключ из TOML (per-uplink override
по-прежнему побеждает поверх любого источника — приоритет такой же,
как у `--listen` / `--metrics-listen` над их TOML-ключами):

```sh
outline-client --fingerprint-profile stable
# либо:
OUTLINE_FINGERPRINT_PROFILE=random outline-client
```

Принимает тот же набор алиасов, что и TOML-ключ, поэтому профиль можно
проверить на развёрнутом конфиге без правки файла.

Для встроенных вызовов (тесты, кастомные бинарники) стратегию также
можно проставить прямо через Rust API; bootstrap-бинарь подхватывает
значение из конфига при старте:

```rust
use outline_transport::{
    init_fingerprint_profile_strategy, FingerprintProfileStrategy,
};

init_fingerprint_profile_strategy(FingerprintProfileStrategy::ProcessStable);
```

### Взвешенный выбор и закрепление

Профиль берётся из пула ОС, на которой работает клиент, с весами,
заданными владельцем как приближение долей браузеров (таблица `PROFILES`): Linux — Chrome 70, Firefox 30; macOS — Chrome 60,
Safari 30, Firefox 10; Android — Chrome. Сид (hostname для `process_stable`,
`host:port` для `per_host_stable`) считается через FNV-1a + splitmix64,
поэтому выбор не меняется при обновлении тулчейна Rust.

Веса задают шансы одного узла, а не раскладку маленького парка: четыре
Linux-узла все попадут на Chrome с вероятностью ≈ 0.24. Чтобы зафиксировать
профиль узла, закрепите браузер:

```toml
fingerprint_profile = "stable"   # алиас process_stable
fingerprint_profile_pin = "chrome"   # chrome | firefox | safari
```

Значение — браузер без версии: клиент берёт текущий профиль этого браузера
из пула своей ОС (сейчас на Linux это `chrome-159-linux`), поэтому обновление
профилей в новом релизе конфиг не затрагивает. Имена с версией
(`chrome-159-linux`) не принимаются. Закрепление действует везде, где
эффективная стратегия — `process_stable`; остальные стратегии его игнорируют.
Браузер, которого нет в пуле ОС (`safari` на Linux, `firefox` на Android), или
неизвестное значение — ошибка загрузки конфига. Старые бинари ключ не знают
(`deny_unknown_fields`): сначала выкладывается бинарь, потом добавляется ключ. Ключ читается при
старте; изменение вступает в силу после рестарта клиента.

### Логи и метрики фингерпринта

`tracing::info!` пишет каждую тройку `(host, port, profile)` при
первом её наблюдении в процессе; по нему проверяют, что стратегия
включилась после правки конфига.

В Prometheus метрика
`outline_ws_uplink_fingerprint_profile_strategy_info` несёт
лейблы `group`, `uplink`, `strategy` (одно из `none`,
`per_host_stable`, `process_stable`, `random`). Gauge равен `1` на активной стратегии
и `0` на остальных, публикуется безусловно — отсутствующая серия
означает баг в snapshot-пайплайне, а не выключенную фичу.
Метрика отражает эффективную стратегию: per-uplink override
если задан, иначе глобальный дефолт. Та же строка доступна в
`GET /control/topology` как поле `fingerprint_profile_strategy` у каждого
аплинка; поле опускается из JSON, когда стратегия равна `none`.

В пакетной Grafana-дашборде есть stat-панель «Fingerprint
Strategy» в верхней строке статуса рядом с `Selection Mode`,
`Routing Scope` и `Active Uplink`. Каждая ячейка показывает, сколько
аплинков в выбранном фильтре `group` сейчас на каждой стратегии.

Дашборд `outline-ui` показывает активный профиль чипом: один чип в
заголовке группы, когда у всех её аплинков одна идентичность
(`process_stable`, `random`), и по чипу на строку при `per_host_stable`.
Аплинки на `none` чипа не получают.

Активный профиль вычисляется в snapshot-билдере через
`select_with_strategy(primary_dial_url, effective_strategy)` —
сначала `tcp_dial_url()`, при его отсутствии — `udp_dial_url()`
(для UDP-only аплинков); для любого аплинка без dial URL (нет URL)
профиль не считается. Поле в snapshot называется
`UplinkSnapshot::fingerprint_profile_name` и проходит через
topology JSON как `fingerprint_profile_name` (опускается, если
отсутствует).

### Per-uplink override

Каждый блок `[[outline.uplinks]]` может переопределить top-level
значение собственным ключом `fingerprint_profile`. Используйте, когда
один uplink должен оставаться байт-в-байт совместимым с xray-формой,
а соседи на тот же хост хотят PerHostStable-идентичность:

```toml
fingerprint_profile = "stable"  # по умолчанию для всех аплинков ниже

[[outline.uplinks]]
name = "cdn-fronted"
group = "main"
tcp_ws_url = "wss://cdn.example.com/secret/tcp"
# наследует "stable" с верхнего уровня

[[outline.uplinks]]
name = "xray-shaped"
group = "main"
tcp_ws_url = "wss://xray.example.com/secret/tcp"
fingerprint_profile = "off"      # явный opt-out ради byte-identity
```

Override прокидывается через per-dial task-local scope в
`outline-uplink::dial::dial_in_uplink_scope`, поэтому пробы,
прогревание warm-standby и live-диспетчер используют одно и то же
значение для конкретного аплинка. Scope снимается на возврате из
dial-future'а; спавненные post-handshake таски (драйверы, body-drain
loops) ничего не наследуют, потому что единственный вызов `select`
находится в точке входа дозвона.

Этот модуль только выбирает профиль и добавляет заголовки. Нижние
слои следуют семейству браузера выбранного профиля в других модулях:

- TLS ClientHello: `tcp_tls_profile` (TCP-носители, проверка
  сертификата, HTTPS-проба) и `quic::tls_profile` (H3), через
  вендоренный патч rustls `client_hello_shape` (см.
  [`PATCHES.ru.md`](../../../PATCHES.ru.md)).
- HTTP/2 SETTINGS, окна и порядок заголовков: `h2_profile`, насколько
  позволяют `hyper` / `h2` — порядок псевдозаголовков, флаг priority,
  первый stream id Firefox, порядок SETTINGS и id 9 у Safari и всегда
  отправляемый `MAX_HEADER_LIST_SIZE` остаются от hyper.
- Транспортные параметры QUIC: `crate::quic`, через вендоренные патчи
  `quinn-proto`.

С браузерами не выровнены: resumed / 0-RTT hello. Список ALPN задаётся
носителем (`h2, http/1.1` или `http/1.1`), а не профилем, поэтому профиль
Firefox на носителе только с `http/1.1` отличается от Firefox, который и для
WebSocket предлагает `h2, http/1.1`.

## Выход без UDP GSO (`disable_udp_gso`)

QUIC-носители (`ws_h3`, `xhttp_h3`) позволяют quinn склеивать исходящие
датаграммы в один `sendmsg` с `UDP_SEGMENT` (GSO), если хост это умеет. Ядро
принимает такую отправку, только если выходное устройство считает контрольную
сумму UDP аппаратно, иначе отклоняет всю пачку с `EIO`. После этого quinn
выключает GSO на сокете, но пачка уже потеряна, а каждый дозвон открывает
новый сокет. В итоге каждое новое QUIC-соединение теряет первую пачку
рукопожатия и поднимается только после PTO, примерно через секунду.

Обычно это второй провайдер, куда трафик уводит policy routing по `fwmark`, на
VLAN-сабинтерфейсе, которому драйвер сетевухи не даёт аппаратную контрольную
сумму на TX (`ethtool -k <vlan>` показывает `tx-checksumming: off` с
подфлагами `[fixed]`, а у родительского интерфейса она включена). Признаки: в
журнале `quinn_udp: sendmsg error ... Input/output error ... segment_size:
Some(..)` только у помеченных аплинков, и RTT у них примерно на секунду выше.

Такому аплинку GSO отключают:

```toml
[[outline.uplinks]]
name            = "exit-a-bee"
group           = "main"
fwmark          = 18      # policy route на второго провайдера
disable_udp_gso = true    # его VLAN не принимает сегментированные отправки
link            = "vless://…"

  [[outline.uplinks.fallbacks]]
  link = "vless://…"      # наследует fwmark и disable_udp_gso
```

- По умолчанию `false`: GSO остаётся везде, где выход с ним справляется.
- Допустим в `[[outline.uplinks]]` и `[[outline.uplinks.fallbacks]]`;
  fallback наследует значение родителя, если не задал своё, как и `fwmark`.
- Меняется поведение только QUIC-сокетов. TCP-носители (`*_h1` / `*_h2`) ключ
  игнорируют, и h2-соединения по-прежнему общие у аплинков, которые
  различаются только этим ключом. GRO на приёме не трогается.
- QUIC-носители с GSO и без него никогда не делят соединение из пула.
- Как и остальное в `[[outline.uplinks]]`, применяется через
  `POST /control/apply` или рестарт; `/control/uplinks` его тоже принимает.

## Внутри-аплинковые fallback-транспорты

Один `[[outline.uplinks]]` может нести упорядоченный список
fallback-транспортов, которые dial-loop пробует по порядку, если
primary-транспорт этого аплинка не смог дозвониться. Типичный
сценарий: VLESS-эндпоинт блокируется на сетевом пути; вместо демоута
аплинка целиком и failover'а на другой аплинк в группе loop падает
на WS- или VLESS-wire этого же аплинка, сохраняя
identity / weight / group-привязку оператора.

```toml
[[outline.uplinks]]
name        = "edge-1"
group       = "main"
weight      = 1.0
transport   = "vless"
vless_xhttp_url = "https://cdn.example.com/SECRET/xhttp"
vless_id        = "00000000-0000-0000-0000-000000000000"
vless_mode      = "xhttp_h3"
method          = "2022-blake3-aes-256-gcm"
password        = "BASE64=="

  [[outline.uplinks.fallbacks]]
  transport   = "ss"
  tcp_ws_url  = "wss://ws.example.com/tcp"
  udp_ws_url  = "wss://ws.example.com/udp"
  tcp_mode    = "ws_h2"
  udp_mode    = "ws_h1"
  # method / password / fwmark / disable_udp_gso / ipv6_first / ipv4_only / fingerprint_profile
  # наследуются от родительского аплинка, если не указаны явно.

  [[outline.uplinks.fallbacks]]
  transport       = "vless"
  vless_ws_url    = "wss://vless.example.com/SECRET/vless"
  vless_mode      = "ws_h2"
  vless_id        = "11111111-2222-3333-4444-555555555555"
```

### Поля

Каждая fallback-секция несёт собственные wire-поля, повторяющие схему
top-level `[[outline.uplinks]]` минус атрибуты идентичности, которые
принадлежат родителю (`name`, `weight`, `group`):

| Поле | Обязательно для | Заметки |
|---|---|---|
| `transport` | если не задан `link` | `ss` / `vless` / `owf` (`ss` также принимает deprecated-алиасы `ws` / `websocket`). Рядом с `link` его можно не писать — транспорт даёт схема URI; значение, противоречащее схеме, отбивается при загрузке. Ограничений по уникальности нет — same-transport-as-parent и duplicate-transport entries разрешены явно. Самая распространённая кросс-family форма: VLESS primary на `xhttp_h*` плюс VLESS fallback на `ws_h*` (тот же `transport = "vless"`, другое семейство носителей, другой dial URL), либо `owf://` primary с `vless://` fallback на период выкатки Фазы 4; два VLESS fallback'а на разные хосты тоже работают. Dial-loop и per-wire mode tracking трактуют каждый fallback как собственный wire независимо от `transport`. |
| `link` | — | Share-link URI этого wire (`owf://…`, `vless://…` либо `ss://…`), тот же формат, что в «Share-link URI (`owf://`)», разделе 5 и «Share-link URI (`ss://`)». Разворачивается в wire-поля своего транспорта плюс креды, которые несёт, поэтому fallback'у со ссылкой другие поля не нужны. Взаимоисключающ с явными wire-полями (`tcp_*`, `udp_*`, `vless_*`, `ss_*`, `owf_*`, `vless_id`; `method` / `password` конфликтуют только с `ss://`-ссылкой). `#NAME` игнорируется — идентичность принадлежит родительскому аплинку. Для split-раскладки `tcp_*` / `udp_*` формы одной ссылкой нет — там остаётся длинная форма. |
| `tcp_ws_url`, `udp_ws_url`, `tcp_mode`, `udp_mode` | `transport = "ss"` | `tcp_ws_url` обязателен; `udp_ws_url` опционален (UDP-fallback opt-in). |
| `vless_ws_url`, `vless_xhttp_url`, `vless_mode`, `vless_id` | `transport = "vless"` | URL должен соответствовать `vless_mode` (xhttp\_\* → `vless_xhttp_url`; ws\_\* → `vless_ws_url`). `vless_id` per-wire и не наследуется от родителя — у разных VLESS-эндпоинтов разные uuid'ы. |
| `method`, `password` | наследуются | По умолчанию — значение родителя. Переопределите тут, если fallback использует другой shared secret. Wire, заданный `ss://`-ссылкой, берёт их из URI и к родительским никогда не откатывается. |
| `fwmark`, `disable_udp_gso`, `ipv6_first`, `ipv4_only`, `fingerprint_profile` | наследуются | То же самое: дефолтятся к родителю, можно переопределить per-fallback. При `ipv4_only = true` фильтруются IPv6-адреса и параметр `ipv6_first` игнорируется. `link` на наследование не влияет — это свойства дайла, а не wire-форма. |

Аплинк, у которого все wire заданы ссылками — форма, в которую складывается
конфиг, собранный из подписки:

```toml
[[outline.uplinks]]
name   = "edge-links"
group  = "main"
weight = 1.0
link   = "vless://00000000-0000-0000-0000-000000000000@cdn.example.com:443?type=xhttp&security=tls&alpn=h3&mode=stream-one&path=%2FSECRET%2Fxhttp"

  [[outline.uplinks.fallbacks]]
  link = "vless://00000000-0000-0000-0000-000000000000@cdn.example.com:443?type=ws&security=tls&alpn=h3&path=%2FSECRET%2Fws"

  [[outline.uplinks.fallbacks]]
  link = "ss://BASE64URL@cdn.example.com:443?type=ws&security=tls&alpn=h3&path=%2FSECRET%2Fss"
```

Креды едут внутри каждой ссылки, поэтому `method` / `password` родителя для
этих wire не читаются — `ss://`-fallback под VLESS-родителем не требует явного
секрета. Всё, что не относится к wire-форме, по-прежнему приходит от родителя:
`fwmark`, `disable_udp_gso`, `ipv6_first`, `ipv4_only` и `fingerprint_profile` наследуются ровно так же, как у
рукописного fallback'а.

### Поведение цепочки wire'ов

#### Какой ingress проходит цепочку wire'ов

Всё, что описано ниже — dial-loop, sticky-fallback state-машина,
`shuffle_wires`, per-wire отслеживание RTT / carrier-loss — это один
механизм (`dial_over_wires`), общий для обоих ingress'ов. Эта общность
появилась недавно. Пока не было `[load_balancing] tun_wire_dial`, эта
цепочка была доступна только из SOCKS ingress: TUN-флоу всегда дозванивался
на primary-носитель аплинка (wire 0) — и точка. Поэтому сломанный primary
стоил TUN'у *всего аплинка целиком* — state-машина ниже существовала и
продвигала `active_wire`, но TUN ничего из неё не читал перед дозвоном, так
что при трёх fallback'ах и `shuffle_wires = true` каждый TUN-дозвон всё равно
уходил на wire 0.

При `tun_wire_dial = true` TUN ingress вызывает тот же самый
`dial_over_wires`, что и SOCKS ingress всегда вызывал, на обеих плоскостях —
TCP и UDP: свежий TUN-дозвон проходит настроенную fallback-цепочку,
warm-standby пул прогревается на текущем активном wire'е аплинка, а живой
TCP-флоу, у которого умер носитель, мигрирует на этот активный wire вместо
повторного дозвона на wire 0. UDP-миграция живого флоу переносит состояние
только между wire'ами *одного и того же* прокси-протокола (SS↔SS,
VLESS↔VLESS) — серверный SS-UDP datagram-park и VLESS-UDP mux-park — это
разные механизмы без передачи состояния между ними, так что смена протокола
на уровне wire'а посреди флоу начинает новую UDP-сессию вместо возобновления
старой.

Флаг задаётся на группу (`[[uplink_group]] tun_wire_dial = true`, либо
`[outline.load_balancing]` в inline-форме одного аплинка) и по умолчанию
`false`; раскатывайте по одному узлу за раз. С выключенным флагом каждый
TUN-дозвон просит wire 0 и не трогает state-машину wire'ов, как до появления
`tun_wire_dial`.

#### Per-сессионный dial-loop

- Для каждой новой сессии dial-loop итерирует wire'ы по
  `wire_dial_order` — стартует с активного wire'а (изначально `0`
  = primary; продвигается state-машиной sticky-fallback ниже) и
  заворачивается через остальную цепочку, чтобы primary всё ещё был
  протестирован last-resort'ом, даже если активный приколот к
  fallback'у. Первый wire, который успешно дозвонился, несёт сессию.
- Успешный дайл невидим для балансировщика кроме тика метрики
  `outline_ws_uplink_selected_total`. `report_runtime_failure` родителя
  инкрементируется только когда все wire'ы аплинка провалились в
  одной сессии — транзиентные сбои одного wire'а больше не демотят
  аплинк целиком, пока работает другой.
- Runtime-сбои, приписанные к конкретному wire'у (chunk-0
  failures, несущие индекс упавшего wire'а, и mid-session resets,
  несущие индекс текущего relay-wire'а), гейтятся той же проверкой
  active-wire, что и dial-loop: сбой, привязанный к wire'у, с
  которого менеджер уже ушёл, считается session-local fallback churn,
  пишется только как suppressed-метрика
  (`outline_ws_uplink_runtime_failures_suppressed_total`) и
  не копится в penalty / cooldown /
  consecutive_runtime_failures родительского аплинка. Аплинки без
  fallback'ов (single-wire) ведут себя ровно как раньше — там нет
  «non-active wire», чтобы что-то suppress'ить.

#### Sticky fallback + auto-failback (active-wire state machine)

- После `probe.min_failures` подряд провалов dial'а wire'а, с
  которого новые сессии сейчас стартуют (`active_wire`), dial-loop
  продвигает `active_wire` на следующий wire в цепочке и пинит его
  на `LoadBalancingConfig::mode_downgrade_duration` (один knob, два
  применения — per-wire mode-downgrade и per-uplink active-wire
  pin). Последующие новые сессии стартуют со sticky-wire'а; primary
  всё ещё в конце dial-цепочки, так что recovered primary может
  обслуживать трафик, если все остальные wire'ы провалились.
- По истечении пина `active_wire` сбрасывается обратно на `0`
  (primary), и следующая сессия снова пробует первый-выбор оператора.
  Если primary всё ещё сломан, streak пересобирается — таймер это
  rate-limit на retry, а не one-shot.
- Ранний failback через probe-recovery. Primary-проба
  триггерит немедленный snap-back на primary,
  как только наберёт `probe.min_failures` подряд успехов — pin timer
  это не жёсткий wait. Если primary оправился за пару probe-циклов
  (типично 2 × `probe.interval_secs`), трафик возвращается к нему
  задолго до естественного истечения 60-секундного пина. Тот же knob
  `min_failures` это и failure-threshold, и success-stability (одна
  ментальная модель: N подряд probe-исходов перекидывают active wire
  в любую сторону).
- Состояние per-transport: TCP и UDP двигаются независимо
  (`PerTransportStatus::active_wire` разделено per-transport).
  Метрика `outline_ws_uplink_active_wire_index{transport}`
  показывает текущий wire для дашбордов.

#### Случайная forward-only ротация (`shuffle_wires = true`)

Per-uplink переключатель (по умолчанию `false`), заменяет операторскую упорядоченную цепочку
с бесконечной обёрткой на рандомизированную forward-only ротацию с
эскалацией uplink-failover после полного круга:

```toml
[[outline.uplinks]]
name        = "edge-shuffled"
group       = "main"
transport   = "vless"
vless_xhttp_url = "https://cdn-a.example.com/SECRET/xhttp"
vless_id        = "00000000-0000-0000-0000-000000000000"
vless_mode      = "xhttp_h3"
shuffle_wires   = true

  [[outline.uplinks.fallbacks]]
  transport       = "vless"
  vless_xhttp_url = "https://cdn-b.example.com/SECRET/xhttp"
  vless_id        = "11111111-1111-1111-1111-111111111111"
  vless_mode      = "xhttp_h3"

  [[outline.uplinks.fallbacks]]
  transport       = "vless"
  vless_xhttp_url = "https://cdn-c.example.com/SECRET/xhttp"
  vless_id        = "22222222-2222-2222-2222-222222222222"
  vless_mode      = "xhttp_h3"
```

Семантика:

- На старте: цепочка `[primary, fallbacks[0], …]` перемешивается
  единожды через `rand::thread_rng()`. Каждый перезапуск процесса
  даёт другой порядок — operator-primary может оказаться в любой
  позиции. Шафл сохраняет множество wires точно (ни одного
  потерянного, дублированного или испорченного) и parent-level
  идентичность (`name`, `weight`, `group`, `fingerprint_profile`)
  остаётся на аплинке независимо от того, какой wire оказался в
  слоте 0.
- Collision-free внутри группы: когда несколько аплинков в
  одной `group` включают `shuffle_wires`, loader выдаёт каждому
  такую перестановку wires, которая не совпадает ни с одной уже
  использованной в группе. У трёх 3-wire аплинков наивные
  независимые `rand::thread_rng()`-шафлы давали ≈ 44% шанс
  совпадения двух из них на старте — чистая статистика, но это
  ломает операторский intent «разные dial-порядки на разных
  аплинках». Проход `shuffle_wire_chains_per_group` в
  `load_uplinks` перешафливает до 32 раз при обнаружении
  коллизии, в пределах естественного потолка `N ≤ total_wires!`
  (нельзя получить больше уникальных перестановок чем физически
  существует). Группы изолированы: два аплинка из разных групп
  могут совпасть в перестановке — дедуп нацелен на распределение
  *внутри* группы, не по всему конфигу.
- В runtime forward-ротация продвигается тремя источниками
  ошибок через одну и ту же state machine `record_wire_outcome`:
  - dial-провалы (новая сессия не открылась на активном wire) —
    как у legacy-цепочки, через цикл dial'а;
  - probe-провалы (`process_probe_err` /
    `run_fallback_wire_probe`) — двигают `active_wire` на
    probe-пути и инкрементируют счётчик круга;
  - runtime-провалы (`report_runtime_failure*` — например,
    `ws upstream read idle for 300s on datagram channel`, mid-session
    transport resets, chunk-0 timeouts) — кормят per-wire streak,
    так что повторяющиеся ошибки уже установленной сессии на
    активном wire продвигают ротацию, а не только флипают
    uplink-level health.

  Без подачи runtime-провалов доминирующий production-кейс (idle
  WS read на установленной сессии) никогда бы не тикал
  `active_wire` и в дашборде не было бы видно ротации, хотя wire
  явно сломан.

  Ошибки целостности payload в этот список не входят.
  Датаграмма, которую не удалось открыть AEAD, обрезанный пакет или
  отклонение SS2022 как дубль/переупорядоченный говорят о *байтах*,
  а не о носителе, который их доставил, поэтому
  `report_runtime_failure*` уводит их в
  `report_payload_integrity_failure`: они считаются в
  `outline_ws_uplink_payload_integrity_errors_total{cause}` и больше
  ни на что не влияют — ни cooldown, ни penalty, ни streak
  runtime-провалов, ни тик круга ротации, ни cap носителя. Рвётся
  только пострадавший flow (`payload_error` на TUN UDP-пути); на
  SOCKS5 UDP-downlink датаграмма дропается, транспорт остаётся.
  Полевой кейс, из-за которого это сделано: доля битых датаграмм
  ~0.1% открыла 682 окна `xhttp_h3 → xhttp_h2` за 16 часов на одном
  узле и держала его в UDP-поверх-TCP 69.6% времени. Это data-plane
  половина того же инварианта, который проба держит через
  `carrier_ok` против `transport_ok`: носитель спускается только по
  признакам самого носителя.
- Счётчик круга: per-transport `wires_failed_in_round`
  инкрементируется при каждом продвижении active wire,
  независимо от того, какой источник его сдвинул. Когда счётчик
  достигает `total_wires` (каждый wire оказался активным в
  провальном круге со времени последнего успеха), аплинку
  принудительно ставится `healthy = Some(false)` и cooldown
  (`failure_cooldown`) — балансировщик берёт другой uplink для
  новых сессий.
- Гейт на uplink-level healthy flip: пока счётчик круга не
  достиг `total_wires`, *uplink-level* флип в `healthy = Some(false)`
  подавляется на этом аплинке — и на probe-пути
  (`record_transport_failure`), и на runtime-пути
  (`report_runtime_failure_inner`). Per-wire счётчики
  (`consecutive_failures`, `consecutive_runtime_failures`)
  продолжают накапливаться, но LB не убирает аплинк из кандидатов
  раньше времени — ротация по wires успевает пройти круг перед
  uplink-failover. После исчерпания круга гейт отпускается и флип
  срабатывает.
- Вертикальный каскад носителей до wire-rotation: для WS-family
  и VLESS-XHTTP wires шаг wire-advance тоже гейтится на
  effective mode активного wire — пока активный wire не на дне
  своей family. Пока активный wire на `ws_h3` / `ws_h2` /
  `xhttp_h3` / `xhttp_h2`, runtime / probe / dial failures
  направляются в существующую машинерию `extend_mode_downgrade`
  (cap wire'а на ранг ниже: `ws_h3 → ws_h2 → ws_h1`,
  `xhttp_h3 → xhttp_h2 → xhttp_h1`), а не в per-wire advance
  counter. Только когда wire достигает `ws_h1` / `xhttp_h1` —
  следующая ошибка на активном wire вызывает
  собственно wire-rotation step. Это даёт оператору
  `min_failures × carrier_ranks` бюджет на каждом wire перед
  переходом на следующий, что соответствует обещанному в общей
  доке каскаду `h3 → h2 → http1` на активном плече.
  Каскад per-wire: кэп wire 0 живёт в primary-слоте descent
  (его читает `effective_tcp_mode`), кэп fallback-wire — в
  `fallback_mode_downgrades[wire - 1]` (его читает
  `effective_tcp_mode_for_wire`). Отказ на одном wire никогда не
  капает другой — в том числе runtime-отказ на активном fallback,
  который иначе зажимал бы носитель всем дайлам wire 0. Кэп каждого
  wire двигают только его собственные сигналы: реальный трафик по
  нему, дайл, который на нём зафолбечился, и — для активного
  fallback — fallback-wire-проба: она дайлит *effective* носитель
  этого wire и потому ведёт каскад вниз (и обратно вверх) ровно так
  же, как primary-проба для wire 0. Одна асимметрия, о которой стоит
  знать: recovery-проба по сконфигурированному носителю есть только у
  primary, поэтому кэп fallback-wire отыгрывается назад по одному
  рангу через walk-up, а последний шаг обратно на сконфигурированный
  носитель ждёт истечения окна `mode_downgrade_secs`.
- Recovery probe удерживает cap: при `shuffle_wires = true`
  recovery-проба сконфигурированного носителя в
  [`UplinkManager::note_recovery_probe_success`] не сбрасывает
  mode-downgrade cap даже после
  `RECOVERY_SUCCESS_STREAK_THRESHOLD` (2 подряд успеха). Cap всё
  ещё может истечь по своему `mode_downgrade_until` дедлайну
  (default 60 s). Обоснование: handshake-only recovery probe на
  `xhttp_h3` обычно успешен даже когда реальный data-plane трафик
  ещё фейлит (production кейс из лога, из-за которого и делалась
  эта итерация); сброс cap'а на этом сигнале возвращает трафик к
  сломанному сконфигурированному носителю и снова триггерит тот же descent
  на следующей ошибке, оставляя цикл на верхнем ранге вместо
  спуска до floor.
- Сброс на любом успехе wire: успешный dial *любого* wire
  (primary или fallback) обнуляет счётчик круга и ставит штамп
  `last_any_wire_success`; успешный probe также обнуляет его
  (`record_transport_success`). Трафик, стабилизировавшийся на
  одном wire, перезапускает круг; следующий провал продолжит
  forward-ротацию с того wire, который только что работал, а не с
  фиксированного нуля.
- Per-wire бюджеты: при продвижении active wire (любым путём —
  dial / probe / runtime) `consecutive_failures` и
  `consecutive_runtime_failures` сбрасываются в `0`, так что
  новый wire получает свой `min_failures`-бюджет, прежде чем
  быть признанным сломанным.

Когда использовать:

- Есть несколько примерно эквивалентных fallback-эндпоинтов
  (несколько CDN, несколько SNI к одному upstream, зеркальные
  upstream-серверы) и хочется, чтобы разные перезапуски процесса
  или разные реплики распределяли нагрузку между ними, а не били
  всегда первой записью списка.
- Нужен явный «сдаюсь на этом uplink» после одного полного прохода
  по цепочке, а не legacy wrap-forever, чтобы балансировщик быстрее
  переключился на следующий uplink, когда все wire'ы текущего
  деградировали.

Когда не стоит:

- Есть чёткий предпочтительный primary (быстрый, дешёвый), а
  fallbacks — только аварийный резерв. Оставьте `shuffle_wires`
  выключенным, чтобы operator-ordered цепочка соблюдалась, а
  `auto_failback` возвращал трафик обратно на сконфигурированный
  primary.

С дефолтом `false` операторский порядок цепочки и wrap-forever state
machine не меняются.

#### Отключение каскада носителей на wire (`carrier_downgrade = false`)

Per-uplink opt-out для вертикального `h3 → h2 → h1` (и
`xhttp_h3 → xhttp_h2 → xhttp_h1`) каскада внутри WS / VLESS-XHTTP
wire:

```toml
[[outline.uplinks]]
name        = "edge-no-cascade"
group       = "main"
transport   = "vless"
vless_xhttp_url = "https://cdn.example.com/SECRET/xhttp"
vless_id        = "00000000-0000-0000-0000-000000000000"
vless_mode      = "xhttp_h3"
shuffle_wires   = true
carrier_downgrade = false
```

С отключённым флагом:

- `extend_mode_downgrade` no-op для этого аплинка: никакого
  `mode_downgrade_*` состояния не устанавливается и нет окна
  `mode_downgrade_secs` на ранг.
- `wire_is_at_carrier_floor` всегда true. При `shuffle_wires = true`
  это сворачивает per-wire каскад в прямой wire-to-wire переход —
  сбои сразу переходят на следующий wire по достижении
  `min_failures`, а не тратят окно downgrade на каждый промежуточный
  носитель.
- Без `shuffle_wires` старое sticky-поведение сохраняется, разница
  только в том, что dial-loop никогда не capping на нижний ранг.

Когда использовать:

- Оператор знает, что промежуточные ранги тоже мертвы — DPI режет
  весь upstream независимо от HTTP version, сервер не объявляет
  носители нижних рангов, окно cap добавляет чистую latency перед
  неизбежной ротацией wire.
- Вместе с `shuffle_wires = true` и несколькими примерно
  эквивалентными fallback'ами это даёт политику «skip h2/h1, сразу
  следующий wire» с меньшим числом шагов, чем полный вертикальный каскад.

По умолчанию `true`: вертикальный каскад сохраняется.

#### Периодический реролл active-wire (`shuffle_timer`)

Per-uplink интервал, по которому фоновая задача рерольнет
`active_wire` для обоих транспортов на случайный wire цепочки.
Принимает human-readable длительности:

```toml
[[outline.uplinks]]
shuffle_timer = "1h"      # каждый час
# shuffle_timer = "30s"   # каждые 30 секунд
# shuffle_timer = "1h30m" # составные длительности тоже работают
# shuffle_timer = "3600"  # голое число = секунды
```

Каждый тик, независимо для TCP и UDP:

* Выбирает случайный wire среди всех, кроме того, что сейчас
  активен на этом транспорте — так реролл всегда реально меняет
  wire, а не «рероллит» на тот же самый по случайности. Wire, чей
  вес живучести (тот же затухающий штраф, которым
  `health_weighted_selection` ранжирует wires) просел до
  `health_weight_floor`, тоже исключается — наравне с активным
  wire: это не *живая* альтернатива. При `health_weighted_selection
  = true` выбор среди оставшихся кандидатов смещён в сторону более
  здоровых (та же взвешенность, что и везде); при `= false` выбор
  среди того же набора кандидатов равномерный — но исключение в
  обоих случаях одинаковое, так что «меняет ли реролл wire» никогда
  не зависит от этого флага.
* Если у транспорта нет живой альтернативы (все остальные wires
  сейчас на floor), активный wire этого транспорта на этом тике
  остаётся нетронутым: без обновления pin, без сброса
  failure-счётчиков — ничего не применяется. Журнал явно логирует
  этот случай (`"no live TCP/UDP alternative ... active wire left
  unchanged"`). TCP и UDP независимы: отсутствие
  живой альтернативы у одного транспорта никогда не блокирует
  реролл другого.
* Когда реролл всё-таки приземляется на новый wire, он обнуляет
  `active_wire_streak`, `wires_failed_in_round`,
  `consecutive_failures`, `consecutive_runtime_failures`,
  `chunk0_consecutive_failures` — новый wire начинает со свежего
  бюджета, а не наследует streak предыдущего.
* Сбрасывает любой in-flight `mode_downgrade_*` cap (стек носителей
  нового wire независим от старого; устаревший cap иначе
  исказил бы dial-time mode для нового wire).
* Пинит новый wire на `mode_downgrade_duration`, если только
  реролл не вернул на primary (совпадает с pin-политикой
  dial/probe пути).

Wire, исключённый из розыгрыша на одном тике, не становится
недостижимым навсегда: его штраф затухает по обычной кривой
`failure_penalty_halflife`, доказанная сквозная доставка по нему
обнуляет штраф целиком, а `wire_dial_order` (по которому идёт
dial-каскад внутри сессии) по-прежнему возвращает полную
перестановку, включающую просевшие до floor'а wires — так что такой
wire продолжает нести трафик внутри сессии и может снова стать
`active_wire` через обычный dial/probe путь, независимо от
`shuffle_timer`. Исключение действует только на один тик.

Когда использовать:

* Против time-based DPI-эвристик: аплинк, часами работающий на одном
  wire, всё равно переходит на другой wire на каждом тике и не остаётся
  долгоживущим потоком на одном URL / mode.
* Принудительная диверсификация wires по расписанию (например,
  крутить три CDN edge каждые 30 минут в часы пик).

Независим от `shuffle_wires` (он только задаёт начальный порядок
цепочки при загрузке конфига) — можно комбинировать или ставить
независимо. No-op для аплинков без fallbacks.

Интервал хранится в snapshot аплинка (`UplinkSnapshot`) как
`shuffle_timer_secs: Option<u64>`, а транспорт, который реально рерольнулся
(т. е. у него была живая альтернатива), пишет метрику
`outline_ws_uplink_failovers_total{transport="tcp_shuffle_timer"}`
(и UDP аналог) — тик, оставивший транспорт нетронутым за
отсутствием живой альтернативы, метрику этого транспорта не пишет.

Probe-driven early failback подавляется, пока
`shuffle_timer = Some(_)` активен. Дефолтное поведение
`record_transport_success` — снапать `active_wire` обратно на
primary как только primary probe успешно сработал
`probe.min_failures` раз подряд ("primary восстановлен, верни
трафик"); под `shuffle_timer` этот snap-back в следующем же
probe-цикле (~30 секунд при `min_failures = 2`) молча отменял
бы реролл, и ротация в UI выглядела как «ничего не меняется».
Поэтому реролл становится authoritative источником
`active_wire` до следующего тика, а probe-успех на primary
остаётся информационным сигналом (счётчики тикают, healthy
флипается обратно в true, recovery probe чистит cap), но
`active_wire` больше не трогает.

#### Mid-session handover (chunk-0 wire-aware failover)

- Если у сессии чанк-0 застрял (нет первого байта от upstream'а в
  пределах `tcp_chunk0_failover_timeout`), цикл chunk-0 failover
  теперь сначала пробует все остальные wire'ы этого же аплинка
  (Phase A) перед прыжком на другой аплинк (Phase B). Wire-handover dial
  — это свежий дозвон: он не предъявляет токен `X-Outline-Resume`, и
  новый wire открывает новый upstream-разговор (застрявший chunk-0
  означает, что байтов от upstream'а и не было). События wire-handover
  пишутся на failover-счётчик с `transport="tcp_wire"`; cross-uplink
  failover'ы — `transport="tcp"`.

#### Resume через wire-свитчи

- Resume следует за сессией, а не за wire'ом. Сессия, которую
  редайлят посреди потока (mid-session retry, кластерный soft-switch),
  предъявляет тот токен `X-Outline-Resume`, который выдали *ей* на
  умершем wire'е — на каком бы wire'е она ни оказалась. Поэтому сессия,
  установленная на primary VLESS-wire и переехавшая на fallback WS-wire,
  всё так же переприкрепляет свой припаркованный upstream на сервере.
  Работает для любой комбинации, где оба wire'а несут WS-resume header
  (WS, VLESS-WS, VLESS-XHTTP).
- Чего больше не шарится — так это самого токена: per-uplink слота
  resume нет, поэтому дозвон физически не может предъявить токен,
  выданный другой сессии (на hit'е это переприкрепило бы upstream той
  сессии и тихо увело бы эту на чужой destination).

#### Liveness override

- Без помощи probe-здоровье primary гейтило бы весь аплинк из выдачи
  (`selection_health` → `effective_health` → false), и fallback wire
  не получил бы шанса. Чтобы это предотвратить, аплинк хотя бы с
  одним сконфигурированным fallback'ом считается selectable, если
  любой wire — primary или fallback — недавно успешно дозвонился
  в окне `runtime_failure_window`. Single-wire аплинки сохраняют
  probe-only гейтинг (никаких false-positive liveness из устаревших
  primary-успехов).
- Bootstrap pass-through. Override по recent-success нуждается
  хотя бы в одном предыдущем wire-успехе, чтобы зацепиться. Если
  primary помечен probe'ом как unhealthy с самого первого цикла (или
  поднялся неработающим после рестарта) и `last_any_wire_success` ещё
  ни разу не штамповался, selection-слой всё равно пропускает аплинк
  в кандидаты — при условии, что fallbacks сконфигурированы и
  транспорт не в cooldown — чтобы dial-loop получил шанс попробовать
  fallback. Иначе dial-loop (раньше — единственный, кто штамповал
  `last_any_wire_success`) и фильтр кандидатов блокируют друг друга.
  Snapshot-side effective health этим bootstrap-проходом НЕ
  пользуется: fallback wire, который ещё ни разу не дозвонился, не
  считается там здоровым, пока не пройдёт fallback-дайл или
  валидация fallback-wire пробой (см. ниже).
- Per-wire probe walks. Когда primary в этом цикле упал И у
  аплинка есть fallback, шедулер делает дополнительный probe-проход
  по активному fallback wire — индекс `max(active_wire, 1)` — через
  синтетическое per-wire представление аплинка
  (`UplinkConfig::wire_view`). При успехе fallback-wire probe сам
  штампует `last_any_wire_success`, так что пассивные аплинки без
  клиентского трафика всё равно получают валидацию fallback'а и
  получают `*_health_effective = true`. Обходит
  warm-standby слоты и не трогает penalty / cooldown родителя — этот scoring-state размечен
  под primary'ский трафик. Fallback-wire probe кормит свою
  собственную per-wire EWMA-слотину, так что cross-uplink скоринг
  ранжирует аплинк по реально работающему wire'у, а не по
  (возможно устаревшему) primary-сэмплу.
- Тот же any-wire-сигнал кормит effective health на snapshot /
  Prometheus / дашборде. `UplinkSnapshot::tcp_health_effective` (и
  соответствующая Prometheus-gauge
  `outline_ws_uplink_health_effective`) отражает «доставляет ли
  аплинк трафик?»: probe-подтверждённое ИЛИ any-wire недавно работал.
  Legacy `tcp_healthy` / `outline_ws_uplink_health` сохраняет
  probe-only вердикт для дашбордов, которым нужно именно primary-
  здоровье. Тон строки в `outline-ui` читает `*_health_effective`, так
  что аплинк с probe-мёртвым primary, но рабочим fallback'ом,
  показывается здоровым.

#### Список обходов

- Warm-standby пул обслуживает один wire на транспорт
  (`StandbyCtx::wire`): `active_wire` аплинка при включённом
  `tun_wire_dial`, иначе всегда wire 0. Дозвон на любой другой wire идёт
  мимо пула: носитель из пула принадлежит другому wire'у с другим
  транспортом или кредами. Mode-downgrade окно, наоборот, уже per-wire
  (см. `fallback_mode_downgrades` и `effective_*_mode_for_wire`), так
  что fallback wire, наблюдающий собственный даунгрейд носителя,
  закрывает только свой слот.
- DNS-кэш и per-uplink fingerprint scope сохраняются через
  wire-свитчи; собственный resume-токен редайлящейся сессии — тоже (он
  едет с сессией, а не с wire'ом).
- RTT EWMA — per-wire. Primary живёт в существующем
  `rtt_ewma` слоте на `PerTransportStatus`; у каждого fallback wire'а
  свой слот в `fallback_rtt_ewma` (lazy-extend при первой записи,
  индекс `wire_index - 1`). Per-wire probe walk подкладывает
  латенси fallback-пробы в его собственный слот, а cross-uplink
  скоринг (`scoring_base_latency`) читает EWMA текущего active
  wire'а. Так что когда dial-loop перевёл `active_wire` на fallback,
  скоринг ранжирует аплинк против соседей по реально работающему
  wire'у, а не по primary (потенциально устаревшему или
  принадлежащему уже сломанному wire'у) значению. Холодный старт
  сразу после wire-flip'а — fallback-слот пустой — на один probe-
  цикл откатывается на primary EWMA, пока per-wire probe не
  заштампует свежий сэмпл.
- Две Prometheus-gauge'и отдают RTT EWMA на разных уровнях
  семантики. `outline_ws_uplink_rtt_ewma_seconds{transport,uplink}`
  сохраняет legacy primary-only вердикт — пригодится для здоровья
  именно сконфигурированного primary независимо от того, какой wire
  сейчас тянет трафик. `outline_ws_uplink_active_wire_rtt_ewma_seconds{transport,uplink}`
  отдаёт EWMA wire'а, реально несущего трафик; равен legacy gauge
  при `active_wire == 0`, иначе читает соответствующий
  `fallback_rtt_ewma` слот. Операторы, графящие user-visible
  latency / алертящие по real-traffic RTT, используют active-wire
  gauge; primary-health алерты остаются на legacy gauge.

#### UDP-кандидатура

- UDP-фильтр кандидатов (`supports_transport_for_scope`)
  консультируется с `UplinkConfig::supports_udp_any()`, так что
  аплинк, у которого primary — TCP-only (например, WS-аплинк без
  `udp_ws_url`), но fallback UDP-capable, всё равно попадает в
  UDP-выдачу.

#### Поддерживаемые wire-формы VLESS-fallback'а

- Обе формы работают как VLESS-fallback: `ws_h1` /
  `ws_h2` / `ws_h3` (WS-семейство) и `xhttp_h1` / `xhttp_h2` /
  `xhttp_h3` (XHTTP-семейство). Каждый fallback-wire отслеживается
  независимо — его слот per-wire mode-downgrade отдельный от
  primary, поэтому даунгрейд носителя fallback-wire'а кэпит только
  его слот, не загрязняя mode-tracking primary.

### Inline-стенограмма `[outline]`

Inline-форма (`tcp_ws_url` и т. п. прямо на `[outline]`) не
поддерживает fallback'и — для них объявите явный массив
`[[outline.uplinks]]`.

## Контроль срока TLS-сертификатов

Независимо от data-path проб прокси раз в 6 часов (плюс один раз при
старте и после перезагрузки конфига) выполняет фоновую проверку: открывает
прямое TLS-соединение к собственному endpoint'у каждого аплинка — ко
всем `wss://` / `https://` хостам по primary и fallback wire'ам,
дедуплицированным по `(host, port)` и с `fwmark` аплинка — и читает поле
`notAfter` листового сертификата. Соединение принимает сертификат
независимо от валидности (поэтому уже протухший серт всё равно
считывается) и сразу закрывается, не обмениваясь данными. Это внешний
сертификат самого сервера аплинка — в отличие от data-path пробы
`[outline.probe.tls]`, которая проверяет внешний SNI *через* туннель.

Ближайший `notAfter` среди endpoint'ов аплинка отдаётся двумя путями:

- Prometheus: `outline_ws_uplink_cert_expiry_timestamp_seconds{group,uplink,endpoint}`
  — срок как Unix-таймстамп в секундах с лейблом `endpoint` (`host:port` или
  `[ipv6]:port` самого скорого сертификата). Отсутствует до первой проверки и
  для аплинков без TLS-endpoint. Алерт настраивайте
  со своим порогом, например
  `outline_ws_uplink_cert_expiry_timestamp_seconds - time() < 14 * 86400`.
- Control API: `GET /control/topology` отдаёт у каждого аплинка
  `cert_not_after_unix_ms` (Unix-миллисекунды) и `cert_endpoint` (`host:port`);
  поля отсутствуют до первой проверки и у аплинков без TLS-endpoint.

Проверка собирается с фичей `metrics` (она включает
`outline-uplink/cert-check`, а та тянет X.509-парсер через
`outline-transport/cert-check`); сборка `--no-default-features` без
`metrics` не содержит ни проверки, ни парсера.

## `/control/uplink_groups` (CRUD)

GET отдаёт секции `[[uplink_group]]` (`{name, uplink_count, config}`); POST
создаёт (пустую) группу; PATCH мержит политику в существующую группу по имени
(имя неизменяемо); DELETE удаляет группу без аплинков. Любая мутация стейджит
изменение в `config.toml`; `POST /control/apply` применяет новый набор групп
(`registry.apply_new_groups`) без рестарта. Пер-групповая LB/reselect-политика
валидируется на каждой мутации тем же загрузчиком, что и на старте.

## Быстрое обнаружение недоступности L4 и схлопывание каскада проводов

Чтобы избежать задержек 30–120 с при недоступности `host:port` на уровне L4 и при
этом сохранить браузерный профиль трафика:

- **Двухфазный L4-бюджет (`l4_connect_timeout`)**: базовая достижимость L4
  (TCP `connect()` или приём первой UDP-датаграммы в QUIC-рукопожатии)
  ограничена `2/10` от `fresh_connect_timeout()` в пределах `[1500ms, 15s]`
  (`2.0 с` при дефолтном бюджете `10 с`; `6.0 с` на Android 3G; `12.0 с` на 2G).
  Если сервер ответил на L4, для TLS/HTTP-рукопожатия сохраняется полный
  `fresh_connect_timeout()`.
- **Мягкий хедж QUIC и пропуск H2→H1**: гонка QUIC использует однократный мягкий
  хедж на `800 мс` (`HEDGE_SCHEDULE`). При сбое H2/H1 на уровне L4
  (`L4ConnectError`) бессмысленный повтор HTTP/1.1 к тому же `host:port`
  пропускается, а ошибка помечается маркером `EndpointUnreachable`.
- **Схлопывание каскада проводов**: `UplinkManager::dial_over_wires` запоминает
  недоступные ключи `(host, port, fwmark, dscp, ipv6_first, ipv4_only)` в рамках
  дозвона и пропускает оставшиеся провода с тем же мёртвым эндпоинтом, сокращая
  отказ 4-проводного аплинка со ~120 с до `2–4 с`.
- **Немедленный `unhealthy` и параллельный watchdog пробника**: ошибка
  `EndpointUnreachable` на одноэндпоинтовом аплинке обходит гейт раунда
  `shuffle_wires` и `min_failures`, сразу переводя плоскость в `unhealthy`.
  Фоновый пробник запускает параллельный L4-watchdog после
  `endpoint_check_timeout` для прерывания зависших проверок, а дебаунс
  пробуждения пробника адаптируется к `probe.interval` (`2 с` при
  `interval < 60s`, `15 с` в энергосберегающем мобильном профиле).

## Двухуровневая Exit Affinity

При автоматическом аварийном переключении (`SwitchIntent::Failover`) клиент по
возможности сохраняет точку выхода:

1. **Уровень 1 (тот же хост, другой провайдер/маршрут)**: `failover_order` при
   равном весе отдаёт приоритет здоровому аплинку с тем же основным `host`, что
   у упавшего активного аплинка, независимо от разницы в RTT.
2. **Уровень 2 (кластерная mesh Exit Affinity `X-Outline-Home-Affinity`)**: в
   группе с `shared_resume = true` после автоматического фейловера на соседа `B`
   новые сессии передают заголовок `X-Outline-Home-Affinity: <pinned_home_id>`.
   Edge `B` генерирует уникальный `SessionId` с шардом домашнего сервера `A` и
   открывает новую сессию через mesh (`9443/udp`), сохраняя выход с `A` (с
   таймаутом Фазы 1 в `1.2 с` и прозрачным фоллбэком на локальный выход с `B`,
   если `A` мёртв и по mesh).
3. **Сброс при ручном и плановом переключении**: ручное переключение
   (`/control/activate`, `/switch`) и плановый/ручной реселект (`reselect_at`,
   `reselect_interval`, `/control/reselect`) полностью сбрасывают
   `home_affinity_active` и `pinned_home_id`, так что новые сессии выходят
   напрямую с нового выбранного сервера.

### Режим единого выхода в `active_active` (`single_exit`)

Когда кластерная группа настроена с `mode = "active_active"` и
`shared_resume = true`, опция `single_exit` включена по умолчанию (задайте
`single_exit = false` явно для отключения; включение `single_exit = true` без
`active_active` + `shared_resume` отклоняется при загрузке конфига):

- **Вход через все аплинки, единый выход**: новые потоки распределяются
  взвешенно-случайно по всем здоровым аплинкам
  (`weight × penalty_weight × loss_factor`), игнорируя малую разницу в RTT и
  отключая переключение по RTT-`hysteresis` для живых sticky-маршрутов
  (`per_flow`, `per_client`, `per_uplink`), чтобы трафик равномерно входил по
  всем доступным каналам. При этом `active_uplinks.global` отслеживает
  выходной аплинк/хост, а все аплинки отправляют
  `X-Outline-Home-Affinity: <pinned_home_id>`, направляя выход всех сессий
  через этот один узел кластера.
- **Защита холодного старта**: пока `pinned_home_id` пуст, задать его могут
  только аплинки выбранного выходного хоста (пока хотя бы один аплинк на этом
  хосте здоров).
- **Падение выхода и ручное/плановое переключение**: при падении выходной ноды
  соседний `Edge` делает локальный фоллбэк и фиксирует свой шард новым выходом
  (без `auto_failback` при восстановлении прежнего выхода). Переключения
  оператора (`/control/activate`, `/switch`) и реселекты (`reselect_at`,
  `reselect_interval`, `reselect_sync`, `/control/reselect`) переносят
  закреплённый выход на другой хост и очищают `pinned_home_id` без сброса
  активных потоков. Прогретые `warm_standby`-пулы очищаются при смене эпохи, а
  `outline-server` прозрачно переоткрывает устаревшие (`>= 3 с`)
  `home_affinity` mesh-потоки при `attach_fresh`.
