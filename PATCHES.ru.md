# Локальные патчи

Единый источник истины по локальным патчам на vendored-крейты.
*English version: [PATCHES.md](PATCHES.md).*

Монорепо vendor'ит и патчит шесть upstream-крейтов: `h3` для работы с HTTP/3
request streams и SETTINGS, а также `h3-quinn`, `quinn-proto`, `quinn-udp`,
`rustls` и `hyper` — чтобы QUIC transport parameters, DSCP в `cmsg`
QUIC-сокетов, TLS ClientHello и регистр HTTP/1.1-заголовков клиента совпадали
с профилем и политикой маршрутизации ОС. Пропатченные копии лежат в `vendor/h3`,
`vendor/h3-quinn`, `vendor/quinn-proto`, `vendor/quinn-udp`, `vendor/rustls`
и `vendor/hyper`, подключены через
`[patch.crates-io]` в корневом `Cargo.toml` (и `android/rust/Cargo.toml`). Файлы
`.patch` в корне репозитория — review- и maintenance-артефакты; сборки
используют vendored-копии.

Регенерированы против:

- `h3` — crates.io `h3 0.0.8`.
- `h3-quinn` — crates.io `h3-quinn 0.0.10`.
- `quinn-proto` — crates.io `quinn-proto 0.11.19`.
- `quinn-udp` — crates.io `quinn-udp 0.5.16`.
- `rustls` — crates.io `rustls 0.23.46`.
- `hyper` — crates.io `hyper 1.12.0`.

## Артефакты-патчи

| Файл | Что покрывает |
|------|---------------|
| [`h3-0.0.8.patch`](h3-0.0.8.patch) | все отличия `vendor/h3` от upstream `h3 0.0.8` |
| [`h3-quinn-0.0.10.patch`](h3-quinn-0.0.10.patch) | все отличия `vendor/h3-quinn` от upstream `h3-quinn 0.0.10` (только `src/`) |
| [`quinn-proto-0.11.19.patch`](quinn-proto-0.11.19.patch) | все отличия `vendor/quinn-proto` от upstream `quinn-proto 0.11.19` (`src/` и `Cargo.toml`) |
| [`quinn-udp-0.5.16.patch`](quinn-udp-0.5.16.patch) | все отличия `vendor/quinn-udp` от upstream `quinn-udp 0.5.16` (`src/` и `Cargo.toml`) |
| [`rustls-0.23.46.patch`](rustls-0.23.46.patch) | все отличия `vendor/rustls` от upstream `rustls 0.23.46` (`src/` и `Cargo.toml`) |
| [`hyper-1.12.0.patch`](hyper-1.12.0.patch) | все отличия `vendor/hyper` от upstream `hyper 1.12.0` (только `src/`) |

## Модули-гейты

Весь production-код обращается к пропатченной поверхности API через пять
модулей-гейтов (клиентский h3, серверный h3, клиентский QUIC, клиентский rustls,
клиентский hyper):

- [`crates/outline-transport/src/h3/vendored.rs`](crates/outline-transport/src/h3/vendored.rs) — клиент
  (завершение request stream после ошибки записи и quarter stream id для RFC 9297).
- [`bins/outline-server/src/server/h3/vendored.rs`](bins/outline-server/src/server/h3/vendored.rs) — сервер
  (разделение/завершение request stream и пропатченный `quinn-proto`
  `MtuDiscoveryConfig::first_probe` для `[server.h3].mtu_first_probe`,
  `TransportConfig::server_handshake_datagram_size` для лимита 1200 байт на
  серверное рукопожатие).
- [`crates/outline-transport/src/quic/vendored.rs`](crates/outline-transport/src/quic/vendored.rs) — клиент, пропатченный
  `quinn-proto` (`TransportConfig::initial_stream_receive_window`, браузерные опции
  transport parameters, `TransportConfig::initial_crypto_layout`,
  `TransportConfig::fixed_spin_bit`, `MtuDiscoveryConfig::first_probe` /
  `first_probe_caps` и `PathStats::plpmtud_settled`).
- [`crates/outline-transport/src/tls_vendored.rs`](crates/outline-transport/src/tls_vendored.rs) — клиент, пропатченный
  `rustls` (`ClientConfig::client_hello_shape` с `ClientHelloShape` /
  `ExtensionOrder`, `kx_group::SECP521R1` и `apply_tls_hello_profile`, который
  превращает браузерный TLS-профиль hello — QUIC или TCP — в `ClientHelloShape`).
- [`crates/outline-transport/src/hyper_vendored.rs`](crates/outline-transport/src/hyper_vendored.rs) — клиент, пропатченный
  `hyper` (`ext::HeaderCaseMap`: `header_case_map` строит браузерное HTTP/1.1-написание
  каждого заголовка через `request_headers::h1_wire_name`, а `set_h1_header_case`
  прикрепляет карту к запросу `xhttp_h1` — без профиля ничего не прикрепляет).

Ребейз vendored-крейтов на новый upstream начинай (и в идеале заканчивай) в
этих файлах-гейтах. Job `feature matrix + monorepo invariants` в
`.github/workflows/ci.yml` грепает `bins/*/src` и `crates/*/src` и падает, если
пропатченный API встречается вне своего гейта. Пути с `/tests/` — исключение:
тестовые модули намеренно изображают клиентскую сторону.

| Шаг CI | Что ищется | Где разрешено |
|---|---|---|
| `invariant — patched quinn-proto API only behind the gate module` | `initial_stream_receive_window`, браузерные сеттеры transport parameters (`.advertise_min_ack_delay(`, `.version_information(`, `.transport_parameter_order(`, …), `.initial_crypto_layout(`, `.fixed_spin_bit(`, `.server_handshake_datagram_size(`, `.first_probe(`, `.first_probe_caps(`, `plpmtud_settled` | `crates/outline-transport/src/quic/vendored.rs`, `bins/outline-server/src/server/h3/vendored.rs` |
| `invariant — patched rustls API only behind the gate module` | `client_hello_shape`, `ClientHelloShape`, `ExtensionOrder`, `kx_group::SECP521R1` | `crates/outline-transport/src/tls_vendored.rs` |
| `invariant — patched hyper API only behind the gate module` | `HeaderCaseMap`, `hyper::ext::*` (сканирует ещё и `android/rust/src`) | `crates/outline-transport/src/hyper_vendored.rs` |

## h3 (0.0.8)

Логические изменения в `h3-0.0.8.patch`:

1. RFC 9220 WebSocket (`src/ext.rs`, `src/lib.rs`) — код оставлен от прежнего
   WebSocket-носителя и сейчас не используется production-кодом. Сохраняй этот
   патч и рецепт ребейза на upstream до отдельного ревью, которое решит,
   удалять ли их.
2. `fix-h3-poll-write` (`src/connection.rs`, `src/client/stream.rs`,
   `src/server/stream.rs`) — добавляет `queue_send` / `poll_drain` /
   `queue_grease` / `poll_quic_finish`, чтобы `AsyncWrite::poll_write` и
   `poll_shutdown` не пересоздавали `send_data`-future на каждый poll. Старый
   код делал двойную запись при заполненном QUIC send-буфере; h3-quinn
   репортит это как `H3_INTERNAL_ERROR`, что закрывает всё QUIC-соединение и
   рвёт все мультиплексированные сессии на нём.
3. Vendoring-trim (`Cargo.toml`) — убраны dev-dependencies, чтобы
   workspace их не тянул.
4. `caddy-settings` (`src/config.rs`, `src/proto/frame.rs`, `src/server/builder.rs`) —
   эмуляция HTTP/3 SETTINGS под Caddy (quic-go): опускает пустые WebTransport-параметры
   (0x2b, 0x2c) и `H3_DATAGRAM` (0x33) при выключенных датаграммах, выстраивает порядок
   параметров `0x06 (MAX_FIELD_SECTION_SIZE)` -> `0x33 (H3_DATAGRAM)` -> `0x08 (ENABLE_CONNECT_PROTOCOL)`
   и добавляет метод инспекции записей `build_settings_entries` для тестирования.

## quinn-proto (0.11.19)

Baseline — crates.io `quinn-proto 0.11.19`. Логические изменения в
`quinn-proto-0.11.19.patch`:

1. `advertised-stream-window` (`src/config/transport.rs`,
   `src/transport_parameters.rs`, `src/connection/mod.rs`,
   `src/connection/streams/{state,mod,recv}.rs`) — новое
   `TransportConfig::initial_stream_receive_window(Option<VarInt>)`. Это значение
   уходит в `initial_max_stream_data_*` transport parameters и служит начальным
   кредитом каждого потока на приём (включая принимающую половину локально
   открытых bidi-потоков); `stream_receive_window` остаётся окном, до которого
   поток расширяется, когда приложение впервые опрашивает его на чтение
   (`MAX_STREAM_DATA` ставится в очередь, даже если байты ещё не прочитаны). Нужно, чтобы
   H3-клиент объявлял в Initial окно браузера (видно пассивному DPI), а работал с
   большим (последующие `MAX_STREAM_DATA` зашифрованы). `None` (дефолт) — поведение
   upstream; сервер патч не использует. `max_stream_data` считает разницу через
   `saturating_sub`, чтобы рабочее окно меньше объявленного не паниковало.
2. `browser-shaped-transport-parameters` (`src/config/transport.rs`,
   `src/transport_parameters.rs`) — опции `TransportConfig`, нужные H3-клиенту,
   чтобы transport parameters в Initial совпадали с браузером:
   `advertise_min_ack_delay`, `send_grease_transport_parameter`,
   `advertise_max_idle_timeout` (локальный idle продолжает действовать),
   `advertise_max_udp_payload_size`, `advertised_max_datagram_frame_size`,
   `version_information` (RFC 9368: выбранная версия v1, `other_versions` из
   фиксированных версий и GREASE-слотов на соединение, при необходимости
   переставленных) и `extra_transport_parameters` (сырые `(id, value)`, вплетаются в
   случайные позиции общего перемешанного порядка). Лимиты:
   `extra_transport_parameters` принимает не более 2 параметров (3-й из 3 слотов
   занят под `version_information`) со значениями не длиннее 16 байт; иначе сеттер
   паникует. Сеттер также проверяет, что id extra не совпадает ни с одним id, который
   пишет сам quinn (`TransportParameterId::SUPPORTED`), ни с `version_information`
   (0x11). `advertised_max_datagram_frame_size` не должен превышать
   `datagram_receive_buffer_size`. `version_information` — только для клиента
   (выбранная версия всегда QUIC v1). Дефолты повторяют upstream, и с дефолтами rng
   расходуется в том же порядке, что и в upstream (extras и `version_information`
   обращаются к нему только когда заданы), поэтому сервер, не использующий эти
   опции, не затронут.
3. `browser-order-and-firefox` (`src/config/transport.rs`,
   `src/transport_parameters.rs`, `src/cid_queue.rs`, `src/connection/mod.rs`,
   `src/connection/streams/{state,mod,recv}.rs`, `src/lib.rs`) — опции для
   Safari- и Firefox-профилей:
   `transport_parameter_order` (`Shuffled` / `Fixed` / `Rotated`; в `Rotated`
   сдвигаются только штатные параметры), `initial_stream_receive_windows`
   (начальный кредит по направлениям, по классу потока; пулы освобождённых `Recv`
   тоже поделены по классам), `advertised_active_connection_id_limit` (кольцевой
   буфер remote CID на 8 записей; проверка идёт по объявленному лимиту с потолком 8,
   дефолт 5; больше 8 активных CID от пира завершает соединение
   `CONNECTION_ID_LIMIT_ERROR`) и `max_ack_delay_ms` (объявляется и задаёт
   локальный ACK-таймер). Все дефолты — upstream, rng в дефолтном режиме
   расходуется как в upstream, сервер опции не использует.
4. `mtud-first-probe` (`src/config/transport.rs`, `src/connection/mtud.rs`,
   `src/connection/stats.rs`, `src/connection/mod.rs`) — новый
   `MtuDiscoveryConfig::first_probe(Option<u16>)`: первый поиск сначала пробует этот размер.
   Если не задан `first_probe_caps(false)`, исход пробы ограничивает соединение: если проба
   подтверждена, поиск заканчивается и размер становится потолком следующих поисков; если
   отвергнута (потеряны все повторы), ниже него идёт обычный двоичный поиск, а потолком
   становится `first_probe - 1`. Потолок задаёт только исход первой пробы, потери других проб
   его не меняют, а чёрная дыра до её исхода оставляет потолок пустым. При сбросе или миграции
   пути первая проба взводится заново, потолок очищается (он привязан к пути).
   `PathStats::plpmtud_settled` сообщает, что поиск не идёт, в том числе после чёрной дыры, то
   есть не означает, что поиск удался. Первая проба выше верхней границы поиска
   (`upper_bound`, ещё и ограниченной `max_udp_payload_size` пира) при старте поиска
   опускается до неё; сам сеттер ограничивает значение только числом 65527. `None` (по
   умолчанию) сохраняет поведение upstream.
   `MtuDiscoveryConfig::first_probe_caps(false)` превращает первую пробу в затравку:
   подтверждённая затравка не заканчивает поиск (он продолжается вверх от неё и всегда
   пробует верхнюю границу, если она выше, даже ближе `minimum_change`), с отвергнутой поиск
   идёт ниже неё как обычно. Если поиск с затравкой закончился, отвергнув хоть одну пробу (в
   том числе саму затравку), его итоговая верхняя граница — на единицу меньше наименьшего
   отвергнутого размера — становится потолком следующих поисков; поиск без отказов потолка
   не ставит. Без этого потолка затравка, подтверждённая чуть ниже верхней границы, при
   каждом повторном поиске раз в `interval` снова пробовала эту границу и теряла её — всю
   жизнь соединения.
   Кто чем пользуется: H3-клиент берёт размер из своего кэша MTU пути — живую запись как
   ограничивающую первую пробу, истёкшую (не старше 30 суток) как затравку, поэтому
   перепроверка находит прежний или выросший путь без лесенки; сервер — только
   `[server.h3].mtu_first_probe`, всегда с потолком.
5. `initial-crypto-layout` (`src/config/{transport,mod}.rs`, `src/lib.rs`,
   `src/connection/initial_crypto.rs`, `src/connection/mod.rs`) — новый
   `TransportConfig::initial_crypto_layout(InitialCryptoLayout)`: как клиент раскладывает
   ClientHello по CRYPTO-кадрам своих Initial. `Contiguous` (по умолчанию) — upstream.
   `Chaos` (Chrome) и `SniSlice` (Firefox) делят hello поровну между нужными Initial:
   первый несёт оба конца hello, следующие — один непрерывный диапазон. `SniSlice` режет
   посередине имени хоста в SNI и кладёт первой часть после разреза (neqo; если SNI дальше
   середины — всю часть после разреза и конец головы). `Chaos` отрезает голову случайной
   длины 40–100 байт, затем в каждом пакете добавляет до 10 разрезов CRYPTO и до 10 PING,
   перемешивает кадры и рассыпает между ними PADDING (QUICHE). Парный метод
   `TransportConfig::initial_datagram_size(u16)` (по умолчанию 1200, ограничен диапазоном
   `1200..=path.current_mtu()`) задаёт целевой размер UDP payload клиентских Initial
   (1250 для Chrome на первой попытке IPv4, 1252 для Firefox, 1200 для Safari и IPv6).
   Если первое рукопожатие ещё не завершилось через 800 мс, клиент делает запасную
   попытку с нового исходного порта и Initial по 1200 байт. Это позволяет завершить
   рукопожатие на маршрутах, которые отбрасывают более крупные клиентские датаграммы.
   Запланированный пакет несёт
   только свои кадры и добивается до этого целевого размера, так что за ним ничего не
   склеивается. План строится только для целого ClientHello с offset 0; его кадры лежат в
   `pending.crypto`, поэтому потери переотправляются как обычно, а пакет, не нашедший своих
   кадров в начале очереди или места под них, сбрасывает план, и дальше работает цикл
   upstream. Место проверяется для всего разложенного пакета (кадры, разрезы, PING,
   PADDING) до записи, так что добивка не обрезает уже записанный кадр. Сброс пространства
   Initial (в том числе при Retry) сбрасывает и план: hello, заново поставленный в очередь
   после Retry, раскладывается с нуля. Сервер опцию игнорирует. Тесты:
   `src/connection/tests/initial_crypto.rs` (планировщик, совпадает с захватом Firefox),
   `src/tests/initial_crypto.rs` (рукопожатие с Retry и без, повторная раскладка hello
   после Retry, размер Initial); им нужны dev-dependencies upstream (см. п. 8).
6. `stream-chunk-limit` (`src/connection/assembler.rs`,
   `src/connection/streams/recv.rs`) — предел числа несмежных кусков, которые может
   держать принимающий поток, теперь зависит от кредита, открытого собеседнику (от
   offset чтения до последнего отправленного `MAX_STREAM_DATA`): один кусок на 1280 байт
   этого окна, но не меньше 1024, как в upstream. Upstream 0.11.19 закрывает соединение
   с `INTERNAL_ERROR` «too many gaps in stream buffer», если после склейки остаётся
   больше 1024 кусков; этот предел рассчитан на его окно по умолчанию 1,25 МБ. H3-клиент
   выдаёт 8 МиБ, профили сервера `medium` / `large` — 4 / 16 МиБ. Пока offset чтения
   ждёт потерянный пакет, на пути с потерями такое окно набирает больше 1024 дыр, и
   приёмник рвал всё соединение (на парке: один edge-узел от одного exit-узла, около трёх соединений в
   сутки, до 184 потоков в каждом). Накладные расходы на кусок занимают ту же долю
   окна, что в upstream, склейка запускается при двойном пределе, CRYPTO-потоки
   остаются с 1024. Тесты: `assembler::test::chunk_limit_scales_with_open_window`,
   `gapped_stream_within_large_window_is_accepted`,
   `bounded_chunks_under_low_over_allocation_large_window`,
   `streams::recv::tests::gaps_are_bounded_by_the_open_window` (без патча падает с
   «too many gaps»); им нужны dev-dependencies upstream (см. п. 8).
7. `fixed-spin-bit` (`src/config/transport.rs`,
   `src/connection/packet_builder.rs`) — новое
   `TransportConfig::fixed_spin_bit(Option<bool>)`. С `Some(v)` каждый пакет с коротким
   заголовком несёт `v` в spin bit; `None` (по умолчанию) оставляет поведение upstream.
   Upstream предлагает два режима: рабочий spin bit на 7 соединениях из 8
   (`allow_spin(true)`) или независимый случайный бит на пакет (`allow_spin(false)`).
   Chromium не делает ни того, ни другого: quiche шлёт `spin_bit_enabled_ && next_spin_bit`,
   бит включается только вызовом `QuicConfig::set_enable_spin_bit` вместе с флагом
   `quic_enable_spin_bit`, оба по умолчанию выключены, и Chromium не выставляет ни один
   из них — его spin bit всегда 0. Бит лежит вне header protection и виден любому
   наблюдателю на пути, поэтому профилю Chromium H3-клиента нужна константа. Состояние
   spin по входящим пакетам по-прежнему отслеживается; подменяется только записываемое
   значение, случайное число при этом не берётся. Тест (в `outline-transport`, через
   UDP-реле, которое записывает первый байт каждой клиентской датаграммы):
   `quic::tp_profile::tests::chromium_profile_sends_a_zero_spin_bit`.
8. Vendoring-trim (`Cargo.toml`) — убраны dev-dependencies (upstream `rcgen` с
   дефолтным `ring` нарушил бы инвариант aws-lc-rs).
9. `caddy-grease-id` (`src/transport_parameters.rs`) — в `generate_reserved_id` случайное
   число $N$ для идентификатора GREASE-параметра (`31 * N + 27`) генерируется из одного
   случайного байта `0..=255`, в точности как в quic-go (Caddy). В результате varint ID
   занимает 1 или 2 байта (`27..=7932`) вместо 8 байт varint из upstream quinn-proto.
10. `caddy-version-negotiation` (`src/endpoint.rs`) — при отправке пакета Version
    Negotiation (ответ на Initial с неподдерживаемой версией) случайная reserved-версия
    вида `0x?a?a?a?a` (RFC 9000 §15) генерируется динамически (`(rng.random::<u32>() & 0xf0f0_f0f0) | 0x0a0a_0a0a`)
    и вставляется на случайную позицию в списке поддерживаемых версий, как в quic-go (Caddy).
    Это устраняет статическую сигнатуру Quinn (`0x0a1a_2a3a` на позиции 0). Тест:
    `server::h3::tests::version_negotiation_greases_reserved_version_and_randomizes_position`.

11. `caddy-server-handshake-datagrams` (`src/config/transport.rs`, `src/connection/mod.rs`)
    — публичный HTTP/3-слушатель ограничивает UDP-payload до 1200 байт на время
    серверного рукопожатия через `TransportConfig::server_handshake_datagram_size`.
    Настройку задаёт серверный модуль vendored API. Лимит не меняет MTU пути, его поиск
    и конфигурацию кластерного endpoint.

Проверка соответствия: применить патч к чистой копии crates.io 0.11.19 и сравнить
`diff -r src/` — совпадение побайтово.

Перенесён с 0.11.15 на 0.11.19 ради исправлений RustSec из 0.11.17–0.11.18
(удалённые паники на STREAM-кадрах нулевой длины, на `min_ack_delay` пира и в учёте
датаграмм; неограниченный рост очереди отзыва CID, сборки потока и DATAGRAM).
Upstream за это время перешёл на `rand` 0.10, поэтому пропатченный код называет
трейты `rand::Rng` (бывший `RngCore`) и `rand::RngExt` (бывший `Rng`); поведение не
изменилось. Ещё upstream 0.11.19 отвергает transport parameter, у которого разобранная
длина не совпадает с объявленной; GREASE, `version_information` и дополнительные
параметры патча и так пишут согласованные длины.

## rustls (0.23.46)

Baseline — crates.io `rustls 0.23.46`. Изменения в `rustls-0.23.46.patch`:

1. `client-hello-shape` (`src/client/client_conn.rs`, `src/client/builder.rs`,
   `src/client/hs.rs`, `src/client/common.rs`, `src/client/tls13.rs`,
   `src/client/ech.rs`, `src/msgs/handshake.rs`, `src/lib.rs`) — новое поле
   `ClientConfig::client_hello_shape: Option<Arc<ClientHelloShape>>` (по умолчанию
   `None`, выставляется в `builder.rs`; `ClientHelloShape` и `ExtensionOrder`
   реэкспортируются из `rustls::client`). H3-клиент с его помощью делает ClientHello
   в QUIC Initial таким же, как у браузера (вплоть до JA4); им же пользуются
   TCP-носители, проверка сертификата и HTTPS-проба для TCP ClientHello. Поля:
   - `omit_extended_master_secret`, `omit_ec_point_formats`,
     `omit_status_request` — не отправлять расширения 23 / 11 / 5;
   - `extra_extensions: Vec<(u16, Vec<u8>)>` — расширения, записываемые как есть и
     упорядочиваемые наравне со штатными; запись со штатным типом заменяет
     кодирование rustls, записи `pre_shared_key` игнорируются, типы учитываются как
     отправленные (эхо сервера не считается непрошеным расширением). Типы не
     дедуплицируются и не должны совпадать со значениями GREASE; при настоящем (не
     GREASE) ECH тип, который внутренний hello сжимает, был бы записан дважды — ни
     один наш профиль так не делает;
   - `grease` — GREASE по RFC 8701 в стиле BoringSSL: случайные значения `0x?A?A`,
     вытягиваемые раз на соединение (после всей случайности upstream и
     сохраняемые через HelloRetryRequest), первыми в `cipher_suites`,
     `supported_groups` и `supported_versions`, первая запись `key_share` с
     однобайтным ключом `00` (пропадает после HRR, называющего группу), и два
     различных GREASE-расширения: первое пустое, последнее с `00` (за ним идёт
     только `pre_shared_key`);
   - `extension_order: ExtensionOrder` — `Upstream` (перемешивание rustls, затем
     ECH, затем `pre_shared_key`), `ShuffledWithEch` (ECH перемешивается со
     всеми, `pre_shared_key` последним) или `Fixed(Vec<u16>)` (сначала
     перечисленные типы, неотправляемые пропускаются, остальные — в порядке
     upstream; поэтому неперечисленный ECH идёт после всех прочих расширений, и за
     ним следуют только замыкающее GREASE-расширение, если включено, и
     `pre_shared_key`; GREASE-расширения первые и последние независимо от списка).
     Порядок сохраняется в ClientHello после HRR;
   - `extra_key_share_groups: Vec<NamedGroup>` — дополнительные записи `key_share`
     после штатных (группы без поддержки TLS 1.3 или уже предложенные
     пропускаются). Клиент хранит их закрытые ключи и, если ServerHello выбрал
     одну из этих групп, завершает обмен с ней, а не падает (`tls13.rs`); HRR с
     запросом уже предложенной так группы отвергается как недопустимый. После HRR
     без группы они отправляются снова, после HRR с группой — отбрасываются;
   - `ech_grease_payload_lengths: Vec<u16>` — длина поля `payload` (с тегом AEAD)
     у GREASE `encrypted_client_hello` (`ech.rs`): пустой список — размер по
     правилам rustls, одно значение — ровно оно, несколько — равновероятный выбор
     на соединение (rejection sampling на `SecureRandom` конфига, после генерации
     HPKE-пары и до заполнения случайного payload). Настоящий ECH не затрагивается;
   - `wire_cipher_suites: Vec<CipherSuite>` — ровно тот `cipher_suites`, что уходит
     на провод, после GREASE-набора при `grease` и без renegotiation SCSV. Пусто
     (по умолчанию) — список rustls. Меняется только объявляемый список: наборы,
     которые rustls умеет согласовать, остаются провайдерскими, поэтому ServerHello
     с выбором набора, которого у провайдера нет (CBC, RSA-обмен, 3DES), завершает
     рукопожатие ошибкой. Список обязан содержать все наборы провайдера, которые
     конфиг должен уметь согласовать, — это проверяет `outline-transport`, не патч;
   - `advertise_tls12: bool` — добавить `0303` после `0304` в
     `supported_versions` на проводе даже для конфига только с TLS 1.3. Меняется
     лишь расширение: фильтрация наборов, SCSV, `extended_master_secret`, тикеты и
     проверка версии в ServerHello по-прежнему идут по реальным версиям конфига,
     так что сервер, ответивший TLS 1.2, проваливает рукопожатие. Для QUIC не
     нейтрально: поле игнорирует запрет TLS 1.2 в QUIC и положило бы `0303` в
     QUIC-hello, поэтому QUIC-профили держат его `false`. По умолчанию `false`;
   - `grease_signature_algorithms: bool` — при `grease` отдельное GREASE-значение
     (`0x?A?A`, свой случайный байт, сохраняется при HRR) идёт первым в
     `signature_algorithms`. Без `grease` игнорируется; принимаемые от сервера
     схемы по-прежнему определяет верификатор. По умолчанию `false`;
   - `alps: Vec<(Vec<u8>, Vec<u8>)>` — клиентская сторона ALPS
     (`application_settings`, новый кодпойнт 17613) в виде пар
     `(ALPN-протокол, настройки клиента)`. Непустое: hello несёт 17613 со списком
     объявленных ALPN-протоколов, у которых есть запись, в порядке ALPN (ни одного —
     расширения нет); кодируется как сырое расширение, поэтому так же участвует в
     `extension_order`, и hello побайтово равен тому, что давала прежняя сырая запись
     17613. В отправленные не записывается: 17613 в ServerHello остаётся
     незапрошенным, а в EncryptedExtensions (`tls13.rs`) принимается, только если
     согласованный ALPN-протокол есть в списке, — иначе, как и без ALPN, рукопожатие
     падает (`unsupported_extension`, `UnsolicitedEncryptedExtension`). Принятый
     ответ ставит настройки протокола в очередь (`ClientConnectionData`), и клиент
     шлёт их перед своими Certificate / Finished в handshake-сообщении
     `EncryptedExtensions` (тип 8) с единственным расширением
     `application_settings`; оно входит в транскрипт, поэтому его покрывают client
     Finished и секрет резюмпции, но не секреты application traffic (транскрипт до
     server Finished). Не шлётся, если early data принята (как в BoringSSL). QUIC
     ничего особого не требует: сообщение идёт в CRYPTO-данных Handshake-эпохи
     вместе с остальным полётом. Настройки сервера не сохраняются. Запись типа 17613
     в `extra_extensions` перекрывает поле (пишется как есть, считается
     отправленной, настройки клиента не шлются, а на ответ сервера ALPS клиент не
     отвечает, так что ждущий их сервер обрывает рукопожатие — абортом фронтов Google).
     Каждое значение настроек должно помещаться в u16-поля длины (не более 65531
     байт; `outline-transport` это проверяет assert'ом). Chrome кладёт свои HTTP/2
     SETTINGS в клиентские данные ALPS; у нас они пусты, поэтому зашифрованная
     запись второго полёта на несколько байт короче, чем у Chrome. По умолчанию пусто.

   Четыре новых поля по умолчанию пусты / `false`, и с такими значениями ClientHello
   и рукопожатие при `Some(shape)` структурно совпадают с прежними (QUIC-профили на
   проводе не меняются; при `grease` поток RNG получает один лишний байт под GREASE-значение
   signature algorithms, и случайные байты, взятые после него, сдвигаются). При `None` ClientHello, обработка ServerHello / HelloRetryRequest /
   EncryptedExtensions и порядок расхода случайности побайтово как в upstream; сервер
   (`outline-server`) и mesh кластера опцию не выставляют; её выставляет каждый клиентский
   TLS-дозвон (TCP- и QUIC-носители, проверка сертификата, HTTPS-проба через туннель).
2. secp521r1 (`src/crypto/aws_lc_rs/mod.rs`, `src/crypto/ring/kx.rs`) — новая
   группа `rustls::crypto::aws_lc_rs::kx_group::SECP521R1` (ECDH P-521 через
   aws-lc-rs, её предлагают Safari и Firefox). Она живёт в маленьком модуле в
   `aws_lc_rs/mod.rs`, потому что `ring/kx.rs` общий с провайдером *ring*, у
   которого P-521 нет; в этом файле только `KxGroup`, его поля и
   `uncompressed_point` стали `pub(crate)`. Группы нет ни в `DEFAULT_KX_GROUPS`, ни
   в `ALL_KX_GROUPS` — дефолты не меняются.
3. Vendoring-trim (`Cargo.toml`) — убраны dev-dependencies вместе с
   целями `[[example]]` и `[[bench]]` (их исходники, `Cargo.lock`, README и
   `.clippy.toml` не vendor'ятся), так же как у `quinn-proto`. `build.rs` —
   побайтово upstream.
4. caddy-server-emulation (`src/msgs/handshake.rs`, `src/server/tls13.rs`,
   `src/server/server_conn.rs`, `src/server/builder.rs`, `src/common_state.rs`,
   `src/msgs/fragmenter.rs`) — эмуляция сервера Caddy (Go 1.26 `crypto/tls`):
   - Порядок расширений ServerHello и HelloRetryRequest в TLS 1.3:
     `supported_versions` (0x002b) -> `key_share` (0x0033) -> `pre_shared_key` (0x0029).
     Upstream rustls кодировал `key_share` перед `supported_versions`;
   - Сервер TLS 1.3 поверх TCP формирует зашифрованные записи с учётом границ
     сообщений рукопожатия. Раскладка CRYPTO для QUIC сохраняется;
   - NewSessionTicket в TLS 1.3: отправка ровно 1 тикета (`send_tls13_tickets = 1`
     по умолчанию вместо 2), пустой `ticket_nonce` (0 байт вместо 32 случайных байт,
     в точности как в Go single-ticket), время жизни тикета `stateful_lifetime = 604800`
     секунд (7 суток, в точности как `ticketLifetime` в Go);
   - Динамический размер записей (dynamic record sizing): для `Side::Server`
     (`ServerConfig::dynamic_record_sizing = true` по умолчанию) размер записей
     application data ограничивается 1186 байтами открытого текста (~1208 байт на
     проводе вместе с TLS-заголовком и AEAD-тегом, что укладывается в TCP MSS при
     IPv6 MTU 1280) на первых 128 КиБ потока данных соединения, после чего
     увеличивается до максимальных 16 КиБ (в точности повторяя алгоритм
     `maxPayloadSizeForWrite` / `recordSizeBoostThreshold` из Go `crypto/tls`).

Фичи rustls `brotli` / `zlib` остаются выключенными: с ними сервер, который делит
vendored-крейт с клиентом, получил бы компрессоры и начал бы сжимать свой
сертификат. Декомпрессоры сертификата у клиента — в `outline-transport`
(`brotli-decompressor`, `flate2`, `ruzstd`), теперь они собираются всегда: их
используют и TCP-дозвоны.

Проверка соответствия: применить патч к чистой копии crates.io 0.23.46 (в объёме
vendored-файлов) и сравнить `diff -r` — пусто.

Перенесён с 0.23.40 на 0.23.46 ради исправлений RustSec из 0.23.45–0.23.46
(даунгрейд до классического обмена ключами через неаутентифицированный ServerHello,
сообщения рукопожатия, принятые через границу уровней шифрования, секреты в `Debug`,
проблемы ECH и brotli). Изменения upstream, которые пересекаются с патчем:

- `ClientHelloDetails::offered_cipher_suites`: клиент теперь отвергает ServerHello с
  набором, которого он не предлагал. Записывается `chp_payload.cipher_suites`, то есть
  уже после подмены формой (`wire_cipher_suites`, GREASE), поэтому сервер, выбравший
  объявленный набор, которого нет у провайдера, по-прежнему проваливает рукопожатие,
  теперь с `SelectedUnofferedCipherSuite`.
- Опция RFC 9149 `ticket_request` (`ClientConfig::send_ticket_request`) по умолчанию
  выключена, клиент её не выставляет, hello не меняется.
- `supports_version` учитывает протокол, поэтому QUIC-hello никогда не объявляет
  TLS 1.2; QUIC-конфиги и так только TLS 1.3.
- Провайдер aws-lc-rs теперь проверяет ML-DSA-44/65/87. Каждый клиентский dial
  объявляет `signature_algorithms` своего профиля дословно, так что клиентские dial'ы
  не меняются; клиент mesh-кластера сервера (`server/cluster/mesh/tls.rs`) без формы
  и теперь тоже предлагает ML-DSA. Схемы ML-DSA у Chrome теперь проверяются, а не
  только объявляются.

## hyper (1.12.0)

Baseline — crates.io `hyper 1.12.0`. Vendored-копия — upstream без изменений
(`Cargo.toml`, `Cargo.toml.orig`, `LICENSE`, `src/`; без vendoring-trim:
dev-зависимости hyper для path-крейта вне workspace не резолвятся). Изменения,
которые несёт `hyper-1.12.0.patch`:

1. `public-header-case-map` (`src/ext/mod.rs`) — только видимость:
   `hyper::ext::HeaderCaseMap` становится `pub` (поле остаётся приватным), как и
   его существующие `default()` (пустая карта) и `append(name, orig: Bytes)`; оба
   получают doc-комментарии, которых требует `#![deny(missing_docs)]`. Поведение не
   меняется: HTTP/1.1-клиент hyper и так пишет имя каждого заголовка из
   request-extension `HeaderCaseMap`, если она есть (n-е написание имени — с его
   n-м значением, имена без написания — как раньше), но снаружи крейта её
   нельзя было построить. `xhttp_h1` пользуется ею, чтобы писать имена заголовков в
   регистре браузера — у Chrome `sec-ch-ua*` строчными, остальные имена
   канонически, — чего не умеет единственная публичная опция hyper,
   `title_case_headers` (Title-Case для всех имён). Серверные крейты карту не
   строят, их провод не меняется.

Проверка соответствия: применить патч к чистой копии crates.io 1.12.0 (в объёме
vendored-файлов) и сравнить `diff -r` — пусто.

## quinn-udp (0.5.16)

Baseline — crates.io `quinn-udp 0.5.16`. Сохранённые файлы: `Cargo.toml`,
`Cargo.toml.orig`, `LICENSE-APACHE`, `LICENSE-MIT`, `build.rs`, `src/`
(`tests/`, `benches/` и `Cargo.lock` не включаются). Публичный API не изменён
(поведенческий патч; отдельный gate-модуль не требуется).

Изменения, которые несёт `quinn-udp-0.5.16.patch`:

- `vendoring-trim` (`Cargo.toml`) — убирает `[[test]]`, `[[bench]]`,
  `[dev-dependencies.criterion]` и `[dev-dependencies.tokio]` (path-крейт вне
  членов workspace не резолвит dev-зависимости).
- `preserve-socket-dscp` (`src/unix.rs`) — в upstream `prepare_msg` безусловно
  клал `cmsg` `IPPROTO_IP / IP_TOS` и `IPPROTO_IPV6 / IPV6_TCLASS` только с
  2-битным ECN пакета, чем на каждом `sendmsg`/`sendmsg_x` затирал старшие 6 бит
  DSCP, выставленные через `setsockopt` до обёртки сокета. `UdpSocketState::new`
  однократно читает `getsockopt` (`IP_TOS` / `IPV6_TCLASS`, включая best-effort
  `IP_TOS` на dual-stack сокете с fallback к `dscp_v6`), накладывает маску
  `0xfc` и сохраняет `(dscp_v4, dscp_v6)`; все четыре ветки `send()` передают их
  в `prepare_msg`, который пишет `(dscp_v4 as c_int) | ecn` и
  `(dscp_v6 as c_int) | ecn`. Когда DSCP на сокете не задан (`0`), провод
  остаётся побайтово равен upstream (`0 | ecn`); биты ECN (`0x03`) никогда не
  затираются. `src/windows.rs` не менялся (на не-Unix DSCP запрещён на уровне
  настройки сокетов/конфига).

Проверка соответствия: применить `quinn-udp-0.5.16.patch` к чистой копии
crates.io `0.5.16` (в объёме vendored-файлов) и сравнить `diff -r` — пусто.

## h3-quinn (0.0.10)

Baseline — crates.io `h3-quinn 0.0.10`. Сохранённые файлы: `Cargo.toml`,
`LICENSE`, `README.md`, `src/` (`Cargo.lock` не включается). Публичный API не
изменён (поведенческий патч; отдельный gate-модуль не требуется).

Изменения, которые несёт `h3-quinn-0.0.10.patch`:

- `safe-stop-sending-and-recv-id` (`src/lib.rs`) — в upstream
  `RecvStream::poll_data()` переносит внутренний `quinn::RecvStream` из
  `self.stream` (оставляя `None`) внутрь `self.read_chunk_fut` на всё время
  ожидания (`Poll::Pending`). Если в состоянии `Pending` вызывается
  `stop_sending()` или `recv_id()` (например, после отмены `recv_data()` по
  `timeout_at` или когда `h3::FrameStream` успел прополлить поток до `Pending`
  поверх буферизированных байт), upstream паникует на
  `self.stream.as_mut().unwrap()` / `self.stream.as_ref().unwrap()`. Патч
  упаковывает 62-битный `StreamId` и флаг `RECV_STOPPED_BIT` в одно поле
  `id_and_stopped: u64` в `RecvStream::new()` для `recv_id()`, а в
  `stop_sending()` при `self.stream == None` выставляет `RECV_STOPPED_BIT` и
  заменяет `self.read_chunk_fut` на пустой future, чем дропает внутренний
  `quinn::RecvStream` (и `quinn` штатно шлёт `STOP_SENDING` без паники);
  последующий `poll_data()` возвращает `Poll::Ready(Ok(None))` вместо попадания
  в `unreachable!()`.

Проверка соответствия: применить `h3-quinn-0.0.10.patch` к чистой копии
crates.io `0.0.10` (в объёме vendored-файлов) и сравнить `diff -r` — пусто.

## Регенерация

Чтобы пересобрать артефакты-патчи после правки vendored-исходников:

- `h3` — сравнить vendored-копию с чистым upstream-checkout'ом: взять
  свежий `h3 0.0.8` с crates.io (например через одноразовый git-baseline) и
  сделать `git diff vendor/h3` по изменённым файлам.
- `h3-quinn` / `quinn-proto` / `quinn-udp` / `rustls` / `hyper` — распаковать чистый крейт с crates.io в новый
  одноразовый git-репозиторий (оставив только vendored-набор файлов),
  закоммитить, скопировать поверх vendored-файлы и взять `git diff` как патч;
  проверка — применить его `patch -p1` к другой чистой копии и сравнить `diff -r`
  (пусто).

`cargo update`, сдвинувший `hyper` выше 1.12.0 в любом из lock-файлов (корневом
или `android/rust`), оставляет патч как `[[patch.unused]]`, и сборка падает с
E0603 (приватный `HeaderCaseMap`); вместо этого перевендорь новую версию вместе
с патчем. То же происходит с `quinn-proto`, когда `cargo update` поднимает `quinn` до
релиза, которому нужен `quinn-proto` новее vendored (quinn 0.11.12 уже требует
`^0.11.18`): либо придержи `quinn` через `cargo update -p quinn --precise`, либо
перевендорь `quinn-proto`.

Не поднимай upstream-версии и не убирай `[patch.crates-io]` без явной
причины: XHTTP/OWF зависят от патчей H3 и QUIC, а браузерный регистр
заголовков `xhttp_h1` — от патча hyper.

## Уязвимости (RustSec)

Обычный `cargo audit` пропускает пакеты без `source` в lock-файле, поэтому
vendored-крейты он не проверяет никогда: это path-зависимости. Так quinn-proto
0.11.15 и rustls 0.23.40 незаметно отстали на шесть и пять уязвимостей RustSec.
[`scripts/audit-vendored.sh`](scripts/audit-vendored.sh) проверяет копию каждого
lock-файла (корневого и `android/rust`), в которой крейты из `[patch.crates-io]`
помечены как пакеты crates.io той же версии, так что их уязвимости видны наравне с
остальными. Workflow [`RustSec audit`](.github/workflows/rustsec.yml) запускает его
на каждый push в `main`, на pull request'ы и раз в неделю; падает он только на
уязвимостях, а не на предупреждениях вроде неподдерживаемых крейтов. Красный запуск —
сигнал перенести vendored-крейт на исправленный upstream-релиз (см. «Регенерация»).
Локально: `scripts/audit-vendored.sh` (нужен `cargo install cargo-audit`).
