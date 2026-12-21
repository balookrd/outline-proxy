<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.png">
    <img src="docs/logo-light.png" alt="outline-proxy logo" width="100%">
  </picture>
</p>

# outline-proxy

`outline-proxy` — Cargo workspace (монорепозиторий) с Outline-совместимым
прокси на базе Shadowsocks AEAD, VLESS и OWF поверх WebSocket / XHTTP / HTTP/3.
В нём сервер, клиент, агрегирующий dashboard-UI, Android-VPN-клиент, клиент для
строки меню macOS и клиент для трея Windows.

- [`outline-server`](bins/outline-server/) — серверный data plane.
  Принимает Shadowsocks AEAD и VLESS поверх WebSocket (HTTP/1.1,
  RFC 8441 H2, RFC 9220 H3) и XHTTP, а также OWF поверх HTTP/XHTTP (`owf_h3`,
  `owf_h2`, `owf_h1`), и релеит на произвольные TCP/UDP-назначения. У каждого
  пользователя свои `method`, `fwmark`, флаг `enabled` и IP-`aliases`; сервер
  отдаёт Prometheus-метрики, умеет встроенные TLS- и QUIC/H3-listener'ы и
  mesh-кластер между узлами.
- [`outline-client`](bins/outline-client/) — клиент. Принимает локальный
  SOCKS5 (и, опционально, TUN) трафик и отправляет его через те же носители, с
  multi-uplink failover, балансировкой нагрузки, health-пробами и egress-маркировкой
  для аплинков и direct-пути (`fwmark` и Unix `dscp` / `direct_dscp`, `0..=63`).
- [`outline-ui`](bins/outline-ui/) — отдаёт оба дашборда, серверный и
  клиентский, из одного бинаря (`/ss` и `/ws`). Своего data plane нет, он только
  опрашивает control API каждого узла.
- [`android/`](android/) — Android-VPN-клиент. Запускает uplink-стек
  `outline-client` без изменений под слоем `VpnService` + Compose-UI.
- [`macos/`](macos/) — клиент для строки меню macOS. Переключает режимы SOCKS5
  (системный прокси без root) и TUN (L3 VPN через ядровый интерфейс `utun`),
  управляет профилями серверов и показывает журнал; платный аккаунт Apple
  Developer не нужен. Universal DMG собирают `./macos/scripts/package-dmg.sh` и
  GitHub Actions.
- [`windows/`](windows/) — клиент для Windows в области уведомлений (System Tray).
  Построен на базе Tauri v2, Svelte 5 и сетевого драйвера Wintun. Переключает
  режимы системного SOCKS5-прокси (без прав администратора) и TUN (L3 VPN через
  драйвер Wintun), управляет профилями серверов, подписками и маршрутизацией,
  контролируя дочерний процесс `outline-client.exe`. `./scripts/package-windows.sh`
  и GitHub Actions собирают NSIS-инсталлятор и портативную версию.

Клиент дозванивается до сервера; обе стороны говорят на одном wire-протоколе и
делят набор общих крейтов, поэтому они в одном репозитории.

*English version: [README.md](README.md)*

## Поддерживаемые протоколы и транспорты

Осей две, и они независимы: протокол полезной нагрузки (payload) — что едет
внутри — и носитель (carrier) — как он доставляется. Клиент и сервер
договариваются об одной паре на каждый uplink.

| Payload \ Носитель | WebSocket (h1/h2/h3) | XHTTP (h1/h2/h3) | OWF (h1/h2/h3) |
|---|:---:|:---:|:---:|
| Shadowsocks (AEAD / SS2022) | да | да | — |
| VLESS | да | да | — |
| OWF (TCP и multi-target UDP) | — | — | да |

XHTTP — протокол `packet-up` / `stream-one`. VLESS ходит по нему для TCP + UDP
на одном пути; Shadowsocks — на forward-пути (client→server) и для TCP, и для
UDP. По умолчанию TCP и UDP идут через раздельные серверные эндпоинты
(`[[endpoint]] kind = "xhttp_ss_tcp"` / `"xhttp_ss_udp"`, то же разделение, что
`ws_ss_tcp` / `ws_ss_udp` у WebSocket). Опционально их можно свести на один
общий эндпоинт (серверный `kind = "xhttp_ss"`, клиентские `ss_xhttp_url` +
`ss_mode`); тогда разделение TCP/UDP несёт скрытый дискриминатор в session id, и
цензор видит один эндпоинт вместо двух. У WebSocket есть тот же combined-вариант
(серверный `kind = "ws_ss"`, клиентский `ss_ws_url`). Все остальные ячейки
поддерживаются в обе стороны.

Клиент выбирает пару `transport` + `mode` на каждый uplink:

| `transport` | режим | допустимые значения `*_mode` | поле URL для dial |
|---|---|---|---|
| `ss` (алиас `shadowsocks`; deprecated `ws` / `websocket`) | split | `ws_h1` · `ws_h2` · `ws_h3` · `xhttp_h1` · `xhttp_h2` · `xhttp_h3` | `tcp_ws_url` / `udp_ws_url` (ws) · `tcp_xhttp_url` / `udp_xhttp_url` (xhttp) |
| `ss` | combined | `ws_h1` · `ws_h2` · `ws_h3` · `xhttp_h1` · `xhttp_h2` · `xhttp_h3` | `ss_ws_url` или `ss_xhttp_url` + `ss_mode` |
| `vless` | — | `ws_h1` · `ws_h2` · `ws_h3` · `xhttp_h1` · `xhttp_h2` · `xhttp_h3` | `vless_ws_url` (ws) · `vless_xhttp_url` (xhttp) |
| `owf` | TCP и UDP | `xhttp_h3` · `xhttp_h2` · `xhttp_h1` (`owf_mode`) | `owf_url` + `owf_secret` (+ опц. `owf_cookie_name`) |

Алиасы режимов: `h1` / `http1` → `ws_h1`, `h2` → `ws_h2`, `h3` → `ws_h3`.

### Носители

- WebSocket h1 / h2 / h3: RFC 6455, RFC 8441 (H2 Extended CONNECT), RFC 9220
  (H3 Extended CONNECT). Несёт оба payload'а. Примечание: серверный H2
  `SETTINGS` выровнен со штатным Caddy и не объявляет
  `SETTINGS_ENABLE_CONNECT_PROTOCOL` (без RFC 8441 на встроенном слушателе),
  поэтому при отказе QUIC `ws_h3` спускается напрямую на `ws_h1`.
- У XHTTP два sub-режима: `packet-up` (каждый пакет — отдельный запрос, работает
  на h1 / h2 / h3) и `stream-one` (один двунаправленный POST; нужен
  мультиплекс, поэтому на h1 клиент всегда выбирает `packet-up`, а прямой
  h1-запрос `stream-one` к серверу уходит в `[http_fallback]` /
  `unmatched_route_response` без `505` и без `x-padding`). На H2 и H3 по
  умолчанию используется `stream-one` (если явно не задан `?mode=packet-up`).
  Несёт VLESS (TCP + UDP) и Shadowsocks (forward-путь TCP + UDP).
- OWF (Outline Wire Format): серверный эндпоинт `[[endpoint]] kind = "owf"`
  (`cookie_name`, по умолчанию `"sid"`, аутентификация через `owf_secret`
  пользователя), со всегда активным паддингом `0..=256` Б и `EarlyShaper` поверх
  `stream-one` на H2/H3, а также `packet-up` (`GET` + `POST /<seq>`) на H1.
  Клиентский `transport = "owf"` передаёт TCP и multi-target UDP (RFC 9297
  `H3 DATAGRAM` с fallback'ом в потоковый кадр `0x06 UDP`) по полной лестнице
  `owf_h3 ↔ owf_h2 ↔ owf_h1` (`owf_mode = "xhttp_h3"` / `"xhttp_h2"` /
  `"xhttp_h1"`; на H1 действует лимит 6 одновременных потоков на сервер).
  Поддерживаются сквозной кросс-транспортный TCP и UDP `Resume` внутри кадров
  `OPEN` / `OPEN_OK` (без HTTP-заголовков `x-outline-*` и кадров `ORSM`/`ORDR`,
  с `DownlinkRing ≥ 64 КиБ`, ограниченным буфером запаркованного UDP `32`
  пакета / `64 КиБ`, preemption живой сессии и клиентским
  `retire_for_migration`) и кластерные `shared_resume` / `home_affinity` поверх
  `mesh_relay` (`MeshProtocol::Owf`, `FLAG_OWF = 0x40`). Канонический формат
  share-ссылки `owf://` поддерживается в `outline-client`, `access-keys`,
  `outline-ui`, а также в клиентах `Android`, `macOS` и `Windows`; порядок
  выкатки и отката описан в [runbook'е раскатки OWF](docs/OWF-ROLLOUT.ru.md).

Автоматический fallback работает per-uplink, в том числе посреди сессии:
WebSocket спускается `ws_h3 → ws_h1` (и явный `ws_h2 → ws_h1`), XHTTP —
`xhttp_h3 → xhttp_h2 → xhttp_h1`, OWF — `owf_h3 → owf_h2 → owf_h1`.

### Совместимость с Outline

Shadowsocks поверх WebSocket — путь, на котором говорят приложения Outline.
Генератор ключей [`access-keys`](access-keys/) выдаёт пользователю
Outline-ключ доступа (`$type: websocket`, TCP + UDP), если на сервере есть пара
раздельных эндпоинтов `ws_ss_tcp` / `ws_ss_udp`. Shadowsocks поверх XHTTP
работает только со встроенным клиентом `outline-client`, Outline-ключа для
него нет; вместо этого на каждый combined-эндпоинт (`ws_ss` / `xhttp_ss`)
генератор выдаёт share-link `ss://…` (SIP002 userinfo) для этого клиента.
VLESS-эндпоинты (`ws_vless` / `xhttp_vless`) получают share-link `vless://…`,
а эндпоинты OWF (`kind = "owf"`) — share-link `owf://…`
(`owf://<base64url(owf_secret)>@host:port/path?sni=...&fp=chrome`) для
пользователей с `owf_secret`.

## Структура

```
outline-proxy/
├── bins/
│   ├── outline-server/    # серверный бинарь  (+ его README, CHANGELOG, docs/)
│   ├── outline-client/    # клиентский бинарь  (+ его README, CHANGELOG, docs/)
│   ├── outline-windows/   # Windows GUI-клиент (Tauri v2 + Svelte 5 frontend & IPC)
│   └── outline-ui/        # агрегирующий dashboard-UI (+ его README)
├── android/               # Android-VPN-клиент (отдельный workspace: Rust-ядро + Gradle/Kotlin-приложение)
├── macos/                 # клиент для строки меню macOS (Swift/AppKit)
├── windows/               # архитектура и документация клиента для Windows
├── crates/                # общие крейты (wire-протокол, transport, uplink, tun, crypto, routing, …)
├── vendor/                # пропатченные h3, sockudo-ws, quinn-proto, rustls, hyper (одна копия, на уровне workspace)
├── .cargo/config.toml     # cross-build алиасы (server-* / client-* / ui-*)
├── .github/workflows/     # CI: lint/test-гейт, единый release / tag пайплайн, nightly по компонентам
├── AGENTS.md              # правила для контрибьюторов + монорепо-инварианты
├── PATCHES.md             # что меняет каждый vendored-крейт относительно upstream
└── Cargo.toml             # корень workspace: members, версия, профили, [patch.crates-io]
```

Документация по каждому компоненту лежит рядом с ним:
[README сервера](bins/outline-server/README.ru.md) ·
[README клиента](bins/outline-client/README.ru.md) ·
[README dashboard-UI](bins/outline-ui/README.ru.md) ·
[README Android-клиента](android/README.ru.md) ([первичная настройка](android/SETUP.ru.md)) ·
[README клиента macOS](macos/README.ru.md) ·
[README клиента Windows](windows/README.ru.md). Подробности — в `bins/*/docs/`:
архитектура сервера и session resumption, конфигурации uplink'ов клиента, TUN
PMTUD и TUN GSO.

Сквозные темы в [`docs/`](docs/):
[carrier-padding](docs/PADDING.ru.md) ·
[фрейминг записей SS-UDP поверх XHTTP](docs/XHTTP-UDP-RECORDS.ru.md) ·
[выбор исходящего IPv6](docs/OUTBOUND-IPV6.ru.md) ·
[mesh-кластер серверов](docs/CLUSTER.ru.md) ·
[развёртывание кластера](docs/CLUSTER-DEPLOY.ru.md) ·
[раскатка и откат OWF](docs/OWF-ROLLOUT.ru.md).

[`scripts/code-index.py`](scripts/code-index.py) генерирует локальную
структурную карту workspace (пакеты, файлы, верхнеуровневые элементы);
использование описано в [`docs/CODE-INDEX.ru.md`](docs/CODE-INDEX.ru.md).

## Сборка

Оба бинаря — Rust edition 2024.

```bash
# весь workspace
cargo build --release
cargo test --workspace --exclude sockudo-ws --exclude outline-windows

# один бинарь
cargo build --release -p outline-server
cargo build --release -p outline-client

# musl cross-сборки через алиасы cargo-zigbuild (нужны cargo-zigbuild + zig)
cargo server-release-musl-x86_64
cargo client-release-musl-aarch64
cargo ui-release-musl-aarch64
```

`sockudo-ws` — явный member workspace, поэтому голый `--workspace` его
захватывает; CI его исключает, команда тестов выше тоже.

`rustls` во всём workspace использует провайдер `aws-lc-rs`. HTTP/3
WebSocket-путь зависит от пропатченных `vendor/h3` и `vendor/sockudo-ws`; патчи
всех шести vendored-крейтов описаны в [`PATCHES.ru.md`](PATCHES.ru.md).
Монорепо-инварианты и точные команды CI-гейта — в [`AGENTS.md`](AGENTS.md).

Android-клиент живёт в [`android/`](android/) как отдельный Cargo workspace
(корневой `cargo build --workspace` его не видит) плюс Gradle/Kotlin-приложение;
собирается оттуда, см. [его README](android/README.ru.md).
Приложение macOS собирается скриптом `./macos/scripts/package-dmg.sh` (см. [его README](macos/README.ru.md)),
а клиент для Windows упаковывается скриптом `./scripts/package-windows.sh` (см. [его README](windows/README.ru.md)).

## Релизы

Все шесть продуктов делят единую версию CalVer (`vYY.M.PATCH`, например
`v26.11.0`) и публикуются в одном общем GitHub Release (*Tag Release*):

- `outline-server` (сервер, `x86_64` и `aarch64` musl)
- `outline-client` (клиент, `x86_64` и `aarch64` musl)
- `outline-ui` (dashboard-UI, `x86_64` и `aarch64` musl)
- Android-приложение (`outline-proxy-<версия>-arm64-v8a.apk`)
- приложение macOS (`OutlineProxy-v<версия>-macOS-Universal.dmg`)
- приложение Windows (`OutlineProxy-v<версия>-Windows-x86_64.zip`)

Push'и в `main` по-прежнему публикуют скользящие предрелизы по компонентам
(`server-nightly`, `client-nightly`, `ui-nightly`, `android-nightly`, `macos-nightly`,
`windows-nightly`). У каждого nightly-workflow есть path-фильтр, поэтому
пересобираются только затронутые компоненты; фильтры Android, macOS и Windows
дополнительно покрывают клиент, общие и vendored-крейты, которые линкует их код.
Заметки к каждому скользящему предрелизу собираются по тем же путям и при отсутствии
`feat`/`fix`/`perf`/`style`-коммитов с последнего CalVer-релиза показывают секцию
`Maintenance` (`refactor`/`chore`/`build`/`ci`).

Ручной workflow *Release* принимает необязательную серию `YY.M` (по умолчанию
текущий месяц UTC), вычисляет следующую patch-версию по существующим тегам
`vYY.M.*`, обновляет `[workspace.package]` в корневом `Cargo.toml`, оба
`Cargo.lock`, `android/rust/Cargo.toml`, `bins/outline-windows/tauri.conf.json`
и `macos/Resources/Info.plist`, пушит в `main` коммит `release: cut v<версия>`
и печатает команду `git tag -s v<версия>` для локального запуска. Push этого
подписанного тега запускает *Tag Release*, который параллельно собирает все
шесть платформ и публикует единый релиз как `latest`.

### Установка Android-приложения

Приложения нет ни в одном сторе. К каждому релизу на GitHub приложен
подписанный APK (`outline-proxy-<версия>-arm64-v8a.apk`, а на скользящем теге —
`outline-proxy-nightly-<sha>-arm64-v8a.apk`): скачайте его и откройте, чтобы
установить. Установленная сборка умеет обновляться: тап по метке версии внизу
главного экрана проверяет тот канал, из которого она собрана, качает APK в
«Загрузки» и передаёт его системному установщику. Само приложение ничего не
устанавливает, поэтому разрешения на установку не запрашивает. Пошаговая
инструкция по установке, добавлению подписки и настройке фоновой работы — в
[`android/SETUP.ru.md`](android/SETUP.ru.md).

## Лицензия

GPL-3.0, см. [LICENSE](LICENSE).
