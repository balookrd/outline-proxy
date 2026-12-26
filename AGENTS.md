# AGENTS.md

## Область действия

Корневой файл монорепо `outline-proxy`. Действует на весь репозиторий. Для
бинарь-специфичных правил дополнительно читай:

- [`bins/outline-server/AGENTS.md`](bins/outline-server/AGENTS.md) — server data plane.
- [`bins/outline-client/AGENTS.md`](bins/outline-client/AGENTS.md) — client (SOCKS5/TUN ingress).

Спецификации, планы и отчёты хранятся локально.

При конфликте корневые монорепо-правила имеют приоритет над тем, что в
per-bin файлах относится к старой раздельной раскладке репозиториев.

## Что это

`outline-proxy` — единый Cargo workspace, объединивший ранее раздельные
проекты сервера (`outline-server`) и клиента (`outline-client`). Они делят общий
wire-protocol (Shadowsocks AEAD / VLESS поверх WebSocket / XHTTP / HTTP3 и OWF),
поэтому живут в одном дереве с общими крейтами и vendored-копиями.

Цель консолидации — убрать дублирование общего wire-protocol между сервером и
клиентом. QUIC остаётся только у HTTP/3-носителей (xhttp_h3, ws_h3) и у
mesh-кластера серверов; отдельного raw-QUIC forward-носителя больше нет.

## Структура

- `bins/outline-server/` — серверный бинарь: listeners, accept, relay, NAT,
  outbound, control API. Edition 2024.
- `bins/outline-client/` — клиентский бинарь: SOCKS5/TUN ingress, uplink LB,
  routing, dial. Edition 2024.
- `bins/outline-ui/` — web-UI обоих дашбордов одним сервисом (`/ws` и `/ss` на
  одном порту), без data plane: только агрегация control API узлов. Живёт в k3s.
  В самих бинарях дашбордов нет: они отдают только control API, см.
  `bins/outline-ui/README.ru.md`. Edition 2024.
- `windows/` — GUI-клиент для Windows (Tauri v2 + Svelte 5 +
  Tailwind CSS): иконка в трее, управление профилями, подписками, журналом,
  системным WinINet-прокси и TUN-службой `OutlineProxyTun`, которая запускает
  `outline-client.exe` с правами администратора без UAC на каждое подключение
  (режимы SOCKS5 и TUN через драйвер Wintun). README, CHANGELOG и исходники
  лежат здесь же. Edition 2024.
- `crates/` — общие крейты. Truly-shared (обе стороны): `outline-wire` —
  wire-protocol примитивы (`CipherKind` + master-key/subkey KDF, `TargetAddr`,
  SS2022-заголовки и UDP-раскладки обеих половин, VLESS/mux-кодек, `OutboundFramer`,
  `CoverParams`, `UdpRecordStream`; чистая логика, без безусловного tokio и без
  AEAD-backend'ов), `shadowsocks-crypto` — единый AEAD / SS2022 / потоковый кодек
  поверх `aws-lc-rs`, и `outline-net` — общие сокетные хелперы, `dns_cache`,
  `relay_buf`, `task::AbortOnDrop` и `time::{JitteredTicker, CoverTimer}`. Ныне в
  основном client-side: `outline-transport`, `outline-uplink`, `outline-tun`,
  `outline-metrics`, `outline-routing`, `socks5-proto`.
- `vendor/h3`, `vendor/h3-quinn`, `vendor/sockudo-ws`, `vendor/quinn-proto`, `vendor/quinn-udp`, `vendor/rustls`, `vendor/hyper` — пропатченные крейты, подключены через
  корневой `[patch.crates-io]`. ОДНА копия каждого на весь workspace.
- `android/rust/` — пакет `outline-android` (UniFFI/JNI-обёртка над клиентом).
  Отдельный workspace (`[workspace]` в его манифесте) — корневой
  `cargo check --workspace` его НЕ видит, поэтому у него свои шаги в гейте
  (см. ниже) и свой `target/`. Path-зависимости смотрят вверх, в монорепо.
- `macos/` — нативное Swift/AppKit приложение для macOS в строке меню (Menu Bar):
  управление системным SOCKS5-прокси, профилями и подписками через `outline-client`
  без необходимости платного Apple Developer аккаунта. Сборка .app через `./macos/scripts/package-app.sh`,
  упаковка DMG-образов через `./macos/scripts/package-dmg.sh`.
Сборка и упаковка Windows-клиента — через `./scripts/package-windows.sh`.

## Команды

Workspace целиком:

```bash
cargo check --workspace --exclude sockudo-ws --exclude outline-windows   # vendored member и Windows GUI исключены, как в CI
cargo test --workspace --exclude sockudo-ws --exclude outline-windows
cargo fmt --all          # затрагивает и vendor/* — откатывай format-only diff в vendor
```

`sockudo-ws` и `outline-windows` — явные members workspace (см. комментарий в корневом `Cargo.toml`),
поэтому голый `--workspace` их захватывает, а CI на Linux — нет (`sockudo-ws` vendored, а `outline-windows`
требует Windows/WebKitGTK); держи `--exclude`, чтобы локальный прогон совпадал с гейтом.

Один бинарь / cross-build (через корневые `.cargo` aliases):

```bash
cargo check -p outline-server
cargo check -p outline-client
cargo check -p outline-ui
cargo server-release-musl-x86_64   # zigbuild server, нужен cargo-zigbuild + zig
cargo client-release-musl-aarch64  # zigbuild client
cargo ui-release-musl-aarch64      # zigbuild dashboard UI
```

### CI-гейт — гнать локально перед коммитом

`.github/workflows/ci.yml`. Прогоняй ровно эти команды: у них есть
vendored-исключения, без которых локальный результат расходится с CI.

```bash
cargo fmt --check -p outline-server -p outline-client -p outline-ui \
  -p outline-metrics -p outline-net -p outline-routing -p outline-transport \
  -p outline-tun -p outline-uplink -p outline-wire \
  -p shadowsocks-crypto -p socks5-proto
cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings
cargo test --workspace --exclude sockudo-ws --exclude outline-windows
# e2e на настоящих бинарях (job `e2e`): без RUN_E2E_FAILOVER=1 каждый тест
# молча выходит, без test-tls набор e2e_tls_carriers пуст — оба обязательны
RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test 'e2e_*' -- --test-threads=1

# android/rust — отдельный workspace, ни одна из команд выше его не задевает
(cd android/rust && cargo fmt --check && cargo clippy --no-deps -- -D warnings)
```

Все четыре шага lint-джоба обязательны, и именно в этом порядке: `fmt` падает
первым и маскирует собой clippy — «CI красный по формату» регулярно прячет за
собой ещё и warning'и, которые всплывут вторым заходом. Явный список пакетов у
`fmt`, `--exclude sockudo-ws --exclude outline-windows` и `--no-deps` — не косметика: без них гейт лезет в
vendored-крейты и платформозависимые GUI-пакеты.

`android/rust` гоняется из своего каталога, потому что это detached workspace:
явный список пакетов до него не достаёт, `--workspace` — тоже. `--all-targets`
там не нужен (тестов нет), а дефолтные таргеты — lib + cdylib + бинарь
`uniffi-bindgen` — под хост компилируются; Android-таргет требуется только для
линковки `.so` в приложение.

Третий job (`feature matrix + monorepo invariants`) гоняет
`cargo check -p <bin> --no-default-features` и скриптовые проверки инвариантов —
см. [Монорепо-инварианты](#монорепо-инварианты-специфичны-для-слияния) и
[Vendored patches](#vendored-patches).

Отдельный workflow `.github/workflows/fingerprint-drift.yml` (по понедельникам
и вручную) снимает свежие Chrome stable и Firefox release и сравнивает их
отпечаток (TCP/QUIC hello, h2-преамбула, заголовки, мажор) с эталоном
`scripts/fingerprint-drift/baseline/*.json`. При расхождении он держит открытой
одну issue `fingerprint-drift`. Обновил UA/hello в `PROFILES`
(`fingerprint_profile.rs`) — пересобери эталон из новых захватов
(`scripts/fingerprint-drift/README.ru.md`): тест
`drift_baselines_describe_the_profiled_browser_majors` сверяет мажоры.

Отдельный workflow `.github/workflows/rustsec.yml` (push в `main`, PR, по
понедельникам и вручную) гоняет `scripts/audit-vendored.sh`: `cargo audit` обоих
lock-файлов вместе с vendored-крейтами, которые обычный `cargo audit` не видит
(path-зависимости). Падает только на уязвимостях; подробности — в
[`PATCHES.ru.md`](PATCHES.ru.md), раздел «Уязвимости (RustSec)».

## Монорепо-инварианты (специфичны для слияния)

- **rustls — только `aws-lc-rs`.** Ровно один CryptoProvider в графе: два
  (`ring` + `aws_lc_rs`) ломают `rustls` default-provider (паника
  «exactly one of aws-lc-rs and ring»). Любая зависимость, тянущая rustls
  (`tokio-rustls`, `rcgen`, `quinn`, `tokio-tungstenite`, `sockudo-ws`), должна
  быть на aws-lc-rs: `default-features = false` + явный `aws_lc_rs`
  (`rustls-aws-lc-rs` у quinn). Проверка: `cargo tree -i 'rustls@0.23' -e features
  | grep 'rustls feature "ring"'` — пусто. Крейт `ring` полностью удалён из
  графа зависимостей workspace; для AEAD/HKDF/SHA-256 везде используется
  `aws-lc-rs` (или `sha2` в GUI). aws-lc-sys требует cmake при сборке.
- **Единый `vendor/`.** `vendor/sockudo-ws` = upstream 1.7.5 + пять
  логических патчей, и они живут в четырёх файлах — `src/error.rs`
  (valid-close-codes 1012-1014), `src/server.rs` (h3-noerror:
  `is_normal_h3_shutdown` + restored `WebSocketServer::into_parts`, нужен
  серверному accept-loop) и `src/stream/transport_stream.rs` (fix-h3-poll-write:
  машина состояний `queue_send`/`poll_drain`/`queue_grease`/`poll_quic_finish`,
  она же даёт FIN вместо RESET_STREAM на закрытии — иначе
  `H3_INTERNAL_ERROR` рвёт всё QUIC-соединение; плюс h3-read-buf-capacity:
  eager `read_buf` живых H3-стримов 64 KiB → 32 KiB в `from_h3_client` /
  `from_h3_server`, тогда как `from_h2` и `from_quic` остаются vanilla)
  и `src/stream/websocket.rs` (явный режим чтения Ping/Pong для метрики,
  с прежней очередью автоматических Pong).
  Ищешь close-логику — она в
  `transport_stream.rs::poll_shutdown`, а НЕ в `protocol.rs`: там ни у нас, ни
  в upstream нет ни одного `shutdown()`. Кроме них патч несёт `Cargo.toml`
  (провайдер aws-lc-rs, `socket2` 0.6, vendoring-trim). Остальные файлы
  `vendor/sockudo-ws` обязаны быть побайтово равны upstream — сверка описана в
  [`PATCHES.ru.md`](PATCHES.ru.md). Не плоди вторые копии vendored и не поднимай
  версии без явной причины. `vendor/quinn-proto` = upstream 0.11.19 + девять
  логических патчей (advertised-stream-window, browser-shaped-transport-parameters,
  browser-order-and-firefox, mtud-first-probe, initial-crypto-layout,
  stream-chunk-limit, fixed-spin-bit, caddy-grease-id, caddy-version-negotiation) и vendoring-trim,
  описано в `PATCHES*.md`.
  `vendor/rustls` = upstream 0.23.46 + три логических патча (client-hello-shape:
  `ClientConfig::client_hello_shape` для браузерного ClientHello H3- и
  TCP-носителей, `cert_check` и HTTPS-пробы;
  secp521r1: `kx_group::SECP521R1`;
  caddy-server-emulation: порядок расширений ServerHello, 1 NewSessionTicket на 7 суток
  с пустым nonce, dynamic record sizing для сервера) и vendoring-trim, описано в `PATCHES*.md`.
  Фичи rustls `brotli`/`zlib` НЕ включать: rustls вендорится один на весь
  workspace, и сервер получил бы компрессоры и начал бы сжимать свой сертификат
  (смена серверного поведения). Декомпрессоры сертификата клиента живут в
  `outline-transport` (`tls_hello.rs`) и собираются всегда: ими пользуются и
  QUIC, и TCP-дозвоны.
  `vendor/hyper` = upstream 1.12.0 + один патч видимости (public-header-case-map:
  `ext::HeaderCaseMap` с `default()`/`append()` — `pub`, поведение hyper не
  меняется; им `xhttp_h1` пишет имена заголовков в регистре браузера), описано в
  `PATCHES*.md`.
  `vendor/quinn-udp` = upstream 0.5.16 + один поведенческий патч (`preserve-socket-dscp`:
  сохранение сокетного `IP_TOS` / `IPV6_TCLASS` DSCP в `cmsg` рядом с ECN во всех
  четырёх ветках `send()`) и `vendoring-trim`; публичный API не меняется. Никогда не
  прогоняй `cargo fmt` на `vendor/*` (в том числе `vendor/quinn-udp`). Описано в
  `PATCHES*.md`.
  `vendor/h3-quinn` = upstream 0.0.10 + один поведенческий патч (`safe-stop-sending-and-recv-id`:
  кэширование `StreamId` для `recv_id()` и безопасный drop `read_chunk_fut` в `stop_sending()`
  при `Pending` в `poll_data()` без паники на `Option::unwrap()`); публичный API не меняется.
  Описано в `PATCHES*.md`.
- **Единый профиль.** `[profile.release]` (lto=fat, panic=abort) — только в
  корневом `Cargo.toml`. Package-манифесты в `bins/*` тонкие, без
  `[workspace]`/`[profile]`/`[patch]`.
- **Общие зависимости — в корневом `[workspace.dependencies]`.** Версия и
  переключатель `default-features` каждой зависимости, которую используют два и
  более члена workspace, заданы один раз в корневом `Cargo.toml`; члены
  наследуют их через `workspace = true` и добавляют свои `features`.
  `default-features = false` в корне значит, что хотя бы одному члену дефолтные
  фичи не нужны, — остальные пишут `default-features = true` явно. Новую общую
  зависимость добавляй в корень, а не версией в манифест члена. Зависимости
  одного крейта остаются в его манифесте. `android/rust` — отдельный workspace
  и версии не наследует.
- **Аллокатор — только `jemalloc`.** Весь боевой парк работает на `jemalloc`
  (`heap_mode = "exact"`, инспекция кучи через `GET /control/alloc`). Не включать
  `mimalloc` и другие альтернативные аллокаторы: mimalloc не возвращал арены в ОС
  при всплесках flow. Страница jemalloc для aarch64 Linux закреплена на 4 КиБ
  (`*_JEMALLOC_SYS_WITH_LG_PAGE = "12"` в `[env]` `.cargo/config.toml`): с
  jemalloc 5.3.1 configure по умолчанию берёт там 64 КиБ, а ядра многих ARM64
  SBC — с 4-КиБ страницами. Не убирать закрепление; бинарь пишет `arenas.page` против
  страницы ядра при старте (WARN при расхождении), ws — ещё и в
  `GET /control/alloc`, тест `jemalloc_page_matches_the_kernel_page`.
  `MALLOC_CONF` всех трёх бинарей (`outline-server`, `outline-client`, `outline-ui`) содержит `calloc_madvise_threshold:0`: с 5.3.1
  `calloc` ниже порога (по умолчанию 8 МиБ) из переиспользуемых страниц
  зануляется `memset` и делает резидентным весь буфер `vec![0; N]`, а не только
  записанную часть. На ARM64 с 4-КиБ страницами это удваивало RSS клиента. Не убирать. mallctl для этой
  опции нет, поэтому тест `malloc_conf_disables_the_calloc_memset_threshold`
  проверяет саму строку, а `malloc_conf_reaches_jemalloc` (только Linux) —
  что jemalloc её читает.
- **Серверная модель `[[endpoint]]`.** Сервер `outline-server` использует модель
  множественных эндпоинтов `[[endpoint]]` (пользователи path-independent, padding
  — атрибут эндпоинта). Секция `[dashboard]` в конфигурации серверов запрещена
  (`deny_unknown_fields` роняет бинарник при старте).
- **SOCKS5 auth — либо одиночный, либо `[[socks5.users]]`.** В `outline-client`
  аутентификация SOCKS5 настраивается либо через одиночные `username`/`password` в
  `[socks5]`, либо через массив `[[socks5.users]]`, но никогда не оба одновременно
  (строгий гейт в `auth.rs`).
- **Сборка и развертывание `outline-ui`.** Web-UI агрегатора дашбордов (`/ws` и `/ss`)
  разворачивается в k3s. Перед сборкой бинарника собирать фронтенд
  (`pnpm -C bins/outline-ui/frontend build`), бинарник собирать с `--features embed-assets`.
  Docker-образ собирать строго с `--provenance=false --sbom=false` (иначе OCI-image-index
  сносит еженедельный `registry-gc`).

## Экономия токенов и контекста (Token Efficiency)

1. **Строгая изоляция крейтов и бинарей**:
   - При работе над задачей для конкретного компонента (например, `bins/outline-server` или `crates/outline-transport`) **не исследовать** соседние нерелевантные крейты или `android/`.
   - Ограничивать область поиска целевым пакетом (`-p <crate>`).

2. **Запретные для сканирования и чтения директории**:
   - `target/`, `android/rust/target/` — артефакты компиляции Rust (категорически запрещены для чтения).
   - `vendor/` — vendored-крейты (читать только при целенаправленной работе с патчами h3/sockudo-ws).
   - Lock-файлы (`Cargo.lock`) — не читать целиком (более 100 КБ); зависимости проверять через `Cargo.toml` или `cargo tree -p <crate>`.
   - `.git/`, `.idea/`, `.claude/`, `*.iml`.

3. **Использование AST-поиска и карты кода (ast-grep и code-index)**:
   - В проекте подключен **`ast-grep`** (CLI и MCP-сервер `ast-grep-mcp`, конфиг `sgconfig.yml`). Для структурного поиска функций, структур, трейтов и макросов используй `find_code` / `ast-grep run -l rust -p '...'` вместо текстового `grep`.
   - Для высокоуровневой навигации используй генератор карты кода `scripts/code-index.py` (например, `scripts/code-index.py --package outline-transport`), чтобы не читать большие части дерева вслепую. Индекс — навигационная карта: после него открывай только релевантные файлы и диапазоны строк (см. `docs/CODE-INDEX.ru.md`).
   - После каждого успешного `git push` в этом репозитории пересобирай локальный индекс командой `python3 scripts/code-index.py`. Индекс хранится в игнорируемом `.code-index/`, поэтому пушить его отдельно не нужно.

4. **Чтение файлов только фрагментами (Slice Viewing)**:
   - Не читать файлы длиннее 100 строк целиком; открывать только релевантные диапазоны строк (`StartLine`/`EndLine`).

5. **Делегирование тяжелых поисков субагентам**:
   - При исследовании сложных багов или масштабном grep запускать субагента `research` для сохранения контекста основной сессии.

## Общие рабочие правила

- Начинай с `git status --short`. Не трогай `target/`, `.idea/`, `.claude/`,
  `*.iml` без явной просьбы.
- **План перед реализацией изменений.** Перед началом любых изменений обязательно
  составлять структурированный план реализации (Implementation Plan) на русском
  языке: цели, точный перечень затронутых файлов и архитектурных решений, план
  верификации (тесты, CI-гейт), порядок и безопасность выкатки. Приступать к правкам
  кода только после формирования плана.
- **Выкатка на хосты (deploy) — СТРОГО только с явного разрешения/команды владельца.**
  Не деплоить, не менять файлы конфигурации и не перезапускать сервисы на удалённых
  хостах автоматически, пока владелец явно об этом не попросит.
- **Парк раскатывать строго по одному узлу за раз.** Топология узлов взаимная,
  одновременный перезапуск может рвать смежные каналы. Деплой выполняется
  через внешний инфраструктурный репозиторий, который проверяет архитектуру,
  хэш, делает ротируемый бэкап и автооткат. Операционный порядок внедрения и
  отката OWF (`[[endpoint]] kind = "owf"`, `owf://`, `transport = "owf"` с
  поддержкой в `access-keys`, `outline-ui`, `Android`, `macOS` и `Windows`)
  зафиксирован в [`docs/OWF-ROLLOUT.ru.md`](docs/OWF-ROLLOUT.ru.md)
  ([EN](docs/OWF-ROLLOUT.md)). Канонический share-link `owf://` парсится в
  `crates/outline-uplink/src/owf_share_link.rs`
  (`owf://<base64url(owf_secret)>@host:port/path?sni=host&fp=chrome`, параметры
  `?pad=` / `?padding=` и `padded = false` на `kind = "owf"` запрещены).
- **Linux-специфику проверять в Docker до коммита.** macOS компилятор молча
  пропускает `#[cfg(target_os = "linux")]` и связанные блоки (eBPF, сетевые флаги,
  libc/jemalloc). Не полагайся только на хостовый `cargo check`.
- **WARN-всплеск после рестарта узла ≠ регрессия.** При перезапуске сервиса активные
  сессии клиентов переподключаются, вызывая кратковременные предупреждения в логах.
- **Замер скорости через туннель невалиден для бенчмаркинга.** Носитель меняется
  динамически, провайдеры применяют ступенчатый троттлинг. В тестах печатать `%{http_code}`.
- Локальные спеки и планы пишутся **на русском языке**; английский
  остаётся только в коде, коммитах и EN-версиях документации.
- Общение с владельцем и рассуждения — на русском; имена кода, команды, логи,
  протоколы — на их естественном языке. Git-коммиты, PR и комментарии в коде —
  на английском.
- **Формат коммитов — Conventional Commits** для автоматической сборки changelog:
  `feat(owf): ...`, `fix(client): ...`, `docs: ...`, `refactor(transport): ...`,
  `test(uplink): ...`, `chore(ci): ...`. Указывай релевантный scope, когда он
  есть; заголовок коммита пиши на английском.
- Тесты держи в подкаталогах `tests/` рядом с модулем (`<dir>/tests/<basename>.rs`),
  без inline `#[cfg(test)] mod tests {}`.
- **Изменения кода делай через TDD.** Сначала напиши тест и запусти его на
  текущей реализации. Подтверди, что он падает по ожидаемой причине (RED), затем
  внеси исправление и повтори запуск (GREEN).
- User-facing документация ведётся в EN и RU параллельно (`*.md` / `*.ru.md`) —
  обновляй обе стороны в одном изменении.
- Не логируй secrets/PSK/UUID/tokens; держи metrics labels low-cardinality.
- Каталог, из которого узлы раздают access-key артефакты, — секрет: он живёт в
  `[access_keys] write_dir` в `config.toml` узла, а в репозитории вместо него
  плейсхолдеры (`__KEYS_PREFIX__` в nginx-блоке, `<keys-dir>` в текстах). Тот же
  запрет распространяется на скомпилированный Python: `*.pyc` не коммитим —
  текстовые чистки истории бинарные блобы пропускают. Гейт —
  `.github/scripts/check-served-key-path.sh`.
- Каждый `unsafe`-блок и `unsafe impl` в наших крейтах несёт рядом `// SAFETY:`
  с КОНКРЕТНЫМ инвариантом (fd заимствован на всё время syscall, длина
  проверена до записи, контракт libc/ОС, layout `repr(C)`), а не формальную
  отписку. Гейт — `undocumented_unsafe_blocks = "warn"` в
  `[workspace.lints.clippy]` плюс `-D warnings` в CI; vendored-крейты в
  workspace-линты не включены и правилу не подчиняются.
- `cargo fmt` использует общий `rustfmt.toml` (100 колонок). Не форматируй
  `vendor/*` без явной цели.

## Протокольные guardrails (критично — не регрессировать)

- **H3-keepalive.** На H3-carrier НЕ слать server→client WS `Ping` и не делать
  pong-deadline reaping: живость держит QUIC keep-alive. Split-reader передаёт
  полученные WebSocket Ping/Pong для метрики, а автоматический Pong доставляется таймерным
  `WsSocket::flush`. Подробности — в `bins/outline-server/AGENTS.md` и
  `bins/outline-client/AGENTS.md` (SS-UDP/TCP/VLESS-over-WS, H3-aware).
- **Bounded resources.** UDP/NAT/session/resumption и любые новые
  долгоживущие socket/task/buffer должны иметь явный лимит/eviction/
  cancellation/shutdown.
- **Transport fallback / resume.** Сохраняй `ws_h3 → ws_h1` (и `ws_h2 → ws_h1`, так как H2 `SETTINGS` сервера выровнен со штатным Caddy без RFC 8441), `xhttp_h3 → xhttp_h2 → xhttp_h1` (на H2/H3 по умолчанию `stream-one`), полную лестницу `owf_h3 ↔ owf_h2 ↔ owf_h1` (`transport = "owf"`, TCP + multi-target UDP с RFC 9297 `H3 DATAGRAM` / `0x06 UDP`, встроенным в `OPEN`/`OPEN_OK` кросс-транспортным TCP/UDP `Resume` без `x-outline-*` и `ORSM`/`ORDR`, клиентским `retire_for_migration`, preemption живой сессии, `DownlinkRing ≥ 64 КиБ`, буфером запаркованного UDP `32` пакета / `64 КиБ` и кластерным `shared_resume` / `home_affinity` через `MeshProtocol::Owf` с `FLAG_OWF = 0x40`),
  per-uplink fallback wires и cross-transport resume (`X-Outline-Resume*` для SS/VLESS),
  если задача явно не нацелена на них.

## Vendored patches

Корневые [`PATCHES.md`](PATCHES.md) / [`PATCHES.ru.md`](PATCHES.ru.md) и
patch-артефакты (`h3-0.0.8.patch`, `h3-quinn-0.0.10.patch`, `sockudo-ws-1.7.5.patch`, `quinn-proto-0.11.19.patch`, `quinn-udp-0.5.16.patch`, `rustls-0.23.46.patch`, `hyper-1.12.0.patch`) — единый источник
истины по отличиям vendored копий от upstream (per-bin `PATCHES.md` —
указатели на корневой). Меняешь поведение vendored — обнови vendored source и
корневую patch-документацию в том же изменении. HTTP/3 WebSocket path зависит
от этих патчей; не удаляй `[patch.crates-io]`.

Production-код не обращается к `h3`-патч-API и `sockudo_ws` напрямую — только
через модули-гейты `crates/outline-transport/src/h3/vendored.rs` (клиент) и
`bins/outline-server/src/server/h3/vendored.rs` (сервер); патч `quinn-proto`
(`initial_stream_receive_window` и опции `advertise_min_ack_delay`,
`send_grease_transport_parameter`, `advertise_max_idle_timeout`,
`advertise_max_udp_payload_size`, `advertised_max_datagram_frame_size`,
`version_information`, `extra_transport_parameters`, `transport_parameter_order`,
`advertised_active_connection_id_limit`, `max_ack_delay_ms`,
`initial_stream_receive_windows`, `initial_crypto_layout`, `fixed_spin_bit`,
`MtuDiscoveryConfig::first_probe`,
`MtuDiscoveryConfig::first_probe_caps`, `PathStats::plpmtud_settled`) — только через
`crates/outline-transport/src/quic/vendored.rs` (клиент; `first_probe` для
`[server.h3].mtu_first_probe` и TP-опции маскировки Caddy — ещё и через серверный гейт
`bins/outline-server/src/server/h3/vendored.rs`); патч `rustls`
(`client_hello_shape`, `ClientHelloShape`, `ExtensionOrder`,
`kx_group::SECP521R1`) — только через `crates/outline-transport/src/tls_vendored.rs`
(клиент: QUIC и TCP); патч `hyper` (`ext::HeaderCaseMap`) — только через
`crates/outline-transport/src/hyper_vendored.rs` (клиент, `xhttp_h1`); CI это проверяет
(тесты — исключение). Новые обращения к vendored-API добавляй в гейт-модули, а не
в потребителей.


