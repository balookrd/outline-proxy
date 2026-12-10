# План реализации `OWF`: Фаза 4 (экосистема `owf://`, `access-keys`, `outline-ui`, клиенты `Android` / `macOS` / `Windows`, документация и поузловая раскатка)

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Завершить интеграцию протокола `OWF` (`Outline Web Framing`) во всю экосистему монорепо `outline-proxy`: реализовать парсер и генератор `owf://` share-link и поддержку `owf_*` в Control API `outline-client`, расширить серверный валидатор эндпоинтов и Python-генератор подписок `access-keys` (`<user>.toml` и `<user>.txt` при сохранении `VLESS` в `<user>.json` для сторонних клиентов `Happ` / `Xray`), добавить полноценное управление `OWF` в веб-дашборд `outline-ui` (`/ss` и `/ws`) и во все три клиентских приложения (`Android`, `macOS`, `Windows`), синхронно обновить двуязычную документацию (`*.md` / `*.ru.md`) и подготовить операционный runbook безопасной поузловой раскатки и мгновенного отката на `VLESS`.

**Architecture:** Один канонический ключ `owf://<base64url(owf_secret)>@host:port/path?sni=host&fp=chrome[#name]` (с опциональным `&cookie=<name>` при отличии от `"sid"` и опциональным `&alpn=h3|h2|h1` / `&security=tls|none`) задаёт всю лестницу носителей `owf_h3 → owf_h2 → owf_h1` с неотключаемым встроенным паддингом `0..=256 Б` и `EarlyShaper` без параметра `?pad=`. В `crates/outline-uplink` добавляется `OwfShareLink` (по образцу `VlessShareLink` и `SsShareLink`), раскрывающийся в `bins/outline-client` на уровне `expand_share_link` как для основных аплинков `[[outline.uplinks]]`, так и для резервных ног `[[outline.uplinks.fallbacks]]`, а параметр `?fp=<browser>` пинит профиль браузера на диале через `outline_transport::fingerprint_profile::with_pinned_profile` без изменения wire-URI запросов и без ломки Prometheus-лейблов `Strategy::ALL`. Генератор `access-keys` ставит `owf://` первой ногой в `<user>.toml` (не выбрасывая плоские резервные `VLESS`/`SS` ноги, поскольку паддинг `OWF` не зависит от глобального клиентского переключателя `[padding] enabled`) и добавляет `owf://` в `<user>.txt` и `--links-json`, оставляя `<user>.json` на `VLESS`. Все три нативных клиента (`Android`, `macOS`, `Windows`) получают поддержку `owf://`, корректный режим `TCP only` (`alpn=h2` / `owf_mode = "xhttp_h2"`), нормализацию `.txt`-подписок в валидный TOML и чистое отображение активного носителя `owf/h3` (`OWF/H3`) без артефактов `xhttp`/`ws`.

**Tech Stack:** Rust 2024 (`outline-wire`, `outline-transport`, `outline-uplink`, `outline-client`, `outline-server`, `outline-ui`, `outline-windows`), Python 3.11+ stdlib (`access-keys`), Svelte 5 + TypeScript + Vite + Vitest + Playwright (`bins/outline-ui/frontend`, `bins/outline-windows/frontend`), Kotlin + Jetpack Compose + Gradle (`android/app`, JDK 17 Liberica), Swift + AppKit (`macos/`).

**Спецификация:** [2026-12-08-owf-framing-design.md](file:///Users/mvmalykh/IdeaProjects/outline-proxy/docs/superpowers/specs/2026-12-08-owf-framing-design.md) (ревизия `v2.5`, разделы §6, §7, §8, §9).

---

## Global Constraints

- **Спецификация — единый источник истины:** [2026-12-08-owf-framing-design.md](file:///Users/mvmalykh/IdeaProjects/outline-proxy/docs/superpowers/specs/2026-12-08-owf-framing-design.md) (`v2.5`, §6 и §7). Канонический share-link: `owf://<base64url(owf_secret)>@example.com:443/api/v1/sync?sni=example.com&fp=chrome` (параметр `cookie=<name>` пишется только если имя куки отличается от `"sid"`; параметры `pad` / `padding` в `owf://` отвергаются; `padded = false` для `[[endpoint]] kind = "owf"` запрещён везде).
- **Публичность репозитория и секретность пути раздачи ключей:** `outline-proxy` — публичный репозиторий. Ни в коде, ни в тестах, ни в документации (`docs/OWF-ROLLOUT*.md`, `README*.md`) **категорически запрещено** упоминать реальные боевые IP-адреса, домены, имена хостов, внутренние репозитории инфраструктуры или реальный сегмент пути раздачи подписок. Использовать исключительно условные домены (`example.com`, `fleet.example`, `relay-a.fleet.example`, `exit-a.fleet.example`) и плейсхолдеры `__KEYS_PREFIX__` / `<keys-dir>`. Python всегда запускать с флагом **`python3 -B`**, чтобы в дереве не появлялись `*.pyc` / `__pycache__` (проверяется CI-гейтом `.github/scripts/check-served-key-path.sh`).
- **Обязательное использование `ui-ux-pro-max` для всех UI-задач:** перед правкой любого пользовательского интерфейса в Задачах 3 (`outline-ui`), 4 (`Android`), 5 (`macOS`) и 6 (`Windows`) исполнитель **обязан** прочитать `/Users/mvmalykh/.gemini/config/plugins/ui-ux-pro-max/skills/ui-ux-pro-max/SKILL.md` и прогнать проверки через `python3 -B /Users/mvmalykh/.gemini/config/plugins/ui-ux-pro-max/skills/ui-ux-pro-max/scripts/search.py` для соответствующего домена/стека (`--domain ux`, `--stack svelte`, `--stack jetpack-compose`) **без** флага `--persist` (не создавать лишних файлов в репозитории). Соблюдать контраст не ниже `4.5:1` в тёмной и светлой темах, явные `<label for="...">`, `aria-live="polite"`, видимые состояния фокуса, `cursor-pointer`, отсутствие эмодзи в роли иконок и единые семантические цветовые токены.
- **Запрет самовольной выкатки и `git push`:** деплой на боевые узлы и `git push` выполняются **строго только по явной команде владельца**. Раскатка парка описана в операционном runbook'е (`docs/OWF-ROLLOUT*.md`) для контролируемого поузлового выполнения.
- **Монорепо-инварианты, тесты и чистота диска (`AGENTS.md`):**
  - Единый `rustls` на `aws-lc-rs` (никакого `ring`), обращения к vendored-API строго через модули-гейты `*/vendored.rs`.
  - Все новые Rust unit-тесты размещать строго в подкаталогах `tests/` рядом с модулем (`<dir>/tests/<name>.rs`), без inline `#[cfg(test)] mod tests {}`.
  - Код, комментарии в исходниках и сообщения git-коммитов — на английском; документация обновляется синхронно парами `*.md` и `*.ru.md` в одном коммите (термины: «носитель», «гейт» — никогда не «карьер» и не «ворота»).
  - После прогона тестов каждого шага удалять промежуточные debug-артефакты компиляции (`target/debug/deps/*`, тестовые бинарники, временные `dist/`), чтобы диск не забивался.

---

## Карта создаваемых и изменяемых файлов

- **Задача 1 (Фаза 4.1 — Валидатор `cookie_name`, пин `?fp=` в `outline-transport`, `OwfShareLink` в `outline-uplink` и интеграция `owf://` + Control API CRUD в `outline-client`):**
  - Modify: `crates/outline-wire/src/owf/{cookie.rs,mod.rs}` и `crates/outline-wire/src/owf/tests/cookie.rs` (`pub const RESERVED_ROOT_AUTH_COOKIE_NAME`, `pub fn is_valid_cookie_name`)
  - Modify: `bins/outline-server/src/config/validation.rs` (переиспользование `outline_wire::owf::is_valid_cookie_name`)
  - Modify: `crates/outline-transport/src/fingerprint_profile.rs` (`pub async fn with_pinned_profile`) и `crates/outline-transport/src/owf/tcp.rs` (применение `?fp=chrome|firefox|safari` из `options.url` без попадания query на провод)
  - Modify: `crates/outline-transport/src/owf/tests/mod.rs` (тест пина `?fp=` и отсутствия query в HTTP request target)
  - Create: `crates/outline-uplink/src/owf_share_link.rs` и `crates/outline-uplink/src/tests/owf_share_link.rs`
  - Modify: `crates/outline-uplink/src/{lib.rs,tests/mod.rs}` (`pub mod owf_share_link; pub use owf_share_link::OwfShareLink;`)
  - Modify: `bins/outline-client/src/config/{args.rs,compat.rs,schema.rs}` и `bins/outline-client/src/config/load/uplinks/{wire_shape.rs,fallback_resolution.rs}`
  - Modify: `bins/outline-client/src/http/control/uplinks_crud/payload.rs` (`owf_url`, `owf_mode`, `owf_secret`, `owf_cookie_name`, `fingerprint_profile` + редакция `[REDACTED]`)
  - Test: `bins/outline-client/src/config/load/tests/uplinks.rs`, `bins/outline-client/src/config/tests/mod.rs`, `bins/outline-client/src/http/control/uplinks_crud/tests/uplinks_crud.rs`
- **Задача 2 (Фаза 4.2 — Серверный Control API валидации эндпоинтов и Python-генератор ключей `access-keys`):**
  - Modify: `bins/outline-server/src/server/control/{handlers.rs,persist.rs}` и `bins/outline-server/src/server/control/tests/{handlers.rs,persist.rs}` (запрет `padded = false` для `kind = "owf"`, запрет `cookie_name` на не-`owf`, чистая запись TOML без лишнего `padded` на `kind = "owf"`)
  - Modify: `access-keys/{config_model.py,uri.py,artifacts.py,ws_toml.py,generate_keys.py}`
  - Modify: `access-keys/{test_config_model.py,test_uri.py,test_artifacts.py,test_ws_toml.py,test_generate_keys.py}` и `bins/outline-client/src/config/tests/mod.rs`
- **Задача 3 (Фаза 4.3 — Веб-дашборд `bins/outline-ui`: Rust кластерный агрегатор + Svelte 5 `/ss` и `/ws`):**
  - Modify: `bins/outline-ui/src/ss/cluster.rs` и `bins/outline-ui/src/ss/tests/cluster.rs` (`has_owf_secret`, `owf_secret_fp`, детекция `drift`)
  - Modify: `bins/outline-ui/frontend/src/app.css` (`--owf` в dark и двух light блоках, `.wcombo-owf`, `.chip.owf`)
  - Modify: `bins/outline-ui/frontend/src/lib/{types.ts,userForm.ts,serverConfigForm.ts,uplinkForm.ts,wsTopology.ts}` и соответствующие `*.test.ts`
  - Modify: `bins/outline-ui/frontend/src/features/ss/{UserDrawer.svelte,UsersTable.svelte,ServerSettings.svelte,Users.test.ts,ServerSettings.test.ts,Cluster.test.ts}`
  - Modify: `bins/outline-ui/frontend/src/features/ws/{UplinkDrawer.svelte,WireChain.svelte,Uplinks.test.ts,Topology.test.ts}` и `bins/outline-ui/frontend/src/test/fixtures.ts`
- **Задача 4 (Фаза 4.4 — Клиент `Android`: Kotlin/Jetpack Compose, `owf://`, `.txt`-подписки, `TcpOnlyConfig`, статус `owf/h3`):**
  - Modify: `android/app/src/main/java/com/outline/proxy/{ServerProfile.kt,ConfigFetcher.kt,TcpOnlyConfig.kt,MainActivity.kt}`
  - Modify: `android/app/src/main/java/com/outline/proxy/ui/screens/HomeScreen.kt`
  - Modify: `android/app/src/main/res/values/strings.xml` и `android/app/src/main/res/values-ru/strings.xml`
  - Modify: `android/app/src/test/java/com/outline/proxy/{ConfigValidationTest.kt,ServerNameTest.kt,SubscriptionProfileTest.kt,TcpOnlyConfigTest.kt}`
- **Задача 5 (Фаза 4.5 — Клиент `macOS`: Swift/AppKit, `owf://`, `.txt`-подписки, `allowedTransports`, `tun-runner.sh`, статус `OWF/H3`):**
  - Modify: `macos/Sources/OutlineProxy/Core/Models/ServerProfile.swift`
  - Modify: `macos/Sources/OutlineProxy/Core/Services/{SubscriptionFetcher.swift,ConfigGenerator.swift,TcpOnlyConfig.swift}`
  - Modify: `macos/Sources/OutlineProxy/UI/{ServersWindowController.swift,MainWindowController.swift}`
  - Modify: `macos/Resources/tun-runner.sh`
  - Modify: `macos/scripts/{verify-audit-fixes.swift,verify-helper-sync.swift}`
- **Задача 6 (Фаза 4.6 — Клиент `Windows`: `bins/outline-windows` Tauri v2 Rust + Svelte 5):**
  - Modify: `bins/outline-windows/src/{profile_store.rs,config_generator.rs}`
  - Modify: `bins/outline-windows/src/tests/{profile_store.rs,config_generator.rs}`
  - Modify: `bins/outline-windows/frontend/src/lib/types.ts`, `bins/outline-windows/frontend/src/App.svelte`, `bins/outline-windows/frontend/src/components/ServersList.svelte`
- **Задача 7 (Фаза 4.7 — Сквозной E2E-тест экосистемы `e2e_owf_share_link.rs`):**
  - Create: `bins/outline-client/tests/e2e_owf_share_link.rs` (`generate_keys.py` → `<user>.txt` / `<user>.toml` → реальные бинари `outline-server` + `outline-client` TCP + UDP по `owf://`)
- **Задача 8 (Фаза 4.8 — Двуязычная документация EN/RU, операционный Runbook поузловой раскатки и отката, полный CI-гейт, проверка Linux в Docker и очистка артефактов):**
  - Create: `docs/OWF-ROLLOUT.md` и `docs/OWF-ROLLOUT.ru.md`
  - Modify: `README.md`, `README.ru.md`, `AGENTS.md`, `access-keys/README.md`, `bins/outline-client/README.md`, `bins/outline-client/README.ru.md`, `bins/outline-client/docs/UPLINK-CONFIGURATIONS.md`, `bins/outline-client/docs/UPLINK-CONFIGURATIONS.ru.md`, `bins/outline-server/README.md`, `bins/outline-server/README.ru.md`, `bins/outline-ui/README.md`, `bins/outline-ui/README.ru.md`, `android/README.md`, `android/README.ru.md`, `macos/README.md`, `macos/README.ru.md`, `bins/outline-windows/README.md`, `bins/outline-windows/README.ru.md`, `windows/README.md`, `windows/README.ru.md`

---

### Задача 1 (Фаза 4.1): `OwfShareLink` (`owf://`), пин `?fp=` в `outline-transport` и поддержка `owf://` + `owf_*` в конфиге и Control API `outline-client`

**Files:**
- Modify: `crates/outline-wire/src/owf/cookie.rs`
- Modify: `crates/outline-wire/src/owf/mod.rs`
- Modify: `crates/outline-wire/src/owf/tests/cookie.rs`
- Modify: `bins/outline-server/src/config/validation.rs`
- Modify: `crates/outline-transport/src/fingerprint_profile.rs:504-514`
- Modify: `crates/outline-transport/src/owf/tcp.rs:1265-1342`
- Modify: `crates/outline-transport/src/owf/tests/mod.rs`
- Create: `crates/outline-uplink/src/owf_share_link.rs`
- Create: `crates/outline-uplink/src/tests/owf_share_link.rs`
- Modify: `crates/outline-uplink/src/lib.rs`
- Modify: `crates/outline-uplink/src/tests/mod.rs`
- Modify: `bins/outline-client/src/config/args.rs`
- Modify: `bins/outline-client/src/config/compat.rs`
- Modify: `bins/outline-client/src/config/schema.rs`
- Modify: `bins/outline-client/src/config/load/uplinks/wire_shape.rs`
- Modify: `bins/outline-client/src/config/load/uplinks/fallback_resolution.rs`
- Modify: `bins/outline-client/src/http/control/uplinks_crud/payload.rs`
- Modify: `bins/outline-client/src/config/load/tests/uplinks.rs`
- Modify: `bins/outline-client/src/config/tests/mod.rs`
- Modify: `bins/outline-client/src/http/control/uplinks_crud/tests/uplinks_crud.rs`

**Interfaces:**
- Consumes: `outline_wire::owf::{DEFAULT_COOKIE_NAME, OwfSecret}`, `outline_transport::fingerprint_profile::{Profile, resolve_pin, with_pinned_profile}`.
- Produces:
  - `outline_wire::owf::RESERVED_ROOT_AUTH_COOKIE_NAME: &str = "auth_attempts"` (совпадает с `ROOT_HTTP_AUTH_COOKIE_NAME` из `bins/outline-server/src/server/auth.rs:16`) и `pub fn is_valid_cookie_name(name: &str) -> bool` (непустой RFC 6265 token).
  - `pub struct OwfShareLink` в `crates/outline-uplink/src/owf_share_link.rs`:
    ```rust
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct OwfShareLink {
        /// URL-decoded `#NAME` fragment, if present and non-empty.
        pub name: Option<String>,
        /// Canonical 43-char URL-safe unpadded base64 secret.
        pub secret: String,
        /// Validated 32-byte OWF secret.
        pub parsed_secret: OwfSecret,
        /// Initial ladder rung (`XhttpH3` by default; `XhttpH2` / `XhttpH1` if `?alpn=` selects it).
        pub mode: TransportMode,
        /// True when `?alpn=` was explicitly provided in the URI (drives `--no-default-features` h3 gating).
        pub explicit_alpn: bool,
        /// Composed dial URL (`https://host:port/base_path` or `http://...` when `security=none`,
        /// carrying `?fp=<browser>` when `fp` was specified).
        pub owf_url: Url,
        /// Validated cookie name (`"sid"` by default).
        pub cookie_name: String,
        /// Optional browser family pin (`"chrome"`, `"firefox"`, or `"safari"`).
        pub fp: Option<String>,
    }
    ```
    с методами `pub fn parse(input: &str) -> Result<Self>` и `pub fn to_uri(&self) -> String`.

- [ ] **Шаг 1: Вынести `is_valid_cookie_name` в `outline-wire` и написать падающие unit-тесты для `OwfShareLink`, пина `?fp=` и `uplinks_crud`**

1. Экспортировать `pub const RESERVED_ROOT_AUTH_COOKIE_NAME: &str = "auth_attempts";` (значение `ROOT_HTTP_AUTH_COOKIE_NAME` из `bins/outline-server/src/server/auth.rs:16`) и перенести `pub fn is_valid_cookie_name(name: &str) -> bool` из `bins/outline-server/src/config/validation.rs` в `crates/outline-wire/src/owf/cookie.rs` (реэкспортировав из `outline_wire::owf`), добавив unit-тесты в `crates/outline-wire/src/owf/tests/cookie.rs` (валидные токены `"sid"`, `"__Host-sid"`, отклонение пустой строки, пробелов, `';'`, `'='`, управляющих ASCII и `RESERVED_ROOT_AUTH_COOKIE_NAME`).
2. Создать `crates/outline-uplink/src/tests/owf_share_link.rs` и подключить его в `crates/outline-uplink/src/tests/mod.rs`:
   - каноническая ссылка из §6 спеки `owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@example.com:443/api/v1/sync?sni=example.com&fp=chrome#edge-1` парсится в `mode = TransportMode::XhttpH3`, `explicit_alpn = false`, `owf_url = "https://example.com:443/api/v1/sync?fp=chrome"`, `cookie_name = "sid"`, `fp = Some("chrome")`, `name = Some("edge-1")`, и `link.to_uri()` проходит round-trip через `OwfShareLink::parse`;
   - кастомная кука `?cookie=cf_ clearance` отвергается, `?cookie=__Host-sess` принимается и эмитится в `to_uri()`, а дефолтный `cookie=sid` опускается в `to_uri()`;
   - `?alpn=h3,h2` → `XhttpH3` (`explicit_alpn = true`), `?alpn=h2` → `XhttpH2`, `?alpn=http%2F1.1` / `?alpn=h1` → `XhttpH1`, `?security=none` → схема `http://`, IPv6-литерал `owf://<secret>@[2001:db8::1]:8443/sync?fp=firefox` работает корректно;
   - отклоняются: короткий/битый `owf_secret`, наличие `:password` в userinfo, отсутствие `:port`, пустой путь `/`, расхождение `sni` или `host` с хостом authority, неизвестный `fp=edge` или версионированный `fp=chrome-157`, зарезервированный `cookie`, наличие `?pad=1` или `?padding=true`, чужая схема `vless://`.
3. Добавить тест в `crates/outline-transport/src/owf/tests/mod.rs`:
   - диал с `url = "http://127.0.0.1:<port>/api/v1/sync?fp=chrome"` отправляет на сервер чистый HTTP request target `/api/v1/sync` **без `?fp=chrome`** и заголовки `User-Agent` профиля Chrome (даже если глобальная стратегия `Strategy::None`).
4. Добавить тесты в `bins/outline-client/src/config/load/tests/uplinks.rs`, `bins/outline-client/src/config/tests/mod.rs` и `bins/outline-client/src/http/control/uplinks_crud/tests/uplinks_crud.rs`:
   - `link = "owf://..."` в `[[outline.uplinks]]` и в `[[outline.uplinks.fallbacks]]` (под родителем `VLESS` и под родителем `OWF`);
   - конфликт `link = "owf://..."` с явными `owf_url`, `owf_secret`, `owf_mode`, `owf_cookie_name`, `vless_id`, `transport = "vless"`;
   - конфликт `link = "vless://..."` и `link = "ss://..."` с явным `owf_url` / `owf_secret`;
   - `POST /control/uplinks` и `PATCH /control/uplinks` с `link: "owf://..."` и с явными полями `transport: "owf"`, `owf_url`, `owf_mode`, `owf_secret`, `owf_cookie_name`;
   - `GET /control/uplinks` маскирует `"owf_secret": "[REDACTED]"` и `"link": "owf://[REDACTED]@example.com:443/api/v1/sync"` как на основном аплинке, так и внутри `fallbacks[]`.

Run:
```bash
cargo test -p outline-wire -p outline-transport -p outline-uplink -p outline-client owf_share_link
```
Expected: FAIL (модуль `owf_share_link` и новые поля ещё не реализованы).

- [ ] **Шаг 2: Реализовать пин `?fp=` в `outline-transport` и парсер/генератор `OwfShareLink` в `outline-uplink`**

1. В `crates/outline-transport/src/fingerprint_profile.rs` сделать `with_pinned_profile` публичным (`pub async fn with_pinned_profile<F>(profile: Option<&'static Profile>, f: F) -> F::Output`).
2. В `crates/outline-transport/src/owf/tcp.rs`:
   - добавить вспомогательную функцию `resolve_owf_url_fp_pin(url: &Url) -> Result<Option<&'static crate::fingerprint_profile::Profile>>`, которая ищет непустой параметр `fp` в `url.query_pairs()`: проверяет допустимое семейство (`"chrome" | "firefox" | "safari"`, на иное `bail!("unsupported OWF fp={raw:?}; expected chrome, firefox, or safari")`), вызывает `crate::fingerprint_profile::resolve_pin(&wanted)` и, если браузер валиден, но отсутствует в пуле текущей ОС (например `safari` на Linux/Android), логирует `tracing::warn!` и возвращает `Ok(None)`;
   - в `connect_owf_with_kind` при `Some(pin) = resolve_owf_url_fp_pin(url)?` обернуть вызов `with_dial_profile(...)` во внешний `crate::fingerprint_profile::with_pinned_profile(Some(pin), ...)`. Убедиться, что `parse_owf_url` по-прежнему формирует `full_uri` строго из `{scheme}://{authority}{base_path}` без query-строки.
3. Реализовать `crates/outline-uplink/src/owf_share_link.rs` и экспортировать `pub use owf_share_link::OwfShareLink;` в `crates/outline-uplink/src/lib.rs`:
   - проверять `owf://`, `OwfSecret::from_base64url`, пустой `url.password()`, обязательные `host` и `port`;
   - извлекать путь из `url.path()` (с fallback на `?path=`, если `url.path()` пуст или `"/"`; при наличии обоих с разными значениями — `bail!`), нормализовать ведущий `'/'` и `trim_end_matches('/')`, требовать непустой `base_path` без пробелов и управляющих символов;
   - отклонять `?pad=` и `?padding=`; проверять `sni` и `host` против `host.trim_matches(['[', ']'])` (`eq_ignore_ascii_case`);
   - маппить `security` (`None | Some("") | Some("tls")` → `"https"`, `Some("none")` → `"http"`, иное → `bail!`);
   - маппить `alpn` (`None` → `(TransportMode::XhttpH3, false)`, `Some(raw)` через `first_alpn_token`: `"h3"` → `(XhttpH3, true)`, `"h2"` → `(XhttpH2, true)`, `"h1" | "http/1.1"` → `(XhttpH1, true)`, иное → `bail!`);
   - валидировать `cookie` (по умолчанию `DEFAULT_COOKIE_NAME`, проверять `is_valid_cookie_name` и `!= RESERVED_ROOT_AUTH_COOKIE_NAME`) и `fp` (`"chrome" | "firefox" | "safari"`).

- [ ] **Шаг 3: Подключить `OwfShareLink` и поля `owf_*` в конфиг и Control API `bins/outline-client`**

1. В `bins/outline-client/src/config/load/uplinks/wire_shape.rs`:
   - добавить `owf_url: bool`, `owf_mode: bool`, `owf_secret: bool`, `owf_cookie_name: bool` в `LinkConflictFields` (проверять их во всех трёх ветках `expand_share_link`: `owf://`, `ss://`, `vless://`);
   - добавить `owf_url: Option<Url>`, `owf_mode: Option<TransportMode>`, `owf_secret: Option<String>`, `owf_cookie_name: Option<String>` в `LinkExpansion`;
   - в ветке `owf://` при `#[cfg(not(feature = "h3"))]` если `!parsed.explicit_alpn && parsed.mode == TransportMode::XhttpH3`, подставлять `TransportMode::XhttpH2` (верх доступной лестницы без `h3`), а при `parsed.explicit_alpn && parsed.mode == TransportMode::XhttpH3` оставлять `XhttpH3`, чтобы сработал штатный гейт `requires the h3 feature`;
   - присваивать `owf_url`, `owf_mode`, `owf_secret`, `owf_cookie_name` из `expansion` в `resolve_primary_wire_shape`.
2. В `bins/outline-client/src/config/load/uplinks/fallback_resolution.rs`:
   - передать флаги `section.owf_*` в `LinkConflictFields` и скопировать `expansion.owf_*` в `expanded` внутри `apply_link`; обновить текст ошибки отсутствующего `transport` на ``(`ss`, `vless`, or `owf`)``.
3. В `bins/outline-client/src/config/compat.rs`:
   - добавить `owf_url`, `owf_mode`, `owf_secret`, `owf_cookie_name` (и `ss_ws_url` / `ss_xhttp_url` / `ss_mode`) в `top_level_uplink_fields_present` и `outline_has_inline_uplink_fields`.
4. В `bins/outline-client/src/config/{args.rs,schema.rs}` обновить doc-комментарии к `link` / `--vless-link`, упомянув `owf://`.
5. В `bins/outline-client/src/http/control/uplinks_crud/payload.rs`:
   - добавить `owf_url`, `owf_mode`, `owf_secret`, `owf_cookie_name`, `fingerprint_profile` в `UplinkPayload` и `FallbackPayload`, а также в `payload_to_table`, `fallbacks_to_array` и `merge_patch_into_table`;
   - в `redact_uplink_config_json` добавить `"owf_secret"` к маскируемым секретам (`"[REDACTED]"`) и `"owf_url"` к списку URL-полей.

- [ ] **Шаг 4: Прогнать тесты, `--no-default-features` и clippy, подчистить debug-артефакты и закоммитить Задачу 1**

Run:
```bash
cargo test -p outline-wire -p outline-transport -p outline-uplink -p outline-client
cargo check -p outline-client --no-default-features
cargo clippy -p outline-wire -p outline-transport -p outline-uplink -p outline-client -p outline-server --all-targets --no-deps -- -D warnings
cargo fmt --check -p outline-wire -p outline-transport -p outline-uplink -p outline-client -p outline-server
rm -rf target/debug/deps/*test* target/debug/incremental
```
Expected: PASS (`0 warnings`).

Commit:
```bash
git status --short
git add crates/outline-wire/src/owf/ bins/outline-server/src/config/validation.rs \
  crates/outline-transport/src/fingerprint_profile.rs crates/outline-transport/src/owf/ \
  crates/outline-uplink/src/ bins/outline-client/src/
git diff --cached --name-only
git commit -m "feat(uplink,client,transport): add owf:// share-link parser, fp pin, and control CRUD support" -- \
  crates/outline-wire/src/owf/ bins/outline-server/src/config/validation.rs \
  crates/outline-transport/src/fingerprint_profile.rs crates/outline-transport/src/owf/ \
  crates/outline-uplink/src/ bins/outline-client/src/
```

---

### Задача 2 (Фаза 4.2): Серверный Control API валидации `owf`-эндпоинтов и генератор подписок `access-keys`

**Files:**
- Modify: `bins/outline-server/src/server/control/handlers.rs:1199-1255`
- Modify: `bins/outline-server/src/server/control/persist.rs:820-890`
- Modify: `bins/outline-server/src/server/control/tests/handlers.rs`
- Modify: `bins/outline-server/src/server/control/tests/persist.rs`
- Modify: `access-keys/config_model.py`
- Modify: `access-keys/uri.py`
- Modify: `access-keys/artifacts.py`
- Modify: `access-keys/ws_toml.py`
- Modify: `access-keys/generate_keys.py`
- Modify: `access-keys/test_config_model.py`
- Modify: `access-keys/test_uri.py`
- Modify: `access-keys/test_artifacts.py`
- Modify: `access-keys/test_ws_toml.py`
- Modify: `access-keys/test_generate_keys.py`
- Modify: `bins/outline-client/src/config/tests/mod.rs`

**Interfaces:**
- Consumes: `EndpointKind::Owf` (`bins/outline-server/src/config/endpoint.rs`), канонический формат `owf://` из Задачи 1 (`OwfShareLink::parse`).
- Produces:
  - `uri.owf_uri(owf_secret: str, host: str, scheme: str, path: str, label: str, has_h3: bool, cookie_name: str = "sid", fp: str = "chrome") -> str` в `access-keys/uri.py`:
    * формирует `owf://{owf_secret}@{authority_with_default_port(host, _default_port(scheme))}{normalize_path(path)}?{query}#{percent_encode_fragment(fragment)}`, где `fragment = carrier_label(host, label, "owf")`;
    * при `scheme == "wss"`: если `_strip_host_port(host)` не является IP-литералом (`ipaddress.ip_address`), первым параметром идёт `sni={percent_encode_query_value(_strip_host_port(host))}`, далее `fp={percent_encode_query_value(fp)}`, при `not has_h3` добавляется `alpn=h2`, при `cookie_name != "sid"` добавляется `cookie={percent_encode_query_value(cookie_name)}`;
    * при `scheme == "ws"` (cleartext): `security=none&fp={percent_encode_query_value(fp)}` (+ `&cookie=...` при `cookie_name != "sid"`).
  - Поддержка `User.owf_secret: str | None = None` и `Endpoint.cookie_name: str = "sid"` в `access-keys/config_model.py`.
  - В `access-keys/ws_toml.py`: `Wire(link, path, padded, builtin_padding=False)` — `owf://` ставится **первой** ногой в `build_wires` с `padded=True, builtin_padding=True`; `padding_enabled(user, server)` и отсев плоских фолбэков смотрят только на `not wire.builtin_padding`, так что `owf://` сосуществует как с padded, так и с plain `VLESS`/`SS` фолбэками, а также работает для `owf-only` пользователя.
  - `<user>.json` (`xray_json.py`) остаётся строго на непадед `VLESS`-эндпоинтах (для `owf-only` пользователя `.json` и `happ_url` не создаются).

- [ ] **Шаг 1: Написать падающие тесты для серверного Control API и Python-генератора `access-keys`**

1. В `bins/outline-server/src/server/control/tests/handlers.rs` и `persist.rs`:
   - `PATCH /control/config` с `endpoints: [{ path: "/api/v1/sync", kind: "owf", padded: false }]` возвращает `400 BAD_REQUEST` с упоминанием `padded`;
   - `PATCH /control/config` с `cookie_name: "sid2"` на `kind: "ws_vless"` возвращает `400 BAD_REQUEST`;
   - `replace_endpoints` для `kind = "owf"` записывает чистую таблицу `[[endpoint]]` с `path = "/api/v1/sync"`, `kind = "owf"` (и `cookie_name = "..."` только если он задан и отличается от `"sid"`), без избыточного `padded = true`, и результат проходит `parse_and_validate`.
2. В `access-keys/test_uri.py`, `test_config_model.py`, `test_artifacts.py`, `test_ws_toml.py`, `test_generate_keys.py`:
   - `uri.owf_uri` генерирует точный канонический URI `owf://<secret>@keys.example.com:443/api/v1/sync?sni=keys.example.com&fp=chrome#keys:alice-owf`, опускает `cookie` при `"sid"`, добавляет `&cookie=__Host-s` при кастомной куке, добавляет `&alpn=h2` при `has_h3=False`, опускает `sni` для IP-литералов `203.0.113.10` / `[2001:db8::1]`;
   - `config_model.load` загружает `owf-only` пользователя (без `password` и `vless_id`), валидирует `owf_secret` (43-символьный base64url, декодирующийся ровно в 32 байта) и отвергает `padded = false` на `[[endpoint]] kind = "owf"`;
   - `artifacts.user_urls` и `generate_keys.py --user <id> --links-json` включают `owf://...` в `<user>.txt` и `share_links`, но **не** создают `<user>.json` / `happ_url` для `owf-only` юзера;
   - `ws_toml.build_config` ставит `owf://...` первой ногой (`link = "owf://..."` на `[[outline.uplinks]]`), сохраняет plain `VLESS`/`SS` фолбэки при `[padding] enabled = false` (без ложного `warning:` про отброшенные plain пути!), сохраняет padded `VLESS`/`SS` фолбэки при `[padding] enabled = true` и строит валидный одноногий конфиг для `owf-only` юзера.

Run:
```bash
cargo test -p outline-server control::
python3 -B -m unittest discover -s access-keys -p "test_*.py"
```
Expected: FAIL на новых тестах.

- [ ] **Шаг 2: Реализовать валидацию `owf`-эндпоинтов в `outline-server` и поддержку `OWF` в `access-keys/*.py`**

1. В `bins/outline-server/src/server/control/handlers.rs` (блок проверки `req.endpoints`):
   - при `ep.kind == Some(EndpointKind::Owf) && !ep.padded` возвращать `400 BAD_REQUEST` (`format!("endpoints[{i}].padded cannot be false for kind = \"owf\" (OWF padding is always enabled)")`);
   - при `ep.kind.is_some_and(|k| !k.is_owf()) && ep.cookie_name.as_deref().is_some_and(|s| !s.trim().is_empty())` возвращать `400 BAD_REQUEST` (`format!("endpoints[{i}].cookie_name is only valid for kind = \"owf\"")`).
2. В `bins/outline-server/src/server/control/persist.rs`:
   - в `replace_endpoints` для `kind.is_owf()` не вставлять ключ `"padded"` в TOML-таблицу, а `"cookie_name"` вставлять только если он непуст и `!= outline_wire::owf::DEFAULT_COOKIE_NAME`; в legacy-ветке обновления по `path` не перезаписывать `padded = false` на таблицах с `kind == "owf"`.
3. В `access-keys/config_model.py`, `uri.py`, `artifacts.py`, `ws_toml.py`, `generate_keys.py`:
   - добавить парсинг и base64url-проверку 32-байтового `owf_secret` и `cookie_name` (по умолчанию `"sid"`), проверку запрета `padded = false` на `kind == "owf"`;
   - реализовать `uri.owf_uri`, эмиссию `Artifact(f"{user.filename}-owf", ...)` в `artifacts.py`, префикс `"owf://"` в `artifacts.user_urls` и `generate_keys.build_user_links_payload`, и первичную ногу `Wire(..., padded=True, builtin_padding=True)` в `ws_toml.py`.
   - **Важно:** не менять `access-keys/golden/config.toml` и существующие golden-файлы, чтобы `GoldenCorpusTest` подтвердил 100 % обратную совместимость для конфигураций без `OWF`.
4. Добавить в `bins/outline-client/src/config/tests/mod.rs` интеграционный тест `generated_owf_and_legacy_toml_loads_in_client`, проверяющий загрузку TOML-конфига формы `ws_toml.py` с `link = "owf://..."` в `[[outline.uplinks]]` и `vless://` / `ss://` в `[[outline.uplinks.fallbacks]]` через `load_config` (`deny_unknown_fields`).

- [ ] **Шаг 3: Прогнать Python-тесты (строго с `-B`), Rust-тесты и гейт `check-served-key-path.sh`, закоммитить Задачу 2**

Run:
```bash
python3 -B -m unittest discover -s access-keys -p "test_*.py"
cargo test -p outline-server control::
cargo test -p outline-client generated_owf_and_legacy_toml_loads_in_client
cargo clippy -p outline-server -p outline-client --all-targets --no-deps -- -D warnings
cargo fmt --check -p outline-server -p outline-client
.github/scripts/check-served-key-path.sh
rm -rf target/debug/deps/*test* target/debug/incremental
```
Expected: PASS (`ok: no served access-key path in the tree, no compiled Python tracked`).

Commit:
```bash
git status --short
git add bins/outline-server/src/server/control/ bins/outline-client/src/config/tests/mod.rs access-keys/
git diff --cached --name-only
git commit -m "feat(access-keys,server): emit owf:// share links and client TOML wires" -- \
  bins/outline-server/src/server/control/ bins/outline-client/src/config/tests/mod.rs access-keys/
```

---

### Задача 3 (Фаза 4.3): Поддержка `OWF` в веб-дашборде `bins/outline-ui` (`/ss` и `/ws`)

**Files:**
- Modify: `bins/outline-ui/src/ss/cluster.rs`
- Modify: `bins/outline-ui/src/ss/tests/cluster.rs`
- Modify: `bins/outline-ui/frontend/src/app.css`
- Modify: `bins/outline-ui/frontend/src/lib/types.ts`
- Modify: `bins/outline-ui/frontend/src/lib/userForm.ts`
- Modify: `bins/outline-ui/frontend/src/lib/userForm.test.ts`
- Modify: `bins/outline-ui/frontend/src/lib/serverConfigForm.ts`
- Modify: `bins/outline-ui/frontend/src/lib/serverConfigForm.test.ts`
- Modify: `bins/outline-ui/frontend/src/lib/uplinkForm.ts`
- Modify: `bins/outline-ui/frontend/src/lib/uplinkForm.test.ts`
- Modify: `bins/outline-ui/frontend/src/lib/wsTopology.ts`
- Modify: `bins/outline-ui/frontend/src/lib/wsTopology.test.ts`
- Modify: `bins/outline-ui/frontend/src/features/ss/UserDrawer.svelte`
- Modify: `bins/outline-ui/frontend/src/features/ss/UsersTable.svelte`
- Modify: `bins/outline-ui/frontend/src/features/ss/ServerSettings.svelte`
- Modify: `bins/outline-ui/frontend/src/features/ss/Users.test.ts`
- Modify: `bins/outline-ui/frontend/src/features/ss/ServerSettings.test.ts`
- Modify: `bins/outline-ui/frontend/src/features/ss/Cluster.test.ts`
- Modify: `bins/outline-ui/frontend/src/features/ws/UplinkDrawer.svelte`
- Modify: `bins/outline-ui/frontend/src/features/ws/WireChain.svelte`
- Modify: `bins/outline-ui/frontend/src/features/ws/Uplinks.test.ts`
- Modify: `bins/outline-ui/frontend/src/features/ws/Topology.test.ts`
- Modify: `bins/outline-ui/frontend/src/test/fixtures.ts`

- [ ] **Шаг 1: Активировать скилл `ui-ux-pro-max` и прогнать UX/Svelte-проверки**

Прочитать `/Users/mvmalykh/.gemini/config/plugins/ui-ux-pro-max/skills/ui-ux-pro-max/SKILL.md` и выполнить:
```bash
python3 -B /Users/mvmalykh/.gemini/config/plugins/ui-ux-pro-max/skills/ui-ux-pro-max/scripts/search.py "network proxy dashboard form credentials badge" --domain ux -n 5
python3 -B /Users/mvmalykh/.gemini/config/plugins/ui-ux-pro-max/skills/ui-ux-pro-max/scripts/search.py "form validation accessibility state" --stack svelte -n 5
```
Учесть в реализации:
- семантический токен `--owf: #34d399` в `:root` (dark) и `--owf: #059669` в обоих light-блоках (`@media (prefers-color-scheme: light)` и `:root[data-theme="light"]`) файла `app.css`, плюс модификатор `.wcombo-owf { --wcc: var(--owf); }` и бейдж `.chip.owf` с контрастом ≥ 4.5:1 в обеих темах;
- явные `<label for="...">`, описания `aria-describedby` и `aria-invalid`, отсутствие эмодзи-иконок (только inline SVG), сохранение клавиатурного фокуса и `aria-live="polite"`.

- [ ] **Шаг 2: Написать падающие тесты для кластерного агрегатора Rust и Vitest-модулей фронтенда**

1. В `bins/outline-ui/src/ss/tests/cluster.rs`:
   - агрегация пользователей кластера возвращает `has_owf_secret` и `owf_secret_fp`;
   - расхождение `owf_secret_fp` или `has_owf_secret` между узлами кластера переводит `sync_status` в `"drift"` с `diff_fields`, содержащим `"owf_secret"` / `"has_owf_secret"`.
2. В `userForm.test.ts`, `serverConfigForm.test.ts`, `uplinkForm.test.ts`, `wsTopology.test.ts`, `Users.test.ts`, `ServerSettings.test.ts`, `Uplinks.test.ts`, `Topology.test.ts`:
   - `generateOwfSecret` генерирует 43-символьный URL-safe base64 без `'='`, `'+'`, `'/'`;
   - `validateUserForm` пропускает создание пользователя только с `owfSecret` (без `password` и `vlessId`), `cloneUserFields` генерирует новый `owfSecret` только если `template.has_owf_secret === true`, `buildUserPayload` отправляет `owf_secret` и опускает пустое поле при редактировании;
   - `ENDPOINT_KIND_OPTIONS` содержит `'owf'`, `sharedFromConfig` и `buildServerConfigPatch` сохраняют `kind: 'owf'`, `padded: true`, `cookie_name` (опуская пустой или равный `'sid'`), а в `ServerSettings.svelte` при выборе `kind = 'owf'` чекбокс `padded` включён и заблокирован (`disabled`), и доступно поле `Cookie name`;
   - `uplinkForm` поддерживает `TRANSPORTS` с `'owf'`, поля `owfUrl`, `owfMode`, `owfSecret`, `owfCookieName` в explicit-режиме и `link = "owf://..."` в share-link режиме (как на основном аплинке, так и в `fallbacks[]`);
   - `wsTopology`: для `transport: 'owf'` с `tcp_mode_effective: 'xhttp_h3'` `wireComboKey` возвращает `'owf'`, `wireFullText` возвращает `'owf/h3'` (без `'xhttp'`), а `WireChain.svelte` рендерит чип `.wcombo-owf.wcarrier-h3` с текстом `owf/h3` и `title="OWF over HTTP/3 · active"`.

Run:
```bash
cargo test -p outline-ui
pnpm -C bins/outline-ui/frontend exec vitest run
```
Expected: FAIL на новых тестах.

- [ ] **Шаг 3: Реализовать поддержку `OWF` в Rust-бэкенде и Svelte 5 фронтенде `outline-ui`**

1. Обновить `bins/outline-ui/src/ss/cluster.rs` (`has_owf_secret`, `owf_secret_fp`, `compute_user_diff_fields`).
2. Обновить `app.css`, `lib/types.ts`, `lib/userForm.ts`, `lib/serverConfigForm.ts`, `lib/uplinkForm.ts`, `lib/wsTopology.ts`.
3. Обновить компоненты `/ss`:
   - `UserDrawer.svelte` — поле `OWF secret` (`id="user-owf-secret"`) с кнопкой `Generate`, синхронизированным переключателем показа секретов `showSecret` и динамическим `placeholder`;
   - `UsersTable.svelte` — чип `OWF` в колонке `Keys` при `u.has_owf_secret`;
   - `ServerSettings.svelte` — опция `owf (OWF over H3/H2/H1)` в селекте `kind`, автоустановка `ep.padded = true` и `disabled={ep.kind === 'owf'}` с пояснением, поле `Cookie name` (`placeholder="sid"`) для `ep.kind === 'owf'`, поддержка `cookie_name` в `DriftBadge` эндпоинтов.
4. Обновить компоненты `/ws`:
   - `UplinkDrawer.svelte` — тексты и `placeholder="owf://..., vless://... or ss://..."` для primary и fallback share-link, а также секция полей `OWF URL`, `OWF Mode` (`'', 'xhttp_h3', 'xhttp_h2', 'xhttp_h1'`), `OWF Secret` и `OWF Cookie name` при `transport === 'owf'`;
   - `WireChain.svelte` — `PROXY_NAME.owf = 'OWF'` и пропуск промежуточного `TUNNEL_NAME` в `fullStackTooltip` для `owf`.

- [ ] **Шаг 4: Прогнать полный гейт `outline-ui` (Rust + `pnpm check` + `vitest` + `build` + `playwright` + `embed-assets`) и закоммитить Задачу 3**

Run:
```bash
cargo test -p outline-ui
cargo clippy -p outline-ui --all-targets --no-deps -- -D warnings
cargo fmt --check -p outline-ui
(cd bins/outline-ui/frontend && pnpm check && pnpm exec vitest run && pnpm build && pnpm test:e2e)
cargo build -p outline-ui --features embed-assets
rm -rf target/debug/deps/*test* target/debug/outline-ui target/debug/incremental
```
Expected: PASS (`0 errors`, `0 warnings`, все Vitest и Playwright тесты зелёные, бинарь с `embed-assets` собирается чисто).

Commit:
```bash
git status --short
git add bins/outline-ui/
git diff --cached --name-only
git commit -m "feat(ui): support OWF users, endpoints, share links, and wire-chain chips" -- bins/outline-ui/
```

---

### Задача 4 (Фаза 4.4): Клиент `Android` (`owf://`, `.txt`-подписки, `TcpOnlyConfig` и статус `owf/h3`)

**Files:**
- Modify: `android/app/src/main/java/com/outline/proxy/ServerProfile.kt`
- Modify: `android/app/src/main/java/com/outline/proxy/ConfigFetcher.kt`
- Modify: `android/app/src/main/java/com/outline/proxy/TcpOnlyConfig.kt`
- Modify: `android/app/src/main/java/com/outline/proxy/MainActivity.kt`
- Modify: `android/app/src/main/java/com/outline/proxy/ui/screens/HomeScreen.kt`
- Modify: `android/app/src/main/res/values/strings.xml`
- Modify: `android/app/src/main/res/values-ru/strings.xml`
- Modify: `android/app/src/test/java/com/outline/proxy/ConfigValidationTest.kt`
- Modify: `android/app/src/test/java/com/outline/proxy/ServerNameTest.kt`
- Modify: `android/app/src/test/java/com/outline/proxy/SubscriptionProfileTest.kt`
- Modify: `android/app/src/test/java/com/outline/proxy/TcpOnlyConfigTest.kt`

- [ ] **Шаг 1: Активировать `ui-ux-pro-max` для `jetpack-compose` и написать падающие JUnit-тесты**

1. Прогнать UX-рекомендации:
   ```bash
   python3 -B /Users/mvmalykh/.gemini/config/plugins/ui-ux-pro-max/skills/ui-ux-pro-max/scripts/search.py "dialog radio textfield state accessibility" --stack jetpack-compose -n 5
   ```
2. Расширить unit-тесты в `android/app/src/test/java/com/outline/proxy/`:
   - `ServerNameTest.kt` и `SubscriptionProfileTest.kt`: `ServerProfile.deriveName`, `hostOf`, `remarkOf`, JSON round-trip (`toJson()` / `fromJson()`) и `toToml(forceTcpOnly = false/true)` для `ServerProfile(transport = "owf", owfLink = "owf://...@edge.example.com:443/api/v1/sync?sni=edge.example.com&fp=chrome#Edge")`;
   - `TcpOnlyConfigTest.kt`: замена `owf_mode = "xhttp_h3"` → `"xhttp_h2"` в TOML, замена `alpn=h3,h2` → `alpn=h2` в `owf://`, и **автоматическая вставка `?alpn=h2` / `&alpn=h2` перед `#fragment`** в `owf://` ссылке без параметра `alpn=`;
   - `ConfigValidationTest.kt`: `ConfigValidation.normalizeSubscriptionBody(raw)` принимает как готовый TOML (`[tun]` / `[[outline.uplinks]]`, включая `transport = "owf"`), так и `.txt`-подписку со списком `owf://`, `vless://`, `ss://` ссылок (plain-text и base64, пропуская пустые строки, `#`-комментарии и `ssconf://`), конвертируя список ссылок в валидный клиентский TOML с `[tun]\npath = "vpn"\nmtu = 1500` и блоками `[[outline.uplinks]]`, но отвергает HTML-страницы и произвольный мусор;
   - тест форматирования `carrierLabel("owf", "xhttp_h3") == "owf/h3"`, `carrierLabel("owf", "xhttp_h2") == "owf/h2"`, `carrierLabel("owf", "xhttp_h1") == "owf/h1"`, при сохранении `carrierLabel("vless", "xhttp_h3") == "vless/xhttp/h3"`.

Run:
```bash
(cd android && JAVA_HOME=/Users/mvmalykh/Library/Java/JavaVirtualMachines/liberica-17.0.20.1 \
  ./gradlew :app:testDebugUnitTest --console=plain)
```
Expected: FAIL на новых тестах.

- [ ] **Шаг 2: Реализовать поддержку `OWF` и `.txt`-подписок в Kotlin/Compose и локализации EN/RU**

1. В `ServerProfile.kt`:
   - добавить `val owfLink: String = ""` с обратной совместимостью в `toJson()` / `fromJson()`;
   - в `toToml(forceTcpOnly: Boolean = false)` поддержать `transport == "owf"` (эмиссия `transport = "owf"` и `link = "${escapeToml(TcpOnlyConfig.enforceLink(owfLink))}"` при `effectiveTcpOnly`, иначе `owfLink`).
2. В `ConfigFetcher.kt`:
   - добавить `ConfigValidation.normalizeSubscriptionBody(text: String): String?` (если текст уже валидный TOML — вернуть как есть; иначе попробовать декодировать plain-text или base64 список ссылок `owf://` / `vless://` / `ss://` и собрать из них TOML с `[tun]`, `[tun.tcp]`, `[[uplink_group]]` и `[[outline.uplinks]]` с уникальными `name`), используя его в `ConfigFetcher.fetch`.
3. В `TcpOnlyConfig.kt`:
   - добавить `owf_mode` в `XHTTP_H3_REGEX`;
   - в `enforceLink(link: String)`: если ссылка начинается с `owf://` (регистронезависимо) и не содержит `[?&]alpn=`, вставлять `?alpn=h2` или `&alpn=h2` перед `#fragment`.
4. В `HomeScreen.kt`:
   - сделать `internal fun carrierLabel(family: String?, mode: String?): String?` доступной для unit-тестов и для `family.equals("owf", ignoreCase = true)` возвращать `"owf/$http"` (без `"xhttp"`).
5. В `MainActivity.kt` (`ProfileEditorDialog`), `values/strings.xml` и `values-ru/strings.xml`:
   - добавить `dlg_transport_owf` (`OWF`) и `dlg_owf_link` (`owf:// share link` / `Ссылка owf://`) со строгим паритетом ключей EN/RU;
   - добавить выбор транспорта `OWF` (и автопереключение `transport` при вставке ссылки с префиксом `owf://` / `vless://` / `ss://`), поле ввода `owfLink`, ветку `derivedName` для `"owf"`, а переключатель `Padding` при `transport == "owf"` отображать включённым и неактивным (`checked = true, enabled = false`), так как паддинг в `OWF` неотключаем.

- [ ] **Шаг 3: Прогнать Rust-гейт `android/rust` и Gradle (`testDebugUnitTest`, `lintDebug`, `compileDebugKotlin`) и закоммитить Задачу 4**

Run:
```bash
(cd android/rust && cargo fmt --check && cargo clippy --no-deps -- -D warnings)
(cd android && JAVA_HOME=/Users/mvmalykh/Library/Java/JavaVirtualMachines/liberica-17.0.20.1 \
  ./gradlew :app:testDebugUnitTest :app:lintDebug :app:compileDebugKotlin --console=plain)
rm -rf android/rust/target/debug/deps android/rust/target/debug/incremental
```
Expected: `BUILD SUCCESSFUL` (`0 lint errors`, полный паритет `strings.xml` EN/RU).

Commit:
```bash
git status --short
git add android/app/
git diff --cached --name-only
git commit -m "feat(android): support owf:// profiles, txt subscriptions, TCP-only mode, and owf carrier labels" -- android/app/
```

---

### Задача 5 (Фаза 4.5): Клиент `macOS` (`owf://`, `.txt`-подписки, `allowedTransports`, `tun-runner.sh` и статус `OWF/H3`)

**Files:**
- Modify: `macos/Sources/OutlineProxy/Core/Models/ServerProfile.swift`
- Modify: `macos/Sources/OutlineProxy/Core/Services/SubscriptionFetcher.swift`
- Modify: `macos/Sources/OutlineProxy/Core/Services/ConfigGenerator.swift`
- Modify: `macos/Sources/OutlineProxy/Core/Services/TcpOnlyConfig.swift`
- Modify: `macos/Sources/OutlineProxy/UI/ServersWindowController.swift`
- Modify: `macos/Sources/OutlineProxy/UI/MainWindowController.swift`
- Modify: `macos/Resources/tun-runner.sh`
- Modify: `macos/scripts/verify-audit-fixes.swift`
- Modify: `macos/scripts/verify-helper-sync.swift`

- [ ] **Шаг 1: Прогнать `ui-ux-pro-max` (`--domain ux`) и добавить падающие проверки в Swift-скрипты верификации**

1. Выполнить:
   ```bash
   python3 -B /Users/mvmalykh/.gemini/config/plugins/ui-ux-pro-max/skills/ui-ux-pro-max/scripts/search.py "desktop modal input placeholder error feedback" --domain ux -n 4
   ```
2. Расширить `macos/scripts/verify-audit-fixes.swift` и `macos/scripts/verify-helper-sync.swift`:
   - `ServerProfile.from(link: "owf://...")` и `ServerProfile.from(link: "outline://owf://...")` создают профиль с `transport == "owf"`, корректным `name` из `#fragment` и `serverHost`;
   - `serverHost` для подписки с `owf_url = "https://owf.fleet.example:443/api/v1/sync"` извлекает `"owf.fleet.example"`;
   - `TcpOnlyConfig.enforceLink` на `owf://...` без `alpn=` добавляет `alpn=h2` перед `#fragment`, а `TcpOnlyConfig.apply` заменяет `owf_mode = "xhttp_h3"` на `"xhttp_h2"`;
   - нормализатор подписок конвертирует `.txt` (plain и base64 список `owf://` / `vless://` / `ss://`) в валидный TOML с `[[outline.uplinks]]` и отвергает HTML/мусор;
   - `testTunRunnerScript()` в `verify-audit-fixes.swift` проверяет, что `macos/Resources/tun-runner.sh` (`extract_valid_hosts`) извлекает хосты как из `link = "owf://..."`, так и из `owf_url = "https://owf-direct.example.com:443/api/v1/sync"` и `vless_xhttp_url = "https://xhttp-direct.example.com:443/xh"`.

- [ ] **Шаг 2: Реализовать поддержку `OWF` в моделях, сервисах, UI и `tun-runner.sh` клиента `macOS`**

1. В `ServerProfile.swift`:
   - добавить распознавание `owf://` (включая обёртку `outline://`) в `ServerProfile.from(link:)`;
   - в `serverHost` при обходе `cachedToml` учитывать строки `owf_url =` / `owf_url=` наряду с `link =`.
2. В `SubscriptionFetcher.swift`:
   - добавить нормализацию тела подписки: если скачанный текст является списком share-links (`owf://`, `vless://`, `ss://`, plain-text или base64, игнорируя пустые строки, `#`-комментарии и `ssconf://`), конвертировать его в TOML с блоками `[[outline.uplinks]]`; если это TOML — проверять наличие реальных TOML-секций (`[tun]` / `[outline]` / `[[outline.uplinks]]` / `[[uplinks]]`), чтобы URL с `?sni=` не проходил ложно по `contains("=")`.
3. В `ConfigGenerator.swift`:
   - добавить `"owf"` в `allowedTransports`.
4. В `TcpOnlyConfig.swift`:
   - добавить `owf_mode` в `h3TransportRegex`;
   - в `enforceLink(_:)` дописывать `?alpn=h2` / `&alpn=h2` перед `#fragment` для `owf://` без параметра `alpn=`.
5. В `macos/Resources/tun-runner.sh`:
   - расширить `extract_valid_hosts` на `owf_url` и `(tcp_|udp_|vless_|ss_)?(ws|xhttp)_url`, чтобы явные URL-поля в `.toml`-подписках всегда получали host-bypass маршрут мимо `utun`.
6. В `ServersWindowController.swift` и `MainWindowController.swift`:
   - обновить подсказки, `placeholderString` и сообщения об ошибках в `ServersWindowController.addAction()`, включив `owf://`;
   - в `MainWindowController.updateCarrierLines()`: определять семейство `"OWF"` как по `profile.transport == "owf"`, так и по `fullConfig` (`owf://`, `transport = "owf"`, `owf_url`), и для `"OWF"` жёстко фиксировать отображение `OWF/H3` (`OWF/H2`, `OWF/H1`), **не вызывая** `fullConfig.contains("ws")` (чтобы случайная биграмма `"ws"` внутри 43-символьного `base64url(owf_secret)` никогда не превращала строку в `"OWF/WS/H3"`).

- [ ] **Шаг 3: Собрать и протестировать `macOS` приложение и упаковку DMG, подчистить временные артефакты и закоммитить Задачу 5**

Run:
```bash
(cd macos && swift build)
swift macos/scripts/verify-audit-fixes.swift
swiftc \
  macos/Sources/OutlineProxy/Core/Models/ProxyMode.swift \
  macos/Sources/OutlineProxy/Core/Models/ServerProfile.swift \
  macos/Sources/OutlineProxy/Core/Services/TcpOnlyConfig.swift \
  macos/Sources/OutlineProxy/Core/Services/ProfileStore.swift \
  macos/Sources/OutlineProxy/Core/Services/ProcessController.swift \
  macos/Sources/OutlineProxy/Core/Services/PrivilegedHelperManager.swift \
  macos/scripts/verify-helper-sync.swift \
  -o /tmp/verify-helper-sync && /tmp/verify-helper-sync && rm -f /tmp/verify-helper-sync
./macos/scripts/package-dmg.sh --arch native --output-dir /tmp/outline-macos-dmg-check
rm -rf /tmp/outline-macos-dmg-check macos/.build target/release/outline-client target/aarch64-apple-darwin
```
Expected: PASS (все Swift-проверки и сборка `.app` / `.dmg` завершаются с кодом `0`).

Commit:
```bash
git status --short
git add macos/
git diff --cached --name-only
git commit -m "feat(macos): support owf:// profiles, txt subscriptions, TUN bypass hosts, and OWF carrier status" -- macos/
```

---

### Задача 6 (Фаза 4.6): Клиент `Windows` (`bins/outline-windows`: Tauri v2 Rust + Svelte 5)

**Files:**
- Modify: `bins/outline-windows/src/profile_store.rs`
- Modify: `bins/outline-windows/src/config_generator.rs`
- Modify: `bins/outline-windows/src/tests/profile_store.rs`
- Modify: `bins/outline-windows/src/tests/config_generator.rs`
- Modify: `bins/outline-windows/frontend/src/lib/types.ts`
- Modify: `bins/outline-windows/frontend/src/App.svelte`
- Modify: `bins/outline-windows/frontend/src/components/ServersList.svelte`

- [ ] **Шаг 1: Прогнать `ui-ux-pro-max` (`--stack svelte`) и написать падающие Rust unit-тесты для `outline-windows`**

1. Выполнить:
   ```bash
   python3 -B /Users/mvmalykh/.gemini/config/plugins/ui-ux-pro-max/skills/ui-ux-pro-max/scripts/search.py "list badge status dark mode contrast" --stack svelte -n 4
   ```
2. В `bins/outline-windows/src/tests/profile_store.rs` и `config_generator.rs`:
   - `ServerProfile::from_link` парсит `owf://<secret>@edge.example.com:443/api/v1/sync?sni=edge.example.com&fp=chrome#Tokyo%20OWF` и `outline://owf://...` (plain и base64), выставляя `transport == "owf"`, `name == "Tokyo OWF"` и `server_host() == Some("edge.example.com")`;
   - `server_host()` извлекает хост из `cached_toml`, содержащего `owf_url = "https://owf.example.com:443/api/v1/sync"`;
   - функция нормализации текста подписки конвертирует `.txt` (plain-text и base64 список `owf://`, `vless://`, `ss://` ссылок) в валидный TOML с блоками `[[outline.uplinks]]`, пропускает готовый TOML без искажения и отклоняет HTML-ответы (`<!doctype html>` / `<html>`);
   - `ConfigGenerator::generate` строит конфиг для `transport = "owf"`, а `TcpOnlyConfig::apply` / `enforce_link` переводит `owf_mode = "xhttp_h3"` → `"xhttp_h2"` и дописывает `?alpn=h2` / `&alpn=h2` к `link = "owf://..."` без параметра `alpn=`.

- [ ] **Шаг 2: Реализовать поддержку `OWF` в Rust-бэкенде и Svelte 5 фронтенде `outline-windows`**

1. В `bins/outline-windows/src/profile_store.rs`:
   - поддержать `owf://` в `ServerProfile::from_link` (включая `outline://`-обёртку) и `owf_url =` в `server_host()`;
   - добавить нормализацию тела подписки (`normalize_subscription_payload`: сначала проверка на TOML / plain-text список ссылок, затем base64-декодирование при необходимости, отклонение HTML/пустых ответов и конвертация списка `owf://` / `vless://` / `ss://` ссылок в TOML с `[[outline.uplinks]]`) и вызывать её в `SubscriptionFetcher::fetch_subscription_content`.
2. В `bins/outline-windows/src/config_generator.rs`:
   - в `TcpOnlyConfig`: добавить `"owf_mode ="` / `"owf_mode="` в `is_h3_transport_line`, расширить `is_link_line` на строки с `owf://` даже без `alpn=`, и в `enforce_link` дописывать `?alpn=h2` / `&alpn=h2` перед `#fragment` для `owf://` без `alpn=`.
3. Во фронтенде `bins/outline-windows/frontend/src/`:
   - в `lib/types.ts` расширить `transport` на `'owf'`;
   - в `App.svelte` обновить `activeProfileBadge` и `carrierInfo`: распознавать `owf` по `activeProfile.transport`, `owf://`, `transport = "owf"` и `owf_url`, определять версию `h3`/`h2`/`h1` с дефолтом `'h3'` (или `'h2'` при `isTcpOnly`) и по live-логам, не перезаписывая `subMode` на `'xhttp'`, чтобы рендерилось `OWF/H3` (`OWF/H2`, `OWF/H1`);
   - в `components/ServersList.svelte` добавить бейдж `OWF` (`bg-emerald-500/20 text-emerald-300 border-emerald-500/30`) в `getTransportBadge` и обновить `placeholder` поля ввода на `"owf://, vless://, ss:// или https://"`.

- [ ] **Шаг 3: Собрать фронтенд `outline-windows`, прогнать `cargo test`, `clippy` и `fmt`, подчистить артефакты и закоммитить Задачу 6**

Run:
```bash
(cd bins/outline-windows && pnpm install --frozen-lockfile && pnpm run build)
cargo test -p outline-windows
cargo clippy -p outline-windows --all-targets --no-deps -- -D warnings
cargo fmt --check -p outline-windows
rm -rf target/debug/deps/*outline_windows* target/debug/incremental
```
Expected: PASS (`0 warnings`, все тесты `outline-windows` зелёные).

Commit:
```bash
git status --short
git add bins/outline-windows/
git diff --cached --name-only
git commit -m "feat(windows): support owf:// profiles, txt subscriptions, TCP-only mode, and OWF carrier UI" -- bins/outline-windows/
```

---

### Задача 7 (Фаза 4.7): Сквозной E2E-тест экосистемы (`generate_keys.py` → `owf://` → реальные бинари `outline-server` + `outline-client`)

**Files:**
- Create: `bins/outline-client/tests/e2e_owf_share_link.rs`

- [ ] **Шаг 1: Написать и прогнать E2E-тест `e2e_owf_share_link.rs` на реальных бинарях**

Создать `bins/outline-client/tests/e2e_owf_share_link.rs` (под гейтом `RUN_E2E_FAILOVER=1` и `#![cfg(feature = "test-tls")]`, используя общий harness `outline-client/tests/`):
1. `e2e_access_keys_generated_owf_share_link_carries_tcp_and_udp`:
   - поднимает локальные TCP echo и UDP echo серверы и реальный `outline-server` с TLS + H3 на loopback (`localhost`), секцией `[access_keys]` (`public_host = "localhost:<port>"`, `public_scheme = "wss"`, `write_dir` во временном каталоге), пользователем `alice` с `owf_secret` (и без `password`/`vless_id`) и эндпоинтом `[[endpoint]] path = "/api/v1/sync", kind = "owf", cookie_name = "__Host-sid"`;
   - запускает `python3 -B access-keys/generate_keys.py --config <server_cfg> --node localhost:<port>` и проверяет, что на диске созданы `alice.txt` и `alice.toml` (и **не** создан `alice.json`), а строка из `alice.txt` имеет вид `owf://...@localhost:<port>/api/v1/sync?sni=localhost&fp=chrome&cookie=__Host-sid#localhost:alice-owf`;
   - поднимает реальный `outline-client` с `[[outline.uplinks]] link = "<строка из alice.txt>"` и прокачивает через SOCKS5 полный TCP round-trip и UDP round-trip (`UDP ASSOCIATE`) с побайтовой сверкой полезной нагрузки.
2. `e2e_owf_share_link_alpn_h2_forces_tcp_only_ladder`:
   - проверяет, что та же `owf://` ссылка с добавленным `&alpn=h2` (как её трансформирует `TcpOnlyConfig` во всех трёх клиентах) успешно работает, даже когда UDP-порт H3 на сервере недоступен / заблокирован.

Run:
```bash
RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test e2e_owf_share_link -- --test-threads=1
cargo clippy -p outline-client --tests --features test-tls --no-deps -- -D warnings
cargo fmt --check -p outline-client
rm -rf target/debug/deps/e2e_owf_share_link* target/debug/incremental
```
Expected: PASS (`2 passed; 0 failed`).

Commit:
```bash
git status --short
git add bins/outline-client/tests/e2e_owf_share_link.rs
git diff --cached --name-only
git commit -m "test(e2e): verify end-to-end access-keys owf:// generation and TCP/UDP relay" -- \
  bins/outline-client/tests/e2e_owf_share_link.rs
```

---

### Задача 8 (Фаза 4.8): Двуязычная документация EN/RU, операционный Runbook поузловой раскатки и отката, полный CI-гейт и проверка Linux в Docker

**Files:**
- Create: `docs/OWF-ROLLOUT.md`
- Create: `docs/OWF-ROLLOUT.ru.md`
- Modify: `README.md`
- Modify: `README.ru.md`
- Modify: `AGENTS.md`
- Modify: `access-keys/README.md`
- Modify: `bins/outline-client/README.md`
- Modify: `bins/outline-client/README.ru.md`
- Modify: `bins/outline-client/docs/UPLINK-CONFIGURATIONS.md`
- Modify: `bins/outline-client/docs/UPLINK-CONFIGURATIONS.ru.md`
- Modify: `bins/outline-server/README.md`
- Modify: `bins/outline-server/README.ru.md`
- Modify: `bins/outline-ui/README.md`
- Modify: `bins/outline-ui/README.ru.md`
- Modify: `android/README.md`
- Modify: `android/README.ru.md`
- Modify: `macos/README.md`
- Modify: `macos/README.ru.md`
- Modify: `bins/outline-windows/README.md`
- Modify: `bins/outline-windows/README.ru.md`
- Modify: `windows/README.md`
- Modify: `windows/README.ru.md`

- [ ] **Шаг 1: Создать двуязычный операционный Runbook раскатки и отката `docs/OWF-ROLLOUT.md` и `docs/OWF-ROLLOUT.ru.md`**

По образцу `docs/CLUSTER-DEPLOY.md` и `docs/CLUSTER-DEPLOY.ru.md` (с взаимными ссылками сверху, строго с условными именами `relay-a.fleet.example`, `exit-a.fleet.example`, `__KEYS_PREFIX__`, `<keys-dir>` и с соблюдением русской типографики `ru-text` и терминов «носитель» / «гейт») описать:
1. **Предварительные условия:** единая свежая сборка `outline-server` и `outline-client` (совпадение `OPEN_VERSION` в `mesh_relay`), синхронизация системного времени NTP (допуск `Cookie`-токена `OWF` — `±300 с`; при рассинхроне часов сервер отдаёт `[http_fallback]`, а клиент пишет `WARN` про проверку `owf_secret` и часов без каскадного спуска на `h2`/`h1`), включённый `[session_resumption] enabled = true` с `downlink_buffer_bytes = 65536`.
2. **Этап 1 — Поузловое обновление серверов (`outline-server`, строго по одному узлу за раз):**
   - генерация 32-байтовых `owf_secret` (`openssl rand -base64 32 | tr '+/' '-_' | tr -d '='`) для записей `[[users]]` при полном сохранении действующих `vless_id` и `password` (для кластера — одинаковый `id` пользователя на всех узлах, `owf_secret` может быть единым или своим на узел);
   - добавление `[[endpoint]] path = "/api/v1/sync", kind = "owf"` **рядом** с действующими `ws_vless` / `xhttp_vless` / `ws_ss` / `xhttp_ss` эндпоинтами (без `padded = false`);
   - обновление `/opt/outline/access-keys/` и прогон `generate_keys.py --dry-run`, затем боевая генерация (`<user>.json` остаётся на `VLESS` для `Happ`/`Xray`, `<user>.toml` и `<user>.txt` получают `owf://`);
   - проверка каждого обновлённого сервера перед переходом к следующему: `systemctl is-active outline-server`, проверка маскировки неавторизованным `curl -isk https://<node>/api/v1/sync` (совпадение с `[http_fallback]`, отсутствие `x-padding` и прокси-кодов `409`/`503`/`505`), проверка отсутствия просадок на смежных узлах.
3. **Этап 2 — Поузловое переключение клиентов парка (`outline-client`, строго по одному узлу за раз после готовности всех серверов):**
   - сохранение резервной копии рабочего `config.toml` (`cp -a config.toml config.toml.pre-owf`);
   - перевод аплинков на `link = "owf://<secret>@<node>:443/api/v1/sync?sni=<node>&fp=chrome#<label>"` (на период наблюдения Фазы 4 допускается сохранение `vless://` в `[[outline.uplinks.fallbacks]]`);
   - горячая перезагрузка `POST /control/apply` (или перезапуск сервиса) и чеклист телеметрии: `GET /control/topology` (`transport: "owf"`, `tcp_mode_effective: "xhttp_h3"`), `GET /control/alloc` (отсутствие роста RSS `jemalloc`), логи и Prometheus-метрики (`tcp_carrier_loss_ratio`, `orphan_udp_dropped_total`).
4. **Этап 3 — Обновление `outline-ui` в k3s и клиентских приложений (`Android`, `macOS`, `Windows`):**
   - сборка `outline-ui` фронтенда (`pnpm -C bins/outline-ui/frontend build`), бинаря с `--features embed-assets` и Docker-образа строго с `--provenance=false --sbom=false`;
   - обновление приложений `Android`, `macOS`, `Windows` и обновление подписок `.toml` / `.txt` или импорт `owf://`.
5. **Процедура мгновенного отката на `VLESS` (< 30 секунд):**
   - поскольку серверы на протяжении всей Фазы 4 продолжают обслуживать `VLESS` и `SS` параллельно с `OWF`, откат любого проблемного клиентского узла не требует касаться серверов: восстановление `cp -a config.toml.pre-owf config.toml` и `POST /control/apply` (или `systemctl restart outline-client`); в мобильных/десктопных клиентах — переключение профиля обратно на `vless://` ссылку.
6. **Гейт перехода к Фазе 5:** работа **всех** серверов и клиентов парка на `OWF` не менее **2–4 недель** без регрессий по потерям, переключениям, CPU и RSS.

- [ ] **Шаг 2: Синхронно обновить все двуязычные пары пользовательской и архитектурной документации**

Обновить обе языковые версии (`*.md` и `*.ru.md`) во всех затронутых документах:
- `README.md` / `README.ru.md` и `AGENTS.md` — формат `owf://`, поддержка в `access-keys`, `outline-ui` и клиентах `Android` / `macOS` / `Windows`, ссылка на `docs/OWF-ROLLOUT*.md`;
- `bins/outline-client/README*.md` и `bins/outline-client/docs/UPLINK-CONFIGURATIONS*.md` — раздел `Share-link URI (owf://)` (таблица маппинга элементов URI во внутренние поля `owf_url` / `owf_mode` / `owf_secret` / `owf_cookie_name`, параметр `?fp=`, режим `[[outline.uplinks.fallbacks]] link = "owf://..."`, примеры);
- `bins/outline-server/README*.md` и `access-keys/README.md` — генерация `owf://` в `<user>.txt` и `<user>.toml`, правило сосуществования встроенного паддинга `OWF` с `[padding] enabled`, сохранение `<user>.json` для `Happ` / `Xray`;
- `bins/outline-ui/README*.md` — управление `owf_secret`, эндпоинтами `kind = "owf"` (`cookie_name`), `owf://` аплинками и визуализация `owf/h3` в `WireChain`;
- `android/README*.md`, `macos/README*.md`, `bins/outline-windows/README*.md`, `windows/README*.md` — импорт `owf://` ссылок, `.toml` и `.txt` подписок и работа режима `TCP only` (`Только TCP`) с `OWF`.

- [ ] **Шаг 3: Прогнать полный финальный CI-гейт монорепо, все платформенные проверки и Linux-тест в Docker**

Выполнить строго по порядку:

```bash
# 1. Форматирование и clippy основного workspace + detached android/rust
cargo fmt --check \
  -p outline-server -p outline-client -p outline-ui -p outline-windows \
  -p outline-metrics -p outline-net -p outline-routing \
  -p outline-transport -p outline-tun \
  -p outline-uplink -p outline-wire -p shadowsocks-crypto -p socks5-proto
cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings
(cd android/rust && cargo fmt --check && cargo clippy --no-deps -- -D warnings)

# 2. Матрица фич и все скриптовые инварианты монорепо
cargo check --workspace --exclude sockudo-ws --exclude outline-windows
cargo check -p outline-server --no-default-features
cargo check -p outline-server --features test-hooks
cargo check -p outline-client --no-default-features
! cargo tree -i 'rustls@0.23' -e features 2>/dev/null | grep -q 'rustls feature "ring"'
test -z "$(cargo tree --workspace --exclude sockudo-ws --exclude outline-windows -i ring 2>/dev/null)"
.github/scripts/check-install-scripts.sh
.github/scripts/check-served-key-path.sh

# 3. Unit/integration тесты Rust workspace + Python access-keys (строго с -B!)
cargo test --workspace --exclude sockudo-ws --exclude outline-windows
python3 -B -m unittest discover -s access-keys -p "test_*.py"

# 4. Полный набор E2E на реальных бинарях
RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test 'e2e_*' -- --test-threads=1

# 5. Фронтенд outline-ui + сборка с embed-assets
(cd bins/outline-ui/frontend && pnpm check && pnpm exec vitest run && pnpm build && pnpm test:e2e)
cargo build -p outline-ui --features embed-assets

# 6. Клиентские приложения: Android, macOS, Windows
(cd android && JAVA_HOME=/Users/mvmalykh/Library/Java/JavaVirtualMachines/liberica-17.0.20.1 \
  ./gradlew :app:testDebugUnitTest :app:lintDebug :app:compileDebugKotlin --console=plain)
(cd macos && swift build)
swift macos/scripts/verify-audit-fixes.swift
(cd bins/outline-windows && pnpm run build)
cargo test -p outline-windows
cargo clippy -p outline-windows --all-targets --no-deps -- -D warnings

# 7. Linux cross-build и проверка запуска Linux-бинарей в Docker (jemalloc 4 KiB pages + --help/--version)
AR="zig ar" RANLIB="zig ranlib" cargo zigbuild --target aarch64-unknown-linux-musl -p outline-server -p outline-client -p outline-ui
docker run --rm --platform linux/arm64 \
  -v "$PWD/target/aarch64-unknown-linux-musl/debug:/bins:ro" \
  alpine:3.20 sh -ceu '/bins/outline-server --version && /bins/outline-client --version && /bins/outline-ui --version'
```
Expected: все команды завершаются с кодом `0` и `0 warnings`.

- [ ] **Шаг 4: Закоммитить документацию и выполнить полную очистку промежуточных артефактов компиляции**

```bash
git status --short
git add docs/OWF-ROLLOUT.md docs/OWF-ROLLOUT.ru.md \
  README.md README.ru.md AGENTS.md access-keys/README.md \
  bins/outline-client/README.md bins/outline-client/README.ru.md \
  bins/outline-client/docs/UPLINK-CONFIGURATIONS.md bins/outline-client/docs/UPLINK-CONFIGURATIONS.ru.md \
  bins/outline-server/README.md bins/outline-server/README.ru.md \
  bins/outline-ui/README.md bins/outline-ui/README.ru.md \
  android/README.md android/README.ru.md \
  macos/README.md macos/README.ru.md \
  bins/outline-windows/README.md bins/outline-windows/README.ru.md \
  windows/README.md windows/README.ru.md
git diff --cached --name-only
git commit -m "docs: document owf:// ecosystem, clients, UI, and rollout/rollback runbook" -- \
  docs/OWF-ROLLOUT.md docs/OWF-ROLLOUT.ru.md \
  README.md README.ru.md AGENTS.md access-keys/README.md \
  bins/outline-client/README.md bins/outline-client/README.ru.md \
  bins/outline-client/docs/UPLINK-CONFIGURATIONS.md bins/outline-client/docs/UPLINK-CONFIGURATIONS.ru.md \
  bins/outline-server/README.md bins/outline-server/README.ru.md \
  bins/outline-ui/README.md bins/outline-ui/README.ru.md \
  android/README.md android/README.ru.md \
  macos/README.md macos/README.ru.md \
  bins/outline-windows/README.md bins/outline-windows/README.ru.md \
  windows/README.md windows/README.ru.md

# Очистка промежуточных артефактов компиляции по правилам монорепо
cargo clean
(cd android/rust && cargo clean)
rm -rf macos/.build
git status --short
```
Expected: `git status --short` полностью пустой, `target/` и `android/rust/target/` очищены, `git push` и деплой не выполнялись (ожидают приёмки и явной команды владельца).
