# Outline Proxy — клиент для Windows

English version: [README.md](README.md).

Нативный клиент для Windows 10/11 (x86_64), работающий в области уведомлений
(System Tray). Построен на базе Tauri v2, Svelte 5, Tailwind CSS и сетевого
ядра `outline-client` (OWF, VLESS, Shadowsocks AEAD, XHTTP, HTTP/3,
padding, failover).

- **GUI-оболочка (Frontend & IPC)**: Tauri v2 + Svelte 5 + Tailwind CSS
  (WebView2, компактное окно со светлой и тёмной темами).
- **Сетевое ядро (Data Plane)**: `outline-client.exe` — единый клиентский
  бинарь монорепо `outline-proxy`.
- **L3 VPN-адаптер**: драйвер Wintun `0.14.1` (`wintun.dll`).
- **Привилегированная служба Windows**: `outline-proxy-service.exe`
  (служба `OutlineProxyTun`) запускает ядро в TUN-режиме от имени системы без
  UAC на каждое подключение и передаёт логи ядра в GUI.

Интерфейс приложения на русском языке; все надписи и диалоги оптимизированы
для нативного взаимодействия в окружении Windows.

## Архитектура

Приложение спроектировано в виде модульной системы:

- **GUI-оболочка (Frontend)**: Svelte 5 (Runes), TypeScript, Tailwind CSS, Vite.
  Компактное окно с адаптивной светлой и тёмной темами, карточками управления
  туннелем, списком профилей серверов, журналом событий и модальными диалогами
  настроек.
- **Бэкенд приложения (Tauri v2 + Rust Edition 2024)**:
  - `commands.rs` — Tauri-команды: подключение/отключение, профили, подписки,
    настройки, журнал, обновления. Перед TUN-подключением проверяет и при
    необходимости устанавливает/синхронизирует службу.
  - `process_controller.rs` — управление жизненным циклом сетевого ядра: в
    SOCKS5-режиме запускает дочерний `outline-client.exe` от обычного
    пользователя, в TUN-режиме на Windows управляет службой `OutlineProxyTun` и
    её фоновым монитором логов/состояния.
  - `tun_service/` — протокол IPC службы, Windows-клиент именованного канала,
    движок службы (единый дочерний процесс, кольцевой буфер логов, ACL на
    конфиг, Job Object) и установщик/синхронизатор `%ProgramFiles%\OutlineProxy`.
  - `profile_store.rs` — безопасное хранение профилей серверов, настроек и
    подписок в локальном каталоге `%APPDATA%\OutlineProxy` (`profiles.json` и
    `device_id`). Поддерживает импорт share-ссылок `owf://`, `vless://` и
    `ss://` (в том числе обёрнутых в `outline://`), а также подписок `https://`
    в форматах `.toml` и `.txt`. Для ссылок VLESS и SS обязательно указывать
    `type=xhttp`; для профилей `owf://` автоматически
    сохраняется `[padding] enabled = true`. Пустой кэш подписки обновляется при
    подключении до генерации конфига.
  - `device_id.rs` — детерминированное непереносимое вычисление 16-hex OWF
    `device_id` (`SHA-256("outline-owf-device-id-v1:" || MachineGuid)[0..8]`,
    с fallback-файлом `%APPDATA%\OutlineProxy\device_id`) и инъекция в TOML.
  - `config_generator.rs` — формирует конфигурацию для ядра и применяет режим
     **Только TCP** (глобально или на профиль): переписывает `xhttp_h3` на
     `xhttp_h2` в `owf_mode`, `vless_mode`, `ss_mode`, `tcp_mode`, `udp_mode` и
     выставляет `alpn=h2` в ссылках `owf://`.
  - `traffic_monitor.rs` — счётчики трафика через `GetIfTable2`: в TUN-режиме
    суммирует только адаптер Outline/Wintun, в SOCKS5 — все активные
    не-loopback интерфейсы.
  - `tray.rs` — системный трей Windows (значок в панели задач, всплывающее меню
    быстрого подключения, переключения профилей, режимов и выхода).
  - `updater.rs` / `version.rs` — подсистема проверки и безопасной установки
    обновлений с верификацией контрольных сумм и автореконнектом.
- **Специальный бинарь `outline-proxy-service.exe`**: служба Windows и её
  установщик (см. раздел ниже).

## Требования к системе

- **Операционная система**: Windows 10 (версия 1809+, билд 17763 или новее) или
  Windows 11 (64-битные редакции x86_64).
- **Компонент WebView2**: предустановлен в Windows 11 и современных версиях
  Windows 10. Если WebView2 отсутствует, приложение предложит загрузить
  Evergreen Bootstrapper от Microsoft.
- **Права доступа**:
  - **SOCKS5-режим**: права администратора **не требуются**. Системный прокси
    настраивается через WinINet API для текущего пользователя.
  - **TUN-режим**: при первом включении нужен **один UAC** для установки
    службы `OutlineProxyTun` и копирования её файлов в
    `%ProgramFiles%\OutlineProxy\`. Дальнейшие подключения идут без UAC.
    После обновления приложения на новую версию может потребоваться один
    дополнительный UAC для синхронизации TUN-компонента.

## Режимы работы

### 1. SOCKS5 (системный прокси)

- GUI запускает `outline-client.exe` в контексте обычного пользователя с
  локальным слушателем `127.0.0.1:1080`.
- Приложение вызывает WinINet API (`InternetSetOptionW` с
  `INTERNET_OPTION_SETTINGS_CHANGED` / `INTERNET_OPTION_REFRESH`) и записывает
  `ProxyEnable = 1`, `ProxyServer = 127.0.0.1:1080` в
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`.
- Не затрагивает сетевые интерфейсы и драйверы; при отключении системный прокси
  сбрасывается.

### 2. TUN (полноценный L3 VPN-адаптер)

- В Windows GUI не запускает ядро через UAC напрямую, а отправляет TOML в
  службу `OutlineProxyTun` по именованному каналу. Служба запускает
  фиксированный `%ProgramFiles%\OutlineProxy\outline-client.exe` от LocalSystem.
- Ядро создаёт Wintun-адаптер `OutlineProxy` (статический IPv4 `10.0.85.2/24`),
  настраивает DNS `1.1.1.1`/`8.8.8.8` и маршруты:
  - точечные host-маршруты до серверов аплинков через физический шлюз;
  - пару маршрутов `0.0.0.0/1` и `128.0.0.0/1` через интерфейс Wintun.
- Перехватывает весь IPv4-трафик системы (TCP, UDP, DNS, консольные утилиты,
  игры, фоновые службы).
- При отключении/остановке службы адаптер и маршруты удаляются, временный
  конфиг удаляется.

## Привилегированная служба TUN (`OutlineProxyTun`)

Подробное описание службы, протокола IPC и диагностики —
[`docs/TUN-SERVICE.ru.md`](docs/TUN-SERVICE.ru.md).

### Состав и расположение

Служба не требует отдельного инсталлятора: все файлы лежат в портативном zip и
копируются в защищённый каталог при первом TUN-подключении:

- `%ProgramFiles%\OutlineProxy\outline-proxy-service.exe` — сама служба и
  CLI установщик;
- `%ProgramFiles%\OutlineProxy\outline-client.exe` — сетевое ядро (та же
  версия, что и GUI);
- `%ProgramFiles%\OutlineProxy\wintun.dll` — драйвер Wintun.

Служба зарегистрирована как `OutlineProxyTun` (тип `SERVICE_WIN32_OWN_PROCESS`,
автозапуск, учётная запись LocalSystem). Именованный канал:
`\\.\pipe\OutlineProxyTun-v1` с SDDL
`D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;<user-sid>)` — доступ только SYSTEM,
Administrators и SID установившего пользователя из
`%ProgramData%\OutlineProxy\run\pipe_user.sid` (файл защищён ACL только для
Administrators/SYSTEM).

### Установка, обновление и удаление

1. GUI перед TUN-подключением шлёт `Ping` в службу. Если служба не отвечает или
   её версия/коммит отличаются от текущего GUI, GUI запускает
   `outline-proxy-service.exe --install-service` через UAC (один диалог).
2. Установщик под правами администратора останавливает старую службу, копирует
   `outline-proxy-service.exe`, `outline-client.exe`, `wintun.dll` в
   `%ProgramFiles%\OutlineProxy\`, создаёт/обновляет службу и запускает её.
3. Ин-апп апдейтер обновляет файлы в папке приложения как раньше; при первом
   TUN-коннекте после обновления GUI видит расхождение версии и синхронизирует
   Program Files тем же `--install-service` (один UAC на обновление, не на
   каждое подключение).
4. Удаление: запустите `uninstall-tun-service.cmd` (или
   `uninstall-tun-service.ps1`) из папки приложения — скрипт сам запросит UAC,
   остановит и удалит службу `OutlineProxyTun` и каталог
   `%ProgramFiles%\OutlineProxy\`. Вручную из командной строки администратора:
   `"%ProgramFiles%\OutlineProxy\outline-proxy-service.exe" --uninstall-service`.

### Протокол IPC

Одна строка JSON на запрос, одна строка JSON на ответ; лимит строки 2 MiB,
TOML-конфига — 512 KiB, все запросы содержат `protocol: 1`.

- `Ping { protocol }` → версия и коммит службы.
- `Connect { protocol, config_toml }` → валидация конфига, запись в
  `%ProgramData%\OutlineProxy\run\config-{stamp}-{pid}-{nonce}.toml` с ACL только
  SYSTEM/Administrators, запуск ядра с `--config <path>` и
  `CREATE_NO_WINDOW`, перенаправленные stdout/stderr. Один активный туннель;
  повторный `Connect` отклоняется.
- `Stop { protocol }` → завершение дочернего процесса и удаление конфига.
- `Status { protocol, after_log_seq }` → состояние (`Stopped`/`Starting`/
  `Running`/`Stopping`/`Error`), `pid`, `uptime_secs`, `exit_code`, новые строки
  лога с монотонной нумерацией (кольцевой буфер 1000 строк, до 200 строк за
  ответ), `next_log_seq`.

GUI опрашивает `Status` раз в секунду, пока туннель активен, и пересылает логи
в «Журнал (логи)» (stdout/stderr ядра теперь видны и в TUN-режиме). Если GUI не
опрашивает службу дольше 5 секунд (закрыт или упал), служба сама останавливает
туннель. Дочерний процесс привязан к Job Object с
`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, поэтому не переживает остановку/падение
службы.

### Безопасность

- Служба запускает только фиксированный путь в `%ProgramFiles%\OutlineProxy\`;
  аргументы и исполняемый файл от клиента не принимаются (только TOML-данные).
- Конфиг содержит секреты (ключи/пароли), поэтому каталог `run` и файл конфига
  создаются с урезанным ACL (`icacls`, только SYSTEM и Administrators).
- Привилегированные бинарники лежат в Program Files (запись только у
  администраторов), а не в пользовательской папке распаковки zip.
- Код пока не подписан Authenticode: UAC показывает «Неизвестный издатель».

## Проверка обновлений и автообновление

Клиент оснащён встроенным механизмом проверки и установки обновлений без
внешних инсталляторов. Канал сборки фиксируется при компиляции переменной
окружения `OUTLINE_BUILD_CHANNEL`:

- **`nightly`** (по умолчанию): проверяет релиз по тегу `windows-nightly` в
  GitHub API (`https://api.github.com/repos/balookrd/outline-proxy/releases/tags/windows-nightly`),
  сверяя хэш коммита артефакта с хэшем запущенного бинарника (поддерживается
  префиксное сопоставление и отсечение суффикса `-dirty`).
- **`release`**: запрашивает `/releases/latest`, проверяет CalVer-тег `v*` и
  скачивает архив `OutlineProxy-v<ver>-Windows-x86_64.zip`.

### Интерактивный футер и фоновая проверка

- В футере показывается версия: `nightly · v26.12.1 (90cdc3b2)` или
  `v26.12.1`. Клик запускает ручную проверку (`проверка обновлений…` →
  `актуальная версия` на 4 секунды или `доступно <label>` с окном `UpdateModal`).
- Тихая фоновая проверка идёт через 5 секунд после старта и далее раз в неделю
  по метке `lastUpdateCheck` в `profiles.json`. При наличии обновления футер
  показывает `доступно <label> — нажмите`.
- Нажатие на версию в футере или пункты меню трея **Check for Updates...** /
  **Install Update...** запускают ручную проверку/установку.

### Сверка контрольной суммы и распаковка

1. Приложение загружает `SHA256SUMS.txt` из ассетов релиза.
2. Zip скачивается потоково (`reqwest`), SHA-256 считается на лету через `sha2`,
   прогресс отображается в `UpdateModal`.
3. При несовпадении дайджеста временный архив удаляется, установка
   прерывается.
4. Распаковка во временный staging-каталог `%TEMP%` проверяет каждый путь через
   `zip_file.enclosed_name()` (защита от Zip-Slip).

### Замена файлов (`apply_update.cmd`) и автореконнект

1. Если туннель активен, выставляется `settings.reconnect_after_update = true`,
   служба/ядро останавливаются (`Stop`).
2. Запускается отсоединённый `outline_update_<pid>.cmd`
   (`CREATE_NO_WINDOW | DETACHED_PROCESS`): ждёт завершения PID приложения,
   копирует файлы из staging в папку приложения (`xcopy /Y /Q /E`, включая
   новый `outline-proxy-service.exe`), запускает новый `OutlineProxy.exe` и
   самоудаляется.
3. Новый экземпляр при старте сбрасывает флаг reconnect, обновляет подписку при
   необходимости и через 1 секунду поднимает туннель. В TUN-режиме при
   расхождении версии службы будет запрошен один UAC синхронизации
   `%ProgramFiles%\OutlineProxy\`.

## Сборка и упаковка

Сборка Windows-клиента автоматизирована скриптом `scripts/package-windows.sh`.

Чтобы вернуть обычное оформление после праздников, уберите `new-year/` из
путей `bundle.icon` в [`tauri.conf.json`](tauri.conf.json). В
[`Header.svelte`](frontend/src/components/Header.svelte) верните
`brand_logo_dark.png` и `brand_logo_light.png`, затем пересоберите пакет.

### Требования к окружению

- **Rust**: тулчейн `nightly` или `stable` с поддержкой таргета
  `x86_64-pc-windows-msvc` (`rustup target add x86_64-pc-windows-msvc`).
- **Node.js**: Node 20+, пакетный менеджер `pnpm`.
- **Инструменты кросс-компиляции** (при сборке на macOS/Linux):
  `cargo-xwin` (`cargo install cargo-xwin`), LLVM и LLD
  (`brew install llvm lld` на macOS). На Windows — Visual Studio 2022
  Build Tools («Разработка классических приложений на C++», Windows SDK,
  MSVC v143) и Rust с дефолтным таргетом MSVC.

### Команды сборки

Проверка окружения без запуска компиляции:

```bash
./scripts/package-windows.sh --check-only
```

Полная сборка релизного пакета:

```bash
./scripts/package-windows.sh
```

Сборка только сетевого ядра (`outline-client.exe`) и драйвера Wintun без GUI:

```bash
./scripts/package-windows.sh --skip-ui
```

Скрипт выполняет:

1. Загрузку и SHA-256-проверку официального `wintun-0.14.1.zip` и извлечение
   `wintun.dll`.
2. Сборку `outline-client.exe` под `x86_64-pc-windows-msvc` (release).
3. Сборку frontend-ассетов через `pnpm build` (`windows/dist`).
4. Сборку `OutlineProxy.exe` и `outline-proxy-service.exe`.
5. Упаковку `OutlineProxy.exe`, `outline-proxy-service.exe`, `outline-client.exe`,
   `wintun.dll`, `uninstall-tun-service.cmd`, `uninstall-tun-service.ps1` в
   `dist/windows/OutlineProxy-x86_64.zip` и `SHA256SUMS.txt`.

Нативная сборка вручную в Windows PowerShell:

```powershell
cd windows
pnpm install --frozen-lockfile
pnpm build
cd ..
cargo build -p outline-client --release --target x86_64-pc-windows-msvc
cargo build -p outline-windows --release --target x86_64-pc-windows-msvc
```

В `target\x86_64-pc-windows-msvc\release\` появятся `outline-client.exe`,
`outline-proxy-service.exe` и `OutlineProxy.exe` (имя GUI-бинаря может быть
`outline-windows.exe` — скрипт упаковки находит оба варианта).

## Тестирование и отладка

### Размещение файлов данных

- `%APPDATA%\OutlineProxy\profiles.json` — профили, подписки, настройки.
- `%APPDATA%\OutlineProxy\device_id` — fallback-файл `device_id`.
- `%TEMP%\outline_client_<hex>.toml` — временный конфиг SOCKS5/локального
  запуска; удаляется при штатной остановке.
- `%ProgramFiles%\OutlineProxy\` — привилегированные копии службы, ядра и Wintun.
- `%ProgramData%\OutlineProxy\run\config-{stamp}-{pid}-{nonce}.toml` — временный конфиг TUN-сессии
  службы (ACL только SYSTEM/Administrators); удаляется после остановки/выхода
  ядра.

### Проверка SOCKS5

1. Запустите `OutlineProxy.exe` обычным двойным кликом.
2. Импортируйте сервер или URL подписки, выберите режим **SOCKS5**.
3. Нажмите **«Подключить»** — статус «Подключено», в
   *Параметры → Сеть и Интернет → Прокси-сервер* должен быть включён прокси
   `127.0.0.1:1080`. Проверьте `https://ipinfo.io` в браузере.
4. **«Отключить»** — системный прокси сбрасывается.

### Проверка TUN

1. Переключите режим на **TUN (VPN)** и нажмите **«Подключить»**.
2. При первой установке появится один UAC для `outline-proxy-service.exe`
   («Разрешить этому приложению вносить изменения...»). Нажмите **Да**.
   Проверьте службу:
   ```powershell
   Get-Service OutlineProxyTun
   ```
   Состояние `Running`, тип запуска `Automatic`.
3. Убедитесь, что адаптер и маршруты активны:
   ```powershell
   Get-NetAdapter | Where-Object { $_.InterfaceDescription -like "*Wintun*" }
   Get-NetRoute -DestinationPrefix "0.0.0.0/1"
   ```
   Адаптер `OutlineProxy` должен быть `Up`, маршруты — указывать на него.
4. Проверьте трафик из консоли и DNS:
   ```powershell
   curl.exe -i https://ipinfo.io
   Resolve-DnsName google.com
   ```
5. Откройте **«Журнал (логи)»** — должны быть видны строки stdout/stderr
   `outline-client` из службы (включая ошибки запуска/остановки).
6. Нажмите **«Отключить»** — адаптер и маршруты удаляются, служба
   останавливает дочерний процесс, временный конфиг удаляется. Повторное
   подключение не должно запрашивать UAC.

### Ручная диагностика

Запуск ядра вручную с максимальным уровнем логов (из папки с бинарём,
SOCKS5-режим — от обычного пользователя, TUN — от администратора). Укажите
путь к сгенерированному TOML: временный файл SOCKS5-запуска лежит в
`%TEMP%\outline_client_*.toml`, TUN-сессии — в `%ProgramData%\OutlineProxy\run\`
пока процесс службы жив:

```powershell
$env:RUST_LOG="trace"
.\outline-client.exe --config "<путь к config.toml>"
```

Для TUN-службы можно проверить протокол канала вручную (PowerShell, от имени
обычного пользователя):

```powershell
Get-Service OutlineProxyTun
& "$env:ProgramFiles\OutlineProxy\outline-proxy-service.exe" --install-service   # только если нужно переустановить, запускать от администратора
```

Журнал событий службы при необходимости смотрите в Event Viewer →
*Журналы Windows → Система* (источник `Service Control Manager`). Логи самого
`outline-client` в TUN-режиме приходят в GUI по именованному каналу.
