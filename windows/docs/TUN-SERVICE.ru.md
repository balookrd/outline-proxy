# Привилегированная служба TUN (`OutlineProxyTun`)

English version: [TUN-SERVICE.md](TUN-SERVICE.md).

Документ описывает привилегированный компонент Windows-клиента, который
заменяет запуск `outline-client.exe` через UAC на каждое TUN-подключение.

## Назначение

До появления службы GUI в TUN-режиме запускал `outline-client.exe` через
`ShellExecuteExW` с глаголом `runas`:

- UAC-диалог появлялся на каждое подключение;
- дочерний процесс был elevated и не отдавал stdout/stderr в GUI, поэтому
  ошибки запуска были видны только как «Отключено» и код выхода;
- исполняемый файл запускался из пользовательской папки распаковки zip.

Служба `OutlineProxyTun` решает все три проблемы: один UAC на установку, один
редкий UAC на обновление привилегированных файлов, логи ядра в GUI и запуск
только из защищённого каталога `%ProgramFiles%\OutlineProxy\`.

## Компоненты

| Компонент | Расположение | Назначение |
|---|---|---|
| GUI `OutlineProxy.exe` | папка приложения (zip) | UI, профили, подписки, SOCKS5, управление службой |
| `outline-proxy-service.exe` | рядом с GUI и копия в `%ProgramFiles%\OutlineProxy\` | служба Windows + CLI-установщик (`--install-service`, `--uninstall-service`) |
| `outline-client.exe` | рядом с GUI и копия в Program Files | сетевое ядро |
| `wintun.dll` | рядом с GUI и копия в Program Files | драйвер Wintun 0.14.1 |
| Служба `OutlineProxyTun` | SCM Windows | LocalSystem, `SERVICE_AUTO_START`, `SERVICE_WIN32_OWN_PROCESS` |
| Именованный канал | `\\.\pipe\OutlineProxyTun-v1` | IPC GUI ↔ служба |

Схема:

```
GUI (обычный пользователь)
  │  Ping / Connect(config_toml) / Status / Stop
  ▼  \\.\pipe\OutlineProxyTun-v1 (JSON lines, ACL: SY, BA, SID установщика)
outline-proxy-service.exe (LocalSystem)
  │  fixed path, --config %ProgramData%\OutlineProxy\run\config-{stamp}-{pid}-{nonce}.toml
  ▼
%ProgramFiles%\OutlineProxy\outline-client.exe
  ├─ Wintun adapter OutlineProxy
  ├─ routes 0.0.0.0/1, 128.0.0.0/1 + host routes to servers
  └─ stdout/stderr → service log ring → GUI «Журнал (логи)»
```

## Установка и синхронизация

1. Перед TUN-подключением `commands::connect` (а также трей и авто-реконнект
   после обновления) вызывает проверку службы: `Ping` по каналу.
2. Если служба не отвечает или `service_version`/`service_commit` не совпадают с
   текущим GUI (`service_needs_sync`), GUI запускает
   `outline-proxy-service.exe --install-service` через UAC и ждёт завершения
   elevated-процесса и его код выхода.
3. `--install-service` (требует прав администратора):
   - останавливает уже запущенную службу `OutlineProxyTun`, если она есть;
   - создаёт `%ProgramFiles%\OutlineProxy\`;
   - копирует из своей папки `outline-proxy-service.exe`, `outline-client.exe`,
     `wintun.dll` с заменой;
   - создаёт службу `OutlineProxyTun` или обновляет её `binPath` через
     `ChangeServiceConfigW` (LocalSystem, автостарт);
   - запускает службу (`StartServiceW`) и ждёт состояние `Running`.
4. Если UAC отменён, подключение завершается ошибкой с понятным сообщением,
   `outline-client` не запускается.
5. Для полного удаления запустите `uninstall-tun-service.cmd` (или
   `uninstall-tun-service.ps1`) из папки приложения: скрипт запросит UAC,
   вызовет `--uninstall-service` (остановка и удаление службы) и удалит каталог
   `%ProgramFiles%\OutlineProxy\`. Вручную: elevated-команда
   `outline-proxy-service.exe --uninstall-service`.

Обновление приложения: ин-апп апдейтер меняет файлы в папке приложения (включая
новый `outline-proxy-service.exe`). При первом TUN-коннекте после обновления
`Ping` возвращает старую версию службы → GUI предлагает один UAC и повторяет
`--install-service`, синхронизируя Program Files.

## Протокол именованного канала

Транспорт: одна строка JSON на запрос и одна строка JSON на ответ, UTF-8,
разделитель `\n`. Лимит сообщения 2 MiB, лимит `config_toml` 512 KiB.
Каждый запрос содержит `protocol`; текущая версия — `1`.

### Запросы

```json
{"op":"ping","protocol":1}
{"op":"connect","protocol":1,"config_toml":"device_id = \"...\"\n[socks5]\n..."}
{"op":"status","protocol":1,"after_log_seq":42}
{"op":"stop","protocol":1}
```

### Ответ

Поля `error`, `state`, `pid`, `uptime_secs`, `exit_code`, `logs`,
`next_log_seq`, `service_version`, `service_commit` опциональны и опускаются,
если пусты. Пример `status`:

```json
{
  "ok": true,
  "state": {"status":"running","data":{"pid":1234}},
  "pid": 1234,
  "uptime_secs": 12,
  "logs": [{"seq":43,"line":"INFO outline_client: proxy started"}],
  "next_log_seq": 44
}
```

Ошибка запроса:

```json
{"ok":false,"error":"TUN tunnel is already running"}
```

### Поведение

- `ping` возвращает версию и коммит службы (`AppVersion::current()`).
- `connect` проверяет `protocol`, непустой TOML и лимит размера, отклоняет
  повторный `connect` при `Running`/`Starting`/`Stopping`. Конфиг пишется в
  `%ProgramData%\OutlineProxy\run\config-{stamp}-{pid}-{nonce}.toml`; каталог и файл получают
  ACL только SYSTEM и Administrators через `icacls`. Ядро запускается с
  `CREATE_NO_WINDOW`, stdout/stderr перенаправляются в кольцевой буфер логов
  (1000 строк).
- `status` возвращает состояние (`stopped`, `starting`, `running`, `stopping`,
  `error`), `pid`, `uptime_secs`, `exit_code`, новые строки лога с
  `seq > after_log_seq` (не более 200 за ответ) и `next_log_seq`. Если в
  состоянии `error`, текст ошибки также дублируется в `error`.
- `stop` завершает дочерний процесс (`TerminateProcess` + ожидание до 3 с),
  удаляет конфиг и возвращает состояние `stopped`.
- Если остановка из GUI отменяет запуск после отправки `connect`, контроллер
  отправляет службе `stop`. Если служба отклоняет запрос или ответ недоступен,
  контроллер показывает `error` и направляет последующие запросы `stop` в
  службу до подтверждения остановки. Новое подключение также повторяет `stop`
  перед запуском туннеля или SOCKS5-клиента.

### Живучесть

- GUI запускает фоновый монитор, который раз в секунду шлёт `status`, пока
  процесс `Running`, обновляет `ProcessState`, `uptime` и пересылает новые
  строки лога в GUI (`log-message`).
- Служба запоминает время последнего запроса. Если GUI не обращался дольше 5
  секунд, а туннель активен, служба сама останавливает дочерний процесс.
- Дочерний процесс помещается в Job Object с
  `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`: при завершении/падении службы Windows
  убивает ядро, не оставляя висящий TUN.
- При получении `SERVICE_CONTROL_STOP` или `SERVICE_CONTROL_SHUTDOWN` служба
  останавливает дочерний процесс и завершается.

## Безопасность

- Служба запускает только `%ProgramFiles%\OutlineProxy\outline-client.exe`;
  путь и аргументы от GUI не принимаются. TOML передаётся как данные и
  записывается самой службой.
- `%ProgramFiles%\OutlineProxy\` защищён стандартным ACL Program Files: обычный
  пользователь не может подменить бинарники, которые запускает LocalSystem.
- Каталог `%ProgramData%\OutlineProxy\run\` и файл конфига создаются с
  `icacls /inheritance:r` и правами только `S-1-5-18` (SYSTEM) и
  `S-1-5-32-544` (Administrators): секреты из TOML недоступны обычному
  пользователю.
- Именованный канал создаётся с SDDL
  `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;<user-sid>)` (без широкого `IU`):
  полный доступ имеют SYSTEM и Administrators, а чтение/запись — только SID
  пользователя, сохранённый в `%ProgramData%\OutlineProxy\run\pipe_user.sid`
  при `--install-service` (при отсутствии файла — только `SY`/`BA`). Служба
  дополнительно проверяет SID токена подключённого клиента через
  `GetNamedPipeClientProcessId` и `OpenProcessToken`.
- Перед отправкой `config_toml` GUI проверяет сервер канала через
  `GetNamedPipeServerProcessId`: требуется SID токена `S-1-5-18` (LocalSystem)
  и путь образа `%ProgramFiles%\OutlineProxy\outline-proxy-service.exe`.
- При `--install-service` payload-файлы копируются во временные соседние файлы,
  синхронизируются (`sync_all`) и атомарно заменяются через `MoveFileExW`
  (`MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`). Сборка не подписана
  Authenticode: доверие при повышенной установке обеспечивается только
  UAC-диалогом (издатель отображается как «Неизвестный»). Добавление подписи
  кода в CI закроет оставшийся риск подмены источника.

## Диагностика

- Статус службы:
  ```powershell
  Get-Service OutlineProxyTun
  sc.exe qc OutlineProxyTun
  ```
- Файлы привилегированной копии:
  ```powershell
  Get-ChildItem "$env:ProgramFiles\OutlineProxy"
  ```
- Служебные события SCM: Event Viewer → *Журналы Windows → Система*,
  источник `Service Control Manager`.
- Логи `outline-client` в TUN-режиме: окно **«Журнал (логи)»** в GUI (они
  приходят по каналу из службы; при отказе службы текст ошибки показывается в
  `alert` при подключении и в логе GUI).
- Ручной запуск ядра для отладки: запустите
  `outline-client.exe --config <путь к TOML>` в консоли от администратора с
  `$env:RUST_LOG="trace"`. Для TUN-сессий конфиг лежит в
  `%ProgramData%\OutlineProxy\run\` только пока процесс жив.
- Переустановка службы: из PowerShell администратора
  ```powershell
  & "$env:ProgramFiles\OutlineProxy\outline-proxy-service.exe" --install-service
  ```
- Удаление службы:
  ```powershell
  & "$env:ProgramFiles\OutlineProxy\outline-proxy-service.exe" --uninstall-service
  ```

## Сборка

`outline-proxy-service.exe` собирается как второй бинарь пакета
`outline-windows`:

```bash
cargo build -p outline-windows --release --target x86_64-pc-windows-msvc
```

`scripts/package-windows.sh` кладёт его в zip вместе с `OutlineProxy.exe`,
`outline-client.exe` и `wintun.dll`. Проверка Windows-компиляции на macOS:

```bash
PATH="/opt/homebrew/opt/llvm/bin:$PATH" \
AR_x86_64_pc_windows_msvc=llvm-lib \
CC_x86_64_pc_windows_msvc=clang-cl \
CXX_x86_64_pc_windows_msvc=clang-cl \
cargo xwin check --target x86_64-pc-windows-msvc -p outline-windows --bins
```
