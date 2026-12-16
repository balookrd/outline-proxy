# Автопауза VPN на Android при запуске выбранных приложений

**Дата:** 2026-12-16
**Область:** `android/app/` (Android-клиент Outline Proxy)

## Контекст и проблема

Некоторые Android-приложения (например, Аэрофлот, банковские клиенты) проверяют наличие активного VPN глобально — через `ConnectivityManager.allNetworks` (`TRANSPORT_VPN`) или `NetworkInterface.getNetworkInterfaces()` (наличие интерфейса `tun0`). Из-за архитектуры Android `VpnService` эти признаки видны даже приложениям, исключённым из туннеля через split-tunnel (`ALLOWLIST` / `DENYLIST`).

Единственный способ без root дать таким приложениям работать — временно приостанавливать `VpnService` (закрывать `tunInterface` и останавливать нативный движок) на время, пока выбранное приложение находится на экране, а после выхода автоматически восстанавливать туннель.

## Цели и ограничения

1. **Без `AccessibilityService`:** использовать `UsageStatsManager` (`android.permission.PACKAGE_USAGE_STATS`), чтобы не попадать в категорию чувствительных разрешений Android/Play Protect и не конфликтовать с банковскими антифродами.
2. **Нулевой расход батареи в простое:**
   - при выключенном экране (`ACTION_SCREEN_OFF` / `!PowerManager.isInteractive`) мониторинг полностью останавливается (0 пробуждений, никаких `WakeLock` или `AlarmManager`);
   - когда фича выключена, список приложений пуст или VPN выключен пользователем вручную, мониторинг не запускается;
   - при включённом экране используется адаптивный редкий интервал: **1000 мс** при активном туннеле и **2000 мс** на паузе по приложению.
3. **Защита от дребезга (grace period 5 с):**
   - пауза при входе в выбранное приложение — немедленная (на ближайшем тике);
   - возобновление после ухода с выбранного приложения — только через **5 секунд** непрерывного отсутствия выбранного приложения на экране (сглаживает шторку, системные диалоги, переключение за SMS/3DS-кодом);
   - кратковременные оверлеи `com.android.systemui` не сбрасывают текущее активное приложение.
4. **Совместимость с существующей автоматизацией:**
   - автопауза по приложению работает согласованно с паузами по авиарежиму и Wi-Fi (`pausedByAirplane`, `pausedByWifi`, `pausedByApp`);
   - туннель возобновляется только тогда, когда сняты **все** активные причины паузы и сохраняется намерение пользователя (`KeepAliveState.shouldRun == true`).

## Архитектура

### 1. Хранилище и состояние

- **`AutomationStore.kt` (`AutomationConfig`):**
  - `appAutoPauseEnabled: Boolean = false` (`KEY_APP_AUTO_PAUSE_ENABLED`)
  - `autoPausePackages: Set<String> = emptySet()` (`KEY_AUTO_PAUSE_PACKAGES`)
  - Методы `setAppAutoPauseEnabled(Boolean)` и `setAutoPausePackages(Set<String>)`.
- **`AutomationState.kt`:**
  - `pausedByApp: Boolean` (`KEY_PAUSED_BY_APP`)
  - `pausedByAppPackage: String?` (`KEY_PAUSED_BY_APP_PACKAGE`)
  - Helper `isPausedAny: Boolean` (`pausedByAirplane || pausedByWifi || pausedByApp`).
  - `clearPauseFlags()` сбрасывает также `pausedByApp` и `pausedByAppPackage`.

### 2. Чистая логика (JVM unit-тесты без Android SDK)

- **`AutomationPolicy.kt`:**
  - Константа `APP_RESUME_GRACE_MS = 5_000L`.
  - Константы интервалов опроса: `APP_POLL_ACTIVE_MS = 1_000L`, `APP_POLL_PAUSED_MS = 2_000L`.
  - `decideAppAutoPause(...) -> AutomationAction`:
    - если `!appAutoPauseEnabled || autoPausePackages.isEmpty()` → если `pausedByApp && userIntentShouldRun && !otherPauseActive` вернуть `RESUME_TUNNEL`, иначе `DO_NOTHING`;
    - если `foregroundPackage in autoPausePackages` → если `tunnelActive` (или `userIntentShouldRun && !pausedByApp && !otherPauseActive`) вернуть `PAUSE_TUNNEL`, иначе `DO_NOTHING`;
    - иначе (на экране другое приложение или `null`) → если `pausedByApp && userIntentShouldRun && !otherPauseActive && lastWatchedSeenMs != null && (nowMs - lastWatchedSeenMs >= resumeGraceMs)` вернуть `RESUME_TUNNEL`, иначе `DO_NOTHING`.
- **`ForegroundAppTracker.kt`:**
  - Чистый state machine для потока событий `UsageEvents` (`EventType.RESUMED`, `EventType.PAUSED`).
  - Игнорирует `com.android.systemui` (не затирает текущее foreground-приложение при открытии шторки или громкости).
  - Сохраняет последнее `RESUMED`-приложение между пустыми окнами опроса (когда пользователь долго находится в одном приложении без новых переходов).
  - При получении `PAUSED` для текущего приложения без последующего `RESUMED` сохраняет текущее до прихода следующего `RESUMED` (избегая ложного `null` в окне между `PAUSED` и `RESUMED` соседнего экрана).
- **`UsageAccessHelper.kt`** (или helper в `ForegroundAppMonitor.kt`):
  - Проверка разрешения `PACKAGE_USAGE_STATS` через `AppOpsManager` (`unsafeCheckOpNoThrow` на API 29+, `checkOpNoThrow` ниже).
  - Интент открытия настроек `Settings.ACTION_USAGE_ACCESS_SETTINGS` (с `package:` URI на поддерживаемых версиях и fallback без URI).

### 3. Интеграция в `OutlineVpnService.kt`

- Добавить `PauseReason.APP_FOREGROUND`.
- В `pauseTunnel(PauseReason.APP_FOREGROUND, packageName)`:
  - выставить `autoState.pausedByApp = true`, `autoState.pausedByAppPackage = extra`;
  - закрыть `tunInterface` и остановить Rust-движок (`teardownTunnel()`);
  - обновить foreground-уведомление: «На паузе (<Имя приложения>)» / «Paused (<App name>)»;
  - оставить мониторинг активным (с интервалом 2000 мс), чтобы автоматически поднять туннель после выхода.
- В `resumeTunnel()` / обработчиках выхода из паузы:
  - при снятии конкретной причины паузы сбрасывать только её флаг (например, `pausedByApp = false; pausedByAppPackage = null`), и вызывать `ensureTunnel()` только если `!autoState.isPausedAny && KeepAliveState(this).shouldRun`.
- В `registerScreenReceiver()`:
  - `ACTION_SCREEN_OFF` → `stopAppAutoPauseMonitor()`;
  - `ACTION_SCREEN_ON` → `syncAppAutoPauseMonitor()`.
- В `onStartCommand`:
  - `ACTION_CONNECT` → `syncAppAutoPauseMonitor()` (после старта туннеля);
  - `ACTION_DISCONNECT` → `stopAppAutoPauseMonitor()`;
  - `ACTION_CHECK_AUTOMATION` → синхронизировать монитор (если автопаузу выключили или убрали текущее приложение из списка — сразу снять `pausedByApp` и при необходимости возобновить туннель).
- В `onDestroy()` / `disconnect()` → `stopAppAutoPauseMonitor()`.

### 4. UI и локализация

- **Экран автоматизации (`WifiAutomationScreen.kt`):**
  - Добавить карточку «Автопауза по приложениям» (в том же визуальном стиле `Surface` + `RoundedCornerShape(20.dp)` + `outlineCardBorder()`):
    - переключатель Вкл/Выкл;
    - при невыданном разрешении — баннер/статус с кнопкой «Предоставить доступ» → `Settings.ACTION_USAGE_ACCESS_SETTINGS`;
    - строка выбора приложений с количеством выбранных («Выбранные приложения: N») → открывает экран выбора приложений с поиском (переиспользуется `loadNetworkApps` из `SplitTunnel.kt`).
- **Главный экран (`HomeScreen.kt`) и уведомление (`OutlineVpnService.kt`):**
  - Статус `isPaused` учитывает `autoState.pausedByApp`.
  - Текст статуса: `status_paused_app_named` («На паузе (%1$s)» / «Paused (%1$s)») с fallback на `status_paused_app` («На паузе (приложение)» / «Paused (app)»).
- **Строки:** синхронное добавление в `android/app/src/main/res/values/strings.xml` и `values-ru/strings.xml`.
- **Документация:** обновить `android/README.md` и `android/README.ru.md` (описание функции автопаузы по приложениям и разрешения `PACKAGE_USAGE_STATS`).

## Верификация

1. TDD: сначала падающие JVM unit-тесты для `AutomationPolicy.decideAppAutoPause` и `ForegroundAppTracker` (RED), затем минимальная реализация (GREEN), затем рефакторинг.
2. Прогон:
   ```bash
   cd android
   JAVA_HOME=/Users/mvmalykh/Library/Java/JavaVirtualMachines/liberica-17.0.20.1 ./gradlew :app:testDebugUnitTest :app:lintDebug :app:compileDebugKotlin
   ```
