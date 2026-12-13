# Bounded Cover Traffic (Окно заполнения, backoff и ненулевой pad) — План реализации

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Доработать механизм idle cover-трафика в `outline-proxy` так, чтобы cover-кадры отправлялись только в ограниченном окне после последней реальной активности с затуханием интервала (backoff) и гарантированно ненулевым размером паддинга, после чего соединение полностью засыпало до следующего реального пакета.

**Architecture:** В `outline-wire::padding_frames::CoverParams` добавляются параметры окна (`max_frames`, `window_secs`) и затухания (`backoff_percent`), а также минимальный размер паддинга cover-кадра (`MIN_COVER_PAD_BYTES = 16`). В `outline-net::time::CoverTimer` разделяются события реальной активности (`on_activity`) и отправки cover-кадра (`on_cover_sent`), с переходом таймера в пассивное состояние (`sleeping = true`) по исчерпании окна или числа кадров. Новые опции конфига (`cover_window_secs`, `cover_max_frames`, `cover_backoff_percent`) симметрично пробрасываются в `outline-client`, `outline-server` (включая Control API), `outline-ui` и двуязычную документацию (EN/RU).

**Tech Stack:** Rust (Edition 2024, Tokio), Svelte 5 / TypeScript (`bins/outline-ui/frontend`), TOML (`toml_edit`), двуязычная документация Markdown (EN/RU).

## Global Constraints

- **Репозиторий изменений:** `/Users/mvmalykh/IdeaProjects/outline-proxy`.
- **Обратная совместимость проводов и конфигов:** wire-формат cover-кадра (`real_len = 0 | pad_len | pad`) не меняется; все новые ключи `[padding]` опциональны с безопасными дефолтами (`cover_window_secs = 10`, `cover_max_frames = 4`, `cover_backoff_percent = 150`). Значения `0` для `cover_window_secs` и `cover_max_frames` отключают соответствующий лимит; `cover_backoff_percent = 100` отключает затухание.
- **Область действия транспортов:** и WebSocket, и XHTTP (`stream-one`) уже используют `ws_writer.rs` (клиент) и `XhttpDuplex` → `run_ws_writer` (сервер), поэтому доработка `CoverTimer` и обоих `ws_writer.rs` автоматически покрывает оба носителя.
- **Двуязычная документация:** любые правки в `*.md` обязательно дублировать в `*.ru.md` в том же изменении.
- **Тесты в подкаталогах `tests/`:** не добавлять inline `#[cfg(test)] mod tests {}` там, где тесты вынесены в подкаталог `tests/`.
- **Форматирование и `vendor/`:** никогда не форматировать `vendor/*`; прогонять полный CI-гейт (включая `android/rust`) перед завершением.
- **Очистка артефактов:** после проверок и тестов подчищать промежуточные debug-артефакты.
- **Деплой:** никакой автоматической выкатки на узлы парка и правок конфигов в `<infra-repo>` без явной команды владельца.

---

## Карта затрагиваемых файлов

| Слой | Файлы | Ответственность |
|---|---|---|
| Wire-примитивы | `crates/outline-wire/src/padding_frames.rs`, `crates/outline-wire/src/tests/padding_frames.rs` | `CoverParams` (`max_frames`, `window_secs`, `backoff_percent`), `next_gap_for_step()`, `MIN_COVER_PAD_BYTES` в `frame()` |
| Таймер | `crates/outline-net/src/time.rs` | `CoverTimer`: состояние окна (`idle_since`, `frames_sent`, `sleeping`), методы `on_activity()`, `on_cover_sent()` |
| Транспорт клиента | `crates/outline-transport/src/carrier_padding.rs`, `crates/outline-transport/src/ws_writer.rs`, `crates/outline-transport/src/tests/{carrier_padding.rs, udp_transport.rs}`, `crates/outline-transport/src/tcp_transport/writer/tests/mod.rs` | Проброс полей в `CarrierPadding`, переключение `ws_writer.rs` на `on_activity()` / `on_cover_sent()` |
| Клиент `outline-client` | `bins/outline-client/src/config/{schema.rs, types.rs, load/mod.rs}`, `bins/outline-client/src/bootstrap/mod.rs`, `bins/outline-client/src/http/control/config_crud.rs` | Новые ключи TOML, дефолты, проброс в `init_carrier_padding`, Control API GET/PATCH/валидация |
| Сервер `outline-server` | `bins/outline-server/src/config/{file.rs, resolved.rs}`, `bins/outline-server/src/server/transport/{carrier_padding.rs, ws_writer.rs}`, `bins/outline-server/src/server/control/{handlers.rs, persist.rs}`, `bins/outline-server/src/server/transport/tests/{ws_writer.rs, udp.rs}`, `bins/outline-server/src/server/tests/resumption/cluster.rs` | Новые ключи TOML, дефолты, `on_activity()` / `on_cover_sent()` (вкл. `datagrams_since`), Control API GET/PATCH/валидация |
| Web-UI `outline-ui` | `bins/outline-ui/frontend/src/lib/{types.ts, serverConfigForm.ts}`, `bins/outline-ui/frontend/src/features/ss/ServerSettings.svelte`, `bins/outline-ui/frontend/src/features/ws/WsSettings.svelte`, `bins/outline-ui/frontend/src/test/fixtures.ts` | Отображение, валидация и сохранение новых полей в формах настроек сервера и клиента |
| Документация и конфиги | `docs/PADDING.{md,ru.md}`, `bins/outline-server/{config.toml,README.md,README.ru.md}`, `bins/outline-client/{config.toml,README.md,README.ru.md}` | Описание окна заполнения, backoff и новых дефолтов на EN и RU |

---

### Task 1: Расширить `CoverParams` в `outline-wire` (окно, backoff, ненулевой pad)

**Files:**
- Modify: `crates/outline-wire/src/padding_frames.rs:184-221`
- Test: `crates/outline-wire/src/tests/padding_frames.rs`

**Interfaces:**
- Produces:
  - `pub const DEFAULT_COVER_WINDOW_SECS: u64 = 10;`
  - `pub const DEFAULT_COVER_MAX_FRAMES: u32 = 4;`
  - `pub const DEFAULT_COVER_BACKOFF_PERCENT: u32 = 150;`
  - `pub const MIN_COVER_PAD_BYTES: u16 = 16;`
  - `CoverParams { scheme: PaddingScheme, jitter_min_ms: u64, jitter_max_ms: u64, window_secs: u64, max_frames: u32, backoff_percent: u32 }`
  - `CoverParams::new(scheme, cover, jitter_min_ms, jitter_max_ms) -> Option<Self>` (использует дефолты окна/backoff — удобно для тестов и вызовов по умолчанию)
  - `CoverParams::with_limits(self, window_secs: u64, max_frames: u32, backoff_percent: u32) -> Self` (зажимает `backoff_percent` снизу к `100`)
  - `CoverParams::next_gap_for_step<R: Rng + ?Sized>(&self, step: u32, rng: &mut R) -> Duration`
  - `CoverParams::frame<R: Rng + ?Sized>(&self, rng: &mut R) -> Bytes` (гарантирует `pad_len >= MIN_COVER_PAD_BYTES.min(scheme.max_bytes())`)

- [ ] **Step 1: Написать падающие юнит-тесты в `crates/outline-wire/src/tests/padding_frames.rs`**

Добавить тесты:
```rust
#[test]
fn cover_frame_never_emits_zero_pad_when_scheme_allows_bytes() {
    let scheme = PaddingScheme::new(0, 256);
    let params = CoverParams::new(scheme, true, 250, 1500).unwrap();
    let mut rng = StdRng::seed_from_u64(42);
    for _ in 0..200 {
        let raw = params.frame(&mut rng);
        assert!(
            raw.len() >= PADDING_FRAME_HEADER_LEN + usize::from(MIN_COVER_PAD_BYTES),
            "cover frame too small: {}",
            raw.len()
        );
    }
}

#[test]
fn cover_frame_clamps_min_pad_when_scheme_max_is_smaller() {
    let scheme = PaddingScheme::new(0, 8);
    let params = CoverParams::new(scheme, true, 250, 1500).unwrap();
    let mut rng = StdRng::seed_from_u64(7);
    for _ in 0..50 {
        let raw = params.frame(&mut rng);
        assert_eq!(raw.len(), PADDING_FRAME_HEADER_LEN + 8);
    }
}

#[test]
fn cover_backoff_scales_gap_with_step_and_respects_floor_100() {
    let scheme = PaddingScheme::new(0, 256);
    let fixed = CoverParams::new(scheme, true, 100, 100)
        .unwrap()
        .with_limits(0, 0, 200);
    let mut rng = StdRng::seed_from_u64(1);
    assert_eq!(fixed.next_gap_for_step(0, &mut rng), Duration::from_millis(100));
    assert_eq!(fixed.next_gap_for_step(1, &mut rng), Duration::from_millis(200));
    assert_eq!(fixed.next_gap_for_step(2, &mut rng), Duration::from_millis(400));

    let clamped = CoverParams::new(scheme, true, 100, 100)
        .unwrap()
        .with_limits(0, 0, 50);
    assert_eq!(clamped.backoff_percent, 100);
    assert_eq!(clamped.next_gap_for_step(3, &mut rng), Duration::from_millis(100));
}
```

- [ ] **Step 2: Прогнать тесты и убедиться, что они не компилируются / падают**

Run: `cargo test -p outline-wire cover_`
Expected: FAIL (`MIN_COVER_PAD_BYTES`, `with_limits`, `next_gap_for_step` не определены).

- [ ] **Step 3: Реализовать изменения в `crates/outline-wire/src/padding_frames.rs`**

```rust
/// Default active cover window after the last real write (seconds). `0` = unlimited.
pub const DEFAULT_COVER_WINDOW_SECS: u64 = 10;
/// Default maximum cover frames emitted per idle spell. `0` = unlimited.
pub const DEFAULT_COVER_MAX_FRAMES: u32 = 4;
/// Default per-frame interval backoff in percent (`150` = 1.5x per step; `100` = flat).
pub const DEFAULT_COVER_BACKOFF_PERCENT: u32 = 150;
/// Minimum pad bytes on a cover frame (clamped to `scheme.max_bytes()`), so
/// `min_bytes = 0` never produces bare 4-byte `[0, 0, 0, 0]` cover frames.
pub const MIN_COVER_PAD_BYTES: u16 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoverParams {
    pub scheme: PaddingScheme,
    pub jitter_min_ms: u64,
    pub jitter_max_ms: u64,
    pub window_secs: u64,
    pub max_frames: u32,
    pub backoff_percent: u32,
}

impl CoverParams {
    pub const fn new(
        scheme: PaddingScheme,
        cover: bool,
        jitter_min_ms: u64,
        jitter_max_ms: u64,
    ) -> Option<Self> {
        if scheme.is_enabled() && cover {
            Some(Self {
                scheme,
                jitter_min_ms,
                jitter_max_ms,
                window_secs: DEFAULT_COVER_WINDOW_SECS,
                max_frames: DEFAULT_COVER_MAX_FRAMES,
                backoff_percent: DEFAULT_COVER_BACKOFF_PERCENT,
            })
        } else {
            None
        }
    }

    pub const fn with_limits(
        mut self,
        window_secs: u64,
        max_frames: u32,
        backoff_percent: u32,
    ) -> Self {
        self.window_secs = window_secs;
        self.max_frames = max_frames;
        self.backoff_percent = if backoff_percent < 100 { 100 } else { backoff_percent };
        self
    }

    pub fn next_gap<R: Rng + ?Sized>(&self, rng: &mut R) -> Duration {
        self.next_gap_for_step(0, rng)
    }

    pub fn next_gap_for_step<R: Rng + ?Sized>(&self, step: u32, rng: &mut R) -> Duration {
        let span = self
            .jitter_max_ms
            .saturating_sub(self.jitter_min_ms)
            .saturating_add(1);
        let base_ms = self.jitter_min_ms + rng.random::<u64>() % span;
        let pct = u128::from(self.backoff_percent.max(100));
        let mut scaled = u128::from(base_ms);
        let ceiling_ms: u128 = if self.window_secs > 0 {
            u128::from(self.window_secs).saturating_mul(1000)
        } else {
            u128::from(self.jitter_max_ms.max(self.jitter_min_ms)).saturating_mul(16)
        };
        for _ in 0..step.min(16) {
            scaled = scaled.saturating_mul(pct) / 100;
            if ceiling_ms > 0 && scaled >= ceiling_ms {
                scaled = ceiling_ms;
                break;
            }
        }
        Duration::from_millis(scaled.min(u128::from(u64::MAX)) as u64)
    }

    pub fn frame<R: Rng + ?Sized>(&self, rng: &mut R) -> Bytes {
        let min_pad = self
            .scheme
            .min_bytes()
            .max(MIN_COVER_PAD_BYTES.min(self.scheme.max_bytes()));
        let cover_scheme = PaddingScheme::new(min_pad, self.scheme.max_bytes());
        frame_message(cover_scheme, Bytes::new(), rng)
    }
}
```
*(Проверить наличие методов `PaddingScheme::min_bytes()` / `max_bytes()` в `crates/outline-wire/src/padding.rs`; если приватные — добавить `pub const fn min_bytes(&self) -> u16` и `pub const fn max_bytes(&self) -> u16`.)*

- [ ] **Step 4: Прогнать тесты `outline-wire`**

Run: `cargo test -p outline-wire`
Expected: PASS.

- [ ] **Step 5: Коммит**

```bash
git add crates/outline-wire/src/padding.rs crates/outline-wire/src/padding_frames.rs crates/outline-wire/src/tests/padding_frames.rs
git commit -m "feat(wire): add cover window, backoff and minimum cover pad to CoverParams"
```

---

### Task 2: Доработать `CoverTimer` в `outline-net` (окно заполнения, сон и пробуждение)

**Files:**
- Modify: `crates/outline-net/src/time.rs:53-203`

**Interfaces:**
- Consumes: `CoverParams::{window_secs, max_frames, backoff_percent, next_gap_for_step, frame}`
- Produces:
  - `CoverTimer::on_activity(&mut self)` — сбрасывает `frames_sent = 0`, `idle_since = Instant::now()`, `sleeping = false`, взводит `sleep` на шаг 0.
  - `CoverTimer::on_cover_sent(&mut self)` — инкрементирует `frames_sent`, проверяет `max_frames` и `window_secs`, либо переводит в `sleeping = true`, либо взводит `sleep` на `next_gap_for_step(frames_sent)`.
  - `CoverTimer::wait(&mut self)` — когда `sleeping == true`, возвращает `std::future::pending().await` (нулевой расход CPU/таймеров в долгом простое).
  - `CoverTimer::is_active(&self) -> bool` — `true`, когда cover включён и не спит (для `if` в `tokio::select!`).

- [ ] **Step 1: Написать падающие тесты в `crates/outline-net/src/time.rs` (в существующем блоке тестов `time.rs`)**

```rust
#[tokio::test(start_paused = true)]
async fn cover_timer_sleeps_after_max_frames_and_wakes_on_activity() {
    let scheme = PaddingScheme::new(0, 64);
    let params = CoverParams::new(scheme, true, 100, 100)
        .unwrap()
        .with_limits(0, 2, 100);
    let mut timer = CoverTimer::new(Some(params));

    // Frame 1
    tokio::time::advance(Duration::from_millis(100)).await;
    timer.wait().await;
    timer.on_cover_sent();
    assert!(timer.is_active());

    // Frame 2 -> hits max_frames = 2 -> sleeps
    tokio::time::advance(Duration::from_millis(100)).await;
    timer.wait().await;
    timer.on_cover_sent();
    assert!(!timer.is_active());

    // Real activity wakes timer back up
    timer.on_activity();
    assert!(timer.is_active());
    tokio::time::advance(Duration::from_millis(100)).await;
    timer.wait().await;
}

#[tokio::test(start_paused = true)]
async fn cover_timer_sleeps_when_window_expires() {
    let scheme = PaddingScheme::new(0, 64);
    let params = CoverParams::new(scheme, true, 400, 400)
        .unwrap()
        .with_limits(1, 0, 100); // 1s window, unlimited frames
    let mut timer = CoverTimer::new(Some(params));

    // t=400ms -> frame 1; next would be t=800ms (<= 1000ms) -> still active
    tokio::time::advance(Duration::from_millis(400)).await;
    timer.wait().await;
    timer.on_cover_sent();
    assert!(timer.is_active());

    // t=800ms -> frame 2; next would be t=1200ms (> 1000ms) -> sleeps
    tokio::time::advance(Duration::from_millis(400)).await;
    timer.wait().await;
    timer.on_cover_sent();
    assert!(!timer.is_active());
}
```

- [ ] **Step 2: Запустить тест и убедиться в падении**

Run: `cargo test -p outline-net cover_timer_`
Expected: FAIL (`on_activity`, `on_cover_sent`, `is_active` не определены).

- [ ] **Step 3: Обновить `CoverTimer` в `crates/outline-net/src/time.rs`**

```rust
struct CoverTimerInner {
    params: CoverParams,
    sleep: Pin<Box<Sleep>>,
    idle_since: Instant,
    frames_sent: u32,
    sleeping: bool,
}

impl CoverTimer {
    pub fn new(params: Option<CoverParams>) -> Self {
        let inner = params.map(|params| {
            let now = Instant::now();
            let gap = params.next_gap_for_step(0, &mut rand::rng());
            let sleeping = params.window_secs > 0
                && gap > Duration::from_secs(params.window_secs);
            CoverTimerInner {
                params,
                sleep: Box::pin(sleep_until(now + gap)),
                idle_since: now,
                frames_sent: 0,
                sleeping,
            }
        });
        Self { inner }
    }

    pub const fn is_enabled(&self) -> bool {
        self.inner.is_some()
    }

    pub const fn is_active(&self) -> bool {
        match self.inner.as_ref() {
            Some(inner) => !inner.sleeping,
            None => false,
        }
    }

    pub async fn wait(&mut self) {
        match self.inner.as_mut() {
            Some(inner) if !inner.sleeping => inner.sleep.as_mut().await,
            _ => std::future::pending::<()>().await,
        }
    }

    /// Resets the idle window after real traffic was sent and wakes the timer.
    pub fn on_activity(&mut self) {
        if let Some(inner) = self.inner.as_mut() {
            let now = Instant::now();
            let gap = inner.params.next_gap_for_step(0, &mut rand::rng());
            inner.idle_since = now;
            inner.frames_sent = 0;
            inner.sleeping = inner.params.window_secs > 0
                && gap > Duration::from_secs(inner.params.window_secs);
            if !inner.sleeping {
                inner.sleep.as_mut().reset(now + gap);
            }
        }
    }

    /// Records an emitted cover frame and either schedules the next backed-off
    /// deadline or puts the timer to sleep until the next real activity.
    pub fn on_cover_sent(&mut self) {
        if let Some(inner) = self.inner.as_mut() {
            inner.frames_sent = inner.frames_sent.saturating_add(1);
            if inner.params.max_frames > 0 && inner.frames_sent >= inner.params.max_frames {
                inner.sleeping = true;
                return;
            }
            let now = Instant::now();
            let gap = inner.params.next_gap_for_step(inner.frames_sent, &mut rand::rng());
            if inner.params.window_secs > 0 {
                let window_end = inner.idle_since + Duration::from_secs(inner.params.window_secs);
                if now + gap > window_end {
                    inner.sleeping = true;
                    return;
                }
            }
            inner.sleep.as_mut().reset(now + gap);
        }
    }

    pub fn frame(&self) -> Option<Bytes> {
        self.inner.as_ref().map(|inner| inner.params.frame(&mut rand::rng()))
    }
}
```

- [ ] **Step 4: Запустить тесты `outline-net`**

Run: `cargo test -p outline-net`
Expected: PASS.

- [ ] **Step 5: Коммит**

```bash
git add crates/outline-net/src/time.rs
git commit -m "feat(net): bound CoverTimer by idle window, frame cap and backoff"
```

---

### Task 3: Пробросить параметры и обновить `ws_writer.rs` в `outline-transport` и `outline-client`

**Files:**
- Modify: `crates/outline-transport/src/carrier_padding.rs:39-86`
- Modify: `crates/outline-transport/src/ws_writer.rs:145,190,204,207-220`
- Modify: `bins/outline-client/src/config/schema.rs` (секция `PaddingSection`)
- Modify: `bins/outline-client/src/config/types.rs:78-105`
- Modify: `bins/outline-client/src/config/load/mod.rs:235-255`
- Modify: `bins/outline-client/src/bootstrap/mod.rs:173-185`
- Modify: `bins/outline-client/src/http/control/config_crud.rs` (GET/PATCH/валидация `[padding]`)
- Test: `crates/outline-transport/src/tests/carrier_padding.rs`, `crates/outline-transport/src/tests/udp_transport.rs`, `crates/outline-transport/src/tcp_transport/writer/tests/mod.rs`

**Interfaces:**
- Consumes: `CoverParams::with_limits`, `CoverTimer::{on_activity, on_cover_sent, is_active}`
- Produces:
  - `CarrierPadding` с полями `cover_window_secs: u64`, `cover_max_frames: u32`, `cover_backoff_percent: u32`
  - `[padding]` TOML и Control API поля клиента: `cover_window_secs`, `cover_max_frames`, `cover_backoff_percent`

- [ ] **Step 1: Обновить `CarrierPadding` в `crates/outline-transport/src/carrier_padding.rs`**

Добавить три поля в `CarrierPadding`, обнулить в `CarrierPadding::disabled()` и передать в `CoverParams::with_limits(...)` внутри `CarrierPadding::cover_params()`:
```rust
pub struct CarrierPadding {
    pub scheme: PaddingScheme,
    pub cover: bool,
    pub cover_jitter_min_ms: u64,
    pub cover_jitter_max_ms: u64,
    pub cover_window_secs: u64,
    pub cover_max_frames: u32,
    pub cover_backoff_percent: u32,
}
```
В `cover_params()`:
```rust
pub(crate) const fn cover_params(&self) -> Option<CoverParams> {
    match CoverParams::new(
        self.scheme,
        self.cover,
        self.cover_jitter_min_ms,
        self.cover_jitter_max_ms,
    ) {
        Some(p) => Some(p.with_limits(
            self.cover_window_secs,
            self.cover_max_frames,
            self.cover_backoff_percent,
        )),
        None => None,
    }
}
```

- [ ] **Step 2: Обновить вызовы `CoverTimer` в `crates/outline-transport/src/ws_writer.rs`**

- Строки 145 (`ctrl_rx`), 190 (`data_rx`), 204 (`wait_hold`): заменить `cover.rearm()` на `cover.on_activity()`.
- Строка 207: заменить `if cover.is_enabled() && held.is_none()` на `if cover.is_active() && held.is_none()`.
- Строка 219: заменить `cover.rearm()` на `cover.on_cover_sent()`.

- [ ] **Step 3: Добавить поля в `outline-client` (`schema.rs`, `types.rs`, `load/mod.rs`, `bootstrap/mod.rs`, `config_crud.rs`)**

- В `schema.rs`: `cover_window_secs: Option<u64>`, `cover_max_frames: Option<u32>`, `cover_backoff_percent: Option<u32>`.
- В `types.rs`: дефолты `DEFAULT_COVER_WINDOW_SECS` (10), `DEFAULT_COVER_MAX_FRAMES` (4), `DEFAULT_COVER_BACKOFF_PERCENT` (150).
- В `load/mod.rs`: `cover_backoff_percent = s.cover_backoff_percent.unwrap_or(d.cover_backoff_percent).max(100)`.
- В `bootstrap/mod.rs`: пробросить три поля в `CarrierPadding { ... }`.
- В `http/control/config_crud.rs`: добавить чтение, валидацию (`cover_backoff_percent >= 100` если задано) и запись в TOML-патч для всех трёх ключей.

- [ ] **Step 4: Обновить и дополнить тесты в `outline-transport` и `outline-client`**

Обновить конструкторы `CarrierPadding` в тестах `crates/outline-transport/src/tests/{carrier_padding.rs, udp_transport.rs}` и `tcp_transport/writer/tests/mod.rs`; добавить проверку парсинга дефолтов и переопределений `cover_window_secs`/`cover_max_frames`/`cover_backoff_percent` в конфиг-тестах `outline-client`.

- [ ] **Step 5: Прогнать тесты**

Run: `cargo test -p outline-transport -p outline-client`
Expected: PASS.

- [ ] **Step 6: Коммит**

```bash
git add crates/outline-transport bins/outline-client
git commit -m "feat(client): wire bounded cover traffic knobs and CoverTimer activity lifecycle"
```

---

### Task 4: Пробросить параметры и обновить `ws_writer.rs` в `outline-server`

**Files:**
- Modify: `bins/outline-server/src/config/file.rs:381-400`
- Modify: `bins/outline-server/src/config/resolved.rs:252-335`
- Modify: `bins/outline-server/src/server/transport/carrier_padding.rs:62-74`
- Modify: `bins/outline-server/src/server/transport/ws_writer.rs:86,91-99,113,118-126`
- Modify: `bins/outline-server/src/server/control/handlers.rs` (GET/PATCH/валидация `[padding]`)
- Modify: `bins/outline-server/src/server/control/persist.rs` (применение патча в TOML)
- Test: `bins/outline-server/src/server/transport/tests/{ws_writer.rs, udp.rs}`, `bins/outline-server/src/server/tests/resumption/cluster.rs`

**Interfaces:**
- Consumes: `CoverParams::with_limits`, `CoverTimer::{on_activity, on_cover_sent, is_active}`
- Produces:
  - `[padding]` TOML и Control API поля сервера: `cover_window_secs`, `cover_max_frames`, `cover_backoff_percent`

- [ ] **Step 1: Добавить поля в `PaddingSection` (`file.rs`), `PaddingConfig` (`resolved.rs`) и `cover_for_path` (`carrier_padding.rs`)**

Дефолты те же: `cover_window_secs = 10`, `cover_max_frames = 4`, `cover_backoff_percent = 150` (в `from_section` зажимать `cover_backoff_percent.max(100)`). В `cover_for_path()` вызывать `.with_limits(p.cover_window_secs, p.cover_max_frames, p.cover_backoff_percent)`.

- [ ] **Step 2: Обновить `bins/outline-server/src/server/transport/ws_writer.rs`**

В обеих ветках (`if ctrl_open` и `else`):
- После `send_data`: заменить `cover_timer.rearm()` на `cover_timer.on_activity()`.
- В ветке `cover_timer.wait()`: условие `if cover_timer.is_active()`; если `datagrams_since(...)` вернуло `true` (ушли реальные H3-датаграммы) — вызывать `cover_timer.on_activity()`, иначе отправить `send_cover(...)` и вызвать `cover_timer.on_cover_sent()`.

- [ ] **Step 3: Обновить Control API (`handlers.rs` и `persist.rs`)**

Добавить `cover_window_secs`, `cover_max_frames`, `cover_backoff_percent` в DTO ответов/патчей, валидацию (`cover_backoff_percent >= 100` при задании) и `apply_int` в `persist.rs`.

- [ ] **Step 4: Обновить существующие и добавить тест на остановку cover после `max_frames` в `bins/outline-server/src/server/transport/tests/ws_writer.rs`**

- [ ] **Step 5: Прогнать тесты сервера**

Run: `cargo test -p outline-server`
Expected: PASS.

- [ ] **Step 6: Коммит**

```bash
git add bins/outline-server
git commit -m "feat(server): wire bounded cover traffic knobs and CoverTimer activity lifecycle"
```

---

### Task 5: Обновить Web-UI (`bins/outline-ui/frontend`)

**Files:**
- Modify: `bins/outline-ui/frontend/src/lib/types.ts`
- Modify: `bins/outline-ui/frontend/src/lib/serverConfigForm.ts`
- Modify: `bins/outline-ui/frontend/src/features/ss/ServerSettings.svelte`
- Modify: `bins/outline-ui/frontend/src/features/ws/WsSettings.svelte`
- Modify: `bins/outline-ui/frontend/src/test/fixtures.ts`

- [ ] **Step 1: Добавить `cover_window_secs`, `cover_max_frames`, `cover_backoff_percent` в типы, модель формы и валидацию**

- В `types.ts`: опциональные `number | null` в обоих интерфейсах padding (server и ws-client).
- В `serverConfigForm.ts`: чтение, diff-патч и валидация (`cover_backoff_percent != null && cover_backoff_percent < 100`).
- В `ServerSettings.svelte` и `WsSettings.svelte`: числовые поля `cover_window_secs` (дефолт 10, `0 = unlimited`), `cover_max_frames` (дефолт 4, `0 = unlimited`), `cover_backoff_percent` (дефолт 150, `min=100`).
- В `fixtures.ts`: добавить поля в тестовые фикстуры.

- [ ] **Step 2: Прогнать тесты и сборку фронтенда**

Run: `pnpm -C bins/outline-ui/frontend test && pnpm -C bins/outline-ui/frontend build`
Expected: PASS.

- [ ] **Step 3: Проверить сборку `outline-ui` с `--features embed-assets`**

Run: `cargo check -p outline-ui --features embed-assets`
Expected: PASS.

- [ ] **Step 4: Коммит**

```bash
git add bins/outline-ui/frontend
git commit -m "feat(ui): expose cover_window_secs, cover_max_frames and cover_backoff_percent in settings"
```

---

### Task 6: Обновить документацию (EN и RU) и шаблоны конфигов

**Files:**
- Modify: `docs/PADDING.md`, `docs/PADDING.ru.md`
- Modify: `bins/outline-server/config.toml`, `bins/outline-server/README.md`, `bins/outline-server/README.ru.md`
- Modify: `bins/outline-client/config.toml`, `bins/outline-client/README.md`, `bins/outline-client/README.ru.md`

- [ ] **Step 1: Синхронно обновить EN и RU документацию и примеры `config.toml`**

Описать:
- окно заполнения `cover_window_secs` (по умолчанию `10`, `0` = без ограничения);
- лимит кадров `cover_max_frames` (по умолчанию `4`, `0` = без ограничения);
- затухание `cover_backoff_percent` (по умолчанию `150`, `100` = без затухания);
- гарантированный минимум паддинга cover-кадра (`16` байт при `max_bytes >= 16`);
- пробуждение таймера при следующей реальной записи.

- [ ] **Step 2: Коммит**

```bash
git add docs/PADDING.md docs/PADDING.ru.md bins/outline-server/config.toml bins/outline-server/README.md bins/outline-server/README.ru.md bins/outline-client/config.toml bins/outline-client/README.md bins/outline-client/README.ru.md
git commit -m "docs(padding): document bounded cover window, backoff and minimum cover pad"
```

---

### Task 7: Полный CI-гейт, проверка `android/rust` и очистка артефактов

- [ ] **Step 1: Форматирование и проверка `fmt`**

```bash
cargo fmt --check -p outline-server -p outline-client -p outline-ui \
  -p outline-metrics -p outline-net -p outline-routing -p outline-transport \
  -p outline-tun -p outline-uplink -p outline-wire \
  -p shadowsocks-crypto -p socks5-proto
```
Expected: exit 0.

- [ ] **Step 2: Clippy на workspace**

```bash
cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings
```
Expected: exit 0, 0 warnings.

- [ ] **Step 3: Тесты workspace**

```bash
cargo test --workspace --exclude sockudo-ws --exclude outline-windows
```
Expected: PASS.

- [ ] **Step 4: Проверка detached workspace `android/rust`**

```bash
(cd android/rust && cargo fmt --check && cargo clippy --no-deps -- -D warnings)
```
Expected: exit 0.

- [ ] **Step 5: Очистка промежуточных debug-артефактов**

```bash
rm -rf target/debug android/rust/target/debug
```

---

## Порядок и безопасность последующей выкатки (только после явной команды владельца)

1. Изменение полностью обратно совместимо по проводу (`cover`-кадр имеет тот же формат `real_len = 0`), поэтому бинари можно раскатывать по одному узлу без синхронного даунтайма.
2. После выкатки новых бинарей можно протестировать `cover = true` с дефолтами (`cover_window_secs = 10`, `cover_max_frames = 4`, `cover_backoff_percent = 150`) сначала на одном клиенте/узле и сравнить CPU/pps на ARM64 SBC (`gateway-1`/`gateway-2`) в Grafana.
