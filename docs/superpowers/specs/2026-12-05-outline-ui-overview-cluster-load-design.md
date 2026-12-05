# Спецификация: Графики нагрузки узлов кластеров на странице Overview (`outline-ui`, Вариант 1)

Дата: 2026-12-05  
Статус: утверждено

---

## 1. Цели и область действия

Добавить на главную страницу **Overview** (`/` в `outline-ui`) секцию **Cluster load** (Вариант 1: карточки по кластерам с общим мульти-узловым SVG-графиком, таблицей-легендой узлов и переключателем метрики/периода) на основе исторических метрик из **VictoriaMetrics**.

Ключевые требования:
1. **Строгий опциональный гейт**: секция графиков отображается и делает запросы **только если** в конфигурации `outline-ui` явно подключена секция `[victoria_metrics]`. Без неё поведение и сетевые вызовы `outline-ui` остаются полностью неизменными.
2. **Соблюдение CSP и безопасности**: браузер обращается только к `outline-ui` (через префикс `/ss/dashboard/api/overview/metrics`); `outline-ui` сам ходит в VictoriaMetrics со своего бэкенда, при необходимости подставляя токен `Authorization: Bearer <token>`, и не раскрывает браузеру URL VictoriaMetrics и секреты в ответах и ошибках.
3. **Маппинг имён узлов**: разрешать расхождения между именем инстанса в `[[ss.instances]].name` и меткой `instance` в VictoriaMetrics через опциональное поле `metrics_instance` (по умолчанию равно `name`).
4. **Кластерная группировка**: использовать ту же модель разрешения кластеров (`[[ss.clusters]]` + автообнаруженные по `psk_fingerprint`) и дополнительно предоставлять список одиночных (`standalone`) узлов с управляемым тоглом на клиенте.

---

## 2. Конфигурация (`bins/outline-ui/src/config.rs`)

### Новая секция `[victoria_metrics]`
```toml
[victoria_metrics]
url = "http://victoria-metrics.monitoring:8428"
# опционально, если VictoriaMetrics защищена bearer-токеном:
# token_file = "/etc/outline-ui/secrets/vm-token"
```

Правила валидации:
- `url`: обязателен внутри `[victoria_metrics]`, обрезается `trim()`, не должен быть пустым, должен корректно разбираться `url::Url::parse` со схемой `http` или `https` и непустым `host_str()`.
- `token` / `token_file`: оба опциональны, разрешаются через `resolve_secret` (нельзя указывать оба одновременно; пустое значение отклоняется).
- В `Debug`-реализации `VictoriaMetricsConfig` поле `token` маскируется как `"<redacted>"`.

### Новое поле в `[[ss.instances]]`
- `metrics_instance: Option<String>` — имя метки `instance` (после `relabel_configs`) в VictoriaMetrics. Если не задано или пусто после `trim()`, используется `InstanceConfig::name`.

---

## 3. Серверный API

### `GET /api/meta`
Ответ расширяется булевым полем `victoria_metrics`:
```json
{
  "name": "outline-ui",
  "version": "26.11.3",
  "victoria_metrics": true
}
```

### `GET /ss/dashboard/api/overview/metrics?range=1h|6h|24h`
- Если `[victoria_metrics]` не настроен — возвращает `404 Not Found` (`{"error": "victoria_metrics is not configured"}`).
- Допустимые значения `range`: `"1h"` (по умолчанию), `"6h"`, `"24h"`. Любое другое значение — `400 Bad Request`.
- Параметры окна запросов:
  - `1h`: диапазон `3600s`, шаг `step = 60s`, окно `rate()` = `2m`
  - `6h`: диапазон `21600s`, шаг `step = 300s`, окно `rate()` = `5m`
  - `24h`: диапазон `86400s`, шаг `step = 900s`, окно `rate()` = `15m`

#### PromQL-запросы к `/api/v1/query_range`
По всем настроенным `[[ss.instances]]` строится regex-фильтр `instance=~"^(?:<escaped_label_1>|<escaped_label_2>...)$"`, после чего параллельно выполняются 7 запросов:
1. `tcp_bps`: `sum by (instance) (rate(outline_ss_tcp_payload_bytes_total{instance=~"<re>"}[<rate_win>])) * 8`
2. `udp_bps`: `sum by (instance) (rate(outline_ss_udp_payload_bytes_total{instance=~"<re>"}[<rate_win>])) * 8`
3. `sessions`: `sum by (instance) (outline_ss_active_websocket_sessions{instance=~"<re>"})`
4. `mesh_sessions`: `sum by (instance) (outline_ss_mesh_relay_active{instance=~"<re>"})`
5. `udp_nat`: `sum by (instance) (outline_ss_udp_nat_active_entries{instance=~"<re>"})`
6. `rss_bytes`: `max by (instance) (outline_ss_process_resident_memory_bytes{instance=~"<re>"})`
7. `heap_bytes`: `max by (instance) (outline_ss_process_heap_allocated_bytes{instance=~"<re>"})`

Для каждой точки сетки `timestamps` вычисляется `throughput_bps[i] = tcp_bps[i] + udp_bps[i]`. Флаг `online` узла равен `true`, если для его `metrics_instance_label` получена хотя бы одна точка данных в любой из 7 метрик.

#### Формат ответа `200 OK`
```json
{
  "range": "1h",
  "step_secs": 60,
  "timestamps": [1733390000, 1733390060],
  "clusters": [
    {
      "name": "cloud",
      "source": "config",
      "nodes": [
        {
          "name": "relay-a",
          "metrics_instance": "relay-a",
          "online": true,
          "throughput_bps": [12500000.0, 14200000.0],
          "tcp_bps": [10000000.0, 11200000.0],
          "udp_bps": [2500000.0, 3000000.0],
          "sessions": [180.0, 184.0],
          "mesh_sessions": [11.0, 12.0],
          "udp_nat": [90.0, 95.0],
          "rss_bytes": [49700000.0, 50500000.0],
          "heap_bytes": [32100000.0, 32900000.0]
        }
      ]
    }
  ],
  "standalone": []
}
```

При ошибке обращения к VictoriaMetrics (таймаут, TCP/TLS ошибка, HTTP != 2xx или некорректный JSON) детали логируются сервер-сайд через `tracing::warn!`, а браузеру возвращается `502 Bad Gateway` с обобщённым текстом `VictoriaMetrics query failed` (без утечки URL и токенов).

---

## 4. Фронтенд (`bins/outline-ui/frontend/`)

- `lib/meta.svelte.ts` сохраняет `meta.victoriaMetrics: boolean` из `GET /api/meta`.
- `features/landing/Landing.svelte` отображает `<ClusterLoadSection />` под карточками дашбордов только при `meta.victoriaMetrics && ssCount > 0`.
- `features/landing/ClusterLoadSection.svelte` реализует Вариант 1:
  - Шапка секции: заголовок `Cluster load`, бейдж `VictoriaMetrics`, сегментированный выбор метрики (`Throughput`, `Active sessions`, `Memory (RSS / Heap)`), выбор окна (`1h`, `6h`, `24h`) и тогл `Show standalone nodes` (виден, когда `standalone.length > 0`).
  - Автообновление по `refresh_interval_secs` из ответа `/ss/dashboard/api/instances` (или минимум раз в 30 секунд для исторических графиков с учётом видимости вкладки).
  - Сетка карточек кластеров (`.v1-grid`), где каждая карточка содержит:
    - шапку с названием кластера, чипом `online/total`, сводкой `Now` и `Peak ({range})`;
    - адаптивный мульти-узловой SVG-график с градиентами, сеткой и интерактивным crosshair-тултипом (детализация TCP/UDP, mesh/NAT, jemalloc heap);
    - таблицу узлов (`Node`, `Now`, `Peak`, `Sessions`, `RSS / Heap`) с изоляцией отдельного узла по клику.
