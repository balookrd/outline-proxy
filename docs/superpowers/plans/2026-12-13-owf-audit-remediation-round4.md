# План финального закрытия дефектов аудита OWF, клиентов и Control API (Раунд 4)

> **Принцип выполнения:** Строгий TDD (`RED` → подтверждённый `FAILED` → минимальный `GREEN` → верификация). По одной волне за ход с приёмкой диффа и логов RED-фазы между волнами.

## Волна 1: `outline-server` + `mesh_relay`

- [x] **R4-01:** Предотвратить OOM-обход `MAX_PRE_OPEN_BUFFERED_BYTES` (0-байтовые UDP-кадры, `MAX_PRE_OPEN_FRAMES`, сквозной `PreOpenBudget` между фазами).
- [x] **R4-02:** Сохранить `client_fin_received` при кластерном TCP `Resume` (`home → edge`) с обратной совместимостью тега `OwfMeshReply`.
- [x] **R4-03:** Удалять запаркованную сессию на `home` и локально при `ClientReset` / `ProtocolError` / `ResourceLimit` и `OPEN(Resume TCP)` с `initial_data`.
- [x] **R4-04:** Отмена локального `resolve_udp_target` на обрыве клиента, `sink.wait_closed()` в pre-open и ошибка `ProtocolError` на truncated bytes после `FIN`.
- [x] **R4-05:** Закрытие `uplink`-половины `OwfH1Session` (`close_uplink`) и защита от `touch_progress()` капельными `POST` при застрявшем `GET`.
- [x] **R4-06:** `DeviceTracker::remove_user` при `DELETE /control/users/{id}`, конкурентная граница `max_users` и сохранение `device_entry` на `home`.
- [x] **R4-07:** Синхронизация `Config::validate()` с `PATCH /control/config` (`MAX_MESH_REPLAY_BYTES`, `matchit`-символы в `path` и legacy `padded`).

## Волна 2: `outline-transport`, `outline-tun`, `outline-metrics`

- [x] **R4-08:** Dual-stack перебор в `owf_h3` при быстрых ошибках IPv6 (`EAFNOSUPPORT` / `ENETUNREACH` / `ConnectionError::Reset`).
- [x] **R4-09:** Cancel-safety `send_h2_chunk` / `send_chunks`, инкремент `next_seq` после `ready().await` в H1 и `mark_open_sent()` через guard в `OwfTcpWriter`.
- [x] **R4-10:** `ResumeRestoreGuard` при протокольных отказах на UDP Resume + `record_udp_h3_datagram_session(..., "declined")` на resumed H3 UDP.
- [x] **R4-11:** Освобождение `OwfH1FlowLifetime` permit при `retire_for_migration`, порядок `abort_tx` vs `CarrierQueue` в H2 `body_stream` и таймаут/EOF хвостового `Pad` после `FIN` на TCP.
- [x] **R4-12:** Изоляция `DialSource::Probe` от записи в `xhttp_mode_cache`, IP-семейство в `ConnectionKey` пулов H2/H3, гонка `connect_lock` на H2 и `OwfConfigRejected` в `tcp.rs`.
- [x] **R4-13:** TUN TCP `RST` для `OwfServerReset`/`OwfConfigRejected`, `VIRTIO_NET_HDR_GSO_ECN` под `#[cfg(unix)]` и пред-инициализация лейблов в `process.rs`.

## Волна 3: `outline-wire`, `outline-uplink`, `outline-client`

- [x] **R4-14:** Ранняя проверка типа/длины не-`PAD` TLV-кадров по заголовку в `OwfStreamDecoder::decode_inner`.
- [x] **R4-15:** Привязка `(host, port)` в `WarmTcpProbe` и очистка `warm_tcp`/`warm_udp` слотов в `clear_mode_downgrade` и `UplinkManager::shutdown`.
- [x] **R4-16:** Отклонение dot-segments (`/.`, `/..`, `%2e`) в `OwfShareLink::parse` (включая `?path=`).
- [x] **R4-17:** `uplinks_crud`: сопоставление explicit `[REDACTED]` фолбэков, `carrier_downgrade` в `UplinkPayload`, `PATCH` пары `transport + link` и сброс `padding = false`, `percent_decode_str` для `#fragment` и кросс-групповая проверка дубликата `name`.
- [x] **R4-18:** Запрет `padding = false` для OWF в `fallbacks`, жёсткая проверка `%09`/`%0a`/`%0d`/`%00` и `?fp=` в `validate_owf_dial_url`, и `xhttp_h1` submode в `/control/topology`.

## Волна 4: Клиентские приложения (`macOS`, `Windows`, `Android`)

- [x] **R4-19:** `UpdateInstaller.swift`: `resetFromZero: self.resetFromZero` при повторном `didReceive response` и безусловный `truncate(atOffset: 0)` в `case 200:` + `UpdateChecker.swift` + `ServersWindowController.swift`.
- [x] **R4-20:** Стрип UTF-8 BOM `\u{FEFF}` в `DeviceIdStore` на всех 3 платформах + `TcpOnlyConfig` (пробелы вокруг `=`, кавычки/апострофы/комментарии, полное экранирование `escape_toml` на Windows).
- [x] **R4-21:** Валидация `owf://` (`?cookie=`, dot-segments, `?path=/`, `sni`/`host` vs authority, каноничный 43-символьный base64url) на всех 3 платформах + локализация ошибки на Android.
- [x] **R4-22:** Windows (`profile_store.rs` `https://` + `512 KiB`, очистка `%TEMP%` в `commands.rs`, вынос inline `mod tests` из `updater.rs`); Android (`UpdateChecker.kt` `CancellationException`/`Locale.ROOT`/`ETag`, `ConfigFetcher.kt` отсечение HTML).

## Волна 5: `outline-ui`, `access-keys`, санитизация, документация и финальный гейт

- [x] **R4-23:** `outline-ui`: текст `AccessKeysModal.svelte` про VLESS/Xray, блокировка `padding = false` для OWF в `UplinkDrawer.svelte` и валидация `path`/`cookie_name` в `serverConfigForm.ts`.
- [x] **R4-24:** `access-keys`: проверка `server.alpn_has_h3`, разбор `host:port` / IPv6 в `xray_json.py` и `uri.host_short_label` вместо `split(".", 1)[0]`.
- [x] **R4-25:** Полная санитизация публичного репо (`exit-a.example.com` в `cookie.rs`, `tauri.conf.json` → `org.outline.proxy.windows`, `%APPDATA%\OutlineProxy`, парковые имена в тестах/фикстурах).
- [x] **R4-26:** Синхронизация EN/RU документации (`device_id`, `GET /control/devices`, `outline_ss_device_*`, `CHANGELOG`, `access-keys/README.ru.md`) + финальный сквозной CI/E2E-гейт.
