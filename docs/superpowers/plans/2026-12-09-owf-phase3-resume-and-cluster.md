# План реализации `OWF`: Фаза 3 (встроенный TCP и UDP `Resume` по лестнице `owf_h3 ↔ owf_h2 ↔ owf_h1` и кластерный `mesh_relay`)

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Реализовать сквозной кросс-транспортный `Resume` протокола `OWF` по всем ступеням лестницы `owf_h3 ↔ owf_h2 ↔ owf_h1` в любом направлении для TCP-потоков (с симметричной досылкой из `DownlinkRing` / `ClientUpstreamRingBuffer` и защитой `RESUME_TRUNCATED`) и multi-target UDP-сессий (с сохранением внешнего UDP-порта и буферизацией до `32` пакетов / `64 КиБ` на время миграции носителя), а также кластерную привязку `home_affinity` и межсерверную миграцию `shared_resume` через `mesh_relay` (`9443/udp`).

**Architecture:** Все поля возобновления и кластерной привязки передаются исключительно внутри уже существующих TLV-кадров `OPEN` и `OPEN_OK` (`outline_wire::owf::frames`) без HTTP-заголовков `x-outline-*` и без внутрипоточных префиксов `ORSM`/`ORDR`. На сервере `OrphanRegistry` расширяется строго изолированными по `(owner, ParkShape::{OwfTcp, OwfUdp})` вариантами `Parked::OwfTcp` и `Parked::OwfUdp`, по-направленная машина состояний `FIN` / `RESET` / `ShutdownSignal` (`GOAWAY`) паркует сессии только при нештатном обрыве носителя после `OPEN_OK`, а `mesh_relay` получает `MeshProtocol::Owf` (`FLAG_OWF = 0x40`) со сплайсерами `splice_owf_tcp` (TLV `Data`/`Fin`/`Reset` без `PAD`) и `splice_owf_udp` (`addr_flag + [TargetAddr] + payload`), позволяющими `home`-узлу сохранять и повторно парковать апстрим при смерти клиентского носителя на любом `edge`. На клиенте (`outline-transport`, `outline-uplink`, `outline-tun`, `outline-client`) мигрирующий TCP-поток шлёт строго `OPEN(HAS_RESUME)` без `DATA` до получения `OPEN_OK(RESUME_HIT { up_acked, replay_len })`, мигрирующий `SoftSwitch` закрывает старый носитель методом `retire_for_migration()` без отправки `OwfFrame::Fin`, а UDP-клиент хранит `(SessionId, default_target)` в приватном `UdpResumeStore` с прозрачным откатом `RESUME_MISS → Fresh`.

**Tech Stack:** Rust 2024, Tokio, `axum` / `hyper` (HTTP/1.1, HTTP/2), `quinn` + vendored `h3` (HTTP/3, RFC 9297 `DATAGRAM`, кластерный QUIC `mesh` на `9443/udp`), `bytes`, `dashmap`, `parking_lot`.

**Спецификация:** [2026-12-08-owf-framing-design.md](file:///Users/mvmalykh/IdeaProjects/outline-proxy/docs/superpowers/specs/2026-12-08-owf-framing-design.md) (ревизия `v2.5`, разделы §3.3, §5, §7, §9).

---

## Global Constraints

- **Спецификация — единый источник истины:** [2026-12-08-owf-framing-design.md](file:///Users/mvmalykh/IdeaProjects/outline-proxy/docs/superpowers/specs/2026-12-08-owf-framing-design.md) (`v2.5`, §3.3 и §5). Никаких заголовков `x-outline-*` и кадров `ORSM`/`ORDR` на путях `owf`. На мигрирующем TCP-флоу (`HAS_RESUME == 1`) первый буфер клиента содержит строго `[PAD (cover, опц.)] + OPEN + [PAD]` **без `DATA`**; удержание `OPEN_OK` для `HAS_RESUME` и `IS_UDP` равно `0 мс`.
- **Жёсткая изоляция и ограниченные ресурсы (`Bounded resources`):** запись в `OrphanRegistry` подтверждает `RESUME_HIT` только при точном совпадении `(authenticated_user, ParkShape::OwfTcp | ParkShape::OwfUdp)` (никакого перекрёстного захвата между `Ss`/`Vless` и `Owf`, а также между `OwfTcp` и `OwfUdp`); буфер запаркованного UDP ограничен `MAX_PARKED_UDP_PACKETS = 32` и `MAX_PARKED_UDP_BYTES = 65_536` с вытеснением старейших пакетов и счётчиком `outline_ss_orphan_udp_dropped_total`; эффективная ёмкость `DownlinkRing` для `OwfTcp` при `orphan_registry.enabled()` не менее `65_536` байт.
- **По-направленное правило парковки и `GOAWAY`:** взаимный обмен `FIN` в обе стороны или получение/отправка `RESET` закрывает сессию без парковки (`RESET` дополнительно удаляет слот из `OrphanRegistry`); обрыв до отправки `OPEN_OK` никогда не паркует; `END_STREAM` без `FIN`, ошибка чтения/записи носителя и сигнал `ShutdownSignal` (`GOAWAY`) закрывают стрим на уровне транспорта **без** `FIN`/`RESET` и паркуют сессию.
- **Монорепо-инварианты (`AGENTS.md`):** единый `rustls` на `aws-lc-rs` (без `ring`), обращения к vendored-API строго через `*/vendored.rs`, `jemalloc` с 4-КиБ страницами, отсутствие секретов и `SessionId` в INFO/WARN-логах, low-cardinality метрики.
- **Тесты, документация и чистота диска:** все новые тесты — строго в подкаталогах `tests/` рядом с модулем (`<dir>/tests/<name>.rs`), без inline `#[cfg(test)] mod tests {}`. Код, комментарии в `.rs` и git-коммиты — на английском. Двуязычные пары `*.md` и `*.ru.md` обновлять синхронно в одном коммите (термины: «носитель», «гейт»). Перед каждым коммитом проверять `git status --short` и `git diff --cached --name-only`, коммитить через `git commit -m "..." -- <paths>`, после проверок удалять промежуточные debug-артефакты; `git push` и деплой без команды владельца запрещены.

---

## Карта создаваемых и изменяемых файлов

- **Задача 1 (Фаза 3.1 — Серверный `OrphanRegistry` и буфер `ParkedOwfUdp`):**
  - Modify: `bins/outline-server/src/metrics/{registry.rs,mod.rs}` (`orphan_udp_dropped_total`)
  - Create: `bins/outline-server/src/server/resumption/owf_udp_park.rs` (`MAX_PARKED_UDP_PACKETS = 32`, `MAX_PARKED_UDP_BYTES = 65_536`, `ParkedUdpQueue`, `ParkedOwfUdp`, `ActiveOwfUdpState`)
  - Modify: `bins/outline-server/src/server/transport/owf/relay_udp.rs` (`pub(crate) struct UdpSocketPair`, интеграция с `ActiveOwfUdpState`)
  - Modify: `bins/outline-server/src/server/resumption/{mod.rs,parked.rs,registry.rs}` (`ParkedOwfTcp`, `Parked::{OwfTcp, OwfUdp}`, `ParkShape::{OwfTcp, OwfUdp}`, `ParkQuery::LegacyNonOwf`, `take_for_resume_matching`, `remove_if_owned`, `effective_owf_downlink_buffer_bytes`, учёт `OwfTcp` в `refresh_downlink_buf_gauge`)
  - Create: `bins/outline-server/src/server/resumption/tests/owf_park.rs` и Modify: `bins/outline-server/src/server/resumption/tests/registry.rs`
- **Задача 2 (Фаза 3.2 — Серверные `owf/relay_tcp.rs`, `owf/relay_udp.rs` и `ShutdownSignal` / `GOAWAY`):**
  - Modify: `bins/outline-server/src/server/{state.rs,services.rs,mod.rs,shutdown.rs}` (`ShutdownSignal::never()`, хранение и раздача `services.shutdown_signal()`)
  - Modify: `bins/outline-server/src/server/transport/owf/relay_tcp.rs` (выдача `issued_session`, `OwfOpenMode::Resume` с `0 мс` hold, `RESUME_HIT` + `replay_len` байт / `RESUME_TRUNCATED`, раздельное ведение `client_fin_received` и `server_fin_sent`, `reserve_park` при обрыве носителя и при `shutdown.cancelled()`)
  - Modify: `bins/outline-server/src/server/transport/owf/relay_udp.rs` (выдача `issued_session`, `OwfOpenMode::Resume` с мгновенным дренажом `ParkedOwfUdp`, парковка при обрыве носителя и `shutdown.cancelled()`)
  - Test: `bins/outline-server/src/server/tests/owf.rs`
- **Задача 3 (Фаза 3.3 — Кластерный `mesh_relay` для `OWF`: `home_affinity` и cross-node TCP/UDP `resume`):**
  - Modify: `bins/outline-server/src/server/cluster/mesh/{frame.rs,mod.rs}` (`FLAG_OWF = 0x40`, `MeshProtocol::Owf`, `MeshShape::{OwfTcp, OwfUdp}`, `FreshSessionKind::{OwfTcp, OwfUdp}`, `OwfMeshReply`)
  - Create: `bins/outline-server/src/server/transport/mesh_relay/splice_owf_tcp.rs` (`splice_owf_tcp_edge`, `splice_owf_tcp_home`)
  - Create: `bins/outline-server/src/server/transport/mesh_relay/splice_owf_udp.rs` (`splice_owf_udp_edge`, `splice_owf_udp_home`)
  - Modify: `bins/outline-server/src/server/transport/mesh_relay/{mod.rs,edge.rs,home.rs}` и `bins/outline-server/src/server/transport/owf/{relay_tcp.rs,relay_udp.rs}`
  - Test: `bins/outline-server/src/server/transport/mesh_relay/tests/mod.rs` (и новый `owf_mesh.rs`)
- **Задача 4 (Фаза 3.4 — Клиентский `OWF` TCP `Resume`, `retire_for_migration` и `home_affinity`):**
  - Modify: `crates/outline-transport/src/owf/{tcp.rs,h1.rs}` и `crates/outline-transport/src/tcp_transport/mod.rs` (`OwfDialOptions::{resume, on_session_id}`, `issued_session_id`, `retire_for_migration`, `consume_ack_prefix_with_timeout`, `consume_downlink_replay_with_timeout` с `DownlinkReplayOutcome::Truncated` и сохранением хвоста живых данных)
  - Modify: `crates/outline-uplink/src/manager/standby/mod.rs` (`connect_owf_tcp_on_wire` с `resume_capable: true` и `home_affinity`, новый `connect_owf_tcp_migrate_on_wire`)
  - Modify: `crates/outline-tun/src/tcp/engine/{connect.rs,tasks/upstream/reader.rs,tasks/upstream/migrate.rs}` (фиксация `issued_session_id`, `retire_for_migration` на `SoftSwitch`, миграция `UplinkTransport::Owf`)
  - Modify: `bins/outline-client/src/proxy/tcp/{failover.rs,connect/mod.rs,connect/first_chunk.rs,connect/replay.rs,connect/pinned_relay.rs}` (фиксация `issued_session_id`, засев `chunk-0` `replay` в `ClientUpstreamRingBuffer`, чтение downlink-реплея перед отправкой uplink-реплея, `retire_for_migration` на `SoftSwitch`, включение `UplinkTransport::Owf`)
  - Test: `crates/outline-transport/src/owf/tests/mod.rs`, `crates/outline-tun/src/tcp/engine/tests/migrate.rs`, `bins/outline-client/src/proxy/tcp/connect/tests/pinned_relay.rs`
- **Задача 5 (Фаза 3.5 — Клиентский `OWF` UDP `Resume` и `soft_switch`):**
  - Modify: `crates/outline-transport/src/resumption.rs` (`OwfUdpResumeEntry`, `ResumeCache::{load_owf_udp, store_owf_udp, forget_owf_udp}`, `global_owf_udp_resume_cache`, `UdpResumeStore::owf`, учёт в `holds_any_id`)
  - Modify: `crates/outline-transport/src/owf/udp.rs` и `crates/outline-transport/src/udp_transport.rs` (`retire_for_migration`, рукопожатие `OPEN(Resume)` в `connect_owf_udp` с прозрачным откатом `ResumeMiss → Fresh`)
  - Modify: `crates/outline-uplink/src/manager/standby/mod.rs`, `bins/outline-client/src/proxy/udp/transport.rs`, `crates/outline-tun/src/udp/lifecycle.rs` (проброс `resume_store` + `resume_key` + `home_affinity`, замена `close()` на `retire_for_migration()` в `SoftSwitch`)
  - Test: `crates/outline-transport/src/tests/resumption.rs`, `crates/outline-transport/src/owf/tests/mod.rs`, `crates/outline-tun/src/udp/tests/soft_switch.rs`
- **Задача 6 (Фаза 3.6 — E2E-тесты реальных бинарей `e2e_owf_resume.rs`):**
  - Create: `bins/outline-client/tests/e2e_owf_resume.rs` (TCP cross-transport `h3 ↔ h2 ↔ h1` + `FIN` без ложной парковки, `RESUME_TRUNCATED`, UDP cross-transport `resume` с сохранением внешнего порта и доставкой буферизованных `32 pkt / 64 КиБ`, кластерный `node-a ↔ node-b` `shared_resume` + `home_affinity` + изоляция `user_id`)
- **Задача 7 (Фаза 3.7 — Двуязычная документация EN/RU, полный CI-гейт, проверка Linux в Docker и очистка debug-артефактов):**
  - Modify: `AGENTS.md`, `README.md`, `README.ru.md`, `bins/outline-server/README.md`, `bins/outline-server/README.ru.md`, `bins/outline-client/README.md`, `bins/outline-client/README.ru.md`, `bins/outline-server/docs/SESSION-RESUMPTION.md`, `bins/outline-server/docs/SESSION-RESUMPTION.ru.md`, `docs/CLUSTER.md`, `docs/CLUSTER.ru.md`

---

### Задача 1 (Фаза 3.1): Серверный `OrphanRegistry` для `OwfTcp` и `OwfUdp`, буфер `ParkedOwfUdp` (`32 pkt / 64 КиБ`) и метрика `orphan_udp_dropped_total`

**Files:**
- Modify: `bins/outline-server/src/metrics/registry.rs`
- Modify: `bins/outline-server/src/metrics/mod.rs`
- Create: `bins/outline-server/src/server/resumption/owf_udp_park.rs`
- Modify: `bins/outline-server/src/server/transport/owf/relay_udp.rs:70-120`
- Modify: `bins/outline-server/src/server/resumption/parked.rs`
- Modify: `bins/outline-server/src/server/resumption/registry.rs`
- Modify: `bins/outline-server/src/server/resumption/mod.rs`
- Create: `bins/outline-server/src/server/resumption/tests/owf_park.rs`
- Modify: `bins/outline-server/src/server/resumption/tests/registry.rs`

**Interfaces:**
- Consumes: `DownlinkRing` (`bins/outline-server/src/server/resumption/downlink_ring.rs`), `NatSessionSlotGuard` (`bins/outline-server/src/server/nat/table.rs`), `TcpUpstreamGuard` / `PerUserCounters` (`bins/outline-server/src/metrics/mod.rs`).
- Produces:
  - `pub(crate) const MAX_PARKED_UDP_PACKETS: usize = 32;` и `pub(crate) const MAX_PARKED_UDP_BYTES: usize = 65_536;`
  - `pub(crate) struct ParkedOwfTcp` (`read_half`, `write_half`, `up_acked: u64`, `downlink_ring: DownlinkRing`, `client_fin_received: bool`, `target_host: Arc<str>`, `user_counters: Arc<PerUserCounters>`, `upstream_guard: TcpUpstreamGuard`)
  - `pub(crate) struct ParkedOwfUdp` с `pub(crate) fn spawn_parked(...) -> Self` и `pub(crate) async fn into_active(self) -> ActiveOwfUdpState`
  - `Parked::OwfTcp(ParkedOwfTcp)` (`kind() == "owf_tcp"`), `Parked::OwfUdp(ParkedOwfUdp)` (`kind() == "owf_udp"`)
  - `ParkShape::{OwfTcp, OwfUdp}`, `ParkQuery::LegacyNonOwf`
  - `OrphanRegistry::take_for_resume_matching(&self, id: SessionId, authenticated_user: &str, query: ParkQuery) -> ResumeOutcome`
  - `OrphanRegistry::remove_if_owned(&self, id: SessionId, authenticated_user: &str) -> bool`
  - `OrphanRegistry::effective_owf_downlink_buffer_bytes(&self) -> usize`
  - `Metrics::record_orphan_udp_dropped(&self, count: u64)` и `Metrics::orphan_udp_dropped(&self) -> u64`

- [ ] **Шаг 1: Написать падающие unit-тесты на изоляцию `(owner, ParkShape)` и буфер `ParkedOwfUdp` (`32 pkt / 64 КиБ`)**

Создать `bins/outline-server/src/server/resumption/tests/owf_park.rs` и подключить его в `bins/outline-server/src/server/resumption/mod.rs` (`#[cfg(test)] #[path = "tests/owf_park.rs"] mod owf_park_tests;`):

```rust
use std::{net::SocketAddr, sync::Arc, time::Duration};

use bytes::Bytes;
use tokio::{net::TcpListener, sync::mpsc};

use crate::{
    metrics::Metrics,
    server::{
        nat::NatTable,
        resumption::{
            ActiveOwfUdpState, MAX_PARKED_UDP_BYTES, MAX_PARKED_UDP_PACKETS, OrphanRegistry,
            ParkQuery, ParkShape, Parked, ParkedOwfTcp, ParkedOwfUdp, ResumptionConfig,
            ResumeMiss, ResumeOutcome, downlink_ring::DownlinkRing,
        },
        transport::owf::relay_udp::UdpSocketPair,
    },
};

fn test_registry() -> (Arc<Metrics>, OrphanRegistry) {
    let metrics = Arc::new(Metrics::new());
    let mut cfg = ResumptionConfig::defaults_disabled();
    cfg.enabled = true;
    cfg.downlink_buffer_bytes = 0; // verify OWF still gets >= 64 KiB effective buffer
    let reg = OrphanRegistry::new(cfg, Arc::clone(&metrics));
    (metrics, reg)
}

#[tokio::test]
async fn owf_tcp_park_enforces_owner_and_shape_isolation_and_reset_removal() {
    let (_metrics, reg) = test_registry();
    assert_eq!(reg.effective_owf_downlink_buffer_bytes(), 65_536);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client_fut = tokio::net::TcpStream::connect(addr);
    let (stream, _) = tokio::join!(client_fut, listener.accept());
    let (read_half, write_half) = stream.unwrap().into_split();

    let mut ring = DownlinkRing::new(reg.effective_owf_downlink_buffer_bytes());
    ring.record(b"hello-owf");

    let metrics = Arc::new(Metrics::new());
    let id = reg.mint_session_id();
    reg.park(
        id,
        Arc::from("alice"),
        Parked::OwfTcp(ParkedOwfTcp {
            read_half,
            write_half,
            up_acked: 42,
            downlink_ring: ring,
            client_fin_received: false,
            target_host: Arc::from("example.com:443"),
            user_counters: metrics.user_counters("alice"),
            upstream_guard: metrics.open_tcp_upstream(),
        }),
    );

    // Legacy SS/VLESS take_for_resume MUST NOT consume an OWF park.
    assert!(matches!(
        reg.take_for_resume(id, "alice").await,
        ResumeOutcome::Miss(ResumeMiss::Unknown)
    ));
    // OWF UDP query MUST NOT consume an OWF TCP park.
    assert!(matches!(
        reg.take_for_resume_matching(id, "alice", ParkQuery::Exact(ParkShape::OwfUdp))
            .await,
        ResumeOutcome::Miss(ResumeMiss::Unknown)
    ));
    // Wrong user MUST NOT consume alice's OWF TCP park.
    assert!(matches!(
        reg.take_for_resume_matching(id, "bob", ParkQuery::Exact(ParkShape::OwfTcp))
            .await,
        ResumeOutcome::Miss(ResumeMiss::OwnerMismatch)
    ));
    // Wrong user RESET removal MUST fail cleanly without evicting alice's park.
    assert!(!reg.remove_if_owned(id, "bob"));

    // Rightful owner + Exact(ParkShape::OwfTcp) succeeds.
    match reg
        .take_for_resume_matching(id, "alice", ParkQuery::Exact(ParkShape::OwfTcp))
        .await
    {
        ResumeOutcome::Hit(Parked::OwfTcp(parked)) => assert_eq!(parked.up_acked, 42),
        _ => panic!("expected OwfTcp hit"),
    }
}

#[tokio::test]
async fn parked_owf_udp_caps_at_32_packets_and_64kib_evicting_oldest() {
    let (metrics, reg) = test_registry();
    let nat = NatTable::new(Duration::from_secs(60), 64, 16, Arc::clone(&metrics));
    let guard = nat.reserve_user_slot("alice").unwrap();
    let (tx, rx) = mpsc::channel(128);
    let sockets = UdpSocketPair::new_empty(tx.clone(), None, None);
    let peer: SocketAddr = "127.0.0.1:5353".parse().unwrap();

    let id = reg.mint_session_id();
    let parked = ParkedOwfUdp::spawn_parked(
        sockets,
        rx,
        guard,
        peer,
        Arc::clone(&metrics),
    );
    reg.park(id, Arc::from("alice"), Parked::OwfUdp(parked));

    // Push 35 small packets -> 3 oldest must be evicted (cap = 32 packets).
    for seq in 0u32..35 {
        tx.send((peer, Bytes::copy_from_slice(&seq.to_be_bytes())))
            .await
            .unwrap();
    }
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    let hit = match reg
        .take_for_resume_matching(id, "alice", ParkQuery::Exact(ParkShape::OwfUdp))
        .await
    {
        ResumeOutcome::Hit(Parked::OwfUdp(p)) => p,
        _ => panic!("expected OwfUdp hit"),
    };
    let ActiveOwfUdpState {
        queued_packets,
        mut rx_upstream,
        sockets,
        nat_slot_guard,
        default_resolved,
    } = hit.into_active().await;
    assert_eq!(queued_packets.len(), MAX_PARKED_UDP_PACKETS);
    assert_eq!(&queued_packets[0].1[..], &3u32.to_be_bytes());
    assert_eq!(&queued_packets[31].1[..], &34u32.to_be_bytes());
    assert_eq!(metrics.orphan_udp_dropped(), 3);

    // Re-park and push two 40 KiB packets -> first 40 KiB evicted to stay <= 65_536 B.
    let id2 = reg.mint_session_id();
    let parked2 = ParkedOwfUdp::spawn_parked(
        sockets,
        rx_upstream,
        nat_slot_guard,
        default_resolved,
        Arc::clone(&metrics),
    );
    reg.park(id2, Arc::from("alice"), Parked::OwfUdp(parked2));
    tx.send((peer, Bytes::from(vec![0xAA; 40_000]))).await.unwrap();
    tx.send((peer, Bytes::from(vec![0xBB; 40_000]))).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    let hit2 = match reg
        .take_for_resume_matching(id2, "alice", ParkQuery::Exact(ParkShape::OwfUdp))
        .await
    {
        ResumeOutcome::Hit(Parked::OwfUdp(p)) => p,
        _ => panic!("expected OwfUdp hit"),
    };
    let active2 = hit2.into_active().await;
    let total_bytes: usize = active2.queued_packets.iter().map(|(_, b)| b.len()).sum();
    assert!(total_bytes <= MAX_PARKED_UDP_BYTES);
    assert_eq!(active2.queued_packets.len(), 1);
    assert_eq!(active2.queued_packets[0].1[0], 0xBB);
    assert_eq!(metrics.orphan_udp_dropped(), 4);
    rx_upstream = active2.rx_upstream;
    drop(rx_upstream);
}
```

- [ ] **Шаг 2: Запустить тест и убедиться, что он не компилируется**

Run: `cargo test -p outline-server owf_park`
Expected: FAIL (`unresolved import` для `ParkedOwfTcp`, `ParkedOwfUdp`, `take_for_resume_matching`, `orphan_udp_dropped`).

- [ ] **Шаг 3: Реализовать метрику `orphan_udp_dropped_total`, `ParkedOwfUdp`, `ParkedOwfTcp` и shape-gated `OrphanRegistry`**

1. В `bins/outline-server/src/metrics/registry.rs` и `bins/outline-server/src/metrics/mod.rs` добавить Prometheus-счётчик `outline_ss_orphan_udp_dropped_total` (`Counter` в секции orphan/resumption метрик):

```rust
// In Metrics:
pub(crate) fn record_orphan_udp_dropped(&self, count: u64) {
    if count > 0 {
        self.orphan_udp_dropped.inc_by(count);
    }
}

#[cfg(test)]
pub(crate) fn orphan_udp_dropped(&self) -> u64 {
    self.orphan_udp_dropped.get()
}
```

2. В `bins/outline-server/src/server/transport/owf/relay_udp.rs` сделать `pub(crate) struct UdpSocketPair` и добавить конструктор `pub(crate) fn new_empty(...) -> Self`:

```rust
pub(crate) struct UdpSocketPair {
    v4: Option<(Arc<UdpSocket>, AbortOnDrop<()>)>,
    v6: Option<(Arc<UdpSocket>, AbortOnDrop<()>)>,
    tx_upstream: mpsc::Sender<(SocketAddr, Bytes)>,
    fwmark: Option<u32>,
    outbound_ipv6: Option<Arc<OutboundIpv6>>,
}

impl UdpSocketPair {
    pub(crate) fn new_empty(
        tx_upstream: mpsc::Sender<(SocketAddr, Bytes)>,
        fwmark: Option<u32>,
        outbound_ipv6: Option<Arc<OutboundIpv6>>,
    ) -> Self {
        Self {
            v4: None,
            v6: None,
            tx_upstream,
            fwmark,
            outbound_ipv6,
        }
    }
}
```

3. Создать `bins/outline-server/src/server/resumption/owf_udp_park.rs`:

```rust
//! Parked OWF multi-target UDP session with bounded packet buffering (32 pkt / 64 KiB).

use std::{collections::VecDeque, net::SocketAddr, sync::Arc};

use bytes::Bytes;
use outline_net::task::AbortOnDrop;
use tokio::sync::{mpsc, oneshot};

use crate::{
    metrics::Metrics,
    server::{nat::NatSessionSlotGuard, transport::owf::relay_udp::UdpSocketPair},
};

pub(crate) const MAX_PARKED_UDP_PACKETS: usize = 32;
pub(crate) const MAX_PARKED_UDP_BYTES: usize = 65_536;

struct ParkedUdpQueue {
    packets: VecDeque<(SocketAddr, Bytes)>,
    total_bytes: usize,
}

impl ParkedUdpQueue {
    fn new() -> Self {
        Self {
            packets: VecDeque::with_capacity(MAX_PARKED_UDP_PACKETS),
            total_bytes: 0,
        }
    }

    /// Appends `(from, pkt)`, evicting oldest entries until both caps hold.
    /// Returns the number of evicted/dropped packets.
    fn push(&mut self, from: SocketAddr, pkt: Bytes) -> u64 {
        if pkt.len() > MAX_PARKED_UDP_BYTES {
            return 1;
        }
        let mut dropped = 0u64;
        while self.packets.len() >= MAX_PARKED_UDP_PACKETS
            || self.total_bytes + pkt.len() > MAX_PARKED_UDP_BYTES
        {
            let Some((_, old)) = self.packets.pop_front() else {
                break;
            };
            self.total_bytes -= old.len();
            dropped += 1;
        }
        self.total_bytes += pkt.len();
        self.packets.push_back((from, pkt));
        dropped
    }
}

pub(crate) struct ActiveOwfUdpState {
    pub(crate) queued_packets: VecDeque<(SocketAddr, Bytes)>,
    pub(crate) rx_upstream: mpsc::Receiver<(SocketAddr, Bytes)>,
    pub(crate) sockets: UdpSocketPair,
    pub(crate) nat_slot_guard: NatSessionSlotGuard,
    pub(crate) default_resolved: SocketAddr,
}

type CollectorHarvest = (
    VecDeque<(SocketAddr, Bytes)>,
    mpsc::Receiver<(SocketAddr, Bytes)>,
);

pub(crate) struct ParkedOwfUdp {
    sockets: UdpSocketPair,
    nat_slot_guard: NatSessionSlotGuard,
    default_resolved: SocketAddr,
    stop_tx: oneshot::Sender<()>,
    harvest_rx: oneshot::Receiver<CollectorHarvest>,
    _collector_task: AbortOnDrop<()>,
}

impl ParkedOwfUdp {
    pub(crate) fn spawn_parked(
        sockets: UdpSocketPair,
        mut rx_upstream: mpsc::Receiver<(SocketAddr, Bytes)>,
        nat_slot_guard: NatSessionSlotGuard,
        default_resolved: SocketAddr,
        metrics: Arc<Metrics>,
    ) -> Self {
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let (harvest_tx, harvest_rx) = oneshot::channel::<CollectorHarvest>();
        let handle = tokio::spawn(async move {
            let mut queue = ParkedUdpQueue::new();
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    maybe_pkt = rx_upstream.recv() => {
                        match maybe_pkt {
                            Some((from, pkt)) => {
                                let dropped = queue.push(from, pkt);
                                metrics.record_orphan_udp_dropped(dropped);
                            }
                            None => break,
                        }
                    }
                }
            }
            while let Ok((from, pkt)) = rx_upstream.try_recv() {
                let dropped = queue.push(from, pkt);
                metrics.record_orphan_udp_dropped(dropped);
            }
            let _ = harvest_tx.send((queue.packets, rx_upstream));
        });
        Self {
            sockets,
            nat_slot_guard,
            default_resolved,
            stop_tx,
            harvest_rx,
            _collector_task: AbortOnDrop::new(handle),
        }
    }

    pub(crate) async fn into_active(self) -> ActiveOwfUdpState {
        let Self {
            sockets,
            nat_slot_guard,
            default_resolved,
            stop_tx,
            harvest_rx,
            _collector_task,
        } = self;
        let _ = stop_tx.send(());
        let (queued_packets, rx_upstream) = harvest_rx
            .await
            .expect("ParkedOwfUdp collector task always delivers rx_upstream before exit");
        drop(_collector_task);
        ActiveOwfUdpState {
            queued_packets,
            rx_upstream,
            sockets,
            nat_slot_guard,
            default_resolved,
        }
    }
}
```

4. В `bins/outline-server/src/server/resumption/parked.rs` добавить `ParkedOwfTcp` и варианты `Parked::{OwfTcp, OwfUdp}`:

```rust
pub(crate) struct ParkedOwfTcp {
    pub(crate) read_half: OwnedReadHalf,
    pub(crate) write_half: OwnedWriteHalf,
    pub(crate) up_acked: u64,
    pub(crate) downlink_ring: DownlinkRing,
    pub(crate) client_fin_received: bool,
    pub(crate) target_host: Arc<str>,
    pub(crate) user_counters: Arc<PerUserCounters>,
    pub(crate) upstream_guard: TcpUpstreamGuard,
}
```

Обновить `Parked::kind(&self)` (`Self::OwfTcp(_) => "owf_tcp"`, `Self::OwfUdp(_) => "owf_udp"`) и `Parked::all_kinds()` (`&["tcp", "vless_udp_single", "vless_mux", "ss_udp_stream", "owf_tcp", "owf_udp"]`).

5. В `bins/outline-server/src/server/resumption/registry.rs`:
   - добавить `ParkShape::OwfTcp` и `ParkShape::OwfUdp`, обновить `ParkShape::of`:
     ```rust
     Parked::OwfTcp(_) => ParkShape::OwfTcp,
     Parked::OwfUdp(_) => ParkShape::OwfUdp,
     ```
   - добавить `ParkQuery::LegacyNonOwf` (`matches!(shape, ParkShape::Stream | ParkShape::Datagram | ParkShape::VlessUdpSingle | ParkShape::VlessMux)`);
   - в расчёте TTL внутри `park()` использовать `self.config.orphan_ttl_tcp` для `Parked::OwfTcp(_)` и `self.config.orphan_ttl_udp` для `Parked::OwfUdp(_)`; в `refresh_downlink_buf_gauge` учитывать `Parked::OwfTcp(t) => t.downlink_ring.buffered_bytes()`;
   - добавить `pub(crate) fn effective_owf_downlink_buffer_bytes(&self) -> usize` (`if self.enabled() { self.config.downlink_buffer_bytes.max(65_536) } else { 0 }`);
   - реализовать `take_for_resume_matching(&self, id: SessionId, authenticated_user: &str, query: ParkQuery) -> ResumeOutcome` (а старый `take_for_resume` делегировать в `self.take_for_resume_matching(id, authenticated_user, ParkQuery::LegacyNonOwf).await`), где `try_take_committed` проверяет `!query.admits(ParkShape::of(&entry_ref.parked))` **после** проверки TTL/owner и при несовпадении возвращает `Some(ResumeOutcome::Miss(ResumeMiss::Unknown))` **не удаляя** запись из `by_id` (с инкрементом `record_orphan_resume_miss("unknown")`);
   - добавить `pub(crate) fn remove_if_owned(&self, id: SessionId, authenticated_user: &str) -> bool`, удаляющий запись из `by_id` и `per_user` с `record_orphan_evicted(kind, "client_reset")` и обновлением гейджей только если `e.owner.as_ref() == authenticated_user`.

- [ ] **Шаг 4: Прогнать тесты `resumption` и закоммитить**

Run:
```bash
cargo test -p outline-server resumption && cargo clippy -p outline-server --all-targets --no-deps -- -D warnings
git status --short
git add bins/outline-server/src/metrics/ bins/outline-server/src/server/resumption/ bins/outline-server/src/server/transport/owf/relay_udp.rs
git diff --cached --name-only
git commit -m "feat(server): add OWF TCP/UDP parked states and shape-isolated OrphanRegistry" -- \
  bins/outline-server/src/metrics/ \
  bins/outline-server/src/server/resumption/ \
  bins/outline-server/src/server/transport/owf/relay_udp.rs
```

---

### Задача 2 (Фаза 3.2): Серверные `owf/relay_tcp.rs`, `owf/relay_udp.rs` и `ShutdownSignal` / `GOAWAY` (выдача `SessionId`, `RESUME_HIT`, `RESUME_TRUNCATED` и по-направленное правило парковки)

**Files:**
- Modify: `bins/outline-server/src/server/shutdown.rs`
- Modify: `bins/outline-server/src/server/state.rs`
- Modify: `bins/outline-server/src/server/services.rs`
- Modify: `bins/outline-server/src/server/mod.rs`
- Modify: `bins/outline-server/src/server/transport/owf/relay_tcp.rs`
- Modify: `bins/outline-server/src/server/transport/owf/relay_udp.rs`
- Test: `bins/outline-server/src/server/tests/owf.rs`

**Interfaces:**
- Consumes: `OrphanRegistry::{mint_session_id, reserve_park, park, take_for_resume_matching, remove_if_owned, effective_owf_downlink_buffer_bytes}`, `ParkedOwfTcp`, `ParkedOwfUdp`, `ActiveOwfUdpState`, `OwfOpenMode`, `OwfOpenOk`, `OwfOpenStatus`, `OwfResumeHit`.
- Produces:
  - `ShutdownSignal::never() -> Self`
  - `Services::set_shutdown_signal(&self, signal: ShutdownSignal)` и `Services::shutdown_signal(&self) -> ShutdownSignal`
  - Полный серверный жизненный цикл TCP и UDP `Resume` в `run_owf_session` и `run_owf_udp_session` (пока для локального узла; кластерный перехват подключается в Задаче 3 через чёткие хуки `try_handle_cluster_owf_tcp` / `try_handle_cluster_owf_udp`).

- [ ] **Шаг 1: Написать падающие интеграционные тесты серверного `OWF` TCP и UDP `Resume`, half-close и `ShutdownSignal`**

В `bins/outline-server/src/server/tests/owf.rs` добавить тесты:
1. `owf_tcp_resume_across_h3_h2_h1_replays_exact_bytes_and_mutual_fin_does_not_park`:
   - включить `resumption.enabled = true` в тестовом `Services`;
   - клиент открывает TCP-стрим на `owf_h2` с `resume_capable: true`, получает `OPEN_OK` с `issued_session = Some(id1)` и первые `512 Б` от локального TCP-сервера, отправляет `300 Б` в цель и обрывает H2 request body **без** `OwfFrame::Fin`;
   - пока клиент «в полёте», локальный TCP-сервер досылает ещё `700 Б` в принятый сокет;
   - клиент переоткрывает поток по **`owf_h1`** (`GET /<sid>` + `POST /0` с `OwfOpenMode::Resume { is_udp: false, dgram_capable: false, session_id: id1, down_acked: 256 }` без `DATA`), получает `OPEN_OK` с `OwfResumeHit::Tcp { up_acked: 300, replay_len: 956 }` (`256` уже подтверждённых байт пропущены, `256` старых + `700` новых отданы реплеем!) и новым `issued_session = Some(id2)`, затем обе стороны обмениваются `OwfFrame::Fin`;
   - проверить, что после взаимного обмена `FIN` попытка `Resume(id2)` возвращает `OwfOpenStatus::ResumeMiss` (сессия НЕ была запаркована!).
2. `owf_tcp_resume_truncated_closes_upstream_and_increments_metric`:
   - сервер с `downlink_buffer_bytes = 65_536`; после обрыва носителя цель пишет `100_000 Б` в сокет;
   - клиент присылает `OPEN(Resume { session_id, down_acked: 0 })`;
   - сервер отвечает `OPEN_OK { status: OwfOpenStatus::ResumeTruncated, .. } + PAD + END_STREAM` и закрывает апстрим-сокет цели (цель видит EOF).
3. `owf_tcp_reset_evicts_any_session_and_shutdown_signal_parks_without_fin_or_reset`:
   - активный поток на `owf_h2` получает срабатывание `ShutdownSignal`: стрим тела ответа закрывается **без** кадров `OwfFrame::Fin` и `OwfFrame::Reset`, а `Parked::OwfTcp` оказывается в `services.orphan_registry` и успешно подхватывается на новом потоке; затем клиент шлёт `OwfFrame::Reset(OwfResetCode::Abort)` — сессия не паркуется.
4. `owf_udp_resume_preserves_source_port_and_drains_buffered_packets`:
   - клиент открывает UDP-сессию на `owf_h2` (`resume_capable: true`), шлёт пакет локальному UDP-эхо-серверу (тот фиксирует `peer_port_1`), получает `OPEN_OK` с `issued_session = Some(uid1)` и первый ответ, после чего обрывает стрим без `FIN`;
   - во время парковки локальный UDP-сервер шлёт `5` пакетов обратно на `peer_port_1`;
   - клиент открывает `owf_h1` с `OwfOpenMode::Resume { is_udp: true, dgram_capable: false, session_id: uid1, down_acked: 0 }`, немедленно получает `OPEN_OK(RESUME_HIT)` + все `5` буферизованных пакетов и отправляет ещё один пакет — локальный UDP-сервер видит **тот же самый** `peer_port_1`!

- [ ] **Шаг 2: Запустить новые тесты и убедиться, что они падают**

Run: `cargo test -p outline-server owf_tcp_resume`
Expected: FAIL (`ResumeMiss` возвращается на любой `OwfOpenMode::Resume`, так как `relay_tcp.rs` пока отвечает `ResumeMiss` на все `Resume`).

- [ ] **Шаг 3: Прокинуть `ShutdownSignal` в `Services` и реализовать полный цикл `Resume` + парковки в `relay_tcp.rs` и `relay_udp.rs`**

1. В `bins/outline-server/src/server/shutdown.rs` добавить конструктор для тестовых окружений:

```rust
impl ShutdownSignal {
    pub(crate) fn never() -> Self {
        let (_tx, rx) = tokio::sync::watch::channel(false);
        // Leak or keep sender inside an Arc on ShutdownSignal if watch::Receiver wakes on drop;
        // simplest: store `_never_guard: Option<Arc<tokio::sync::watch::Sender<bool>>>` on ShutdownSignal.
        Self::new_never()
    }
}
```
(Хранить `never_tx: Option<Arc<watch::Sender<bool>>>` внутри `ShutdownSignal`, чтобы `never().cancelled()` никогда не завершался от дропа `Sender`.)
В `Services` (`bins/outline-server/src/server/state.rs`) добавить поле `shutdown: std::sync::OnceLock<ShutdownSignal>`, методы `pub(crate) fn set_shutdown_signal(&self, s: ShutdownSignal)` и `pub(crate) fn shutdown_signal(&self) -> ShutdownSignal` (`self.shutdown.get().cloned().unwrap_or_else(ShutdownSignal::never)`), и вызывать `services.set_shutdown_signal(shutdown.clone())` при старте сервера в `bins/outline-server/src/server/mod.rs`.

2. В `bins/outline-server/src/server/transport/owf/relay_tcp.rs`:
   - при `OwfOpenMode::Fresh { is_udp: false, resume_capable, target, .. }`:
     * после успешного `connect_tcp_target` минтить `let active_session_id = (resume_capable && services.orphan_registry.enabled()).then(|| services.orphan_registry.mint_session_id());`;
     * создавать `let mut downlink_ring = DownlinkRing::new(if active_session_id.is_some() { services.orphan_registry.effective_owf_downlink_buffer_bytes() } else { 0 });`;
     * передавать `issued_session: active_session_id` в `OwfOpenOk`; каждый байт `DATA`, записанный в `tcp_write`, прибавлять к `up_acked: u64` (включая `initial_data` до `OPEN_OK`!); каждый байт `DATA`, отправленный клиенту (включая первый чанк, склеенный с `OPEN_OK`!), записывать в `downlink_ring.record(&chunk)` **до** `sink.send_bytes(...)` (чтобы байты, потерянные в сокете при обрыве `send_bytes`, гарантированно были в кольце реплея!);
   - при `OwfOpenMode::Resume { is_udp: false, session_id, down_acked, .. }`:
     * вызвать `services.orphan_registry.take_for_resume_matching(session_id, &user.id, ParkQuery::Exact(ParkShape::OwfTcp)).await`;
     * при `ResumeOutcome::Miss(_)` — `let _ = send_open_error_and_finish(&mut sink, protocol, OwfOpenStatus::ResumeMiss).await; return;`;
     * при `ResumeOutcome::Hit(Parked::OwfTcp(mut parked))`:
       ```rust
       let replay_bytes: Bytes = match parked.downlink_ring.slice_from(down_acked) {
           ReplayOutcome::Empty => Bytes::new(),
           ReplayOutcome::Slice(vec) => Bytes::from(vec),
           ReplayOutcome::Truncated { reason } => {
               services.metrics.record_orphan_downlink_replay_truncated(
                   "owf",
                   reason.as_str(),
                   protocol.as_str(),
               );
               drop(parked);
               let _ = send_open_error_and_finish(
                   &mut sink,
                   protocol,
                   OwfOpenStatus::ResumeTruncated,
               )
               .await;
               return;
           }
           ReplayOutcome::OffsetAhead => {
               services.metrics.record_orphan_downlink_replay_truncated(
                   "owf",
                   "offset_ahead",
                   protocol.as_str(),
               );
               drop(parked);
               let _ = send_open_error_and_finish(
                   &mut sink,
                   protocol,
                   OwfOpenStatus::ResumeTruncated,
               )
               .await;
               return;
           }
       };
       let next_session_id = services
           .orphan_registry
           .enabled()
           .then(|| services.orphan_registry.mint_session_id());
       let open_ok = OwfOpenOk {
           status: OwfOpenStatus::Ok,
           issued_session: next_session_id,
           resume_hit: Some(OwfResumeHit::Tcp {
               up_acked: parked.up_acked,
               replay_len: replay_bytes.len() as u64,
           }),
           dgram_ok: false,
       };
       // 0 ms hold: send OPEN_OK + replay DATA chunks + PAD immediately!
       if send_open_ok_with_optional_data(&mut sink, protocol, &mut shaper, &open_ok, &replay_bytes)
           .await
           .is_err()
       {
           // Carrier died while emitting OPEN_OK/replay: re-park under next_session_id if minted!
           if let Some(id) = next_session_id {
               services.orphan_registry.park(id, Arc::clone(&user.id), Parked::OwfTcp(parked));
           }
           return;
       }
       ```
       После этого войти в общий двусторонний `select!` с `tcp_read = parked.read_half`, `tcp_write = parked.write_half`, `up_acked = parked.up_acked`, `downlink_ring = parked.downlink_ring`, `client_fin_received = parked.client_fin_received` и `active_session_id = next_session_id`;
   - в основном цикле `select!` в `relay_tcp.rs` реализовать точное по-направленное правило:
     ```rust
     enum TcpRelayExit {
         CleanMutualFin,
         AbortedOrReset,
         CarrierBroken,
         ServerShutdown,
     }
     ```
     * `client_fin_received: bool` и `server_fin_sent: bool`:
       - при `OwfFrame::Fin`: `client_fin_received = true; let _ = tcp_write.shutdown().await; if server_fin_sent { break TcpRelayExit::CleanMutualFin; }`;
       - при `Ok(0)` из `tcp_read`: отправить `OwfFrame::Fin + PAD`; если `send_bytes` упал — `break TcpRelayExit::CarrierBroken` (клиент не увидел финальный `FIN`!); иначе `server_fin_sent = true; if client_fin_received { break TcpRelayExit::CleanMutualFin; }` (и отключить ветку чтения `tcp_read` в `select!`, ожидая оставшийся `uplink` под idle-таймаутом);
       - при `uplink.next_chunk() == None`: если `client_fin_received` — перестать поллить `uplink` и продолжать дренировать `tcp_read -> sink` до `server_fin_sent`! Если же `!client_fin_received` — это `END_STREAM` без `FIN`, т. е. `break TcpRelayExit::CarrierBroken`;
       - при `OwfFrame::Reset(_)` / ошибке декодера / ошибке `tcp_read` или `tcp_write` / idle-таймауте — `break TcpRelayExit::AbortedOrReset`;
       - при `shutdown.cancelled()` — `break TcpRelayExit::ServerShutdown`;
     * на выходе из цикла:
       - `TcpRelayExit::CleanMutualFin` → `let _ = sink.finish().await;` (не парковать);
       - `TcpRelayExit::AbortedOrReset` → если был `active_session_id`, вызвать `services.orphan_registry.remove_if_owned(id, &user.id);` (не парковать);
       - `TcpRelayExit::CarrierBroken | TcpRelayExit::ServerShutdown` → если `let Some(id) = active_session_id` и `!server_fin_sent`:
         ```rust
         let reservation = services.orphan_registry.reserve_park(id);
         if matches!(exit, TcpRelayExit::ServerShutdown) {
             // Close HTTP stream cleanly WITHOUT sending OwfFrame::Fin or Reset.
             let _ = sink.finish().await;
         }
         reservation.commit(
             Arc::clone(&user.id),
             Parked::OwfTcp(ParkedOwfTcp {
                 read_half: tcp_read,
                 write_half: tcp_write,
                 up_acked,
                 downlink_ring,
                 client_fin_received,
                 target_host,
                 user_counters,
                 upstream_guard,
             }),
         );
         ```
         (В `OrphanRegistry` добавить метод `ParkReservation::commit(self, owner: Arc<str>, parked: Parked)`, который вызывает `registry.park(id, owner, parked)` и снимает резервацию под `Notify::notify_waiters()`, как это уже делает `OrphanRegistry::park` + `drop(reservation)`.)

3. В `bins/outline-server/src/server/transport/owf/relay_udp.rs`:
   - на `OwfOpenMode::Fresh { is_udp: true, resume_capable, dgram_capable, target, .. }`: минтить `active_session_id` при `resume_capable && services.orphan_registry.enabled()`, передавать его в `OwfOpenOk.issued_session`;
   - на `OwfOpenMode::Resume { is_udp: true, dgram_capable, session_id, .. }`:
     * вызвать `services.orphan_registry.take_for_resume_matching(session_id, &user.id, ParkQuery::Exact(ParkShape::OwfUdp)).await`;
     * при `Miss(_)` — `send_open_error_and_finish(&mut sink, protocol, OwfOpenStatus::ResumeMiss).await; return;`;
     * при `Hit(Parked::OwfUdp(parked))` — вызвать `let active = parked.into_active().await;`, заминтить `next_session_id`, немедленно (`0 мс` hold) отправить `OPEN_OK { status: Ok, issued_session: next_session_id, resume_hit: Some(OwfResumeHit::Udp), dgram_ok } + PAD`, дренировать `active.queued_packets` через общий хелпер `send_downlink_udp_packet(...)` (если отправка упала посередине — вернуть оставшиеся пакеты и сокеты обратно в `ParkedOwfUdp::spawn_parked` под `next_session_id`!) и продолжить основной `select!` с `sockets = active.sockets`, `rx_upstream = active.rx_upstream`, `default_resolved = active.default_resolved`, `_nat_slot_guard = active.nat_slot_guard`;
   - в основном `select!` в `relay_udp.rs` добавить ветку `_ = shutdown.cancelled()`:
     * `OwfFrame::Fin` или истечение `idle_deadline` → закрыть без парковки;
     * `OwfFrame::Reset(_)` или ошибка декодера → `remove_if_owned` и выход без парковки;
     * `END_STREAM` без `FIN`, ошибка чтения/записи носителя или `shutdown.cancelled()` → при `let Some(id) = active_session_id`: взять `reserve_park(id)`, при `shutdown` вызвать `let _ = sink.finish().await;` без `FIN`/`RESET`, создать `ParkedOwfUdp::spawn_parked(sockets, rx_upstream, nat_slot_guard, default_resolved, Arc::clone(&services.metrics))` и запарковать в `services.orphan_registry`!

- [ ] **Шаг 4: Прогнать все серверные тесты и закоммитить**

Run:
```bash
cargo test -p outline-server owf && cargo test -p outline-server resumption && cargo clippy -p outline-server --all-targets --no-deps -- -D warnings
git status --short
git add bins/outline-server/src/server/
git diff --cached --name-only
git commit -m "feat(server): implement OWF TCP and UDP session resumption, half-close rules, and shutdown parking" -- \
  bins/outline-server/src/server/
```

---

### Задача 3 (Фаза 3.3): Кластерный `mesh_relay` для `OWF` (`home_affinity` и cross-node TCP/UDP `resume` `edge ↔ home`)

**Files:**
- Modify: `bins/outline-server/src/server/cluster/mesh/frame.rs`
- Modify: `bins/outline-server/src/server/cluster/mesh/mod.rs`
- Create: `bins/outline-server/src/server/transport/mesh_relay/splice_owf_tcp.rs`
- Create: `bins/outline-server/src/server/transport/mesh_relay/splice_owf_udp.rs`
- Modify: `bins/outline-server/src/server/transport/mesh_relay/mod.rs`
- Modify: `bins/outline-server/src/server/transport/mesh_relay/edge.rs`
- Modify: `bins/outline-server/src/server/transport/mesh_relay/home.rs`
- Modify: `bins/outline-server/src/server/transport/owf/relay_tcp.rs`
- Modify: `bins/outline-server/src/server/transport/owf/relay_udp.rs`
- Create: `bins/outline-server/src/server/transport/mesh_relay/tests/owf_mesh.rs`
- Modify: `bins/outline-server/src/server/transport/mesh_relay/tests/mod.rs`

**Interfaces:**
- Consumes: `ClusterCtx`, `OpenHeader`, `UserFrame`, `MeshStream`, `OrphanRegistry::{cluster_identity, mint_session_id_for_shard, take_for_resume_matching, park}`, `ParkedOwfTcp`, `ParkedOwfUdp`.
- Produces:
  - `FLAG_OWF: u8 = 0x40`, `MeshProtocol::Owf`
  - `MeshShape::{OwfTcp = 5, OwfUdp = 6}`, `FreshSessionKind::{OwfTcp(TargetAddr) = 5, OwfUdp(TargetAddr) = 6}`
  - `OwfMeshReply` (`FreshOk`, `ResumeTcpHit { up_acked: u64, replay_len: u64 }`, `ResumeUdpHit`, `OpenStatus(OwfOpenStatus)`, `Reset(OwfResetCode)`)
  - `relay_owf_tcp_via_mesh(...)` и `relay_owf_udp_via_mesh(...)`, вызываемые из `owf/relay_tcp.rs` и `owf/relay_udp.rs` при обнаружении чужого `ShardId` в `session_id` или `home_affinity`.

- [ ] **Шаг 1: Написать падающие тесты на меш-фрейминг `MeshProtocol::Owf` и межсерверный `edge → home` TCP/UDP `resume` + `home_affinity`**

Создать `bins/outline-server/src/server/transport/mesh_relay/tests/owf_mesh.rs` и подключить в `mesh_relay/tests/mod.rs`:
1. `owf_mesh_header_and_reply_roundtrip`: сериализация/парсинг `OpenHeader` с `MeshProtocol::Owf`, `FreshSessionKind::{OwfTcp, OwfUdp}` и всех вариантов `OwfMeshReply` (плюс отказ при одновременных битах `FLAG_VLESS | FLAG_OWF`).
2. `owf_cluster_tcp_home_affinity_and_cross_edge_resume`:
   - поднять два in-process кластерных узла (`shard 1 = home`, `shard 2 = edge`) с общей `ObfuscationKey` и живым `run_mesh_listener` на `127.0.0.1:0`;
   - отправить на `edge` свежий `OwfOpenMode::Fresh` с `home_affinity` для `shard 1` и `resume_capable: true`: проверить, что исходящее TCP-соединение к локальной цели открылось именно с `home`, `OPEN_OK.issued_session` несёт зашифрованный `ShardId(1)`, а после обрыва клиентского стрима на `edge` (без `FIN`) `Parked::OwfTcp` лежит в `home.orphan_registry` (а `edge.orphan_registry` пуст!);
   - отправить на `edge` запрос `OwfOpenMode::Resume { session_id, down_acked }` для пользователя `bob` → получить `OwfOpenStatus::ResumeMiss` (парковка `alice` на `home` остаётся нетронутой!);
   - отправить тот же `OwfOpenMode::Resume` для `alice` → получить `OwfResumeHit::Tcp`, реплей накопленных на `home` байт, двустороннюю передачу и штатное закрытие взаимным `FIN` без повторной парковки на `home`.
3. `owf_cluster_udp_cross_edge_resume_preserves_home_socket_and_buffered_packets`:
   - UDP-сессия создана на `home` (`shard 1`), запаркована при обрыве носителя, цель прислала `3` пакета на порт `home`;
   - клиент резюмит `session_id` через `edge` (`shard 2`) → `edge` проксирует сессию через `mesh_relay` на `home`, клиент получает `OPEN_OK(RESUME_HIT)` + все `3` пакета, а последующие пакеты клиента выходят в цель с исходного UDP-порта `home`!

- [ ] **Шаг 2: Запустить тесты `owf_mesh` и убедиться, что они падают**

Run: `cargo test -p outline-server owf_mesh`
Expected: FAIL (`MeshProtocol::Owf` не существует).

- [ ] **Шаг 3: Расширить `cluster/mesh/frame.rs` и реализовать `splice_owf_tcp.rs` / `splice_owf_udp.rs`**

1. В `bins/outline-server/src/server/cluster/mesh/frame.rs`:
   - добавить `const FLAG_OWF: u8 = 0x40;` и вариант `MeshProtocol::Owf`; при парсинге `OpenHeader`: если `(flags & FLAG_VLESS != 0) && (flags & FLAG_OWF != 0)` — `bail!("mesh OPEN header sets both FLAG_VLESS and FLAG_OWF")`;
   - добавить `MeshShape::OwfTcp = 5` и `MeshShape::OwfUdp = 6`, а также `FreshSessionKind::OwfTcp(TargetAddr)` (тег `5`) и `FreshSessionKind::OwfUdp(TargetAddr)` (тег `6`);
   - добавить компактный тип ответа `home → edge`:
     ```rust
     #[derive(Debug, Clone, PartialEq, Eq)]
     pub(in crate::server) enum OwfMeshReply {
         FreshOk,
         ResumeTcpHit { up_acked: u64, replay_len: u64 },
         ResumeUdpHit,
         OpenStatus(outline_wire::owf::OwfOpenStatus),
         Reset(outline_wire::owf::OwfResetCode),
     }
     ```
     с методами `write_owf_mesh_reply(&mut quinn::SendStream, &OwfMeshReply)` и `read_owf_mesh_reply(&mut quinn::RecvStream) -> Result<OwfMeshReply>` (тег `0x00..=0x04` + big-endian `u64` поля для `ResumeTcpHit` или `1 Б` кода статуса).

2. В `bins/outline-server/src/server/transport/mesh_relay/home.rs`:
   - для `header.protocol == MeshProtocol::Owf`:
     * если `!header.home_affinity`: проверить `probe_park(session_id, want_query)` (`ParkQuery::Exact(ParkShape::OwfTcp)` или `ParkQuery::Exact(ParkShape::OwfUdp)` по `header.framing` / `MeshShape`); при `ParkProbe::Missing | ParkProbe::OtherShape` отклонить Phase-1 ack (`NoSession`); иначе подтвердить Phase-1 ack, прочитать `UserFrame`, вызвать `take_for_resume_matching`:
       - при `Miss(_)` отправить `OwfMeshReply::OpenStatus(OwfOpenStatus::ResumeMiss)` и закрыть стрим;
       - для `OwfTcp`: проверить `parked.downlink_ring.slice_from(header.client_down_acked)` — при `Truncated | OffsetAhead` записать метрику `downlink_truncated`, дропнуть `parked` и отправить `OwfMeshReply::OpenStatus(OwfOpenStatus::ResumeTruncated)`; иначе отправить `OwfMeshReply::ResumeTcpHit { up_acked: parked.up_acked, replay_len }` + ровно `replay_len` сырых байт реплея и запустить `splice_owf_tcp_home` (с парковкой под новым `next_session_id`, переданным от `edge` во фрейме Phase-2, при обрыве меш-стрима без взаимного `FIN`!);
       - для `OwfUdp`: вызвать `parked.into_active().await`, отправить `OwfMeshReply::ResumeUdpHit`, передать накопленные `queued_packets` и войти в `splice_owf_udp_home`;
     * если `header.home_affinity`: подтвердить Phase-1 ack, прочитать `UserFrame`, `FreshSessionKind::{OwfTcp(target) | OwfUdp(target)}` и опциональный `issued_session_id: Option<SessionId>` (уже заминченный `edge`-узлом через `mint_session_id_for_shard(home_shard)`):
       - выполнить `connect_tcp_target` / `resolve_udp_target` + `reserve_user_slot` на `home`;
       - при ошибке дозвона отправить `OwfMeshReply::OpenStatus(mapped_status)` (или `OwfMeshReply::Reset(OwfResetCode::ResourceLimit)` при отказе NAT-слота);
       - при успехе отправить `OwfMeshReply::FreshOk` и запустить `splice_owf_tcp_home` / `splice_owf_udp_home`!

3. Создать `bins/outline-server/src/server/transport/mesh_relay/splice_owf_tcp.rs` и `splice_owf_udp.rs`:
   - `splice_owf_tcp`: по QUIC меш-стриму передаются только чистые TLV-кадры `OwfFrame::{Data, Fin, Reset}` **без** `PAD` (`OwfStreamDecoder` без лимита pre-OPEN). Это сохраняет истинную границу по-направленного `FIN`: если клиентский носитель на `edge` рвётся без `FIN` (или на `edge` срабатывает `ShutdownSignal`), `edge` просто закрывает QUIC меш-стрим (`CloseReason::Fin` / `CarrierEnded`) **не отправляя** `OwfFrame::Fin`, и `home` видит конец меш-стрима при `!client_fin_received` и мгновенно паркует `ParkedOwfTcp` в свой `OrphanRegistry`! Если же клиент и цель обменялись `OwfFrame::Fin`, `home` видит `client_fin_received && server_fin_sent` и закрывает апстрим без парковки. При `OwfFrame::Reset` `home` вызывает `remove_if_owned` и не паркует.
   - `splice_owf_udp`: по QUIC меш-стриму идут фреймы `u32 BE body_len | addr_flag (0x00 / 0x01) | [TargetAddr] | payload` (с проверкой `body_len <= 65_600`), плюс контрольный маркер `body_len == 0, tag == 0x04 (FIN) | 0x05 (RESET)`. `edge` транслирует между клиентским `H3 DATAGRAM` / `0x06 UDP` (с `EarlyShaper` и `PAD`) и меш-датаграммами, а `home` владеет `UdpSocketPair` и при обрыве меш-стрима без маркера `FIN`/`RESET` паркует `ParkedOwfUdp` у себя под `issued_session_id`.

4. Подключить вызов `try_relay_owf_via_mesh` в `owf/relay_tcp.rs` и `owf/relay_udp.rs`:
   - если `let Some(cluster) = services.cluster.as_ref()` и `let Some(id_to_route) = match &open_mode { OwfOpenMode::Resume { session_id, .. } => Some(*session_id), OwfOpenMode::Fresh { home_affinity, .. } => *home_affinity }`:
     * декодировать `shard = cluster.decode_shard(id_to_route)`;
     * если `Some(shard)` существует и `shard != cluster.self_shard`:
       - для `OwfOpenMode::Fresh { home_affinity: Some(_), .. }` попробовать открыть меш-релей к `shard` под таймаутом `HOME_AFFINITY_ACK_WAIT = 1200 мс`: при успехе заминтить `issued_session = resume_capable.then(|| services.orphan_registry.mint_session_id_for_shard(shard))` и обслужить сессию через `home`; если `home` недоступен — записать debug-лог и **прозрачно откатиться на локальный выход** (с локальным `mint_session_id()`);
       - для `OwfOpenMode::Resume { session_id, .. }` открыть меш-релей к `shard` (с `next_session_id = services.orphan_registry.mint_session_id_for_shard(shard)`): если `home` недоступен или ответил `NoSession` — вернуть клиенту `OPEN_OK(OwfOpenStatus::ResumeMiss) + PAD + END_STREAM`.

- [ ] **Шаг 4: Прогнать тесты `mesh_relay` и `owf`, закоммитить**

Run:
```bash
cargo test -p outline-server mesh && cargo test -p outline-server owf && cargo clippy -p outline-server --all-targets --no-deps -- -D warnings
git status --short
git add bins/outline-server/src/server/cluster/ bins/outline-server/src/server/transport/mesh_relay/ bins/outline-server/src/server/transport/owf/
git diff --cached --name-only
git commit -m "feat(server): support OWF TCP/UDP cross-node resume and home_affinity over cluster mesh_relay" -- \
  bins/outline-server/src/server/cluster/ \
  bins/outline-server/src/server/transport/mesh_relay/ \
  bins/outline-server/src/server/transport/owf/
```

---

### Задача 4 (Фаза 3.4): Клиентский `OWF` TCP `Resume`, `retire_for_migration` и `home_affinity` (`outline-transport`, `outline-uplink`, `outline-tun`, `outline-client`)

**Files:**
- Modify: `crates/outline-transport/src/owf/tcp.rs`
- Modify: `crates/outline-transport/src/owf/h1.rs`
- Modify: `crates/outline-transport/src/tcp_transport/mod.rs`
- Modify: `crates/outline-uplink/src/manager/standby/mod.rs`
- Modify: `crates/outline-tun/src/tcp/engine/connect.rs`
- Modify: `crates/outline-tun/src/tcp/engine/tasks/upstream/reader.rs`
- Modify: `crates/outline-tun/src/tcp/engine/tasks/upstream/migrate.rs`
- Modify: `bins/outline-client/src/proxy/tcp/failover.rs`
- Modify: `bins/outline-client/src/proxy/tcp/connect/mod.rs`
- Modify: `bins/outline-client/src/proxy/tcp/connect/first_chunk.rs`
- Modify: `bins/outline-client/src/proxy/tcp/connect/replay.rs`
- Modify: `bins/outline-client/src/proxy/tcp/connect/pinned_relay.rs`
- Test: `crates/outline-transport/src/owf/tests/mod.rs`, `crates/outline-tun/src/tcp/engine/tests/migrate.rs`, `bins/outline-client/src/proxy/tcp/connect/tests/pinned_relay.rs`

**Interfaces:**
- Consumes: `OwfOpenMode::Resume`, `OwfOpenOk`, `OwfOpenStatus::{ResumeMiss, ResumeTruncated}`, `OwfResumeHit::Tcp`, `DownlinkReplayOutcome::{Replay, Truncated}`, `ClientUpstreamRingBuffer`.
- Produces:
  - `OwfDialOptions::resume: Option<(SessionId, u64)>` и `OwfDialOptions::on_session_id: Option<Arc<dyn Fn(SessionId) + Send + Sync>>`
  - `OwfTcpReader::issued_session_id(&self) -> Option<SessionId>` и `TcpReader::issued_session_id(&self) -> Option<SessionId>`
  - `OwfTcpReader::upstream_acked_offset(&self) -> Option<u64>`, `consume_ack_prefix_with_timeout(&mut self, Duration) -> Result<Option<u64>>`, `consume_downlink_replay_with_timeout(&mut self, Duration, usize) -> Result<Option<DownlinkReplayOutcome>>` (и делегирование в `TcpReader::Owf`)
  - `OwfTcpWriter::retire_for_migration(&mut self) -> Result<()>` и `TcpWriter::retire_for_migration(&mut self) -> Result<()>`
  - `UplinkManager::connect_owf_tcp_migrate_on_wire(&self, candidate: &UplinkCandidate, wire: u8, session_id: SessionId, client_acked_offset: u64) -> Result<(TcpWriter, TcpReader)>`

- [ ] **Шаг 1: Написать падающие клиентские unit-тесты на `OwfTcpReader`/`OwfTcpWriter` (`resume`, `retire_for_migration`, `ResumeTruncated`, сохранение хвоста `DATA` после реплея) и засев `chunk-0` в SOCKS5**

1. В `crates/outline-transport/src/owf/tests/mod.rs` добавить тесты:
   - `owf_client_resume_sends_open_without_data_and_preserves_live_tail_after_replay`:
     * поднять mock H2 OWF-сервер; клиент вызывает `connect_owf_tcp` с `resume: Some((sid, 128))` и `writer.flush_pending_open().await`;
     * сервер проверяет, что первый полученный блок содержит `[PAD] + OPEN(Resume { session_id: sid, down_acked: 128 }) + [PAD]` **без** единого кадра `DATA`;
     * сервер шлёт в одном фрейме `OPEN_OK(RESUME_HIT { up_acked: 64, replay_len: 5 }) + DATA(b"12345LIVE!") + PAD`;
     * клиент вызывает `reader.consume_ack_prefix_with_timeout(...)` (`Ok(Some(64))`), затем `reader.consume_downlink_replay_with_timeout(...)` (`Ok(Some(DownlinkReplayOutcome::Replay(b"12345".to_vec())))`), а следующий `reader.read_chunk().await` возвращает `Some(Bytes::from_static(b"LIVE!"))` без потери ни одного байта!
   - `owf_client_retire_for_migration_closes_stream_without_sending_fin_frame`:
     * после обмена данными клиент вызывает `writer.retire_for_migration().await`; сервер вычитывает весь поток до `END_STREAM` и убеждается, что кадр `OwfFrame::Fin` (`0x04`) **не** приходил!
   - `owf_client_resume_truncated_surfaces_downlink_replay_truncated_outcome`:
     * сервер отвечает `OPEN_OK(OwfOpenStatus::ResumeTruncated) + PAD + END_STREAM`; клиент получает `Ok(Some(DownlinkReplayOutcome::Truncated))` из `consume_downlink_replay_with_timeout`.
2. В `bins/outline-client/src/proxy/tcp/connect/tests/pinned_relay.rs` добавить тест `chunk0_replay_bytes_seed_ring_buffer_matching_server_up_acked`, проверяющий, что при отправке `200 Б` на этапе `chunk-0` `ClientUpstreamRingBuffer` в `pinned_relay` стартует с `total_pushed() == 200` и содержит эти `200 Б` для возможной досылки с любого `up_acked` (`0..=200`).

- [ ] **Шаг 2: Запустить тесты и убедиться, что они падают**

Run: `cargo test -p outline-transport owf_client_resume && cargo test -p outline-client chunk0_replay_bytes_seed`
Expected: FAIL (`no field resume on struct OwfDialOptions`, `no method retire_for_migration`).

- [ ] **Шаг 3: Реализовать `OwfTcpReader`/`OwfTcpWriter` `resume` + `retire_for_migration` и подключить миграцию в `outline-uplink`, `outline-tun` и `outline-client`**

1. В `crates/outline-transport/src/owf/tcp.rs`, `h1.rs` и `crates/outline-transport/src/tcp_transport/mod.rs`:
   - добавить в `OwfDialOptions<'a>`:
     ```rust
     pub resume: Option<(SessionId, u64)>,
     pub on_session_id: Option<Arc<dyn Fn(SessionId) + Send + Sync>>,
     ```
     (во всех существующих вызовах `OwfDialOptions` инициализировать `resume: None, on_session_id: None`, кроме мест, где включается `resume` / `home_affinity`);
   - когда `opts.resume` задан как `Some((session_id, down_acked))`, формировать `pending_open = Some(OwfOpenMode::Resume { is_udp: false, dgram_capable: false, session_id, down_acked })`, а в `OwfTcpWriter::send_chunk` запретить склейку `DATA` с не-отправленным `OwfOpenMode::Resume` (`bail!("OWF resume stream must flush OPEN and await OPEN_OK before sending DATA")`);
   - разделить общий `issued_session: Arc<std::sync::OnceLock<SessionId>>` между `OwfTcpWriter` и `OwfTcpReader`; в `OwfTcpReader` хранить:
     ```rust
     issued_session: Arc<std::sync::OnceLock<SessionId>>,
     on_session_id: Option<Arc<dyn Fn(SessionId) + Send + Sync>>,
     expect_resume_hit: bool,
     resume_hit_state: Option<OwfClientResumeState>,
     ```
     где `enum OwfClientResumeState { Hit { up_acked: u64, remaining_replay: usize }, Truncated }`;
   - при разборе `OwfFrame::OpenOk(ok)` в `OwfTcpReader`:
     * если `ok.status == OwfOpenStatus::Ok`:
       - если `let Some(id) = ok.issued_session`: `let _ = self.issued_session.set(id); if let Some(cb) = &self.on_session_id { cb(id); }`;
       - если `self.expect_resume_hit`: потребовать `let Some(OwfResumeHit::Tcp { up_acked, replay_len }) = ok.resume_hit` (иначе `bail!("OWF server returned OPEN_OK without TCP RESUME_HIT on a resume dial")`) и сохранить `OwfClientResumeState::Hit { up_acked, remaining_replay: usize::try_from(replay_len).context("OWF replay_len exceeds usize")? }`;
     * если `self.expect_resume_hit && ok.status == OwfOpenStatus::ResumeTruncated`: сохранить `OwfClientResumeState::Truncated` (не возвращая ошибку на шаге `consume_ack_prefix`, чтобы `consume_downlink_replay_with_timeout` вернул `Ok(Some(DownlinkReplayOutcome::Truncated))`!);
     * для всех остальных `ok.status != OwfOpenStatus::Ok` — возвращать `Err(anyhow::Error::new(TargetConnectRejected(ok.status)))`;
   - реализовать `OwfTcpReader::consume_ack_prefix_with_timeout(&mut self, budget: Duration) -> Result<Option<u64>>` и `consume_downlink_replay_with_timeout(&mut self, budget: Duration, max_bytes: usize) -> Result<Option<DownlinkReplayOutcome>>`:
     * в `consume_downlink_replay_with_timeout`: если `remaining_replay > max_bytes` — `bail!("OWF downlink replay length {remaining_replay} exceeds cap {max_bytes}")`; в цикле под `timeout_at(deadline, ...)` читать `OwfFrame::Data(chunk)` (игнорируя `OwfFrame::Pad`): если `chunk.len() <= remaining`, добавлять весь `chunk` в `out` и уменьшать `remaining`; если `chunk.len() > remaining`, добавлять `chunk[..remaining]` в `out`, а хвост `chunk.slice(remaining..)` класть в начало `self.pending_data`! Если до вычитывания всех `remaining_replay` байт пришёл `Fin` / `Reset` / EOF — возвращать ошибку обрыва реплея;
   - реализовать `OwfTcpWriter::retire_for_migration(&mut self) -> Result<()>`:
     * если `self.closed` — `return Ok(())`; поставить `self.closed = true`;
     * для `WriterSink::H3 { h3_guard }` — вызвать `h3_guard.finish_send_without_fin().await` (`send_half.finish().await` без записи `OwfFrame::Fin`);
     * для `WriterSink::H2 { frame_tx, .. }` — дропнуть/закрыть `frame_tx` (закрытие `StreamBody` = HTTP/2 `DATA(END_STREAM)` без `OwfFrame::Fin`);
     * для `WriterSink::H1 { h1_guard }` — вызвать `h1_guard.abort_for_migration()` (закрывает `GET` и `POST` сокеты без отправки финального `POST` с `OwfFrame::Fin`);
   - пробросить `retire_for_migration` в `TcpWriter` (`Self::Owf(w) => w.retire_for_migration().await`, остальные варианты → `self.close().await`) и `issued_session_id`, `upstream_acked_offset`, `consume_ack_prefix_with_timeout`, `consume_downlink_replay_with_timeout` в `TcpReader::Owf`.

2. В `crates/outline-uplink/src/manager/standby/mod.rs`:
   - в `connect_owf_tcp_on_wire`:
     * брать `let (home_affinity, epoch) = self.current_home_affinity_with_epoch();`;
     * создавать callback `on_session_id`:
       ```rust
       let mgr = self.clone();
       let candidate_idx = candidate.index;
       let on_session_id = Arc::new(move |id: outline_transport::SessionId| {
           mgr.record_issued_session_id_for_uplink(
               candidate_idx,
               home_affinity,
               epoch,
               Some(id),
           );
       });
       ```
     * передавать `resume_capable: true`, `home_affinity`, `resume: None`, `on_session_id: Some(on_session_id)`;
   - добавить метод `pub async fn connect_owf_tcp_migrate_on_wire(&self, candidate: &UplinkCandidate, wire: u8, session_id: outline_transport::SessionId, client_acked_offset: u64) -> Result<(outline_transport::TcpWriter, outline_transport::TcpReader)>`:
     * использует `bypass_mode_downgrade = true` в `self.tcp_dial_mode_for(candidate, &spec, true).await` (чтобы редиал проверял полную лестницу `owf_h3 → owf_h2 → owf_h1` или актуальный режим, а при сбое на `h3` сам `connect_owf_tcp` спускался на `h2` → `h1` — поскольку в `OPEN(HAS_RESUME)` нет `DATA`, повтор `OPEN` при спуске по лестнице абсолютно идемпотентен, §3.3 спеки!);
     * передаёт `resume: Some((session_id, client_acked_offset))` и `on_session_id`;
     * сразу после `connect_owf_tcp` вызывает `connected.writer.flush_pending_open().await?` (отправляя `[PAD] + OPEN(HAS_RESUME) + PAD` без `DATA`) и возвращает `(TcpWriter::Owf(connected.writer), TcpReader::Owf(connected.reader))`.

3. В `crates/outline-tun/src/tcp/engine/`:
   - в `tasks/upstream/reader.rs`: сразу после первого успешного `reader.read_chunk().await` (и при `flush_pending_open` / `OPEN_OK`), если `reader.issued_session_id()` вернул `Some(sid)` и `state.resume.session_id.is_none()`, записывать `state.resume.session_id = Some(sid)`;
   - в `connect.rs` и `tasks/upstream/migrate.rs`:
     * включить `UplinkTransport::Owf` в список транспортов, допускающих `plan_migration` и `dial_migration_wire`;
     * в `migrate.rs:201` при `MigrationTrigger::SoftSwitch` заменить `plan.carrier.lock().await.writer.close().await` на `plan.carrier.lock().await.writer.retire_for_migration().await`;
     * при дозвоне миграционного wire для `UplinkTransport::Owf` вызывать `manager.connect_owf_tcp_migrate_on_wire(candidate, wire, plan.session_id, plan.client_acked_offset).await`, после чего штатные шаги `reader.consume_ack_prefix_with_timeout(...)`, `reader.consume_downlink_replay_with_timeout(...)`, обновление `plan.session_id = reader.issued_session_id()` и досылка хвоста из `state.resume.uplink_replay` работают единым путём с `Ss`/`Vless`!

4. В `bins/outline-client/src/proxy/tcp/`:
   - в `connect/first_chunk.rs` (после `await_first_upstream_chunk`): если `active.session_id.is_none()`, подтягивать `active.session_id = active.reader.issued_session_id();` (и аналогично в `DownlinkPump` после первого прочитанного чанка для `server-first` соединений, сохраняя в общий `Arc<Mutex<Option<SessionId>>>` сессии);
   - в `connect/replay.rs` и `connect/mod.rs:156-172`: вместо `drop(replay)` передавать `replay.into_seeded_ring(buffer_cap)` в `run_relay` (`pinned_relay.rs`), чтобы байты, отправленные в победной попытке `chunk-0`, были засеяны в `ClientUpstreamRingBuffer` (если `chunk-0` превысил `buffer_cap`, инициализировать кольцо с `initial_offset = total_chunk0_sent - retained.len()` и `retained` хвостом), исключая расхождение смещений `0` vs `len(chunk0)` с серверным `up_acked`!
   - в `failover.rs` и `connect/pinned_relay.rs`:
     * включить `UplinkTransport::Owf` в гейты `supports_mid_session_retry` и `try_soft_switch_migrate`;
     * при `SoftSwitch` перед закрытием старой ноги вызывать `writer.retire_for_migration().await`;
     * в цикле редиала `pinned_relay.rs`: для `UplinkTransport::Owf` вызывать `connect_owf_tcp_migrate_on_wire`, выполнять `consume_ack_prefix_with_timeout`, затем **сначала** выполнять `consume_downlink_replay_with_timeout` (обрабатывая `DownlinkReplayOutcome::Truncated` по `overflow_policy` с метрикой `downlink_truncated`), и **только после успешного чтения реплея** вызывать `send_replay_through_writer(&mut new_writer, &ring_slice)` и обновлять `session_id = new_reader.issued_session_id()`!

- [ ] **Шаг 4: Прогнать тесты `outline-transport`, `outline-uplink`, `outline-tun` и `outline-client`, закоммитить**

Run:
```bash
cargo test -p outline-transport && cargo test -p outline-uplink && cargo test -p outline-tun && cargo test -p outline-client --bins && cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings
git status --short
git add crates/outline-transport/ crates/outline-uplink/ crates/outline-tun/ bins/outline-client/
git diff --cached --name-only
git commit -m "feat(client): implement OWF TCP cross-transport resume, soft-switch retire, and home_affinity" -- \
  crates/outline-transport/ \
  crates/outline-uplink/ \
  crates/outline-tun/ \
  bins/outline-client/
```

---

### Задача 5 (Фаза 3.5): Клиентский `OWF` UDP `Resume` и `soft_switch` (`outline-transport`, `outline-uplink`, `outline-tun`, `outline-client`)

**Files:**
- Modify: `crates/outline-transport/src/resumption.rs`
- Modify: `crates/outline-transport/src/owf/udp.rs`
- Modify: `crates/outline-transport/src/udp_transport.rs`
- Modify: `crates/outline-uplink/src/manager/standby/mod.rs`
- Modify: `bins/outline-client/src/proxy/udp/transport.rs`
- Modify: `crates/outline-tun/src/udp/lifecycle.rs`
- Test: `crates/outline-transport/src/tests/resumption.rs`, `crates/outline-transport/src/owf/tests/mod.rs`, `crates/outline-tun/src/udp/tests/soft_switch.rs`

**Interfaces:**
- Consumes: `UdpResumeStore`, `ResumeCache`, `OwfOpenMode::Resume { is_udp: true, .. }`, `OwfResumeHit::Udp`, `OwfOpenStatus::ResumeMiss`.
- Produces:
  - `pub struct OwfUdpResumeEntry { pub session_id: SessionId, pub default_target: socks5_proto::TargetAddr }`
  - `ResumeCache::{load_owf_udp, store_owf_udp, forget_owf_udp}`, `global_owf_udp_resume_cache()`, `UdpResumeStore::owf(&self) -> &ResumeCache` (с учётом `owf_entries` в `ResumeCache::is_empty()` / `UdpResumeStore::holds_any_id()`)
  - `OwfUdpTransport::retire_for_migration(&self) -> Result<()>` и `UdpSessionTransport::retire_for_migration(&self) -> Result<()>`
  - Сквозное возобновление `OWF` UDP в `connect_owf_udp` с прозрачным откатом `ResumeMiss → Fresh`.

- [ ] **Шаг 1: Написать падающие тесты на изоляцию `OwfUdpResumeEntry` в `UdpResumeStore::Private`, откат `ResumeMiss → Fresh` и `retire_for_migration`**

1. В `crates/outline-transport/src/tests/resumption.rs` добавить тест `private_udp_resume_store_isolates_owf_entries_and_reports_holds_any_id`:
   - два приватных `UdpResumeStore::private()` хранят независимые `OwfUdpResumeEntry { session_id, default_target }`; `holds_any_id()` возвращает `Some(false)` до записи, `Some(true)` после `store_owf_udp` и снова `Some(false)` после `forget_owf_udp`.
2. В `crates/outline-transport/src/owf/tests/mod.rs` добавить тесты:
   - `owf_udp_client_resumes_immediately_and_receives_buffered_packets_before_sending`:
     * `store = UdpResumeStore::private()` содержит `OwfUdpResumeEntry { session_id: sid1, default_target }`;
     * `connect_owf_udp` сразу шлёт `OPEN(Resume { is_udp: true, session_id: sid1 }) + PAD` **не дожидаясь** `send_packet` от приложения;
     * mock-сервер отвечает `OPEN_OK { status: Ok, issued_session: Some(sid2), resume_hit: Some(OwfResumeHit::Udp), dgram_ok: false } + UDP(addr_omitted, b"parked-reply") + PAD`;
     * клиент сразу вычитывает `b"parked-reply"` (с восстановленным `default_target` в SOCKS5-заголовке!), `store` обновлён на `sid2`, а `retire_for_migration().await` закрывает стрим без `OwfFrame::Fin`.
   - `owf_udp_client_falls_back_transparently_on_resume_miss`:
     * `store` содержит протухший `sid_expired`; сервер на первом стриме отвечает `OPEN_OK(OwfOpenStatus::ResumeMiss) + PAD + END_STREAM`;
     * `connect_owf_udp` очищает запись в `store`, автоматически открывает свежий стрим и при первом `send_packet` успешно создаёт новую сессию с `sid_fresh`!

- [ ] **Шаг 2: Запустить тесты и убедиться, что они падают**

Run: `cargo test -p outline-transport owf_udp_client_resumes && cargo test -p outline-transport private_udp_resume_store_isolates_owf`
Expected: FAIL (`OwfUdpResumeEntry` и `UdpResumeStore::owf` не определены).

- [ ] **Шаг 3: Реализовать `OwfUdpResumeEntry`, UDP `Resume` в `connect_owf_udp` и `retire_for_migration` в SOCKS5/TUN**

1. В `crates/outline-transport/src/resumption.rs`:
   - определить:
     ```rust
     #[derive(Debug, Clone, PartialEq, Eq)]
     pub struct OwfUdpResumeEntry {
         pub session_id: SessionId,
         pub default_target: socks5_proto::TargetAddr,
     }
     ```
   - добавить в `ResumeCacheInner` карту `owf_entries: HashMap<String, OwfUdpResumeEntry>` и `owf_insertion_order: VecDeque<String>` (с тем же капом `RESUME_CACHE_CAPACITY`), методы `load_owf_udp(&self, key: &str) -> Option<OwfUdpResumeEntry>`, `store_owf_udp(&self, key: impl Into<String>, entry: OwfUdpResumeEntry)` и `forget_owf_udp(&self, key: &str)`;
   - обновить `ResumeCache::is_empty(&self) -> bool` на `let inner = self.inner.lock(); inner.entries.is_empty() && inner.owf_entries.is_empty()` (так `UdpResumeStore::holds_any_id()` автоматически работает для `Owf` в `outline-tun`!);
   - добавить `pub fn global_owf_udp_resume_cache() -> &'static ResumeCache` и метод `UdpResumeStore::owf(&self) -> &ResumeCache` (`Self::ProcessWide => global_owf_udp_resume_cache(), Self::Private(cache) => cache`).

2. В `crates/outline-transport/src/owf/udp.rs` и `crates/outline-transport/src/udp_transport.rs`:
   - добавить в `OwfUdpDialOptions<'a>` и `LazyDialConfig`:
     ```rust
     pub resume_store: crate::UdpResumeStore,
     pub resume_key: Option<String>,
     ```
   - реализовать `OwfUdpTransport::retire_for_migration(&self) -> Result<()>`: ставит `self.closed.store(true, Ordering::Release)`, вынимает `self.session.lock().await.take()` и вызывает `active.writer.retire_for_migration().await` (без `OwfFrame::Fin`!), тогда как штатный `OwfUdpTransport::close(&self)` по-прежнему вызывает `active.writer.finish().await` (отправляющий `OwfFrame::Fin`);
   - добавить `UdpSessionTransport::retire_for_migration(&self) -> Result<()>` (для `UdpSessionTransport::Owf(t) => t.retire_for_migration().await`, для `Ws`/`Vless` делегирует в `self.close().await`);
   - в `connect_owf_udp(opts)`:
     * проверить `let cached = opts.resume_key.as_deref().and_then(|k| opts.resume_store.owf().load_owf_udp(k));`;
     * если `let Some(entry) = cached`:
       - открыть HTTP-стрим через `connect_owf_udp_resume_stream(&opts, entry.session_id)` (`OwfOpenMode::Resume { is_udp: true, dgram_capable, session_id: entry.session_id, down_acked: 0 }`);
       - сразу отправить `stream.writer.flush_pending_open().await?` и дождаться `stream.reader.await_udp_open_ok().await` (на сервере удержание `0 мс`):
         * при `Ok(open_ok)` со `status == OwfOpenStatus::Ok` и `resume_hit == Some(OwfResumeHit::Udp)`:
           - сохранить `entry.default_target` в `default_target: OnceLock`, обновить `opts.resume_store.owf()` новым `open_ok.issued_session` (или `forget_owf_udp`, если `issued_session.is_none()`), вызвать `on_session_id_fn(Some(entry.session_id), open_ok.issued_session)`, при `open_ok.dgram_ok` поднять `dgram_gate.store(true, Ordering::Release)` и запустить фоновый reader (который сразу доставит дренируемые сервером пакеты парковки в `down_tx`!);
         * при `TargetConnectRejected(OwfOpenStatus::ResumeMiss)`:
           - вызвать `if let Some(k) = opts.resume_key.as_deref() { opts.resume_store.owf().forget_owf_udp(k); }` и прозрачно перейти к открытию свежего `connect_owf_udp_fresh_stream(&opts)`!
     * на свежем потоке после отправки первого пакета (`default_target`) и получения `OPEN_OK(Ok)` с `issued_session = Some(new_id)` сохранять `OwfUdpResumeEntry { session_id: new_id, default_target }` в `resume_store.owf()` и вызывать `on_session_id_fn(None, Some(new_id))`.

3. В `crates/outline-uplink/src/manager/standby/mod.rs`, `bins/outline-client/src/proxy/udp/transport.rs` и `crates/outline-tun/src/udp/lifecycle.rs`:
   - в `connect_owf_udp_on_wire` формировать `resume_key` тем же правилам скоупинга, что и у `Ss`/`Vless` (`if self.shared_resume() { format!("cluster:{}#owf-udp", self.group_name()) } else { format!("uplink:{}#owf-udp", candidate.uplink.name) }`), передавать `resume_store`, `home_affinity` из `current_home_affinity_with_epoch()` и `on_session_id_fn` для `record_issued_session_id_for_uplink`;
   - в `bins/outline-client/src/proxy/udp/transport.rs:256` (ветка `if migrating`) добавить `retire_udp_transport(Arc::clone(&previous_transport), "global_switch_retire").await`, вызывающий `transport.retire_for_migration().await`;
   - в `crates/outline-tun/src/udp/lifecycle.rs:655` (`migrate_udp_flow`) заменить `transport.close().await` на `transport.retire_for_migration().await`!

- [ ] **Шаг 4: Прогнать тесты UDP `Resume` и `soft_switch`, закоммитить**

Run:
```bash
cargo test -p outline-transport && cargo test -p outline-uplink && cargo test -p outline-tun && cargo test -p outline-client --bins && cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings
git status --short
git add crates/outline-transport/ crates/outline-uplink/ crates/outline-tun/ bins/outline-client/
git diff --cached --name-only
git commit -m "feat(client): implement OWF UDP cross-transport resume and soft-switch migration" -- \
  crates/outline-transport/ \
  crates/outline-uplink/ \
  crates/outline-tun/ \
  bins/outline-client/
```

---

### Задача 6 (Фаза 3.6): E2E-тесты реальных бинарей `e2e_owf_resume.rs` (кросс-транспортный TCP/UDP `Resume` `h3 ↔ h2 ↔ h1`, `RESUME_TRUNCATED` и кластер `edge ↔ home`)

**Files:**
- Create: `bins/outline-client/tests/e2e_owf_resume.rs`
- Modify: `bins/outline-client/tests/common/mod.rs` (если нужны мелкие хелперы конфигурации `[resumption]` и `[cluster]` для `outline-server` в E2E)

**Interfaces:**
- Consumes: собранные бинари `outline-server` и `outline-client` (через `env!("CARGO_BIN_EXE_outline-client")` и `outline-server` из `common`), флаг окружения `RUN_E2E_FAILOVER=1`, фича `test-tls`.
- Produces: сквозной E2E-гейт Фазы 3 из §7 и §9 спеки.

- [ ] **Шаг 1: Создать `bins/outline-client/tests/e2e_owf_resume.rs` с четырьмя сквозными сценариями на реальных процессах**

Реализовать в `bins/outline-client/tests/e2e_owf_resume.rs` (с стандартным ранним выходом при `std::env::var("RUN_E2E_FAILOVER").as_deref() != Ok("1")`, как в `e2e_owf_tcp.rs` / `e2e_owf_udp.rs`):

1. `e2e_owf_tcp_cross_transport_resume_h3_to_h2_to_h1_byte_exact`:
   - поднять реальный `outline-server` с `[[endpoint]] kind = "owf"`, `[server.h3]`, `[session_resumption] enabled = true` и управляемыми L4 TCP/UDP прокси-форвардерами перед H3-портом и H2-портом сервера, а также `outline-client` с аплинком `owf` (и fallback-проводами / лестницей `xhttp_h3 → xhttp_h2 → xhttp_h1`, `tcp_mid_session_retry_max_bytes = 1048576`);
   - установить SOCKS5 TCP-соединение к локальному двустороннему стриминг-серверу: передать `256 КиБ` в обе стороны на `owf_h3`, оборвать UDP-форвардер H3 посреди передачи очередных `256 КиБ`, дождаться автоматической миграции клиента на `owf_h2`, передать ещё `256 КиБ`, оборвать H2-форвардер (или переключить активный аплинк на `owf_h1` soft-switch'ем) и дослать финальные `256 КиБ` с нормальным `shutdown(SHUT_WR)` (`FIN`);
   - сверить побайтово все `768 КиБ` `client → target` и `768 КиБ` `target → client` (0 потерь, 0 дублей, тот же самый единственный `accept()` на локальном целевом TCP-сервере!) и проверить через `/control` метрики `outline-server`, что `orphan_resume_hits_total{kind="owf_tcp"} >= 2`, а после финального `FIN` число активных припаркованных сессий равно `0`.

2. `e2e_owf_tcp_resume_truncated_closes_cleanly_on_ring_overflow`:
   - поднять `outline-server` с `[session_resumption] enabled = true, downlink_buffer_bytes = 65536`;
   - установить TCP-соединение через `outline-client`, заблокировать/оборвать носитель, заставить целевой сервер выплюнуть `256 КиБ` в удерживаемый апстрим-сокет, после чего разрешить клиенту переподключиться;
   - убедиться, что сервер зафиксировал `orphan_downlink_replay_truncated_total` (`> 0`), закрыл соединение с целью, а клиент завершил SOCKS5-соединение без склейки дырявого потока.

3. `e2e_owf_udp_cross_transport_resume_preserves_nat_port_and_delivers_parked_burst`:
   - поднять `outline-server` (`[session_resumption] enabled = true`), `outline-client` (с двумя `owf`-аплинками на один сервер: `owf_h3` и `owf_h2` в режиме `active_passive` / `soft_switch`, либо с обрывом UDP H3 форвардера) и локальный UDP-сервер;
   - отправить через SOCKS5 `UDP ASSOCIATE` первый датаграммный обмен — UDP-сервер запоминает внешний `server_nat_port`;
   - инициировать миграцию / обрыв `owf_h3` и синхронно отправить с UDP-сервера пачку из `16` UDP-пакетов на `server_nat_port` в окно миграции;
   - проверить, что клиент получил буферизованные пакеты и при отправке следующего UDP-пакета уже поверх `owf_h2` UDP-сервер видит **тот же самый** `server_nat_port`!

4. `e2e_owf_cluster_cross_node_resume_home_affinity_and_user_isolation`:
   - поднять **два** реальных процесса `outline-server` (`node-a` со `shard_id = 1` и `node-b` со `shard_id = 2`), связанных секцией `[cluster]` (`mesh_listen` на `127.0.0.1:<udp_a>` и `127.0.0.1:<udp_b>`, общий `psk` и `obfuscation_key`), с двумя пользователями `alice` и `bob`;
   - поднять `outline-client` с группой `active_passive`, `shared_resume = true` (`single_exit` / `soft_switch`), где `uplink-a` смотрит на `node-a`, а `uplink-b` — на `node-b`;
   - открыть TCP-поток и UDP-сессию через `uplink-a` (`node-a` = `home`), затем уронить клиентский вход `node-a` (оставив живым его меш-порт и выход к цели!), вызвав failover / `soft_switch` клиента на `node-b` (`edge`);
   - проверить, что:
     * живой TCP-поток продолжил передачу через `node-b → mesh_relay → node-a` без переоткрытия соединения на целевом TCP-сервере;
     * живая UDP-сессия сохранила исходный внешний UDP source-порт `node-a`;
     * новое TCP-соединение клиента на `node-b` (с выученным `home_affinity` на `shard 1`) также выходит к цели с сокета `node-a`;
     * прямой запрос с учётными данными `bob` на `node-b` с `OwfOpenMode::Resume` и чужим `SessionId` пользователя `alice` получает `OwfOpenStatus::ResumeMiss` и не разрушает сессию `alice`!

- [ ] **Шаг 2: Прогнать весь набор `e2e_*` и закоммитить**

Run:
```bash
RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test e2e_owf_resume -- --test-threads=1
RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test 'e2e_*' -- --test-threads=1
git status --short
git add bins/outline-client/tests/
git diff --cached --name-only
git commit -m "test(e2e): add OWF Phase 3 cross-transport TCP/UDP resume and cluster mesh e2e suite" -- \
  bins/outline-client/tests/
```

---

### Задача 7 (Фаза 3.7): Синхронное обновление двуязычной документации (EN/RU), полный CI-гейт, проверка Linux в Docker и очистка debug-артефактов

**Files:**
- Modify: `AGENTS.md`
- Modify: `README.md`
- Modify: `README.ru.md`
- Modify: `bins/outline-server/README.md`
- Modify: `bins/outline-server/README.ru.md`
- Modify: `bins/outline-client/README.md`
- Modify: `bins/outline-client/README.ru.md`
- Modify: `bins/outline-server/docs/SESSION-RESUMPTION.md`
- Modify: `bins/outline-server/docs/SESSION-RESUMPTION.ru.md`
- Modify: `docs/CLUSTER.md`
- Modify: `docs/CLUSTER.ru.md`

**Interfaces:**
- Consumes: завершённая реализация Задач 1–6.
- Produces: синхронизированные EN/RU документы и полностью зелёный CI-гейт монорепо + `android/rust` + Linux cross/Docker проверка с чистым диском.

- [ ] **Шаг 1: Синхронно обновить все затронутые пары EN/RU документации и `AGENTS.md`**

1. В `bins/outline-server/docs/SESSION-RESUMPTION.md` и `bins/outline-server/docs/SESSION-RESUMPTION.ru.md`:
   - описать встроенный механизм `OWF` `Resume` в кадрах `OPEN` (`RESUME_CAPABLE`, `HAS_RESUME`, `down_acked`) и `OPEN_OK` (`SESSION_ISSUED`, `RESUME_HIT { up_acked, replay_len }`, `RESUME_MISS`, `RESUME_TRUNCATED`) без HTTP-заголовков `x-outline-*` и без внутрипоточных кадров `ORSM`/`ORDR`;
   - зафиксировать жёсткую изоляцию `(owner, ParkShape::{OwfTcp, OwfUdp})`, по-направленное правило парковки (`FIN` / `RESET` / `GOAWAY`), минимальный буфер `DownlinkRing` `64 КиБ` для `OwfTcp` и ограниченный буфер запаркованного UDP (`32` пакета / `64 КиБ`, метрика `outline_ss_orphan_udp_dropped_total`).
2. В `docs/CLUSTER.md` и `docs/CLUSTER.ru.md`:
   - описать поддержку `MeshProtocol::Owf` (`FLAG_OWF = 0x40`) в кластерном `mesh_relay` (`9443/udp`): привязку `HAS_HOME_AFFINITY` (с откатом на локальный выход за `1,2 с` при недоступности `home`) и межсерверную миграцию `OwfTcp` / `OwfUdp` с сохранением и повторной парковкой состояния на `home`-узле.
3. В `README.md` / `README.ru.md`, `bins/outline-server/README.md` / `README.ru.md`, `bins/outline-client/README.md` / `README.ru.md` и `AGENTS.md`:
   - актуализировать статус `OWF`: полная лестница `owf_h3 ↔ owf_h2 ↔ owf_h1` теперь поддерживает сквозной кросс-транспортный TCP и UDP `Resume` и кластерный `shared_resume` / `home_affinity`.
   - Проверить отсутствие запрещённых калек («носитель» вместо «карьер», «гейт» вместо «ворота») и соблюдение типографики `ru-text` в `*.ru.md`.

- [ ] **Шаг 2: Прогнать полный CI-гейт монорепо, `android/rust`, feature-matrix и Linux-сборку**

Run:
```bash
cargo fmt --check -p outline-server -p outline-client -p outline-ui \
  -p outline-metrics -p outline-net -p outline-routing -p outline-transport \
  -p outline-tun -p outline-uplink -p outline-wire \
  -p shadowsocks-crypto -p socks5-proto
cargo clippy --workspace --exclude sockudo-ws --exclude outline-windows --all-targets --no-deps -- -D warnings
cargo test --workspace --exclude sockudo-ws --exclude outline-windows
RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test 'e2e_*' -- --test-threads=1
(cd android/rust && cargo fmt --check && cargo clippy --no-deps -- -D warnings)

# Feature-matrix & monorepo invariants
cargo check -p outline-server --no-default-features
cargo check -p outline-client --no-default-features
cargo check -p outline-ui --no-default-features
cargo tree -i 'rustls@0.23' -e features | grep 'rustls feature "ring"' && exit 1 || true
bash .github/scripts/check-served-key-path.sh

# Linux-specific verification (cross-check / Docker)
AR="zig ar" RANLIB="zig ranlib" cargo zigbuild -p outline-server -p outline-client --target aarch64-unknown-linux-musl
```
Expected: все команды завершаются с кодом `0` и `0 warnings`.

- [ ] **Шаг 3: Закоммитить документацию и очистить промежуточные debug-артефакты компиляции**

Run:
```bash
git status --short
git add AGENTS.md README.md README.ru.md \
  bins/outline-server/README.md bins/outline-server/README.ru.md \
  bins/outline-client/README.md bins/outline-client/README.ru.md \
  bins/outline-server/docs/SESSION-RESUMPTION.md bins/outline-server/docs/SESSION-RESUMPTION.ru.md \
  docs/CLUSTER.md docs/CLUSTER.ru.md
git diff --cached --name-only
git commit -m "docs: document OWF Phase 3 cross-transport TCP/UDP resume and cluster mesh relay" -- \
  AGENTS.md README.md README.ru.md \
  bins/outline-server/README.md bins/outline-server/README.ru.md \
  bins/outline-client/README.md bins/outline-client/README.ru.md \
  bins/outline-server/docs/SESSION-RESUMPTION.md bins/outline-server/docs/SESSION-RESUMPTION.ru.md \
  docs/CLUSTER.md docs/CLUSTER.ru.md

# Clean intermediate debug/cross build artifacts to keep disk usage low
rm -rf target/debug target/aarch64-unknown-linux-musl android/rust/target/debug
git status --short
```
Expected: чистое рабочее дерево (`git status --short` пуст), промежуточные debug-артефакты очищены.
