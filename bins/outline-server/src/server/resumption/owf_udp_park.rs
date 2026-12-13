//! Parked OWF multi-target UDP session with bounded packet buffering (32 pkt / 64 KiB).

use std::{collections::VecDeque, net::SocketAddr, sync::Arc};

use bytes::Bytes;
use outline_net::task::AbortOnDrop;
use tokio::sync::{mpsc, oneshot};

use crate::{
    metrics::{DeviceEntry, Metrics},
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
    pub(crate) device_entry: Option<Arc<DeviceEntry>>,
}

type CollectorHarvest = (VecDeque<(SocketAddr, Bytes)>, mpsc::Receiver<(SocketAddr, Bytes)>);

pub(crate) struct ParkedOwfUdp {
    sockets: UdpSocketPair,
    nat_slot_guard: NatSessionSlotGuard,
    default_resolved: SocketAddr,
    device_entry: Option<Arc<DeviceEntry>>,
    stop_tx: oneshot::Sender<()>,
    harvest_rx: oneshot::Receiver<CollectorHarvest>,
    _collector_task: AbortOnDrop<()>,
}

impl ParkedOwfUdp {
    pub(crate) fn owner(&self) -> &Arc<str> {
        self.nat_slot_guard.user_id()
    }

    pub(crate) fn with_device_entry(mut self, device_entry: Option<Arc<DeviceEntry>>) -> Self {
        self.device_entry = device_entry;
        self
    }

    pub(crate) fn spawn_parked(
        sockets: UdpSocketPair,
        rx_upstream: mpsc::Receiver<(SocketAddr, Bytes)>,
        nat_slot_guard: NatSessionSlotGuard,
        default_resolved: SocketAddr,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self::spawn_parked_with_initial(
            sockets,
            rx_upstream,
            nat_slot_guard,
            default_resolved,
            metrics,
            VecDeque::new(),
        )
    }

    pub(crate) fn spawn_parked_with_initial(
        sockets: UdpSocketPair,
        mut rx_upstream: mpsc::Receiver<(SocketAddr, Bytes)>,
        nat_slot_guard: NatSessionSlotGuard,
        default_resolved: SocketAddr,
        metrics: Arc<Metrics>,
        initial_packets: VecDeque<(SocketAddr, Bytes)>,
    ) -> Self {
        let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
        let (harvest_tx, harvest_rx) = oneshot::channel::<CollectorHarvest>();
        let handle = tokio::spawn(async move {
            let mut queue = ParkedUdpQueue::new();
            for (from, pkt) in initial_packets {
                let dropped = queue.push(from, pkt);
                metrics.record_orphan_udp_dropped(dropped);
            }
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    maybe_pkt = rx_upstream.recv() => {
                        match maybe_pkt {
                            Some((from, pkt)) => {
                                let dropped = queue.push(from, pkt);
                                metrics.record_orphan_udp_dropped(dropped);
                            },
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
            device_entry: None,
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
            device_entry,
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
            device_entry,
        }
    }
}
