//! Bounded snapshot of authenticated inbound sessions for the Control API.

mod carrier;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

use outline_wire::owf::OwfDeviceId;
use parking_lot::Mutex;
use serde::Serialize;

use crate::metrics::{AppProtocol, Protocol, Transport};

pub(crate) use carrier::Carrier;
pub(in crate::server) use carrier::{
    Anchor, current, observe, spawn_with_anchor, spawn_with_carrier, tcp_layer,
};

const MAX_SESSIONS: usize = 8192;
const MAX_ADDITIONAL_UDP_USERS: usize = 16;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Traffic {
    Tcp,
    Udp,
    Mux,
}

impl Traffic {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Mux => "mux",
        }
    }
}

impl From<Transport> for Traffic {
    fn from(transport: Transport) -> Self {
        match transport {
            Transport::Tcp => Self::Tcp,
            Transport::Udp => Self::Udp,
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct SessionKey {
    user: Arc<str>,
    protocol: AppProtocol,
    carrier: Protocol,
    traffic: Traffic,
    device_id: Option<OwfDeviceId>,
}

impl SessionKey {
    pub(crate) fn new(
        user: Arc<str>,
        protocol: AppProtocol,
        carrier: Protocol,
        traffic: impl Into<Traffic>,
    ) -> Self {
        let carrier = match (protocol, carrier) {
            (AppProtocol::Owf, Protocol::XhttpH1) => Protocol::Http1,
            (AppProtocol::Owf, Protocol::XhttpH2) => Protocol::Http2,
            (AppProtocol::Owf, Protocol::XhttpH3) => Protocol::Http3,
            _ => carrier,
        };
        Self {
            user,
            protocol,
            carrier,
            traffic: traffic.into(),
            device_id: None,
        }
    }

    pub(crate) fn with_device_id(mut self, device_id: Option<OwfDeviceId>) -> Self {
        self.device_id = device_id;
        self
    }
}

#[derive(Clone)]
struct LiveSession {
    key: SessionKey,
    source: Option<carrier::Source>,
}

#[derive(Default)]
struct State {
    next_id: u64,
    sessions: HashMap<u64, LiveSession>,
    omitted: usize,
}

pub(crate) struct Registry {
    capacity: usize,
    state: Mutex<State>,
}

impl Default for Registry {
    fn default() -> Self {
        Self::new(MAX_SESSIONS)
    }
}

impl Registry {
    fn new(capacity: usize) -> Self {
        Self { capacity, state: Mutex::default() }
    }

    fn open(self: &Arc<Self>, key: SessionKey, source: Option<carrier::Source>) -> SessionGuard {
        let mut state = self.state.lock();
        let id = if state.sessions.len() >= self.capacity {
            state.omitted += 1;
            None
        } else {
            let id = state.next_id;
            state.next_id += 1;
            state.sessions.insert(id, LiveSession { key, source });
            Some(id)
        };
        SessionGuard { registry: Arc::clone(self), id }
    }

    pub(crate) fn open_current(self: &Arc<Self>, key: SessionKey) -> SessionGuard {
        self.open(key, carrier::active_source())
    }

    fn omit(self: &Arc<Self>) -> SessionGuard {
        self.state.lock().omitted += 1;
        SessionGuard { registry: Arc::clone(self), id: None }
    }

    pub(crate) fn snapshot(&self) -> Snapshot {
        let (sessions, truncated) = {
            let state = self.state.lock();
            (state.sessions.values().cloned().collect::<Vec<_>>(), state.omitted > 0)
        };
        let mut grouped = BTreeMap::<SessionKey, Aggregate>::new();
        let mut samples = HashMap::new();
        for session in sessions {
            let row = grouped.entry(session.key).or_default();
            row.sessions += 1;
            if let Some(carrier) = session.source.and_then(|source| source.connection()) {
                let id = carrier.as_ptr();
                if row.carriers.insert(id)
                    && let Some(sample) = samples
                        .entry(id)
                        .or_insert_with(|| carrier.upgrade().and_then(|carrier| carrier.sample()))
                {
                    if let Some(rtt_ms) = sample.rtt_ms {
                        row.rtt_sum += rtt_ms;
                        row.rtt_count += 1;
                    }
                    if sample.sent != 0 {
                        row.lost += sample.lost.min(sample.sent) as u128;
                        row.sent += sample.sent as u128;
                        row.quality_kind = Some(sample.kind);
                    }
                }
            }
        }

        Snapshot {
            truncated,
            sessions: grouped
                .into_iter()
                .map(|(key, row)| SessionView {
                    user: key.user.to_string(),
                    protocol: key.protocol.as_str(),
                    carrier: key.carrier.as_str(),
                    transport: key.traffic.as_str(),
                    device_id: key.device_id.map(|id| id.to_hex()),
                    sessions: row.sessions,
                    rtt_ms: (row.rtt_count > 0).then(|| row.rtt_sum / f64::from(row.rtt_count)),
                    quality: row.quality_kind.map(|kind| Quality {
                        kind,
                        ratio: row.lost as f64 / row.sent as f64,
                    }),
                })
                .collect(),
        }
    }
}

#[derive(Default)]
pub(in crate::server) struct MixedUdpSessions {
    users: HashMap<Arc<str>, SessionGuard>,
    excess: Option<SessionGuard>,
}

impl MixedUdpSessions {
    pub(in crate::server) fn track(&mut self, registry: &Arc<Registry>, key: SessionKey) {
        if self.users.contains_key(&key.user) {
            return;
        }
        if self.users.len() >= MAX_ADDITIONAL_UDP_USERS {
            self.excess.get_or_insert_with(|| registry.omit());
            return;
        }
        self.users.insert(Arc::clone(&key.user), registry.open_current(key));
    }
}

pub(crate) struct SessionGuard {
    registry: Arc<Registry>,
    id: Option<u64>,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        let mut state = self.registry.state.lock();
        if let Some(id) = self.id {
            state.sessions.remove(&id);
        } else {
            state.omitted -= 1;
        }
    }
}

#[derive(Default)]
struct Aggregate {
    sessions: usize,
    carriers: HashSet<*const Carrier>,
    rtt_sum: f64,
    rtt_count: u32,
    quality_kind: Option<QualityKind>,
    sent: u128,
    lost: u128,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum QualityKind {
    QuicLoss,
    #[cfg(target_os = "linux")]
    TcpRetransmits,
}

#[derive(Serialize)]
struct Quality {
    kind: QualityKind,
    ratio: f64,
}

#[derive(Default, Serialize)]
pub(crate) struct Snapshot {
    sessions: Vec<SessionView>,
    truncated: bool,
}

#[derive(Serialize)]
struct SessionView {
    user: String,
    protocol: &'static str,
    carrier: &'static str,
    transport: &'static str,
    device_id: Option<String>,
    sessions: usize,
    rtt_ms: Option<f64>,
    quality: Option<Quality>,
}
