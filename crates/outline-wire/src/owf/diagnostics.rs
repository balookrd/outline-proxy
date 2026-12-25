//! Bounded diagnostic batches carried inside an authenticated OWF OPEN.

pub const MAX_DIAGNOSTIC_EVENTS: usize = 50;
const EVENT_LABELS: &[(&str, &str)] = &[
    ("h3", "ok"),
    ("h3", "timeout"),
    ("h3", "l4"),
    ("h3", "tls"),
    ("h3", "http_status"),
    ("h3", "accept_tag"),
    ("h3", "open_ok"),
    ("h3", "h1_cap"),
    ("h3", "other"),
    ("h3", "fallback"),
    ("h2", "ok"),
    ("h2", "timeout"),
    ("h2", "l4"),
    ("h2", "tls"),
    ("h2", "http_status"),
    ("h2", "accept_tag"),
    ("h2", "open_ok"),
    ("h2", "h1_cap"),
    ("h2", "other"),
    ("h2", "fallback"),
    ("h1", "ok"),
    ("h1", "timeout"),
    ("h1", "l4"),
    ("h1", "tls"),
    ("h1", "http_status"),
    ("h1", "accept_tag"),
    ("h1", "open_ok"),
    ("h1", "h1_cap"),
    ("h1", "other"),
    ("h1", "fallback"),
    ("network", "wifi"),
    ("network", "mobile"),
    ("network", "ethernet"),
    ("network", "other"),
    ("network", "none"),
    ("ss", "direct"),
    ("ss", "ws_h1"),
    ("ss", "ws_h2"),
    ("ss", "ws_h3"),
    ("ss", "xhttp_h1"),
    ("ss", "xhttp_h2"),
    ("ss", "xhttp_h3"),
    ("vless", "direct"),
    ("vless", "ws_h1"),
    ("vless", "ws_h2"),
    ("vless", "ws_h3"),
    ("vless", "xhttp_h1"),
    ("vless", "xhttp_h2"),
    ("vless", "xhttp_h3"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticBatch {
    pub id: [u8; 16],
    codes: Vec<u8>,
}

impl DiagnosticBatch {
    pub fn from_labels(id: [u8; 16], labels: &[(&str, &str)]) -> Option<Self> {
        if labels.is_empty() || labels.len() > MAX_DIAGNOSTIC_EVENTS {
            return None;
        }
        let codes = labels
            .iter()
            .map(|label| {
                EVENT_LABELS
                    .iter()
                    .position(|known| known == label)
                    .map(|index| (index + 1) as u8)
            })
            .collect::<Option<Vec<_>>>()?;
        Some(Self { id, codes })
    }

    pub fn labels(&self) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
        self.codes.iter().map(|code| EVENT_LABELS[usize::from(*code) - 1])
    }

    pub(super) fn encode(&self, out: &mut bytes::BytesMut) {
        use bytes::BufMut;
        out.put_slice(&self.id);
        out.put_u8(self.codes.len() as u8);
        out.put_slice(&self.codes);
    }

    pub(super) fn decode(body: &[u8]) -> Option<Self> {
        if body.len() < 18 {
            return None;
        }
        let count = usize::from(body[16]);
        if count == 0 || count > MAX_DIAGNOSTIC_EVENTS || body.len() != 17 + count {
            return None;
        }
        if body[17..]
            .iter()
            .any(|code| *code == 0 || usize::from(*code) > EVENT_LABELS.len())
        {
            return None;
        }
        Some(Self {
            id: body[..16].try_into().ok()?,
            codes: body[17..].to_vec(),
        })
    }
}
