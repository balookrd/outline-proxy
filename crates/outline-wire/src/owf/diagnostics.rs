//! Bounded diagnostic batches carried inside an authenticated OWF OPEN.

pub const MAX_DIAGNOSTIC_EVENTS: usize = 50;
// Event codes are encoded as 1-based `u8` values; the table is append-only so
// historical wire codes (including legacy `ws_*` entries) stay stable.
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
    ("ss_direct", "timeout"),
    ("ss_direct", "connect"),
    ("ss_direct", "runtime"),
    ("ss_direct", "other"),
    ("ss_ws_h1", "timeout"),
    ("ss_ws_h1", "connect"),
    ("ss_ws_h1", "runtime"),
    ("ss_ws_h1", "other"),
    ("ss_ws_h2", "timeout"),
    ("ss_ws_h2", "connect"),
    ("ss_ws_h2", "runtime"),
    ("ss_ws_h2", "other"),
    ("ss_ws_h3", "timeout"),
    ("ss_ws_h3", "connect"),
    ("ss_ws_h3", "runtime"),
    ("ss_ws_h3", "other"),
    ("ss_xhttp_h1", "timeout"),
    ("ss_xhttp_h1", "connect"),
    ("ss_xhttp_h1", "runtime"),
    ("ss_xhttp_h1", "other"),
    ("ss_xhttp_h2", "timeout"),
    ("ss_xhttp_h2", "connect"),
    ("ss_xhttp_h2", "runtime"),
    ("ss_xhttp_h2", "other"),
    ("ss_xhttp_h3", "timeout"),
    ("ss_xhttp_h3", "connect"),
    ("ss_xhttp_h3", "runtime"),
    ("ss_xhttp_h3", "other"),
    ("vless_direct", "timeout"),
    ("vless_direct", "connect"),
    ("vless_direct", "runtime"),
    ("vless_direct", "other"),
    ("vless_ws_h1", "timeout"),
    ("vless_ws_h1", "connect"),
    ("vless_ws_h1", "runtime"),
    ("vless_ws_h1", "other"),
    ("vless_ws_h2", "timeout"),
    ("vless_ws_h2", "connect"),
    ("vless_ws_h2", "runtime"),
    ("vless_ws_h2", "other"),
    ("vless_ws_h3", "timeout"),
    ("vless_ws_h3", "connect"),
    ("vless_ws_h3", "runtime"),
    ("vless_ws_h3", "other"),
    ("vless_xhttp_h1", "timeout"),
    ("vless_xhttp_h1", "connect"),
    ("vless_xhttp_h1", "runtime"),
    ("vless_xhttp_h1", "other"),
    ("vless_xhttp_h2", "timeout"),
    ("vless_xhttp_h2", "connect"),
    ("vless_xhttp_h2", "runtime"),
    ("vless_xhttp_h2", "other"),
    ("vless_xhttp_h3", "timeout"),
    ("vless_xhttp_h3", "connect"),
    ("vless_xhttp_h3", "runtime"),
    ("vless_xhttp_h3", "other"),
    ("h1", "runtime"),
    ("h2", "runtime"),
    ("h3", "runtime"),
    ("ss_udp_ws_h1", "timeout"),
    ("ss_udp_ws_h1", "connect"),
    ("ss_udp_ws_h1", "runtime"),
    ("ss_udp_ws_h1", "other"),
    ("ss_udp_ws_h2", "timeout"),
    ("ss_udp_ws_h2", "connect"),
    ("ss_udp_ws_h2", "runtime"),
    ("ss_udp_ws_h2", "other"),
    ("ss_udp_ws_h3", "timeout"),
    ("ss_udp_ws_h3", "connect"),
    ("ss_udp_ws_h3", "runtime"),
    ("ss_udp_ws_h3", "other"),
    ("ss_udp_xhttp_h1", "timeout"),
    ("ss_udp_xhttp_h1", "connect"),
    ("ss_udp_xhttp_h1", "runtime"),
    ("ss_udp_xhttp_h1", "other"),
    ("ss_udp_xhttp_h2", "timeout"),
    ("ss_udp_xhttp_h2", "connect"),
    ("ss_udp_xhttp_h2", "runtime"),
    ("ss_udp_xhttp_h2", "other"),
    ("ss_udp_xhttp_h3", "timeout"),
    ("ss_udp_xhttp_h3", "connect"),
    ("ss_udp_xhttp_h3", "runtime"),
    ("ss_udp_xhttp_h3", "other"),
    ("vless_udp_ws_h1", "timeout"),
    ("vless_udp_ws_h1", "connect"),
    ("vless_udp_ws_h1", "runtime"),
    ("vless_udp_ws_h1", "other"),
    ("vless_udp_ws_h2", "timeout"),
    ("vless_udp_ws_h2", "connect"),
    ("vless_udp_ws_h2", "runtime"),
    ("vless_udp_ws_h2", "other"),
    ("vless_udp_ws_h3", "timeout"),
    ("vless_udp_ws_h3", "connect"),
    ("vless_udp_ws_h3", "runtime"),
    ("vless_udp_ws_h3", "other"),
    ("vless_udp_xhttp_h1", "timeout"),
    ("vless_udp_xhttp_h1", "connect"),
    ("vless_udp_xhttp_h1", "runtime"),
    ("vless_udp_xhttp_h1", "other"),
    ("vless_udp_xhttp_h2", "timeout"),
    ("vless_udp_xhttp_h2", "connect"),
    ("vless_udp_xhttp_h2", "runtime"),
    ("vless_udp_xhttp_h2", "other"),
    ("vless_udp_xhttp_h3", "timeout"),
    ("vless_udp_xhttp_h3", "connect"),
    ("vless_udp_xhttp_h3", "runtime"),
    ("vless_udp_xhttp_h3", "other"),
];

const _: () = assert!(EVENT_LABELS.len() <= u8::MAX as usize);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticBatch {
    pub id: [u8; 16],
    codes: Vec<u8>,
    timestamps: Option<Vec<u32>>,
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
        Some(Self { id, codes, timestamps: None })
    }

    pub fn with_timestamps(mut self, timestamps: Vec<u32>) -> Option<Self> {
        if timestamps.len() != self.codes.len() {
            return None;
        }
        self.timestamps = Some(timestamps);
        Some(self)
    }

    pub fn timestamps(&self) -> Option<&[u32]> {
        self.timestamps.as_deref()
    }

    #[cfg(test)]
    pub(crate) fn wire_codes(&self) -> &[u8] {
        &self.codes
    }

    pub fn labels(&self) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
        self.codes.iter().map(|code| EVENT_LABELS[usize::from(*code) - 1])
    }

    pub(super) fn encode(&self, out: &mut bytes::BytesMut) {
        use bytes::BufMut;
        out.put_slice(&self.id);
        out.put_u8(self.codes.len() as u8);
        out.put_slice(&self.codes);
        if let Some(timestamps) = &self.timestamps {
            for timestamp in timestamps {
                out.put_u32(*timestamp);
            }
        }
    }

    pub(super) fn decode(body: &[u8]) -> Option<Self> {
        if body.len() < 18 {
            return None;
        }
        let count = usize::from(body[16]);
        if count == 0
            || count > MAX_DIAGNOSTIC_EVENTS
            || (body.len() != 17 + count && body.len() != 17 + count * 5)
        {
            return None;
        }
        if body[17..17 + count]
            .iter()
            .any(|code| *code == 0 || usize::from(*code) > EVENT_LABELS.len())
        {
            return None;
        }
        Some(Self {
            id: body[..16].try_into().ok()?,
            codes: body[17..17 + count].to_vec(),
            timestamps: if body.len() == 17 + count * 5 {
                Some(
                    body[17 + count..]
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|v| u32::from_be_bytes(*v))
                        .collect(),
                )
            } else {
                None
            },
        })
    }
}
