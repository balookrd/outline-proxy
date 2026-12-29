//! Shared OWF error classification, terminal state tracking, and rejection diagnostics.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::anyhow;
use http::{HeaderMap, StatusCode};
use outline_wire::owf::{OwfOpenStatus, OwfResetCode};
use tracing::{debug, warn};
use url::Url;

use super::http_date::parse_http_date_unix;
use crate::fingerprint_profile::{Profile, TlsFingerprint};
use crate::{
    CarrierClosed, OwfCarrierBroken, OwfH1FlowCapReached, OwfProtocolReset, OwfServerReset,
    OwfUpstreamReset, TargetConnectRejected, find_typed,
};

pub(in crate::owf) fn tag_endpoint_unreachable_if_l4(err: anyhow::Error) -> anyhow::Error {
    if find_typed::<crate::L4ConnectError>(&err).is_some()
        && find_typed::<crate::EndpointUnreachable>(&err).is_none()
    {
        err.context(crate::EndpointUnreachable)
    } else {
        err
    }
}

#[cfg(feature = "h3")]
pub(in crate::owf) fn is_h3_goaway_or_closing(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    msg.contains("goaway")
        || msg.contains("closing")
        || msg.contains("h3_no_error")
        || msg.contains("request rejected")
}

pub(in crate::owf) fn is_h2_goaway(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    msg.contains("goaway")
        || msg.contains("go_away")
        || msg.contains("refused stream")
        || msg.contains("not a result of an error")
        || msg.contains("connection closed before message completed")
}

pub(in crate::owf) enum OwfUdpReadError {
    Plain(anyhow::Error),
    AbortNoReset(anyhow::Error),
    ResetAndFail(anyhow::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::owf) enum OwfTerminalCause {
    CleanFin,
    ClientCancelled,
    UpstreamReset,
    ServerReset(OwfResetCode),
    ProtocolReset,
    TargetRejected(OwfOpenStatus),
    CarrierBroken,
}

impl OwfTerminalCause {
    pub(in crate::owf) const fn metric_label(self) -> &'static str {
        match self {
            Self::CleanFin => "clean_fin",
            Self::ClientCancelled => "client_cancel",
            Self::UpstreamReset => "upstream_reset",
            Self::ServerReset(_) => "server_reset",
            Self::ProtocolReset => "protocol_reset",
            Self::TargetRejected(_) => "target_rejected",
            Self::CarrierBroken => "carrier_broken",
        }
    }

    pub(in crate::owf) const fn is_broken(self) -> bool {
        matches!(self, Self::CarrierBroken | Self::ProtocolReset)
    }
}

pub(in crate::owf) struct OwfTerminalState {
    cause: parking_lot::Mutex<Option<OwfTerminalCause>>,
    open_sent: AtomicBool,
    open_notify: tokio::sync::Notify,
    bytes_up: AtomicU64,
    bytes_down: AtomicU64,
    started_at: Instant,
    close_recorded: AtomicBool,
    /// Owning uplink captured from the active dial scope at construction time
    /// (`nuxt-msk`, `garage-bee`, ... or `"unknown"` outside an uplink scope).
    uplink: Arc<str>,
}

impl Default for OwfTerminalState {
    fn default() -> Self {
        Self {
            cause: parking_lot::Mutex::new(None),
            open_sent: AtomicBool::new(false),
            open_notify: tokio::sync::Notify::new(),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            started_at: Instant::now(),
            close_recorded: AtomicBool::new(false),
            uplink: crate::current_dial_uplink().unwrap_or_else(|| Arc::from("unknown")),
        }
    }
}

impl OwfTerminalState {
    pub(in crate::owf) fn add_bytes_up(&self, n: u64) {
        if n > 0 {
            self.bytes_up.fetch_add(n, Ordering::Relaxed);
        }
    }

    pub(in crate::owf) fn add_bytes_down(&self, n: u64) {
        if n > 0 {
            self.bytes_down.fetch_add(n, Ordering::Relaxed);
        }
    }

    pub(in crate::owf) fn record_stream_closed(
        &self,
        carrier: &'static str,
        transport: &'static str,
    ) {
        if self.close_recorded.swap(true, Ordering::AcqRel) {
            return;
        }
        let cause = self.get();
        let cause_label = cause.map_or("dropped", OwfTerminalCause::metric_label);
        outline_metrics::record_owf_stream_close(carrier, cause_label, transport, &self.uplink);
        if cause.is_some_and(OwfTerminalCause::is_broken) {
            let bytes_up = self.bytes_up.load(Ordering::Relaxed);
            let bytes_down = self.bytes_down.load(Ordering::Relaxed);
            let duration = self.started_at.elapsed();
            outline_metrics::record_owf_broken_stream(
                carrier,
                &self.uplink,
                bytes_up,
                bytes_down,
                duration,
            );
            debug!(
                carrier,
                cause = cause_label,
                bytes_up,
                bytes_down,
                duration_ms = duration.as_millis() as u64,
                "OWF client stream ended abnormally"
            );
        }
    }
    #[cfg(test)]
    pub(in crate::owf) fn recorded_uplink(&self) -> &str {
        &self.uplink
    }

    pub(in crate::owf) fn mark_open_sent(&self) {
        if !self.open_sent.swap(true, Ordering::Release) {
            self.open_notify.notify_waiters();
        }
    }

    pub(in crate::owf) async fn wait_open_sent(&self) {
        loop {
            let notified = self.open_notify.notified();
            if self.open_sent.load(Ordering::Acquire) {
                return;
            }
            notified.await;
        }
    }

    pub(in crate::owf) fn set(&self, cause: OwfTerminalCause) {
        let _ = self.try_set(cause);
    }

    /// Atomically records `cause` if no terminal cause has been recorded yet.
    /// Returns `true` when this call set the cause and `false` when another
    /// cause was already present.
    pub(in crate::owf) fn try_set(&self, cause: OwfTerminalCause) -> bool {
        let mut guard = self.cause.lock();
        if guard.is_none() {
            *guard = Some(cause);
            true
        } else {
            false
        }
    }

    pub(in crate::owf) fn get(&self) -> Option<OwfTerminalCause> {
        *self.cause.lock()
    }

    /// Records a carrier transport failure on the shared stream state before
    /// classifying the writer error. Writer I/O errors happen before (or
    /// without) the reader ever observing the broken transport; without the
    /// terminal cause a subsequent reader drop would report `dropped` instead
    /// of `carrier_broken`.
    pub(in crate::owf) fn carrier_error(
        &self,
        context: &str,
        raw_err: Option<anyhow::Error>,
    ) -> anyhow::Error {
        self.set(OwfTerminalCause::CarrierBroken);
        self.writer_error(context, raw_err)
    }

    pub(in crate::owf) fn writer_error(
        &self,
        context: &str,
        raw_err: Option<anyhow::Error>,
    ) -> anyhow::Error {
        match self.get() {
            Some(OwfTerminalCause::CleanFin) => {
                anyhow!("{context}: OWF stream closed by FIN").context(CarrierClosed)
            },
            Some(OwfTerminalCause::ClientCancelled) => {
                anyhow!("{context}: OWF stream cancelled locally").context(CarrierClosed)
            },
            Some(OwfTerminalCause::UpstreamReset) => {
                anyhow!("{context}: OWF upstream target reset").context(OwfUpstreamReset)
            },
            Some(OwfTerminalCause::ServerReset(code)) => {
                anyhow!("{context}: OWF server reset ({code:?})").context(OwfServerReset(code))
            },
            Some(OwfTerminalCause::ProtocolReset) => {
                anyhow!("{context}: OWF protocol error reset").context(OwfProtocolReset)
            },
            Some(OwfTerminalCause::TargetRejected(status)) => {
                anyhow!("{context}: OWF OPEN_OK rejected ({status:?})")
                    .context(TargetConnectRejected(status))
            },
            Some(OwfTerminalCause::CarrierBroken) | None => match raw_err {
                Some(err) => err.context(context.to_owned()).context(OwfCarrierBroken),
                None => anyhow!("{context}").context(OwfCarrierBroken),
            },
        }
    }
}

pub(in crate::owf) fn peer_reset_error(
    context: impl std::fmt::Display,
    code: OwfResetCode,
) -> anyhow::Error {
    let err = anyhow!("{context}: {code:?}");
    match code {
        OwfResetCode::UpstreamReset => err.context(OwfUpstreamReset),
        OwfResetCode::Abort | OwfResetCode::ResourceLimit => err.context(OwfServerReset(code)),
        OwfResetCode::ProtocolError => err.context(crate::OwfProtocolReset),
    }
}

pub(in crate::owf) fn warn_config_rejected(
    url: &Url,
    status: StatusCode,
    headers: &HeaderMap,
    reason: &str,
) {
    let client_unix_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let date_raw = headers.get(http::header::DATE).and_then(|v| v.to_str().ok());
    let server_unix_sec = date_raw.and_then(parse_http_date_unix);
    let skew_secs = server_unix_sec.map(|s| s as i64 - client_unix_sec as i64);

    let status_class = http_status_class(status);
    let hint = if status != StatusCode::OK {
        "possible DPI/middlebox response, wrong path, or auth fallback; check HTTP status, clock and owf_secret"
    } else {
        "check system clock and owf_secret"
    };

    warn!(
        %url,
        %status,
        status_class,
        server_date = ?date_raw,
        ?server_unix_sec,
        client_unix_sec,
        ?skew_secs,
        "{reason}: {hint}"
    );
}

pub(in crate::owf) const fn http_status_class(status: StatusCode) -> &'static str {
    match status.as_u16() {
        200..=299 => "2xx",
        300..=399 => "3xx",
        400..=499 => "4xx",
        500..=599 => "5xx",
        _ => "other",
    }
}

pub(in crate::owf) const fn fp_family_label(profile: Option<&Profile>) -> &'static str {
    match profile {
        Some(p) => match p.tls {
            TlsFingerprint::Chromium => "chrome",
            TlsFingerprint::Firefox => "firefox",
            TlsFingerprint::Safari => "safari",
        },
        None => "default",
    }
}

pub(in crate::owf) fn classify_owf_dial_stage(err: &anyhow::Error) -> &'static str {
    if find_typed::<OwfH1FlowCapReached>(err).is_some() {
        return "h1_cap";
    }
    let msg = format!("{err:#}").to_ascii_lowercase();
    if msg.contains("returned ") && msg.contains("owf ") {
        return "http_status";
    }
    if msg.contains("accept_tag") {
        return "accept_tag";
    }
    if msg.contains("open_ok") {
        return "open_ok";
    }
    if msg.contains("tls")
        || msg.contains("certificate")
        || msg.contains("handshake")
        || msg.contains("alpn")
        || msg.contains("unexpected eof")
    {
        return "tls";
    }
    if find_typed::<crate::L4ConnectError>(err).is_some() {
        return "l4";
    }
    if msg.contains("timed out") || msg.contains("timeout") {
        return "timeout";
    }
    "other"
}

pub(in crate::owf) fn classify_owf_fallback_reason(err: &anyhow::Error) -> &'static str {
    let msg = format!("{err:#}").to_ascii_lowercase();
    if msg.contains("accept_tag") {
        return "accept_tag";
    }
    if msg.contains("goaway") || msg.contains("go_away") || msg.contains("refused stream") {
        return "goaway";
    }
    if msg.contains("tls")
        || msg.contains("certificate")
        || msg.contains("handshake")
        || msg.contains("alpn")
    {
        return "tls";
    }
    if find_typed::<crate::L4ConnectError>(err).is_some() {
        return "l4";
    }
    if msg.contains("timed out") || msg.contains("timeout") {
        return "timeout";
    }
    "other"
}
