//! Shared OWF error classification, terminal state tracking, and rejection diagnostics.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::anyhow;
use http::{HeaderMap, StatusCode};
use outline_wire::owf::{OwfOpenStatus, OwfResetCode};
use tracing::warn;
use url::Url;

use super::http_date::parse_http_date_unix;
use crate::{
    OwfCarrierBroken, OwfServerReset, OwfUpstreamReset, TargetConnectRejected, WsClosed, find_typed,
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
    UpstreamReset,
    ServerReset(OwfResetCode),
    TargetRejected(OwfOpenStatus),
}

#[derive(Default)]
pub(in crate::owf) struct OwfTerminalState {
    cause: parking_lot::Mutex<Option<OwfTerminalCause>>,
    open_sent: AtomicBool,
    open_notify: tokio::sync::Notify,
}

impl OwfTerminalState {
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
        let mut guard = self.cause.lock();
        if guard.is_none() {
            *guard = Some(cause);
        }
    }

    pub(in crate::owf) fn get(&self) -> Option<OwfTerminalCause> {
        *self.cause.lock()
    }

    pub(in crate::owf) fn writer_error(
        &self,
        context: &str,
        raw_err: Option<anyhow::Error>,
    ) -> anyhow::Error {
        match self.get() {
            Some(OwfTerminalCause::CleanFin) => {
                anyhow!("{context}: OWF stream closed by FIN").context(WsClosed)
            },
            Some(OwfTerminalCause::UpstreamReset) => {
                anyhow!("{context}: OWF upstream target reset").context(OwfUpstreamReset)
            },
            Some(OwfTerminalCause::ServerReset(code)) => {
                anyhow!("{context}: OWF server reset ({code:?})").context(OwfServerReset(code))
            },
            Some(OwfTerminalCause::TargetRejected(status)) => {
                anyhow!("{context}: OWF OPEN_OK rejected ({status:?})")
                    .context(TargetConnectRejected(status))
            },
            None => match raw_err {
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

    warn!(
        %url,
        %status,
        server_date = ?date_raw,
        ?server_unix_sec,
        client_unix_sec,
        ?skew_secs,
        "{reason}: check system clock and owf_secret"
    );
}
