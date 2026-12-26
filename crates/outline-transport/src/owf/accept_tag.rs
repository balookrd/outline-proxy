//! Shared `accept_tag` prefix reader/verifier across H1, H2, and H3 OWF carriers.

use anyhow::{Context, Result, anyhow};
use bytes::BytesMut;
use http::{HeaderMap, StatusCode};
use http_body_util::BodyExt;
use outline_wire::owf::{AcceptMarkerCheck, verify_accept_marker_prefix};
use url::Url;

use super::error::{http_status_class, warn_config_rejected};
use crate::{OwfConfigRejectKind, OwfConfigRejected};

pub(in crate::owf) trait AcceptTagSource {
    async fn next_chunk(&mut self, buf: &mut BytesMut) -> Result<bool>;
}

impl AcceptTagSource for hyper::body::Incoming {
    async fn next_chunk(&mut self, buf: &mut BytesMut) -> Result<bool> {
        loop {
            match self.frame().await {
                Some(Ok(frame)) => {
                    if let Some(data) = frame.data_ref()
                        && !data.is_empty()
                    {
                        buf.extend_from_slice(data);
                        return Ok(true);
                    }
                },
                Some(Err(err)) => {
                    return Err(anyhow!(err)).context("OWF response body during accept_tag");
                },
                None => return Ok(false),
            }
        }
    }
}

/// Metadata of one OWF dial response whose accept-marker is being verified.
#[derive(Clone, Copy)]
pub(in crate::owf) struct AcceptTagCheck<'a> {
    pub(in crate::owf) url: &'a Url,
    pub(in crate::owf) status: StatusCode,
    pub(in crate::owf) resp_headers: &'a HeaderMap,
    pub(in crate::owf) carrier: &'static str,
    pub(in crate::owf) expected_tag: &'a [u8; 16],
    pub(in crate::owf) dial_uplink: &'a str,
    pub(in crate::owf) dial_source: &'static str,
}

/// Reads response chunks via `source` until the leading `PAD` accept-marker is
/// verified against `expected_tag`, advancing `read_buf` past the consumed marker.
pub(in crate::owf) async fn read_and_verify_accept_marker<S: AcceptTagSource>(
    check: &AcceptTagCheck<'_>,
    read_buf: &mut BytesMut,
    source: &mut S,
) -> Result<()> {
    let AcceptTagCheck {
        url,
        status,
        resp_headers,
        carrier,
        expected_tag,
        dial_uplink,
        dial_source,
    } = *check;
    loop {
        match verify_accept_marker_prefix(read_buf, expected_tag) {
            AcceptMarkerCheck::Verified { consumed } => {
                outline_metrics::add_owf_frame_bytes(carrier, "down", "pad", consumed as u64);
                let _ = read_buf.split_to(consumed);
                return Ok(());
            },
            AcceptMarkerCheck::Rejected => {
                outline_metrics::record_owf_config_rejected(
                    carrier,
                    "accept_tag_mismatch",
                    http_status_class(status),
                    dial_uplink,
                    dial_source,
                );
                warn_config_rejected(
                    url,
                    status,
                    resp_headers,
                    &format!("OWF {carrier} accept_tag verification rejected"),
                );
                return Err(anyhow!("OWF {carrier} accept_tag verification failed")
                    .context(OwfConfigRejectKind::AcceptTagMismatch)
                    .context(OwfConfigRejected));
            },
            AcceptMarkerCheck::NeedMore => {
                if !source.next_chunk(read_buf).await? {
                    outline_metrics::record_owf_config_rejected(
                        carrier,
                        "accept_tag_eof",
                        http_status_class(status),
                        dial_uplink,
                        dial_source,
                    );
                    warn_config_rejected(
                        url,
                        status,
                        resp_headers,
                        &format!("OWF {carrier} response ended before accept_tag"),
                    );
                    return Err(anyhow!("OWF {carrier} response ended before accept_tag")
                        .context(OwfConfigRejectKind::AcceptTagEof)
                        .context(OwfConfigRejected));
                }
            },
        }
    }
}
