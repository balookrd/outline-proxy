use anyhow::anyhow;
use http::StatusCode;

use crate::owf::error::{
    OwfTerminalCause, OwfTerminalState, classify_owf_dial_stage, classify_owf_fallback_reason,
    fp_family_label, http_status_class,
};
use crate::{L4ConnectError, OwfH1FlowCapReached};

#[test]
fn http_status_class_buckets_standard_ranges() {
    assert_eq!(http_status_class(StatusCode::OK), "2xx");
    assert_eq!(http_status_class(StatusCode::FOUND), "3xx");
    assert_eq!(http_status_class(StatusCode::FORBIDDEN), "4xx");
    assert_eq!(http_status_class(StatusCode::BAD_GATEWAY), "5xx");
    assert_eq!(http_status_class(StatusCode::SWITCHING_PROTOCOLS), "other");
}

#[test]
fn fp_family_label_maps_none_to_default() {
    assert_eq!(fp_family_label(None), "default");
}

#[test]
fn dial_stage_and_fallback_reason_classifiers_distinguish_dpi_phases() {
    let h1_cap = anyhow!("flow cap").context(OwfH1FlowCapReached);
    assert_eq!(classify_owf_dial_stage(&h1_cap), "h1_cap");

    let http_err = anyhow!("OWF h2 server returned 403 Forbidden");
    assert_eq!(classify_owf_dial_stage(&http_err), "http_status");

    let accept_err = anyhow!("OWF h3 accept_tag verification failed");
    assert_eq!(classify_owf_dial_stage(&accept_err), "accept_tag");
    assert_eq!(classify_owf_fallback_reason(&accept_err), "accept_tag");

    let tls_err = anyhow!("TLS handshake unexpected EOF");
    assert_eq!(classify_owf_dial_stage(&tls_err), "tls");
    assert_eq!(classify_owf_fallback_reason(&tls_err), "tls");

    let l4_err = anyhow!("connection refused").context(L4ConnectError);
    assert_eq!(classify_owf_dial_stage(&l4_err), "l4");
    assert_eq!(classify_owf_fallback_reason(&l4_err), "l4");

    let goaway_err = anyhow!("HTTP/2 GOAWAY received");
    assert_eq!(classify_owf_fallback_reason(&goaway_err), "goaway");

    let timeout_err = anyhow!("OWF h3 dial timed out");
    assert_eq!(classify_owf_dial_stage(&timeout_err), "timeout");
    assert_eq!(classify_owf_fallback_reason(&timeout_err), "timeout");
}

#[cfg(feature = "metrics")]
#[tokio::test]
async fn dial_metrics_attribution_carries_uplink_and_source() {
    crate::with_dial_uplink_scope("nuxt-msk", async {
        crate::owf::record_dial(crate::owf::DialSource::Traffic, "h3", "chrome", "l4");
        crate::owf::record_fallback(crate::owf::DialSource::Probe, "h3", "h2", "tls");
    })
    .await;
    crate::owf::record_dial(crate::owf::DialSource::Probe, "h2", "firefox", "timeout");

    let rendered = outline_metrics::render_prometheus(&[]).unwrap_or_default();
    for needle in [
        "outline_ws_owf_dial_total{carrier=\"h3\",fp=\"chrome\",source=\"traffic\",stage=\"l4\",uplink=\"nuxt-msk\"}",
        "outline_ws_owf_fallback_total{from=\"h3\",reason=\"tls\",source=\"probe\",to=\"h2\",uplink=\"nuxt-msk\"}",
        "outline_ws_owf_dial_total{carrier=\"h2\",fp=\"firefox\",source=\"probe\",stage=\"timeout\",uplink=\"unknown\"}",
    ] {
        assert!(rendered.contains(needle), "missing `{needle}` in rendered metrics");
    }
}

#[tokio::test]
async fn terminal_state_captures_dial_uplink_scope() {
    let outside = OwfTerminalState::default();
    assert_eq!(outside.recorded_uplink(), "unknown");

    let inside = crate::with_dial_uplink_scope("nuxt-msk", async {
        let state = OwfTerminalState::default();
        state.recorded_uplink().to_owned()
    })
    .await;
    assert_eq!(inside, "nuxt-msk");
    assert_eq!(
        crate::current_dial_uplink().as_deref().map(str::to_owned),
        None,
        "dial uplink scope must not leak outside the wrapped future"
    );
}

#[test]
fn terminal_state_tracks_broken_cause_and_bytes_idempotently() {
    let state = OwfTerminalState::default();
    state.add_bytes_up(16384);
    state.add_bytes_down(32768);
    state.set(OwfTerminalCause::CarrierBroken);
    state.set(OwfTerminalCause::CleanFin);
    assert_eq!(state.get(), Some(OwfTerminalCause::CarrierBroken));
    assert!(OwfTerminalCause::CarrierBroken.is_broken());
    assert!(OwfTerminalCause::ProtocolReset.is_broken());
    assert!(!OwfTerminalCause::CleanFin.is_broken());
    // Recording twice must not panic and must be idempotent.
    state.record_stream_closed("h3", "tcp");
    state.record_stream_closed("h3", "tcp");
}

#[cfg(feature = "h3")]
#[test]
fn owf_h3_tcp_enables_early_shaper_and_splits_initial_burst_with_covers() {
    use bytes::BytesMut;
    use outline_wire::owf::{OwfFrame, OwfStreamDecoder};

    assert!(
        crate::owf::codec_io::new_h3_shaper(true).is_none(),
        "UDP streams must not enable TCP EarlyShaper"
    );
    let mut saw_cover = false;
    let payload = vec![0xab; 1964];
    for _ in 0..64 {
        let mut shaper = crate::owf::codec_io::new_h3_shaper(false);
        assert!(shaper.is_some(), "H3 TCP OWF stream must enable EarlyShaper");
        let (records, _pad, cover) =
            crate::owf::codec_io::build_shaped_owf_records(&mut shaper, None, &payload).unwrap();
        assert!(records.len() >= 2, "1964-byte ClientHello must split into >= 2 H3 records");
        if cover > 0 {
            saw_cover = true;
        }
        let mut wire = BytesMut::new();
        for rec in records {
            wire.extend_from_slice(&rec);
        }
        let mut decoder = OwfStreamDecoder::new_after_open(false);
        let mut decoded = Vec::new();
        while let Some(frame) = decoder.decode(&mut wire).unwrap() {
            if let OwfFrame::Data(chunk) = frame {
                decoded.extend_from_slice(&chunk);
            }
        }
        assert_eq!(decoded, payload);
    }
    assert!(saw_cover, "H3 EarlyShaper must emit lead-in cover frames");
}
