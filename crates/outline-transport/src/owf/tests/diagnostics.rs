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
    state.record_stream_closed("h3");
    state.record_stream_closed("h3");
}
