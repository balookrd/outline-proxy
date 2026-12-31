use crate::owf::diagnostics::DiagnosticBatch;

/// Event codes are positional in an append-only table. Reordering or inserting
/// in the middle silently changes the meaning of historical wire batches, so
/// pin the first, some legacy/middle and final entries explicitly.
#[test]
fn diagnostic_event_codes_are_append_only() {
    let batch = DiagnosticBatch::from_labels(
        [0; 16],
        &[
            ("h3", "ok"),
            ("network", "none"),
            ("ss_ws_h3", "timeout"),
            ("vless_xhttp_h2", "runtime"),
            ("vless_udp_xhttp_h3", "other"),
        ],
    )
    .expect("all snapshot labels must remain known");
    assert_eq!(batch.wire_codes(), &[1, 35, 62, 100, 156]);
}

#[test]
fn diagnostic_codes_roundtrip_and_reject_unknown_labels() {
    let labels = [("ss_ws_h3", "timeout"), ("vless_xhttp_h2", "runtime")];
    let batch = DiagnosticBatch::from_labels([1; 16], &labels).unwrap();
    assert_eq!(batch.labels().collect::<Vec<_>>(), labels.to_vec());
    assert!(DiagnosticBatch::from_labels([1; 16], &[("ss_ws_h3", "arbitrary text")]).is_none());
}
