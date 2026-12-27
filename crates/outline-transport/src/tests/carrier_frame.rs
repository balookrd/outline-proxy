use super::{CarrierClose, CarrierError, CarrierFrame};

/// Inner source error used to prove `CarrierError::Other` keeps the chain.
#[derive(Debug, thiserror::Error)]
#[error("inner cause")]
struct InnerCause;

/// Outer error that wraps `InnerCause`, mirroring how a caller hands a real
/// error (with context/source) into the carrier error.
#[derive(Debug, thiserror::Error)]
#[error("outer error")]
struct OuterError(#[source] InnerCause);

#[test]
fn other_preserves_source_chain_and_display() {
    let err = CarrierError::other(OuterError(InnerCause));
    assert_eq!(err.to_string(), "outer error");

    let source = std::error::Error::source(&err).expect("source must survive boxing");
    assert!(
        source.downcast_ref::<OuterError>().is_some(),
        "the boxed outer error must be downcastable from source()",
    );
    let inner = source.source().expect("inner source must survive");
    assert!(inner.downcast_ref::<InnerCause>().is_some());

    // `{:#}` (the alternate anyhow Display) walks the whole chain.
    let anyhow_err = anyhow::Error::new(err);
    let rendered = format!("{anyhow_err:#}");
    assert!(rendered.contains("outer error"), "{rendered}");
    assert!(rendered.contains("inner cause"), "{rendered}");
}

#[test]
fn message_builds_a_leaf_error() {
    let err = CarrierError::message("protocol violation");
    assert_eq!(err.to_string(), "protocol violation");
    let leaf = std::error::Error::source(&err).expect("the message leaf is the source");
    assert_eq!(leaf.to_string(), "protocol violation");
    assert!(std::error::Error::source(leaf).is_none());
}

#[test]
fn io_variant_preserves_its_source() {
    let err = CarrierError::io(std::io::Error::other("socket gone"));
    assert!(err.to_string().contains("socket gone"));
    let source = std::error::Error::source(&err).expect("io error is the source");
    assert!(source.downcast_ref::<std::io::Error>().is_some());
}

#[test]
fn frames_compare_by_value() {
    let close = CarrierClose {
        code: super::CLOSE_CODE_TRY_AGAIN,
        reason: "try again".into(),
    };
    assert_eq!(CarrierFrame::Close(Some(close.clone())), CarrierFrame::Close(Some(close)),);
    assert_ne!(
        CarrierFrame::Binary(bytes::Bytes::from_static(b"a")),
        CarrierFrame::Pong(bytes::Bytes::from_static(b"a"))
    );
}
