use super::verify_payload;

#[test]
fn mismatched_or_unpinned_payload_is_rejected() {
    let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert!(verify_payload(&b"abc"[..], Some(expected)).is_ok());
    assert!(verify_payload(&b"abd"[..], Some(expected)).is_err());
    assert!(verify_payload(&b"abc"[..], None).is_err());
}
