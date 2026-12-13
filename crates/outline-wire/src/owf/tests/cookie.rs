use http::{HeaderMap, HeaderValue, header::COOKIE};

use crate::owf::{
    AcceptMarkerCheck, COOKIE_MAX_SKEW_SECS, DEFAULT_COOKIE_NAME, OwfAuthKey, OwfSecret,
    RESERVED_ROOT_AUTH_COOKIE_NAME, build_accept_marker_frame, compute_accept_tag,
    encode_cookie_token, is_valid_cookie_name, normalize_authority, verify_accept_marker_prefix,
    verify_cookie_headers,
};

#[test]
fn cookie_roundtrip_and_multi_header_crumbs() {
    let secret_a = OwfSecret::from_bytes([0x11; 32]);
    let secret_b = OwfSecret::from_bytes([0x22; 32]);
    let key_a = OwfAuthKey::derive(&secret_a);
    let key_b = OwfAuthKey::derive(&secret_b);
    let users = [key_a.clone(), key_b.clone()];

    // Secret base64url roundtrip
    let b64 = secret_b.to_base64url();
    assert_eq!(OwfSecret::from_base64url(&b64).unwrap().as_bytes(), secret_b.as_bytes());

    let nonce = [0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04];
    let now: u64 = 1_750_000_000;
    let ts_sec = (now / 120 * 120) as u32;

    assert_eq!(normalize_authority("  Example.COM:443 "), "example.com");

    let token = encode_cookie_token(&key_b, nonce, ts_sec, "Example.COM:443", "/owf");
    assert_eq!(token.len(), 38);

    // H2/H3 multiple `cookie` headers with unrelated crumbs around `sid`.
    let mut headers = HeaderMap::new();
    headers.append(COOKIE, HeaderValue::from_static("theme=dark; lang=en"));
    headers.append(
        COOKIE,
        HeaderValue::from_str(&format!("_ga=GA1.2.3; {DEFAULT_COOKIE_NAME}={token}; tz=UTC"))
            .unwrap(),
    );

    let verified = verify_cookie_headers(
        &headers,
        DEFAULT_COOKIE_NAME,
        "example.com:443",
        "/owf",
        now,
        &users,
    );
    assert_eq!(verified, Some((1, nonce)));
}

#[test]
fn cookie_rejects_wrong_authority_wrong_base_path_and_expired_skew() {
    let key = OwfAuthKey::derive(&OwfSecret::from_bytes([0x42; 32]));
    let users = [key.clone()];
    let nonce = [1, 2, 3, 4, 5, 6, 7, 8];
    let ts_sec: u32 = 1_750_000_000;

    let token = encode_cookie_token(&key, nonce, ts_sec, "cdn.example.net", "/api/v1");
    let mut headers = HeaderMap::new();
    headers.insert(COOKIE, HeaderValue::from_str(&format!("sid={token}")).unwrap());

    // Wrong authority
    assert_eq!(
        verify_cookie_headers(
            &headers,
            "sid",
            "other.example.net",
            "/api/v1",
            u64::from(ts_sec),
            &users
        ),
        None
    );

    // Wrong base_path
    assert_eq!(
        verify_cookie_headers(
            &headers,
            "sid",
            "cdn.example.net",
            "/api/v2",
            u64::from(ts_sec),
            &users
        ),
        None
    );

    // Skew boundary: +-300s accepted, 301s rejected
    let max_skew = COOKIE_MAX_SKEW_SECS as u64;
    assert_eq!(
        verify_cookie_headers(
            &headers,
            "sid",
            "cdn.example.net",
            "/api/v1",
            u64::from(ts_sec) + max_skew,
            &users
        ),
        Some((0, nonce))
    );
    assert_eq!(
        verify_cookie_headers(
            &headers,
            "sid",
            "cdn.example.net",
            "/api/v1",
            u64::from(ts_sec) - max_skew,
            &users
        ),
        Some((0, nonce))
    );
    assert_eq!(
        verify_cookie_headers(
            &headers,
            "sid",
            "cdn.example.net",
            "/api/v1",
            u64::from(ts_sec) + max_skew + 1,
            &users
        ),
        None
    );
    assert_eq!(
        verify_cookie_headers(
            &headers,
            "sid",
            "cdn.example.net",
            "/api/v1",
            u64::from(ts_sec) - max_skew - 1,
            &users
        ),
        None
    );
}

#[test]
fn accept_marker_roundtrip_and_rejects_html_empty_and_binary_0x01_blobs_within_65_bytes() {
    let key = OwfAuthKey::derive(&OwfSecret::from_bytes([0x55; 32]));
    let nonce = [9, 8, 7, 6, 5, 4, 3, 2];
    let tag = compute_accept_tag(&key, &nonce);

    let frame = build_accept_marker_frame(&key, &nonce, &[0xde, 0xad, 0xbe, 0xef]).unwrap();
    assert_eq!(frame.len(), 2 + 16 + 4);
    assert_eq!(
        verify_accept_marker_prefix(&frame, &tag),
        AcceptMarkerCheck::Verified { consumed: 22 }
    );

    // Empty input needs more bytes (not verified).
    assert_eq!(verify_accept_marker_prefix(b"", &tag), AcceptMarkerCheck::NeedMore);
    // HTML fallback page is rejected immediately on byte 0.
    assert_eq!(
        verify_accept_marker_prefix(b"<html><body>404</body></html>", &tag),
        AcceptMarkerCheck::Rejected
    );
    // 0x01 with len = 0 (< 16) is rejected immediately.
    assert_eq!(verify_accept_marker_prefix(&[0x01, 0x00], &tag), AcceptMarkerCheck::Rejected);
    // 0x01 with 2-byte varint len (> 63) is rejected immediately.
    assert_eq!(
        verify_accept_marker_prefix(&[0x01, 0x80, 0x00, 0x10, 0x00], &tag),
        AcceptMarkerCheck::Rejected
    );
    // 0x01 with valid len=20 but wrong tag is rejected within <= 65 bytes.
    let mut wrong = [0u8; 22];
    wrong[0] = 0x01;
    wrong[1] = 20;
    assert_eq!(verify_accept_marker_prefix(&wrong, &tag), AcceptMarkerCheck::Rejected);
}

#[test]
fn cookie_name_validation_and_reserved_root_auth() {
    assert_eq!(RESERVED_ROOT_AUTH_COOKIE_NAME, "auth_attempts");
    assert!(is_valid_cookie_name("sid"));
    assert!(is_valid_cookie_name("__Host-sid"));
    assert!(is_valid_cookie_name("cf_clearance"));
    assert!(is_valid_cookie_name(RESERVED_ROOT_AUTH_COOKIE_NAME));

    assert!(!is_valid_cookie_name(""));
    assert!(!is_valid_cookie_name("cf clearance"));
    assert!(!is_valid_cookie_name("a;b"));
    assert!(!is_valid_cookie_name("a=b"));
    assert!(!is_valid_cookie_name("bad\x01name"));
    assert!(!is_valid_cookie_name("bad\x7fname"));
}

#[test]
fn verify_cookie_headers_caps_candidate_count_per_request() {
    let secret = OwfSecret::from_bytes([0x22; 32]);
    let auth_key = OwfAuthKey::derive(&secret);
    let now = 1_700_000_000u64;
    let valid = encode_cookie_token(&auth_key, [9; 8], 1_700_000_040, "example.com", "/sync");
    let fake = encode_cookie_token(
        &OwfAuthKey::derive(&OwfSecret::from_bytes([0x11; 32])),
        [1; 8],
        1_700_000_040,
        "example.com",
        "/sync",
    );
    let mut cookie_str = String::new();
    for _ in 0..8 {
        cookie_str.push_str(&format!("sid={fake}; "));
    }
    cookie_str.push_str(&format!("sid={valid}"));
    let mut headers = HeaderMap::new();
    headers.insert(COOKIE, HeaderValue::from_str(&cookie_str).unwrap());
    assert_eq!(
        verify_cookie_headers(&headers, "sid", "example.com", "/sync", now, [&auth_key]),
        None,
        "candidates past MAX_COOKIE_CANDIDATES must be ignored to prevent BLAKE3 amplification"
    );
}

#[test]
fn normalize_authority_strips_default_ports_trailing_dots_and_canonicalizes_ipv6() {
    assert_eq!(normalize_authority("  Example.COM:443 "), "example.com");
    assert_eq!(normalize_authority("example.com.:443"), "example.com");
    assert_eq!(normalize_authority("example.com:80"), "example.com");
    assert_eq!(normalize_authority("example.com.:8443"), "example.com:8443");
    assert_eq!(normalize_authority("[2001:0db8:0000:0000::1]:443"), "[2001:db8::1]");
    assert_eq!(normalize_authority("[2001:0DB8::1]:8443"), "[2001:db8::1]:8443");
    assert_eq!(normalize_authority("2001:0db8::1"), "[2001:db8::1]");

    // RFC 6265 quoted cookie value must also verify against normalized authority.
    let key = OwfAuthKey::derive(&OwfSecret::from_bytes([0x33; 32]));
    let nonce = [7; 8];
    let now = 1_750_000_000u64;
    let token = encode_cookie_token(&key, nonce, now as u32, "example.com.:443", "/owf");
    let mut headers = HeaderMap::new();
    headers.insert(COOKIE, HeaderValue::from_str(&format!("sid=\"{token}\"")).unwrap());
    assert_eq!(
        verify_cookie_headers(&headers, "sid", "EXAMPLE.COM", "/owf", now, [&key]),
        Some((0, nonce))
    );
}

#[test]
fn cookie_mac_uses_u16_lengths_compatible_with_owf_v25() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let key = OwfAuthKey::derive(&OwfSecret::from_bytes([0x11; 32]));
    let nonce = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let ts_sec: u32 = 1_750_000_080;
    let authority = "edge1.example.com";
    let base_path = "/api/v1/sync";

    let mut hasher = blake3::Hasher::new_keyed(key.as_bytes());
    hasher.update(b"owf-cookie-v1");
    hasher.update(&nonce);
    hasher.update(&ts_sec.to_be_bytes());
    hasher.update(&(authority.len() as u16).to_be_bytes());
    hasher.update(authority.as_bytes());
    hasher.update(&(base_path.len() as u16).to_be_bytes());
    hasher.update(base_path.as_bytes());
    let mut expected_raw = [0u8; 28];
    expected_raw[..8].copy_from_slice(&nonce);
    expected_raw[8..12].copy_from_slice(&ts_sec.to_be_bytes());
    expected_raw[12..28].copy_from_slice(&hasher.finalize().as_bytes()[..16]);

    let token = encode_cookie_token(&key, nonce, ts_sec, authority, base_path);
    assert_eq!(token, URL_SAFE_NO_PAD.encode(expected_raw));
}

#[test]
fn verify_cookie_headers_caps_crumbs_and_ignores_non_38_len_tokens() {
    use http::{HeaderMap, HeaderValue, header::COOKIE};

    let key = OwfAuthKey::derive(&OwfSecret::from_bytes([0x22; 32]));
    let nonce = [0x09u8; 8];
    let ts_sec = 1_750_000_000u32;
    let authority = "example.com";
    let base_path = "/owf";
    let valid_token = encode_cookie_token(&key, nonce, ts_sec, authority, base_path);

    // 1. Non-38-char tokens before valid token are skipped without exhausting candidate slots.
    let mut hdrs1 = HeaderMap::new();
    let mut s1 = String::new();
    for _ in 0..8 {
        s1.push_str("sid=short; ");
    }
    s1.push_str(&format!("sid={valid_token}"));
    hdrs1.insert(COOKIE, HeaderValue::from_str(&s1).unwrap());
    assert!(
        verify_cookie_headers(
            &hdrs1,
            DEFAULT_COOKIE_NAME,
            authority,
            base_path,
            u64::from(ts_sec),
            [&key],
        )
        .is_some()
    );

    // 2. More than MAX_COOKIE_CRUMBS (16) `sid=` crumbs stops scanning to bound CPU/DoS.
    let mut hdrs2 = HeaderMap::new();
    let mut s2 = String::new();
    for _ in 0..17 {
        s2.push_str("sid=bad; ");
    }
    s2.push_str(&format!("sid={valid_token}"));
    hdrs2.insert(COOKIE, HeaderValue::from_str(&s2).unwrap());
    assert!(
        verify_cookie_headers(
            &hdrs2,
            DEFAULT_COOKIE_NAME,
            authority,
            base_path,
            u64::from(ts_sec),
            [&key],
        )
        .is_none(),
        "must stop scanning after MAX_COOKIE_CRUMBS sid= crumbs"
    );
}

#[test]
fn normalize_authority_rejects_trailing_garbage_on_ipv6_and_handles_trailing_dot_port() {
    assert_ne!(normalize_authority("[::1]foo"), "[::1]");
    assert_ne!(normalize_authority("[::1]:abc"), "[::1]:abc-mismatch-ignored");
    assert!(!normalize_authority("[::1]:abc").eq("[::1]"));
    assert_ne!(normalize_authority("[::1]:"), "[::1]");
    assert_eq!(normalize_authority("Example.COM:443."), "example.com");
    assert_eq!(normalize_authority("Example.COM.:8443."), "example.com:8443");
}

#[test]
fn owf_secret_and_auth_key_partial_eq() {
    let s1 = OwfSecret::from_bytes([0x11; 32]);
    let s2 = OwfSecret::from_bytes([0x11; 32]);
    let s3 = OwfSecret::from_bytes([0x12; 32]);
    assert_eq!(s1, s2);
    assert_ne!(s1, s3);

    let k1 = OwfAuthKey::derive(&s1);
    let k2 = OwfAuthKey::derive(&s2);
    let k3 = OwfAuthKey::derive(&s3);
    assert_eq!(k1, k2);
    assert_ne!(k1, k3);
}
