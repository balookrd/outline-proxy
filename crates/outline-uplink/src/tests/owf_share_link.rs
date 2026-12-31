use outline_transport::TransportMode;
use outline_wire::owf::{DEFAULT_COOKIE_NAME, RESERVED_ROOT_AUTH_COOKIE_NAME};

use crate::owf_share_link::OwfShareLink;

const SECRET_A: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[test]
fn canonical_owf_link_parses_and_roundtrips() {
    let uri =
        format!("owf://{SECRET_A}@example.com:443/api/v1/sync?sni=example.com&fp=chrome#edge-1");
    let parsed = OwfShareLink::parse(&uri).expect("canonical owf link must parse");
    assert_eq!(parsed.name.as_deref(), Some("edge-1"));
    assert_eq!(parsed.secret, SECRET_A);
    assert_eq!(parsed.parsed_secret.to_base64url(), SECRET_A);
    assert_eq!(parsed.mode, TransportMode::XhttpH3);
    assert!(!parsed.explicit_alpn);
    assert_eq!(parsed.owf_url.as_str(), "https://example.com/api/v1/sync?fp=chrome");
    assert_eq!(parsed.owf_url.port_or_known_default(), Some(443));
    assert_eq!(parsed.cookie_name, DEFAULT_COOKIE_NAME);
    assert_eq!(parsed.fp.as_deref(), Some("chrome"));

    let regenerated = parsed.to_uri();
    let reparsed = OwfShareLink::parse(&regenerated).expect("to_uri must round-trip");
    assert_eq!(reparsed, parsed);
    assert!(
        !regenerated.contains("cookie="),
        "default cookie={DEFAULT_COOKIE_NAME} must be omitted from to_uri(): {regenerated}"
    );
}

#[test]
fn custom_cookie_name_is_validated_and_emitted_when_non_default() {
    let bad = format!("owf://{SECRET_A}@example.com:443/api/v1/sync?cookie=cf_%20clearance");
    assert!(OwfShareLink::parse(&bad).is_err(), "cookie with space must be rejected");

    let reserved = format!(
        "owf://{SECRET_A}@example.com:443/api/v1/sync?cookie={RESERVED_ROOT_AUTH_COOKIE_NAME}"
    );
    assert!(
        OwfShareLink::parse(&reserved).is_err(),
        "reserved root auth cookie must be rejected"
    );

    let ok_uri = format!("owf://{SECRET_A}@example.com:443/api/v1/sync?cookie=__Host-sess");
    let parsed = OwfShareLink::parse(&ok_uri).expect("valid custom cookie must parse");
    assert_eq!(parsed.cookie_name, "__Host-sess");
    let emitted = parsed.to_uri();
    assert!(
        emitted.contains("cookie=__Host-sess"),
        "non-default cookie must be emitted: {emitted}"
    );
    assert_eq!(OwfShareLink::parse(&emitted).unwrap(), parsed);
}

#[test]
fn alpn_security_path_fallback_and_ipv6_literal_are_supported() {
    let h3_list =
        OwfShareLink::parse(&format!("owf://{SECRET_A}@example.com:443/api/v1/sync?alpn=h3%2Ch2"))
            .unwrap();
    assert_eq!(h3_list.mode, TransportMode::XhttpH3);
    assert!(h3_list.explicit_alpn);
    assert!(h3_list.to_uri().contains("alpn=h3"));

    let h2 = OwfShareLink::parse(&format!("owf://{SECRET_A}@example.com:443/api/v1/sync?alpn=h2"))
        .unwrap();
    assert_eq!(h2.mode, TransportMode::XhttpH2);
    assert!(h2.explicit_alpn);
    assert!(h2.to_uri().contains("alpn=h2"));

    let http_11 = OwfShareLink::parse(&format!(
        "owf://{SECRET_A}@example.com:443/api/v1/sync?alpn=http%2F1.1"
    ))
    .unwrap();
    assert_eq!(http_11.mode, TransportMode::XhttpH1);
    assert!(http_11.explicit_alpn);

    let h1 = OwfShareLink::parse(&format!("owf://{SECRET_A}@example.com:443/api/v1/sync?alpn=h1"))
        .unwrap();
    assert_eq!(h1.mode, TransportMode::XhttpH1);
    assert!(h1.explicit_alpn);

    assert!(
        OwfShareLink::parse(&format!(
            "owf://{SECRET_A}@example.com:8080/api/v1/sync?security=none"
        ))
        .is_err(),
        "plaintext OWF must be rejected outside loopback"
    );

    let plain =
        OwfShareLink::parse(&format!("owf://{SECRET_A}@127.0.0.1:8080/api/v1/sync?security=none"))
            .unwrap();
    assert_eq!(plain.owf_url.scheme(), "http");
    assert_eq!(plain.mode, TransportMode::XhttpH2);
    assert!(!plain.explicit_alpn);
    assert_eq!(plain.owf_url.as_str(), "http://127.0.0.1:8080/api/v1/sync");
    assert!(plain.to_uri().contains("security=none"));
    assert!(!plain.to_uri().contains("alpn="));
    assert_eq!(OwfShareLink::parse(&plain.to_uri()).unwrap(), plain);

    let trailing_dot =
        OwfShareLink::parse(&format!("owf://{SECRET_A}@localhost.:8080/api/v1/sync?security=none"))
            .unwrap();
    assert_eq!(trailing_dot.owf_url.scheme(), "http");

    let upper_scheme = OwfShareLink::parse(&format!(
        "OWF://{SECRET_A}@example.com:443/api/v1/sync#Edge%20%25100%2541"
    ))
    .unwrap();
    assert_eq!(upper_scheme.name.as_deref(), Some("Edge %100%41"));
    assert_eq!(OwfShareLink::parse(&upper_scheme.to_uri()).unwrap(), upper_scheme);

    let pct_frag = OwfShareLink::parse(&format!(
        "owf://{SECRET_A}@example.com:443/api/v1/sync#100%25dead_node%2541"
    ))
    .unwrap();
    assert_eq!(pct_frag.name.as_deref(), Some("100%dead_node%41"));
    assert_eq!(OwfShareLink::parse(&pct_frag.to_uri()).unwrap(), pct_frag);

    let ipv6 = OwfShareLink::parse(&format!("owf://{SECRET_A}@[2001:db8::1]:8443/sync?fp=firefox"))
        .unwrap();
    assert_eq!(ipv6.owf_url.as_str(), "https://[2001:db8::1]:8443/sync?fp=firefox");
    assert_eq!(ipv6.fp.as_deref(), Some("firefox"));
    assert_eq!(OwfShareLink::parse(&ipv6.to_uri()).unwrap(), ipv6);

    let via_query_path = OwfShareLink::parse(&format!(
        "owf://{SECRET_A}@example.com:443/?path=%2Fapi%2Fv1%2Fsync%2F"
    ))
    .unwrap();
    assert_eq!(via_query_path.owf_url.path(), "/api/v1/sync");
}

#[test]
fn rejects_malformed_owf_links() {
    let cases = [
        // Wrong scheme
        "vless://11111111-2222-3333-4444-555555555555@example.com:443/api/v1/sync".to_string(),
        // Short / invalid owf_secret
        "owf://short@example.com:443/api/v1/sync".to_string(),
        "owf://not!valid!base64@example.com:443/api/v1/sync".to_string(),
        // Password in userinfo
        format!("owf://{SECRET_A}:pass@example.com:443/api/v1/sync"),
        // Missing :port
        format!("owf://{SECRET_A}@example.com/api/v1/sync"),
        // Empty path `/`
        format!("owf://{SECRET_A}@example.com:443/"),
        format!("owf://{SECRET_A}@example.com:443"),
        // Conflicting path in URI and ?path=
        format!("owf://{SECRET_A}@example.com:443/api/v1/sync?path=%2Fother"),
        // Divergent sni or host
        format!("owf://{SECRET_A}@example.com:443/api/v1/sync?sni=evil.example"),
        format!("owf://{SECRET_A}@example.com:443/api/v1/sync?host=evil.example"),
        // Unknown or versioned fp
        format!("owf://{SECRET_A}@example.com:443/api/v1/sync?fp=edge"),
        format!("owf://{SECRET_A}@example.com:443/api/v1/sync?fp=chrome-159"),
        // Reserved cookie
        format!("owf://{SECRET_A}@example.com:443/api/v1/sync?cookie=auth_attempts"),
        // Rejected ?pad / ?padding
        format!("owf://{SECRET_A}@example.com:443/api/v1/sync?pad=1"),
        format!("owf://{SECRET_A}@example.com:443/api/v1/sync?padding=true"),
        // Unsupported security / alpn
        format!("owf://{SECRET_A}@example.com:443/api/v1/sync?security=reality"),
        format!("owf://{SECRET_A}@example.com:443/api/v1/sync?alpn=h4"),
        format!("owf://{SECRET_A}@example.com:8080/api/v1/sync?security=none&alpn=h3"),
        // Dot-segment paths collapsing to root and percent-encoded whitespace in URL path
        format!("owf://{SECRET_A}@example.com:443/?path=%2F."),
        format!("owf://{SECRET_A}@example.com:443/api/.."),
        format!("owf://{SECRET_A}@example.com:443/api/v1/sync%20bad"),
    ];
    for uri in cases {
        assert!(OwfShareLink::parse(&uri).is_err(), "expected error for {uri}");
    }

    assert!(
        crate::SsShareLink::parse(
            "SS://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpwYXNz@example.com:443?type=xhttp#Edge"
        )
        .is_ok(),
        "SS:// uppercase scheme must parse per RFC 3986"
    );
    assert!(
        crate::VlessShareLink::parse(
            "VLESS://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp#Edge"
        )
        .is_ok(),
        "VLESS:// uppercase scheme must parse per RFC 3986"
    );
}

#[test]
fn owf_share_link_preserves_percent_encoded_path_on_roundtrip() {
    let uri =
        format!("owf://{SECRET_A}@example.com:443/api%2561/v1?sni=example.com&fp=chrome#edge");
    let parsed = OwfShareLink::parse(&uri).expect("percent-encoded path must parse");
    assert_eq!(parsed.owf_url.path(), "/api%2561/v1");
    let regenerated = parsed.to_uri();
    let reparsed = OwfShareLink::parse(&regenerated).expect("roundtrip must parse");
    assert_eq!(reparsed.owf_url.path(), "/api%2561/v1");
    assert_eq!(reparsed, parsed);
}

#[test]
fn owf_share_link_rejects_port_zero_duplicates_unknown_params_and_ip_sni() {
    let bad_cases = [
        // Port 0
        format!("owf://{SECRET_A}@example.com:0/api/v1"),
        // Duplicate query params
        format!("owf://{SECRET_A}@example.com:443/api/v1?sni=a.com&sni=b.com"),
        format!("owf://{SECRET_A}@example.com:443/api/v1?fp=chrome&fp=chrome"),
        // Unknown query param
        format!("owf://{SECRET_A}@example.com:443/api/v1?cookies=x"),
        // Trailing garbage after comma in alpn
        format!("owf://{SECRET_A}@example.com:443/api/v1?alpn=h3,bad"),
        format!("owf://{SECRET_A}@example.com:443/api/v1?alpn=h3,"),
        // IP literals or brackets in sni
        format!("owf://{SECRET_A}@1.2.3.4:443/api/v1?sni=1.2.3.4"),
        format!("owf://{SECRET_A}@[::1]:443/api/v1?sni=[::1]"),
        format!("owf://{SECRET_A}@example.com:443/api/v1?sni=[[[example.com]]]"),
    ];
    for uri in bad_cases {
        assert!(OwfShareLink::parse(&uri).is_err(), "expected error for {uri}");
    }

    // Valid ?host=<authority_with_port> matching authority
    let with_host_port = OwfShareLink::parse(&format!(
        "owf://{SECRET_A}@example.com:8443/api/v1?host=example.com:8443"
    ))
    .expect("matching host:port must parse");
    assert_eq!(with_host_port.owf_url.port(), Some(8443));

    // Preserves \t in fragment on roundtrip and handles empty # fragment cleanly.
    let with_tab_frag =
        OwfShareLink::parse(&format!("owf://{SECRET_A}@example.com:443/api/v1#edge%09node"))
            .unwrap();
    assert_eq!(with_tab_frag.name.as_deref(), Some("edge\tnode"));
    assert_eq!(OwfShareLink::parse(&with_tab_frag.to_uri()).unwrap(), with_tab_frag);

    let empty_frag =
        OwfShareLink::parse(&format!("owf://{SECRET_A}@example.com:443/api/v1#")).unwrap();
    assert_eq!(empty_frag.name, None);
    assert_eq!(OwfShareLink::parse(&empty_frag.to_uri()).unwrap(), empty_frag);
}

#[test]
fn owf_share_link_rejects_unencoded_question_or_hash_in_path_param() {
    for bad in [
        format!("owf://{SECRET_A}@example.com:443/api?path=/a?b"),
        format!("owf://{SECRET_A}@example.com:443/api?path=/a#b"),
    ] {
        assert!(
            OwfShareLink::parse(&bad).is_err(),
            "unencoded ? or # inside ?path= must be rejected: {bad}"
        );
    }
}

#[test]
fn owf_share_link_rejects_dot_segments_in_path_and_query() {
    for bad in [
        format!("owf://{SECRET_A}@example.com:443/a/../b"),
        format!("owf://{SECRET_A}@example.com:443/."),
        format!("owf://{SECRET_A}@example.com:443/a/%2e%2e/b"),
        format!("owf://{SECRET_A}@example.com:443/a/%2E/b"),
        format!("owf://{SECRET_A}@example.com:443/?path=/a/../b"),
        format!("owf://{SECRET_A}@example.com:443/?path=/a/%2e%2e/b"),
    ] {
        assert!(
            OwfShareLink::parse(&bad).is_err(),
            "dot-segment in path or ?path= must be rejected: {bad}"
        );
    }
}

#[test]
fn owf_share_link_parse_invalid_percent_does_not_leak_secret() {
    let bad = "owf://SUPERSECRET_VALUE_%FF@example.com:443/api/v1/sync";
    let err = OwfShareLink::parse(bad).expect_err("invalid percent-encoding must fail");
    let msg = format!("{err:#}");
    assert!(
        !msg.contains("SUPERSECRET_VALUE_ZZ"),
        "error message must never leak raw secret userinfo: {msg}"
    );
}
