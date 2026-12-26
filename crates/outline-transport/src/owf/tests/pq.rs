//! Regression tests that the OWF carriers negotiate the hybrid post-quantum
//! key exchange `X25519MLKEM768` against an `outline-server`-shaped TLS server.
//!
//! The OWF codec itself carries no encryption; confidentiality comes from the
//! TLS/QUIC transport beneath it. OWF h1 dials through `build_client_config`
//! (`[http/1.1]`), h2 through `h2_tls_config` (`[h2, http/1.1]`), and h3
//! through `build_quic_client_config` (`[h3]`). Those exact production
//! builders are handshaken here against a server config using the same
//! `aws_lc_rs::default_provider()` as `outline-server`.

use std::sync::Arc;

use rustls::NamedGroup;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

use crate::fingerprint_profile::TlsFingerprint;

fn shared_identity() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let (cert, key) = crate::tls::shared_test_localhost_identity();
    crate::tls::install_test_tls_root(cert.clone());
    (cert.clone(), PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.clone())))
}

fn server_tls_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    alpn: &[&[u8]],
) -> Arc<rustls::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::DEFAULT_VERSIONS)
        .expect("server TLS versions")
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .expect("server certificate");
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Arc::new(cfg)
}

fn pump(from: &mut rustls::Connection, to: &mut rustls::Connection) {
    let mut buf = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut buf).unwrap();
    }
    let mut rd = std::io::Cursor::new(buf);
    while (rd.position() as usize) < rd.get_ref().len() {
        to.read_tls(&mut rd).unwrap();
        to.process_new_packets().unwrap();
    }
}

fn negotiated_group(
    config: &rustls::ClientConfig,
    server: &Arc<rustls::ServerConfig>,
) -> NamedGroup {
    let name = ServerName::try_from("localhost").unwrap();
    let mut client: rustls::Connection =
        rustls::ClientConnection::new(Arc::new(config.clone()), name)
            .unwrap()
            .into();
    let mut server_conn: rustls::Connection =
        rustls::ServerConnection::new(Arc::clone(server)).unwrap().into();
    for _ in 0..8 {
        pump(&mut client, &mut server_conn);
        pump(&mut server_conn, &mut client);
    }
    assert!(!client.is_handshaking(), "client handshake must finish");
    assert!(!server_conn.is_handshaking(), "server handshake must finish");
    let rustls::Connection::Client(client) = &client else { unreachable!() };
    let rustls::Connection::Server(server) = &server_conn else { unreachable!() };
    let client_group = client
        .negotiated_key_exchange_group()
        .expect("client negotiated key exchange group")
        .name();
    let server_group = server
        .negotiated_key_exchange_group()
        .expect("server negotiated key exchange group")
        .name();
    assert_eq!(client_group, server_group, "both sides must agree on the group");
    client_group
}

#[test]
fn owf_h1_and_h2_negotiate_hybrid_post_quantum_key_exchange() {
    let (cert, key) = shared_identity();
    let server = server_tls_config(cert, key, &[b"h2", b"http/1.1"]);

    let cases: &[(&str, &[&[u8]], &[u8])] =
        &[("owf_h1", &[b"http/1.1"], b"http/1.1"), ("owf_h2", &[b"h2", b"http/1.1"], b"h2")];
    for fp in [None, Some(TlsFingerprint::Firefox), Some(TlsFingerprint::Safari)] {
        for (carrier, alpn, expected_alpn) in cases {
            let config = crate::tls::build_client_config_for(fp, alpn);
            assert_eq!(
                negotiated_group(&config, &server),
                NamedGroup::X25519MLKEM768,
                "{carrier} with {fp:?}"
            );

            let name = ServerName::try_from("localhost").unwrap();
            let mut client: rustls::Connection =
                rustls::ClientConnection::new(Arc::clone(&config), name)
                    .unwrap()
                    .into();
            let mut server_conn: rustls::Connection =
                rustls::ServerConnection::new(Arc::clone(&server)).unwrap().into();
            for _ in 0..8 {
                pump(&mut client, &mut server_conn);
                pump(&mut server_conn, &mut client);
            }
            let rustls::Connection::Client(client) = &client else { unreachable!() };
            assert_eq!(client.alpn_protocol(), Some(*expected_alpn), "{carrier} ALPN with {fp:?}");
        }
    }
}

#[cfg(feature = "quic")]
fn pump_quic(from: &mut rustls::quic::Connection, to: &mut rustls::quic::Connection) {
    for _ in 0..16 {
        let mut buf = Vec::new();
        from.write_hs(&mut buf);
        if buf.is_empty() {
            break;
        }
        to.read_hs(&buf).unwrap();
    }
}

#[cfg(feature = "quic")]
#[test]
fn owf_h3_negotiates_hybrid_post_quantum_key_exchange() {
    let (cert, key) = shared_identity();
    let server = server_tls_config(cert, key, &[b"h3"]);

    for fp in [None, Some(TlsFingerprint::Firefox), Some(TlsFingerprint::Safari)] {
        let config = crate::tls::build_quic_client_config(fp, &[b"h3"]);
        let mut client: rustls::quic::Connection = rustls::quic::ClientConnection::new(
            Arc::clone(&config),
            rustls::quic::Version::V1,
            ServerName::try_from("localhost").unwrap(),
            vec![0x01, 0x01, 0x00],
        )
        .unwrap()
        .into();
        let mut server_conn: rustls::quic::Connection = rustls::quic::ServerConnection::new(
            Arc::clone(&server),
            rustls::quic::Version::V1,
            vec![0x01, 0x01, 0x00],
        )
        .unwrap()
        .into();
        for _ in 0..8 {
            pump_quic(&mut client, &mut server_conn);
            pump_quic(&mut server_conn, &mut client);
        }
        assert!(!client.is_handshaking(), "owf_h3 client handshake must finish with {fp:?}");
        assert!(!server_conn.is_handshaking(), "owf_h3 server handshake must finish with {fp:?}");
        assert_eq!(client.alpn_protocol(), Some(&b"h3"[..]), "owf_h3 ALPN with {fp:?}");
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .expect("owf_h3 client negotiated key exchange group")
                .name(),
            NamedGroup::X25519MLKEM768,
            "owf_h3 client with {fp:?}"
        );
        assert_eq!(
            server_conn
                .negotiated_key_exchange_group()
                .expect("owf_h3 server negotiated key exchange group")
                .name(),
            NamedGroup::X25519MLKEM768,
            "owf_h3 server with {fp:?}"
        );
    }
}
