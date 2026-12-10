#![cfg(feature = "test-tls")]
//! End-to-end tests for the OWF share-link ecosystem:
//! `access-keys/generate_keys.py` -> `<user>.txt` / `<user>.toml` -> real
//! `outline-server` and `outline-client` TCP + UDP relay over `owf://`.
//!
//! Run with:
//! `RUN_E2E_FAILOVER=1 cargo test -p outline-client --features test-tls --test e2e_owf_share_link -- --test-threads=1`

#[path = "support/failover_harness.rs"]
mod harness;

use std::fs;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use harness::tls_fixture::TlsFixture;
use harness::*;
use tempfile::TempDir;

type BoxError = Box<dyn std::error::Error>;

const OWF_PATH: &str = "/api/v1/sync";
const OWF_COOKIE_NAME: &str = "__Host-sid";
const OWF_SECRET: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Reserve a loopback port that is free on both TCP and UDP so `outline-server`
/// can serve TLS/H2 and H3/QUIC on the same port.
fn reserve_same_tcp_udp_port() -> Result<SocketAddr, BoxError> {
    for _ in 0..32 {
        let tcp = TcpListener::bind(("127.0.0.1", 0))?;
        let port = tcp.local_addr()?.port();
        if let Ok(udp) = UdpSocket::bind(("127.0.0.1", port)) {
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            drop(udp);
            drop(tcp);
            return Ok(addr);
        }
    }
    Err("failed to reserve a loopback port free for both TCP and UDP".into())
}

/// Reserve a loopback UDP port strictly different from `tcp_port` so UDP
/// traffic on `tcp_port` is unreachable/closed.
fn reserve_different_udp_port(tcp_port: u16) -> Result<SocketAddr, BoxError> {
    let mut addr = reserve_udp_addr()?;
    while addr.port() == tcp_port {
        addr = reserve_udp_addr()?;
    }
    Ok(addr)
}

fn generate_keys_script_path() -> Result<PathBuf, BoxError> {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("access-keys")
        .join("generate_keys.py");
    if !script.is_file() {
        return Err(format!("generate_keys.py not found at {}", script.display()).into());
    }
    Ok(script)
}

fn render_server_config(
    tcp_addr: SocketAddr,
    h3_addr: SocketAddr,
    tls: &TlsFixture,
    write_dir: &Path,
) -> String {
    format!(
        r#"[server]
listen = "{tcp_addr}"
cert_path = "{cert}"
key_path = "{key}"

[server.h3]
listen = "{h3_addr}"
alpn = ["h3"]
udp_datagrams = true

[access_keys]
public_host = "localhost:{port}"
public_scheme = "wss"
write_dir = "{write_dir}"

[[endpoint]]
path = "{OWF_PATH}"
kind = "owf"
cookie_name = "{OWF_COOKIE_NAME}"

[[users]]
id = "alice"
owf_secret = "{OWF_SECRET}"
"#,
        port = tcp_addr.port(),
        cert = tls.leaf_pem.to_string_lossy(),
        key = tls.key_pem.to_string_lossy(),
        write_dir = write_dir.to_string_lossy(),
    )
}

fn render_client_config(
    socks: SocketAddr,
    control: SocketAddr,
    state_path: &Path,
    link: &str,
) -> String {
    format!(
        r#"state_path = "{state}"

[socks5]
listen = "{socks}"

[control]
listen = "{control}"
token = "{CONTROL_TOKEN}"

[outline.probe]
interval_secs = 3600

[outline.probe.ws]
enabled = false

[[uplink_group]]
name = "{GROUP}"
mode = "active_passive"
routing_scope = "global"

[[outline.uplinks]]
name = "up-owf"
group = "{GROUP}"
link = "{link}"
"#,
        state = state_path.to_string_lossy(),
    )
}

fn run_generate_keys_and_verify(
    server_cfg_path: &Path,
    write_dir: &Path,
    port: u16,
) -> Result<String, BoxError> {
    let script = generate_keys_script_path()?;
    let node = format!("localhost:{port}");
    // Always pass `-B` so Python never writes `__pycache__` / `*.pyc` into `access-keys/`.
    let output = Command::new("python3")
        .arg("-B")
        .arg(&script)
        .arg("--config")
        .arg(server_cfg_path)
        .arg("--node")
        .arg(&node)
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "generate_keys.py failed with status {}:\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }

    let txt_path = write_dir.join("alice.txt");
    let toml_path = write_dir.join("alice.toml");
    let json_path = write_dir.join("alice.json");
    let conf_path = write_dir.join("alice.conf");

    assert!(txt_path.is_file(), "expected {} to be created", txt_path.display());
    assert!(toml_path.is_file(), "expected {} to be created", toml_path.display());
    assert!(!json_path.exists(), "owf-only user must not get {}", json_path.display());
    assert!(!conf_path.exists(), "owf-only user must not get {}", conf_path.display());

    let txt = fs::read_to_string(&txt_path)?;
    let lines: Vec<&str> = txt.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 1, "expected exactly 1 share link in alice.txt, got: {txt:?}");

    let expected_link = format!(
        "owf://{OWF_SECRET}@localhost:{port}{OWF_PATH}?sni=localhost&fp=chrome&cookie={OWF_COOKIE_NAME}#localhost:alice-owf"
    );
    assert_eq!(lines[0], expected_link, "unexpected share link generated in alice.txt");

    let toml = fs::read_to_string(&toml_path)?;
    assert!(
        toml.contains(&format!("link = \"{expected_link}\"")),
        "alice.toml missing expected OWF share link:\n{toml}"
    );
    assert!(
        !toml.contains("password") && !toml.contains("vless_id"),
        "owf-only alice.toml must not contain SS/VLESS credentials:\n{toml}"
    );

    Ok(expected_link)
}

fn run_share_link_scenario(
    h3_on_same_port: bool,
    expected_effective_mode: &str,
    transform_link: impl FnOnce(&str) -> String,
) -> Result<(String, String), BoxError> {
    let dir = TempDir::new()?;
    let write_dir = dir.path().join("keys");
    fs::create_dir_all(&write_dir)?;

    let echo = EchoUpstream::start()?;
    let tls = TlsFixture::generate_into(dir.path())?;

    let tcp_addr = reserve_same_tcp_udp_port()?;
    let h3_addr = if h3_on_same_port {
        tcp_addr
    } else {
        reserve_different_udp_port(tcp_addr.port())?
    };

    let server_cfg = render_server_config(tcp_addr, h3_addr, &tls, &write_dir);
    let server_cfg_path = write_file(dir.path(), "server.toml", &server_cfg)?;
    let generated_link =
        run_generate_keys_and_verify(&server_cfg_path, &write_dir, tcp_addr.port())?;
    let client_link = transform_link(&generated_link);

    let mut server =
        ServerProcess::start(&server_cfg_path, &dir.path().join("server.log"), tcp_addr)?;
    server.wait_ready(Duration::from_secs(15))?;

    let socks = reserve_addr()?;
    let control = reserve_addr()?;
    let client_cfg =
        render_client_config(socks, control, &dir.path().join("c.state.toml"), &client_link);
    let client_cfg_path = write_file(dir.path(), "client.toml", &client_cfg)?;
    let ca = tls.ca_der.to_string_lossy().to_string();
    let mut client = ProxyProcess::start_with_env(
        &client_cfg_path,
        &dir.path().join("client.log"),
        &[("OUTLINE_WS_TEST_TLS_CA_DER", &ca), ("RUST_LOG", "info,outline_transport=debug")],
    )?;
    client
        .wait_ready(socks.port(), Duration::from_secs(15))
        .map_err(|e| format!("{e}\nclient log:\n{}", client.logs().unwrap_or_default()))?;

    let tcp_payload = b"owf-share-link-tcp-payload-0123456789";
    socks5_echo_roundtrip(socks.port(), echo.tcp_addr(), tcp_payload).map_err(|e| {
        format!(
            "TCP round-trip failed: {e}\nclient log:\n{}\nserver log:\n{}",
            client.logs().unwrap_or_default(),
            server.logs().unwrap_or_default()
        )
    })?;
    assert!(echo.tcp_connections() >= 1, "TCP traffic never reached echo upstream");

    let udp_payload = b"owf-share-link-udp-payload-abcdef";
    let udp_reply = socks5_udp_echo(socks.port(), echo.udp_addr(), udp_payload).map_err(|e| {
        format!(
            "UDP ASSOCIATE round-trip failed: {e}\nclient log:\n{}\nserver log:\n{}",
            client.logs().unwrap_or_default(),
            server.logs().unwrap_or_default()
        )
    })?;
    assert_eq!(udp_reply.as_slice(), udp_payload, "UDP echo payload mismatch");
    assert!(!echo.udp_sources().is_empty(), "UDP traffic never reached echo upstream");

    let topo = get_topology(control, CONTROL_TOKEN)?;
    let uplink = &topo.raw()["instance"]["groups"][0]["uplinks"][0];
    assert_eq!(
        uplink["transport"].as_str(),
        Some("owf"),
        "expected transport=owf in /control/topology: {uplink}"
    );
    assert_eq!(
        uplink["tcp_mode_effective"].as_str(),
        Some(expected_effective_mode),
        "unexpected tcp_mode_effective in /control/topology: {uplink}"
    );

    let client_logs = client.logs()?;
    let server_logs = server.logs()?;
    client.stop()?;
    server.kill()?;
    Ok((client_logs, server_logs))
}

#[test]
fn e2e_access_keys_generated_owf_share_link_carries_tcp_and_udp() -> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("e2e_access_keys_generated_owf_share_link_carries_tcp_and_udp");
        return Ok(());
    }

    let (client_logs, _server_logs) = run_share_link_scenario(true, "xhttp_h3", str::to_owned)?;
    assert!(
        !client_logs.contains("OWF h3 dial failed"),
        "expected H3 dial to succeed without falling back to H2; client logs:\n{client_logs}"
    );
    Ok(())
}

#[test]
fn e2e_owf_share_link_alpn_h2_forces_tcp_only_ladder() -> Result<(), BoxError> {
    if !e2e_enabled() {
        skip_notice("e2e_owf_share_link_alpn_h2_forces_tcp_only_ladder");
        return Ok(());
    }

    let (client_logs, _server_logs) = run_share_link_scenario(false, "xhttp_h2", |link| {
        let (base, fragment) = link
            .split_once('#')
            .expect("generated owf share link must contain #fragment");
        let h2_link = format!("{base}&alpn=h2#{fragment}");
        assert!(
            h2_link.contains("&alpn=h2#localhost:alice-owf"),
            "unexpected &alpn=h2 link: {h2_link}"
        );
        h2_link
    })?;
    assert!(
        !client_logs.contains("OWF h3 dial failed"),
        "&alpn=h2 must force TCP-only ladder without attempting H3; client logs:\n{client_logs}"
    );
    Ok(())
}
