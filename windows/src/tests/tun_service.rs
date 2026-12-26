use crate::process_controller::ProcessState;
use crate::tun_service::protocol::{
    MAX_CONFIG_TOML_BYTES, PROTOCOL_VERSION, ServiceRequest, ServiceResponse, ServiceState,
    decode_request_line, decode_response_line, encode_message, payload_files, service_needs_sync,
    validate_connect_config, validate_request_protocol,
};

#[test]
fn protocol_roundtrip_and_validation() {
    let req = ServiceRequest::Connect {
        protocol: PROTOCOL_VERSION,
        config_toml: "[tun]\npath = \"wintun\"\n".to_string(),
    };
    let line = String::from_utf8(encode_message(&req).unwrap()).unwrap();
    assert!(line.ends_with('\n'));
    assert_eq!(decode_request_line(&line).unwrap(), req);

    let bad = decode_request_line("{\"op\":\"connect\",\"protocol\":1}").unwrap_err();
    assert!(bad.contains("config_toml"), "missing field must be reported: {bad}");

    assert!(validate_request_protocol(PROTOCOL_VERSION).is_ok());
    assert!(validate_request_protocol(PROTOCOL_VERSION + 1).is_err());
}

#[test]
fn connect_config_limits_are_enforced() {
    assert!(validate_connect_config("").is_err());
    assert!(validate_connect_config("   \n").is_err());
    assert!(validate_connect_config("[tun]\npath = \"wintun\"\n").is_ok());
    let too_big = "a".repeat(MAX_CONFIG_TOML_BYTES + 1);
    assert!(validate_connect_config(&too_big).is_err());
}

#[test]
fn response_roundtrip_and_error_defaults() {
    let mut resp = ServiceResponse::ok();
    resp.state = Some(ServiceState::Running { pid: 42 });
    resp.pid = Some(42);
    resp.next_log_seq = 7;
    let line = String::from_utf8(encode_message(&resp).unwrap()).unwrap();
    let decoded = decode_response_line(&line).unwrap();
    assert!(decoded.ok);
    assert_eq!(decoded.state, Some(ServiceState::Running { pid: 42 }));
    assert_eq!(decoded.pid, Some(42));
    assert_eq!(decoded.next_log_seq, 7);

    let err: ServiceResponse = serde_json::from_str("{\"ok\":false,\"error\":\"boom\"}").unwrap();
    assert!(!err.ok);
    assert_eq!(err.error.as_deref(), Some("boom"));
}

#[test]
fn service_state_converts_to_gui_process_state() {
    assert_eq!(crate::tun_service::convert_state(&ServiceState::Stopped), ProcessState::Stopped);
    assert_eq!(
        crate::tun_service::convert_state(&ServiceState::Running { pid: 9 }),
        ProcessState::Running { pid: 9 }
    );
    assert_eq!(
        crate::tun_service::convert_state(&ServiceState::Error("x".into())),
        ProcessState::Error("x".into())
    );
}

#[test]
fn service_sync_detection_compares_version_and_commit() {
    assert!(service_needs_sync(None, None, "26.12.1", "abcdef12"));
    assert!(service_needs_sync(Some("26.12.0"), Some("abcdef12"), "26.12.1", "abcdef12"));
    assert!(service_needs_sync(Some("26.12.1"), Some("11111111"), "26.12.1", "abcdef12"));
    assert!(!service_needs_sync(
        Some("26.12.1"),
        Some("abcdef123456"),
        "26.12.1",
        "abcdef12"
    ));
}

#[test]
fn payload_contains_service_client_and_wintun() {
    let files = payload_files();
    assert!(files.contains(&"outline-proxy-service.exe"));
    assert!(files.contains(&"outline-client.exe"));
    assert!(files.contains(&"wintun.dll"));
}
