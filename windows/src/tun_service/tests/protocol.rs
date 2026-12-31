use super::*;

#[test]
fn pipe_sddl_omits_interactive_users_when_no_sid_given() {
    let sddl = pipe_sddl_for_user(None);
    assert_eq!(sddl, "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    assert!(!sddl.contains(";;;IU)"));
}

#[test]
fn pipe_sddl_grants_rw_only_to_valid_user_sid() {
    let sid = "S-1-5-21-1234567890-987654321-1111111111-1001";
    let sddl = pipe_sddl_for_user(Some(sid));
    assert_eq!(sddl, format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{sid})"));
    assert!(!sddl.contains(";;;IU)"));
}

#[test]
fn pipe_sddl_rejects_invalid_sid() {
    assert!(!is_valid_windows_sid("IU"));
    assert!(!is_valid_windows_sid("S-1-5-21;bad"));
    assert!(!is_valid_windows_sid("S-1-"));
    assert_eq!(pipe_sddl_for_user(Some("IU")), "D:P(A;;GA;;;SY)(A;;GA;;;BA)");
}

#[test]
fn verify_server_identity_requires_system_sid_and_expected_image() {
    let expected = r"C:\Program Files\OutlineProxy\outline-proxy-service.exe";
    assert!(verify_server_identity_fields(
        SYSTEM_SID,
        r"\\?\c:\program files\outlineproxy\outline-proxy-service.exe",
        expected,
    )
    .is_ok());

    let err_sid = verify_server_identity_fields(
        "S-1-5-21-1-2-3-1001",
        expected,
        expected,
    )
    .unwrap_err();
    assert!(err_sid.contains("S-1-5-18"));

    let err_path = verify_server_identity_fields(
        SYSTEM_SID,
        r"C:\Temp\evil-service.exe",
        expected,
    )
    .unwrap_err();
    assert!(err_path.contains("image"));
}
