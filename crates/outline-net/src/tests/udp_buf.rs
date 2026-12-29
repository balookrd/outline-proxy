use super::{WINDOWS_DEFAULT_UDP_BUF_BYTES, effective_udp_buffer_size};

#[test]
fn effective_udp_buf_size_uses_override_or_platform_default() {
    // Explicit override always wins on every platform.
    assert_eq!(effective_udp_buffer_size(Some(512 * 1024), true), Some(512 * 1024));
    assert_eq!(effective_udp_buffer_size(Some(512 * 1024), false), Some(512 * 1024));

    // Without override: Windows gets 4 MiB default; non-Windows leaves kernel default.
    assert_eq!(effective_udp_buffer_size(None, true), Some(WINDOWS_DEFAULT_UDP_BUF_BYTES));
    assert_eq!(effective_udp_buffer_size(None, false), None);
}
