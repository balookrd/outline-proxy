use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::os::unix::io::AsRawFd;

use super::bind_socket_to_interface;

#[test]
fn bind_socket_to_loopback_interface_succeeds() {
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    // SAFETY: `c"lo0"` is a static NUL-terminated C string literal.
    let lo_index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
    assert!(lo_index > 0);
    let res = bind_socket_to_interface(sock.as_raw_fd(), lo_index);
    assert!(res.is_ok(), "expected IP_BOUND_IF on lo0 to succeed: {res:?}");
}

#[test]
fn bind_socket_to_invalid_interface_returns_error() {
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let res = bind_socket_to_interface(sock.as_raw_fd(), 999_999);
    assert!(res.is_err());
}

#[test]
fn bind_ipv6_socket_to_loopback_interface_succeeds() {
    let sock =
        UdpSocket::bind(SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 0)).unwrap();
    // SAFETY: `c"lo0"` is a static NUL-terminated C string literal.
    let lo_index = unsafe { libc::if_nametoindex(c"lo0".as_ptr()) };
    assert!(lo_index > 0);
    let res = bind_socket_to_interface(sock.as_raw_fd(), lo_index);
    assert!(res.is_ok(), "expected IPV6_BOUND_IF on lo0 to succeed: {res:?}");
}
