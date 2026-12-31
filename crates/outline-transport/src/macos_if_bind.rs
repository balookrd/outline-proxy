use std::io;
use std::os::unix::io::RawFd;

/// Binds an IPv4 or IPv6 socket to a specific network interface index
/// (`IP_BOUND_IF` / `IPV6_BOUND_IF`) so packets bypass the `utun` default route
/// on macOS.
pub fn bind_socket_to_interface(fd: RawFd, if_index: u32) -> io::Result<()> {
    if if_index == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "if_index must be > 0"));
    }
    // SAFETY: `libc::sockaddr_storage` is a plain C struct where all-zero bytes are valid.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    // SAFETY: `fd` is a valid open socket descriptor, `storage` is zero-initialized
    // and large enough for any socket address, and `len` matches its size.
    let gsn_rc = unsafe {
        libc::getsockname(
            fd,
            (&mut storage as *mut libc::sockaddr_storage).cast::<libc::sockaddr>(),
            &mut len,
        )
    };
    if gsn_rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let (level, optname) = if i32::from(storage.ss_family) == libc::AF_INET6 {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    } else {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    };
    let idx: libc::c_uint = if_index;
    // SAFETY: `fd` is a valid open socket descriptor and `idx` is a stack-allocated `c_uint`
    // with matching `socklen_t` size passed to `setsockopt(IP_BOUND_IF / IPV6_BOUND_IF)`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (&idx as *const libc::c_uint).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
#[path = "tests/macos_if_bind.rs"]
mod tests;
