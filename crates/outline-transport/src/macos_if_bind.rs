use std::io;
use std::os::unix::io::RawFd;

/// Binds an IPv4 socket to a specific network interface index (`IP_BOUND_IF`)
/// so packets bypass the `utun` default route on macOS.
pub fn bind_socket_to_interface(fd: RawFd, if_index: u32) -> io::Result<()> {
    if if_index == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "if_index must be > 0"));
    }
    let idx: libc::c_uint = if_index;
    // SAFETY: `fd` is a valid open socket descriptor and `idx` is a stack-allocated `c_uint`
    // with matching `socklen_t` size passed to `setsockopt(IP_BOUND_IF)`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_BOUND_IF,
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
