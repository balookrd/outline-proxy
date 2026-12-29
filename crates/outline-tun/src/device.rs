//! TUN device open / lifecycle helpers.
//!
//! Handles OS-specific attach (TUNSETIFF on Linux, plain open elsewhere),
//! EBUSY retry when another process is mid-detach, and `O_NONBLOCK` setup
//! so the fd can be registered with the tokio reactor.

#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
pub(crate) use windows::open_wintun_device;
#[cfg(windows)]
pub use windows::{TunDevice, WintunDevice};

#[cfg(any(windows, test))]
pub(crate) fn wintun_mtu_netsh_args(iface: &str, mtu: usize) -> Vec<String> {
    vec![
        "interface".to_string(),
        "ipv4".to_string(),
        "set".to_string(),
        "subinterface".to_string(),
        iface.to_string(),
        format!("mtu={mtu}"),
        "store=active".to_string(),
    ]
}

#[cfg(all(unix, not(target_os = "macos")))]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
#[cfg(unix)]
use std::time::Duration;

#[cfg(target_os = "linux")]
use anyhow::anyhow;
#[cfg(unix)]
use anyhow::{Context, Result, bail};
#[cfg(unix)]
use tracing::warn;

#[cfg(unix)]
use crate::config::TunConfig;

#[cfg(any(unix, test))]
pub(crate) const EBUSY_OS_ERROR: i32 = 16;
#[cfg(unix)]
const TUN_OPEN_BUSY_RETRIES: usize = 20;
#[cfg(unix)]
const TUN_OPEN_BUSY_RETRY_DELAY: Duration = Duration::from_millis(250);

/// Which offload framing the TUN attach negotiated.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TunGso {
    /// `IFF_VNET_HDR` — every read/write carries a `virtio_net_hdr` (write-side
    /// TSO super-segments, read-side GRO framing).
    pub(crate) vnet_hdr: bool,
    /// `TUN_F_TSO4 | TUN_F_TSO6` accepted — the kernel may hand the read loop
    /// coalesced TCP GRO super-packets (RX GRO active on the uplink).
    pub(crate) tcp_gro: bool,
    /// `TUN_F_USO4 | TUN_F_USO6` accepted — the writer may coalesce downlink UDP
    /// into `GSO_UDP_L4` super-segments.
    pub(crate) udp_gso: bool,
    /// Address-family prefix framing: on macOS `utun` devices, the kernel
    /// expects and prepends a 4-byte address family header (`AF_INET`/`AF_INET6`).
    pub(crate) af_hdr: bool,
}

#[cfg(unix)]
pub(crate) fn set_nonblocking(file: &std::fs::File) -> Result<()> {
    let fd = file.as_raw_fd();
    // SAFETY: `file` borrows the fd for the whole call, so it cannot be closed
    // underneath the syscall; `fcntl` takes the fd by value and dereferences
    // nothing. `F_GETFL` takes no variadic argument (the `0` is ignored) and
    // returns the flag word, so the only failure mode is the checked `< 0`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error()).context("fcntl F_GETFL failed");
    }
    // SAFETY: same still-borrowed fd; `F_SETFL` reads its variadic argument as a
    // plain `int` flag word, which is what `flags | O_NONBLOCK` is — `flags`
    // came from the `F_GETFL` above and was checked non-negative, so this only
    // adds a bit to the flags the fd already had. No pointer is involved.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error()).context("fcntl F_SETFL O_NONBLOCK failed");
    }
    Ok(())
}

/// Opens the TUN device, returning the file plus the active offload framing
/// ([`TunGso`]): `vnet_hdr` when attached with `IFF_VNET_HDR` (write TSO / read
/// GRO framing), and `udp_gso` when the kernel accepted `TUN_F_USO`. All-false
/// on non-Linux.
#[cfg(unix)]
pub(crate) async fn open_tun_device_with_retry(
    config: &TunConfig,
) -> Result<(std::fs::File, TunGso)> {
    for attempt in 0..=TUN_OPEN_BUSY_RETRIES {
        match open_tun_device(config) {
            Ok(result) => return Ok(result),
            Err(error) if is_tun_device_busy_error(&error) && attempt < TUN_OPEN_BUSY_RETRIES => {
                warn!(
                    name = config.name.as_deref().unwrap_or("n/a"),
                    path = %config.path.display(),
                    attempt = attempt + 1,
                    retry_in_ms = TUN_OPEN_BUSY_RETRY_DELAY.as_millis(),
                    "TUN interface is busy, retrying attach"
                );
                tokio::time::sleep(TUN_OPEN_BUSY_RETRY_DELAY).await;
            },
            Err(error) if is_tun_device_busy_error(&error) => {
                bail!(
                    "TUN interface {} remained busy after {} retries; another process may still own it: {error:#}",
                    config.name.as_deref().unwrap_or("n/a"),
                    TUN_OPEN_BUSY_RETRIES
                );
            },
            Err(error) => return Err(error),
        }
    }
    unreachable!("retry loop always returns");
}

#[cfg(any(unix, test))]
pub(crate) fn is_tun_device_busy_error(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|source| source.downcast_ref::<std::io::Error>())
        .any(|io_error| io_error.raw_os_error() == Some(EBUSY_OS_ERROR))
}

/// Attaches to a TUN fd the OS already opened and bound for us — the Android
/// `VpnService.establish()` case, where the app cannot open `/dev/net/tun`
/// itself (no root) and is handed a ready fd instead. We `dup` it so our
/// `File` owns an independent copy: dropping it on shutdown closes our copy
/// while the caller (the JVM's `ParcelFileDescriptor`) still owns the
/// original. No `TUNSETIFF`/`TUNSETOFFLOAD` runs — the fd is already a bound
/// TUN queue, and a `VpnService` fd carries neither `IFF_VNET_HDR` nor offload
/// negotiation, so GSO/GRO/USO stay off (`TunGso::default()`).
///
/// The independence is descriptor-level only: `dup`'d fds share the
/// underlying open file description, so `O_NONBLOCK` and other status flags
/// set on our copy (via [`set_nonblocking`] in `engine.rs`) also apply to the
/// caller's original fd. Only the descriptor number and its close are
/// independent.
#[cfg(unix)]
pub(crate) fn attach_preopened_fd(fd: RawFd) -> Result<(std::fs::File, TunGso)> {
    // SAFETY: `F_DUPFD_CLOEXEC` duplicates `fd` into a brand-new lowest-free fd
    // (the `0` arg is the minimum-fd hint) and dereferences no pointer. We only
    // read `fd` (duplicate it), never consume it, so the caller keeps ownership.
    // The result is checked `< 0` before use.
    let duped = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("failed to dup preopened TUN fd {fd}"));
    }
    // SAFETY: `duped` is a fresh, valid, uniquely-owned fd (checked `>= 0`), so
    // `File` becomes its sole owner and closes it exactly once on drop.
    let file = unsafe { std::fs::File::from_raw_fd(duped) };
    #[cfg(target_os = "macos")]
    let af_hdr = is_macos_utun_fd(duped);
    #[cfg(not(target_os = "macos"))]
    let af_hdr = false;
    Ok((file, TunGso { af_hdr, ..TunGso::default() }))
}

#[cfg(target_os = "macos")]
fn is_macos_utun_fd(fd: RawFd) -> bool {
    let mut ifname = [0u8; 64];
    let mut ifname_len = ifname.len() as libc::socklen_t;
    // SAFETY: fd is a live borrowed descriptor; ifname is stack-allocated with checked length.
    let res = unsafe {
        libc::getsockopt(
            fd,
            libc::SYSPROTO_CONTROL,
            2, // UTUN_OPT_IFNAME
            ifname.as_mut_ptr() as *mut _,
            &mut ifname_len,
        )
    };
    res == 0
}

#[cfg(target_os = "linux")]
fn open_tun_device(config: &TunConfig) -> Result<(std::fs::File, TunGso)> {
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const IFF_VNET_HDR: libc::c_short = 0x4000;
    const TUNSETIFF: libc::c_ulong = 0x400454ca;

    #[repr(C)]
    struct IfReq {
        name: [libc::c_char; libc::IFNAMSIZ],
        data: [u8; 24],
    }

    let name = config
        .name
        .as_ref()
        .ok_or_else(|| anyhow!("missing tun.name for Linux TUN attach"))?;
    if name.len() >= libc::IFNAMSIZ {
        bail!("tun.name is too long for Linux ifreq: {}", name);
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&config.path)
        .with_context(|| format!("failed to open {}", config.path.display()))?;

    // TUN GSO: `IFF_VNET_HDR` makes every read/write carry a `virtio_net_hdr`
    // prefix, which is all the kernel needs to accept a TSO super-segment on
    // *write* (`tun_get_user` → `virtio_net_hdr_to_skb`). RX GRO on the *read*
    // side is opt-in via `TUNSETOFFLOAD` below.
    //
    // `TUNSETIFF` runs on a not-yet-bound fd: on failure the fd stays unbound, so
    // we may retry with a reduced flag set. When `gso` requests `IFF_VNET_HDR`
    // and the attach fails, retry ONCE without it — a kernel lacking vnet_hdr
    // support would otherwise hard-fail here. Degrade to `vnet_hdr = false` only
    // if the plain attach then succeeds; that isolates "kernel lacks
    // IFF_VNET_HDR" from real failures (EBUSY/EPERM), which must propagate
    // unchanged so the busy-retry loop in `open_tun_device_with_retry` still
    // fires on the *original* error.
    let attach = |vnet_hdr: bool| -> std::io::Result<()> {
        let mut flags = IFF_TUN | IFF_NO_PI;
        if vnet_hdr {
            flags |= IFF_VNET_HDR;
        }
        let mut ifreq = IfReq { name: [0; libc::IFNAMSIZ], data: [0; 24] };
        for (index, byte) in name.as_bytes().iter().enumerate() {
            ifreq.name[index] = *byte as libc::c_char;
        }
        // SAFETY: `ifreq.data` is a live, uniquely-owned `[u8; 24]` and the write
        // covers only its first `size_of::<c_short>()` bytes, so it stays in
        // bounds. `write_unaligned` imposes no alignment requirement, which is
        // why it is used here: the array is `u8`-aligned. This reproduces the
        // kernel `ifreq` layout, whose `ifr_ifru` union starts with
        // `ifr_flags: short`; overwriting plain `u8`s drops nothing.
        unsafe {
            std::ptr::write_unaligned(ifreq.data.as_mut_ptr() as *mut libc::c_short, flags);
        }
        // SAFETY: `file` outlives this closure, so the fd is open for the call.
        // `IfReq` is `#[repr(C)]` and mirrors the kernel `struct ifreq`:
        // `IFNAMSIZ` name bytes plus a 24-byte tail covering the `ifr_ifru`
        // union — 40 bytes, exactly `sizeof(struct ifreq)` on LP64 and larger
        // than the 32-byte 32-bit layout, so the kernel's fixed-size copy stays
        // inside the object either way. Every byte is initialised above (zeroed,
        // then name and flags), and `name.len() < IFNAMSIZ` was checked, so the
        // name is NUL-terminated in place. The pointer must be `*mut`: on success
        // `TUNSETIFF` copies the (possibly kernel-assigned) `ifreq` back over the
        // same buffer, and `ifreq` is a fresh local this closure owns uniquely,
        // so that write aliases nothing.
        let result = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &raw mut ifreq) };
        if result < 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    };

    let mut vnet_hdr = config.gso;
    if let Err(primary) = attach(config.gso) {
        if config.gso && attach(false).is_ok() {
            vnet_hdr = false;
            warn!(
                name = %name,
                error = %primary,
                "TUNSETIFF with IFF_VNET_HDR failed; attached without it — TUN GSO/GRO/USO disabled (kernel likely lacks vnet_hdr support)"
            );
        } else {
            return Err(primary).context("TUNSETIFF failed");
        }
    }

    // Offload: set the state EXPLICITLY on every attach — including to 0 — so a
    // persistent TUN device never inherits a stale `TUNSETOFFLOAD` from a
    // previous run (a lingering `tx-udp-segmentation: off [requested on]` after
    // a restart with the flag disabled otherwise keeps breaking UDP).
    //
    // `gro` → `TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6`: the kernel may coalesce
    // inbound TCP into >MSS GRO super-packets on read (gso_type TCPV4/6), fed
    // whole into the TCP engine. `uso` → `TUN_F_CSUM | TUN_F_USO4 | TUN_F_USO6`:
    // the writer may hand the kernel `GSO_UDP_L4` super-segments (downlink UDP
    // coalescing), and the kernel may hand us UDP GRO on read (the read loop
    // re-segments it). `TUN_F_CSUM` is mandatory for any TSO/USO flag and also
    // enables RX checksum offload, which the read loop recomputes. If the kernel
    // rejects USO (< 6.2) we retry without it so TCP offload survives.
    let mut gso = TunGso {
        vnet_hdr,
        tcp_gro: false,
        udp_gso: false,
        af_hdr: false,
    };
    {
        const TUNSETOFFLOAD: libc::c_ulong = 0x400454d0;
        const TUN_F_CSUM: libc::c_uint = 0x01;
        const TUN_F_TSO4: libc::c_uint = 0x02;
        const TUN_F_TSO6: libc::c_uint = 0x04;
        const TUN_F_USO4: libc::c_uint = 0x20;
        const TUN_F_USO6: libc::c_uint = 0x40;
        // Gate on the negotiated `vnet_hdr`, not the requested `config.gso`: if
        // the attach degraded to a plain fd, offload must stay off (and the
        // explicit `set(0)` below still clears any stale TUNSETOFFLOAD from a
        // previous run on a persistent device).
        let want_gro = vnet_hdr && config.gro;
        let want_uso = vnet_hdr && config.uso;
        let mut offload = 0u32;
        if want_gro {
            offload |= TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
        }
        if want_uso {
            offload |= TUN_F_CSUM | TUN_F_USO4 | TUN_F_USO6;
        }
        // SAFETY: `file` outlives this closure, so the fd is open for the call.
        // `TUNSETOFFLOAD` is a scalar-argument ioctl: the kernel consumes `arg`
        // as the `TUN_F_*` bitmask itself and never dereferences it, so passing
        // the value (not a pointer) is the correct calling convention here.
        let set = |value: u32| unsafe {
            libc::ioctl(file.as_raw_fd(), TUNSETOFFLOAD as _, value as libc::c_ulong)
        };
        if set(offload) == 0 {
            gso.tcp_gro = want_gro;
            gso.udp_gso = want_uso;
        } else if want_uso {
            // USO likely unsupported on this kernel: drop it, keep GRO/TSO.
            let without_uso = offload & !(TUN_F_USO4 | TUN_F_USO6);
            if set(without_uso) == 0 {
                gso.tcp_gro = want_gro;
                warn!(
                    name = %name,
                    "TUNSETOFFLOAD rejected USO; UDP GSO disabled, TCP offload kept"
                );
            } else {
                warn!(
                    name = %name,
                    error = %std::io::Error::last_os_error(),
                    "TUNSETOFFLOAD failed; TUN offload state may be stale"
                );
            }
        } else {
            warn!(
                name = %name,
                offload,
                error = %std::io::Error::last_os_error(),
                "TUNSETOFFLOAD failed; TUN offload state may be stale"
            );
        }
    }

    // Emit the negotiated offload state unconditionally (info) so the log always
    // answers "is gso/gro/uso really on?" — showing both what the config
    // *requested* and what the kernel actually *accepted* on this attach. A
    // requested flag that reads back `false` here means the kernel (or a degraded
    // plain attach) refused it; the `warn!`s above spell out why. Distinct
    // message + all-flag fields make it greppable (`TUN offload`).
    tracing::info!(
        name = %name,
        req_gso = config.gso,
        req_gro = config.gro,
        req_uso = config.uso,
        vnet_hdr = gso.vnet_hdr,
        rx_gro = gso.tcp_gro,
        udp_gso = gso.udp_gso,
        "TUN offload negotiated"
    );

    Ok((file, gso))
}

#[cfg(target_os = "macos")]
fn open_tun_device(config: &TunConfig) -> Result<(std::fs::File, TunGso)> {
    open_macos_utun_device(config)
}

#[cfg(target_os = "macos")]
fn open_macos_utun_device(config: &TunConfig) -> Result<(std::fs::File, TunGso)> {
    // 1. Open PF_SYSTEM socket
    // SAFETY: standard BSD socket creation syscall with valid domain/type/protocol.
    let fd = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error())
            .context("failed to open PF_SYSTEM socket for utun");
    }

    // 2. Resolve CTLIOCGINFO for "com.apple.net.utun_control"
    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [u8; 96],
    }
    const CTLIOCGINFO: libc::c_ulong = 0xc0644e03;

    let mut info = CtlInfo { ctl_id: 0, ctl_name: [0; 96] };
    let ctl_name = b"com.apple.net.utun_control";
    info.ctl_name[..ctl_name.len()].copy_from_slice(ctl_name);

    // SAFETY: fd is valid and open; &raw mut info points to struct CtlInfo matching kernel struct ctl_info layout.
    let ioctl_res = unsafe { libc::ioctl(fd, CTLIOCGINFO, &raw mut info) };
    if ioctl_res < 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: fd is open and valid.
        unsafe { libc::close(fd) };
        return Err(err).context("ioctl CTLIOCGINFO failed for com.apple.net.utun_control");
    }

    // 3. Connect sockaddr_ctl
    #[repr(C)]
    struct SockAddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        sc_reserved: [u32; 5],
    }

    let addr = SockAddrCtl {
        sc_len: std::mem::size_of::<SockAddrCtl>() as u8,
        sc_family: libc::AF_SYSTEM as u8,
        ss_sysaddr: 2, // AF_SYS_CONTROL
        sc_id: info.ctl_id,
        sc_unit: 0, // 0 = kernel allocates next available utunX unit
        sc_reserved: [0; 5],
    };

    // SAFETY: fd is open and valid; &addr matches sockaddr_ctl layout.
    let conn_res = unsafe {
        libc::connect(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<SockAddrCtl>() as libc::socklen_t,
        )
    };
    if conn_res < 0 {
        let err = std::io::Error::last_os_error();
        // SAFETY: fd is open and valid.
        unsafe { libc::close(fd) };
        return Err(err).context(
            "connect to utun controller failed (requires root / administrator privileges)",
        );
    }

    // 4. Retrieve assigned interface name (e.g. "utun3")
    const UTUN_OPT_IFNAME: libc::c_int = 2;
    let mut ifname_buf = [0u8; 64];
    let mut ifname_len = ifname_buf.len() as libc::socklen_t;
    // SAFETY: fd is connected; ifname_buf is a valid stack buffer with length checked.
    let opt_res = unsafe {
        libc::getsockopt(
            fd,
            libc::SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            ifname_buf.as_mut_ptr() as *mut _,
            &mut ifname_len,
        )
    };

    let ifname = if opt_res == 0 {
        let nul = ifname_buf.iter().position(|&b| b == 0).unwrap_or(ifname_len as usize);
        String::from_utf8_lossy(&ifname_buf[..nul]).into_owned()
    } else {
        "utun0".to_string()
    };

    tracing::info!(interface = %ifname, mtu = config.mtu, "macOS utun interface created");

    // 5. Configure point-to-point IP address and MTU
    let mtu_str = config.mtu.to_string();
    let status = std::process::Command::new("/sbin/ifconfig")
        .args([&ifname, "10.0.85.2", "10.0.85.1", "mtu", &mtu_str, "up"])
        .status();

    match status {
        Ok(s) if s.success() => {
            tracing::info!(interface = %ifname, "configured IP 10.0.85.2/32 on utun interface");
        },
        Ok(s) => {
            tracing::warn!(interface = %ifname, exit_code = ?s.code(), "ifconfig returned non-zero when configuring utun");
        },
        Err(e) => {
            tracing::warn!(interface = %ifname, error = %e, "failed to run /sbin/ifconfig");
        },
    }

    // SAFETY: fd is valid and unique, File takes sole ownership.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    Ok((
        file,
        TunGso {
            vnet_hdr: false,
            tcp_gro: false,
            udp_gso: false,
            af_hdr: true,
        },
    ))
}

#[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
fn open_tun_device(config: &TunConfig) -> Result<(std::fs::File, TunGso)> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&config.path)
        .with_context(|| format!("failed to open {}", config.path.display()))?;
    Ok((file, TunGso::default()))
}

#[cfg(all(test, unix))]
#[path = "tests/device.rs"]
mod tests;
