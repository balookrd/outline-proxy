use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Weak},
    task::{Context, Poll},
};

use axum::{Router, extract::Request, middleware};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    task::JoinHandle,
};

use super::QualityKind;

tokio::task_local! {
    static INBOUND: Option<Source>;
}

#[derive(Clone)]
pub(super) enum Source {
    Connection(Weak<Carrier>),
    Anchor(Weak<Anchor>),
}

impl Source {
    pub(super) fn connection(self) -> Option<Weak<Carrier>> {
        match self {
            Self::Connection(carrier) => Some(carrier),
            Self::Anchor(anchor) => anchor.upgrade()?.carrier.lock().clone(),
        }
    }
}

/// XHTTP packet-up has separate uplink requests and a persistent downlink.
pub(in crate::server) struct Anchor {
    carrier: parking_lot::Mutex<Option<Weak<Carrier>>>,
}

impl Anchor {
    pub(in crate::server) fn capture() -> Option<Arc<Self>> {
        Some(Arc::new(Self {
            carrier: parking_lot::Mutex::new(Some(current()?)),
        }))
    }

    pub(in crate::server) fn attach_current(&self) {
        *self.carrier.lock() = current();
    }

    pub(in crate::server) fn detach(&self) {
        *self.carrier.lock() = None;
    }
}

pub(super) fn active_source() -> Option<Source> {
    INBOUND.try_with(Clone::clone).ok().flatten()
}

pub(in crate::server) fn current() -> Option<Weak<Carrier>> {
    active_source()?.connection()
}

pub(in crate::server) fn observe<F: Future>(
    carrier: Option<Weak<Carrier>>,
    future: F,
) -> impl Future<Output = F::Output> {
    INBOUND.scope(carrier.map(Source::Connection), future)
}

pub(in crate::server) fn spawn_with_carrier<F>(future: F) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(INBOUND.scope(active_source(), future))
}

pub(in crate::server) fn spawn_with_anchor<F>(
    anchor: Option<Weak<Anchor>>,
    future: F,
) -> JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    tokio::spawn(INBOUND.scope(anchor.map(Source::Anchor).or_else(active_source), future))
}

pub(crate) enum Carrier {
    Quic(quinn::Connection),
    #[cfg(target_os = "linux")]
    Tcp(parking_lot::Mutex<Option<std::os::fd::RawFd>>),
}

pub(super) struct Reading {
    pub rtt_ms: Option<f64>,
    pub sent: u64,
    pub lost: u64,
    pub kind: QualityKind,
}

impl Carrier {
    fn tcp(enabled: bool, stream: &TcpStream) -> Option<Arc<Self>> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            enabled.then(|| Arc::new(Self::Tcp(parking_lot::Mutex::new(Some(stream.as_raw_fd())))))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (enabled, stream);
            None
        }
    }

    pub(super) fn sample(&self) -> Option<Reading> {
        match self {
            Self::Quic(connection) => {
                if connection.close_reason().is_some() {
                    return None;
                }
                let path = connection.stats().path;
                Some(Reading {
                    rtt_ms: (!path.rtt.is_zero()).then_some(path.rtt.as_secs_f64() * 1000.0),
                    sent: path.sent_packets,
                    lost: path.lost_packets,
                    kind: QualityKind::QuicLoss,
                })
            },
            #[cfg(target_os = "linux")]
            Self::Tcp(fd) => {
                let fd = fd.lock();
                let reading = (*fd).and_then(tcp_info);
                drop(fd);
                reading
            },
        }
    }
}

/// Installs the observer on the actual HTTP I/O, including an upgraded socket.
/// The observer is only borrowed by request and relay tasks.
pub(in crate::server) fn tcp_layer<S>(
    app: Router,
    io: S,
    enabled: bool,
    socket: impl FnOnce(&S) -> &TcpStream,
) -> (Router, ObservedIo<S>) {
    let carrier = Carrier::tcp(enabled, socket(&io));
    let app = if let Some(carrier) = carrier.as_ref().map(Arc::downgrade) {
        app.layer(middleware::from_fn(move |request: Request, next: middleware::Next| {
            observe(Some(carrier.clone()), next.run(request))
        }))
    } else {
        app
    };
    (app, ObservedIo { carrier, inner: io })
}

pub(in crate::server) struct ObservedIo<S> {
    carrier: Option<Arc<Carrier>>,
    inner: S,
}

impl<S> Drop for ObservedIo<S> {
    fn drop(&mut self) {
        // Clear under the same lock used by getsockopt, before the owning
        // stream is dropped and the kernel can reuse its descriptor.
        let carrier = self.carrier.take();
        #[cfg(target_os = "linux")]
        if let Some(Carrier::Tcp(fd)) = carrier.as_deref() {
            *fd.lock() = None;
        }
        drop(carrier);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ObservedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ObservedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
}

#[cfg(target_os = "linux")]
fn tcp_info(fd: std::os::fd::RawFd) -> Option<Reading> {
    // Linux UAPI tcp_info prefix through tcpi_segs_out (not in GNU libc's type).
    const SEGS_OUT_END: usize = 140;
    let mut buffer = [0u8; SEGS_OUT_END];
    let mut len = buffer.len() as libc::socklen_t;
    // SAFETY: the observer mutex pins the owning socket until this read is over.
    // buffer and len are writable and len is the exact size of buffer.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            buffer.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return None;
    }
    parse_tcp_info(&buffer[..(len as usize).min(buffer.len())])
}

#[cfg(target_os = "linux")]
fn parse_tcp_info(buffer: &[u8]) -> Option<Reading> {
    const RTT: usize = 68;
    const TOTAL_RETRANS: usize = 100;
    const SEGS_OUT: usize = 136;
    let read = |offset| {
        let bytes = buffer.get(offset..offset + 4)?;
        Some(u32::from_ne_bytes(bytes.try_into().ok()?))
    };
    let rtt = read(RTT)?;
    Some(Reading {
        rtt_ms: (rtt > 0).then_some(f64::from(rtt) / 1000.0),
        sent: u64::from(read(SEGS_OUT).unwrap_or_default()),
        lost: u64::from(read(TOTAL_RETRANS).unwrap_or_default()),
        kind: QualityKind::TcpRetransmits,
    })
}

#[cfg(all(test, target_os = "linux"))]
#[path = "tests/carrier.rs"]
mod tests;
