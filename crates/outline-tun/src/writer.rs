//! Shared writer handle for the TUN device.
//!
//! Wraps the TUN fd (`AsyncFd` in production, a blocking `File` behind a
//! mutex in tests) and exposes async `write_packet` that parks on kernel
//! writability. Each `write(2)` delivers exactly one IP packet on TUN, so
//! concurrent writers don't need a user-space lock in the async case.

#[cfg(unix)]
use std::io::IoSlice;
#[cfg(any(unix, test))]
use std::io::Write as _;
use std::sync::Arc;

use anyhow::{Context, Result};
use bytes::Bytes;
#[cfg(unix)]
use tokio::io::Interest;
#[cfg(unix)]
use tokio::io::unix::AsyncFd;

use outline_metrics as metrics;

use crate::vnet::VirtioNetHdr;

/// Marker wrapper attached to errors originating from writing to the local TUN
/// or Wintun device (including a full or stopped write queue), so callers can
/// avoid charging a healthy upstream carrier for local backpressure or device
/// errors.
#[derive(Debug)]
pub(crate) struct LocalTunWriteError(anyhow::Error);

impl std::fmt::Display for LocalTunWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for LocalTunWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

pub(crate) fn is_local_tun_write_error(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<LocalTunWriteError>().is_some())
}

fn tag_local_tun_write_error(error: anyhow::Error) -> anyhow::Error {
    if is_local_tun_write_error(&error) {
        error
    } else {
        anyhow::Error::new(LocalTunWriteError(error))
    }
}

/// A cheaply-cloneable handle for writing IP packets to a TUN device.
///
/// Production path wraps the TUN fd (set to `O_NONBLOCK`) in
/// [`tokio::io::unix::AsyncFd`], so `write_packet` integrates with the tokio
/// reactor: when the kernel tx queue is full, the task parks on writability
/// instead of blocking the runtime thread. Each `write(2)` is atomic per
/// packet on TUN, so no mutex is needed between concurrent writers — the
/// kernel serialises them.
///
/// The `#[cfg(test)]` blocking variant keeps tests backed by a regular file
/// working, since regular files can't be registered with epoll/kqueue.
#[derive(Clone)]
pub(crate) struct SharedTunWriter {
    inner: SharedTunWriterInner,
    /// When `true` the TUN fd was opened with `IFF_VNET_HDR`, so every write
    /// must be prefixed with a `virtio_net_hdr`: `GSO_NONE` for a single packet,
    /// or a real GSO descriptor for a downlink TSO super-segment.
    #[cfg(unix)]
    gso_enabled: bool,
    /// When `true` the device is a macOS `utun` interface, where the kernel
    /// expects each write to be prefixed with a 4-byte address family header.
    #[cfg(unix)]
    af_hdr: bool,
}

#[derive(Clone)]
enum SharedTunWriterInner {
    #[cfg(unix)]
    Async(Arc<AsyncFd<std::fs::File>>),
    #[cfg(windows)]
    Wintun(SerialPacketWriter),
    #[cfg(test)]
    Blocking(Arc<parking_lot::Mutex<std::fs::File>>),
    #[cfg(test)]
    Queued(SerialPacketWriter),
}

/// Serializes packet writes through a bounded queue so a slow or full Wintun
/// send ring never parks the single TUN read loop while a write is retried.
/// Submission is non-blocking: callers get an immediate error when the queue
/// is full, and an accepted packet's actual write result is delivered through
/// [`PendingPacketWrite`].
#[cfg(any(windows, test))]
#[derive(Clone)]
pub(crate) struct SerialPacketWriter {
    tx: tokio::sync::mpsc::Sender<PacketWriteJob>,
}

#[cfg(any(windows, test))]
struct PacketWriteJob {
    packet: Vec<u8>,
    completion: Option<PacketWriteCompletion>,
}

#[cfg(any(windows, test))]
enum PacketWriteCompletion {
    Await(tokio::sync::oneshot::Sender<Result<()>>),
    /// Invoked by the worker on failure, or from [`PacketWriteJob::drop`] if
    /// the worker exits or panics. Must not block or panic: it may run during
    /// stack unwinding.
    Report(Box<dyn FnOnce(anyhow::Error) + Send + 'static>),
}

#[cfg(any(windows, test))]
impl Drop for PacketWriteJob {
    fn drop(&mut self) {
        if let Some(PacketWriteCompletion::Report(on_error)) = self.completion.take() {
            on_error(tag_local_tun_write_error(anyhow::Error::msg("TUN writer task stopped")));
        }
    }
}

#[cfg(any(windows, test))]
#[derive(Debug)]
pub(crate) struct PendingPacketWrite {
    rx: tokio::sync::oneshot::Receiver<Result<()>>,
}

#[cfg(any(windows, test))]
impl PendingPacketWrite {
    pub(crate) async fn wait(self) -> Result<()> {
        match self.rx.await {
            Ok(result) => result,
            Err(_) => Err(tag_local_tun_write_error(anyhow::Error::msg("TUN writer task stopped"))),
        }
    }
}

#[cfg(any(windows, test))]
impl SerialPacketWriter {
    pub(crate) fn spawn<W, Fut>(capacity: usize, mut write: W) -> Self
    where
        W: FnMut(Vec<u8>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<()>> + Send + 'static,
    {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<PacketWriteJob>(capacity);
        tokio::spawn(async move {
            while let Some(mut job) = rx.recv().await {
                let packet = std::mem::take(&mut job.packet);
                let result = write(packet).await.map_err(tag_local_tun_write_error);
                match job.completion.take() {
                    Some(PacketWriteCompletion::Await(done)) => {
                        let _ = done.send(result);
                    },
                    Some(PacketWriteCompletion::Report(on_error)) => {
                        if let Err(err) = result {
                            on_error(err);
                        }
                    },
                    None => {},
                }
            }
        });
        Self { tx }
    }

    fn enqueue(&self, job: PacketWriteJob) -> Result<()> {
        match self.tx.try_send(job) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(mut job)) => {
                // The caller receives the submission error synchronously, so
                // do not also fire its deferred error callback on drop.
                job.completion = None;
                Err(tag_local_tun_write_error(anyhow::Error::msg("TUN write queue full")))
            },
            Err(tokio::sync::mpsc::error::TrySendError::Closed(mut job)) => {
                job.completion = None;
                Err(tag_local_tun_write_error(anyhow::Error::msg("TUN writer task stopped")))
            },
        }
    }

    /// Enqueue a packet without waiting. A full queue or stopped worker fails
    /// immediately so the TUN read loop never blocks behind retries.
    pub(crate) fn submit(&self, packet: Vec<u8>) -> Result<PendingPacketWrite> {
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        self.enqueue(PacketWriteJob {
            packet,
            completion: Some(PacketWriteCompletion::Await(done_tx)),
        })?;
        Ok(PendingPacketWrite { rx: done_rx })
    }

    /// Enqueue and await the actual write result.
    pub(crate) async fn send(&self, packet: Vec<u8>) -> Result<()> {
        self.submit(packet)?.wait().await
    }

    /// Enqueue without waiting and report a deferred worker failure to
    /// `on_error` directly from the serial worker (no per-packet waiter task).
    /// Immediate submission failures are returned to the caller.
    ///
    /// `on_error` may also be invoked from `Drop` during worker panic or
    /// shutdown unwinding; it must be non-blocking and must not panic.
    pub(crate) fn submit_with_report<F>(&self, packet: Vec<u8>, on_error: F) -> Result<()>
    where
        F: FnOnce(anyhow::Error) + Send + 'static,
    {
        self.enqueue(PacketWriteJob {
            packet,
            completion: Some(PacketWriteCompletion::Report(Box::new(on_error))),
        })
    }
}

impl SharedTunWriter {
    #[cfg(unix)]
    pub(crate) fn from_async_fd(
        fd: Arc<AsyncFd<std::fs::File>>,
        gso_enabled: bool,
        af_hdr: bool,
    ) -> Self {
        Self {
            inner: SharedTunWriterInner::Async(fd),
            gso_enabled,
            af_hdr,
        }
    }

    #[cfg(windows)]
    pub(crate) fn from_wintun_session(session: Arc<wintun::Session>) -> Self {
        const WINTUN_WRITE_QUEUE_CAPACITY: usize = 1024;
        let writer = SerialPacketWriter::spawn(WINTUN_WRITE_QUEUE_CAPACITY, move |packet| {
            let session = Arc::clone(&session);
            async move { retry_wintun_send(|| write_wintun_packet(&session, &packet)).await }
        });
        Self {
            inner: SharedTunWriterInner::Wintun(writer),
        }
    }

    #[cfg(test)]
    pub(crate) fn new(file: std::fs::File) -> Self {
        Self {
            inner: SharedTunWriterInner::Blocking(Arc::new(parking_lot::Mutex::new(file))),
            #[cfg(unix)]
            gso_enabled: false,
            #[cfg(unix)]
            af_hdr: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_serial_writer(writer: SerialPacketWriter) -> Self {
        Self {
            inner: SharedTunWriterInner::Queued(writer),
            #[cfg(unix)]
            gso_enabled: false,
            #[cfg(unix)]
            af_hdr: false,
        }
    }

    #[cfg(any(windows, test))]
    pub(crate) fn queued_writer(&self) -> Option<&SerialPacketWriter> {
        #[cfg(windows)]
        if let SharedTunWriterInner::Wintun(writer) = &self.inner {
            return Some(writer);
        }
        #[cfg(test)]
        if let SharedTunWriterInner::Queued(writer) = &self.inner {
            return Some(writer);
        }
        None
    }

    /// Write one IP packet without blocking the caller on a queued writer's
    /// retry loop. Queued-writer failures after enqueue are delivered to
    /// `on_error`; immediate submission errors are returned to the caller.
    /// On non-queued backends this is the ordinary awaited write.
    pub(crate) async fn write_packet_or_report<F>(&self, packet: Vec<u8>, on_error: F) -> Result<()>
    where
        F: FnOnce(anyhow::Error) + Send + 'static,
    {
        #[cfg(windows)]
        if let SharedTunWriterInner::Wintun(writer) = &self.inner {
            writer.submit_with_report(packet, on_error)?;
            return Ok(());
        }
        #[cfg(test)]
        if let SharedTunWriterInner::Queued(writer) = &self.inner {
            writer.submit_with_report(packet, on_error)?;
            return Ok(());
        }
        let _ = on_error;
        self.write_packet(&packet).await
    }

    /// Queued-writer counterpart of [`Self::write_data_packet`].
    pub(crate) async fn write_data_packet_or_report<F>(
        &self,
        header: &[u8],
        payload: &[Bytes],
        gso: Option<VirtioNetHdr>,
        on_error: F,
    ) -> Result<()>
    where
        F: FnOnce(anyhow::Error) + Send + 'static,
    {
        #[cfg(windows)]
        if let SharedTunWriterInner::Wintun(writer) = &self.inner {
            let total_len = header.len() + payload.iter().map(|c| c.len()).sum::<usize>();
            let mut packet = Vec::with_capacity(total_len);
            packet.extend_from_slice(header);
            for chunk in payload {
                packet.extend_from_slice(chunk);
            }
            writer.submit_with_report(packet, on_error)?;
            return Ok(());
        }
        #[cfg(test)]
        if let SharedTunWriterInner::Queued(writer) = &self.inner {
            let total_len = header.len() + payload.iter().map(|c| c.len()).sum::<usize>();
            let mut packet = Vec::with_capacity(total_len);
            packet.extend_from_slice(header);
            for chunk in payload {
                packet.extend_from_slice(chunk);
            }
            writer.submit_with_report(packet, on_error)?;
            return Ok(());
        }
        let _ = on_error;
        self.write_data_packet(header, payload, gso).await
    }

    /// Write one IP packet to the TUN device.
    ///
    /// On the production (`AsyncFd`) path, this parks the task on
    /// writability if the kernel tx queue is full, so it only suspends under
    /// device backpressure — the common case is a single non-blocking
    /// `write(2)` that returns immediately. Each `write(2)` delivers exactly
    /// one IP packet to the kernel.
    pub(crate) async fn write_packet(&self, packet: &[u8]) -> Result<()> {
        // Single IP packet: GSO_NONE header when the fd carries a vnet header,
        // otherwise a bare write.
        #[cfg(unix)]
        let vnet = self.gso_enabled.then_some(VirtioNetHdr::NONE);
        #[cfg(unix)]
        let af_hdr = self.af_hdr;
        let result = match &self.inner {
            #[cfg(unix)]
            SharedTunWriterInner::Async(fd) => fd
                .async_io(Interest::WRITABLE, |f| write_tun_packet(f, packet, vnet, af_hdr))
                .await
                .context("failed to write packet to TUN"),
            #[cfg(windows)]
            SharedTunWriterInner::Wintun(writer) => writer
                .send(packet.to_vec())
                .await
                .context("failed to write packet to Wintun"),
            #[cfg(test)]
            SharedTunWriterInner::Blocking(mutex) => mutex
                .lock()
                .write_all(packet)
                .context("failed to write packet to TUN"),
            #[cfg(test)]
            SharedTunWriterInner::Queued(writer) => writer
                .send(packet.to_vec())
                .await
                .context("failed to write packet to Wintun"),
        };
        result.map_err(tag_local_tun_write_error)
    }

    /// Write a TCP super-segment for kernel TSO: the `header` carries the GSO
    /// type, MSS (`gso_size`) and checksum offset, and `packet` is one large
    /// IP/TCP packet the kernel splits into MSS segments. Only meaningful when
    /// the fd carries a vnet header (`config.gso`); the caller (`flush`)
    /// guarantees that.
    pub(crate) async fn write_gso_segment(
        &self,
        packet: &[u8],
        header: VirtioNetHdr,
    ) -> Result<()> {
        // Downlink TSO signal: one super-segment the kernel splits per MSS —
        // how often the write path actually coalesced server→client data.
        metrics::record_tun_packet("down", ip_family_str(packet), "tso_supersegment");
        #[cfg(unix)]
        let af_hdr = self.af_hdr;
        #[cfg(windows)]
        let _ = header;
        let result = match &self.inner {
            #[cfg(unix)]
            SharedTunWriterInner::Async(fd) => fd
                .async_io(Interest::WRITABLE, |f| write_tun_packet(f, packet, Some(header), af_hdr))
                .await
                .context("failed to write GSO segment to TUN"),
            #[cfg(windows)]
            SharedTunWriterInner::Wintun(writer) => writer
                .send(packet.to_vec())
                .await
                .context("failed to write GSO segment to Wintun"),
            #[cfg(test)]
            SharedTunWriterInner::Blocking(mutex) => mutex
                .lock()
                .write_all(packet)
                .context("failed to write GSO segment to TUN"),
            #[cfg(test)]
            SharedTunWriterInner::Queued(writer) => writer
                .send(packet.to_vec())
                .await
                .context("failed to write GSO segment to Wintun"),
        };
        result.map_err(tag_local_tun_write_error)
    }

    /// Write one downlink data packet whose IP/TCP `header` and `payload` chunks
    /// live in separate buffers, gathering them (and any vnet header) into one
    /// `writev` so the payload — owned `Bytes` shared with the retransmit
    /// scoreboard — is never copied into a contiguous packet buffer. `payload`
    /// carries one chunk on the fast path and several when a TSO super-segment
    /// coalesces multiple upstream reads.
    ///
    /// `gso` is `Some` for a TSO super-segment; `None` for a single IP packet, in
    /// which case a `GSO_NONE` vnet header is prepended when the fd carries one.
    pub(crate) async fn write_data_packet(
        &self,
        header: &[u8],
        payload: &[Bytes],
        gso: Option<VirtioNetHdr>,
    ) -> Result<()> {
        #[cfg(unix)]
        let vnet = match gso {
            Some(vnet) => {
                // Downlink TSO signal: one super-segment the kernel splits per
                // MSS — how often the write path coalesced server→client data.
                metrics::record_tun_packet("down", ip_family_str(header), "tso_supersegment");
                Some(vnet)
            },
            None => self.gso_enabled.then_some(VirtioNetHdr::NONE),
        };
        #[cfg(unix)]
        let af_hdr = self.af_hdr;
        #[cfg(windows)]
        let _ = gso;
        let result = match &self.inner {
            #[cfg(unix)]
            SharedTunWriterInner::Async(fd) => fd
                .async_io(Interest::WRITABLE, |f| {
                    write_tun_data_packet(f, header, payload, vnet, af_hdr)
                })
                .await
                .context("failed to write data packet to TUN"),
            #[cfg(windows)]
            SharedTunWriterInner::Wintun(writer) => {
                let total_len = header.len() + payload.iter().map(|c| c.len()).sum::<usize>();
                let mut packet = Vec::with_capacity(total_len);
                packet.extend_from_slice(header);
                for chunk in payload {
                    packet.extend_from_slice(chunk);
                }
                writer
                    .send(packet)
                    .await
                    .context("failed to write data packet to Wintun")
            },
            #[cfg(test)]
            SharedTunWriterInner::Blocking(mutex) => {
                let mut file = mutex.lock();
                file.write_all(header)
                    .context("failed to write data packet header to TUN")?;
                for chunk in payload {
                    file.write_all(chunk)
                        .context("failed to write data packet payload to TUN")?;
                }
                Ok(())
            },
            #[cfg(test)]
            SharedTunWriterInner::Queued(writer) => {
                let total_len = header.len() + payload.iter().map(|c| c.len()).sum::<usize>();
                let mut packet = Vec::with_capacity(total_len);
                packet.extend_from_slice(header);
                for chunk in payload {
                    packet.extend_from_slice(chunk);
                }
                writer
                    .send(packet)
                    .await
                    .context("failed to write data packet to Wintun")
            },
        };
        result.map_err(tag_local_tun_write_error)
    }
}

/// Prometheus IP-family label from the leading IP version nibble.
fn ip_family_str(packet: &[u8]) -> &'static str {
    match packet.first().map(|b| b >> 4) {
        Some(4) => "ipv4",
        Some(6) => "ipv6",
        _ => "unknown",
    }
}

#[cfg(unix)]
fn write_tun_packet(
    file: &std::fs::File,
    packet: &[u8],
    vnet: Option<VirtioNetHdr>,
    af_hdr: bool,
) -> std::io::Result<()> {
    let mut w: &std::fs::File = file;
    let af_prefix = if af_hdr {
        match packet.first().map(|b| b >> 4) {
            Some(6) => (libc::AF_INET6 as u32).to_be_bytes(),
            _ => (libc::AF_INET as u32).to_be_bytes(),
        }
    } else {
        [0; 4]
    };

    if vnet.is_none() && !af_hdr {
        let written = w.write(packet)?;
        if written != packet.len() {
            return Err(std::io::Error::other(format!(
                "short TUN write: {written}/{} bytes",
                packet.len()
            )));
        }
        return Ok(());
    }

    let vnet_header = vnet.map(|h| h.encode());
    let mut iovecs = [IoSlice::new(&[]); 3];
    let mut count = 0;
    let mut expected = 0;
    if af_hdr {
        iovecs[count] = IoSlice::new(&af_prefix);
        count += 1;
        expected += 4;
    }
    if let Some(vh) = vnet_header.as_ref() {
        iovecs[count] = IoSlice::new(vh);
        count += 1;
        expected += vh.len();
    }
    iovecs[count] = IoSlice::new(packet);
    count += 1;
    expected += packet.len();

    let written = w.write_vectored(&iovecs[..count])?;
    if written != expected {
        return Err(std::io::Error::other(format!("short TUN write: {written}/{expected} bytes")));
    }
    Ok(())
}

/// Write one IP packet whose IP/TCP header and payload chunks are separate
/// buffers, gathering them (with an optional `virtio_net_hdr`) into a single
/// `writev` so the payload is delivered copy-free. One `write(2)` atomically
/// delivers the whole packet on TUN, exactly as the single-buffer paths do. The
/// `iovec` is `[af_hdr?, vnet?, header, chunk0, …]`; the caller bounds the chunk count
/// well below `IOV_MAX`.
#[cfg(unix)]
fn write_tun_data_packet(
    file: &std::fs::File,
    header: &[u8],
    payload: &[Bytes],
    vnet: Option<VirtioNetHdr>,
    af_hdr: bool,
) -> std::io::Result<()> {
    let mut w: &std::fs::File = file;
    let af_prefix = if af_hdr {
        match header.first().map(|b| b >> 4) {
            Some(6) => (libc::AF_INET6 as u32).to_be_bytes(),
            _ => (libc::AF_INET as u32).to_be_bytes(),
        }
    } else {
        [0; 4]
    };

    let vnet = vnet.map(|vnet| vnet.encode());
    let mut iovecs: Vec<IoSlice<'_>> = Vec::with_capacity(3 + payload.len());
    let mut expected = 0;
    if af_hdr {
        iovecs.push(IoSlice::new(&af_prefix));
        expected += 4;
    }
    if let Some(vnet) = vnet.as_ref() {
        iovecs.push(IoSlice::new(vnet));
        expected += vnet.len();
    }
    iovecs.push(IoSlice::new(header));
    expected += header.len();
    for chunk in payload {
        iovecs.push(IoSlice::new(chunk));
        expected += chunk.len();
    }
    let written = w.write_vectored(&iovecs)?;
    if written != expected {
        return Err(std::io::Error::other(format!(
            "short TUN data write: {written}/{expected} bytes"
        )));
    }
    Ok(())
}

#[cfg(any(windows, test))]
const WINTUN_SEND_YIELD_ATTEMPTS: usize = 4;
#[cfg(any(windows, test))]
const WINTUN_SEND_SLEEP_ATTEMPTS: usize = 50;

/// Retries a Wintun ring allocation/send briefly when the send ring is full,
/// avoiding immediate flow teardown (`write_tun_error`) on transient bursts.
#[cfg(any(windows, test))]
pub(crate) async fn retry_wintun_send<F>(mut op: F) -> Result<()>
where
    F: FnMut() -> Result<()>,
{
    for attempt in 0..(WINTUN_SEND_YIELD_ATTEMPTS + WINTUN_SEND_SLEEP_ATTEMPTS) {
        match op() {
            Ok(()) => return Ok(()),
            Err(err) => {
                // Do not spin-retry deterministic oversized-packet errors.
                if err.to_string().contains("packet too large for Wintun")
                    || attempt + 1 >= WINTUN_SEND_YIELD_ATTEMPTS + WINTUN_SEND_SLEEP_ATTEMPTS
                {
                    return Err(err);
                }
                if attempt < WINTUN_SEND_YIELD_ATTEMPTS {
                    tokio::task::yield_now().await;
                } else {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            },
        }
    }
    unreachable!("loop always returns on success or final attempt")
}

#[cfg(windows)]
fn write_wintun_packet(session: &Arc<wintun::Session>, packet: &[u8]) -> Result<()> {
    let size = u16::try_from(packet.len()).context("packet too large for Wintun")?;
    let mut pkt = session
        .allocate_send_packet(size)
        .context("failed to allocate Wintun send packet")?;
    pkt.bytes_mut().copy_from_slice(packet);
    session.send_packet(pkt);
    Ok(())
}
