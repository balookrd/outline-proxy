use anyhow::{Context, Result};
use bytes::BytesMut;

use outline_transport::TcpWriter;
use outline_transport::uplink_replay::ClientUpstreamRingBuffer;

use super::super::failover::MAX_CHUNK0_FAILOVER_BUF;

/// Accumulates client→upstream bytes during the chunk-0 failover window so
/// they can be replayed verbatim to a replacement uplink if the first one
/// fails before returning any response data.
///
/// Once the total buffered size exceeds [`MAX_CHUNK0_FAILOVER_BUF`],
/// `overflow` is set and cross-uplink failover is disabled — the upstream is
/// given the full `upstream_response` window instead of the aggressive
/// chunk-0 timeout, and no replay attempt is made on any subsequent uplink.
pub(super) struct ReplayBufState {
    /// All chunk bytes stored contiguously; avoids one heap allocation per chunk.
    buf: BytesMut,
    /// End offset of each logical chunk within `buf`.
    splits: Vec<usize>,
    total: usize,
    pub(super) overflow: bool,
    ring_cap: usize,
    post_overflow_ring: Option<ClientUpstreamRingBuffer>,
}

impl ReplayBufState {
    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self::with_retry_cap(0)
    }

    pub(super) fn with_retry_cap(ring_cap: usize) -> Self {
        Self {
            buf: BytesMut::new(),
            splits: Vec::with_capacity(8),
            total: 0,
            overflow: false,
            ring_cap,
            post_overflow_ring: None,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// Attempts to buffer `chunk`.
    ///
    /// Returns `true` if this call caused `overflow` to be set for the
    /// **first time** — the caller should promote `attempt_timeout` to the
    /// full `upstream_response` window immediately.  Returns `false` either
    /// when the chunk was buffered successfully or when overflow was already
    /// set on a prior call.
    pub(super) fn push(&mut self, chunk: &[u8]) -> bool {
        if self.overflow {
            if let Some(ring) = self.post_overflow_ring.as_mut() {
                ring.push_truncating(chunk);
            }
            return false;
        }
        if self.total + chunk.len() <= MAX_CHUNK0_FAILOVER_BUF {
            self.buf.extend_from_slice(chunk);
            self.total += chunk.len();
            self.splits.push(self.total);
            false
        } else {
            self.overflow = true;
            if self.ring_cap > 0 {
                let mut ring =
                    ClientUpstreamRingBuffer::from_seeded_bytes(self.ring_cap, &self.buf);
                ring.push_truncating(chunk);
                self.post_overflow_ring = Some(ring);
            }
            true // overflow just triggered
        }
    }

    /// Consumes the chunk-0 buffer and produces a [`ClientUpstreamRingBuffer`]
    /// seeded with the exact bytes sent to the winning uplink during chunk-0 so
    /// mid-session retry offsets match the server's `up_acked`.
    pub(super) fn into_seeded_ring(self, buffer_cap: usize) -> ClientUpstreamRingBuffer {
        if buffer_cap == 0 {
            return ClientUpstreamRingBuffer::new(0);
        }
        if let Some(ring) = self.post_overflow_ring
            && ring.capacity_bytes() == buffer_cap
        {
            return ring;
        }
        ClientUpstreamRingBuffer::from_seeded_bytes(buffer_cap, &self.buf)
    }

    /// Sends every buffered chunk to `writer` in order.  Wraps errors with
    /// the supplied `context` string before propagating.
    pub(super) async fn replay_to(
        &self,
        writer: &mut TcpWriter,
        context: &'static str,
    ) -> Result<()> {
        let bytes = &self.buf[..];
        let mut start = 0;
        for &end in &self.splits {
            writer.send_chunk(&bytes[start..end]).await.context(context)?;
            start = end;
        }
        Ok(())
    }
}
