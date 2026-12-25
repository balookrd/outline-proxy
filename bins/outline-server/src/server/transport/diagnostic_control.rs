//! Bounded diagnostic control channel over an already authenticated SS/VLESS stream.
use std::{
    net::Ipv4Addr,
    sync::{Arc, LazyLock},
    time::Duration,
};

use crate::protocol::TargetAddr;
use anyhow::{Context, Result, bail};
use bytes::BytesMut;
use outline_wire::owf::{OwfFrame, OwfOpenMode, OwfStreamDecoder};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};

use crate::metrics::Metrics;

static SLOTS: LazyLock<Semaphore> = LazyLock::new(|| Semaphore::new(32));

pub(super) fn is_target(target: &TargetAddr) -> bool {
    matches!(target, TargetAddr::Domain(host, 443) if host == "diagnostics.invalid")
}

/// Provide a local stream to the normal authenticated relay. No external
/// destination is resolved. Both ends are closed after one bounded exchange.
pub(super) async fn connect(user: Arc<str>, metrics: Arc<Metrics>) -> Result<TcpStream> {
    let permit = SLOTS.try_acquire().context("diagnostic channel at capacity")?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let client = TcpStream::connect(listener.local_addr()?).await?;
    let (mut server, peer) = listener.accept().await?;
    if peer != client.local_addr()? {
        bail!("unexpected diagnostic channel peer");
    }
    tokio::spawn(async move {
        let _permit = permit;
        let _ = tokio::time::timeout(Duration::from_secs(8), async {
            let len = server.read_u16().await? as usize;
            if len == 0 || len > 1024 {
                bail!("invalid diagnostic message length");
            }
            let mut data = BytesMut::zeroed(len);
            server.read_exact(&mut data).await?;
            let frame = OwfStreamDecoder::new_for_request().decode(&mut data)?;
            let accepted = match frame {
                Some(OwfFrame::Open(OwfOpenMode::Diagnostics(batch))) if data.is_empty() => {
                    metrics.record_client_diagnostics(&user, &batch)
                },
                _ => false,
            };
            server.write_all(&[u8::from(accepted)]).await?;
            Ok::<_, anyhow::Error>(())
        })
        .await;
    });
    Ok(client)
}
