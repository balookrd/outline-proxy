use crate::writer::{SerialPacketWriter, retry_wintun_send};
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn wintun_write_retry_succeeds_after_transient_ring_full() {
    let attempts = AtomicUsize::new(0);
    let result = retry_wintun_send(|| {
        let n = attempts.fetch_add(1, Ordering::SeqCst);
        if n < 3 {
            Err(anyhow::anyhow!("ring full"))
        } else {
            Ok(())
        }
    })
    .await;
    assert!(result.is_ok(), "transient ring-full must succeed after retry: {result:?}");
    assert_eq!(attempts.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn wintun_write_retry_fails_when_budget_exhausted() {
    let attempts = AtomicUsize::new(0);
    let result = retry_wintun_send(|| {
        attempts.fetch_add(1, Ordering::SeqCst);
        Err::<(), _>(anyhow::anyhow!("ring permanently full"))
    })
    .await;
    assert!(result.is_err(), "exhausted retry budget must return error");
    assert!(attempts.load(Ordering::SeqCst) > 1, "must retry before giving up");
}

#[tokio::test]
async fn serial_packet_writer_does_not_block_callers_while_a_write_is_retrying() {
    use std::sync::Arc;
    use std::sync::Mutex as StdMutex;

    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
    let started = Arc::new(tokio::sync::Notify::new());
    let done = Arc::new(tokio::sync::Notify::new());
    let order = Arc::new(StdMutex::new(Vec::<u8>::new()));

    let writer = {
        let started = Arc::clone(&started);
        let done = Arc::clone(&done);
        let order = Arc::clone(&order);
        let release_rx = Arc::clone(&release_rx);
        SerialPacketWriter::spawn(8, move |packet: Vec<u8>| {
            let started = Arc::clone(&started);
            let done = Arc::clone(&done);
            let order = Arc::clone(&order);
            let release_rx = Arc::clone(&release_rx);
            async move {
                if packet[0] == 1 {
                    started.notify_one();
                    let wait = release_rx.lock().await.take();
                    if let Some(rx) = wait {
                        let _ = rx.await;
                    }
                    order.lock().unwrap().push(1);
                } else {
                    order.lock().unwrap().push(packet[0]);
                    done.notify_one();
                }
                Ok(())
            }
        })
    };

    writer.send(vec![1]).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), started.notified())
        .await
        .expect("writer task started the first packet");

    tokio::time::timeout(std::time::Duration::from_millis(100), writer.send(vec![2]))
        .await
        .expect("enqueueing the next packet must not wait for the blocked write")
        .unwrap();

    let _ = release_tx.send(());
    tokio::time::timeout(std::time::Duration::from_secs(1), done.notified())
        .await
        .expect("writer task processed the queued packet");
    assert_eq!(*order.lock().unwrap(), vec![1, 2], "queue must preserve packet order");
}
