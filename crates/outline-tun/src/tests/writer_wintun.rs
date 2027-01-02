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
async fn serial_packet_writer_submission_does_not_wait_for_a_retrying_write() {
    use std::sync::Arc;
    use std::sync::Mutex as StdMutex;

    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
    let started = Arc::new(tokio::sync::Notify::new());
    let order = Arc::new(StdMutex::new(Vec::<u8>::new()));

    let writer = {
        let started = Arc::clone(&started);
        let order = Arc::clone(&order);
        let release_rx = Arc::clone(&release_rx);
        SerialPacketWriter::spawn(8, move |packet: Vec<u8>| {
            let started = Arc::clone(&started);
            let order = Arc::clone(&order);
            let release_rx = Arc::clone(&release_rx);
            async move {
                if packet[0] == 1 {
                    started.notify_one();
                    let wait = release_rx.lock().await.take();
                    if let Some(rx) = wait {
                        let _ = rx.await;
                    }
                }
                order.lock().unwrap().push(packet[0]);
                Ok(())
            }
        })
    };

    let first = writer.submit(vec![1]).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), started.notified())
        .await
        .expect("writer task started the first packet");

    let second = tokio::time::timeout(std::time::Duration::from_millis(100), async {
        writer.submit(vec![2])
    })
    .await
    .expect("submitting the next packet must not wait for the blocked write")
    .unwrap();

    let _ = release_tx.send(());
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        first.wait().await.unwrap();
        second.wait().await.unwrap();
    })
    .await
    .expect("writer task processed both packets");
    assert_eq!(*order.lock().unwrap(), vec![1, 2], "queue must preserve packet order");
}

#[tokio::test]
async fn serial_packet_writer_rejects_full_queue_without_waiting() {
    use std::sync::Arc;

    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let release_rx = Arc::new(tokio::sync::Mutex::new(Some(release_rx)));
    let started = Arc::new(tokio::sync::Notify::new());
    let writer = {
        let started = Arc::clone(&started);
        let release_rx = Arc::clone(&release_rx);
        SerialPacketWriter::spawn(2, move |packet: Vec<u8>| {
            let started = Arc::clone(&started);
            let release_rx = Arc::clone(&release_rx);
            async move {
                if packet[0] == 1 {
                    started.notify_one();
                    let wait = release_rx.lock().await.take();
                    if let Some(rx) = wait {
                        let _ = rx.await;
                    }
                }
                Ok(())
            }
        })
    };

    let first = writer.submit(vec![1]).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(1), started.notified())
        .await
        .expect("writer task started the first packet");
    let second = writer.submit(vec![2]).unwrap();
    let third = writer.submit(vec![3]).unwrap();

    let started_at = std::time::Instant::now();
    let error = writer
        .submit(vec![4])
        .expect_err("a full queue must reject the packet immediately");
    assert!(started_at.elapsed() < std::time::Duration::from_millis(50));
    assert!(error.to_string().contains("queue full"), "unexpected error: {error:#}");

    let _ = release_tx.send(());
    first.wait().await.unwrap();
    second.wait().await.unwrap();
    third.wait().await.unwrap();
}

#[tokio::test]
async fn serial_packet_writer_propagates_worker_failure_to_caller() {
    let writer = SerialPacketWriter::spawn(4, |_packet: Vec<u8>| async move {
        Err(anyhow::anyhow!("ring permanently full"))
    });
    let error = writer
        .send(vec![1])
        .await
        .expect_err("worker write failure must reach the caller");
    assert!(error.to_string().contains("ring permanently full"));
}

#[tokio::test]
async fn serial_packet_writer_reports_failure_when_worker_panics() {
    let (failed_tx, failed_rx) = tokio::sync::oneshot::channel();
    let writer = SerialPacketWriter::spawn(4, |_packet: Vec<u8>| async move {
        panic!("simulated Wintun worker panic")
    });
    writer
        .submit_with_report(vec![1], move |error| {
            let _ = failed_tx.send(error.to_string());
        })
        .expect("packet accepted into the queue");
    let error = tokio::time::timeout(std::time::Duration::from_secs(1), failed_rx)
        .await
        .expect("deferred result delivered")
        .expect("error callback called");
    assert!(error.contains("TUN writer task stopped"), "unexpected error: {error}");
}

#[tokio::test]
async fn serial_packet_writer_reports_deferred_failure_after_submission() {
    let (failed_tx, failed_rx) = tokio::sync::oneshot::channel();
    let writer = SerialPacketWriter::spawn(4, |_packet: Vec<u8>| async move {
        Err(anyhow::anyhow!("ring permanently full"))
    });
    writer
        .submit_with_report(vec![1], move |error| {
            let _ = failed_tx.send(error.to_string());
        })
        .expect("packet accepted into the queue");
    let error = tokio::time::timeout(std::time::Duration::from_secs(1), failed_rx)
        .await
        .expect("deferred result delivered")
        .expect("error callback called");
    assert!(error.contains("ring permanently full"));
}
