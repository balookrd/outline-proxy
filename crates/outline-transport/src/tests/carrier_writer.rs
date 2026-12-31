use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use crate::carrier_frame::{CarrierError as WsError, CarrierFrame as Message};
use futures_util::Sink;
use tokio::time::Duration;

use super::{CarrierWriterOptions, spawn_carrier_writer};
use crate::carrier_writer_diag::WRITER_SS;

#[derive(Clone, Default)]
struct MockSink {
    sent: Arc<Mutex<VecDeque<Message>>>,
    closed: Arc<Mutex<bool>>,
}

impl Sink<Message> for MockSink {
    type Error = WsError;

    fn poll_ready(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn start_send(self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        self.sent.lock().unwrap().push_back(item);
        Ok(())
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        *self.closed.lock().unwrap() = true;
        Poll::Ready(Ok(()))
    }
}

#[tokio::test(start_paused = true)]
async fn held_header_coalesces_with_first_binary_message() {
    let sink = MockSink::default();
    let sent = sink.sent.clone();
    let mut handles = spawn_carrier_writer(
        sink,
        CarrierWriterOptions {
            cover: None,
            hold_header: Some(Duration::from_millis(50)),
            diag_writer: WRITER_SS,
            stop_on_data_close_frame: false,
        },
    );

    let held_tx = handles.held_tx.take().expect("held_tx must be Some");
    held_tx.send(b"HDR".to_vec()).await.unwrap();
    handles
        .data_tx
        .send(Message::Binary(b"BODY".to_vec().into()), 4)
        .await
        .unwrap();

    drop(held_tx);
    drop(handles.data_tx);
    let _ = handles.exit_rx.wait_for(|&exited| exited).await;

    let items = sent.lock().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0], Message::Binary(b"HDRBODY".to_vec().into()));
}

#[tokio::test(start_paused = true)]
async fn held_header_flushes_after_hold_timeout() {
    let sink = MockSink::default();
    let sent = sink.sent.clone();
    let mut handles = spawn_carrier_writer(
        sink,
        CarrierWriterOptions {
            cover: None,
            hold_header: Some(Duration::from_millis(50)),
            diag_writer: WRITER_SS,
            stop_on_data_close_frame: false,
        },
    );

    let held_tx = handles.held_tx.take().expect("held_tx must be Some");
    held_tx.send(b"HDR".to_vec()).await.unwrap();

    tokio::task::yield_now().await;
    assert!(sent.lock().unwrap().is_empty());

    tokio::time::advance(Duration::from_millis(50)).await;
    tokio::task::yield_now().await;

    {
        let items = sent.lock().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0], Message::Binary(b"HDR".to_vec().into()));
    }

    drop(held_tx);
    drop(handles.data_tx);
    let _ = handles.exit_rx.wait_for(|&exited| exited).await;
}

#[tokio::test]
async fn exit_rx_notifies_and_sink_closes_on_data_close_or_drop() {
    let sink = MockSink::default();
    let closed = sink.closed.clone();
    let mut handles = spawn_carrier_writer(
        sink,
        CarrierWriterOptions {
            cover: None,
            hold_header: None,
            diag_writer: WRITER_SS,
            stop_on_data_close_frame: true,
        },
    );
    assert!(handles.held_tx.is_none());

    handles.data_tx.send_control(Message::Close(None)).await.unwrap();
    let _ = handles.exit_rx.wait_for(|&exited| exited).await;
    assert!(*closed.lock().unwrap());
}
