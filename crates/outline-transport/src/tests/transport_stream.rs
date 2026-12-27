use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};

use crate::{CarrierFrame, TransportStream};

#[tokio::test]
async fn test_pair_forwards_frames_in_both_directions() {
    let (mut left, mut right) = TransportStream::test_pair();
    let left_frame = CarrierFrame::Binary(Bytes::from_static(b"left-to-right"));
    let right_frame = CarrierFrame::Binary(Bytes::from_static(b"right-to-left"));

    left.send(left_frame.clone()).await.unwrap();
    right.send(right_frame.clone()).await.unwrap();

    assert_eq!(right.next().await.unwrap().unwrap(), left_frame);
    assert_eq!(left.next().await.unwrap().unwrap(), right_frame);
}
