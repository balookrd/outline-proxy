use axum::Router;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use super::{Anchor, QualityKind, Source, observe, parse_tcp_info, tcp_layer};

#[test]
fn tcp_info_keeps_rtt_when_segments_out_is_missing() {
    let mut bytes = [0u8; 104];
    bytes[68..72].copy_from_slice(&25_000u32.to_ne_bytes());
    bytes[100..104].copy_from_slice(&3u32.to_ne_bytes());

    let reading = parse_tcp_info(&bytes).unwrap();

    assert_eq!(reading.rtt_ms, Some(25.0));
    assert_eq!(reading.sent, 0);
    assert_eq!(reading.lost, 3);
}

#[tokio::test]
async fn topology_switches_to_the_current_xhttp_downlink() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, accepted) =
        tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
    let (_client, (post, _)) = (client.unwrap(), accepted.unwrap());
    let (_, post) = tcp_layer(Router::new(), post, true, |stream| stream);
    let post_carrier = std::sync::Arc::downgrade(post.carrier.as_ref().unwrap());
    let anchor = observe(Some(post_carrier.clone()), async { Anchor::capture().unwrap() }).await;
    let source = Source::Anchor(std::sync::Arc::downgrade(&anchor));
    assert!(source.clone().connection().unwrap().ptr_eq(&post_carrier));

    let (client, accepted) =
        tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
    let (_client, (get, _)) = (client.unwrap(), accepted.unwrap());
    let (_, get) = tcp_layer(Router::new(), get, true, |stream| stream);
    let get_carrier = std::sync::Arc::downgrade(get.carrier.as_ref().unwrap());
    observe(Some(get_carrier.clone()), async { anchor.attach_current() }).await;
    assert!(source.clone().connection().unwrap().ptr_eq(&get_carrier));

    anchor.detach();
    assert!(source.connection().is_none());
}

#[tokio::test]
async fn topology_samples_linux_tcp_and_invalidates_the_socket_on_drop() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, accepted) =
        tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
    let mut client = client.unwrap();
    let (stream, _) = accepted.unwrap();
    let (_, mut io) = tcp_layer(Router::new(), stream, true, |stream| stream);
    let carrier = io.carrier.as_ref().unwrap().clone();

    io.write_all(b"ping").await.unwrap();
    assert_eq!(client.read_u32().await.unwrap(), u32::from_be_bytes(*b"ping"));
    let sample = carrier.sample().unwrap();
    assert!(matches!(sample.kind, QualityKind::TcpRetransmits));
    assert!(sample.rtt_ms.is_some_and(|rtt| rtt > 0.0));
    assert!(sample.sent > 0);

    drop(io);
    assert!(carrier.sample().is_none());
    assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
}
