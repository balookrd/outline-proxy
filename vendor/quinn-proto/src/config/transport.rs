use std::{fmt, sync::Arc};
#[cfg(feature = "qlog")]
use std::{io, sync::Mutex, time::Instant};

#[cfg(feature = "qlog")]
use qlog::streamer::QlogStreamer;

#[cfg(feature = "qlog")]
use crate::QlogStream;
use crate::{
    Duration, INITIAL_MTU, MAX_UDP_PAYLOAD, VarInt, VarIntBoundsExceeded,
    cid_queue::CidQueue,
    congestion,
    connection::qlog::QlogSink,
    transport_parameters::{ExtraTransportParameter, TransportParameterId},
};

/// Parameters governing the core QUIC state machine
///
/// Default values should be suitable for most internet applications. Applications protocols which
/// forbid remotely-initiated streams should set `max_concurrent_bidi_streams` and
/// `max_concurrent_uni_streams` to zero.
///
/// In some cases, performance or resource requirements can be improved by tuning these values to
/// suit a particular application and/or network connection. In particular, data window sizes can be
/// tuned for a particular expected round trip time, link capacity, and memory availability. Tuning
/// for higher bandwidths and latencies increases worst-case memory consumption, but does not impair
/// performance at lower bandwidths and latencies. The default configuration is tuned for a 100Mbps
/// link with a 100ms round trip time.
pub struct TransportConfig {
    pub(crate) max_concurrent_bidi_streams: VarInt,
    pub(crate) max_concurrent_uni_streams: VarInt,
    pub(crate) max_idle_timeout: Option<VarInt>,
    pub(crate) stream_receive_window: VarInt,
    pub(crate) initial_stream_receive_window: Option<VarInt>,
    pub(crate) initial_stream_receive_windows: Option<StreamReceiveWindows>,
    pub(crate) advertise_min_ack_delay: bool,
    pub(crate) send_grease_transport_parameter: bool,
    pub(crate) advertise_max_idle_timeout: bool,
    pub(crate) advertise_max_udp_payload_size: bool,
    pub(crate) advertised_max_datagram_frame_size: Option<VarInt>,
    pub(crate) version_information: Option<VersionInformation>,
    pub(crate) extra_transport_parameters: Vec<(VarInt, Vec<u8>)>,
    pub(crate) transport_parameter_order: TransportParameterOrder,
    pub(crate) initial_crypto_layout: InitialCryptoLayout,
    pub(crate) initial_datagram_size: u16,
    pub(crate) server_handshake_datagram_size: Option<u16>,
    pub(crate) advertised_active_connection_id_limit: Option<VarInt>,
    pub(crate) max_ack_delay: VarInt,
    pub(crate) receive_window: VarInt,
    pub(crate) send_window: u64,
    pub(crate) send_fairness: bool,

    pub(crate) packet_threshold: u32,
    pub(crate) time_threshold: f32,
    pub(crate) initial_rtt: Duration,
    pub(crate) initial_mtu: u16,
    pub(crate) min_mtu: u16,
    pub(crate) mtu_discovery_config: Option<MtuDiscoveryConfig>,
    pub(crate) pad_to_mtu: bool,
    pub(crate) ack_frequency_config: Option<AckFrequencyConfig>,

    pub(crate) persistent_congestion_threshold: u32,
    pub(crate) keep_alive_interval: Option<Duration>,
    pub(crate) crypto_buffer_size: usize,
    pub(crate) allow_spin: bool,
    pub(crate) fixed_spin_bit: Option<bool>,
    pub(crate) datagram_receive_buffer_size: Option<usize>,
    pub(crate) datagram_send_buffer_size: usize,
    #[cfg(test)]
    pub(crate) deterministic_packet_numbers: bool,

    pub(crate) congestion_controller_factory: Arc<dyn congestion::ControllerFactory + Send + Sync>,

    pub(crate) enable_segmentation_offload: bool,

    pub(crate) qlog_sink: QlogSink,
}

impl TransportConfig {
    /// Maximum number of incoming bidirectional streams that may be open concurrently
    ///
    /// Must be nonzero for the peer to open any bidirectional streams.
    ///
    /// Worst-case memory use is directly proportional to `max_concurrent_bidi_streams *
    /// stream_receive_window`, with an upper bound proportional to `receive_window`.
    pub fn max_concurrent_bidi_streams(&mut self, value: VarInt) -> &mut Self {
        self.max_concurrent_bidi_streams = value;
        self
    }

    /// Variant of `max_concurrent_bidi_streams` affecting unidirectional streams
    pub fn max_concurrent_uni_streams(&mut self, value: VarInt) -> &mut Self {
        self.max_concurrent_uni_streams = value;
        self
    }

    /// Maximum duration of inactivity to accept before timing out the connection.
    ///
    /// The true idle timeout is the minimum of this and the peer's own max idle timeout. `None`
    /// represents an infinite timeout. Defaults to 30 seconds.
    ///
    /// **WARNING**: If a peer or its network path malfunctions or acts maliciously, an infinite
    /// idle timeout can result in permanently hung futures!
    ///
    /// ```
    /// # use std::{convert::TryInto, time::Duration};
    /// # use quinn_proto::{TransportConfig, VarInt, VarIntBoundsExceeded};
    /// # fn main() -> Result<(), VarIntBoundsExceeded> {
    /// let mut config = TransportConfig::default();
    ///
    /// // Set the idle timeout as `VarInt`-encoded milliseconds
    /// config.max_idle_timeout(Some(VarInt::from_u32(10_000).into()));
    ///
    /// // Set the idle timeout as a `Duration`
    /// config.max_idle_timeout(Some(Duration::from_secs(10).try_into()?));
    /// # Ok(())
    /// # }
    /// ```
    pub fn max_idle_timeout(&mut self, value: Option<IdleTimeout>) -> &mut Self {
        self.max_idle_timeout = value.map(|t| t.0);
        self
    }

    /// Maximum number of bytes the peer may transmit without acknowledgement on any one stream
    /// before becoming blocked.
    ///
    /// This should be set to at least the expected connection latency multiplied by the maximum
    /// desired throughput. Setting this smaller than `receive_window` helps ensure that a single
    /// stream doesn't monopolize receive buffers, which may otherwise occur if the application
    /// chooses not to read from a large stream for a time while still requiring data on other
    /// streams.
    pub fn stream_receive_window(&mut self, value: VarInt) -> &mut Self {
        self.stream_receive_window = value;
        self
    }

    /// Per-stream receive window advertised in the transport parameters, when it should
    /// differ from the window granted once a stream is first polled (`stream_receive_window`).
    ///
    /// The peer starts with this much credit on every receive stream (including the receive half
    /// of locally opened bidirectional streams); the first time the application polls a stream
    /// for data, even before any bytes are read, the credit is extended to
    /// `stream_receive_window`. `None` (the default) advertises `stream_receive_window`.
    ///
    /// Applies unless `initial_stream_receive_windows` is set, which takes precedence.
    pub fn initial_stream_receive_window(&mut self, value: Option<VarInt>) -> &mut Self {
        self.initial_stream_receive_window = value;
        self
    }

    /// Per-direction stream receive windows advertised in the transport parameters; each new
    /// receive stream starts with the credit of its class until the application first polls
    /// it (then it is widened to `stream_receive_window`, as with
    /// `initial_stream_receive_window`). Takes precedence over
    /// `initial_stream_receive_window`. Defaults to `None`.
    pub fn initial_stream_receive_windows(
        &mut self,
        value: Option<StreamReceiveWindows>,
    ) -> &mut Self {
        self.initial_stream_receive_windows = value;
        self
    }

    /// Whether to advertise `min_ack_delay` (draft-ietf-quic-ack-frequency). Advertising
    /// it invites the peer to send ACK_FREQUENCY frames. Defaults to `true`.
    pub fn advertise_min_ack_delay(&mut self, value: bool) -> &mut Self {
        self.advertise_min_ack_delay = value;
        self
    }

    /// Whether to include a randomly generated reserved (GREASE) transport parameter.
    /// Defaults to `true`.
    pub fn send_grease_transport_parameter(&mut self, value: bool) -> &mut Self {
        self.send_grease_transport_parameter = value;
        self
    }

    /// Whether to advertise `max_idle_timeout`. When `false` the parameter is omitted (the
    /// peer sees no limit) while `max_idle_timeout` still bounds the connection locally.
    /// Defaults to `true`.
    pub fn advertise_max_idle_timeout(&mut self, value: bool) -> &mut Self {
        self.advertise_max_idle_timeout = value;
        self
    }

    /// Whether to advertise the endpoint's `max_udp_payload_size`. When `false` the
    /// parameter is omitted (protocol default 65527). Defaults to `true`.
    pub fn advertise_max_udp_payload_size(&mut self, value: bool) -> &mut Self {
        self.advertise_max_udp_payload_size = value;
        self
    }

    /// Exact `max_datagram_frame_size` to advertise. Takes effect only while datagrams are
    /// enabled (`datagram_receive_buffer_size` is `Some`); `None` (the default) advertises the
    /// receive buffer size capped at 65535, as upstream does.
    ///
    /// The value must not exceed `datagram_receive_buffer_size`: otherwise the peer may legally
    /// send a datagram that does not fit the buffer, which the connection rejects with a
    /// `PROTOCOL_VIOLATION`.
    pub fn advertised_max_datagram_frame_size(&mut self, value: Option<VarInt>) -> &mut Self {
        self.advertised_max_datagram_frame_size = value;
        self
    }

    /// `version_information` (RFC 9368) with QUIC v1 as the chosen version and
    /// `other_versions` shaped by `value`. Defaults to `None` (not sent).
    ///
    /// Client-only: the chosen version is always QUIC v1 (the only version the client uses).
    /// Enabling it on a server, or on a connection using another version, produces an invalid
    /// parameter.
    ///
    /// # Panics
    ///
    /// If `other_versions` is empty or has more than 3 entries.
    pub fn version_information(&mut self, value: Option<VersionInformation>) -> &mut Self {
        if let Some(vi) = &value {
            assert!(
                (1..=3).contains(&vi.other_versions.len()),
                "version_information takes 1 to 3 other versions"
            );
        }
        self.version_information = value;
        self
    }

    /// Order of the client's transport parameters. Defaults to
    /// [`TransportParameterOrder::Shuffled`].
    ///
    /// # Panics
    ///
    /// If a `Fixed`/`Rotated` list repeats an id.
    pub fn transport_parameter_order(&mut self, value: TransportParameterOrder) -> &mut Self {
        if let TransportParameterOrder::Fixed(ids) | TransportParameterOrder::Rotated(ids) = &value
        {
            for (i, id) in ids.iter().enumerate() {
                assert!(!ids[..i].contains(id), "transport parameter id {id} listed twice");
            }
        }
        self.transport_parameter_order = value;
        self
    }

    /// `active_connection_id_limit` to advertise, also sent with zero-length local CIDs.
    /// The remote CID queue holds at most 8 entries whatever is advertised, so a peer that
    /// issues more than 8 active CIDs gets `CONNECTION_ID_LIMIT_ERROR`. `None` (the default)
    /// advertises 5, or nothing with zero-length local CIDs, as upstream does.
    ///
    /// # Panics
    ///
    /// If the value is below 2 (RFC 9000 §18.2).
    pub fn advertised_active_connection_id_limit(&mut self, value: Option<VarInt>) -> &mut Self {
        if let Some(limit) = value {
            assert!(limit.into_inner() >= 2, "active_connection_id_limit must be at least 2");
        }
        self.advertised_active_connection_id_limit = value;
        self
    }

    /// `max_ack_delay` in milliseconds: advertised to the peer (when not 25, the protocol
    /// default) and used as the local delayed-ACK timer, so the peer's PTO matches how long
    /// we really hold ACKs. Defaults to 25.
    ///
    /// # Panics
    ///
    /// If the value is 2^14 or more (RFC 9000 §18.2).
    pub fn max_ack_delay_ms(&mut self, value: u32) -> &mut Self {
        assert!(value < 1 << 14, "max_ack_delay must be below 2^14 ms");
        self.max_ack_delay = VarInt::from_u32(value);
        self
    }

    /// How a client lays its ClientHello out in CRYPTO frames across its Initial packets.
    /// Defaults to [`InitialCryptoLayout::Contiguous`]; ignored by servers.
    pub fn initial_crypto_layout(&mut self, value: InitialCryptoLayout) -> &mut Self {
        self.initial_crypto_layout = value;
        self
    }

    /// Target UDP payload size in bytes for client Initial datagrams.
    /// Clamped to at least 1200 (RFC 9000 §14.1) and capped by the connection's
    /// current path MTU (`initial_mtu` at handshake start, falling back to `min_mtu`
    /// on black-hole detection). Defaults to 1200; ignored by servers.
    pub fn initial_datagram_size(&mut self, value: u16) -> &mut Self {
        self.initial_datagram_size = value.max(INITIAL_MTU);
        self
    }

    /// Cap UDP payload size while the server is handshaking. This leaves the
    /// path MTU and its discovery state untouched for established traffic.
    pub fn server_handshake_datagram_size(&mut self, value: u16) -> &mut Self {
        self.server_handshake_datagram_size = Some(value.max(INITIAL_MTU));
        self
    }

    pub(crate) fn remote_cid_queue_limit(&self) -> usize {
        self.advertised_active_connection_id_limit.map_or(CidQueue::LEN, |limit| {
            usize::try_from(limit.into_inner()).unwrap_or(usize::MAX).min(CidQueue::CAPACITY)
        })
    }

    /// Additional transport parameters written verbatim at random positions among the others.
    /// Defaults to none.
    ///
    /// # Panics
    ///
    /// If more than 2 parameters are given (one of the 3 slots is reserved for
    /// `version_information`), a value exceeds 16 bytes, or an id collides with a parameter
    /// quinn writes itself or with `version_information` (0x11).
    pub fn extra_transport_parameters(&mut self, value: Vec<(VarInt, Vec<u8>)>) -> &mut Self {
        assert!(
            value.len() < ExtraTransportParameter::MAX_COUNT,
            "at most {} extra transport parameters (one slot is reserved for version_information)",
            ExtraTransportParameter::MAX_COUNT - 1
        );
        assert!(
            value.iter().all(|(_, v)| v.len() <= ExtraTransportParameter::MAX_LEN),
            "extra transport parameter value longer than {} bytes",
            ExtraTransportParameter::MAX_LEN
        );
        for (id, _) in &value {
            let id = id.into_inner();
            assert!(
                !TransportParameterId::SUPPORTED.iter().any(|known| *known as u64 == id),
                "extra transport parameter id {id:#x} collides with a parameter quinn writes"
            );
            assert!(id != 0x11, "extra transport parameter id 0x11 is version_information");
        }
        self.extra_transport_parameters = value;
        self
    }

    pub(crate) fn advertised_stream_receive_window(&self) -> VarInt {
        self.initial_stream_receive_window.unwrap_or(self.stream_receive_window)
    }

    pub(crate) fn advertised_stream_receive_windows(&self) -> StreamReceiveWindows {
        self.initial_stream_receive_windows.unwrap_or_else(|| {
            let window = self.advertised_stream_receive_window();
            StreamReceiveWindows { bidi_local: window, bidi_remote: window, uni: window }
        })
    }

    /// Maximum number of bytes the peer may transmit across all streams of a connection before
    /// becoming blocked.
    ///
    /// This should be set to at least the expected connection latency multiplied by the maximum
    /// desired throughput. Larger values can be useful to allow maximum throughput within a
    /// stream while another is blocked.
    pub fn receive_window(&mut self, value: VarInt) -> &mut Self {
        self.receive_window = value;
        self
    }

    /// Maximum number of bytes retained from application writes across all streams of a connection
    ///
    /// Acknowledged data continues to count against this limit until its storage is released. This
    /// can keep writes blocked while earlier data is awaiting acknowledgment or only part of a buffer
    /// has been acknowledged.
    ///
    /// Limits memory use when communicating with peers that issue large amounts of flow control
    /// credit. Endpoints that wish to handle large numbers of connections robustly should take care
    /// to set this low enough to avoid memory exhaustion if every connection uses the entire window.
    ///
    /// The limit counts bytes accepted from application buffers. Slices of larger allocations can
    /// retain more memory than this limit accounts for.
    pub fn send_window(&mut self, value: u64) -> &mut Self {
        self.send_window = value;
        self
    }

    /// Whether to implement fair queuing for send streams having the same priority.
    ///
    /// When enabled, connections schedule data from outgoing streams having the same priority in a
    /// round-robin fashion. When disabled, streams are scheduled in the order they are written to.
    ///
    /// Note that this only affects streams with the same priority. Higher priority streams always
    /// take precedence over lower priority streams.
    ///
    /// Disabling fairness can reduce fragmentation and protocol overhead for workloads that use
    /// many small streams.
    pub fn send_fairness(&mut self, value: bool) -> &mut Self {
        self.send_fairness = value;
        self
    }

    /// Maximum reordering in packet number space before FACK style loss detection considers a
    /// packet lost. Should not be less than 3, per RFC5681.
    pub fn packet_threshold(&mut self, value: u32) -> &mut Self {
        self.packet_threshold = value;
        self
    }

    /// Maximum reordering in time space before time based loss detection considers a packet lost,
    /// as a factor of RTT
    pub fn time_threshold(&mut self, value: f32) -> &mut Self {
        self.time_threshold = value;
        self
    }

    /// The RTT used before an RTT sample is taken
    pub fn initial_rtt(&mut self, value: Duration) -> &mut Self {
        self.initial_rtt = value;
        self
    }

    /// The initial value to be used as the maximum UDP payload size before running MTU discovery
    /// (see [`TransportConfig::mtu_discovery_config`]).
    ///
    /// Must be at least 1200, which is the default, and known to be safe for typical internet
    /// applications. Larger values are more efficient, but increase the risk of packet loss due to
    /// exceeding the network path's IP MTU. If the provided value is higher than what the network
    /// path actually supports, packet loss will eventually trigger black hole detection and bring
    /// it down to [`TransportConfig::min_mtu`].
    pub fn initial_mtu(&mut self, value: u16) -> &mut Self {
        self.initial_mtu = value.max(INITIAL_MTU);
        self
    }

    pub(crate) fn get_initial_mtu(&self) -> u16 {
        self.initial_mtu.max(self.min_mtu)
    }

    /// The maximum UDP payload size guaranteed to be supported by the network.
    ///
    /// Must be at least 1200, which is the default, and lower than or equal to
    /// [`TransportConfig::initial_mtu`].
    ///
    /// Client Initial datagrams and ack-eliciting server Initial datagrams are padded to at least
    /// this size, subject to the peer's maximum UDP payload size.
    ///
    /// Real-world MTUs can vary according to ISP, VPN, and properties of intermediate network links
    /// outside of either endpoint's control. If this value exceeds what the network path supports,
    /// connections may fail to be established because Initial datagrams cannot be delivered. Prefer
    /// [`TransportConfig::initial_mtu`] together with
    /// [`TransportConfig::mtu_discovery_config`] to set a maximum UDP payload size that robustly
    /// adapts to the network.
    pub fn min_mtu(&mut self, value: u16) -> &mut Self {
        self.min_mtu = value.max(INITIAL_MTU);
        self
    }

    /// Specifies the MTU discovery config (see [`MtuDiscoveryConfig`] for details).
    ///
    /// Enabled by default.
    pub fn mtu_discovery_config(&mut self, value: Option<MtuDiscoveryConfig>) -> &mut Self {
        self.mtu_discovery_config = value;
        self
    }

    /// Pad UDP datagrams carrying application data to current maximum UDP payload size
    ///
    /// Disabled by default. UDP datagrams containing loss probes are exempt from padding.
    ///
    /// Enabling this helps mitigate traffic analysis by network observers, but it increases
    /// bandwidth usage. Without this mitigation precise plain text size of application datagrams as
    /// well as the total size of stream write bursts can be inferred by observers under certain
    /// conditions. This analysis requires either an uncongested connection or application datagrams
    /// too large to be coalesced.
    pub fn pad_to_mtu(&mut self, value: bool) -> &mut Self {
        self.pad_to_mtu = value;
        self
    }

    /// Specifies the ACK frequency config (see [`AckFrequencyConfig`] for details)
    ///
    /// The provided configuration will be ignored if the peer does not support the acknowledgement
    /// frequency QUIC extension.
    ///
    /// Defaults to `None`, which disables controlling the peer's acknowledgement frequency. Even
    /// if set to `None`, the local side still supports the acknowledgement frequency QUIC
    /// extension and may use it in other ways.
    pub fn ack_frequency_config(&mut self, value: Option<AckFrequencyConfig>) -> &mut Self {
        self.ack_frequency_config = value;
        self
    }

    /// Number of consecutive PTOs after which network is considered to be experiencing persistent congestion.
    pub fn persistent_congestion_threshold(&mut self, value: u32) -> &mut Self {
        self.persistent_congestion_threshold = value;
        self
    }

    /// Period of inactivity before sending a keep-alive packet
    ///
    /// Keep-alive packets prevent an inactive but otherwise healthy connection from timing out.
    ///
    /// `None` to disable, which is the default. Only one side of any given connection needs keep-alive
    /// enabled for the connection to be preserved. Must be set lower than the idle_timeout of both
    /// peers to be effective.
    pub fn keep_alive_interval(&mut self, value: Option<Duration>) -> &mut Self {
        self.keep_alive_interval = value;
        self
    }

    /// Maximum quantity of out-of-order crypto layer data to buffer
    pub fn crypto_buffer_size(&mut self, value: usize) -> &mut Self {
        self.crypto_buffer_size = value;
        self
    }

    /// Whether the implementation is permitted to set the spin bit on this connection
    ///
    /// This allows passive observers to easily judge the round trip time of a connection, which can
    /// be useful for network administration but sacrifices a small amount of privacy.
    pub fn allow_spin(&mut self, value: bool) -> &mut Self {
        self.allow_spin = value;
        self
    }

    /// Constant value for the spin bit of every short-header packet. `Some` overrides
    /// [`allow_spin`](Self::allow_spin): the bit neither spins nor is drawn at random.
    /// `None` (the default) keeps upstream behaviour.
    ///
    /// RFC 9000 section 17.4 asks an endpoint that does not spin to use a random value;
    /// implementations that never implemented the bit send a constant zero instead, and
    /// this makes the connection look like one of them.
    pub fn fixed_spin_bit(&mut self, value: Option<bool>) -> &mut Self {
        self.fixed_spin_bit = value;
        self
    }

    /// Maximum number of incoming application datagram bytes to buffer, or None to disable
    /// incoming datagrams
    ///
    /// The peer is forbidden to send single datagrams larger than this size. If the aggregate size
    /// of all datagrams that have been received from the peer but not consumed by the application
    /// exceeds this value, old datagrams are dropped until it is no longer exceeded.
    ///
    /// The amount of payload data buffered may be smaller than `value` due to overhead.
    pub fn datagram_receive_buffer_size(&mut self, value: Option<usize>) -> &mut Self {
        self.datagram_receive_buffer_size = value;
        self
    }

    /// Maximum number of outgoing application datagram bytes to buffer
    ///
    /// While datagrams are sent ASAP, it is possible for an application to generate data faster
    /// than the link, or even the underlying hardware, can transmit them. This limits the amount of
    /// memory that may be consumed in that case. When the send buffer is full and a new datagram is
    /// sent, older datagrams are dropped until sufficient space is available.
    ///
    /// The amount of payload data buffered may be smaller than `value` due to overhead.
    pub fn datagram_send_buffer_size(&mut self, value: usize) -> &mut Self {
        self.datagram_send_buffer_size = value;
        self
    }

    /// Whether to force every packet number to be used
    ///
    /// By default, packet numbers are occasionally skipped to ensure peers aren't ACKing packets
    /// before they see them.
    #[cfg(test)]
    pub(crate) fn deterministic_packet_numbers(&mut self, enabled: bool) -> &mut Self {
        self.deterministic_packet_numbers = enabled;
        self
    }

    /// How to construct new `congestion::Controller`s
    ///
    /// Typically the refcounted configuration of a `congestion::Controller`,
    /// e.g. a `congestion::NewRenoConfig`.
    ///
    /// # Example
    /// ```
    /// # use quinn_proto::*; use std::sync::Arc;
    /// let mut config = TransportConfig::default();
    /// config.congestion_controller_factory(Arc::new(congestion::NewRenoConfig::default()));
    /// ```
    pub fn congestion_controller_factory(
        &mut self,
        factory: Arc<dyn congestion::ControllerFactory + Send + Sync + 'static>,
    ) -> &mut Self {
        self.congestion_controller_factory = factory;
        self
    }

    /// Whether to use "Generic Segmentation Offload" to accelerate transmits, when supported by the
    /// environment
    ///
    /// Defaults to `true`.
    ///
    /// GSO dramatically reduces CPU consumption when sending large numbers of packets with the same
    /// headers, such as when transmitting bulk data on a connection. However, it is not supported
    /// by all network interface drivers or packet inspection tools. `quinn-udp` will attempt to
    /// disable GSO automatically when unavailable, but this can lead to spurious packet loss at
    /// startup, temporarily degrading performance.
    pub fn enable_segmentation_offload(&mut self, enabled: bool) -> &mut Self {
        self.enable_segmentation_offload = enabled;
        self
    }

    /// qlog capture configuration to use for a particular connection
    #[cfg(feature = "qlog")]
    pub fn qlog_stream(&mut self, stream: Option<QlogStream>) -> &mut Self {
        self.qlog_sink = stream.into();
        self
    }
}

/// Order in which the client writes its transport parameters.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum TransportParameterOrder {
    /// A random permutation per connection (upstream behaviour).
    #[default]
    Shuffled,
    /// Listed ids in this order; parameters quinn writes that are not listed follow in
    /// upstream order, unlisted extra parameters come last.
    Fixed(Vec<VarInt>),
    /// As `Fixed`, but the listed ids quinn writes itself are rotated to a random start
    /// per connection; listed extra parameters follow them in list order.
    ///
    /// The rotation is drawn over the listed ids quinn knows, including ones that end up
    /// not written (e.g. `max_ack_delay` at its default, `active_connection_id_limit` when
    /// unsent), so list only parameters that are actually sent to keep the start uniform.
    Rotated(Vec<VarInt>),
}

/// How a client lays its ClientHello out in CRYPTO frames across its Initial packets.
///
/// Every layout other than `Contiguous` splits the hello evenly over the Initials it
/// needs, with the first one carrying the hello's head and tail and the rest its middle,
/// as both Chrome and Firefox do. A layout applies only to a complete hello sent from
/// offset 0 that fits the planned packets; anything else (a lost frame resent alone, a
/// packet with less room than planned) falls back to `Contiguous`. Initials keep their
/// 1200-byte size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InitialCryptoLayout {
    /// Upstream: one CRYPTO frame per packet, each packet filled before the next.
    #[default]
    Contiguous,
    /// Chrome's "chaos protection" (QUICHE): the head cut is random, and inside each
    /// packet the frames are split further, PINGs are added, PADDING is spread between
    /// them and their order is shuffled.
    Chaos,
    /// Firefox's SNI slicing (neqo): the head ends in the middle of the SNI host name and
    /// the first packet carries the tail frame before the head frame. Without an SNI
    /// the hello is sent `Contiguous`.
    SniSlice,
}

/// One entry of `version_information`'s `other_versions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionSlot {
    /// A fixed version.
    Version(u32),
    /// A reserved version (RFC 9368 §7: `0x?a?a?a?a`), drawn per connection.
    Grease,
}

/// Shape of the `version_information` transport parameter (RFC 9368).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionInformation {
    /// `other_versions`, 1 to 3 entries.
    pub other_versions: Vec<VersionSlot>,
    /// Permute `other_versions` per connection.
    pub shuffle: bool,
}

/// Per-direction `initial_max_stream_data_*` (RFC 9000 §18.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamReceiveWindows {
    /// Receive credit on bidirectional streams we open (0x05).
    pub bidi_local: VarInt,
    /// Receive credit on bidirectional streams the peer opens (0x06).
    pub bidi_remote: VarInt,
    /// Receive credit on unidirectional streams the peer opens (0x07).
    pub uni: VarInt,
}

impl Default for TransportConfig {
    fn default() -> Self {
        const EXPECTED_RTT: u32 = 100; // ms
        const MAX_STREAM_BANDWIDTH: u32 = 12500 * 1000; // bytes/s
        // Window size needed to avoid pipeline
        // stalls
        const STREAM_RWND: u32 = MAX_STREAM_BANDWIDTH / 1000 * EXPECTED_RTT;

        Self {
            max_concurrent_bidi_streams: 100u32.into(),
            max_concurrent_uni_streams: 100u32.into(),
            // 30 second default recommended by RFC 9308 § 3.2
            max_idle_timeout: Some(VarInt(30_000)),
            stream_receive_window: STREAM_RWND.into(),
            initial_stream_receive_window: None,
            initial_stream_receive_windows: None,
            advertise_min_ack_delay: true,
            send_grease_transport_parameter: true,
            advertise_max_idle_timeout: true,
            advertise_max_udp_payload_size: true,
            advertised_max_datagram_frame_size: None,
            version_information: None,
            extra_transport_parameters: Vec::new(),
            transport_parameter_order: TransportParameterOrder::Shuffled,
            initial_crypto_layout: InitialCryptoLayout::Contiguous,
            initial_datagram_size: INITIAL_MTU,
            server_handshake_datagram_size: None,
            advertised_active_connection_id_limit: None,
            max_ack_delay: VarInt(25),
            receive_window: VarInt::MAX,
            send_window: (8 * STREAM_RWND).into(),
            send_fairness: true,

            packet_threshold: 3,
            time_threshold: 9.0 / 8.0,
            initial_rtt: Duration::from_millis(333), // per spec, intentionally distinct from EXPECTED_RTT
            initial_mtu: INITIAL_MTU,
            min_mtu: INITIAL_MTU,
            mtu_discovery_config: Some(MtuDiscoveryConfig::default()),
            pad_to_mtu: false,
            ack_frequency_config: None,

            persistent_congestion_threshold: 3,
            keep_alive_interval: None,
            crypto_buffer_size: 16 * 1024,
            allow_spin: true,
            fixed_spin_bit: None,
            datagram_receive_buffer_size: Some(STREAM_RWND as usize),
            datagram_send_buffer_size: 1024 * 1024,
            #[cfg(test)]
            deterministic_packet_numbers: false,

            congestion_controller_factory: Arc::new(congestion::CubicConfig::default()),

            enable_segmentation_offload: true,

            qlog_sink: QlogSink::default(),
        }
    }
}

impl fmt::Debug for TransportConfig {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            max_concurrent_bidi_streams,
            max_concurrent_uni_streams,
            max_idle_timeout,
            stream_receive_window,
            initial_stream_receive_window,
            initial_stream_receive_windows,
            advertise_min_ack_delay,
            send_grease_transport_parameter,
            advertise_max_idle_timeout,
            advertise_max_udp_payload_size,
            advertised_max_datagram_frame_size,
            version_information,
            extra_transport_parameters,
            transport_parameter_order,
            initial_crypto_layout,
            initial_datagram_size,
            server_handshake_datagram_size,
            advertised_active_connection_id_limit,
            max_ack_delay,
            receive_window,
            send_window,
            send_fairness,
            packet_threshold,
            time_threshold,
            initial_rtt,
            initial_mtu,
            min_mtu,
            mtu_discovery_config,
            pad_to_mtu,
            ack_frequency_config,
            persistent_congestion_threshold,
            keep_alive_interval,
            crypto_buffer_size,
            allow_spin,
            fixed_spin_bit,
            datagram_receive_buffer_size,
            datagram_send_buffer_size,
            #[cfg(test)]
                deterministic_packet_numbers: _,
            congestion_controller_factory: _,
            enable_segmentation_offload,
            qlog_sink,
        } = self;
        let mut s = fmt.debug_struct("TransportConfig");

        s.field("max_concurrent_bidi_streams", max_concurrent_bidi_streams)
            .field("max_concurrent_uni_streams", max_concurrent_uni_streams)
            .field("max_idle_timeout", max_idle_timeout)
            .field("stream_receive_window", stream_receive_window)
            .field("initial_stream_receive_window", initial_stream_receive_window)
            .field("initial_stream_receive_windows", initial_stream_receive_windows)
            .field("advertise_min_ack_delay", advertise_min_ack_delay)
            .field("send_grease_transport_parameter", send_grease_transport_parameter)
            .field("advertise_max_idle_timeout", advertise_max_idle_timeout)
            .field("advertise_max_udp_payload_size", advertise_max_udp_payload_size)
            .field("advertised_max_datagram_frame_size", advertised_max_datagram_frame_size)
            .field("version_information", version_information)
            .field("extra_transport_parameters", extra_transport_parameters)
            .field("transport_parameter_order", transport_parameter_order)
            .field("initial_crypto_layout", initial_crypto_layout)
            .field("initial_datagram_size", initial_datagram_size)
            .field("server_handshake_datagram_size", server_handshake_datagram_size)
            .field(
                "advertised_active_connection_id_limit",
                advertised_active_connection_id_limit,
            )
            .field("max_ack_delay", max_ack_delay)
            .field("receive_window", receive_window)
            .field("send_window", send_window)
            .field("send_fairness", send_fairness)
            .field("packet_threshold", packet_threshold)
            .field("time_threshold", time_threshold)
            .field("initial_rtt", initial_rtt)
            .field("initial_mtu", initial_mtu)
            .field("min_mtu", min_mtu)
            .field("mtu_discovery_config", mtu_discovery_config)
            .field("pad_to_mtu", pad_to_mtu)
            .field("ack_frequency_config", ack_frequency_config)
            .field(
                "persistent_congestion_threshold",
                persistent_congestion_threshold,
            )
            .field("keep_alive_interval", keep_alive_interval)
            .field("crypto_buffer_size", crypto_buffer_size)
            .field("allow_spin", allow_spin)
            .field("fixed_spin_bit", fixed_spin_bit)
            .field("datagram_receive_buffer_size", datagram_receive_buffer_size)
            .field("datagram_send_buffer_size", datagram_send_buffer_size)
            // congestion_controller_factory not debug
            .field("enable_segmentation_offload", enable_segmentation_offload);
        if cfg!(feature = "qlog") {
            s.field("qlog_stream", &qlog_sink.is_enabled());
        }

        s.finish_non_exhaustive()
    }
}

/// Parameters for controlling the peer's acknowledgement frequency
///
/// The parameters provided in this config will be sent to the peer at the beginning of the
/// connection, so it can take them into account when sending acknowledgements (see each parameter's
/// description for details on how it influences acknowledgement frequency).
///
/// Quinn's implementation follows the fourth draft of the
/// [QUIC Acknowledgement Frequency extension](https://datatracker.ietf.org/doc/html/draft-ietf-quic-ack-frequency-04).
/// The defaults produce behavior slightly different than the behavior without this extension,
/// because they change the way reordered packets are handled (see
/// [`AckFrequencyConfig::reordering_threshold`] for details).
#[derive(Clone, Debug)]
pub struct AckFrequencyConfig {
    pub(crate) ack_eliciting_threshold: VarInt,
    pub(crate) max_ack_delay: Option<Duration>,
    pub(crate) reordering_threshold: VarInt,
}

impl AckFrequencyConfig {
    /// The ack-eliciting threshold we will request the peer to use
    ///
    /// This threshold represents the number of ack-eliciting packets an endpoint may receive
    /// without immediately sending an ACK.
    ///
    /// The remote peer should send at least one ACK frame when more than this number of
    /// ack-eliciting packets have been received. A value of 0 results in a receiver immediately
    /// acknowledging every ack-eliciting packet.
    ///
    /// Defaults to 1, which sends ACK frames for every other ack-eliciting packet.
    pub fn ack_eliciting_threshold(&mut self, value: VarInt) -> &mut Self {
        self.ack_eliciting_threshold = value;
        self
    }

    /// The `max_ack_delay` we will request the peer to use
    ///
    /// This parameter represents the maximum amount of time that an endpoint waits before sending
    /// an ACK when the ack-eliciting threshold hasn't been reached.
    ///
    /// The effective `max_ack_delay` will be clamped to be at least the peer's `min_ack_delay`
    /// transport parameter, and at most the greater of the current path RTT or 25ms.
    ///
    /// Defaults to `None`, in which case the peer's original `max_ack_delay` will be used, as
    /// obtained from its transport parameters.
    pub fn max_ack_delay(&mut self, value: Option<Duration>) -> &mut Self {
        self.max_ack_delay = value;
        self
    }

    /// The reordering threshold we will request the peer to use
    ///
    /// This threshold represents the amount of out-of-order packets that will trigger an endpoint
    /// to send an ACK, without waiting for `ack_eliciting_threshold` to be exceeded or for
    /// `max_ack_delay` to be elapsed.
    ///
    /// A value of 0 indicates out-of-order packets do not elicit an immediate ACK. A value of 1
    /// immediately acknowledges any packets that are received out of order (this is also the
    /// behavior when the extension is disabled).
    ///
    /// It is recommended to set this value to [`TransportConfig::packet_threshold`] minus one.
    /// Since the default value for [`TransportConfig::packet_threshold`] is 3, this value defaults
    /// to 2.
    pub fn reordering_threshold(&mut self, value: VarInt) -> &mut Self {
        self.reordering_threshold = value;
        self
    }
}

impl Default for AckFrequencyConfig {
    fn default() -> Self {
        Self {
            ack_eliciting_threshold: VarInt(1),
            max_ack_delay: None,
            reordering_threshold: VarInt(2),
        }
    }
}

/// Configuration for qlog trace logging
#[cfg(feature = "qlog")]
pub struct QlogConfig {
    writer: Option<Box<dyn io::Write + Send + Sync>>,
    title: Option<String>,
    description: Option<String>,
    start_time: Instant,
}

#[cfg(feature = "qlog")]
impl QlogConfig {
    /// Where to write a qlog `TraceSeq`
    pub fn writer(&mut self, writer: Box<dyn io::Write + Send + Sync>) -> &mut Self {
        self.writer = Some(writer);
        self
    }

    /// Title to record in the qlog capture
    pub fn title(&mut self, title: Option<String>) -> &mut Self {
        self.title = title;
        self
    }

    /// Description to record in the qlog capture
    pub fn description(&mut self, description: Option<String>) -> &mut Self {
        self.description = description;
        self
    }

    /// Epoch qlog event times are recorded relative to
    pub fn start_time(&mut self, start_time: Instant) -> &mut Self {
        self.start_time = start_time;
        self
    }

    /// Construct the [`QlogStream`] described by this configuration
    pub fn into_stream(self) -> Option<QlogStream> {
        use tracing::warn;

        let writer = self.writer?;
        let trace = qlog::TraceSeq::new(
            qlog::VantagePoint {
                name: None,
                ty: qlog::VantagePointType::Unknown,
                flow: None,
            },
            self.title.clone(),
            self.description.clone(),
            Some(qlog::Configuration {
                time_offset: Some(0.0),
                original_uris: None,
            }),
            None,
        );

        let mut streamer = QlogStreamer::new(
            qlog::QLOG_VERSION.into(),
            self.title,
            self.description,
            None,
            self.start_time,
            trace,
            qlog::events::EventImportance::Core,
            writer,
        );

        match streamer.start_log() {
            Ok(()) => Some(QlogStream(Arc::new(Mutex::new(streamer)))),
            Err(e) => {
                warn!("could not initialize endpoint qlog streamer: {e}");
                None
            }
        }
    }
}

#[cfg(feature = "qlog")]
impl Default for QlogConfig {
    fn default() -> Self {
        Self {
            writer: None,
            title: None,
            description: None,
            start_time: Instant::now(),
        }
    }
}

/// Parameters governing MTU discovery.
///
/// # The why of MTU discovery
///
/// By design, QUIC ensures during the handshake that the network path between the client and the
/// server is able to transmit unfragmented UDP packets with a body of 1200 bytes. In other words,
/// once the connection is established, we know that the network path's maximum transmission unit
/// (MTU) is of at least 1200 bytes (plus IP and UDP headers). Because of this, a QUIC endpoint can
/// split outgoing data in packets of 1200 bytes, with confidence that the network will be able to
/// deliver them (if the endpoint were to send bigger packets, they could prove too big and end up
/// being dropped).
///
/// There is, however, a significant overhead associated to sending a packet. If the same
/// information can be sent in fewer packets, that results in higher throughput. The amount of
/// packets that need to be sent is inversely proportional to the MTU: the higher the MTU, the
/// bigger the packets that can be sent, and the fewer packets that are needed to transmit a given
/// amount of bytes.
///
/// Most networks have an MTU higher than 1200. Through MTU discovery, endpoints can detect the
/// path's MTU and, if it turns out to be higher, start sending bigger packets.
///
/// # MTU discovery internals
///
/// Quinn implements MTU discovery through DPLPMTUD (Datagram Packetization Layer Path MTU
/// Discovery), described in [section 14.3 of RFC
/// 9000](https://www.rfc-editor.org/rfc/rfc9000.html#section-14.3). This method consists of sending
/// QUIC packets padded to a particular size (called PMTU probes), and waiting to see if the remote
/// peer responds with an ACK. If an ACK is received, that means the probe arrived at the remote
/// peer, which in turn means that the network path's MTU is of at least the packet's size. If the
/// probe is lost, it is sent another 2 times before concluding that the MTU is lower than the
/// packet's size.
///
/// MTU discovery runs on a schedule (e.g. every 600 seconds) specified through
/// [`MtuDiscoveryConfig::interval`]. The first run happens right after the handshake, and
/// subsequent discoveries are scheduled to run when the interval has elapsed, starting from the
/// last time when MTU discovery completed.
///
/// Since the search space for MTUs is quite big (the smallest possible MTU is 1200, and the highest
/// is 65527), Quinn performs a binary search to keep the number of probes as low as possible. The
/// lower bound of the search is equal to [`TransportConfig::initial_mtu`] in the
/// initial MTU discovery run, and is equal to the currently discovered MTU in subsequent runs. The
/// upper bound is determined by the minimum of [`MtuDiscoveryConfig::upper_bound`] and the
/// `max_udp_payload_size` transport parameter received from the peer during the handshake.
///
/// # Black hole detection
///
/// If, at some point, the network path no longer accepts packets of the detected size, packet loss
/// will eventually trigger black hole detection and reset the detected MTU to 1200. In that case,
/// MTU discovery will be triggered after [`MtuDiscoveryConfig::black_hole_cooldown`] (ignoring the
/// timer that was set based on [`MtuDiscoveryConfig::interval`]).
///
/// # Interaction between peers
///
/// There is no guarantee that the MTU on the path between A and B is the same as the MTU of the
/// path between B and A. Therefore, each peer in the connection needs to run MTU discovery
/// independently in order to discover the path's MTU.
#[derive(Clone, Debug)]
pub struct MtuDiscoveryConfig {
    pub(crate) interval: Duration,
    pub(crate) upper_bound: u16,
    pub(crate) minimum_change: u16,
    pub(crate) first_probe: Option<u16>,
    pub(crate) first_probe_caps: bool,
    pub(crate) black_hole_cooldown: Duration,
}

impl MtuDiscoveryConfig {
    /// Specifies the time to wait after completing MTU discovery before starting a new MTU
    /// discovery run.
    ///
    /// Defaults to 600 seconds, as recommended by [RFC
    /// 8899](https://www.rfc-editor.org/rfc/rfc8899).
    pub fn interval(&mut self, value: Duration) -> &mut Self {
        self.interval = value;
        self
    }

    /// Specifies the upper bound to the max UDP payload size that MTU discovery will search for.
    ///
    /// Defaults to 1452, to stay within Ethernet's MTU when using IPv4 and IPv6. The highest
    /// allowed value is 65527, which corresponds to the maximum permitted UDP payload on IPv6.
    ///
    /// It is safe to use an arbitrarily high upper bound, regardless of the network path's MTU. The
    /// only drawback is that MTU discovery might take more time to finish.
    pub fn upper_bound(&mut self, value: u16) -> &mut Self {
        self.upper_bound = value.min(MAX_UDP_PAYLOAD);
        self
    }

    /// Specifies the amount of time that MTU discovery should wait after a black hole was detected
    /// before running again. Defaults to one minute.
    ///
    /// Black hole detection can be spuriously triggered in case of congestion, so it makes sense to
    /// try MTU discovery again after a short period of time.
    pub fn black_hole_cooldown(&mut self, value: Duration) -> &mut Self {
        self.black_hole_cooldown = value;
        self
    }

    /// Specifies the minimum MTU change to stop the MTU discovery phase.
    /// Defaults to 20.
    pub fn minimum_change(&mut self, value: u16) -> &mut Self {
        self.minimum_change = value;
        self
    }

    /// Size of the first probe of the first search (outline-proxy patch).
    ///
    /// When set, the first search probes this size before anything else. Unless
    /// [`first_probe_caps(false)`](Self::first_probe_caps), the outcome of that probe alone sets
    /// a ceiling for the connection: if it is acknowledged the search ends
    /// there and the ceiling is that size; if it is lost (all retransmits) the regular binary
    /// search runs below it and the ceiling is one less than it. Losses of any other probe never
    /// change the ceiling. Later searches (interval re-search, after a black hole) run as in
    /// upstream, with the upper bound limited to the ceiling. A black hole before the first probe
    /// resolves leaves no ceiling. On a path reset or migration the first probe is re-armed and
    /// the ceiling is cleared, as the ceiling is per path. Values at or below the current MTU
    /// are ignored. This setter only caps the value at 65527 (the largest UDP payload); a value
    /// above the search's upper bound ([`upper_bound`](Self::upper_bound), also limited by the
    /// peer's `max_udp_payload_size`) is lowered to that bound when the search starts.
    /// `None` (the default) keeps upstream behaviour.
    pub fn first_probe(&mut self, value: Option<u16>) -> &mut Self {
        self.first_probe = value.map(|v| v.min(MAX_UDP_PAYLOAD));
        self
    }

    /// Whether the outcome of [`first_probe`](Self::first_probe) caps the connection
    /// (outline-proxy patch). Defaults to `true`.
    ///
    /// With `false` the first probe is only a seed: if it is acknowledged the search keeps
    /// going upward from it instead of ending there, and if it is lost (all retransmits) the
    /// search runs below it as usual. An acknowledged seed always tries the upper bound if it is
    /// above it, even when it is closer than [`minimum_change`](Self::minimum_change). When that
    /// first search ends having rejected any probe (the seed included), its final upper bound,
    /// one below the smallest rejected size, caps later searches; a search that rejected nothing
    /// sets no ceiling. So a seed confirmed on an unchanged path costs one rejected size once
    /// per connection instead of on every interval re-search. Meant for a cached size that is
    /// old enough to be re-checked: on an unchanged or grown path it replaces the ladder of
    /// probes, and a path that grew is still found.
    pub fn first_probe_caps(&mut self, value: bool) -> &mut Self {
        self.first_probe_caps = value;
        self
    }
}

impl Default for MtuDiscoveryConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(600),
            upper_bound: 1452,
            black_hole_cooldown: Duration::from_secs(60),
            minimum_change: 20,
            first_probe: None,
            first_probe_caps: true,
        }
    }
}

/// Maximum duration of inactivity to accept before timing out the connection
///
/// This wraps an underlying [`VarInt`], representing the duration in milliseconds. Values can be
/// constructed by converting directly from `VarInt`, or using `TryFrom<Duration>`.
///
/// ```
/// # use std::{convert::TryFrom, time::Duration};
/// # use quinn_proto::{IdleTimeout, VarIntBoundsExceeded, VarInt};
/// # fn main() -> Result<(), VarIntBoundsExceeded> {
/// // A `VarInt`-encoded value in milliseconds
/// let timeout = IdleTimeout::from(VarInt::from_u32(10_000));
///
/// // Try to convert a `Duration` into a `VarInt`-encoded timeout
/// let timeout = IdleTimeout::try_from(Duration::from_secs(10))?;
/// # Ok(())
/// # }
/// ```
#[derive(Default, Copy, Clone, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct IdleTimeout(VarInt);

impl From<VarInt> for IdleTimeout {
    fn from(inner: VarInt) -> Self {
        Self(inner)
    }
}

impl std::convert::TryFrom<Duration> for IdleTimeout {
    type Error = VarIntBoundsExceeded;

    fn try_from(timeout: Duration) -> Result<Self, Self::Error> {
        let inner = VarInt::try_from(timeout.as_millis())?;
        Ok(Self(inner))
    }
}

impl fmt::Debug for IdleTimeout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
