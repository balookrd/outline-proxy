//! Client-side OWF (`Outline Wire Format`) transport over HTTP/3, HTTP/2, and HTTP/1.1.

pub(crate) mod accept_tag;
pub(crate) mod codec_io;
pub mod cookie_cache;
pub(crate) mod error;
pub(crate) mod h1;
pub(crate) mod h2_dialer;
pub(crate) mod h2_pool;
pub(crate) mod h3_dialer;
#[cfg(feature = "h3")]
pub(crate) mod h3_pool;
pub(crate) mod http_date;
pub mod tcp;
pub mod udp;

pub use cookie_cache::{OwfCookieCache, global_cookie_cache};
pub use h1::{OWF_H1_FLOW_ACQUIRE_TIMEOUT, OWF_H1_MAX_CONCURRENT_FLOWS};
pub use outline_wire::owf::{OwfDeviceId, OwfDeviceIdParseError};
pub use tcp::{
    ConnectedOwfTcp, DialSource, OPEN_OK_TIMEOUT, OwfDialOptions, OwfTcpReader, OwfTcpWriter,
    connect_owf_tcp,
};
pub use udp::{ConnectedOwfUdp, OwfUdpDialOptions, OwfUdpTransport, connect_owf_udp};

#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;
