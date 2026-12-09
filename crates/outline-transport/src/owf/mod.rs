//! Client-side OWF (`Outline Wire Format`) transport over HTTP/3 and HTTP/2.

pub mod cookie_cache;
pub(crate) mod h2_pool;
pub mod tcp;

pub use cookie_cache::{OwfCookieCache, global_cookie_cache};
pub use tcp::{
    ConnectedOwfTcp, DialSource, OPEN_OK_TIMEOUT, OwfDialOptions, OwfTcpReader, OwfTcpWriter,
    connect_owf_tcp,
};

#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;
