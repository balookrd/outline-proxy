//! Client-side OWF (`Outline Wire Format`) transport over HTTP/3 and HTTP/2.

pub mod cookie_cache;
pub mod tcp;

pub use cookie_cache::{OwfCookieCache, global_cookie_cache};
pub use tcp::{OPEN_OK_TIMEOUT, OwfDialOptions, OwfTcpReader, OwfTcpWriter, connect_owf_tcp};

#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;
