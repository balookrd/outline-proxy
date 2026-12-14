mod cli;
mod control;
mod endpoint;
mod fallback;
mod file;
mod loader;
mod resolved;
mod sni;
mod tuning;
mod user_entry;
mod validation;

#[cfg_attr(not(feature = "control"), allow(unused_imports))]
pub use control::ControlConfig;
pub use endpoint::EndpointConfig;
pub use endpoint::EndpointKind;
pub use fallback::{BackendProto, HttpFallbackConfig, ProxyProtocolVersion};
pub use loader::AppMode;
#[cfg(test)]
pub use loader::default_http_root_realm;
pub use resolved::{ClusterConfig, Config, H3Alpn, PaddingConfig, SessionResumptionConfig};
// Surfaced only for the cluster e2e tests, which build a `ClusterConfig` by
// hand; nothing in the non-test binary consumes this re-export.
#[cfg(test)]
pub use resolved::ClusterPsk;
pub use sni::{SniBackend, SniFallbackConfig, SniMatcher, TlsCertEntry};
pub use tuning::{TuningOverrides, TuningPreset, TuningProfile};
pub use user_entry::{CipherKind, ConfigError, UserEntry, validate_ip_aliases};
// Surfaced for the control plane and tests; under `--no-default-features`
// (control off) nothing in the binary consumes this re-export.
#[cfg_attr(not(feature = "control"), allow(unused_imports))]
pub(crate) use file::{FileConfig, TlsCertSection};
#[cfg_attr(not(feature = "control"), allow(unused_imports))]
pub(crate) use loader::parse_and_validate;
#[cfg_attr(not(feature = "control"), allow(unused_imports))]
pub use user_entry::OneOrManyCidr;
#[cfg_attr(not(feature = "control"), allow(unused_imports))]
pub(crate) use validation::{is_valid_cookie_name, is_valid_owf_endpoint_path};
