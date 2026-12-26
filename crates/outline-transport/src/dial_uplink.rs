//! Per-dial uplink attribution scope.
//!
//! The uplink manager wraps every dial with [`with_dial_uplink_scope`] so
//! OWF metrics and terminal states created inside the dial capture the owning
//! uplink name (`nuxt-msk`, `garage-bee`, ...). This lets Guardian correlate
//! client-side OWF failures with the specific server instead of treating any
//! client confirmation as fleet-wide.

use std::future::Future;
use std::sync::Arc;

tokio::task_local! {
    static DIAL_UPLINK: Arc<str>;
}

/// Run `fut` with `uplink` attributed to every OWF dial/fallback/stream created
/// inside it. Task-local propagation follows awaited futures, not freshly
/// spawned tasks; terminal states capture the value at construction time.
pub async fn with_dial_uplink_scope<F>(uplink: impl Into<Arc<str>>, fut: F) -> F::Output
where
    F: Future,
{
    DIAL_UPLINK.scope(uplink.into(), fut).await
}

/// The uplink name of the current dial scope, if any.
pub fn current_dial_uplink() -> Option<Arc<str>> {
    DIAL_UPLINK.try_with(Arc::clone).ok()
}
