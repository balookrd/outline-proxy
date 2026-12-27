//! Helpers for bootstrapping application state from the parsed config.
//!
//! The per-user path route machinery that used to live here (`build_user_routes`,
//! `user_keys`, the stage-2 `build_*_route_map` builders and their route structs)
//! is gone: routing is now driven by `Config.endpoints` and built in one place,
//! [`super::endpoint_routes`]. The HTTP-version helper that used to live here
//! went with the WebSocket upgrade handlers.
