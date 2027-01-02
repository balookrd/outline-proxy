mod commands;
mod config_generator;
mod device_id;
mod process_controller;
mod profile_store;
mod proxy_manager;
mod traffic_monitor;
mod tun_service;
mod updater;
mod version;

// Serializes tests that mutate the shared OS proxy settings (HKCU Internet
// Settings on Windows or the mock globals elsewhere).
pub(super) static SYSTEM_PROXY_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());
