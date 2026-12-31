use super::{EnginePaths, ServiceEngine, ServiceState};
use std::time::{Duration, Instant};

#[test]
fn failed_stop_keeps_session_state_and_config_for_retry() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = ServiceEngine::new(EnginePaths::for_tests(tmp.path()));
    let config = tmp.path().join("config-test.toml");
    std::fs::write(&config, "").unwrap();
    {
        let mut inner = engine.inner.lock().unwrap();
        inner.state = ServiceState::Running { pid: u32::MAX };
        inner.pid = Some(u32::MAX);
        inner.config_path = Some(config.clone());
    }

    assert!(engine.stop().is_err());
    let status = engine.status(0);
    assert!(matches!(status.state, Some(ServiceState::Stopping)));
    assert_eq!(status.pid, Some(u32::MAX));
    assert!(config.is_file());
}

#[test]
fn idle_check_gives_gui_time_to_reconnect_after_sleep() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = ServiceEngine::new(EnginePaths::for_tests(tmp.path()));
    {
        let mut inner = engine.inner.lock().unwrap();
        let before_sleep = Instant::now() - Duration::from_secs(60);
        inner.state = ServiceState::Running { pid: u32::MAX };
        inner.pid = Some(u32::MAX);
        inner.last_seen = before_sleep;
        inner.last_idle_check = before_sleep;
    }

    engine.check_idle();
    assert!(matches!(engine.status(0).state, Some(ServiceState::Running { .. })));
}
