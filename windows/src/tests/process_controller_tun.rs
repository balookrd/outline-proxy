use super::{Ordering, ProcessController, ProcessState};

#[test]
fn cancelled_tun_connect_with_failed_stop_keeps_service_owned() {
    let controller = ProcessController::new();
    *controller.state.write().unwrap() = ProcessState::Starting;

    let err = controller.finish_cancelled_tun_start(Err("pipe unavailable".into()), None);

    assert!(err.is_err());
    assert!(matches!(controller.state(), ProcessState::Error(_)));
    assert!(controller.service_mode.load(Ordering::SeqCst));

    controller.finish_cancelled_tun_start(Ok(()), None).unwrap();
    assert_eq!(controller.state(), ProcessState::Stopped);
    assert!(!controller.service_mode.load(Ordering::SeqCst));
}
