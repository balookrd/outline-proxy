use super::*;

#[test]
fn bearer_token_parsing() {
    let ok = HeaderValue::from_static("Bearer secret");
    assert!(bearer_token_matches(&ok, "secret"));
    let wrong = HeaderValue::from_static("Bearer bad");
    assert!(!bearer_token_matches(&wrong, "secret"));
    let basic = HeaderValue::from_static("Basic secret");
    assert!(!bearer_token_matches(&basic, "secret"));
}

/// The control listener now runs on the shared plain-HTTP accept loop
/// (`serve_control_router` -> `serve_plain_listener`), so a peer that connects
/// and stays silent must be dropped by the pre-auth peek deadline rather than
/// pinning a task/permit — the bearer-token gate never gets a chance to run.
/// Guards against a regression that would put it back on unbounded
/// `axum::serve`.
#[tokio::test]
async fn control_listener_drops_silent_preauth_peer() {
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpStream;

    let _timeout = crate::server::bootstrap::TestHttpHeaderReadTimeout::set(
        std::time::Duration::from_millis(200),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let router = Router::new().fallback(any(not_found));
    let server = tokio::spawn(serve_control_router(listener, router, ShutdownSignal::never()));

    let mut client = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut buf)).await;

    assert!(
        read.is_ok(),
        "control listener did not drop the silent peer before the guard fired"
    );
    assert_eq!(read.unwrap().unwrap(), 0, "expected an EOF from the server-side close");

    server.abort();
}

/// A control state over a manager with no users and the default paths — enough
/// to exercise routing and the bearer gate. `test_manager()` is synchronous, so
/// this needs no `async`.
fn test_control_state() -> ControlState {
    ControlState {
        manager: Arc::new(crate::server::control::manager::test_manager()),
        config: Arc::new(crate::server::tests::sample_config("127.0.0.1:0".parse().unwrap())),
        token: Arc::from("test-token"),
        access_keys: None,
        device_tracker: Arc::new(crate::metrics::DeviceTracker::new()),
        topology: Some(Arc::new(crate::server::topology::Registry::default())),
    }
}

/// `/control/defaults` must sit behind the same bearer gate as every other
/// control route: it is read-only, but the control listener as a whole is
/// authenticated, and an unauthenticated 200 here would be a policy hole.
/// Drives a real request through the same router `run()` builds.
#[tokio::test]
async fn defaults_route_requires_the_bearer_token_and_answers_json() {
    use tower::ServiceExt; // for `oneshot`

    let state = test_control_state();
    let router = Router::new()
        .route("/control/defaults", get(get_defaults))
        .fallback(any(not_found))
        .layer(middleware::from_fn_with_state(state.clone(), require_bearer_token))
        .with_state(state);

    // No token -> rejected by the gate, never reaches the handler.
    let unauthorized = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/control/defaults")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    // With the token -> 200 with the defaults payload.
    let authorized = router
        .oneshot(
            Request::builder()
                .uri("/control/defaults")
                .header(AUTHORIZATION, "Bearer test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authorized.status(), StatusCode::OK);

    let body = axum::body::to_bytes(authorized.into_body(), 64 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(json["method"].is_string(), "method must be present as a string");
    assert!(json.get("password").is_none(), "defaults must never carry secrets");
    assert!(json.get("vless_id").is_none(), "defaults must never carry secrets");
}

#[tokio::test]
async fn config_route_requires_bearer_and_returns_config_response() {
    use tower::ServiceExt;

    let state = test_control_state();
    let router = Router::new()
        .route("/control/config", get(get_config).patch(patch_config))
        .fallback(any(not_found))
        .layer(middleware::from_fn_with_state(state.clone(), require_bearer_token))
        .with_state(state);

    let unauthorized = router
        .clone()
        .oneshot(Request::builder().uri("/control/config").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let authorized = router
        .oneshot(
            Request::builder()
                .uri("/control/config")
                .header(AUTHORIZATION, "Bearer test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authorized.status(), StatusCode::OK);

    let body = axum::body::to_bytes(authorized.into_body(), 64 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert!(json.get("cluster").is_some());
    assert!(json.get("server").is_some());
    assert!(json.get("session_resumption").is_some());
    assert_eq!(json["control"]["access_keys_enabled"], false);
}

#[tokio::test]
async fn access_keys_routes_return_501_when_generator_not_configured() {
    use tower::ServiceExt;

    let state = test_control_state();
    let router = Router::new()
        .route("/control/access-keys/regenerate", axum::routing::post(regenerate))
        .route("/control/users/{id}/access-keys", get(get_user_access_keys))
        .layer(middleware::from_fn_with_state(state.clone(), require_bearer_token))
        .with_state(state);

    let regen = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/control/access-keys/regenerate")
                .header(AUTHORIZATION, "Bearer test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(regen.status(), StatusCode::NOT_IMPLEMENTED);

    let user_links = router
        .oneshot(
            Request::builder()
                .uri("/control/users/alice/access-keys")
                .header(AUTHORIZATION, "Bearer test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(user_links.status(), StatusCode::NOT_IMPLEMENTED);
}

#[tokio::test]
async fn control_router_rejects_oversized_body_with_413() {
    use tower::ServiceExt;

    let router = build_control_router(test_control_state());
    let oversized = vec![b'a'; CONTROL_BODY_LIMIT_BYTES + 1];

    let response = router
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/control/config")
                .header(AUTHORIZATION, "Bearer test-token")
                .header("content-type", "application/json")
                .body(Body::from(oversized))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

/// Pinning the control-plane rejection contract for the removed WebSocket
/// endpoint kinds: a PATCH body naming `kind = "ws_ss"` (and the other removed
/// kinds) fails axum's `Json` extraction with a data error, which axum 0.8.9
/// surfaces as `422 UNPROCESSABLE_ENTITY` — not a silent drop and not a 400.
#[tokio::test]
async fn config_route_rejects_removed_ws_endpoint_kinds_with_422() {
    use tower::ServiceExt;

    let router = build_control_router(test_control_state());
    for kind in ["ws_ss", "ws_ss_tcp", "ws_ss_udp", "ws_vless"] {
        let body = serde_json::json!({ "endpoints": [{ "path": "/x", "kind": kind }] });
        let response = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/control/config")
                    .header(AUTHORIZATION, "Bearer test-token")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "PATCH with removed endpoint kind {kind:?} must be rejected with 422"
        );
    }
}

#[tokio::test]
async fn topology_route_requires_bearer_and_returns_an_empty_snapshot() {
    use tower::ServiceExt;

    let router = build_control_router(test_control_state());
    let request = Request::builder()
        .uri("/control/topology")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        router.clone().oneshot(request).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    let request = Request::builder()
        .uri("/control/topology")
        .header(AUTHORIZATION, "Bearer test-token")
        .body(Body::empty())
        .unwrap();
    let response = router.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::json!({"sessions": [], "truncated": false})
    );
}

#[tokio::test]
async fn devices_route_requires_bearer_and_returns_tracked_devices_json() {
    use tower::ServiceExt;

    let state = test_control_state();
    let user: Arc<str> = Arc::from("alice");
    let entry = state.device_tracker.record_or_get(
        &user,
        outline_wire::owf::OwfDeviceId([0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]),
        crate::metrics::Protocol::Http3,
    );
    entry.record_up(100);
    entry.record_down(250);

    let unauth = build_control_router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/control/devices")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let auth = build_control_router(state)
        .oneshot(
            Request::builder()
                .uri("/control/devices")
                .header(AUTHORIZATION, "Bearer test-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auth.status(), StatusCode::OK);
    let body = axum::body::to_bytes(auth.into_body(), 1024 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["users"][0]["user"], "alice");
    assert_eq!(json["users"][0]["active_devices"], 1);
    assert_eq!(json["users"][0]["devices"][0]["device_id"], "0123456789abcdef");
    assert_eq!(json["users"][0]["devices"][0]["bytes_up"], 100);
    assert_eq!(json["users"][0]["devices"][0]["bytes_down"], 250);
    assert_eq!(json["users"][0]["devices"][0]["last_transport"], "http3");
    assert_eq!(json["users"][0]["devices"][0]["active"], true);
}
