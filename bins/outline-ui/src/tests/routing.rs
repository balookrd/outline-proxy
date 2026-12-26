use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use tower::ServiceExt as _;

use super::*;

fn config() -> crate::config::UiConfig {
    crate::config::UiConfig {
        listen: "127.0.0.1:9000".parse().unwrap(),
        token: "s3cr3t".to_string(),
        request_timeout_secs: 5,
        refresh_interval_secs: 5,
        allowed_hosts: Vec::new(),
        ws: Vec::new(),
        ss: Vec::new(),
        ss_clusters: Vec::new(),
        victoria_metrics: None,
    }
}

fn authed(uri: &str) -> Request<Body> {
    Request::get(uri)
        .header(header::HOST, "127.0.0.1:9000")
        .header(header::AUTHORIZATION, "Bearer s3cr3t")
        .body(Body::empty())
        .unwrap()
}

/// The whole point of the extraction: the two dashboards share a port without
/// colliding, each answering its own API under its own prefix through the full
/// app (nesting + both middleware layers), not just the bare per-tree router.
#[tokio::test]
async fn both_trees_are_reachable_and_distinct() {
    let app = build_app(&config());

    let ws = app
        .clone()
        .oneshot(authed("/ws/dashboard/api/instances"))
        .await
        .unwrap();
    assert_eq!(ws.status(), StatusCode::OK);

    let ss = app.oneshot(authed("/ss/dashboard/api/instances")).await.unwrap();
    assert_eq!(ss.status(), StatusCode::OK);
}

#[tokio::test]
async fn ss_topology_proxies_the_snapshot_and_distinguishes_empty_old_and_unreachable_nodes() {
    let snapshot = serde_json::json!({
        "sessions": [{
            "user": "alice", "protocol": "owf", "carrier": "http3", "transport": "tcp",
            "sessions": 2, "rtt_ms": 28, "quality": { "kind": "quic_loss", "ratio": 0.004 }
        }, {
            "user": "alice", "protocol": "shadowsocks", "carrier": "socket", "transport": "udp",
            "sessions": 1, "rtt_ms": null, "quality": null
        }],
        "truncated": true
    });
    let empty = serde_json::json!({ "sessions": [], "truncated": false });
    let upstream_snapshot = snapshot.clone();
    let upstream_empty = empty.clone();
    let upstream = axum::Router::new().route(
        "/control/topology",
        axum::routing::get(move |headers: axum::http::HeaderMap| async move {
            let (status, body) =
                match headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
                    Some("Bearer live-token") => (StatusCode::OK, upstream_snapshot),
                    Some("Bearer idle-token") => (StatusCode::OK, upstream_empty),
                    Some("Bearer old-token") => {
                        (StatusCode::NOT_FOUND, serde_json::json!({"error": "not found"}))
                    },
                    _ => (StatusCode::UNAUTHORIZED, serde_json::json!({"error": "wrong token"})),
                };
            (status, axum::Json(body))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listening = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });

    let disconnected = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unreachable = disconnected.local_addr().unwrap();
    let disconnect = tokio::spawn(async move { drop(disconnected.accept().await.unwrap()) });

    let mut cfg = config();
    cfg.ss = ["live", "idle", "old", "offline"]
        .map(|name| crate::config::InstanceConfig {
            name: name.into(),
            control_url: format!(
                "http://{}",
                if name == "offline" { unreachable } else { listening }
            ),
            token: format!("{name}-token"),
            public_host: None,
            mesh_addr: None,
            metrics_instance: None,
        })
        .to_vec();
    let app = build_app(&cfg);
    for (name, status, expected) in [
        ("live", StatusCode::OK, Some(snapshot)),
        ("idle", StatusCode::OK, Some(empty)),
        ("old", StatusCode::NOT_FOUND, Some(serde_json::json!({"error": "not found"}))),
        ("offline", StatusCode::BAD_GATEWAY, None),
    ] {
        let response = app
            .clone()
            .oneshot(authed(&format!("/ss/dashboard/api/topology?instance={name}")))
            .await
            .unwrap();
        assert_eq!(response.status(), status, "node: {name}");
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json", "node: {name}");
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        if let Some(expected) = expected {
            assert_eq!(body, expected, "node: {name}");
        } else {
            assert!(body["error"].as_str().unwrap().contains(name));
        }
    }

    disconnect.await.unwrap();
    server.abort();
}

/// `/` now serves the Svelte SPA shell rather than the old dashboard-listing
/// index (see `spa_index_without_feature_serves_stub_ok` and
/// `serves_spa_index_and_assets_with_feature` below); both dashboards remain
/// reachable directly, which `both_trees_are_reachable_and_distinct` already
/// covers.
///
/// Without `embed-assets` that shell degrades to a stub instead of panicking
/// — the default, node-less build (and its Rust CI gate) must stay green even
/// though nothing was ever `pnpm build`t.
#[tokio::test]
async fn spa_index_without_feature_serves_stub_ok() {
    let response = build_app(&config()).oneshot(authed("/")).await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

/// The gate must cover both trees, not just the root.
#[tokio::test]
async fn every_tree_is_behind_the_credential_gate() {
    let app = build_app(&config());

    for uri in [
        "/",
        "/ws/dashboard",
        "/ss/dashboard",
        "/ws/dashboard/api/instances",
        "/ss/dashboard/api/topology?instance=live",
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::get(uri)
                    .header(header::HOST, "127.0.0.1:9000")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "unguarded route: {uri}");
    }
}

/// Regression test for the origin-gate/DELETE seam: `origin.rs`'s
/// `method_carries_body` treats every non-GET/HEAD/OPTIONS method as
/// body-bearing, so a `DELETE` needs `Content-Type: application/json` to clear
/// the gate — same as any other mutation. The frontend's `deleteUser` used to
/// hand-roll `{ method: 'DELETE' }` with no headers at all, so it never made
/// it past this middleware to `delete_user`; every caller saw a bare "HTTP
/// 415" toast instead of whatever `/control/users/{id}` actually answered.
///
/// With the header present, this DELETE clears the gate and reaches routing:
/// the response is 404 "unknown instance" (not 415) because the test config
/// carries no `ss` instances, which is exactly the point — the instance
/// lookup failing is incidental, reaching `ss::api::forward` at all is what's
/// under test.
#[tokio::test]
async fn delete_with_json_content_type_clears_the_origin_gate() {
    let app = build_app(&config());

    let request = Request::delete("/ss/dashboard/api/users/someid?instance=nope")
        .header(header::HOST, "127.0.0.1:9000")
        .header(header::AUTHORIZATION, "Bearer s3cr3t")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// The mirror of the test above: the identical DELETE, minus the JSON
/// content type, is still rejected 415 at the origin gate — before routing
/// ever sees it. This documents the gate contract that the fix above (routing
/// every frontend mutation through one header-setting helper) satisfies: it
/// is the gate's job to demand the header, not routing's job to tolerate its
/// absence.
#[tokio::test]
async fn delete_without_content_type_is_rejected_by_the_origin_gate() {
    let app = build_app(&config());

    let request = Request::delete("/ss/dashboard/api/users/someid?instance=nope")
        .header(header::HOST, "127.0.0.1:9000")
        .header(header::AUTHORIZATION, "Bearer s3cr3t")
        .body(Body::empty())
        .unwrap();

    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

/// Picks a real, currently-hashed asset name straight out of `frontend/dist`
/// — the same tree rust-embed indexed at compile time — instead of hardcoding
/// a content hash that changes on every frontend rebuild.
#[cfg(feature = "embed-assets")]
fn a_real_asset_name() -> String {
    let dist = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("frontend/dist");
    std::fs::read_dir(&dist)
        .unwrap_or_else(|e| panic!("read {}: {e}", dist.display()))
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .find(|name| name.ends_with(".js") || name.ends_with(".css"))
        .expect("frontend/dist must contain a hashed JS or CSS bundle")
}

/// With `embed-assets`, `/` and `/ui-assets/*` serve the real `frontend/dist`
/// compiled into the binary; a path outside that embedded tree still 404s.
#[cfg(feature = "embed-assets")]
#[tokio::test]
async fn serves_spa_index_and_assets_with_feature() {
    let app = build_app(&config());

    let index = app.clone().oneshot(authed("/")).await.unwrap();
    assert_eq!(index.status(), StatusCode::OK);
    let body = axum::body::to_bytes(index.into_body(), usize::MAX).await.unwrap();
    let body = String::from_utf8(body.to_vec()).unwrap();
    assert!(body.contains("<!doctype"), "expected the real dist index.html: {body}");

    let asset_name = a_real_asset_name();
    let asset = app
        .clone()
        .oneshot(authed(&format!("/ui-assets/{asset_name}")))
        .await
        .unwrap();
    assert_eq!(asset.status(), StatusCode::OK, "missing embedded asset: {asset_name}");

    let missing = app.oneshot(authed("/ui-assets/definitely-missing.js")).await.unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
}

/// The clone form fetches an instance's effective defaults through this
/// route; without it, the request falls through to the `ss` tree's own SPA
/// fallback and the browser gets HTML where it expected JSON.
///
/// Mirrors `delete_with_json_content_type_clears_the_origin_gate` above: the
/// test config carries no `ss` instances, so once the route is registered,
/// reaching `ss::api::forward` shows up as a 404 "unknown instance" — still
/// JSON — rather than a fallback-served 200 `text/html` SPA shell.
#[tokio::test]
async fn ss_defaults_route_is_not_the_spa_fallback() {
    let app = build_app(&config());

    let response = app
        .oneshot(authed("/ss/dashboard/api/defaults?instance=missing"))
        .await
        .unwrap();

    assert_eq!(
        response.status(),
        StatusCode::NOT_FOUND,
        "expected the handler's 404, not a fallback-served 200"
    );
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        content_type.contains("application/json"),
        "expected JSON from the defaults handler, got content-type {content_type:?}"
    );
}

#[tokio::test]
async fn security_headers_present_on_all_responses() {
    let app = build_app(&config());

    // 1. Root SPA response
    let response = app.clone().oneshot(authed("/")).await.unwrap();
    let headers = response.headers();
    assert_eq!(headers.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
    assert_eq!(headers.get(header::REFERRER_POLICY).unwrap(), "no-referrer");
    assert_eq!(
        headers.get(header::CONTENT_SECURITY_POLICY).unwrap(),
        "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'"
    );
    assert!(!headers.contains_key(header::CACHE_CONTROL));

    // 2. Unauthorized 401 response
    let unauthed = app
        .clone()
        .oneshot(
            Request::get("/some/path")
                .header(header::HOST, "127.0.0.1:9000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthed.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(unauthed.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
    assert_eq!(unauthed.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");

    // 3. API responses carry Cache-Control: no-store
    let api_ws = app
        .clone()
        .oneshot(authed("/ws/dashboard/api/instances"))
        .await
        .unwrap();
    assert_eq!(api_ws.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(api_ws.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");

    let api_ss = app
        .clone()
        .oneshot(authed("/ss/dashboard/api/instances"))
        .await
        .unwrap();
    assert_eq!(api_ss.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(api_ss.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");

    // 4. /api/meta returns crate version with Cache-Control: no-store and requires auth
    let unauthed_meta = app
        .clone()
        .oneshot(
            Request::get("/api/meta")
                .header(header::HOST, "127.0.0.1:9000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthed_meta.status(), StatusCode::UNAUTHORIZED);

    let meta = app.oneshot(authed("/api/meta")).await.unwrap();
    assert_eq!(meta.status(), StatusCode::OK);
    assert_eq!(meta.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
    let body = axum::body::to_bytes(meta.into_body(), 16 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["name"], "outline-ui");
    assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(json["victoria_metrics"], false);

    let mut cfg_with_vm = config();
    cfg_with_vm.victoria_metrics = Some(crate::config::VictoriaMetricsConfig {
        url: "http://127.0.0.1:8428".to_string(),
        token: None,
    });
    let meta_vm = build_app(&cfg_with_vm).oneshot(authed("/api/meta")).await.unwrap();
    assert_eq!(meta_vm.status(), StatusCode::OK);
    let body_vm = axum::body::to_bytes(meta_vm.into_body(), 16 * 1024).await.unwrap();
    let json_vm: serde_json::Value = serde_json::from_slice(&body_vm).unwrap();
    assert_eq!(json_vm["victoria_metrics"], true);
}
