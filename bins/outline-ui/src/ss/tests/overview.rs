use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::routing::get;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tower::ServiceExt as _;

use crate::backend::Backend;
use crate::config::{ClusterConfig, InstanceConfig, VictoriaMetricsConfig};
use crate::ss::{SsState, router};

#[derive(Default)]
struct MockVmState {
    auth_headers: Mutex<Vec<String>>,
    queries: Mutex<Vec<String>>,
    steps: Mutex<Vec<String>>,
}

async fn spawn_mock_vm(vm_state: Arc<MockVmState>) -> SocketAddr {
    let app = Router::new()
        .route(
            "/api/v1/query_range",
            get(
                |State(st): State<Arc<MockVmState>>,
                 headers: HeaderMap,
                 Query(params): Query<HashMap<String, String>>| async move {
                    let auth = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    st.auth_headers.lock().unwrap().push(auth);

                    let query = params.get("query").cloned().unwrap_or_default();
                    let start: i64 = params.get("start").and_then(|v| v.parse().ok()).unwrap_or(0);
                    let end: i64 = params.get("end").and_then(|v| v.parse().ok()).unwrap_or(0);
                    let step = params.get("step").cloned().unwrap_or_default();
                    st.queries.lock().unwrap().push(query.clone());
                    st.steps.lock().unwrap().push(step);

                    let (v_relay_a, v_relay_b, v_exit_a, v_ubuntu) =
                        if query.contains("outline_ss_tcp_payload_bytes_total") {
                            ("8000000", "4000000", "2000000", "1500000")
                        } else if query.contains("outline_ss_udp_payload_bytes_total") {
                            ("2000000", "1000000", "500000", "250000")
                        } else if query.contains("outline_ss_active_websocket_sessions") {
                            ("120", "95", "40", "18")
                        } else if query.contains("outline_ss_mesh_relay_active") {
                            ("12", "8", "4", "0")
                        } else if query.contains("outline_ss_udp_nat_active_entries") {
                            ("64", "51", "22", "9")
                        } else if query.contains("outline_ss_process_resident_memory_bytes") {
                            ("50000000", "46000000", "40000000", "32000000")
                        } else if query.contains("outline_ss_process_heap_allocated_bytes") {
                            ("32000000", "29000000", "25000000", "19000000")
                        } else {
                            ("0", "0", "0", "0")
                        };

                    let payload = json!({
                        "status": "success",
                        "data": {
                            "resultType": "matrix",
                            "result": [
                                {
                                    "metric": { "instance": "relay-a" },
                                    "values": [[start, v_relay_a], [end, v_relay_a]]
                                },
                                {
                                    "metric": { "instance": "relay-b" },
                                    "values": [[start, v_relay_b], [end, v_relay_b]]
                                },
                                {
                                    "metric": { "instance": "exit-a" },
                                    "values": [[start, v_exit_a], [end, v_exit_a]]
                                },
                                {
                                    "metric": { "instance": "ubuntu" },
                                    "values": [[end, v_ubuntu]]
                                }
                            ]
                        }
                    });
                    (StatusCode::OK, axum::Json(payload))
                },
            ),
        )
        .with_state(vm_state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

async fn spawn_cluster_node(fp: &'static str) -> SocketAddr {
    let app = Router::new().route(
        "/control/config",
        get(move || async move {
            (
                StatusCode::OK,
                axum::Json(json!({
                    "cluster": {
                        "enabled": true,
                        "psk_fingerprint": fp,
                    }
                })),
            )
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

fn make_inst(name: &str, control_url: String, metrics_instance: Option<&str>) -> InstanceConfig {
    InstanceConfig {
        name: name.to_string(),
        control_url,
        token: "tok".to_string(),
        public_host: None,
        mesh_addr: None,
        metrics_instance: metrics_instance.map(str::to_string),
    }
}

#[tokio::test]
async fn returns_404_when_victoria_metrics_not_configured() {
    let state = SsState {
        backend: Arc::new(Backend::new(5)),
        instances: Arc::from(Vec::new()),
        clusters: Arc::from(Vec::new()),
        refresh_ms: 5000,
        victoria_metrics: None,
    };

    let res = router(state)
        .oneshot(
            Request::get("/dashboard/api/overview/metrics?range=1h")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn rejects_invalid_range_with_400() {
    let state = SsState {
        backend: Arc::new(Backend::new(5)),
        instances: Arc::from(Vec::new()),
        clusters: Arc::from(Vec::new()),
        refresh_ms: 5000,
        victoria_metrics: Some(Arc::new(VictoriaMetricsConfig {
            url: "http://127.0.0.1:8428".to_string(),
            token: None,
        })),
    };

    let res = router(state)
        .oneshot(
            Request::get("/dashboard/api/overview/metrics?range=7d")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn queries_vm_groups_clusters_and_standalone_and_maps_metrics_instance() {
    let vm_state = Arc::new(MockVmState::default());
    let vm_addr = spawn_mock_vm(Arc::clone(&vm_state)).await;
    let exit_a_addr = spawn_cluster_node("deadbeef1234").await;
    let exit_b_addr = spawn_cluster_node("deadbeef1234").await;

    let state = SsState {
        backend: Arc::new(Backend::new(5)),
        instances: Arc::from(vec![
            make_inst("relay-a", "http://127.0.0.1:9".to_string(), None),
            make_inst("relay-b", "http://127.0.0.1:10".to_string(), None),
            make_inst("exit-a", format!("http://{exit_a_addr}"), None),
            make_inst("exit-b", format!("http://{exit_b_addr}"), None),
            make_inst("home-a", "http://127.0.0.1:11".to_string(), Some("ubuntu")),
        ]),
        clusters: Arc::from(vec![ClusterConfig {
            name: "cloud".to_string(),
            members: vec!["relay-a".to_string(), "relay-b".to_string()],
            subscription_nodes: Vec::new(),
        }]),
        refresh_ms: 5000,
        victoria_metrics: Some(Arc::new(VictoriaMetricsConfig {
            url: format!("http://{vm_addr}"),
            token: Some("vm-secret".to_string()),
        })),
    };

    let res = router(state)
        .oneshot(
            Request::get("/dashboard/api/overview/metrics?range=6h")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let body = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();

    assert_eq!(json["range"], "6h");
    assert_eq!(json["step_secs"], 300);
    let timestamps = json["timestamps"].as_array().unwrap();
    assert_eq!(timestamps.len(), 73);

    // Bearer token was injected on all 7 VM queries
    let auths = vm_state.auth_headers.lock().unwrap();
    assert_eq!(auths.len(), 7);
    assert!(auths.iter().all(|a| a == "Bearer vm-secret"));
    assert!(vm_state.steps.lock().unwrap().iter().all(|s| s == "300s"));

    // Clusters: explicit "cloud" + auto-discovered "exit-a+exit-b"
    let clusters = json["clusters"].as_array().unwrap();
    assert_eq!(clusters.len(), 2);
    assert_eq!(clusters[0]["name"], "cloud");
    assert_eq!(clusters[0]["source"], "config");
    assert_eq!(clusters[1]["name"], "exit-a+exit-b");
    assert_eq!(clusters[1]["source"], "discovered");

    let relay_a = &clusters[0]["nodes"][0];
    assert_eq!(relay_a["name"], "relay-a");
    assert_eq!(relay_a["online"], true);
    let last_idx = timestamps.len() - 1;
    assert_eq!(relay_a["tcp_bps"][last_idx], 8_000_000.0);
    assert_eq!(relay_a["udp_bps"][last_idx], 2_000_000.0);
    assert_eq!(relay_a["throughput_bps"][last_idx], 10_000_000.0);
    assert_eq!(relay_a["sessions"][last_idx], 120.0);
    assert_eq!(relay_a["mesh_sessions"][last_idx], 12.0);
    assert_eq!(relay_a["udp_nat"][last_idx], 64.0);
    assert_eq!(relay_a["rss_bytes"][last_idx], 50_000_000.0);
    assert_eq!(relay_a["heap_bytes"][last_idx], 32_000_000.0);

    // exit-b had no points in mock VM -> online=false
    let exit_b = &clusters[1]["nodes"][1];
    assert_eq!(exit_b["name"], "exit-b");
    assert_eq!(exit_b["online"], false);

    // Standalone: home-a mapped via metrics_instance = "ubuntu"
    let standalone = json["standalone"].as_array().unwrap();
    assert_eq!(standalone.len(), 1);
    assert_eq!(standalone[0]["name"], "home-a");
    assert_eq!(standalone[0]["metrics_instance"], "ubuntu");
    assert_eq!(standalone[0]["online"], true);
    assert_eq!(standalone[0]["throughput_bps"][last_idx], 1_750_000.0);
}

#[tokio::test]
async fn vm_failure_returns_502_without_leaking_url() {
    let state = SsState {
        backend: Arc::new(Backend::new(1)),
        instances: Arc::from(vec![make_inst("relay-a", "http://127.0.0.1:9".to_string(), None)]),
        clusters: Arc::from(Vec::new()),
        refresh_ms: 5000,
        victoria_metrics: Some(Arc::new(VictoriaMetricsConfig {
            url: "http://127.0.0.1:1".to_string(),
            token: None,
        })),
    };

    let res = router(state)
        .oneshot(
            Request::get("/dashboard/api/overview/metrics?range=1h")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    let body = String::from_utf8(
        axum::body::to_bytes(res.into_body(), 16 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!body.contains("127.0.0.1:1"), "VM URL must not leak to browser: {body}");
    assert!(body.contains("VictoriaMetrics query failed"));
}
