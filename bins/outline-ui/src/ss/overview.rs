//! `/ss/dashboard/api/overview/metrics` handler — historical node load series
//! queried from VictoriaMetrics when `[victoria_metrics]` is configured.

use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use axum::extract::{Query, State};
use axum::response::Response;
use http::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::assets::{json_error, json_response};
use crate::backend::Backend;
use crate::config::{InstanceConfig, VictoriaMetricsConfig};

use super::SsState;
use super::cluster::resolve_clusters_and_standalone;

#[derive(Debug, Deserialize, Default)]
pub struct OverviewMetricsQuery {
    #[serde(default)]
    pub range: Option<String>,
}

#[derive(Clone, Copy)]
struct RangeSpec {
    label: &'static str,
    window_secs: i64,
    step_secs: i64,
    rate_window: &'static str,
}

impl RangeSpec {
    fn parse(raw: Option<&str>) -> Option<Self> {
        match raw.unwrap_or("1h").trim() {
            "" | "1h" => Some(Self {
                label: "1h",
                window_secs: 3600,
                step_secs: 60,
                rate_window: "2m",
            }),
            "6h" => Some(Self {
                label: "6h",
                window_secs: 21_600,
                step_secs: 300,
                rate_window: "5m",
            }),
            "24h" => Some(Self {
                label: "24h",
                window_secs: 86_400,
                step_secs: 900,
                rate_window: "15m",
            }),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum MetricKind {
    TcpBps,
    UdpBps,
    Sessions,
    MeshSessions,
    UdpNat,
    RssBytes,
    HeapBytes,
}

const ALL_METRICS: [MetricKind; 7] = [
    MetricKind::TcpBps,
    MetricKind::UdpBps,
    MetricKind::Sessions,
    MetricKind::MeshSessions,
    MetricKind::UdpNat,
    MetricKind::RssBytes,
    MetricKind::HeapBytes,
];

impl MetricKind {
    fn promql(self, instance_regex: &str, rate_window: &str) -> String {
        match self {
            Self::TcpBps => format!(
                r#"sum by (instance) (rate(outline_ss_tcp_payload_bytes_total{{instance=~"{instance_regex}"}}[{rate_window}])) * 8"#
            ),
            Self::UdpBps => format!(
                r#"sum by (instance) (rate(outline_ss_udp_payload_bytes_total{{instance=~"{instance_regex}"}}[{rate_window}])) * 8"#
            ),
            Self::Sessions => format!(
                r#"sum by (instance) (outline_ss_active_websocket_sessions{{instance=~"{instance_regex}"}})"#
            ),
            Self::MeshSessions => format!(
                r#"sum by (instance) (outline_ss_mesh_relay_active{{instance=~"{instance_regex}"}})"#
            ),
            Self::UdpNat => format!(
                r#"sum by (instance) (outline_ss_udp_nat_active_entries{{instance=~"{instance_regex}"}})"#
            ),
            Self::RssBytes => format!(
                r#"max by (instance) (outline_ss_process_resident_memory_bytes{{instance=~"{instance_regex}"}})"#
            ),
            Self::HeapBytes => format!(
                r#"max by (instance) (outline_ss_process_heap_allocated_bytes{{instance=~"{instance_regex}"}})"#
            ),
        }
    }
}

#[derive(Debug, Serialize)]
struct OverviewMetricsResponse {
    range: &'static str,
    step_secs: i64,
    timestamps: Vec<i64>,
    clusters: Vec<ClusterLoadGroup>,
    standalone: Vec<NodeLoadSeries>,
}

#[derive(Debug, Serialize)]
struct ClusterLoadGroup {
    name: String,
    source: &'static str,
    nodes: Vec<NodeLoadSeries>,
}

#[derive(Debug, Serialize)]
struct NodeLoadSeries {
    name: String,
    metrics_instance: String,
    online: bool,
    throughput_bps: Vec<f64>,
    tcp_bps: Vec<f64>,
    udp_bps: Vec<f64>,
    sessions: Vec<f64>,
    mesh_sessions: Vec<f64>,
    udp_nat: Vec<f64>,
    rss_bytes: Vec<f64>,
    heap_bytes: Vec<f64>,
}

#[derive(Debug, Deserialize)]
struct PromQueryRangeResponse {
    status: String,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    data: Option<PromQueryRangeData>,
}

#[derive(Debug, Deserialize)]
struct PromQueryRangeData {
    #[serde(default)]
    result: Vec<PromMatrixSeries>,
}

#[derive(Debug, Deserialize)]
struct PromMatrixSeries {
    #[serde(default)]
    metric: HashMap<String, String>,
    #[serde(default)]
    values: Vec<(f64, String)>,
}

pub async fn metrics(
    State(state): State<SsState>,
    Query(query): Query<OverviewMetricsQuery>,
) -> Response {
    let Some(vm) = state.victoria_metrics.as_ref() else {
        return json_error(StatusCode::NOT_FOUND, "victoria_metrics is not configured");
    };
    let Some(spec) = RangeSpec::parse(query.range.as_deref()) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid range; expected 1h, 6h or 24h");
    };

    if state.instances.is_empty() {
        return json_response(
            StatusCode::OK,
            &serde_json::to_value(OverviewMetricsResponse {
                range: spec.label,
                step_secs: spec.step_secs,
                timestamps: Vec::new(),
                clusters: Vec::new(),
                standalone: Vec::new(),
            })
            .unwrap_or_default(),
        );
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let end_ts = now_secs - (now_secs % spec.step_secs);
    let start_ts = end_ts - spec.window_secs;
    let timestamps = build_grid(start_ts, end_ts, spec.step_secs);
    let instance_regex = build_instance_regex(&state.instances);

    let ((resolved_clusters, standalone_instances), vm_result) = tokio::join!(
        resolve_clusters_and_standalone(&state),
        query_all_metrics(&state.backend, vm, &instance_regex, &timestamps, spec),
    );

    let metrics_map = match vm_result {
        Ok(map) => map,
        Err(error) => {
            tracing::warn!(%error, range = spec.label, "victoria_metrics overview query failed");
            return json_error(StatusCode::BAD_GATEWAY, "VictoriaMetrics query failed");
        },
    };

    let clusters = resolved_clusters
        .into_iter()
        .map(|cluster| ClusterLoadGroup {
            name: cluster.name,
            source: cluster.source,
            nodes: cluster
                .members
                .iter()
                .map(|inst| build_node_series(inst, &timestamps, &metrics_map))
                .collect(),
        })
        .collect();

    let standalone = standalone_instances
        .iter()
        .map(|inst| build_node_series(inst, &timestamps, &metrics_map))
        .collect();

    let payload = OverviewMetricsResponse {
        range: spec.label,
        step_secs: spec.step_secs,
        timestamps,
        clusters,
        standalone,
    };
    json_response(StatusCode::OK, &serde_json::to_value(payload).unwrap_or_default())
}

fn build_grid(start_ts: i64, end_ts: i64, step_secs: i64) -> Vec<i64> {
    let count = ((end_ts - start_ts) / step_secs).max(0) as usize + 1;
    (0..count).map(|i| start_ts + (i as i64) * step_secs).collect()
}

fn escape_promql_regex_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str(r"\\\\"),
            '"' => out.push_str(r#"\""#),
            '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' => {
                out.push_str(r"\\");
                out.push(ch);
            },
            _ => out.push(ch),
        }
    }
    out
}

fn build_instance_regex(instances: &[InstanceConfig]) -> String {
    let mut seen = HashSet::new();
    let mut escaped = Vec::with_capacity(instances.len());
    for inst in instances {
        let label = inst.metrics_instance_label();
        if seen.insert(label) {
            escaped.push(escape_promql_regex_literal(label));
        }
    }
    format!("^(?:{})$", escaped.join("|"))
}

struct MetricMatrix {
    /// Per `instance` label aligned series of length `timestamps.len()`.
    series: HashMap<String, Vec<f64>>,
    /// Instances that returned at least one finite sample.
    present: HashSet<String>,
}

async fn query_all_metrics(
    backend: &Backend,
    vm: &VictoriaMetricsConfig,
    instance_regex: &str,
    timestamps: &[i64],
    spec: RangeSpec,
) -> Result<HashMap<MetricKind, MetricMatrix>> {
    let start_ts = *timestamps.first().unwrap_or(&0);
    let end_ts = *timestamps.last().unwrap_or(&0);

    let mut join_set = JoinSet::new();
    for kind in ALL_METRICS {
        let backend = backend.clone_handle();
        let vm = vm.clone();
        let promql = kind.promql(instance_regex, spec.rate_window);
        let grid = timestamps.to_vec();
        let step_secs = spec.step_secs;
        join_set.spawn(async move {
            let matrix =
                fetch_metric(&backend, &vm, &promql, start_ts, end_ts, step_secs, &grid).await?;
            Ok::<_, anyhow::Error>((kind, matrix))
        });
    }

    let mut out = HashMap::with_capacity(ALL_METRICS.len());
    while let Some(joined) = join_set.join_next().await {
        let (kind, matrix) = joined.context("VictoriaMetrics query task panicked")??;
        out.insert(kind, matrix);
    }
    Ok(out)
}

async fn fetch_metric(
    backend: &Backend,
    vm: &VictoriaMetricsConfig,
    promql: &str,
    start_ts: i64,
    end_ts: i64,
    step_secs: i64,
    timestamps: &[i64],
) -> Result<MetricMatrix> {
    let qs = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("query", promql)
        .append_pair("start", &start_ts.to_string())
        .append_pair("end", &end_ts.to_string())
        .append_pair("step", &format!("{step_secs}s"))
        .finish();
    let path = format!("/api/v1/query_range?{qs}");

    let resp = backend
        .request_url("victoria_metrics", &vm.url, vm.token.as_deref(), Method::GET, &path, None)
        .await?;
    if !resp.status.is_success() {
        bail!("VictoriaMetrics returned HTTP {}", resp.status);
    }

    let parsed: PromQueryRangeResponse =
        serde_json::from_slice(&resp.body).context("invalid VictoriaMetrics JSON response")?;
    if parsed.status != "success" {
        let detail = parsed.error.unwrap_or_else(|| "unknown error".to_string());
        bail!("VictoriaMetrics status={}: {detail}", parsed.status);
    }

    let mut series = HashMap::new();
    let mut present = HashSet::new();
    let len = timestamps.len();
    let half_step = step_secs / 2;

    if let Some(data) = parsed.data {
        for item in data.result {
            let Some(instance) = item.metric.get("instance").cloned() else {
                continue;
            };
            let buf = series.entry(instance.clone()).or_insert_with(|| vec![0.0; len]);
            for (raw_ts, raw_val) in item.values {
                let Ok(val) = raw_val.parse::<f64>() else {
                    continue;
                };
                if !val.is_finite() {
                    continue;
                }
                let ts = raw_ts.round() as i64;
                if let Some(idx) = align_timestamp(timestamps, ts, step_secs, half_step) {
                    buf[idx] = val.max(0.0);
                    present.insert(instance.clone());
                }
            }
        }
    }

    Ok(MetricMatrix { series, present })
}

fn align_timestamp(timestamps: &[i64], ts: i64, step_secs: i64, half_step: i64) -> Option<usize> {
    let first = *timestamps.first()?;
    let last = *timestamps.last()?;
    if ts < first - half_step || ts > last + half_step {
        return None;
    }
    let idx = ((ts - first + half_step) / step_secs) as usize;
    if idx < timestamps.len() && (timestamps[idx] - ts).abs() <= half_step {
        Some(idx)
    } else {
        None
    }
}

fn build_node_series(
    inst: &InstanceConfig,
    timestamps: &[i64],
    metrics_map: &HashMap<MetricKind, MetricMatrix>,
) -> NodeLoadSeries {
    let label = inst.metrics_instance_label();
    let len = timestamps.len();

    let extract = |kind: MetricKind| -> (Vec<f64>, bool) {
        match metrics_map.get(&kind) {
            Some(matrix) => (
                matrix.series.get(label).cloned().unwrap_or_else(|| vec![0.0; len]),
                matrix.present.contains(label),
            ),
            None => (vec![0.0; len], false),
        }
    };

    let (tcp_bps, p_tcp) = extract(MetricKind::TcpBps);
    let (udp_bps, p_udp) = extract(MetricKind::UdpBps);
    let (sessions, p_sess) = extract(MetricKind::Sessions);
    let (mesh_sessions, p_mesh) = extract(MetricKind::MeshSessions);
    let (udp_nat, p_nat) = extract(MetricKind::UdpNat);
    let (rss_bytes, p_rss) = extract(MetricKind::RssBytes);
    let (heap_bytes, p_heap) = extract(MetricKind::HeapBytes);

    let throughput_bps = tcp_bps.iter().zip(&udp_bps).map(|(t, u)| t + u).collect();
    let online = p_tcp || p_udp || p_sess || p_mesh || p_nat || p_rss || p_heap;

    NodeLoadSeries {
        name: inst.name.clone(),
        metrics_instance: label.to_string(),
        online,
        throughput_bps,
        tcp_bps,
        udp_bps,
        sessions,
        mesh_sessions,
        udp_nat,
        rss_bytes,
        heap_bytes,
    }
}

#[cfg(test)]
#[path = "tests/overview.rs"]
mod tests;
