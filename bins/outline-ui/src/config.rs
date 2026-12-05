//! Configuration for the UI service.
//!
//! Deliberately its own file rather than a slice of a data-plane config: this
//! process has no uplinks, no listeners and no users of its own. It knows only
//! where to listen, how to authenticate a browser, and which control APIs to
//! aggregate.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::Deserialize;

/// Default seconds between browser refreshes; mirrors the value both dashboards
/// shipped with.
const DEFAULT_REFRESH_INTERVAL_SECS: u64 = 5;
/// Default per-request timeout when talking to an instance control API.
const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 10;

#[derive(Clone)]
pub struct UiConfig {
    pub listen: SocketAddr,
    /// Guards the listener itself. Mandatory: see `tests/config.rs`.
    pub token: String,
    pub request_timeout_secs: u64,
    pub refresh_interval_secs: u64,
    pub allowed_hosts: Vec<String>,
    pub ws: Vec<InstanceConfig>,
    pub ss: Vec<InstanceConfig>,
    pub ss_clusters: Vec<ClusterConfig>,
    pub victoria_metrics: Option<VictoriaMetricsConfig>,
}

#[derive(Clone)]
pub struct VictoriaMetricsConfig {
    pub url: String,
    pub token: Option<String>,
}

#[derive(Clone)]
pub struct InstanceConfig {
    pub name: String,
    pub control_url: String,
    pub token: String,
    pub public_host: Option<String>,
    pub mesh_addr: Option<String>,
    pub metrics_instance: Option<String>,
}

impl InstanceConfig {
    /// Returns the `instance` label expected in VictoriaMetrics for this node.
    pub fn metrics_instance_label(&self) -> &str {
        self.metrics_instance.as_deref().unwrap_or(&self.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClusterConfig {
    pub name: String,
    pub members: Vec<String>,
    pub subscription_nodes: Vec<String>,
}

// Both `Debug` impls are hand-written so a `{:?}` of the config can never put
// a token in a log.
impl std::fmt::Debug for UiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UiConfig")
            .field("listen", &self.listen)
            .field("token", &"<redacted>")
            .field("request_timeout_secs", &self.request_timeout_secs)
            .field("refresh_interval_secs", &self.refresh_interval_secs)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("ws", &self.ws)
            .field("ss", &self.ss)
            .field("ss_clusters", &self.ss_clusters)
            .field("victoria_metrics", &self.victoria_metrics)
            .finish()
    }
}

impl std::fmt::Debug for VictoriaMetricsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VictoriaMetricsConfig")
            .field("url", &self.url)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl std::fmt::Debug for InstanceConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstanceConfig")
            .field("name", &self.name)
            .field("control_url", &self.control_url)
            .field("token", &"<redacted>")
            .field("public_host", &self.public_host)
            .field("mesh_addr", &self.mesh_addr)
            .field("metrics_instance", &self.metrics_instance)
            .finish()
    }
}

#[derive(Deserialize)]
struct FileConfig {
    server: ServerSection,
    #[serde(default)]
    ws: TreeSection,
    #[serde(default)]
    ss: SsTreeSection,
    #[serde(default)]
    victoria_metrics: Option<VictoriaMetricsSection>,
}

#[derive(Deserialize)]
struct VictoriaMetricsSection {
    url: String,
    token: Option<String>,
    token_file: Option<PathBuf>,
}

#[derive(Deserialize)]
struct ServerSection {
    listen: SocketAddr,
    token: Option<String>,
    token_file: Option<PathBuf>,
    request_timeout_secs: Option<u64>,
    refresh_interval_secs: Option<u64>,
    #[serde(default)]
    allowed_hosts: Vec<String>,
}

#[derive(Deserialize, Default)]
struct TreeSection {
    #[serde(default)]
    instances: Vec<InstanceSection>,
}

#[derive(Deserialize, Default)]
struct SsTreeSection {
    #[serde(default)]
    instances: Vec<InstanceSection>,
    #[serde(default)]
    clusters: Vec<ClusterSection>,
}

#[derive(Deserialize)]
struct InstanceSection {
    name: String,
    control_url: String,
    token: Option<String>,
    token_file: Option<PathBuf>,
    public_host: Option<String>,
    mesh_addr: Option<String>,
    metrics_instance: Option<String>,
}

#[derive(Deserialize)]
struct ClusterSection {
    name: String,
    #[serde(default)]
    members: Vec<String>,
    #[serde(default)]
    subscription_nodes: Vec<String>,
}

/// Reads a secret from either the literal or the file form. Trailing whitespace
/// is stripped: secret mounts and `echo` both add a newline, and carrying it
/// into an `Authorization` header turns every request into an unexplainable 401.
fn resolve_secret(
    literal: Option<String>,
    file: Option<PathBuf>,
    what: &str,
) -> Result<Option<String>> {
    match (literal, file) {
        (Some(_), Some(_)) => bail!("{what}: set either token or token_file, not both"),
        (Some(value), None) => {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                bail!("{what}: token must not be empty");
            }
            Ok(Some(trimmed.to_string()))
        },
        (None, Some(path)) => {
            let raw = std::fs::read_to_string(&path)
                .with_context(|| format!("{what}: failed to read {}", path.display()))?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                bail!("{what}: token file {} is empty", path.display());
            }
            Ok(Some(trimmed.to_string()))
        },
        (None, None) => Ok(None),
    }
}

impl UiConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config {}", path.display()))?;
        let file: FileConfig =
            toml::from_str(&raw).with_context(|| format!("invalid config {}", path.display()))?;

        let token = resolve_secret(file.server.token, file.server.token_file, "[server]")?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "[server]: token or token_file is required — this listener grants every \
                         configured instance token to whoever reaches it"
                )
            })?;

        let convert = |instances: Vec<InstanceSection>,
                       label: &str|
         -> Result<Vec<InstanceConfig>> {
            let mut seen_names = HashSet::new();
            instances
                .into_iter()
                .map(|i| {
                    let name = i.name.trim().to_string();
                    if name.is_empty() {
                        bail!("[[{label}.instances]]: name must not be empty");
                    }
                    if !seen_names.insert(name.clone()) {
                        bail!("[[{label}.instances]]: duplicate instance name {name:?}");
                    }
                    let what = format!("[[{label}.instances]] {name}");
                    let token = resolve_secret(i.token, i.token_file, &what)?.ok_or_else(|| {
                        anyhow::anyhow!("{what}: token or token_file is required")
                    })?;
                    let normalize_opt = |raw: Option<String>| -> Option<String> {
                        raw.and_then(|s| {
                            let t = s.trim().to_string();
                            (!t.is_empty()).then_some(t)
                        })
                    };
                    Ok(InstanceConfig {
                        name,
                        control_url: i.control_url,
                        token,
                        public_host: normalize_opt(i.public_host),
                        mesh_addr: normalize_opt(i.mesh_addr),
                        metrics_instance: normalize_opt(i.metrics_instance),
                    })
                })
                .collect()
        };

        let ss_instances = convert(file.ss.instances, "ss")?;
        let ss_instance_names: HashSet<&str> =
            ss_instances.iter().map(|i| i.name.as_str()).collect();
        let ss_clusters = parse_ss_clusters(file.ss.clusters, &ss_instance_names)?;
        let victoria_metrics = parse_victoria_metrics(file.victoria_metrics)?;

        Ok(Self {
            listen: file.server.listen,
            token,
            request_timeout_secs: file
                .server
                .request_timeout_secs
                .unwrap_or(DEFAULT_REQUEST_TIMEOUT_SECS),
            refresh_interval_secs: file
                .server
                .refresh_interval_secs
                .unwrap_or(DEFAULT_REFRESH_INTERVAL_SECS),
            allowed_hosts: file.server.allowed_hosts,
            ws: convert(file.ws.instances, "ws")?,
            ss: ss_instances,
            ss_clusters,
            victoria_metrics,
        })
    }
}

fn parse_victoria_metrics(
    section: Option<VictoriaMetricsSection>,
) -> Result<Option<VictoriaMetricsConfig>> {
    let Some(vm) = section else {
        return Ok(None);
    };
    let raw_url = vm.url.trim().to_string();
    if raw_url.is_empty() {
        bail!("[victoria_metrics]: url must not be empty");
    }
    let parsed =
        url::Url::parse(&raw_url).with_context(|| "[victoria_metrics]: invalid url".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("[victoria_metrics]: url scheme must be http:// or https://");
    }
    if parsed.host_str().is_none() {
        bail!("[victoria_metrics]: url must have a host");
    }
    let token = resolve_secret(vm.token, vm.token_file, "[victoria_metrics]")?;
    Ok(Some(VictoriaMetricsConfig { url: raw_url, token }))
}

fn parse_ss_clusters(
    sections: Vec<ClusterSection>,
    known_instances: &HashSet<&str>,
) -> Result<Vec<ClusterConfig>> {
    let mut cluster_names = HashSet::new();
    let mut claimed_members = HashSet::new();
    let mut out = Vec::with_capacity(sections.len());

    for raw in sections {
        let name = raw.name.trim().to_string();
        if name.is_empty() {
            bail!("[[ss.clusters]]: name must not be empty");
        }
        if name
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '/' || c == '\\')
        {
            bail!("[[ss.clusters]] {name:?}: name must not contain whitespace or '/'");
        }
        if !cluster_names.insert(name.clone()) {
            bail!("[[ss.clusters]]: duplicate cluster name {name:?}");
        }
        if raw.members.is_empty() {
            bail!("[[ss.clusters]] {name:?}: members must not be empty");
        }

        let mut seen_in_cluster = HashSet::new();
        let mut members = Vec::with_capacity(raw.members.len());
        for member in raw.members {
            let trimmed = member.trim().to_string();
            if trimmed.is_empty() {
                bail!("[[ss.clusters]] {name:?}: member name must not be empty");
            }
            if !known_instances.contains(trimmed.as_str()) {
                bail!(
                    "[[ss.clusters]] {name:?}: unknown member {trimmed:?} (not listed in [[ss.instances]])"
                );
            }
            if !seen_in_cluster.insert(trimmed.clone()) {
                bail!("[[ss.clusters]] {name:?}: duplicate member {trimmed:?}");
            }
            if !claimed_members.insert(trimmed.clone()) {
                bail!(
                    "[[ss.clusters]] {name:?}: instance {trimmed:?} already belongs to another cluster"
                );
            }
            members.push(trimmed);
        }

        let mut subscription_nodes = Vec::with_capacity(raw.subscription_nodes.len());
        for node in raw.subscription_nodes {
            let trimmed = node.trim().to_string();
            if trimmed.is_empty() {
                bail!("[[ss.clusters]] {name:?}: subscription_nodes entries must not be empty");
            }
            subscription_nodes.push(trimmed);
        }

        out.push(ClusterConfig { name, members, subscription_nodes });
    }

    Ok(out)
}

#[cfg(test)]
#[path = "tests/config.rs"]
mod tests;
