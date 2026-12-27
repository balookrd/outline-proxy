use anyhow::{Result, anyhow, bail};

use outline_uplink::{OwfDeviceId, UplinkConfig, UplinkGroupConfig};

use super::super::args::Args;
use super::super::schema::{
    ConfigFile, LoadBalancingSection, OutlineSection, ProbeSection, UplinkGroupSection,
};
use super::balancing::load_balancing_config;
use super::probe::load_probe_config;
use super::uplinks::{cli_uplink_override_requested, load_uplinks, shuffle_wire_chains_per_group};

pub(super) fn load_groups(
    outline: Option<&OutlineSection>,
    file: Option<&ConfigFile>,
    args: &Args,
) -> Result<Vec<UplinkGroupConfig>> {
    let owf_device_id = parse_device_id(
        outline
            .and_then(|o| o.device_id.as_deref())
            .or_else(|| file.and_then(|f| f.device_id.as_deref())),
    )?;
    let group_sections = file.and_then(|f| f.uplink_group.as_ref());
    if group_sections.is_none_or(|v| v.is_empty()) {
        // Legacy single-group path — reuse existing flat-config logic.
        let uplinks = load_uplinks(outline, args)?;
        let probe = load_probe_config(outline.and_then(|o| o.probe.as_ref()))?;
        let load_balancing =
            load_balancing_config(outline.and_then(|o| o.load_balancing.as_ref()))?;
        validate_single_exit_uplinks(super::DEFAULT_GROUP, &load_balancing, &uplinks)?;
        return Ok(vec![UplinkGroupConfig {
            name: super::DEFAULT_GROUP.to_string(),
            uplinks,
            probe,
            load_balancing,
            owf_device_id,
        }]);
    }

    let sections = group_sections.expect("checked above");
    let probe_template = outline.and_then(|o| o.probe.as_ref()).cloned();

    // Each group becomes a distinct `group` label on every uplink-scoped
    // Prometheus metric; unbounded groups would blow up series cardinality
    // (and with it, scrape memory / disk). Cap well above any realistic
    // deployment (10s of groups at most) but below where cardinality harms.
    const MAX_UPLINK_GROUPS: usize = 64;
    if sections.len() > MAX_UPLINK_GROUPS {
        bail!(
            "too many [[uplink_group]] entries ({}); maximum is {MAX_UPLINK_GROUPS} \
             to bound metric label cardinality",
            sections.len()
        );
    }

    // Validate group names. `name_to_index` gives O(1) duplicate detection
    // here and O(1) lookups further down (per-uplink `group` → index),
    // avoiding what would otherwise be a quadratic scan over uplinks×groups.
    let mut names: Vec<String> = Vec::with_capacity(sections.len());
    let mut name_to_index: std::collections::HashMap<String, usize> =
        std::collections::HashMap::with_capacity(sections.len());
    for (index, section) in sections.iter().enumerate() {
        let name = section
            .name
            .clone()
            .ok_or_else(|| anyhow!("[[uplink_group]] entry {} is missing `name`", index + 1))?;
        if name.is_empty() {
            bail!("[[uplink_group]] entry {} has empty name", index + 1);
        }
        if name.eq_ignore_ascii_case(super::DIRECT_TARGET)
            || name.eq_ignore_ascii_case(super::DROP_TARGET)
        {
            bail!("[[uplink_group]].name = \"{name}\" is reserved; pick another name");
        }
        if name_to_index.insert(name.clone(), index).is_some() {
            bail!("duplicate [[uplink_group]] name: {name}");
        }
        names.push(name);
    }

    // Uplinks in new-shape config must live under `outline.uplinks` and carry
    // a `group` field. CLI override still lands everything in the first group
    // (single-uplink CLI convenience).
    if cli_uplink_override_requested(args) {
        bail!(
            "CLI uplink overrides (--tcp-xhttp-url / --password / …) are not supported together \
             with [[uplink_group]]: declare the uplink in `[[uplinks]]` instead"
        );
    }

    let uplink_sections = outline.and_then(|o| o.uplinks.as_ref()).cloned().unwrap_or_default();
    if uplink_sections.is_empty() {
        bail!("[[uplink_group]] declared but no [[uplinks]] provided");
    }

    // Group uplinks by their `group` field.
    let mut buckets: Vec<Vec<UplinkConfig>> = vec![Vec::new(); names.len()];
    for (index, uplink) in uplink_sections.iter().enumerate() {
        let group_name = uplink.group.as_ref().ok_or_else(|| {
            anyhow!(
                "[[uplinks]] entry {} is missing `group` (required when [[uplink_group]] is used)",
                index + 1
            )
        })?;
        let group_index = *name_to_index.get(group_name.as_str()).ok_or_else(|| {
            anyhow!("[[uplinks]] entry {} references unknown group \"{group_name}\"", index + 1)
        })?;
        let resolved: UplinkConfig =
            super::uplinks::ResolvedUplinkInput::from_section(index, uplink, outline).try_into()?;
        buckets[group_index].push(resolved);
    }
    for (name, bucket) in names.iter().zip(&buckets) {
        if bucket.is_empty() {
            bail!("uplink group \"{name}\" has no uplinks assigned");
        }
    }

    // Per-group wire-chain shuffle. The single-group `load_uplinks` path
    // calls `shuffle_wire_chains_per_group` after resolving its uplinks;
    // this new-shape path builds `UplinkConfig`s directly via
    // `ResolvedUplinkInput::try_into`, so without this loop every
    // `shuffle_wires = true` would silently no-op. Each bucket already
    // holds exactly one group, so we feed the bucket's group name as
    // the per-uplink label — the dedup pass keys collisions on that
    // label and groups stay isolated.
    for (name, bucket) in names.iter().zip(buckets.iter_mut()) {
        let labels: Vec<Option<String>> = vec![Some(name.clone()); bucket.len()];
        shuffle_wire_chains_per_group(bucket, &labels);
    }

    // Build each UplinkGroupConfig with merged probe + LB.
    let mut groups = Vec::with_capacity(sections.len());
    for ((section, name), bucket) in sections.iter().zip(names.iter()).zip(buckets) {
        let merged_probe = merge_probe_section(probe_template.as_ref(), section.probe.as_ref());
        let probe = load_probe_config(merged_probe.as_ref())?;
        let load_balancing = load_balancing_config_from_group(section)?;
        validate_single_exit_uplinks(name, &load_balancing, &bucket)?;
        groups.push(UplinkGroupConfig {
            name: name.clone(),
            uplinks: bucket,
            probe,
            load_balancing,
            owf_device_id,
        });
    }

    Ok(groups)
}

fn validate_single_exit_uplinks(
    group_name: &str,
    load_balancing: &outline_uplink::LoadBalancingConfig,
    uplinks: &[UplinkConfig],
) -> Result<()> {
    if load_balancing.single_exit_enabled() && !uplinks.iter().any(|u| u.allow_exit) {
        bail!(
            "uplink group \"{group_name}\": at least one uplink must have allow_exit = true \
             when single_exit is enabled"
        );
    }
    Ok(())
}

fn parse_device_id(raw: Option<&str>) -> Result<Option<OwfDeviceId>> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    let parsed = trimmed
        .parse::<OwfDeviceId>()
        .map_err(|_| anyhow!("invalid `device_id` {s:?}: expected 16 hex characters"))?;
    Ok(Some(parsed))
}

/// Field-by-field merge of a probe template with a per-group override.
/// Sub-tables (ws/http/dns/tcp/tls) are replaced whole-sale — if the group
/// overrides `[uplink_group.probe.http]`, the template's `[probe.http]` is
/// dropped entirely, not merged field-by-field.
pub(super) fn merge_probe_section(
    template: Option<&ProbeSection>,
    override_: Option<&ProbeSection>,
) -> Option<ProbeSection> {
    match (template, override_) {
        (None, None) => None,
        (Some(t), None) => Some(t.clone()),
        (None, Some(o)) => Some(o.clone()),
        (Some(t), Some(o)) => Some(ProbeSection {
            interval_secs: o.interval_secs.or(t.interval_secs),
            timeout_secs: o.timeout_secs.or(t.timeout_secs),
            max_concurrent: o.max_concurrent.or(t.max_concurrent),
            max_dials: o.max_dials.or(t.max_dials),
            min_failures: o.min_failures.or(t.min_failures),
            attempts: o.attempts.or(t.attempts),
            ws: o.ws.clone().or_else(|| t.ws.clone()),
            http: o.http.clone().or_else(|| t.http.clone()),
            dns: o.dns.clone().or_else(|| t.dns.clone()),
            tcp: o.tcp.clone().or_else(|| t.tcp.clone()),
            tls: o.tls.clone().or_else(|| t.tls.clone()),
            skip_when_active: o.skip_when_active.or(t.skip_when_active),
            liveness_interval_secs: o.liveness_interval_secs.or(t.liveness_interval_secs),
            standby_interval_secs: o.standby_interval_secs.or(t.standby_interval_secs),
            endpoint_check: o.endpoint_check.or(t.endpoint_check),
            endpoint_check_timeout_ms: o.endpoint_check_timeout_ms.or(t.endpoint_check_timeout_ms),
        }),
    }
}

/// Adapter: build a `LoadBalancingConfig` from the LB fields embedded in
/// `[[uplink_group]]` (same field names / defaults as legacy
/// `[load_balancing]`).
pub(crate) fn load_balancing_config_from_group(
    section: &UplinkGroupSection,
) -> Result<outline_uplink::LoadBalancingConfig> {
    let shim = LoadBalancingSection {
        mode: section.mode,
        routing_scope: section.routing_scope,
        shared_resume: section.shared_resume,
        single_exit: section.single_exit,
        sticky_ttl_secs: section.sticky_ttl_secs,
        hysteresis_ms: section.hysteresis_ms,
        failure_cooldown_secs: section.failure_cooldown_secs,
        tcp_chunk0_failover_timeout_secs: section.tcp_chunk0_failover_timeout_secs,
        warm_standby_tcp: section.warm_standby_tcp,
        warm_standby_udp: section.warm_standby_udp,
        rtt_ewma_alpha: section.rtt_ewma_alpha,
        rtt_ewma_halflife_secs: section.rtt_ewma_halflife_secs,
        loss_latency_penalty_k: section.loss_latency_penalty_k,
        loss_latency_inflation_max: section.loss_latency_inflation_max,
        loss_sample_interval_secs: section.loss_sample_interval_secs,
        loss_sample_min_packets: section.loss_sample_min_packets,
        loss_ewma_alpha: section.loss_ewma_alpha,
        failure_penalty_ms: section.failure_penalty_ms,
        failure_penalty_max_ms: section.failure_penalty_max_ms,
        failure_penalty_halflife_secs: section.failure_penalty_halflife_secs,
        mode_downgrade_secs: section.mode_downgrade_secs,
        mode_downgrade_max_secs: section.mode_downgrade_max_secs,
        loss_downgrade_ratio: section.loss_downgrade_ratio,
        loss_downgrade_secs: section.loss_downgrade_secs,
        carrier_degraded_failover_secs: section.carrier_degraded_failover_secs,
        loss_failover_ratio: section.loss_failover_ratio,
        loss_failover_secs: section.loss_failover_secs,
        latency_failover_delta_ms: section.latency_failover_delta_ms,
        latency_failover_ratio: section.latency_failover_ratio,
        latency_failover_secs: section.latency_failover_secs,
        runtime_failure_window_secs: section.runtime_failure_window_secs,
        chunk0_failure_window_secs: section.chunk0_failure_window_secs,
        global_udp_strict_health: section.global_udp_strict_health,
        udp_ws_keepalive_secs: section.udp_ws_keepalive_secs,
        tcp_ws_keepalive_secs: section.tcp_ws_keepalive_secs,
        tcp_ws_standby_keepalive_secs: section.tcp_ws_standby_keepalive_secs,
        tcp_active_keepalive_secs: section.tcp_active_keepalive_secs,
        warm_probe_keepalive_secs: section.warm_probe_keepalive_secs,
        auto_failback: section.auto_failback,
        health_weighted_selection: section.health_weighted_selection,
        tun_wire_dial: section.tun_wire_dial,
        health_weight_floor: section.health_weight_floor,
        vless_udp_max_sessions: section.vless_udp_max_sessions,
        vless_udp_session_idle_secs: section.vless_udp_session_idle_secs,
        vless_udp_janitor_interval_secs: section.vless_udp_janitor_interval_secs,
        tcp_mid_session_retry_buffer_bytes: section.tcp_mid_session_retry_buffer_bytes,
        tcp_mid_session_retry_budget: section.tcp_mid_session_retry_budget,
        tcp_mid_session_retry_overflow_policy: section.tcp_mid_session_retry_overflow_policy,
        tcp_mid_session_retry_consume_timeout_secs: section
            .tcp_mid_session_retry_consume_timeout_secs,
        tcp_symmetric_replay_enabled: section.tcp_symmetric_replay_enabled,
        tcp_symmetric_replay_max_bytes: section.tcp_symmetric_replay_max_bytes,
        tun_suppress_icmp_reply_when_down: section.tun_suppress_icmp_reply_when_down,
        tun_icmp_liveness_window_secs: section.tun_icmp_liveness_window_secs,
        bypass_when_down: section.bypass_when_down,
        reselect_at: section.reselect_at.clone(),
        reselect_interval: section.reselect_interval.clone(),
        reselect_sync: section.reselect_sync,
    };
    load_balancing_config(Some(&shim))
}
