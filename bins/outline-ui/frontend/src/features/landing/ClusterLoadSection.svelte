<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import ErrorBanner from '../../components/layout/ErrorBanner.svelte';
  import { getOverviewMetrics } from '../../lib/api';
  import type {
    NodeLoadSeries,
    OverviewMetricKind,
    OverviewMetricsRange,
    OverviewMetricsResponse,
  } from '../../lib/types';

  let { refreshIntervalSecs = 5 }: { refreshIntervalSecs?: number } = $props();

  const SERIES_COLORS = ['var(--series-1)', 'var(--series-2)', 'var(--series-3)', 'var(--series-4)'];
  const SVG_W = 420;
  const SVG_H = 144;
  const PAD_L = 40;
  const PAD_R = 8;
  const PAD_T = 10;
  const PAD_B = 20;
  const PLOT_W = SVG_W - PAD_L - PAD_R;
  const PLOT_H = SVG_H - PAD_T - PAD_B;

  let metric = $state<OverviewMetricKind>('throughput');
  let range = $state<OverviewMetricsRange>('1h');
  let showStandalone = $state(false);
  let data = $state<OverviewMetricsResponse | null>(null);
  let error = $state<string | null>(null);
  let loading = $state(false);
  let isolatedByGroup = $state<Record<string, string | null>>({});
  let hoveredByGroup = $state<Record<string, number | null>>({});

  let alive = false;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let requestSeq = 0;

  const pollMs = $derived(Math.max(15_000, refreshIntervalSecs * 1000));

  function scheduleNext() {
    if (timer) clearTimeout(timer);
    if (!alive) return;
    timer = setTimeout(() => void fetchNow(range), pollMs);
  }

  async function fetchNow(targetRange: OverviewMetricsRange) {
    if (typeof document !== 'undefined' && document.hidden) {
      scheduleNext();
      return;
    }
    const seq = ++requestSeq;
    loading = true;
    try {
      const res = await getOverviewMetrics(targetRange);
      if (!alive || seq !== requestSeq) return;
      data = res;
      error = null;
    } catch (e) {
      if (!alive || seq !== requestSeq) return;
      error = e instanceof Error ? e.message : String(e);
    } finally {
      if (alive && seq === requestSeq) {
        loading = false;
        scheduleNext();
      }
    }
  }

  function selectRange(next: OverviewMetricsRange) {
    if (range === next) return;
    range = next;
    hoveredByGroup = {};
    void fetchNow(next);
  }

  onMount(() => {
    alive = true;
    void fetchNow(range);
  });

  onDestroy(() => {
    alive = false;
    if (timer) clearTimeout(timer);
    timer = null;
  });

  interface DisplayGroup {
    key: string;
    title: string;
    kind: 'cluster' | 'standalone';
    source: 'config' | 'discovered' | 'standalone';
    nodes: NodeLoadSeries[];
  }

  const groups = $derived.by<DisplayGroup[]>(() => {
    if (!data) return [];
    const list: DisplayGroup[] = data.clusters.map((c) => ({
      key: `cluster:${c.name}`,
      title: `Cluster: ${c.name}`,
      kind: 'cluster',
      source: c.source,
      nodes: c.nodes,
    }));
    if (showStandalone && data.standalone.length > 0) {
      list.push({
        key: '__standalone__',
        title: 'Standalone nodes',
        kind: 'standalone',
        source: 'standalone',
        nodes: data.standalone,
      });
    }
    return list;
  });

  const fleetStats = $derived.by(() => {
    if (!data) return null;
    const allNodes = groups.flatMap((g) => g.nodes);
    const tsLen = data.timestamps.length;
    const totalNodes = allNodes.length;
    const onlineNodes = allNodes.filter((n) => n.online).length;
    const throughputNow = allNodes.reduce((sum, n) => sum + lastVal(n.throughput_bps), 0);
    let throughputPeak = 0;
    for (let i = 0; i < tsLen; i++) {
      let row = 0;
      for (const n of allNodes) row += n.throughput_bps[i] ?? 0;
      if (row > throughputPeak) throughputPeak = row;
    }
    const sessionsNow = allNodes.reduce((sum, n) => sum + lastVal(n.sessions), 0);
    const meshNow = allNodes.reduce((sum, n) => sum + lastVal(n.mesh_sessions), 0);
    const natNow = allNodes.reduce((sum, n) => sum + lastVal(n.udp_nat), 0);
    const rssNow = allNodes.reduce((sum, n) => sum + lastVal(n.rss_bytes), 0);
    const heapNow = allNodes.reduce((sum, n) => sum + lastVal(n.heap_bytes), 0);
    return {
      clusterCount: data.clusters.length,
      totalNodes,
      onlineNodes,
      throughputNow,
      throughputPeak,
      sessionsNow,
      meshNow,
      natNow,
      rssNow,
      heapNow,
    };
  });

  function nodeColor(idx: number): string {
    return SERIES_COLORS[idx % SERIES_COLORS.length];
  }

  function seriesValues(node: NodeLoadSeries, m: OverviewMetricKind): number[] {
    if (m === 'throughput') return node.throughput_bps;
    if (m === 'sessions') return node.sessions;
    return node.rss_bytes;
  }

  function lastVal(arr: number[]): number {
    return arr.length ? arr[arr.length - 1] : 0;
  }

  function peakVal(arr: number[]): number {
    if (!arr.length) return 0;
    let max = 0;
    for (const v of arr) {
      if (v > max) max = v;
    }
    return max;
  }

  function formatBps(bps: number): string {
    if (bps >= 1e9) return `${(bps / 1e9).toFixed(2)} Gbps`;
    if (bps >= 1e6) return `${(bps / 1e6).toFixed(1)} Mbps`;
    if (bps >= 1e3) return `${(bps / 1e3).toFixed(1)} Kbps`;
    return `${Math.round(bps)} bps`;
  }

  function formatBytesMiB(bytes: number): string {
    const mib = bytes / (1024 * 1024);
    if (mib >= 1024) return `${(mib / 1024).toFixed(2)} GiB`;
    return `${mib.toFixed(1)} MiB`;
  }

  function formatMetricValue(m: OverviewMetricKind, v: number): string {
    if (m === 'throughput') return formatBps(v);
    if (m === 'sessions') return `${Math.round(v)} sess`;
    return formatBytesMiB(v);
  }

  function formatAxisTick(m: OverviewMetricKind, v: number, maxY: number): string {
    if (m === 'sessions') return `${Math.round(v)}`;
    if (m === 'memory') {
      const mib = v / (1024 * 1024);
      return `${Math.round(mib)}Mi`;
    }
    if (maxY >= 1e9) return `${(v / 1e9).toFixed(1)}G`;
    if (maxY >= 1e6) return `${Math.round(v / 1e6)}M`;
    if (maxY >= 1e3) return `${Math.round(v / 1e3)}K`;
    return `${Math.round(v)}`;
  }

  function formatTime(unixSecs: number): string {
    const d = new Date(unixSecs * 1000);
    return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  }

  function niceMax(val: number): number {
    if (val <= 0) return 10;
    const exp = Math.pow(10, Math.floor(Math.log10(val)));
    const f = val / exp;
    const nice =
      f <= 1.2 ? 1.2 : f <= 1.5 ? 1.5 : f <= 2 ? 2 : f <= 3 ? 3 : f <= 5 ? 5 : f <= 8 ? 8 : 10;
    return nice * exp;
  }

  function computeMaxY(nodes: NodeLoadSeries[], isolated: string | null, m: OverviewMetricKind): number {
    let rawMax = 0;
    for (const n of nodes) {
      if (isolated && n.name !== isolated) continue;
      for (const v of seriesValues(n, m)) {
        if (v > rawMax) rawMax = v;
      }
    }
    if (m === 'throughput') return niceMax(Math.max(rawMax * 1.1, 1_000_000));
    if (m === 'memory') return niceMax(Math.max(rawMax * 1.1, 16 * 1024 * 1024));
    return niceMax(Math.max(rawMax * 1.1, 10));
  }

  function buildSmoothPath(coords: Array<{ x: number; y: number }>): string {
    if (coords.length < 2) return '';
    let d = `M ${coords[0].x.toFixed(1)} ${coords[0].y.toFixed(1)}`;
    for (let i = 0; i < coords.length - 1; i++) {
      const p0 = coords[i];
      const p1 = coords[i + 1];
      const cx = ((p0.x + p1.x) / 2).toFixed(1);
      d += ` C ${cx} ${p0.y.toFixed(1)}, ${cx} ${p1.y.toFixed(1)}, ${p1.x.toFixed(1)} ${p1.y.toFixed(1)}`;
    }
    return d;
  }

  function xFor(idx: number, len: number): number {
    if (len <= 1) return PAD_L;
    return PAD_L + (idx / (len - 1)) * PLOT_W;
  }

  function yFor(val: number, maxY: number): number {
    if (maxY <= 0) return PAD_T + PLOT_H;
    const clamped = Math.max(0, Math.min(val, maxY));
    return PAD_T + PLOT_H - (clamped / maxY) * PLOT_H;
  }

  function clusterNowSum(nodes: NodeLoadSeries[], m: OverviewMetricKind): number {
    let sum = 0;
    for (const n of nodes) sum += lastVal(seriesValues(n, m));
    return sum;
  }

  function clusterPeakSum(nodes: NodeLoadSeries[], len: number, m: OverviewMetricKind): number {
    let peak = 0;
    for (let i = 0; i < len; i++) {
      let row = 0;
      for (const n of nodes) row += seriesValues(n, m)[i] ?? 0;
      if (row > peak) peak = row;
    }
    return peak;
  }

  function toggleIsolate(groupKey: string, nodeName: string) {
    isolatedByGroup = {
      ...isolatedByGroup,
      [groupKey]: isolatedByGroup[groupKey] === nodeName ? null : nodeName,
    };
  }

  function handleChartMove(e: MouseEvent, groupKey: string, len: number) {
    if (len < 2) return;
    const svg = e.currentTarget as SVGSVGElement;
    const rect = svg.getBoundingClientRect();
    if (!rect.width) return;
    const relX = ((e.clientX - rect.left) / rect.width) * SVG_W;
    const ratio = Math.max(0, Math.min(1, (relX - PAD_L) / PLOT_W));
    const idx = Math.round(ratio * (len - 1));
    hoveredByGroup = { ...hoveredByGroup, [groupKey]: idx };
  }

  function handleChartLeave(groupKey: string) {
    hoveredByGroup = { ...hoveredByGroup, [groupKey]: null };
  }
</script>

<div class="load-section" id="cluster-load-section">
  {#if fleetStats && fleetStats.totalNodes > 0}
    <div class="fleet-kpis" aria-label="Fleet summary">
      <div class="fkpi">
        <div class="fkpi-label">Fleet throughput</div>
        <div class="fkpi-val mono">{formatBps(fleetStats.throughputNow)}</div>
        <div class="fkpi-sub mono">Peak ({data?.range ?? range}): {formatBps(fleetStats.throughputPeak)}</div>
      </div>
      <div class="fkpi">
        <div class="fkpi-label">Active sessions</div>
        <div class="fkpi-val mono">{Math.round(fleetStats.sessionsNow)}</div>
        <div class="fkpi-sub mono">{Math.round(fleetStats.meshNow)} mesh · {Math.round(fleetStats.natNow)} UDP NAT</div>
      </div>
      <div class="fkpi">
        <div class="fkpi-label">Cluster health</div>
        <div
          class="fkpi-val mono"
          class:good={fleetStats.onlineNodes === fleetStats.totalNodes}
          class:warn={fleetStats.onlineNodes < fleetStats.totalNodes}
        >
          {fleetStats.onlineNodes}/{fleetStats.totalNodes} online
        </div>
        <div class="fkpi-sub">
          {fleetStats.clusterCount} {fleetStats.clusterCount === 1 ? 'cluster' : 'clusters'} reporting
        </div>
      </div>
      <div class="fkpi">
        <div class="fkpi-label">Process memory (RSS)</div>
        <div class="fkpi-val mono">{formatBytesMiB(fleetStats.rssNow)}</div>
        <div class="fkpi-sub mono">jemalloc heap: {formatBytesMiB(fleetStats.heapNow)}</div>
      </div>
    </div>
  {/if}

  <div class="load-head">
    <div class="load-title-wrap">
      <h2>Cluster load</h2>
      <span class="chip info mono" title="Time series source">VictoriaMetrics</span>
      {#if loading && !data}
        <span class="chip">Loading…</span>
      {/if}
    </div>
    <div class="load-controls">
      <div class="seg" role="group" aria-label="Metric">
        <button
          type="button"
          class:active={metric === 'throughput'}
          onclick={() => (metric = 'throughput')}
        >
          Throughput
        </button>
        <button
          type="button"
          class:active={metric === 'sessions'}
          onclick={() => (metric = 'sessions')}
        >
          Active sessions
        </button>
        <button
          type="button"
          class:active={metric === 'memory'}
          onclick={() => (metric = 'memory')}
        >
          Memory (RSS / Heap)
        </button>
      </div>
      <div class="seg" role="group" aria-label="Time range">
        <button type="button" class:active={range === '1h'} onclick={() => selectRange('1h')}>1h</button>
        <button type="button" class:active={range === '6h'} onclick={() => selectRange('6h')}>6h</button>
        <button type="button" class:active={range === '24h'} onclick={() => selectRange('24h')}>24h</button>
      </div>
      {#if (data?.standalone.length ?? 0) > 0}
        <label class="toggle-pill" class:on={showStandalone}>
          <input type="checkbox" bind:checked={showStandalone} />
          <span>Show standalone nodes</span>
        </label>
      {/if}
    </div>
  </div>

  <ErrorBanner message={error} />

  {#if data && groups.length > 0}
    {@const timestamps = data.timestamps}
    {@const tsLen = timestamps.length}
    <div class="v1-grid">
      {#each groups as group, groupIdx (group.key)}
        {@const isolated = isolatedByGroup[group.key] ?? null}
        {@const hoverIdx = hoveredByGroup[group.key] ?? null}
        {@const onlineCount = group.nodes.filter((n) => n.online).length}
        {@const maxY = computeMaxY(group.nodes, isolated, metric)}
        {@const nowTotal = clusterNowSum(group.nodes, metric)}
        {@const peakTotal = clusterPeakSum(group.nodes, tsLen, metric)}
        <div class="cluster-card" data-cluster-card={group.key}>
          <div class="cc-head">
            <div class="cc-head-top">
              <div class="cc-title" title={group.title}>
                <span class="cc-title-text">{group.title}</span>
                {#if group.source === 'discovered'}
                  <span class="chip" style="font-size:10px;padding:1px 6px">auto</span>
                {/if}
              </div>
              {#if group.kind === 'standalone'}
                <span class="chip">standalone</span>
              {:else}
                <span
                  class="chip"
                  class:ok={onlineCount === group.nodes.length && group.nodes.length > 0}
                  class:warn={onlineCount < group.nodes.length}
                >
                  <span class="d"></span>
                  {onlineCount}/{group.nodes.length} online
                </span>
              {/if}
            </div>
            <div class="cc-metrics-row">
              <span class="cc-now mono">{formatMetricValue(metric, nowTotal)}</span>
              <span class="cc-peak mono">Peak ({data.range}): {formatMetricValue(metric, peakTotal)}</span>
            </div>
          </div>

          <div class="chart-box">
            {#if tsLen < 2}
              <div class="empty" style="padding:24px 12px">
                No metric samples available for this range yet.
              </div>
            {:else}
              <svg
                class="chart-svg"
                viewBox="0 0 {SVG_W} {SVG_H}"
                role="img"
                aria-label="{group.title} {metric} chart"
                onmousemove={(e) => handleChartMove(e, group.key, tsLen)}
                onmouseleave={() => handleChartLeave(group.key)}
              >
                <defs>
                  {#each group.nodes as node, nodeIdx (node.name)}
                    <linearGradient id="ov-grad-{groupIdx}-{nodeIdx}" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="0%" stop-color={nodeColor(nodeIdx)} stop-opacity="0.11" />
                      <stop offset="100%" stop-color={nodeColor(nodeIdx)} stop-opacity="0.00" />
                    </linearGradient>
                  {/each}
                </defs>

                {#each [0, maxY * 0.5, maxY] as tick}
                  {@const y = yFor(tick, maxY)}
                  <line class="grid-line" x1={PAD_L} y1={y} x2={SVG_W - PAD_R} y2={y} />
                  <text class="axis-label" x={PAD_L - 6} y={y + 3} text-anchor="end">
                    {formatAxisTick(metric, tick, maxY)}
                  </text>
                {/each}

                {#each [0, Math.floor((tsLen - 1) / 2), tsLen - 1] as xIdx, pos}
                  <text
                    class="axis-label"
                    x={xFor(xIdx, tsLen)}
                    y={SVG_H - 4}
                    text-anchor={pos === 0 ? 'start' : pos === 2 ? 'end' : 'middle'}
                  >
                    {formatTime(timestamps[xIdx])}
                  </text>
                {/each}

                {#each group.nodes as node, nodeIdx (node.name)}
                  {@const vals = seriesValues(node, metric)}
                  {@const coords = vals.map((v, i) => ({ x: xFor(i, tsLen), y: yFor(v, maxY) }))}
                  {@const pathD = buildSmoothPath(coords)}
                  {@const areaD = coords.length
                    ? `${pathD} L ${coords[coords.length - 1].x.toFixed(1)} ${(PAD_T + PLOT_H).toFixed(1)} L ${coords[0].x.toFixed(1)} ${(PAD_T + PLOT_H).toFixed(1)} Z`
                    : ''}
                  {@const isDim = isolated !== null && isolated !== node.name}
                  <g style:opacity={isDim ? 0.14 : 1}>
                    {#if areaD}
                      <path d={areaD} fill="url(#ov-grad-{groupIdx}-{nodeIdx})" />
                      <path
                        d={pathD}
                        fill="none"
                        stroke={nodeColor(nodeIdx)}
                        stroke-width="1.25"
                        vector-effect="non-scaling-stroke"
                        stroke-linecap="round"
                        stroke-dasharray={nodeIdx % 2 === 1 ? '4 3' : undefined}
                      />
                    {/if}
                  </g>
                {/each}

                {#if hoverIdx !== null && hoverIdx >= 0 && hoverIdx < tsLen}
                  {@const hx = xFor(hoverIdx, tsLen)}
                  <line class="crosshair-line" x1={hx} y1={PAD_T} x2={hx} y2={PAD_T + PLOT_H} />
                  {#each group.nodes as node, nodeIdx (node.name)}
                    {@const v = seriesValues(node, metric)[hoverIdx] ?? 0}
                    <circle
                      cx={hx}
                      cy={yFor(v, maxY)}
                      r="3"
                      fill={nodeColor(nodeIdx)}
                      stroke="var(--surface)"
                      stroke-width="1.25"
                    />
                  {/each}
                {/if}
              </svg>

              {#if hoverIdx !== null && hoverIdx >= 0 && hoverIdx < tsLen}
                <div
                  class="chart-tooltip"
                  class:align-left={hoverIdx > tsLen / 2}
                  class:align-right={hoverIdx <= tsLen / 2}
                >
                  <div class="ct-time">
                    <span>{formatTime(timestamps[hoverIdx])}</span>
                    <span>{metric}</span>
                  </div>
                  {#each group.nodes as node, nodeIdx (node.name)}
                    <div class="ct-row">
                      <span class="ct-name">
                        <span class="swatch" style:background={nodeColor(nodeIdx)}></span>
                        <span class="mono">{node.name}</span>
                      </span>
                      <span class="ct-val">
                        {formatMetricValue(metric, seriesValues(node, metric)[hoverIdx] ?? 0)}
                        <span class="ct-sub">
                          {#if metric === 'throughput'}
                            TCP {formatBps(node.tcp_bps[hoverIdx] ?? 0)} · UDP {formatBps(node.udp_bps[hoverIdx] ?? 0)}
                          {:else if metric === 'sessions'}
                            {Math.round(node.mesh_sessions[hoverIdx] ?? 0)} mesh · {Math.round(node.udp_nat[hoverIdx] ?? 0)} NAT
                          {:else}
                            heap {formatBytesMiB(node.heap_bytes[hoverIdx] ?? 0)}
                          {/if}
                        </span>
                      </span>
                    </div>
                  {/each}
                </div>
              {/if}
            {/if}
          </div>

          <table class="node-table">
            <thead>
              <tr>
                <th>Node</th>
                <th class="num">Now</th>
                <th class="num">Peak</th>
                <th class="num">{metric === 'memory' ? 'Heap' : metric === 'sessions' ? 'Mesh' : 'Sess'}</th>
                {#if metric !== 'memory'}
                  <th class="num">RSS</th>
                {/if}
              </tr>
            </thead>
            <tbody>
              {#each group.nodes as node, nodeIdx (node.name)}
                {@const isDim = isolated !== null && isolated !== node.name}
                {@const vals = seriesValues(node, metric)}
                <tr class:dimmed={isDim}>
                  <td class="node-name-cell">
                    <button
                      type="button"
                      class="node-pill-btn"
                      aria-pressed={isolated === node.name}
                      onclick={() => toggleIsolate(group.key, node.name)}
                      title={`Highlight ${node.name}`}
                    >
                      <span class="swatch line" style:background={nodeColor(nodeIdx)}></span>
                      <span class="mono node-label">{node.name}</span>
                      {#if !node.online}
                        <span class="chip off" style="font-size:10px;padding:0 5px">off</span>
                      {/if}
                    </button>
                  </td>
                  <td class="num mono"><strong>{formatMetricValue(metric, lastVal(vals))}</strong></td>
                  <td class="num mono muted">{formatMetricValue(metric, peakVal(vals))}</td>
                  <td class="num mono muted">
                    {#if metric === 'memory'}
                      {formatBytesMiB(lastVal(node.heap_bytes))}
                    {:else if metric === 'sessions'}
                      {Math.round(lastVal(node.mesh_sessions))}m
                    {:else}
                      {Math.round(lastVal(node.sessions))}
                    {/if}
                  </td>
                  {#if metric !== 'memory'}
                    <td class="num mono muted">{formatBytesMiB(lastVal(node.rss_bytes))}</td>
                  {/if}
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/each}
    </div>
  {:else if data && !error}
    <div class="empty">
      No cluster series returned from VictoriaMetrics yet.
    </div>
  {/if}
</div>
