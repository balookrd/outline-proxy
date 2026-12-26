<script lang="ts">
  import { onDestroy, onMount, untrack } from 'svelte';
  import { SvelteMap } from 'svelte/reactivity';
  import ErrorBanner from '../../components/layout/ErrorBanner.svelte';
  import StatusDot from '../../components/layout/StatusDot.svelte';
  import { ApiError, getServerTopology } from '../../lib/api';
  import { formatRtt } from '../../lib/format';
  import { createPoll } from '../../lib/poll.svelte';
  import { ssTargetState, subscribeSsTargets } from '../../lib/ssTarget.svelte';
  import type {
    ServerTopologyCarrier,
    ServerTopologyProtocol,
    ServerTopologyResponse,
    ServerTopologyRow,
  } from '../../lib/types';

  type NodeResult = (
    | { state: 'reporting'; snapshot: ServerTopologyResponse }
    | { state: 'old' | 'offline' | 'error' }
  ) & { checkedAt: Date };

  const statuses = {
    loading: { label: 'Loading', tone: 'off', chip: 'off' },
    reporting: { label: 'Reporting', tone: 'good', chip: 'ok' },
    old: { label: 'Old Control API', tone: 'warn', chip: 'warn' },
    offline: { label: 'No response', tone: 'bad', chip: 'bad' },
    error: { label: 'Control API error', tone: 'bad', chip: 'bad' },
  } as const;
  const protocols: Record<ServerTopologyProtocol, string> = {
    owf: 'OWF', vless: 'VLESS', shadowsocks: 'Shadowsocks',
  };
  const carrierName: Record<ServerTopologyCarrier, string> = {
    http1: 'h1', http2: 'h2', http3: 'h3',
    xhttp_h1: 'xhttp/h1', xhttp_h2: 'xhttp/h2', xhttp_h3: 'xhttp/h3',
    socket: 'socket',
  };
  const carrierEdge: Record<ServerTopologyCarrier, string> = {
    http1: 'wcarrier-h1', http2: 'wcarrier-h2', http3: 'wcarrier-h3',
    xhttp_h1: 'wcarrier-h1', xhttp_h2: 'wcarrier-h2', xhttp_h3: 'wcarrier-h3',
    socket: '',
  };
  const percent = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 2 });

  async function loadNode(instance: string, signal: AbortSignal): Promise<NodeResult> {
    try {
      const snapshot = await getServerTopology(instance, signal);
      if (!Array.isArray(snapshot.sessions) || typeof snapshot.truncated !== 'boolean') {
        return { state: 'error', checkedAt: new Date() };
      }
      return { state: 'reporting', snapshot, checkedAt: new Date() };
    } catch (error) {
      const checkedAt = new Date();
      if (error instanceof ApiError) {
        if (error.status === 404 && error.message !== 'unknown instance') {
          return { state: 'old', checkedAt };
        }
        return { state: error.status === 502 ? 'offline' : 'error', checkedAt };
      }
      return { state: 'offline', checkedAt };
    }
  }

  function startNode(name: string) {
    const controller = new AbortController();
    let inFlight: Promise<NodeResult> | null = null;
    const poll = createPoll(
      () => inFlight ??= loadNode(name, controller.signal).finally(() => { inFlight = null; }),
      () => ssTargetState.refreshSecs * 1000,
    );
    poll.start();
    return {
      poll,
      stop() {
        poll.stop();
        controller.abort();
      },
    };
  }

  const nodes = new SvelteMap<string, ReturnType<typeof startNode>>();
  onMount(subscribeSsTargets);
  $effect(() => {
    const names = new Set(ssTargetState.instances.map(({ name }) => name));
    untrack(() => {
      for (const [name, node] of nodes) {
        if (!names.has(name)) {
          node.stop();
          nodes.delete(name);
        }
      }
      for (const name of names) {
        if (!nodes.has(name)) nodes.set(name, startNode(name));
      }
    });
  });
  onDestroy(() => {
    for (const node of nodes.values()) node.stop();
  });

  function refresh() {
    for (const { poll } of nodes.values()) {
      if (!poll.loading) void poll.refresh();
    }
  }

  let search = $state('');
  let clusterFilter = $state('');
  let protocolFilter = $state('');
  const groups = $derived.by(() => {
    const standalone = new Set(ssTargetState.instances.map(({ name }) => name));
    const groups = ssTargetState.clusters.map(({ name, members }) => ({
      id: `cluster:${name}`,
      name,
      members: members.filter((member) => standalone.delete(member)),
    })).filter(({ members }) => members.length > 0);
    if (standalone.size) {
      groups.push({ id: 'standalone', name: 'Standalone servers', members: [...standalone] });
    }
    return groups;
  });
  const visibleGroups = $derived.by(() => {
    const query = search.trim().toLowerCase();
    return groups.filter(({ id }) => !clusterFilter || id === clusterFilter).map((group) => ({
      ...group,
      servers: group.members.flatMap((name) => {
        const node = nodes.get(name)?.poll;
        const result = node?.data;
        const snapshot = result?.state === 'reporting' ? result.snapshot : null;
        const serverMatches = name.toLowerCase().includes(query);
        const rows = (snapshot?.sessions ?? []).filter((row) =>
          (serverMatches || row.user.toLowerCase().includes(query))
          && (!protocolFilter || row.protocol === protocolFilter));
        if (!rows.length && !(serverMatches && (!protocolFilter || !snapshot || snapshot.truncated))) {
          return [];
        }
        return [{ name, result, snapshot, rows, loading: node?.loading }];
      }),
    })).filter(({ servers }) => servers.length > 0);
  });
  const reported = $derived([...nodes.values()].flatMap(({ poll }) =>
    poll.data?.state === 'reporting' ? [poll.data.snapshot] : []));
  const reportedRows = $derived(reported.flatMap((snapshot) => snapshot.sessions));
  const canRefresh = $derived([...nodes.values()].some(({ poll }) => !poll.loading));

  function users(rows: ServerTopologyRow[]) {
    return new Set(rows.map(({ user }) => user)).size;
  }

  function sessions(rows: ServerTopologyRow[]) {
    return rows.reduce((total, row) => total + row.sessions, 0);
  }

  function comboClass(protocol: ServerTopologyProtocol, carrier: ServerTopologyCarrier) {
    if (protocol === 'owf') return 'wcombo-owf';
    if (carrier === 'socket') return 'wcombo-neutral';
    const xhttp = carrier.startsWith('xhttp');
    return protocol === 'vless' ? (xhttp ? 'wcombo-vlxh' : 'wcombo-vlws')
      : (xhttp ? 'wcombo-ssxh' : 'wcombo-ssws');
  }
</script>

{#snippet noReading()}
  <span class="muted" aria-hidden="true">—</span><span class="sr-only">No reading</span>
{/snippet}

<section class="view active">
  <div class="page-head">
    <div>
      <h1>Server topology</h1>
      <p>Active sessions and inbound connection quality by cluster and server.</p>
    </div>
    <button class="btn" type="button" disabled={!canRefresh} onclick={refresh}>Refresh</button>
  </div>

  <ErrorBanner message={ssTargetState.error} />
  {#if !ssTargetState.loaded}
    <p class="empty" role="status">Loading servers…</p>
  {:else if ssTargetState.instances.length}
    <div class="wire-legend">
      <span class="chip">{reported.length}/{ssTargetState.instances.length} servers reporting</span>
      {#if reported.length}
        <span class="chip">{users(reportedRows)} connected users</span>
        <span class="chip">{sessions(reportedRows)} active sessions</span>
      {/if}
      <span class="muted">RTT and quality describe the inbound connection. A dash means no reading.</span>
    </div>

    <div class="toolbar topology-filters" role="search" aria-label="Filter server topology">
      <label>Find a server or user
        <input type="search" bind:value={search} />
      </label>
      <label>Cluster
        <select bind:value={clusterFilter}>
          <option value="">All clusters</option>
          {#each groups as group (group.id)}
            <option value={group.id}>{group.id === 'standalone' ? 'Standalone only' : group.name}</option>
          {/each}
        </select>
      </label>
      <label>Protocol
        <select bind:value={protocolFilter}>
          <option value="">All protocols</option>
          {#each Object.entries(protocols) as [value, label] (value)}
            <option {value}>{label}</option>
          {/each}
        </select>
      </label>
      <button class="btn ghost" type="button" disabled={!search && !clusterFilter && !protocolFilter}
        onclick={() => { search = ''; clusterFilter = ''; protocolFilter = ''; }}>Clear filters</button>
    </div>

    {#each visibleGroups as group (group.id)}
      <details class="inst" open>
        <summary class="inst-head">
          <svg class="chevron" aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor"><path d="m6 3 5 5-5 5"/></svg>
          <h2 class="title">{group.name}</h2>
          <span class="sub">{group.servers.length} {group.servers.length === 1 ? 'server' : 'servers'}</span>
        </summary>
        {#each group.servers as { name, result, snapshot, rows, loading } (name)}
          {@const status = statuses[result?.state ?? 'loading']}
          <details class="group" open>
            <summary class="group-head">
              <svg class="chevron" aria-hidden="true" viewBox="0 0 16 16" fill="none" stroke="currentColor"><path d="m6 3 5 5-5 5"/></svg>
              <StatusDot tone={status.tone} />
              <h3 class="gname">{name}</h3>
              <span class="chip {status.chip}">{status.label}</span>
              {#if snapshot?.truncated}<span class="chip warn">Partial snapshot</span>{/if}
              {#if snapshot}<span class="gcount">{users(rows)} users · {sessions(rows)} sessions</span>{/if}
              {#if loading && result}
                <span class="chip">Updating…</span>
              {:else if result}
                <time class="gcount mono" datetime={result.checkedAt.toISOString()} title="Last checked">
                  {result.checkedAt.toLocaleTimeString()}
                </time>
              {/if}
            </summary>
            {#if rows.length}
              <table class="session-table" aria-label={`Active sessions on ${name}`}>
                <colgroup><col /><col /><col /><col /><col /></colgroup>
                <thead>
                  <tr><th scope="col">User</th><th scope="col">Protocol / carrier</th><th scope="col">Sessions</th><th scope="col">RTT</th><th scope="col">Quality</th></tr>
                </thead>
                <tbody>
                  {#each rows as row (JSON.stringify([row.user, row.protocol, row.carrier, row.transport]))}
                    <tr>
                      <th scope="row">{row.user}</th>
                      <td>
                        <span class="wchip-full {comboClass(row.protocol, row.carrier)} {carrierEdge[row.carrier]}">{protocols[row.protocol]}<wbr />/{carrierName[row.carrier]}</span>
                        <span class="chip leg">{row.transport.toUpperCase()}</span>
                      </td>
                      <td class="metric">{row.sessions}</td>
                      <td class="metric">{#if row.rtt_ms == null}{@render noReading()}{:else}{formatRtt(row.rtt_ms)}{/if}</td>
                      <td>
                        {#if row.quality}
                          <span class="metric">{percent.format(row.quality.ratio)}</span>
                          <small class="muted">{row.quality.kind === 'quic_loss' ? 'QUIC loss' : 'TCP retransmits'}</small>
                        {:else}
                          {@render noReading()}
                        {/if}
                      </td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            {:else}
              <p class="empty node-message">
                {#if snapshot?.truncated}No matching rows in this partial snapshot.
                {:else if snapshot}No active sessions.
                {:else if result?.state === 'old'}This server version does not expose topology.
                {:else if result?.state === 'offline'}Could not reach this server. Retrying automatically.
                {:else if result?.state === 'error'}Could not load a topology snapshot for this server.
                {:else}Loading topology…
                {/if}
              </p>
            {/if}
          </details>
        {/each}
      </details>
    {:else}
      <p class="empty" role="status">No servers or users match these filters.</p>
    {/each}
  {:else if !ssTargetState.error}
    <p class="empty">No SS instances configured.</p>
  {/if}
</section>

<style>
  .topology-filters { align-items: end; margin: 0 0 var(--sp-4); }
  .topology-filters label { display: grid; gap: 4px; min-width: 0; color: var(--fg-muted); }
  .topology-filters select, .topology-filters input, .btn { min-height: 36px; }
  summary { list-style: none; flex-wrap: wrap; min-height: 44px; cursor: pointer; touch-action: manipulation; }
  summary::-webkit-details-marker { display: none; }
  summary:focus-visible { outline: 2px solid var(--info); outline-offset: -2px; }
  summary:hover { background: var(--muted); }
  summary h2, summary h3 { margin: 0; font-size: inherit; overflow-wrap: anywhere; min-width: 0; }
  details:not([open]) > .inst-head { border-radius: var(--radius); }
  .group:last-child > .group-head { border-bottom-color: transparent; }
  .group[open] > .group-head { border-bottom-color: var(--border-soft); }
  .chevron { width: 14px; height: 14px; flex: none; }
  details[open] > summary .chevron { rotate: 90deg; }
  .node-message { padding: var(--sp-3) var(--sp-4); margin: 0; }
  .session-table { table-layout: fixed; }
  .session-table col:nth-child(1) { width: 25%; }
  .session-table col:nth-child(2) { width: 33%; }
  .session-table col:nth-child(3) { width: 13%; }
  .session-table col:nth-child(4) { width: 11%; }
  .session-table :is(td, th) { overflow-wrap: anywhere; }
  .session-table tbody th {
    text-align: left;
    padding: 11px var(--sp-4);
    font-weight: 500;
    border-bottom: 1px solid var(--border-soft);
  }
  .session-table tr:last-child th[scope="row"] { border-bottom: none; }
  .session-table tr > :nth-child(n + 3) { text-align: right; }
  .session-table small { display: block; }
  .wchip-full { display: inline-block; max-width: 100%; white-space: normal; vertical-align: middle; }
  .leg { margin-inline-start: 4px; vertical-align: middle; }

  @media (max-width: 640px) {
    .session-table col:nth-child(1) { width: 20%; }
    .session-table col:nth-child(2) { width: 31%; }
    .session-table col:nth-child(3) { width: 19%; }
    .session-table col:nth-child(4) { width: 12%; }
    .session-table :is(thead th, tbody th, tbody td) { padding: 7px 4px; white-space: normal; }
    .session-table thead th:nth-child(3) { white-space: nowrap; }
    .session-table .leg { margin: 2px 0 0; }
    .topology-filters :is(select, input), .btn { min-height: 44px; }
  }
</style>
