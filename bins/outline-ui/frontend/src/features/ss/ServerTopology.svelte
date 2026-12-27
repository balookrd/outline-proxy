<script lang="ts">
  import { onDestroy, onMount, untrack } from 'svelte';
  import { SvelteMap } from 'svelte/reactivity';
  import ErrorBanner from '../../components/layout/ErrorBanner.svelte';
  import StatusDot from '../../components/layout/StatusDot.svelte';
  import WireLegend from '../../components/layout/WireLegend.svelte';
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
  const serverGroups = $derived(groups.map((group) => ({
    ...group,
    servers: group.members.map((name) => {
      const node = nodes.get(name)?.poll;
      const result = node?.data;
      const snapshot = result?.state === 'reporting' ? result.snapshot : null;
      return { name, result, snapshot, rows: snapshot?.sessions ?? [], loading: node?.loading };
    }),
  })));
  const reported = $derived([...nodes.values()].flatMap(({ poll }) =>
    poll.data?.state === 'reporting' ? [poll.data.snapshot] : []));
  const reportedRows = $derived(reported.flatMap((snapshot) => snapshot.sessions));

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
      <h1>Topology</h1>
      <p>Active sessions and inbound connection quality by cluster and server.</p>
    </div>
  </div>

  <WireLegend />
  <ErrorBanner message={ssTargetState.error} />
  {#if !ssTargetState.loaded}
    <p class="empty" role="status">Loading servers…</p>
  {:else if ssTargetState.instances.length}
    <div class="topology-summary">
      <span class="chip">{reported.length}/{ssTargetState.instances.length} servers reporting</span>
      {#if reported.length}
        <span class="chip">{users(reportedRows)} connected users</span>
        <span class="chip">{sessions(reportedRows)} active sessions</span>
      {/if}
      <span class="muted">RTT and quality describe the inbound connection. A dash means no reading.</span>
    </div>

    {#each serverGroups as group (group.id)}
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
                <colgroup><col /><col /><col /><col /><col /><col /></colgroup>
                <thead>
                  <tr><th scope="col">User</th><th scope="col">Protocol / carrier</th><th scope="col" title="OWF device_id (16 hex characters)">Device hash</th><th scope="col">Sessions</th><th scope="col">RTT</th><th scope="col">Quality</th></tr>
                </thead>
                <tbody>
                  {#each rows as row (JSON.stringify([row.user, row.protocol, row.carrier, row.transport, row.device_id]))}
                    <tr>
                      <th scope="row">{row.user}</th>
                      <td>
                        <span class="wchip-full {comboClass(row.protocol, row.carrier)} {carrierEdge[row.carrier]}">{protocols[row.protocol]}<wbr />/{carrierName[row.carrier]}</span>
                        <span class="chip leg">{row.transport.toUpperCase()}</span>
                      </td>
                      <td>
                        {#if row.device_id}
                          <span class="mono device-hash" title={row.device_id}>{row.device_id}</span>
                        {:else}
                          {@render noReading()}
                        {/if}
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
      <p class="empty" role="status">No servers to show.</p>
    {/each}
  {:else if !ssTargetState.error}
    <p class="empty">No SS instances configured.</p>
  {/if}
</section>

<style>
  .topology-summary { display: flex; align-items: center; flex-wrap: wrap; gap: var(--sp-3); margin: 0 0 var(--sp-3); font-size: 12px; color: var(--fg-muted); }
  .topology-summary .chip { height: 22px; padding-top: 0; padding-bottom: 0; }
  .group:last-child > .group-head { border-bottom-color: transparent; }
  .group[open] > .group-head { border-bottom-color: var(--border-soft); }
  .node-message { padding: var(--sp-3) var(--sp-4); margin: 0; }
  .session-table { table-layout: fixed; }
  .session-table col:nth-child(1) { width: 19%; }
  .session-table col:nth-child(2) { width: 26%; }
  .session-table col:nth-child(3) { width: 17%; }
  .session-table col:nth-child(4) { width: 9%; }
  .session-table col:nth-child(5) { width: 9%; }
  .session-table col:nth-child(6) { width: 20%; }
  .session-table :is(td, th) { overflow-wrap: anywhere; }
  .session-table thead th { padding: 7px var(--sp-4); }
  .session-table tbody th,
  .session-table tbody td { padding: 10px var(--sp-4); }
  .session-table tbody th {
    text-align: left;
    font-weight: 500;
    border-bottom: 1px solid var(--border-soft);
  }
  .session-table tr:last-child th[scope="row"] { border-bottom: none; }
  .session-table tr > :nth-child(n + 4) { text-align: right; }
  .session-table small { display: inline; margin-inline-start: 5px; }
  .session-table .chip,
  .session-table .wchip-full { height: 22px; padding-top: 0; padding-bottom: 0; }
  .wchip-full { display: inline-flex; align-items: center; justify-content: center; max-width: 100%; white-space: normal; text-align: center; vertical-align: middle; }
  .leg { margin-inline-start: 4px; vertical-align: middle; }
  .device-hash { font-size: 11.5px; color: var(--fg-muted); }

  @media (max-width: 640px) {
    .session-table col:nth-child(1) { width: 16%; }
    .session-table col:nth-child(2) { width: 24%; }
    .session-table col:nth-child(3) { width: 20%; }
    .session-table col:nth-child(4) { width: 12%; }
    .session-table col:nth-child(5) { width: 10%; }
    .session-table col:nth-child(6) { width: 18%; }
    .session-table :is(thead th, tbody th, tbody td) { padding: 7px 4px; white-space: normal; }
    .session-table thead th:nth-child(4) { white-space: nowrap; }
    .session-table .wchip-full { height: auto; min-height: 22px; padding-inline: 6px; }
    .session-table .leg { margin: 2px 0 0; }
    .device-hash { font-size: 10.5px; }
  }
</style>
