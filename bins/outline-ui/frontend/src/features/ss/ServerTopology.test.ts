import { render, screen, within } from '@testing-library/svelte';
import { tick } from 'svelte';
import { describe, expect, it, vi } from 'vitest';
import App from '../../App.svelte';
import { go } from '../../lib/router.svelte';
import type { ServerTopologyRow } from '../../lib/types';
import { installFetchMock } from '../../test/mockApi';

const topologyPath = '/ss/dashboard/api/topology';
const owf = {
  user: 'alice', protocol: 'owf', carrier: 'http3', transport: 'tcp',
  device_id: '0123456789abcdef',
  sessions: 2, rtt_ms: 28, quality: { kind: 'quic_loss', ratio: 0.004 },
};
const vless = {
  user: 'alice', protocol: 'vless', carrier: 'xhttp_h2', transport: 'mux',
  device_id: null,
  sessions: 1, rtt_ms: 0, quality: { kind: 'tcp_retransmits', ratio: 0 },
} satisfies ServerTopologyRow;
const direct = {
  user: 'bob', protocol: 'shadowsocks', carrier: 'socket', transport: 'udp',
  sessions: 1, rtt_ms: null, quality: null,
};

function openTopology(liveSessions = () => [owf, vless, direct]) {
  const mocks = installFetchMock([
    {
      match: '/ss/dashboard/api/instances',
      handler: () => ({
        instances: ['live', 'offline', 'old', 'idle'].map((name) => ({ name })),
        refresh_interval_secs: 2,
      }),
    },
    {
      match: '/ss/dashboard/api/clusters',
      handler: () => ({
        clusters: [{ name: 'mesh', source: 'discovered', members: ['live', 'offline'], subscription_nodes: [] }],
      }),
    },
    {
      match: topologyPath,
      handler: (call) => {
        switch (call.searchParams.get('instance')) {
          case 'live': return { sessions: liveSessions(), truncated: true };
          case 'idle': return { sessions: [], truncated: false };
          case 'old': return { status: 404 };
          case 'offline': throw new TypeError('Network request failed');
          default: throw new Error(`Unexpected topology URL: ${call.url}`);
        }
      },
    },
  ]);
  go('/ss/topology');
  render(App);
  return mocks;
}

describe('/ss/topology', () => {
  it('shows every protocol for a user alongside distinct offline, old and idle nodes', async () => {
    const mocks = openTopology();

    expect(await screen.findByRole('heading', { name: 'Topology' })).toBeVisible();
    expect(screen.getByText('vless/xhttp')).toBeVisible();
    expect(screen.queryByText('vless/ws')).not.toBeInTheDocument();
    expect(screen.queryByText('ss/ws')).not.toBeInTheDocument();
    expect(screen.getByText('ss/xhttp')).toBeVisible();
    expect(screen.queryByRole('button', { name: 'Refresh' })).not.toBeInTheDocument();
    const table = await screen.findByRole('table', { name: 'Active sessions on live' });
    expect(within(table).getByRole('columnheader', { name: 'Device hash' })).toBeVisible();
    const aliceRows = within(table).getAllByRole('row', { name: /alice/i });
    expect(aliceRows).toHaveLength(2);
    expect(aliceRows[0]).toHaveTextContent(/owf.*h3.*tcp.*0123456789abcdef.*2.*28\s*ms.*0\.4%.*QUIC loss/i);
    expect(within(aliceRows[0]).getByText('OWF/h3')).toHaveClass('wchip-full', 'wcombo-owf', 'wcarrier-h3');
    expect(aliceRows[1]).toHaveTextContent(/vless.*xhttp.*h2.*mux.*—.*1.*0\s*ms.*0%.*TCP retransmits/i);
    expect(within(aliceRows[1]).getByText('MUX', { exact: true })).toBeVisible();
    expect(within(aliceRows[1]).queryByText('TCP', { exact: true })).not.toBeInTheDocument();
    const bob = within(table).getByRole('row', { name: /bob/i });
    expect(bob).toHaveTextContent(/shadowsocks.*socket.*udp.*—.*1/i);
    expect(within(bob).getAllByText('—')).toHaveLength(3);
    expect(screen.getByText('Partial snapshot', { exact: true })).toBeVisible();
    expect(screen.getByText('No response', { exact: true })).toBeVisible();
    expect(screen.getByText('Old Control API', { exact: true })).toBeVisible();
    expect(screen.getByText('No active sessions.', { exact: true })).toBeVisible();
    expect(screen.getByText('Standalone servers', { exact: true })).toBeVisible();
    expect(mocks.callsFor('GET', /overview\/metrics/)).toHaveLength(0);
    expect(mocks.callsFor('GET', /\/ss\/dashboard\/api\/topology/).map((call) =>
      call.searchParams.get('instance')).sort()).toEqual(['idle', 'live', 'offline', 'old']);
  });

  it('renders all servers without filter controls', async () => {
    openTopology();
    const table = await screen.findByRole('table', { name: 'Active sessions on live' });
    expect(screen.queryByRole('searchbox')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Cluster')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Protocol')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Clear filters' })).not.toBeInTheDocument();
    expect(within(table).getByText(/owf/i)).toBeVisible();
    expect(within(table).getByText(/vless/i)).toBeVisible();
    expect(screen.getByText('No response', { exact: true })).toBeVisible();
  });

  it('automatically refreshes snapshots at the configured interval and stops on navigation', async () => {
    vi.useFakeTimers();
    let rows = [owf, vless, direct];
    const mocks = openTopology(() => rows);
    await vi.advanceTimersByTimeAsync(0);
    await tick();
    expect(screen.getByRole('row', { name: /bob/i })).toBeVisible();

    rows = [owf];
    await vi.advanceTimersByTimeAsync(2000);
    await tick();
    expect(screen.queryByRole('row', { name: /bob/i })).not.toBeInTheDocument();
    expect(screen.getByRole('row', { name: /alice/i })).toBeVisible();

    go('/ss');
    await tick();
    mocks.clearCalls();
    await vi.advanceTimersByTimeAsync(6000);
    expect(mocks.callsFor('GET', /\/ss\/dashboard\/api\/topology/)).toHaveLength(0);
  });
});
