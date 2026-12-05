import { describe, it, expect } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import App from '../../App.svelte';
import { makeMeta, makeOverviewMetricsResponse } from '../../test/fixtures';
import { installFetchMock } from '../../test/mockApi';

describe('Overview cluster load charts', () => {
  it('hides Cluster load section when victoria_metrics is not configured', async () => {
    const mock = installFetchMock();
    render(App);

    expect(await screen.findByText('Server dashboard')).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Cluster load' })).not.toBeInTheDocument();
    expect(mock.callsFor('GET', '/ss/dashboard/api/overview/metrics')).toHaveLength(0);
  });

  it('renders cluster cards, switches metrics and time ranges, toggles standalone and isolates nodes', async () => {
    const mock = installFetchMock([
      {
        method: 'GET',
        match: '/api/meta',
        handler: () => makeMeta({ victoria_metrics: true }),
      },
      {
        method: 'GET',
        match: '/ss/dashboard/api/overview/metrics',
        handler: (call) => {
          const r = call.searchParams.get('range');
          const range = r === '6h' || r === '24h' ? r : '1h';
          return makeOverviewMetricsResponse(range);
        },
      },
    ]);

    const user = userEvent.setup();
    render(App);

    expect(await screen.findByRole('heading', { name: 'Cluster load' })).toBeInTheDocument();
    expect(await screen.findByText('Cluster: cloud')).toBeInTheDocument();
    const cloudCard = document.querySelector('[data-cluster-card="cluster:cloud"]') as HTMLElement;
    expect(within(cloudCard).getByText('2/2 online')).toBeInTheDocument();
    expect(within(cloudCard).getByText('28.0 Mbps')).toBeInTheDocument();

    // Fleet KPI summary strip renders totals
    const fleetKpis = screen.getByLabelText('Fleet summary');
    expect(within(fleetKpis).getByText('28.0 Mbps')).toBeInTheDocument();
    expect(within(fleetKpis).getByText('245')).toBeInTheDocument();

    // Switch metric: Throughput -> Active sessions -> Memory (RSS / Heap)
    await user.click(screen.getByRole('button', { name: 'Active sessions' }));
    expect(within(cloudCard).getByText('245 sess')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Memory (RSS / Heap)' }));
    expect(within(cloudCard).getByText('93.5 MiB')).toBeInTheDocument();

    // Switch time range: 1h -> 6h -> 24h
    await user.click(screen.getByRole('button', { name: '6h' }));
    await waitFor(() => {
      const calls = mock.callsFor('GET', '/ss/dashboard/api/overview/metrics');
      expect(calls.some((c) => c.searchParams.get('range') === '6h')).toBe(true);
    });
    expect(await within(cloudCard).findByText(/Peak \(6h\):/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: '24h' }));
    await waitFor(() => {
      const calls = mock.callsFor('GET', '/ss/dashboard/api/overview/metrics');
      expect(calls.some((c) => c.searchParams.get('range') === '24h')).toBe(true);
    });

    // Toggle standalone nodes on/off
    expect(screen.queryByText('Standalone nodes')).not.toBeInTheDocument();
    const standaloneToggle = screen.getByLabelText('Show standalone nodes');
    await user.click(standaloneToggle);
    expect(await screen.findByText('Standalone nodes')).toBeInTheDocument();
    expect(screen.getByText('home-a')).toBeInTheDocument();

    // Isolate a node by clicking its button in the node table
    const cloud1Btn = within(cloudCard).getByRole('button', { name: /cloud1/ });
    await user.click(cloud1Btn);
    expect(cloud1Btn).toHaveAttribute('aria-pressed', 'true');
    const rows = within(cloudCard).getAllByRole('row');
    expect(rows[2]).toHaveClass('dimmed');

    // Click again to clear isolation
    await user.click(cloud1Btn);
    expect(cloud1Btn).toHaveAttribute('aria-pressed', 'false');
    expect(rows[2]).not.toHaveClass('dimmed');
  });
});
