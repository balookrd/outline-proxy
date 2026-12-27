import { describe, it, expect } from 'vitest';
import { render, screen, waitFor } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import Topology from './Topology.svelte';
import { makeTopologyResponse } from '../../test/fixtures';
import { installFetchMock } from '../../test/mockApi';

describe('Topology view (WS)', () => {
  it('renders all WS instances, groups, uplinks, wire chains, and handles unreachable instance errors', async () => {
    installFetchMock([
      {
        method: 'GET',
        match: (c) => c.pathname === '/ws/dashboard/api/topology' && c.searchParams.get('instance') === 'router104',
        handler: () => makeTopologyResponse('router104', false),
      },
    ]);
    render(Topology);

    expect(await screen.findByText('gw-a-primary')).toBeInTheDocument();
    expect(screen.getByText('gw-a-backup')).toBeInTheDocument();
    expect(screen.getByText('24ms')).toBeInTheDocument();
    expect(screen.getByText('1 active')).toBeInTheDocument();
    expect(screen.getByText('connection refused')).toBeInTheDocument();
  });

  it('shows the wire legend and collapses client instance headers', async () => {
    installFetchMock();
    const user = userEvent.setup();
    render(Topology);

    await screen.findByText('gw-a-primary');
    expect(screen.getByText('vless/xhttp')).toBeInTheDocument();
    expect(screen.queryByText('vless/ws')).not.toBeInTheDocument();
    expect(screen.queryByText('ss/ws')).not.toBeInTheDocument();
    expect(screen.getByText('ss/xhttp')).toBeInTheDocument();
    const summaries = document.querySelectorAll<HTMLElement>('details.inst > summary.inst-head');
    expect(summaries).toHaveLength(2);
    expect(summaries[0].querySelector('.chevron')).not.toBeNull();
    const details = summaries[0].closest('details') as HTMLDetailsElement;
    expect(details.open).toBe(true);
    await user.click(summaries[0]);
    expect(details.open).toBe(false);
    await user.click(summaries[0]);
    expect(details.open).toBe(true);
  });

  it('sends activate, reselect, and set_enabled POST mutations with JSON content-type', async () => {
    const mock = installFetchMock();
    const user = userEvent.setup();
    render(Topology);

    await screen.findByText('gw-a-backup');

    // Activate backup uplink on gw-a
    const activateBtns = screen.getAllByRole('button', { name: 'Activate gw-a-backup' });
    await user.click(activateBtns[0]);
    await waitFor(() => expect(mock.callsFor('POST', '/ws/dashboard/api/activate')).toHaveLength(1));
    const actCall = mock.callsFor('POST', '/ws/dashboard/api/activate')[0];
    expect(actCall.headers['content-type']).toBe('application/json');
    expect(actCall.body).toEqual({
      targets: [{ instance: 'gw-a', group: 'main', uplink: 'gw-a-backup' }],
      soft: false,
    });

    // Reselect main group on gw-a
    const reselectBtns = screen.getAllByRole('button', { name: 'Reselect the active uplink for main' });
    await user.click(reselectBtns[0]);
    await waitFor(() => expect(mock.callsFor('POST', '/ws/dashboard/api/reselect')).toHaveLength(1));
    expect(mock.callsFor('POST', '/ws/dashboard/api/reselect')[0].body).toEqual({
      instance: 'gw-a',
      group: 'main',
      soft: true,
    });

    // Disable backup uplink on gw-a
    const disableBtns = screen.getAllByRole('button', { name: 'Disable gw-a-backup' });
    await user.click(disableBtns[0]);
    await waitFor(() => expect(mock.callsFor('POST', '/ws/dashboard/api/set_enabled')).toHaveLength(1));
    expect(mock.callsFor('POST', '/ws/dashboard/api/set_enabled')[0].body).toEqual({
      instance: 'gw-a',
      group: 'main',
      uplink: 'gw-a-backup',
      enabled: false,
    });
  });

  it('renders up/down loss trend arrows when backend annotates loss_trend', async () => {
    const resp = makeTopologyResponse('gw-a', true);
    const uplinks = resp.topology!.instance!.groups![0].uplinks!;
    uplinks[0].loss_trend = 'up';
    uplinks[0].loss_trend_delta = 0.014;
    uplinks[1].tcp_carrier_loss_ratio = 0.01;
    uplinks[1].loss_trend = 'down';
    uplinks[1].loss_trend_delta = -0.006;

    installFetchMock([
      {
        method: 'GET',
        match: (c) => c.pathname === '/ws/dashboard/api/topology' && c.searchParams.get('instance') === 'gw-a',
        handler: () => resp,
      },
    ]);
    render(Topology);

    expect(await screen.findByLabelText('Loss increasing')).toBeInTheDocument();
    expect(screen.getByLabelText('Loss decreasing')).toBeInTheDocument();
  });

  it('renders .wcombo-owf.wcarrier-h3 chip with owf/h3 and OWF over HTTP/3 · active title', async () => {
    const resp = makeTopologyResponse('gw-a', true);
    const u0 = resp.topology!.instance!.groups![0].uplinks![0];
    u0.transport = 'owf';
    u0.tcp_mode = 'xhttp_h3';
    u0.tcp_mode_effective = 'xhttp_h3';
    u0.udp_mode = 'xhttp_h3';
    u0.udp_mode_effective = 'xhttp_h3';
    u0.configured_wire_chain = [
      {
        transport: 'owf',
        tcp_mode: 'xhttp_h3',
        tcp_mode_effective: 'xhttp_h3',
        udp_mode: 'xhttp_h3',
        udp_mode_effective: 'xhttp_h3',
      },
    ];

    installFetchMock([
      {
        method: 'GET',
        match: (c) => c.pathname === '/ws/dashboard/api/topology' && c.searchParams.get('instance') === 'gw-a',
        handler: () => resp,
      },
    ]);
    render(Topology);

    const chips = await screen.findAllByText('owf/h3');
    expect(chips.length).toBeGreaterThanOrEqual(1);
    expect(chips[0]).toHaveClass('wchip-full', 'wcombo-owf', 'wcarrier-h3');
    expect(chips[0]).toHaveAttribute('title', 'OWF over HTTP/3 · active');
  });
});
