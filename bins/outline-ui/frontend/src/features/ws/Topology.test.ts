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

    expect(await screen.findByText('beelink102-primary')).toBeInTheDocument();
    expect(screen.getByText('beelink102-backup')).toBeInTheDocument();
    expect(screen.getByText('24ms')).toBeInTheDocument();
    expect(screen.getByText('1 active')).toBeInTheDocument();
    expect(screen.getByText('connection refused')).toBeInTheDocument();
  });

  it('sends activate, reselect, and set_enabled POST mutations with JSON content-type', async () => {
    const mock = installFetchMock();
    const user = userEvent.setup();
    render(Topology);

    await screen.findByText('beelink102-backup');

    // Activate backup uplink on beelink102
    const activateBtns = screen.getAllByRole('button', { name: 'Activate beelink102-backup' });
    await user.click(activateBtns[0]);
    await waitFor(() => expect(mock.callsFor('POST', '/ws/dashboard/api/activate')).toHaveLength(1));
    const actCall = mock.callsFor('POST', '/ws/dashboard/api/activate')[0];
    expect(actCall.headers['content-type']).toBe('application/json');
    expect(actCall.body).toEqual({
      targets: [{ instance: 'beelink102', group: 'main', uplink: 'beelink102-backup' }],
      soft: false,
    });

    // Reselect main group on beelink102
    const reselectBtns = screen.getAllByRole('button', { name: 'Reselect the active uplink for main' });
    await user.click(reselectBtns[0]);
    await waitFor(() => expect(mock.callsFor('POST', '/ws/dashboard/api/reselect')).toHaveLength(1));
    expect(mock.callsFor('POST', '/ws/dashboard/api/reselect')[0].body).toEqual({
      instance: 'beelink102',
      group: 'main',
      soft: true,
    });

    // Disable backup uplink on beelink102
    const disableBtns = screen.getAllByRole('button', { name: 'Disable beelink102-backup' });
    await user.click(disableBtns[0]);
    await waitFor(() => expect(mock.callsFor('POST', '/ws/dashboard/api/set_enabled')).toHaveLength(1));
    expect(mock.callsFor('POST', '/ws/dashboard/api/set_enabled')[0].body).toEqual({
      instance: 'beelink102',
      group: 'main',
      uplink: 'beelink102-backup',
      enabled: false,
    });
  });

  it('renders up/down loss trend arrows when backend annotates loss_trend', async () => {
    const resp = makeTopologyResponse('beelink102', true);
    const uplinks = resp.topology!.instance!.groups![0].uplinks!;
    uplinks[0].loss_trend = 'up';
    uplinks[0].loss_trend_delta = 0.014;
    uplinks[1].tcp_carrier_loss_ratio = 0.01;
    uplinks[1].loss_trend = 'down';
    uplinks[1].loss_trend_delta = -0.006;

    installFetchMock([
      {
        method: 'GET',
        match: (c) => c.pathname === '/ws/dashboard/api/topology' && c.searchParams.get('instance') === 'beelink102',
        handler: () => resp,
      },
    ]);
    render(Topology);

    expect(await screen.findByLabelText('Loss increasing')).toBeInTheDocument();
    expect(screen.getByLabelText('Loss decreasing')).toBeInTheDocument();
  });

  it('renders .wcombo-owf.wcarrier-h3 chip with owf/h3 and OWF over HTTP/3 · active title', async () => {
    const resp = makeTopologyResponse('beelink102', true);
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
        match: (c) => c.pathname === '/ws/dashboard/api/topology' && c.searchParams.get('instance') === 'beelink102',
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
