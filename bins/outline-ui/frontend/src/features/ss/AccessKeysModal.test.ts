import { describe, it, expect, vi } from 'vitest';
import { render, screen, waitFor } from '@testing-library/svelte';
import userEvent from '@testing-library/user-event';
import AccessKeysModal from './AccessKeysModal.svelte';
import { makeAccessKeysBundle } from '../../test/fixtures';
import { installFetchMock } from '../../test/mockApi';

describe('AccessKeysModal', () => {
  it('does not expose the removed Outline tab or .conf download', async () => {
    installFetchMock();
    render(AccessKeysModal, {
      props: { open: true, target: { kind: 'cluster', name: 'cloud' }, userId: 'alice' },
    });
    await screen.findByRole('tab', { name: 'App Config' });
    expect(screen.queryByRole('tab', { name: 'Outline' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Download .conf' })).not.toBeInTheDocument();
  });

  it('renders the 3 supported subscription tabs, SVG QR codes, and keyboard navigation', async () => {
    installFetchMock();
    const user = userEvent.setup();
    render(AccessKeysModal, {
      props: {
        open: true,
        target: { kind: 'cluster', name: 'cloud' },
        userId: 'alice',
      },
    });

    expect(await screen.findByLabelText('outline-client config URL (.toml)')).toHaveValue(
      'https://cloud1.fleet.example/keys/alice.toml',
    );
    expect(screen.getByRole('img', { name: 'App Config subscription QR code' })).toBeInTheDocument();

    const happTab = screen.getByRole('tab', { name: 'Happ / Xray' });
    const appTab = screen.getByRole('tab', { name: 'App Config' });
    const linksTab = screen.getByRole('tab', { name: 'Share Links' });
    expect(screen.getAllByRole('tab')).toHaveLength(3);

    // Click tab switch
    await user.click(happTab);
    expect(happTab).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByLabelText('Happ / Xray subscription URL')).toBeVisible();
    expect(screen.getByRole('img', { name: 'Happ Xray subscription QR code' })).toBeInTheDocument();

    // Keyboard ArrowRight / End / Home / ArrowLeft
    happTab.focus();
    await user.keyboard('{ArrowRight}');
    expect(appTab).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByLabelText('outline-client config URL (.toml)')).toBeVisible();

    await user.keyboard('{End}');
    expect(linksTab).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('button', { name: 'Copy all' })).toBeVisible();

    await user.keyboard('{Home}');
    expect(happTab).toHaveAttribute('aria-selected', 'true');
    await user.keyboard('{ArrowLeft}');
    expect(linksTab).toHaveAttribute('aria-selected', 'true');
  });

  it('copies subscription URL via navigator.clipboard and updates button label', async () => {
    installFetchMock();
    const writeSpy = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue(undefined);
    const user = userEvent.setup();

    render(AccessKeysModal, {
      props: {
        open: true,
        target: { kind: 'cluster', name: 'cloud' },
        userId: 'alice',
      },
    });

    const copyBtn = await screen.findByRole('button', { name: 'Copy URL' });
    await user.click(copyBtn);

    expect(writeSpy).toHaveBeenCalledWith('https://cloud1.fleet.example/keys/alice.toml');
    expect(await screen.findByRole('button', { name: 'Copied' })).toBeInTheDocument();
  });

  it('switches node subscription view in per_node mode', async () => {
    installFetchMock([
      {
        method: 'GET',
        match: '/ss/dashboard/api/clusters/cloud/users/alice/access-keys',
        handler: () => makeAccessKeysBundle('per_node', 'alice'),
      },
    ]);
    const user = userEvent.setup();

    render(AccessKeysModal, {
      props: {
        open: true,
        target: { kind: 'cluster', name: 'cloud' },
        userId: 'alice',
      },
    });

    const nodeSelect = await screen.findByLabelText('Node subscription view');
    expect(screen.getByLabelText('outline-client config URL (.toml)')).toHaveValue(
      'https://cloud1.fleet.example/keys/alice.toml',
    );

    await user.selectOptions(nodeSelect, 'cloud2');
    await waitFor(() =>
      expect(screen.getByLabelText('outline-client config URL (.toml)')).toHaveValue(
        'https://cloud2.fleet.example/keys/alice.toml',
      ),
    );
  });

  it('renders 501 generator-not-configured hint and 500 error alert', async () => {
    installFetchMock([
      {
        method: 'GET',
        match: '/ss/dashboard/api/clusters/cloud/users/alice/access-keys',
        handler: () => ({ status: 501, body: { error: 'access_keys_generator is not configured' } }),
      },
    ]);

    const { unmount } = render(AccessKeysModal, {
      props: {
        open: true,
        target: { kind: 'cluster', name: 'cloud' },
        userId: 'alice',
      },
    });

    expect(await screen.findByText(/Generator is not configured on this server/)).toBeInTheDocument();
    unmount();

    installFetchMock([
      {
        method: 'GET',
        match: '/ss/dashboard/api/clusters/cloud/users/alice/access-keys',
        handler: () => ({ status: 500, body: { error: 'backend timeout' } }),
      },
    ]);

    render(AccessKeysModal, {
      props: {
        open: true,
        target: { kind: 'cluster', name: 'cloud' },
        userId: 'alice',
      },
    });

    expect(await screen.findByRole('alert')).toHaveTextContent('backend timeout');
  });

  it('auto-selects App Config tab for owf-only users', async () => {
    installFetchMock([
      {
        method: 'GET',
        match: '/ss/dashboard/api/clusters/cloud/users/owf-user/access-keys',
        handler: () => ({
          mode: 'single',
          user_id: 'owf-user',
          happ_url: null,
          ws_url: 'https://keys.example.com/secret/owf-user.toml',
          txt_url: 'https://keys.example.com/secret/owf-user.txt',
          share_links: ['owf://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@edge.example.com:443/api/v1/sync#owf-user'],
          warnings: [],
        }),
      },
    ]);

    render(AccessKeysModal, {
      props: {
        open: true,
        target: { kind: 'cluster', name: 'cloud' },
        userId: 'owf-user',
      },
    });

    expect(await screen.findByRole('img', { name: 'App Config subscription QR code' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'App Config' })).toHaveAttribute('aria-selected', 'true');

    await userEvent.setup().click(screen.getByRole('tab', { name: 'Happ / Xray' }));
    expect(screen.getByText(/VLESS UUID/)).toBeInTheDocument();
    expect(screen.getByText(/xhttp_vless/)).toBeInTheDocument();
  });
});
