import { expect, test } from '@playwright/test';
import { attachErrorGuard, mockOutlineApi } from './mock-api.ts';

test('server topology deep link, disclosures, themes and small viewport layout', async ({ page }) => {
  const guard = attachErrorGuard(page);
  const longerName = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  await mockOutlineApi(page, [
    {
      match: '/ss/dashboard/api/instances',
      handler: () => ({ body: { instances: [{ name: 'edge' }], refresh_interval_secs: 5 } }),
    },
    {
      match: '/ss/dashboard/api/clusters',
      handler: () => ({ body: {
        clusters: [{ name: 'test-mesh', members: ['edge'], source: 'config', subscription_nodes: [] }],
      } }),
    },
    {
      match: '/ss/dashboard/api/topology',
      handler: () => ({ body: { truncated: false, sessions: [
        { user: longerName, protocol: 'shadowsocks', carrier: 'xhttp_h3', transport: 'udp',
          sessions: 2, rtt_ms: 28, quality: { kind: 'quic_loss', ratio: 0.004 } },
      ] } }),
    },
  ]);
  await page.emulateMedia({ colorScheme: 'light', reducedMotion: 'reduce' });
  await page.goto('/ss/topology');

  const table = page.getByRole('table', { name: 'Active sessions on edge' });
  await expect(table.getByText(longerName, { exact: true })).toBeVisible();
  await expect(table.getByText('QUIC loss')).toBeVisible();

  const server = page.locator('summary').filter({ hasText: /\bedge\b/ });
  const cluster = page.locator('summary').filter({ hasText: /\btest-mesh\b/ });
  await server.focus();
  await page.keyboard.press('Enter');
  await expect(table).toBeHidden();
  await page.keyboard.press('Space');
  await expect(table).toBeVisible();
  await cluster.click();
  await expect(table).toBeHidden();
  await cluster.click();
  await expect(table).toBeVisible();

  for (const viewport of [{ width: 375, height: 812 }, { width: 667, height: 375 }]) {
    await page.setViewportSize(viewport);
    expect(await page.locator('main').evaluate((main) => main.scrollWidth <= main.clientWidth)).toBe(true);
    expect(await table.evaluate((el) => el.getBoundingClientRect().right <= window.innerWidth)).toBe(true);
    const sessionsHeader = table.getByRole('columnheader', { name: 'Sessions' });
    expect(await sessionsHeader.evaluate((header) => {
      const text = document.createRange();
      text.selectNodeContents(header);
      return text.getClientRects().length;
    })).toBe(1);
  }

  const readTableColor = () => table.evaluate((el) => getComputedStyle(el).color);
  const lightColor = await readTableColor();
  await page.getByRole('button', { name: 'Switch to dark theme' }).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  expect(await readTableColor()).not.toBe(lightColor);
  await expect(table.getByText(longerName, { exact: true })).toBeVisible();
  guard.assertClean();
});
