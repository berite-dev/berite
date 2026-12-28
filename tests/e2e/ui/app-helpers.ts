import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { expect, type Locator, type Page, type Route } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

export const TOKEN = process.env.BERITE_API_TOKEN ?? '';

/** Role and name of every node under `root` in Playwright's ARIA snapshot: the same accessibility tree in every browser. */
export async function axNodes(root: Locator) {
  // a line is `- role "name"`, YAML single-quoted ('' for ') when needed; the name is JSON and absent when empty
  return [...(await root.ariaSnapshot()).matchAll(/^\s*- ('?)(\w+)(?: ("(?:[^"\\]|\\.)*"))?/gm)].map(([, q, role, name]) =>
    ({ role, name: name ? (JSON.parse(q ? name.replace(/''/g, "'") : name) as string) : '' }));
}

/** Opens the app at a hash route and signs in through the token prompt, like a person would. A Findings route opens the list of every finding, unless it has a `view`. */
export async function signIn(page: Page, path = '#/findings') {
  if (path.startsWith('#/findings') && !path.includes('view=')) path += `${path.includes('?') ? '&' : '?'}view=all`;
  await page.goto(`/app/${path}`);
  await page.getByLabel('API token').fill(TOKEN);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByLabel('API token')).toBeHidden();
}

/** axe WCAG 2.2 AA finds nothing on the current state, in dark then light (the page is left light); `settle` ms waits after each switch. */
export async function axe0(page: Page, what: string, settle = 0) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    if (settle) await page.waitForTimeout(settle);
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
}

/** Answers with a 200 whose body stops in the middle, as a download does when the server hits an error or goes away. */
export async function breakOff(r: Route) {
  const server = createServer((_, res) => { res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8' }); res.write('id,severity\r\n1,high\r\n', () => res.destroy()); });
  await new Promise<void>((up) => { server.listen(0, '127.0.0.1', up); });
  r.request().response().catch(() => {}).finally(() => setTimeout(() => server.close(), 1000));
  await r.continue({ url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/` });
}

/** The view has its data: no loading skeleton left. */
export const ready = (page: Page) => expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });

export const noHScroll = async (page: Page) =>
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 'no horizontal scroll').toBeLessThanOrEqual(0);
