import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { expect, type Locator, type Page, type Route } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

/** The server's shared token, for what a spec asks the API itself. The app never sends it. */
export const TOKEN = process.env.BERITE_API_TOKEN ?? '';

export type Role = 'admin' | 'lead' | 'member' | 'viewer';
/** The account global-setup.ts made for a role. */
export function account(role: Role) {
  const all = JSON.parse(process.env.BERITE_E2E_ACCOUNTS ?? '{}');
  return { name: all[role] as string, password: all.password as string };
}
/** An Admin as GET /v1/me answers, for specs that answer /v1 themselves. */
export const ADMIN = { id: 1, name: 'admin', admin: true, role: 'viewer', via: 'session', read_only: false, shared_token: { on: false, last_used: null } };

/** Fills the form on the page and sends it. */
export async function submitSignIn(page: Page, { name, password }: { name: string; password: string }) {
  await page.getByLabel('Name', { exact: true }).fill(name);
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
}

/** Role and name of every node under `root` in Playwright's ARIA snapshot: the same accessibility tree in every browser. */
export async function axNodes(root: Locator) {
  // a line is `- role "name"`, YAML single-quoted ('' for ') when needed; the name is JSON and absent when empty
  return [...(await root.ariaSnapshot()).matchAll(/^\s*- ('?)(\w+)(?: ("(?:[^"\\]|\\.)*"))?/gm)].map(([, q, role, name]) =>
    ({ role, name: name ? (JSON.parse(q ? name.replace(/''/g, "'") : name) as string) : '' }));
}

/** Opens the app at a hash route and signs in like a person would, unless this browser is signed in already. A Findings route opens the list of every finding, unless it has a `view`. */
export async function signIn(page: Page, path = '#/findings', role: Role = 'admin') {
  if (path.startsWith('#/findings') && !path.includes('view=')) path += `${path.includes('?') ? '&' : '?'}view=all`;
  await page.goto(`/app/${path}`);
  const form = page.getByRole('heading', { name: 'Sign in to Berite' });
  await expect(form.or(page.locator('.rail-list, .tabs')).first()).toBeVisible();
  if (!(await form.isVisible())) return;
  await submitSignIn(page, account(role));
  await expect(form).toBeHidden();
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
export async function ready(page: Page) {
  await expect(page.locator('main :is(h1, h2)').first()).toBeAttached(); // the page is empty until the app knows who is signed in
  await expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
}

export const noHScroll = async (page: Page) =>
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 'no horizontal scroll').toBeLessThanOrEqual(0);
