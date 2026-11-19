import { test, expect, type Page, type Route } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { signIn } from './app-helpers';

// D70-04 triage over MCP in the app (t_b46f14a2): the "Ignored/Restored via MCP" row badge, the "Triage: Via MCP"
// filter (via=mcp in the URL hash), the count of MCP ignores on Findings (home) and the scan page, and the restore
// trace "[via MCP] restored (was ignored as …)" in the detail. A REST restore clears the note, so it shows nothing.
// Stubbed /v1/findings + /v1/scans with the exact notes a live :18097 instance (BERITE_MCP=on) stored for an MCP
// ignore, an MCP restore of a human ignore and a REST ignore + restore. Env: BERITE_API_TOKEN, optional BERITE_E2E_OUT.
// Run: npx playwright test ui/app-d70 --project chromium --no-deps --workers 1
const OUT = process.env.BERITE_E2E_OUT ?? '';
const T0 = '2026-11-19T12:05:49Z';
const base = { asset: '/scans/d70ui', kind: 'sast', scanner: 'demo-checker', purl: null, line: 30, first_seen: T0, last_seen: T0,
  last_seen_scan_id: 1, fixed_at: null, reopened_at: null, reopen_count: 0, fixed_in: [], ignored_reason: null,
  ignored_note: null, ignored_at: null, description: 'Demo.', references: [], cwe: [], kev: null, epss: null, risk: null };
const sast = (id: number, rule: string, title: string, file: string, severity: string, extra: object = {}) => ({ ...base, id,
  rule_id: rule, title, file, severity, status: 'open', fingerprint: `h1:${id}0000000abcdef`, sources: [{ scanner: 'demo-checker', rule_id: rule }], ...extra });
const FINDINGS = [
  sast(1, 'DEMO001', 'Hard-coded password', 'src/config.py', 'critical',
    { status: 'ignored', ignored_reason: 'false_positive', ignored_at: T0, ignored_note: '[via MCP] test fixture, not real' }),
  sast(2, 'DEMO002', 'MD5 used for passwords', 'src/auth.py', 'high',
    { ignored_note: '[via MCP] restored (was ignored as accepted_risk: efe: accepted until Q1)' }),
  sast(3, 'DEMO003', 'SQL built from input', 'src/db.py', 'high'), // REST ignore + REST restore: note cleared
  sast(4, 'DEMO004', 'Debug mode on', 'src/app.py', 'medium',
    { status: 'ignored', ignored_reason: 'accepted_risk', ignored_at: T0, ignored_note: 'efe: staging only' }), // a human ignore
];
const SCAN = { id: 1, path: 'd70ui', status: 'done', type: 'import', scanner: 'demo-checker', created_at: T0, started_at: T0,
  finished_at: T0, findings: 2, new_findings: 4, fixed_findings: 0, reopened_findings: 0, raw_findings: 4, dup_ratio: 1,
  coverage_gaps: [], findings_by_kind: { sast: 4 }, progress: { done: 1, total: 1, running: [], updated_at: T0 } };

test.beforeEach(async ({ page }) => {
  await page.route(/\/v1\/findings(\?|$)/, (r: Route) => r.fulfill({ json: { findings: FINDINGS } }));
  await page.route(/\/v1\/scans(\?|$)/, (r: Route) => r.fulfill({ json: { scans: [SCAN] } }));
  await page.route(/\/v1\/scans\/1$/, (r: Route) => r.fulfill({ json: SCAN }));
});
const ready = (page: Page) => expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
const row = (page: Page, id: number) => page.locator(`tr[data-id="${id}"]`);
const ids = (page: Page) => page.locator('tbody tr[data-id]').evaluateAll((rs) => rs.map((r) => Number(r.getAttribute('data-id'))));
const dd = (page: Page, dt: string) => page.locator(`aside.detail dt:text-is("${dt}") + dd`);
const noHScroll = async (page: Page) => expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 'no horizontal scroll').toBeLessThanOrEqual(0);
async function axe0(page: Page, what: string) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
}

test('D70-04a open view: MCP restore badged, REST restore and human ignore plain; the home count links to the MCP ignores', async ({ page }) => {
  await signIn(page, '#/findings');
  await ready(page);
  expect(await ids(page)).toEqual([3, 2]); // same severity: newest id first
  await expect(row(page, 2).locator('.tag')).toHaveText('Restored via MCP');
  await expect(row(page, 2).locator('.rowbtn')).toHaveAttribute('aria-label', /restored via MCP/);
  await expect(row(page, 3).locator('.tag')).toHaveCount(0);
  const count = page.locator('.title-row p.sub').nth(1);
  await expect(count).toHaveText('1 finding ignored over MCP by an agent. Show it');
  await axe0(page, 'open list');
  await count.getByRole('button', { name: 'Show it' }).click();
  await expect(page).toHaveURL(/via=mcp/);
  await expect(page).toHaveURL(/status=ignored/);
  expect(await ids(page)).toEqual([1]); // the human ignore (4) is not "via MCP"
  await expect(row(page, 1).locator('.tag')).toHaveText('Ignored via MCP');
  await expect(row(page, 1).locator('.rowbtn')).toHaveAttribute('aria-label', /ignored via MCP/);
});

test('D70-04b detail: MCP ignore note, MCP restore trace, nothing after a REST restore', async ({ page }) => {
  await signIn(page, '#/findings?status=all&f=1');
  await ready(page);
  await expect(dd(page, 'Note')).toHaveText('[via MCP] test fixture, not real');
  await expect(dd(page, 'Restored over MCP')).toHaveCount(0);
  await row(page, 2).locator('.rowbtn').click();
  await expect(dd(page, 'Restored over MCP')).toHaveText('[via MCP] restored (was ignored as accepted_risk: efe: accepted until Q1)');
  await expect(dd(page, 'Note')).toHaveCount(0);
  await expect(page.locator('#ignore-btn')).toBeVisible(); // it is open again, so it can be ignored again
  await axe0(page, 'restore trace');
  await row(page, 3).locator('.rowbtn').click();
  await expect(page.locator('aside.detail h2')).toHaveText('SQL built from input');
  await expect(page.locator('aside.detail')).not.toContainText('MCP');
  await row(page, 4).locator('.rowbtn').click();
  await expect(dd(page, 'Note')).toHaveText('efe: staging only');
  await expect(page.locator('aside.detail')).not.toContainText('MCP');
});

test('D70-04c Triage filter: Via MCP keeps both marks, survives a reload, Show all clears it', async ({ page }) => {
  await signIn(page, '#/findings?status=all');
  await ready(page);
  expect(await ids(page)).toEqual([1, 3, 2, 4]);
  await page.getByLabel('Triage').selectOption('mcp');
  expect(await ids(page)).toEqual([1, 2]);
  await expect(page.locator('.filters .count')).toHaveText('1–2 of 2');
  await page.reload();
  await ready(page);
  await expect(page.getByLabel('Triage')).toHaveValue('mcp');
  await page.getByLabel('Kind').selectOption('dependency');
  await page.getByRole('button', { name: 'Show all' }).click();
  await expect(page.getByLabel('Triage')).toHaveValue('');
  expect(await ids(page)).toEqual([1, 3, 2, 4]);
});

test('D70-04d scan page: count of its findings ignored over MCP, linking to them', async ({ page }) => {
  await signIn(page, '#/scans/1');
  const p = page.locator('p.unreported', { hasText: 'over MCP' });
  await expect(p).toHaveText('1 finding last seen in this scan was ignored over MCP by an agent. Show it');
  await p.getByRole('link', { name: 'Show it' }).click();
  await ready(page);
  await expect(page).toHaveURL(/via=mcp/);
  expect(await ids(page)).toEqual([1]);
});

test('D70-04e layout + screenshots at 1440 and 390, dark and light', async ({ page }) => {
  await signIn(page, '#/findings?status=all&via=mcp&f=2');
  await ready(page);
  for (const w of [1440, 390]) {
    await page.setViewportSize({ width: w, height: 900 });
    for (const colorScheme of ['dark', 'light'] as const) {
      await page.emulateMedia({ colorScheme });
      await noHScroll(page);
      if (OUT) await page.screenshot({ path: `${OUT}/d70-${w}-${colorScheme}.png`, fullPage: true });
    }
  }
  await page.goto('/app/#/findings');
  await ready(page);
  await noHScroll(page);
  if (OUT) await page.screenshot({ path: `${OUT}/d70-home-390.png` });
});
