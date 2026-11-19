import { test, expect, type Page, type Route } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { signIn } from './app-helpers';

// D71 scan progress + D73 cancel in the app (t_09a999ad): the <progress> on the scan page and in the scans list, its
// states (queued, running, done, failed, null, stale), isLive from progress.updated_at, and the cancel confirm.
// Stubbed /v1 (page.route), so any running Berite serves the app; only the token prompt is real.
// Env: BERITE_API_TOKEN, optional BERITE_E2E_OUT (screenshots).
// Run: npx playwright test ui/app-d71 --project chromium --no-deps --workers 1
const OUT = process.env.BERITE_E2E_OUT ?? '';
const ago = (s: number) => new Date(Date.now() - s * 1000).toISOString();

type Scan = Record<string, unknown> & { id: number; status: string };
const scan = (id: number, status: string, extra: object = {}): Scan => ({
  id, status, path: 'hermes-agent', type: 'scan', scanner: 'gitleaks,syft,grype,osv-scanner,trivy,grant,bandit,gosec,opengrep',
  created_at: ago(200), started_at: status === 'queued' ? null : ago(192), finished_at: null, error: null,
  findings: null, new_findings: null, fixed_findings: null, raw_findings: null, dup_ratio: null, coverage_gaps: [],
  progress: null, ...extra,
});
const prog = (done: number, running: string[], age = 3, total = 11) => ({ total, done, running, updated_at: ago(age) });
const DONE = { finished_at: ago(0), findings: 12, new_findings: 3, fixed_findings: 0, raw_findings: 20, dup_ratio: 0.6 };

/** The stubbed API: `scans` is the server's state; `cancel` answers POST …/cancel (default: the D73 rules). */
async function stub(page: Page, scans: Scan[], cancel?: (s: Scan) => [number, object]) {
  const byId = (id: number) => scans.find((s) => s.id === id);
  await page.route(/\/v1\/findings(\?|$)/, (r: Route) => r.fulfill({ json: { findings: [] } }));
  await page.route(/\/v1\/repos(\?|$)/, (r: Route) => r.fulfill({ json: { repos: [], providers: [] } }));
  await page.route(/\/v1\/scans(\?|$)/, (r: Route) => {
    if (r.request().method() === 'POST') { // Start scan: a new queued scan, progress null until the worker starts it
      const s = scan(Math.max(...scans.map((x) => x.id)) + 1, 'queued', { created_at: ago(0), path: JSON.parse(r.request().postData()!).path });
      scans.unshift(s);
      return r.fulfill({ status: 202, json: s });
    }
    return r.fulfill({ json: { scans } });
  });
  await page.route(/\/v1\/scans\/(\d+)$/, (r: Route) => {
    const s = byId(Number(/(\d+)$/.exec(r.request().url())![1]));
    return s ? r.fulfill({ json: s }) : r.fulfill({ status: 404, json: { error: 'not found' } });
  });
  await page.route(/\/v1\/scans\/(\d+)\/cancel$/, (r: Route) => {
    const s = byId(Number(/scans\/(\d+)\//.exec(r.request().url())![1]))!;
    if (cancel) { const [status, json] = cancel(s); return r.fulfill({ status, json }); }
    if (!['queued', 'running'].includes(s.status)) return r.fulfill({ status: 409, json: { error: 'the scan has ended or is saving its results' } });
    if (s.status === 'queued') Object.assign(s, { status: 'canceled', error: 'canceled', finished_at: ago(0) });
    else s.cancel_requested = true; // the worker sees it at its next heartbeat
    return r.fulfill({ status: 202, json: { ...s } });
  });
}
// role-based: an ended scan's last bar stays in place but hidden (visibility), so it has no role and no box
const bar = (page: Page) => page.locator('.title-row').getByRole('progressbar');
const label = (page: Page, id: number) => page.locator(`#scan-${id}-page-count`).locator('..');
const liveCount = (page: Page, id: number) => page.locator(`#scan-${id}-page-count[aria-live="polite"]`);
const ready = (page: Page) => expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });

async function axe0(page: Page, what: string) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
  await page.emulateMedia({ colorScheme: 'dark' });
}

test('D71-01 queued: indeterminate bar named "Queued"', async ({ page }) => {
  await stub(page, [scan(1, 'queued')]);
  await signIn(page, '#/scans/1');
  await ready(page);
  const pb = page.getByRole('progressbar', { name: 'Queued' });
  await expect(pb).toBeVisible();
  expect(await pb.evaluate((el: HTMLProgressElement) => el.position), 'indeterminate').toBe(-1);
  await expect(pb).not.toHaveAttribute('value');
  await expect(liveCount(page, 1)).toHaveText('Queued');
  await axe0(page, 'queued');
});

test('D71-02 running 5 of 11: value/max, the label with the clock, a live region that only follows `done`', async ({ page }) => {
  const s = scan(2, 'running', { progress: prog(5, ['Grype', 'Opengrep']) });
  await stub(page, [s]);
  await signIn(page, '#/scans/2');
  await ready(page);
  const pb = page.getByRole('progressbar', { name: '5 of 11 checks done' });
  await expect(pb).toHaveAttribute('max', '11');
  await expect(pb).toHaveAttribute('value', '5');
  await expect(label(page, 2)).toHaveText(/^5 of 11 checks done · running Grype, Opengrep · 3\smin\s1\d\ss$/);
  await expect(liveCount(page, 2)).toHaveText('5 of 11 checks done');
  // the clock is outside the live region and ticks; the live text stays as long as `done` does
  const t0 = await label(page, 2).innerText();
  await expect(label(page, 2)).not.toHaveText(t0, { timeout: 3000 });
  await expect(liveCount(page, 2)).toHaveText('5 of 11 checks done');
  expect(await page.locator('[aria-live] .nobr, [aria-live]:has(.nobr)').count(), 'the elapsed time is not live').toBe(0);
  await axe0(page, 'running');
  // a check ends: the next poll (2 s) moves the bar and the live text
  s.progress = prog(6, ['Trivy']);
  await expect(liveCount(page, 2)).toHaveText('6 of 11 checks done', { timeout: 10_000 });
  await expect(pb).not.toBeVisible(); // its name changed with `done`
  await expect(page.getByRole('progressbar', { name: '6 of 11 checks done' })).toHaveAttribute('value', '6');
  await expect(label(page, 2)).toContainText('running Trivy');
  await expect(page.locator('#scan-state .state')).toHaveText('running');
});

test('D71-03 done: the bar goes, "Finished … after …" stays, nothing below moves', async ({ page }) => {
  const s = scan(3, 'running', { progress: prog(10, [], 1, 10) });
  await stub(page, [s]);
  await signIn(page, '#/scans/3');
  await ready(page);
  await expect(label(page, 3)).toHaveText(/^10 of 10 checks done · saving the results · /);
  const y0 = (await page.locator('.kpis').boundingBox())!.y;
  Object.assign(s, { status: 'done', ...DONE, progress: prog(10, [], 1, 10) });
  await expect(page.locator('#scan-state')).toContainText(/Finished .+ after \d/, { timeout: 10_000 });
  await expect(bar(page)).toHaveCount(0);
  expect((await page.locator('.kpis').boundingBox())!.y, 'no layout shift when the bar goes').toBe(y0);
  await axe0(page, 'done');
});

test('D71-04 failed: no bar, today\'s error text', async ({ page }) => {
  await stub(page, [scan(4, 'failed', { finished_at: ago(5), error: 'scanner_failed', progress: prog(5, ['Trivy'], 5, 10) })]);
  await signIn(page, '#/scans/4');
  await ready(page);
  await expect(bar(page)).toHaveCount(0);
  await expect(page.locator('.failure')).toHaveText('A scanner exited with an error. The worker log names it; scan again once it is fixed.');
  await expect(page.locator('#scan-state')).toContainText('Failed ');
  await axe0(page, 'failed');
});

test('D71-05 progress null (an older scan): today\'s text only, live by the old rule', async ({ page }) => {
  await stub(page, [scan(5, 'running')]);
  await signIn(page, '#/scans/5');
  await ready(page);
  await expect(bar(page)).toHaveCount(0);
  await expect(page.locator('#scan-state')).toHaveText(/^running · Running since .+\.$/);
  await axe0(page, 'null');
});

test('D71-06 stale: updated_at 3 min old → "no update", the last value stays, polling stops', async ({ page }) => {
  // started 30 min ago with a fresh heartbeat would be live (the old 20 min rule said "no update"); this one is stale
  await stub(page, [scan(6, 'running', { started_at: ago(1800), progress: prog(5, ['Bandit'], 180) })]);
  const polls: string[] = [];
  page.on('request', (r) => { if (/\/v1\/scans\/6$/.test(r.url())) polls.push(r.url()); });
  await signIn(page, '#/scans/6');
  await ready(page);
  await expect(page.locator('#scan-state .state')).toHaveText('running, no update');
  await expect(label(page, 6)).toHaveText(/^5 of 11 checks done · no update since \d\d:\d\d$/);
  await expect(page.getByRole('progressbar', { name: '5 of 11 checks done' })).toHaveAttribute('value', '5');
  const n = polls.length;
  await page.waitForTimeout(4500);
  expect(polls.length, 'no polling for a stale scan').toBe(n);
  await axe0(page, 'stale');
});

test('D71-07 a 30 min scan with a fresh heartbeat is live (not "no update" at 20 min)', async ({ page }) => {
  await stub(page, [scan(7, 'running', { started_at: ago(1800), progress: prog(9, ['Opengrep'], 2) })]);
  await signIn(page, '#/scans/7');
  await ready(page);
  await expect(page.locator('#scan-state .state')).toHaveText('running');
  await expect(label(page, 7)).toHaveText(/^9 of 11 checks done · running Opengrep · 30\smin\s\d+\ss$/);
});

test('D71-08 list: compact bars in the queued and running rows; Start scan shows one at once', async ({ page }) => {
  const scans = [scan(12, 'running', { progress: prog(5, ['Grype']) }), scan(11, 'queued'), scan(10, 'done', { ...DONE, progress: prog(10, [], 600, 10) }), scan(9, 'running', { started_at: ago(4000) })];
  await stub(page, scans);
  await signIn(page, '#/scans');
  await ready(page);
  await expect(page.getByRole('progressbar', { name: 'Scan 12: 5 of 11 checks done' })).toHaveAttribute('value', '5');
  await expect(page.locator('#scan-12-row-count')).toHaveText('5 of 11');
  expect(await page.getByRole('progressbar', { name: 'Scan 11: queued' }).evaluate((el: HTMLProgressElement) => el.position)).toBe(-1);
  await expect(page.locator('tr', { has: page.locator('#scan-link-10') }).locator('progress')).toHaveCount(0);
  await expect(page.locator('tr', { has: page.locator('#scan-link-9') }).locator('progress')).toHaveCount(0); // null: text only
  await expect(page.locator('tr', { has: page.locator('#scan-link-9') }).locator('.state')).toHaveText('running, no update');
  await page.getByLabel('Directory').fill('berite');
  await page.getByRole('button', { name: 'Start scan' }).click();
  await expect(page.locator('.live[aria-live="polite"]')).toHaveText('Scan 13 of berite is queued.');
  await expect(page.getByRole('progressbar', { name: 'Scan 13: queued' })).toBeVisible();
  // the list's live line follows `done` for the scan started here
  Object.assign(scans[0], { status: 'running', started_at: ago(1), progress: prog(1, ['Syft']) });
  await expect(page.locator('.live[aria-live="polite"]')).toHaveText('Scan 13 of berite is running: 1 of 11 checks done.', { timeout: 10_000 });
  await axe0(page, 'list');
});

test('D73-01 cancel a queued scan: confirm with the safe choice focused, Esc is No, Yes → Canceled (neutral)', async ({ page }) => {
  await stub(page, [scan(20, 'queued')]);
  await signIn(page, '#/scans/20');
  await ready(page);
  const btn = page.getByRole('button', { name: 'Cancel scan' });
  await btn.focus();
  await page.keyboard.press('Enter');
  const group = page.getByRole('group', { name: 'Cancel this scan?' });
  await expect(group).toBeVisible();
  await expect(page.getByRole('button', { name: 'No' })).toBeFocused();
  await axe0(page, 'confirm open');
  await page.keyboard.press('Escape');
  await expect(group).toBeHidden();
  await expect(btn).toBeFocused();
  await page.keyboard.press('Enter');
  await page.keyboard.press('Shift+Tab'); // No → Yes
  await expect(page.getByRole('button', { name: 'Yes' })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(page.locator('#scan-state')).toHaveText(/^canceled · Canceled before it started, .+\.$/);
  await expect(page.locator('#scan-state')).toBeFocused();
  await expect(bar(page)).toHaveCount(0);
  const [c, danger] = await page.locator('#scan-state .state').evaluate((el) => {
    const probe = document.createElement('span');
    probe.style.color = 'var(--danger)'; // CSSOM, not an inline style attribute: the CSP allows it
    document.body.append(probe);
    const d = getComputedStyle(probe).color;
    probe.remove();
    return [getComputedStyle(el).color, d];
  });
  expect(c, 'canceled is not the error colour').not.toBe(danger);
  await expect(page.locator('.note')).toHaveText('A canceled scan has nothing to export.');
  await axe0(page, 'canceled');
});

test('D73-02 cancel a running scan: Canceling… until the poll says canceled at 5 of 11', async ({ page }) => {
  const s = scan(21, 'running', { progress: prog(5, ['Bandit']) });
  await stub(page, [s]);
  await signIn(page, '#/scans/21');
  await ready(page);
  await page.getByRole('button', { name: 'Cancel scan' }).click();
  await page.getByRole('button', { name: 'Yes' }).click();
  await expect(liveCount(page, 21)).toHaveText('Canceling…');
  await expect(page.getByRole('button', { name: 'Cancel scan' })).toHaveCount(0);
  Object.assign(s, { status: 'canceled', error: 'canceled', finished_at: ago(0) }); // the worker stopped it
  await expect(page.locator('#scan-state')).toHaveText(/^canceled · Canceled at 5 of 11 checks, .+\.$/, { timeout: 10_000 });
  await expect(bar(page)).toHaveCount(0);
});

test('D73-03 409 from a list row: the row refreshes to its real state', async ({ page }) => {
  const scans = [scan(30, 'running', { progress: prog(10, [], 1, 10) })];
  await stub(page, scans, (s) => { Object.assign(s, { status: 'done', ...DONE }); return [409, { error: 'the scan has ended or is saving its results' }]; });
  await signIn(page, '#/scans');
  await ready(page);
  await page.getByRole('button', { name: 'Cancel scan 30' }).click();
  await expect(page.getByRole('button', { name: 'No' })).toBeFocused();
  await axe0(page, 'list confirm open');
  await page.getByRole('button', { name: 'Yes' }).click();
  const row = page.locator('tr', { has: page.locator('#scan-link-30') });
  await expect(row.locator('.state')).toHaveText('done');
  await expect(row.locator('progress')).toHaveCount(0);
  await expect(page.locator('#scan-link-30')).toBeFocused();
});

test('D73-04 cancel a queued scan from the list: the row and the live line say canceled', async ({ page }) => {
  await stub(page, [scan(31, 'queued')]);
  await signIn(page, '#/scans');
  await ready(page);
  await page.getByRole('button', { name: 'Cancel scan 31' }).click();
  await page.getByRole('button', { name: 'Yes' }).click();
  const row = page.locator('tr', { has: page.locator('#scan-link-31') });
  await expect(row.locator('.state')).toHaveText('canceled');
  await expect(page.locator('.live[aria-live="polite"]')).toHaveText('Scan 31 of hermes-agent was canceled.');
  await expect(page.locator('.title-row .sub')).toHaveText('The latest scan, 31 of hermes-agent, was canceled.');
  await axe0(page, 'list canceled');
});

test('D71-09 screenshots: running on the scan page and the list, 1440 and 390, dark and light', async ({ page }) => {
  test.skip(!OUT, 'BERITE_E2E_OUT not set');
  const scans = [scan(42, 'running', { progress: prog(5, ['Grype', 'Opengrep']) }), scan(41, 'queued', { path: 'berite' }),
    scan(40, 'done', { ...DONE, path: 'shop', progress: prog(10, [], 900, 10) }), scan(39, 'canceled', { path: 'juice-shop', error: 'canceled', created_at: ago(3300), started_at: ago(3250), finished_at: ago(3000), progress: prog(4, ['Grype'], 3000, 10) }),
    scan(38, 'failed', { path: 'opensible', error: 'timeout', created_at: ago(7000), started_at: ago(6800), finished_at: ago(5000) })];
  await stub(page, scans);
  await signIn(page, '#/scans');
  for (const [w, h] of [[1440, 900], [390, 844]]) {
    await page.setViewportSize({ width: w, height: h });
    for (const colorScheme of ['dark', 'light'] as const) {
      await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
      await page.goto('/app/#/scans/42');
      await ready(page);
      await page.screenshot({ path: `${OUT}/scan-running-${w}-${colorScheme}.png`, fullPage: true });
      await page.goto('/app/#/scans');
      await ready(page);
      await page.screenshot({ path: `${OUT}/list-running-${w}-${colorScheme}.png`, fullPage: true });
    }
  }
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/app/#/scans/42');
  await ready(page);
  await page.getByRole('button', { name: 'Cancel scan' }).click();
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
    await page.screenshot({ path: `${OUT}/scan-confirm-1440-${colorScheme}.png` });
  }
});
