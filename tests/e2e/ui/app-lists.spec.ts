import { test, expect, type Page, type Route } from '@playwright/test';
import { signIn } from './app-helpers';

// How the app reads the paged /v1 lists: Findings asks for the statuses its view needs, the Scans poll pages until it
// reaches rows it has, and a list body cut off mid-way is an error, never a shorter list. Also which ignores the app
// calls an agent's: only a triage note can carry the MCP mark, not a .beriteignore or VEX reason.
// Stubbed /v1 (page.route), so any running Berite serves the app; only the token prompt is real.
// Env: BERITE_API_TOKEN. Run: npx playwright test ui/app-lists --project chromium --no-deps --workers 1
const T0 = '2026-12-05T08:00:00Z';
const fnd = (id: number, status: string, extra: object = {}) => ({ id, asset: '/scans/shop', kind: 'sast', severity: 'high', status,
  scanner: 'demo-checker', rule_id: `DEMO${id}`, title: `Demo issue ${id}`, file: `src/f${id}.py`, line: 1, first_seen: T0,
  last_seen: T0, last_seen_scan_id: 1, fingerprint: `h1:${String(id).padStart(16, '0')}`, reopen_count: 0, references: [],
  description: '', cwe: [], sources: [{ scanner: 'demo-checker', rule_id: `DEMO${id}` }], fixed_in: [], ignored_reason: null,
  ignored_note: null, ignored_at: null, kev: null, epss: null, risk: null, ...extra });
const scan = (id: number, status = 'done') => ({ id, path: `shop-${id}`, status, type: 'scan', scanner: 'gitleaks',
  created_at: new Date().toISOString(), started_at: T0, finished_at: status === 'done' ? T0 : null, findings: 0, new_findings: 0,
  fixed_findings: 0, coverage_gaps: [], progress: status === 'running' ? { total: 2, done: 1, running: ['Gitleaks'], updated_at: new Date().toISOString() } : null });

/** /v1/findings that honours ?status= like the API; records every query it was asked. */
async function findingsApi(page: Page, rows: object[], asked: string[]) {
  await page.route(/\/v1\/findings(\?|$)/, (r: Route) => {
    const q = new URL(r.request().url()).searchParams;
    asked.push(q.get('status') ?? '');
    const st = q.get('status') ?? 'all';
    return r.fulfill({ json: { findings: rows.filter((f: { status?: string }) => st === 'all' || f.status === st) } });
  });
}
/** /v1/scans that honours ?limit= and ?before= like the API (newest first). */
async function scansApi(page: Page, scans: { id: number }[]) {
  await page.route(/\/v1\/scans(\?|$)/, (r: Route) => {
    const q = new URL(r.request().url()).searchParams;
    const before = Number(q.get('before') ?? Infinity), limit = Number(q.get('limit') ?? 100);
    return r.fulfill({ json: { scans: scans.filter((s) => s.id < before).slice(0, limit) } });
  });
  await page.route(/\/v1\/repos(\?|$)/, (r: Route) => r.fulfill({ json: { repos: [], providers: [] } }));
}
const ready = (page: Page) => expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
const ids = (page: Page) => page.locator('tbody tr[data-id]').evaluateAll((rs) => rs.map((r) => Number(r.getAttribute('data-id'))));

test('Findings loads open and ignored findings first, and fixed ones only once Fixed is picked', async ({ page }) => {
  const asked: string[] = [];
  await findingsApi(page, [fnd(1, 'open'), fnd(2, 'fixed', { fixed_at: T0 }), fnd(3, 'ignored', { ignored_reason: 'false_positive', ignored_at: T0 })], asked);
  await scansApi(page, [scan(1)]);
  await signIn(page);
  await ready(page);
  expect(await ids(page)).toEqual([1]);
  expect(asked.sort(), 'no list of every finding').toEqual(['ignored', 'open']);
  await page.getByRole('combobox', { name: 'Status' }).selectOption('fixed');
  await expect.poll(() => ids(page)).toEqual([2]);
  await expect(page.locator('.title-row p.sub').first()).toHaveText('1 fixed finding across 1 repository; the most severe is high.');
  await page.getByRole('combobox', { name: 'Status' }).selectOption('all');
  await expect.poll(() => ids(page)).toEqual([3, 2, 1]);
  expect(asked.sort(), 'fixed asked once, nothing asked twice').toEqual(['fixed', 'ignored', 'open']);
});

test('a scan with nothing open or ignored shows the list, not "No findings yet"', async ({ page }) => {
  await findingsApi(page, [fnd(2, 'fixed', { fixed_at: T0 })], []);
  await scansApi(page, [scan(1)]);
  await signIn(page);
  await ready(page);
  await expect(page.getByText('No findings yet')).toHaveCount(0);
  await expect(page.locator('.title-row p.sub').first()).toHaveText('0 open findings across 0 repositories.');
});

test('"via MCP" only on a triage note: a VEX justification or .beriteignore note with the mark is not an agent\'s', async ({ page }) => {
  const mark = '[via MCP] ';
  await findingsApi(page, [
    fnd(1, 'ignored', { ignored_reason: 'vex', ignored_at: T0, ignored_note: `${mark}component_not_present`, vex: { status: 'not_affected', justification: `${mark}component_not_present` } }),
    fnd(2, 'ignored', { ignored_reason: 'ignore_file', ignored_at: T0, ignored_note: `${mark}(line 1)` }),
    fnd(3, 'ignored', { ignored_reason: 'false_positive', ignored_at: T0, ignored_note: `${mark}test fixture` }),
  ], []);
  await scansApi(page, [scan(1)]);
  await signIn(page, '#/findings?status=ignored');
  await ready(page);
  await expect(page.locator('.title-row p.sub').nth(1)).toHaveText('1 finding ignored over MCP by an agent. Show it');
  for (const id of [1, 2]) await expect(page.locator(`tr[data-id="${id}"] .tag`).filter({ hasText: 'via MCP' }), `finding ${id}`).toHaveCount(0);
  await expect(page.locator('tr[data-id="3"] .tag')).toHaveText('Ignored via MCP');
});

test('Scans: a burst of 150 new scans while one runs; the poll pages until it reaches the rows it has', async ({ page }) => {
  const scans = [scan(3, 'running'), scan(2), scan(1)];
  await scansApi(page, scans);
  await page.route(/\/v1\/findings(\?|$)/, (r: Route) => r.fulfill({ json: { findings: [] } }));
  await signIn(page, '#/scans');
  await expect(page.locator('#scan-link-3')).toBeVisible();
  for (let id = 4; id <= 153; id++) scans.unshift(scan(id));
  await expect(page.locator('#scan-link-153')).toBeVisible({ timeout: 10_000 });
  const shown = await page.locator('tbody a.rowlink').evaluateAll((as) => as.map((a) => Number(a.id.slice(10))));
  expect(shown).toEqual(scans.map((s) => s.id));
});

// the API sends 200 and then stops mid-list on a database error; the view must not take it as a short list
for (const [view, path, words] of [['Findings', '#/findings', "Couldn't load findings"], ['Scans', '#/scans', "Couldn't load scans"]] as const) {
  test(`${view}: a list cut off mid-way is an error with Retry, not a shorter list`, async ({ page }) => {
    await page.route(/\/v1\/(findings|scans)(\?|$)/, (r: Route) => r.fulfill({ status: 200, contentType: 'application/json',
      body: r.request().url().includes('findings') ? `{"findings":[${JSON.stringify(fnd(1, 'open'))},{"id":2,"ti` : `{"scans":[${JSON.stringify(scan(1))},{"id":2,"pa` }));
    await page.route(/\/v1\/repos(\?|$)/, (r: Route) => r.fulfill({ json: { repos: [], providers: [] } }));
    await signIn(page, path);
    const alert = page.getByRole('alert').filter({ hasText: words });
    await expect(alert).toHaveText(`${words}: the list arrived cut off. Retry`);
    await expect(page.locator('tbody tr[data-id], tbody a.rowlink')).toHaveCount(0);
  });
}

test('screen readers get a space between joined words: Last seen + first seen, Cancel scan + its number', async ({ page }) => {
  await findingsApi(page, [fnd(1, 'open')], []);
  await scansApi(page, [scan(2, 'running'), scan(1)]);
  await signIn(page);
  await ready(page);
  expect(await page.locator('tr[data-id="1"] .c-seen').textContent()).toMatch(/\S\sfirst \d{4}-/);
  await page.goto('/app/#/scans');
  await expect(page.getByRole('button', { name: 'Cancel scan 2' })).toHaveCount(1);
  expect(await page.getByRole('button', { name: 'Cancel scan 2' }).textContent()).toMatch(/^Cancel scan\s2$/);
});
