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

/** /v1/findings that honours ?status=, ?limit= and ?before= like the API (newest first); records the status and the query it was asked. */
async function findingsApi(page: Page, rows: { id: number, status?: string }[], asked: string[], queries: string[] = []) {
  await page.route(/\/v1\/findings(\?|$)/, (r: Route) => {
    const q = new URL(r.request().url()).searchParams;
    asked.push(q.get('status') ?? '');
    queries.push(q.toString());
    const st = q.get('status') ?? 'all', before = Number(q.get('before') ?? Infinity), limit = Number(q.get('limit') ?? 100);
    const findings = rows.filter((f) => (st === 'all' || f.status === st) && f.id < before).sort((a, b) => b.id - a.id).slice(0, limit);
    return r.fulfill({ json: { findings } });
  });
}
/** /v1/scans that honours ?limit= and ?before= like the API (newest first); records each query and how many rows it sent. */
async function scansApi(page: Page, scans: { id: number }[], asked: string[] = []) {
  await page.route(/\/v1\/scans(\?|$)/, (r: Route) => {
    const q = new URL(r.request().url()).searchParams;
    const before = Number(q.get('before') ?? Infinity), limit = Number(q.get('limit') ?? 100);
    const rows = scans.filter((s) => s.id < before).slice(0, limit);
    asked.push(`${q.toString()} → ${rows.length}`);
    return r.fulfill({ json: { scans: rows } });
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

test('Repos: while a repo scan runs, the poll reads only the newest scans, never the whole history', async ({ page }) => {
  const scans = [{ ...scan(1500, 'running'), path: null, repo: 'https://github.com/o/r', repo_id: 1, ref: 'HEAD' }, ...Array.from({ length: 1499 }, (_, i) => scan(1499 - i))];
  const asked: string[] = [];
  await scansApi(page, scans, asked);
  await signIn(page, '#/repos');
  await expect.poll(() => asked.length).toBeGreaterThan(0);
  await page.waitForTimeout(500); // the first load, whatever it reads, is done
  asked.length = 0;
  await expect.poll(() => asked.length, { timeout: 10_000 }).toBeGreaterThanOrEqual(2);
  expect(asked.slice(0, 2), 'one small page per poll').toEqual(['limit=20 → 20', 'limit=20 → 20']);
  scans.unshift(...Array.from({ length: 30 }, (_, i) => scan(1530 - i))); // newer scans push the running one off the first page
  asked.length = 0;
  await expect.poll(() => asked.length, { timeout: 10_000 }).toBeGreaterThanOrEqual(4);
  expect(asked.slice(0, 4), 'every poll reads down to the running scan, not only to the newest row it has').toEqual(
    ['limit=20 → 20', 'limit=20&before=1511 → 20', 'limit=20 → 20', 'limit=20&before=1511 → 20']);
  const i = scans.findIndex((s) => s.id === 1500);
  scans[i] = { ...scans[i], status: 'done', finished_at: T0, progress: null };
  await page.waitForTimeout(2500); // the poll that reads the scan as done
  const n = asked.length;
  await page.waitForTimeout(4500);
  expect(asked.length, 'no poll once no scan runs').toBe(n);
});

test('Scans loads the newest 100 scans, and Load older scans reads the next page before the oldest row', async ({ page }) => {
  const asked: string[] = [];
  await scansApi(page, Array.from({ length: 250 }, (_, i) => scan(250 - i)), asked);
  await page.route(/\/v1\/findings(\?|$)/, (r: Route) => r.fulfill({ json: { findings: [] } }));
  await signIn(page, '#/scans');
  await expect(page.locator('#scan-link-250')).toBeVisible();
  const links = page.locator('tbody a.rowlink');
  await expect(links).toHaveCount(100);
  const more = page.getByRole('button', { name: 'Load older scans' });
  await more.click();
  await expect(links).toHaveCount(200);
  await expect(more).toBeFocused();
  await more.press('Enter');
  await expect(links).toHaveCount(250);
  await expect(more).toHaveCount(0);
  await expect(page.locator('#scan-link-1'), 'focus stays at the end of the list').toBeFocused();
  expect(asked).toEqual(['limit=100 → 100', 'limit=100&before=151 → 100', 'limit=100&before=51 → 50']);
});

test('Findings reads every open finding, so an old critical one still leads "Most severe first"', async ({ page }) => {
  // the list is sorted and counted in the browser: a first page only would drop the oldest finding from both
  const rows = [fnd(1, 'open', { severity: 'critical' }), ...Array.from({ length: 1200 }, (_, i) => fnd(i + 2, 'open', { severity: 'low' }))];
  await findingsApi(page, rows, []);
  await scansApi(page, [scan(1)]);
  await signIn(page);
  await ready(page);
  await expect(page.locator('.title-row p.sub').first()).toHaveText('1,201 open findings across 1 repository; the most severe is critical.');
  expect((await ids(page))[0]).toBe(1);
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
