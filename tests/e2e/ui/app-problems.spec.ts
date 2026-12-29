import { test, expect, type Page, type Route } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { TOKEN, axe0, breakOff, noHScroll, ready } from './app-helpers';

// The Findings page's default: one row per problem, the places of the chosen one, and ignoring or restoring several at
// once. A stubbed /v1 (page.route) that groups, filters and changes made-up findings like the API does.
// Run alone: BERITE_BASE_URL=http://127.0.0.1:4173 BERITE_API_TOKEN=x npx playwright test ui/app-problems --project chromium --project firefox --no-deps
test.use({ extraHTTPHeaders: {}, viewport: { width: 1280, height: 800 } });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

const SHOP = 'https://github.com/acme/shop', MAIL = 'https://github.com/acme/mail';
const WEB = 'harbor.example.com/shop/web:stable', API = 'harbor.example.com/shop/api:stable';
const day = (d: number) => `2026-12-${String(d).padStart(2, '0')}T08:12:00Z`;
const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
type Finding = Record<string, any> & { id: number; problem: string; status: string; severity: string };
/** One finding; `problem` is the stub's own name for its group, which the real API never sends. */
const finding = (id: number, problem: string, extra: object): Finding => ({ id, problem, asset: SHOP, account: null, kind: 'dependency', severity: 'high', status: 'open',
  scanner: 'grype', rule_id: 'R', title: 'Made-up', file: '', line: null, purl: null, fixed_in: [], first_seen: day(20), last_seen: day(25), last_seen_scan_id: 1,
  fingerprint: `h1:${String(id).padStart(16, '0')}`, reopen_count: 0, references: [], cwe: [], description: 'Made-up.', kev: null, epss: null, risk: null, reachable: null,
  ignored_reason: null, ignored_note: null, ignored_at: null, sources: [{ scanner: 'grype', rule_id: 'R' }], ...extra });
const cve = (id: number, n: number, asset: string, extra: object = {}) => finding(id, 'openssl', { asset, rule_id: `CVE-2026-1000${n}`, title: `Made-up flaw ${n} in openssl`,
  purl: 'pkg:deb/debian/openssl@3.0.15-1?arch=amd64', severity: ['critical', 'high', 'medium'][n - 1], fixed_in: n < 3 ? [`3.0.1${8 - n}`] : [], kev: n === 1, epss: n === 1 ? 0.91 : 0.01, first_seen: day(asset === WEB ? 24 : 20), ...extra });
const pod = (id: number, resource: string, extra: object = {}) => finding(id, 'C-0013', { asset: 'kubernetes', account: 'demo', kind: 'cloud', rule_id: 'C-0013', title: 'Non-root containers',
  resource, region: 'shop', first_seen: day(25), resolution: 'Set runAsNonRoot to true.', ...extra });
const ignored = { status: 'ignored', ignored_reason: 'accepted_risk', ignored_at: day(2) };
const findings = (): Finding[] => [
  cve(1, 1, API), cve(2, 1, WEB), cve(3, 2, API), cve(4, 2, WEB), cve(5, 3, WEB),
  pod(6, 'Deployment/checkout'), pod(7, 'Deployment/mailer'), pod(8, 'Deployment/old', ignored), pod(9, 'CronJob/older', ignored),
  finding(10, 'key', { kind: 'secret', rule_id: 'github-pat', title: 'github-pat', file: 'config/settings.py', line: 3, first_seen: day(2) }),
  finding(11, 'B602', { kind: 'sast', rule_id: 'B602', title: 'subprocess call with shell=True', file: 'tools/deploy.py', line: 10, severity: 'medium', first_seen: day(1) }),
  finding(12, 'B602', { asset: MAIL, kind: 'sast', rule_id: 'B602', title: 'subprocess call with shell=True', file: 'tools/send.py', line: 20, severity: 'medium', first_seen: day(1) }),
];

/** The /v1 of these findings. `on` may answer a request itself; `lists`, `places` and `patches` log what was asked. */
async function stub(page: Page, store = findings(), on: (r: Route, url: URL) => Promise<unknown> | undefined = () => undefined) {
  const log = { store, lists: [] as URLSearchParams[], places: [] as URLSearchParams[], every: 0, patches: [] as Record<string, any>[] };
  const pick = (p: URLSearchParams, status = p.get('status')) => store.filter((f) => (!status || status === 'all' || f.status === status) && (!p.get('kind') || f.kind === p.get('kind'))
    && (!p.get('asset') || (f.asset === p.get('asset') && f.account === p.get('account'))) && (!p.get('like') || f.problem === store.find((x) => String(x.id) === p.get('like'))?.problem));
  const row = (list: Finding[], whole: Finding[]) => {
    const [first] = [...list].sort((a, b) => a.id - b.id), best = (k: string) => { const v = list.map((f) => f[k]).filter((x) => x != null); return v.length ? v.sort().at(-1) : null; };
    const n = (s: string) => whole.filter((f) => f.status === s).length, rules = new Set(list.map((f) => f.rule_id)), fix = new Set(list.map((f) => f.fixed_in.join()));
    return { id: Math.min(...whole.map((f) => f.id)), kind: first.kind, title: first.kind === 'dependency' ? /([^/@]+)@/.exec(first.purl)![1] : first.title, severity: SEVS.find((s) => list.some((f) => f.severity === s)),
      places: list.length, assets: new Set(list.map((f) => f.asset)).size, rules: rules.size, fixable: [...rules].filter((r) => list.some((f) => f.rule_id === r && f.fixed_in.length)).length,
      open: n('open'), ignored: n('ignored'), fixed: n('fixed'), newest: best('first_seen'), kev: best('kev'), epss: best('epss'), risk: best('risk'), reachable: 0, not_reachable: 0,
      fixed_in: fix.size === 1 ? first.fixed_in : [], place: { id: first.id, asset: first.asset, account: first.account, rule_id: first.rule_id, file: first.file, line: first.line, purl: first.purl, license: null, url: null, method: null, resource: first.resource ?? null } };
  };
  await page.route(/\/v1\//, async (r) => {
    const req = r.request(), url = new URL(req.url()), p = url.searchParams, json = (body: unknown) => r.fulfill({ json: body });
    if (url.pathname === '/v1/findings/groups') log.lists.push(p);
    if (req.method() === 'PATCH') log.patches.push(req.postDataJSON());
    if (await on(r, url)) return;
    if (url.pathname === '/v1/scans') return json({ scans: [{ id: 1, repo: SHOP, status: 'done', created_at: day(24) }, { id: 2, image: WEB, status: 'done', created_at: day(24) }, { id: 3, image: API, status: 'done', created_at: day(24) }] });
    if (url.pathname === '/v1/repos') return json({ repos: [], providers: [] });
    if (url.pathname === '/v1/findings/groups') {
      const by = Map.groupBy(pick(p), (f) => f.problem);
      const all = [...by.values()].map((l) => row(l, pick(p, 'all').filter((f) => f.problem === l[0].problem))).sort((a, b) => SEVS.indexOf(a.severity!) - SEVS.indexOf(b.severity!) || b.newest.localeCompare(a.newest));
      const count = (s: string) => all.filter((g) => g.severity === s).length;
      const assets = [...Map.groupBy(store, (f) => f.asset)].map(([asset, l]) => ({ asset, account: l[0].account, places: l.filter((f) => !p.get('status') || p.get('status') === 'all' || f.status === p.get('status')).length, mcp_ignored: l.filter((f) => f.status === 'ignored' && f.ignored_note?.startsWith('[via MCP] ')).length }));
      return json({ total: { groups: all.length, places: pick(p).length, ...Object.fromEntries(SEVS.map((s) => [s, count(s)])) }, pr_copies: 3, assets,
        groups: all.filter((g) => !p.get('severity') || g.severity === p.get('severity')).slice(0, Number(p.get('limit') ?? 100)) });
    }
    if (url.pathname === '/v1/findings' && req.method() === 'PATCH') {
      const { ids, status, reason, note } = req.postDataJSON();
      const hit = store.filter((f) => ids.includes(f.id) && f.status === (status === 'ignored' ? 'open' : 'ignored'));
      for (const f of hit) Object.assign(f, { status, ignored_reason: reason ?? null, ignored_note: note || null });
      return json({ changed: hit.length });
    }
    if (url.pathname === '/v1/findings') {
      if (p.has('like')) log.places.push(p); else log.every++;
      return json({ findings: pick(p).filter((f) => !p.get('before') || f.id < Number(p.get('before'))).sort((a, b) => b.id - a.id).slice(0, Number(p.get('limit') ?? 100)) });
    }
    if (/^\/v1\/findings\/\d+$/.test(url.pathname)) {
      const one = store.find((f) => url.pathname.endsWith(`/${f.id}`));
      return one ? json(one) : r.fulfill({ status: 404, json: { error: 'no such finding' } });
    }
    return json({ enabled: false }); // OpenProject, Taiga: off
  });
  return log;
}
/** Opens the route as typed: signIn() of the helpers would add ?view=all. */
async function open(page: Page, hash = '#/findings') {
  await page.addInitScript((t) => sessionStorage.setItem('berite.token', t), TOKEN);
  await page.goto(`/app/${hash}`);
  await ready(page);
}
const rows = (page: Page) => page.locator('.list tbody tr[data-id]');
const row = (page: Page, name: string) => page.locator('.list').getByRole('button', { name: new RegExp(`^${name}`) });
const panel = (page: Page) => page.locator('#places');
const tick = (page: Page, name: string | RegExp) => panel(page).getByRole('checkbox', { name });
const button = (page: Page, name: string | RegExp) => panel(page).getByRole('button', { name });
const query = (page: Page) => new URLSearchParams(new URL(page.url()).hash.split('?')[1]);

test('PB-01 the default: a row per problem, its numbers, and the first one\'s places with nothing ticked', async ({ page }) => {
  const log = await stub(page);
  await open(page);
  await expect(page.locator('.title-row')).toContainText('4 problems in 10 open places across 2 repositories, 2 images and 1 cluster; the most severe is critical.');
  await expect(page.locator('.title-row')).toContainText('3 more findings are copies of these in open pull requests.');
  await expect(page.getByRole('group', { name: 'Filter by severity' }).getByRole('button')).toHaveText([/^All\s*4$/, /^Critical\s*1$/, /^High\s*2$/, /^Medium\s*1$/, /^Low\s*0$/, /^Info\s*0$/]);
  await expect(page.locator('.list th')).toHaveText(['Severity', 'Problem', 'Places', 'Newest place']);
  await expect(rows(page)).toHaveText([
    /critical\s*openssl\s*dependency · Known exploited · EPSS\s91% · 3 vulnerabilities · fix for 2.*5\s*2 assets\s*2026-12-24$/,
    /high\s*Failed: Non-root containers\s*Cloud · Check: C-0013 · 2 ignored.*2\s*1 cluster\s*2026-12-25$/,
    /high\s*github-pat\s*secret.*config\/settings\.py:3\s*acme\/shop.*2026-12-02$/,
    /medium\s*subprocess call with shell=True\s*Code · B602.*2\s*2 repositories\s*2026-12-01$/,
  ]);
  await expect(panel(page).getByRole('heading', { level: 2 })).toHaveText('openssl');
  await expect(panel(page)).toContainText('5 places: 3 vulnerabilities in 2 images');
  await expect(panel(page).getByRole('checkbox', { checked: true })).toHaveCount(0);
  await expect(panel(page).locator('.g .fold')).toHaveText([/^CVE-2026-10001 critical Known exploited · Fixed in 3\.0\.17$/, /^CVE-2026-10002 high Fixed in 3\.0\.16$/, /^CVE-2026-10003 medium No fix known yet$/]);
  expect(log.every, 'the page never downloads every finding').toBe(0);
  expect(await page.locator('style, [style]').count(), 'no inline style').toBe(0);
});

test('PB-02 tick one CVE and ignore it: only its places are sent; then restore them', async ({ page }) => {
  const log = await stub(page);
  await open(page);
  await expect(button(page, 'Ignore…')).toHaveAttribute('aria-disabled', 'true');
  await button(page, 'Ignore…').press('Enter'); // click() would wait for it to be enabled
  await expect(panel(page).getByRole('alert').filter({ hasText: 'Tick at least one open place first.' })).toBeVisible();
  await tick(page, 'Select 2 places of CVE-2026-10001').check();
  await expect(tick(page, 'Select all 5')).toHaveJSProperty('indeterminate', true);
  await button(page, 'Ignore 2 places…').click();
  await button(page, 'Ignore 2 places').click(); // no reason yet
  await expect(panel(page).getByRole('alert').filter({ hasText: 'Choose a reason' })).toBeVisible();
  expect(log.patches).toEqual([]);
  await panel(page).getByRole('radio', { name: 'Accepted risk' }).check();
  await panel(page).getByLabel('Note').fill('  until the next base image ');
  await button(page, 'Ignore 2 places').click();
  await expect(panel(page).locator('[aria-live]')).toHaveText('Ignored 2 places as accepted risk. Later scans keep them ignored.');
  expect(log.patches).toEqual([{ ids: [2, 1], status: 'ignored', reason: 'accepted_risk', note: 'until the next base image' }]);
  await expect(button(page, 'Ignore…')).toBeFocused();
  await expect(panel(page).locator('.g')).toHaveCount(2); // CVE-2026-10001 is gone from the open places
  await expect(row(page, 'openssl')).toHaveAccessibleName(/2 ignored, 3 places/); // the row says so
  await expect(rows(page).first()).toContainText('high');

  await page.getByRole('combobox', { name: 'Status' }).selectOption('ignored');
  await row(page, 'openssl').click();
  await tick(page, 'Select all 2').check();
  await button(page, 'Restore 2 places').click();
  await expect(panel(page).locator('[aria-live]')).toHaveText('Restored 2 places. They count in scans again.');
  expect(log.patches[1]).toEqual({ ids: [2, 1], status: 'open' });
  await expect(panel(page)).toContainText('No place matches these filters now.'); // the panel stays on the problem
  await expect(rows(page)).toHaveCount(1);
});

test('PB-03 a ticket\'s link opens its finding, Back shows the places of its problem', async ({ page }) => {
  await stub(page);
  await open(page, '#/findings?f=4&status=all');
  const detail = page.locator('#detail');
  await expect(detail.getByRole('heading', { level: 2 })).toHaveText('Made-up flaw 2 in openssl');
  await expect(panel(page)).toBeHidden();
  await detail.getByRole('button', { name: 'Back to the places' }).click();
  await expect(panel(page).getByRole('heading', { level: 2 })).toHaveText('openssl');
  await expect(row(page, 'openssl')).toHaveAttribute('aria-current', 'true');
  expect(query(page).get('status')).toBe('all');
  await page.goto('/app/#/findings?f=999&status=all');
  await page.reload();
  await expect(page.getByRole('alert').filter({ hasText: /finding 999/ })).toBeVisible();
});

test('PB-04 keyboard only: a row, a place\'s tick box, the form, and a place\'s finding and back', async ({ page }) => {
  const log = await stub(page);
  await open(page);
  const tab = async (to: () => Promise<boolean>) => { for (let i = 0; i < 60; i++) { await page.keyboard.press('Tab'); if (await to()) return; } throw new Error('never reached'); };
  const at = (sel: string) => () => page.evaluate((s) => !!document.activeElement?.matches(s), sel);
  await row(page, 'openssl').focus();
  await tab(at('[data-id="6"] .rowbtn'));
  await page.keyboard.press('Enter');
  await expect(page.locator('#places-title')).toBeFocused();
  await expect(page.locator('#places-title')).toHaveText('Failed: Non-root containers');
  await tab(at('[aria-label^="Select Deployment/checkout"]'));
  await page.keyboard.press('Space');
  await expect(tick(page, /^Select Deployment\/checkout, Kubernetes · demo, namespace shop/)).toBeChecked();
  await tab(at('#places-ignore'));
  await page.keyboard.press('Enter');
  await expect(page.locator('#places-reason')).toBeFocused();
  await page.keyboard.press('Space');
  await tab(at('button[type="submit"]'));
  await page.keyboard.press('Enter');
  await expect(panel(page).locator('[aria-live]')).toHaveText('Ignored 1 place as false positive. Later scans keep it ignored.');
  await expect(page.locator('#places-ignore')).toBeFocused();
  expect(log.patches).toEqual([{ ids: [6], status: 'ignored', reason: 'false_positive', note: '' }]);
  await page.locator('[data-place="7"]').focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#detail-title')).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(page.locator('[data-place="7"]')).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(row(page, 'Failed: Non-root containers')).toBeFocused();
});

for (const [size, viewport, scale] of [['1280 px', { width: 1280, height: 800 }, 1], ['390 px', { width: 390, height: 844 }, 1], ['1280 px at 200% zoom', { width: 640, height: 400 }, 2]] as const) {
  test.describe(size, () => {
    test.use({ viewport, deviceScaleFactor: scale });
    test(`PB-05 axe 0 in both themes and no horizontal scroll at ${size}: list, ticked places, form`, async ({ page }) => {
      await stub(page);
      await open(page);
      await axe0(page, 'list');
      await noHScroll(page);
      if (viewport.width < 701) await row(page, 'openssl').click();
      await tick(page, 'Select 2 places of CVE-2026-10001').check();
      await axe0(page, 'ticked places');
      await noHScroll(page);
      await button(page, 'Ignore 2 places…').click();
      await button(page, 'Ignore 2 places').click();
      await expect(panel(page).getByRole('alert').filter({ hasText: 'Choose a reason' })).toBeVisible();
      await axe0(page, 'form with its error');
      await noHScroll(page);
      await panel(page).getByRole('radio', { name: 'Accepted risk' }).check();
      await button(page, 'Ignore 2 places').click();
      await expect(panel(page).locator('[aria-live]')).toHaveText(/^Ignored 2 places/);
      await axe0(page, 'success');
      await noHScroll(page);
      expect(await page.locator('style, [style]').count(), 'no inline style').toBe(0);
    });
  });
}

test('PB-06 View: Every finding is the old list, with the filters kept; a saved ?view=all opens it', async ({ page }) => {
  const log = await stub(page);
  await open(page, '#/findings?kind=dependency');
  const view = page.getByRole('combobox', { name: 'View' });
  await expect(view).toHaveValue('');
  await view.selectOption('all');
  await expect(rows(page)).toHaveCount(5);
  await expect(page.locator('.list th')).toHaveText(['Severity', 'Finding', 'Location', 'Reported by', 'Last seen']);
  expect(query(page).get('kind')).toBe('dependency');
  const asked = log.lists.length;
  await page.goto('/app/#/findings?view=all&status=all');
  await page.reload();
  await expect(rows(page)).toHaveCount(12);
  expect(log.lists.length, 'the old list never asks for problems').toBe(asked);
  await view.selectOption('');
  await expect(rows(page)).toHaveCount(4);
});

test('PB-07 409: nothing changed, the ticks and the note stay, and only the reader tries again', async ({ page }) => {
  let busy = true;
  const log = await stub(page, findings(), (r) => (busy && r.request().method() === 'PATCH'
    ? r.fulfill({ status: 409, json: { error: 'a scan is saving some of these findings and nothing was changed: try again' } }).then(() => true) : undefined));
  await open(page);
  await tick(page, 'Select all 5').check();
  await button(page, 'Ignore 5 places…').click();
  await panel(page).getByRole('radio', { name: 'False positive' }).check();
  await panel(page).getByLabel('Note').fill('not our copy');
  await button(page, 'Ignore 5 places').click();
  await expect(panel(page).getByRole('alert').filter({ hasText: 'Nothing was changed.' })).toHaveText('Nothing was changed. A scan is saving some of these places. Try again; after a big scan it can take a minute.');
  await expect(tick(page, 'Select all 5')).toBeChecked();
  await expect(panel(page).getByLabel('Note')).toHaveValue('not our copy');
  await expect(button(page, 'Ignore 5 places')).toBeFocused();
  await page.waitForTimeout(1500);
  expect(log.patches, 'no automatic retry').toHaveLength(1);
  busy = false;
  await button(page, 'Ignore 5 places').click();
  await expect(panel(page).locator('[aria-live]')).toHaveText('Ignored 5 places as false positive. Later scans keep them ignored.');
  expect(log.patches[1]).toEqual(log.patches[0]);
});

test('PB-08 503: the page says to filter, and the filters are still there to do it', async ({ page }) => {
  await stub(page, findings(), (r, url) => (url.pathname.endsWith('/groups') && !url.searchParams.has('kind')
    ? r.fulfill({ status: 503, json: { error: 'the list took too long: filter by asset or kind' } }).then(() => true) : undefined));
  await open(page);
  const alert = page.getByRole('alert').filter({ hasText: 'took too long' });
  await expect(alert).toHaveText('The list took too long. Pick a kind to make it shorter. Retry'); // no asset is known yet
  await expect(rows(page)).toHaveCount(0);
  await axe0(page, 'the list took too long');
  const kind = page.getByRole('combobox', { name: 'Kind' });
  await kind.selectOption('secret');
  await expect(rows(page)).toHaveCount(1);
  await expect(alert).toHaveCount(0);
  await kind.selectOption('');
  await expect(alert).toHaveText('The list took too long. Pick an asset or a kind to make it shorter. Retry');
  await expect(rows(page), 'the old rows would pass for this answer').toHaveCount(0);
  await expect(page.getByRole('combobox', { name: 'Asset' }).getByRole('option')).toHaveCount(6);
});

test('PB-09 more than 1,000 places: "Select" claims only what is loaded, and a failure half-way says what changed', async ({ page }) => {
  const many = Array.from({ length: 2300 }, (_, i) => finding(i + 1, 'linux', { asset: WEB, rule_id: `CVE-2026-${30000 + (i % 40)}`, purl: 'pkg:deb/debian/linux@6.1.0', file: `f${i}` }));
  let fail = true;
  const log = await stub(page, many, (r) => (fail && r.request().method() === 'PATCH' && log.patches.length > 1 ? r.abort().then(() => true) : undefined));
  await open(page);
  await expect(panel(page)).toContainText('200 of 2,300 places loaded.');
  await tick(page, 'Select the 200 loaded places').check();
  expect(await page.evaluate(() => scrollY)).toBe(0);
  await expect(button(page, 'Ignore 200 places…'), 'in sight under a long list, before any scrolling').toBeInViewport({ ratio: 1 });
  const edge = async (sel: string) => { const b = (await page.locator(sel).boundingBox())!; return b.y + b.height; };
  expect(Math.abs(await edge('#places .bar') - await edge('#places')), 'no row shows under the bar').toBeLessThanOrEqual(1);
  await button(page, 'Load 1,000 more').click();
  await expect(tick(page, 'Select the 1,200 loaded places')).toHaveJSProperty('indeterminate', true); // the new ones aren't ticked
  await expect(button(page, 'Ignore 200 places…')).toBeVisible();
  await button(page, 'Load 1,000 more').click();
  await button(page, 'Load 100 more').click();
  await tick(page, 'Select all 2,300').check();
  await button(page, 'Ignore 2,300 places…').click();
  await panel(page).getByRole('radio', { name: 'Accepted risk' }).check();
  many[2299].status = 'ignored'; // someone else was faster with one
  await button(page, 'Ignore 2,300 places').click();
  await expect(panel(page).getByRole('alert').filter({ hasText: 'then it stopped' })).toHaveText('Ignored 999 of 2,300 places, then it stopped. 1 had already changed, so it stays as it is. The other 1,300 are still ticked. Berite didn’t answer, so the last request may or may not have worked. Trying again is safe.');
  expect(log.patches.map((p) => p.ids.length)).toEqual([1000, 1000]);
  fail = false;
  await button(page, 'Ignore 1,300 places').click();
  await expect(panel(page).locator('[aria-live]')).toHaveText('Ignored 1,300 places as accepted risk. Later scans keep them ignored.');
  expect(log.patches.map((p) => p.ids.length)).toEqual([1000, 1000, 1000, 300]);
  expect(many.every((f) => f.status === 'ignored')).toBe(true);
});

test('PB-10 a slow answer: the old rows stay and it says "Loading…"; one that a newer request overtook is dropped', async ({ page }) => {
  let release = () => {};
  const held = new Promise<void>((done) => { release = done; });
  await stub(page, findings(), (r, url) => (url.pathname.endsWith('/groups') && url.searchParams.get('kind') === 'dependency' ? held.then(() => false) : undefined));
  await open(page);
  const kind = page.getByRole('combobox', { name: 'Kind' });
  await kind.selectOption('dependency');
  await expect(page.locator('.filters [aria-live]')).toHaveText('Loading…');
  await expect(page.locator('.list')).toHaveAttribute('aria-busy', 'true');
  await expect(rows(page)).toHaveCount(4);
  await kind.selectOption('secret');
  await expect(rows(page)).toHaveText([/github-pat/]);
  release();
  await page.waitForTimeout(500);
  await expect(rows(page)).toHaveText([/github-pat/]);
  await expect(page.locator('.filters [aria-live]')).toHaveText('1–1 of 1');
});

test('PB-11 a hostile package name, path and image stay text, with hidden characters shown', async ({ page }) => {
  const bad = '<img src=x onerror=document.title=1>';
  await stub(page, [
    finding(1, 'bad', { asset: `harbor.example.com/${bad}\u202egnp`, purl: `pkg:npm/pad\u202e<b>x@1`, rule_id: `CVE-1${bad}`, file: `a\u200b/${bad}`, fixed_in: [`2\u202e${bad}`] }),
    finding(2, 'bad', { asset: MAIL, purl: `pkg:npm/pad\u202e<b>x@1`, rule_id: `CVE-1${bad}`, file: `a\u200b/${bad}`, fixed_in: [`2\u202e${bad}`] }),
    finding(3, 'code', { asset: MAIL, kind: 'sast', title: `run\u202e${bad}`, rule_id: `r\u2066${bad}`, file: `src/\u202e${bad}.py`, line: 3, severity: 'low' }),
  ]);
  await open(page);
  await expect(rows(page).first()).toContainText('pad\\u{202E}<b>x');
  await expect(panel(page)).toContainText(`harbor.example.com/${bad}\\u{202E}gnp`);
  await expect(panel(page)).toContainText(`Fixed in 2\\u{202E}${bad}`);
  await rows(page).nth(1).getByRole('button').click();
  await expect(panel(page)).toContainText(`src/\\u{202E}${bad}.py:3`);
  expect(await page.locator('main img, main b').count()).toBe(0);
  expect(await page.locator('main').evaluate((m) => /[\u200b\u202a-\u202e\u2066-\u2069]/.test(m.textContent! + [...m.querySelectorAll('[aria-label], [title]')].map((e) => `${e.getAttribute('aria-label')}${e.getAttribute('title')}`).join(''))), 'a hidden character').toBe(false);
  await expect(page).toHaveTitle(/Berite/);
});

test('PB-12 every filter goes to the server; a saved link\'s labels and "unknown" reachability too', async ({ page }) => {
  const log = await stub(page);
  await open(page, `#/findings?repo=${encodeURIComponent('Kubernetes · demo')}&scan=1`);
  const last = () => Object.fromEntries(log.lists.at(-1)!);
  expect(last()).toEqual({ status: 'open', scan: '1', asset: 'kubernetes', account: 'demo', limit: '100' });
  await expect(rows(page)).toHaveCount(1);
  await expect(page.getByRole('combobox', { name: 'Asset' })).toHaveValue('Kubernetes · demo');
  await expect.poll(() => Object.fromEntries(log.places.at(-1)!)).toEqual({ like: '6', status: 'open', scan: '1', asset: 'kubernetes', account: 'demo', limit: '200' });
  await page.getByRole('combobox', { name: 'Asset' }).selectOption('');
  await page.getByRole('combobox', { name: 'Reachability' }).selectOption('unknown');
  await expect.poll(last).toEqual({ status: 'open', scan: '1', kind: 'dependency', reachable: 'unknown', limit: '100' });
  await page.goto('/app/#/findings?sev=high&sort=risk&kev=true&via=mcp&status=ignored');
  await expect.poll(last).toEqual({ status: 'ignored', kev: 'true', via: 'mcp', severity: 'high', sort: 'risk', limit: '100' });
});

test('PB-13 "Show 100 more" asks for a longer list and keeps the focus; past 1,000 it asks for a filter', async ({ page }) => {
  const log = await stub(page, Array.from({ length: 1150 }, (_, i) => finding(i + 1, `p${i}`, { purl: `pkg:npm/pad-${i}@1`, rule_id: `CVE-${i}` })));
  await open(page);
  await expect(rows(page)).toHaveCount(100);
  const more = page.locator('.list .more button');
  await more.click();
  await expect(rows(page)).toHaveCount(200);
  await expect(more).toBeFocused();
  expect(log.lists.at(-1)!.get('limit')).toBe('200');
  for (let n = 300; n <= 1000; n += 100) { await more.click(); await expect(rows(page)).toHaveCount(n); }
  await expect(more).toHaveCount(0);
  await expect(page.locator('.list .more')).toHaveText('These are the first 1,000 problems. Pick an asset, a kind or a severity to see the others.');
});

test('PB-14 no network: the list says so and Retry loads it; an ignore under an agent\'s name stays in sight', async ({ page }) => {
  let down = true;
  const store = findings();
  Object.assign(store[7], { ignored_note: '[via MCP] looks fine' });
  await stub(page, store, (r, url) => (down && url.pathname.endsWith('/groups') ? r.abort().then(() => true) : undefined));
  await open(page);
  const alert = page.getByRole('alert').filter({ hasText: "Couldn't load findings" });
  await expect(alert).toContainText('Berite is not reachable');
  down = false;
  await alert.getByRole('button', { name: 'Retry' }).click();
  await expect(rows(page)).toHaveCount(4);
  await expect(page.locator('.title-row')).toContainText('1 finding ignored over MCP by an agent.');
  await page.locator('.title-row').getByRole('button', { name: 'Show it' }).click();
  expect(query(page).get('via')).toBe('mcp');
  await expect(panel(page)).toContainText('ignored via MCP');
});

test('PB-15 on a phone the places replace the list, and Back returns to the row', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await stub(page);
  await open(page);
  await expect(panel(page)).toHaveCount(0);
  await row(page, 'openssl').click();
  await expect(page.locator('.list')).toBeHidden();
  await expect(page.locator('#places-title')).toBeFocused();
  await page.locator('[data-place="2"]').click();
  await expect(page.locator('#detail-title')).toBeFocused();
  await page.getByRole('button', { name: 'Back to the places' }).click();
  await expect(page.locator('[data-place="2"]')).toBeFocused();
  await page.getByRole('button', { name: 'Back to findings' }).click();
  await expect(row(page, 'openssl')).toBeFocused();
  await expect(panel(page)).toHaveCount(0);
});

test('PB-16 ticks stay while a place is open and come back with it; Expand keeps them too', async ({ page }) => {
  await stub(page);
  await open(page);
  await tick(page, 'Select 2 places of CVE-2026-10002').check();
  await page.locator('[data-place="2"]').click();
  await expect(panel(page)).toBeHidden();
  await page.getByRole('button', { name: 'Back to the places' }).click();
  await expect(tick(page, 'Select 2 places of CVE-2026-10002')).toBeChecked();
  await button(page, 'Expand').click();
  await expect(page.locator('.list')).toBeHidden();
  await expect(tick(page, 'Select 2 places of CVE-2026-10002')).toBeChecked();
  await button(page, 'Back to findings').click();
  await expect(row(page, 'openssl')).toBeFocused();
  await expect(page.getByRole('separator', { name: 'Width of the finding details' })).toBeVisible();
});

// ---- Download CSV ----
const csvButton = (page: Page) => page.locator('main').getByRole('button', { name: /^Download/ });
const isCsv = (url: URL) => url.pathname === '/v1/findings.csv';
const TABLE = '\uFEFFid,severity\r\n1,critical\r\n';

test('PB-32 "Download CSV" says how many rows come, copies in pull requests too, asks with the token and saves the file as it came', async ({ page }) => {
  const asked: string[] = [];
  await stub(page, findings(), (r, url) => (isCsv(url) ? r.fulfill({ contentType: 'text/csv; charset=utf-8', body: TABLE }).then(() => asked.push(`${url.search} ${r.request().headers().authorization}`)) : undefined));
  await open(page);
  await expect(page.locator('.title-row')).toContainText('4 problems in 10 open places'); // and 3 copies
  await expect(csvButton(page)).toHaveText('Download CSV, 13 rows');
  const [d] = await Promise.all([page.waitForEvent('download'), csvButton(page).click()]);
  expect(d.suggestedFilename()).toMatch(/^berite-findings-\d{4}-\d\d-\d\d\.csv$/);
  expect(readFileSync((await d.path())!, 'utf8')).toBe(TABLE);
  expect(asked).toEqual([`?status=open Bearer ${TOKEN}`]);
});

test('PB-33 "Download CSV" sends the filters the list was asked with, in both views; without a match there is no button', async ({ page }) => {
  const asked: string[] = [];
  const log = await stub(page, findings(), (r, url) => (isCsv(url) ? r.fulfill({ contentType: 'text/csv', body: TABLE }).then(() => asked.push(url.search.slice(1))) : undefined));
  const cluster = encodeURIComponent('Kubernetes · demo'), all = 'view=all&';
  for (const [hash, name, want] of [
    [`repo=${cluster}&scan=1`, 'Download CSV, 5 rows', 'status=open&scan=1&asset=kubernetes&account=demo'],
    [`repo=${encodeURIComponent(SHOP)}`, 'Download CSV, 5 rows', `status=open&asset=${encodeURIComponent(SHOP)}`], // an asset as an address, not as its label
    ['reachable=unknown&sort=risk', 'Download CSV, 8 rows', 'status=open&kind=dependency&reachable=unknown&sort=risk'],
    ['status=all&kind=cloud&kev=true&via=mcp', 'Download CSV, 7 rows', 'status=all&kind=cloud&kev=true&via=mcp'],
    ['sev=high', 'Download CSV', 'status=open&severity=high'], // a high problem can have medium places: the number is not known
    [`${all}scan=1`, 'Download CSV, 10 rows', 'status=open'], // that view shows every scan's
    [`${all}repo=${cluster}&status=all`, 'Download CSV, 4 rows', 'status=all&asset=kubernetes&account=demo'],
    [`${all}sev=high&sort=risk&kind=dependency`, 'Download CSV, 2 rows', 'status=open&kind=dependency&severity=high&sort=risk'],
    [`${all}reachable=unknown`, 'Download CSV, 5 rows', 'status=open&kind=dependency&reachable=unknown'],
  ]) {
    asked.length = 0;
    await page.goto('about:blank');
    await open(page, `#/findings?${hash}`);
    await expect(csvButton(page), hash).toHaveText(name);
    await Promise.all([page.waitForEvent('download'), csvButton(page).click()]);
    expect(asked, hash).toEqual([want]);
    if (hash.startsWith(all)) continue;
    const list = new URLSearchParams(log.lists.at(-1)!);
    list.delete('limit');
    expect(Object.fromEntries(new URLSearchParams(asked[0])), hash).toEqual(Object.fromEntries(list));
  }
  for (const hash of ['sev=low', 'kind=dast', `${all}kind=dast`, `${all}sev=low`]) {
    await page.goto('about:blank');
    await open(page, `#/findings?${hash}`);
    await expect(page.locator('.list td.empty')).toBeVisible();
    await expect(csvButton(page), hash).toHaveCount(0);
  }
});

test('PB-34 "Download CSV", keyboard only: while it runs the button says so and a second Enter sends nothing; one that breaks off says so and saves nothing', async ({ page }) => {
  let go = () => {}, asked = 0, saved = 0, cut = false;
  page.on('download', () => { saved++; });
  await stub(page, findings(), (r, url) => {
    if (!isCsv(url)) return undefined;
    asked++;
    return cut ? breakOff(r).then(() => true) : new Promise<void>((done) => { go = done; }).then(() => r.fulfill({ contentType: 'text/csv', body: TABLE })).then(() => true);
  });
  await open(page);
  await page.locator('.ledger button').first().focus();
  for (let i = 0; i < 5 && !await csvButton(page).evaluate((b) => b === document.activeElement); i++) await page.keyboard.press('Shift+Tab');
  await expect(csvButton(page)).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(csvButton(page)).toHaveText('Downloading…');
  await expect(csvButton(page)).toHaveAttribute('aria-disabled', 'true');
  await axe0(page, 'while it downloads');
  await page.keyboard.press('Enter');
  await page.waitForTimeout(300);
  expect(asked).toBe(1);
  await Promise.all([page.waitForEvent('download'), go()]);
  await expect(csvButton(page)).toHaveText('Download CSV, 13 rows');
  await expect(csvButton(page)).toBeFocused();

  cut = true;
  await page.keyboard.press('Enter');
  const alert = page.locator('.title-row').getByRole('alert');
  await expect(alert).toHaveText("Couldn't download the CSV: the file arrived cut off.");
  await expect(csvButton(page)).toBeFocused();
  for (const width of [1280, 390, 320]) {
    await page.setViewportSize({ width, height: 800 });
    await axe0(page, `a download that broke off, ${width}`);
    await noHScroll(page);
  }
  expect(saved, 'only the whole one').toBe(1);
  await page.goto('/app/#/findings?kind=secret');
  await expect(alert, 'another list, another file').toHaveCount(0);
});

test('PB-35 "Download CSV" waits for a list that is still loading, so its file is never the one of the filters before; it moves nothing when it comes', async ({ page }) => {
  let release = () => {}, asked = 0;
  const held = new Promise<void>((done) => { release = done; });
  await stub(page, findings(), (r, url) => (isCsv(url) ? r.fulfill({ contentType: 'text/csv', body: TABLE }).then(() => ++asked)
    : url.pathname.endsWith('/groups') && url.searchParams.get('kind') === 'secret' ? held.then(() => false) : undefined));
  await open(page);
  await page.getByRole('combobox', { name: 'Kind' }).selectOption('secret');
  await expect(csvButton(page)).toHaveAttribute('aria-disabled', 'true');
  await csvButton(page).press('Enter');
  await page.waitForTimeout(300);
  expect(asked).toBe(0);
  release();
  await expect(csvButton(page)).toHaveText('Download CSV, 4 rows');
  await expect(csvButton(page)).toHaveAttribute('aria-disabled', 'false');

  for (const width of [1280, 1024, 390]) { // with a button and, for low, without one
    await page.setViewportSize({ width, height: 800 });
    const top = async (hash: string) => { await page.goto(`/app/#/findings?${hash}`); await ready(page); await expect(csvButton(page)).toHaveCount(hash === 'sev=low' ? 0 : 1); return (await page.locator('.ledger').boundingBox())!.y; };
    expect(await top('sev=low'), `${width}`).toBe(await top('sev=medium'));
  }
});

for (const [layout, width, click] of [['rail', 1280, ''], ['expanded', 1280, '#places .expand'], ['stacked', 900, ''], ['phone', 390, '.list .rowbtn']] as const) {
  test(`PB-17 a tick box or place with the focus is never under the Ignore bar: ${layout}`, async ({ page }) => {
    await page.setViewportSize({ width, height: 700 });
    await stub(page, Array.from({ length: 30 }, (_, i) => pod(i + 1, `Deployment/worker-${i}`)), (r) => (r.request().method() === 'PATCH'
      ? r.fulfill({ status: 409, json: { error: 'a scan is saving some of these findings and nothing was changed: try again' } }).then(() => true) : undefined));
    await open(page);
    if (click) await page.locator(click).first().click();
    const walk = async (what: string) => {
      await page.locator('#places-all').focus();
      for (let i = 0; i < 62; i++) { // the group's tick box and name, then 30 times a place's
        await page.keyboard.press('Tab');
        expect(await page.evaluate(() => {
          const e = document.activeElement!, r = e.getBoundingClientRect();
          return e.closest('.places ul') ? document.elementsFromPoint(r.x + 8, r.y + r.height / 2)[0]?.closest('.bar, nav') ?? 'in sight' : 'left the list';
        }), `${what}, ${i + 1} times Tab`).toBe('in sight');
      }
    };
    await walk('no message');
    await tick(page, 'Select all 30').check();
    await button(page, 'Ignore 30 places…').click();
    await panel(page).getByRole('radio', { name: 'False positive' }).check();
    await button(page, 'Ignore 30 places').click();
    await expect(panel(page).getByRole('alert').filter({ hasText: 'Nothing was changed.' })).toBeVisible(); // it makes the bar taller
    await walk('refused');
  });
}

// ---- messages and focus ----
const message = (page: Page, text: string) => panel(page).locator('[role="alert"], [aria-live]').filter({ hasText: text });
/** The message is whole on screen as the page stands: inside the panel and the window, and under nothing. Soft, so a failure lists every case. */
const inSight = async (page: Page, text: string, what: string) => {
  await expect(message(page, text)).toHaveCount(1);
  await page.waitForTimeout(100); // the focus and its scrolling have settled
  expect.soft(await message(page, text).evaluate((e) => {
    const r = e.getBoundingClientRect(), p = e.closest('#places')!.getBoundingClientRect(), out: string[] = [];
    if (!r.height) out.push('no height');
    for (const [name, b] of [['panel', p], ['window', new DOMRect(0, 0, innerWidth, innerHeight)]] as const) {
      const cut = Math.max(b.top - r.top, r.bottom - b.bottom, b.left - r.left, r.right - b.right);
      if (cut > 0.5) out.push(`${Math.round(cut)} px outside the ${name}`);
    }
    for (const y of [r.top + 2, r.bottom - 2]) if (!e.contains(document.elementFromPoint(r.left + 2, y))) out.push(`covered at ${Math.round(y)}`);
    return out.join(', ') || 'in sight';
  }), what).toBe('in sight');
};
const LONG = Array.from({ length: 12 }, (_, i) => `* Step ${i + 1}: pass the command as a list and leave the shell out of it.`).join('\n'); // pushes the places down
for (const [size, viewport, scale] of [['1280x800', { width: 1280, height: 800 }, 1], ['1920x1080', { width: 1920, height: 1080 }, 1], ['390x844', { width: 390, height: 844 }, 1], ['1280 px at 200% zoom', { width: 640, height: 400 }, 2]] as const) {
  for (const n of [5, 1500]) {
    test.describe(`${size}, ${n} places`, () => {
      test.use({ viewport, deviceScaleFactor: scale });
      test('PB-18 what came of Ignore and Restore is whole on screen without scrolling, and the focus stays by the buttons', async ({ page }) => {
        let answer = ''; // of the next PATCH: '' = the stub's own
        const log = await stub(page, Array.from({ length: n }, (_, i) => finding(i + 1, 'B602', { kind: 'sast', rule_id: 'B602', title: 'subprocess call with shell=True', file: `tools/run_${i}.py`, line: i + 1, resolution: LONG })), (r) => {
          if (r.request().method() !== 'PATCH' || !answer || (answer === 'half' && log.patches.at(-1)!.ids.length === 1000)) return undefined;
          return (answer === 'gone' ? r.abort() : r.fulfill({ status: 409, json: { error: 'a scan is saving some of these findings and nothing was changed: try again' } })).then(() => true);
        });
        await open(page);
        if (viewport.width < 701) await rows(page).first().getByRole('button').click();
        for (const more of n > 200 ? ['1,000', '300'] : []) await button(page, `Load ${more} more`).click();
        const all = (k: number) => tick(page, `Select all ${k.toLocaleString('en')}`), submit = panel(page).locator('button[type="submit"]');

        await button(page, 'Ignore…').press('Enter');
        await inSight(page, 'Tick at least one open place first.', 'Ignore… with nothing ticked');
        await expect(page.locator('#places-ignore')).toBeFocused();
        await tick(page, /^Select tools\/run_0\.py:1,/).check();
        await button(page, 'Ignore 1 place…').click();
        await submit.click();
        await inSight(page, 'Choose a reason', 'no reason');
        await expect(page.locator('#places-reason')).toBeFocused();
        await panel(page).getByRole('radio', { name: 'Accepted risk' }).check();
        answer = 'busy';
        await submit.click();
        await inSight(page, 'Nothing was changed. A scan is saving', 'refused');
        await expect(submit).toBeFocused();
        answer = 'gone';
        await submit.click();
        await inSight(page, 'Berite didn’t answer', 'no answer');
        await expect(submit).toBeFocused();
        answer = '';
        await submit.click();
        await inSight(page, 'Ignored 1 place as accepted risk.', 'ignored one');
        await expect(page.locator('#places-ignore')).toBeFocused();

        await all(n - 1).check();
        await button(page, /^Ignore .*…$/).click();
        await panel(page).getByRole('radio', { name: 'Accepted risk' }).check();
        if (n > 1000) {
          answer = 'half';
          await submit.click();
          await inSight(page, 'Ignored 1,000 of 1,499 places, then it stopped.', 'stopped half-way');
          await expect(submit).toBeFocused();
          answer = '';
        }
        await submit.click();
        await inSight(page, 'Later scans keep them ignored.', 'ignored the rest, none left to tick');
        await expect(page.locator('#places-title')).toBeFocused();
        await expect(panel(page).getByRole('checkbox')).toHaveCount(0);

        await button(page, 'Show all its places').click();
        await button(page, 'Restore').press('Enter');
        await inSight(page, 'Tick at least one ignored place first.', 'Restore with nothing ticked');
        await expect(page.locator('#places-restore')).toBeFocused();
        await panel(page).locator('.place input').first().check();
        answer = 'busy';
        await button(page, 'Restore 1 place').click();
        await inSight(page, 'Nothing was changed. A scan is saving', 'restore refused');
        answer = '';
        await button(page, 'Restore 1 place').click();
        await inSight(page, 'Restored 1 place. It counts in scans again.', 'restored');
        await expect(page.locator('#places-restore')).toBeFocused();
      });
    });
  }
}

test('PB-19 the live regions are in the page before there is a message, and the same ones say it, also once the bar is gone', async ({ page }) => {
  await stub(page);
  await open(page);
  await row(page, 'Failed: Non-root containers').click();
  await tick(page, 'Select all 2').waitFor();
  const regions = await panel(page).locator('#places-error, [aria-live="polite"]').elementHandles();
  expect(regions).toHaveLength(2);
  const state = () => Promise.all(regions.map((r) => r.evaluate((e) => (e.isConnected && e.checkVisibility() ? e.textContent : 'not in the accessibility tree'))));
  expect(await state(), 'empty, but there').toEqual(['', '']);
  await button(page, 'Ignore…').press('Enter');
  await expect.poll(state).toEqual(['Tick at least one open place first.', '']);
  await tick(page, 'Select all 2').check();
  await button(page, 'Ignore 2 places…').click();
  await button(page, 'Ignore 2 places').click();
  await expect.poll(state).toEqual(['Choose a reason: false positive or accepted risk.', '']);
  await panel(page).getByRole('radio', { name: 'False positive' }).check();
  await button(page, 'Ignore 2 places').click();
  await expect.poll(state).toEqual(['', 'Ignored 2 places as false positive. Later scans keep them ignored.']);
  await expect(panel(page).locator('.bar button')).toHaveCount(0);
});

test('PB-20 while nothing is ticked, the hint beside "Ignore…" says what to do, also to a screen reader', async ({ page }) => {
  await stub(page);
  await open(page);
  const hint = panel(page).locator('.bar .hint').last();
  await expect(hint).toHaveText('Tick a place first.');
  await expect(button(page, 'Ignore…')).toHaveAccessibleDescription('Tick a place first.');
  await tick(page, 'Select all 5').check();
  await expect(hint).toHaveText('A new place always starts open.');
  await tick(page, 'Select all 5').uncheck();
  await expect(hint).toHaveText('Tick a place first.');
});

test('PB-21 "Show all its places" moves the focus to the panel\'s heading', async ({ page }) => {
  await stub(page);
  await open(page);
  await row(page, 'Failed: Non-root containers').click();
  await tick(page, 'Select all 2').check();
  await button(page, 'Ignore 2 places…').click();
  await panel(page).getByRole('radio', { name: 'False positive' }).check();
  await button(page, 'Ignore 2 places').click();
  await button(page, 'Show all its places').press('Enter');
  await expect(tick(page, 'Select all 4')).toBeVisible();
  await expect(page.locator('#places-title')).toBeFocused();
  await expect(page.locator('#places-title')).toHaveText('Failed: Non-root containers');
});

test('PB-22 from a ticket\'s link, "Back to the places" opens the place\'s group and focuses it; one that isn\'t loaded leaves the focus on the heading', async ({ page }) => {
  const log = await stub(page, [...findings(), ...Array.from({ length: 700 }, (_, i) => finding(100 + i, 'linux', { asset: WEB, rule_id: `CVE-2026-${30000 + (i % 40)}`, purl: 'pkg:deb/debian/linux@6.1.0', file: `f${i}` }))]);
  const back = page.getByRole('button', { name: 'Back to the places' }), title = page.locator('#places-title');
  for (const link of ['f=4&status=all', 'p=1&f=5&status=all']) { // a ticket's, and one copied while a place was open
    await open(page, `#/findings?${link}`);
    const id = /f=(\d+)/.exec(link)![1];
    await back.click();
    await expect(page.locator(`[data-place="${id}"]`), link).toBeFocused();
    await expect(page.locator(`[data-place="${id}"]`)).toBeInViewport({ ratio: 1 });
    await expect(title).toHaveText('openssl');
    await page.goto('about:blank');
  }
  await open(page, '#/findings?f=100&status=all'); // the oldest of 700: not among the first 200
  log.places.length = 0;
  await back.click();
  await expect(title).toHaveText('linux');
  await expect(panel(page)).toContainText('200 of 700 places loaded.');
  await page.waitForTimeout(500);
  await expect(title).toBeFocused();
  expect(log.places.map((p) => p.get('limit')), 'the first places only').toEqual(['200']);
});

test('PB-23 slow places after "Back to the places": the place gets the focus when they arrive, unless the reader has moved on', async ({ page }) => {
  for (const moved of [false, true]) {
    let release = () => {};
    const held = new Promise<void>((done) => { release = done; });
    await page.unrouteAll();
    await stub(page, findings(), (_, url) => (url.pathname === '/v1/findings' ? held.then(() => false) : undefined));
    await open(page, '#/findings?f=4&status=all');
    await page.getByRole('button', { name: 'Back to the places' }).click();
    await expect(page.locator('#places-title')).toBeFocused();
    const kind = page.getByRole('combobox', { name: 'Kind' });
    if (moved) await kind.focus();
    release();
    await expect(tick(page, 'Select all 5')).toBeVisible();
    await page.waitForTimeout(300);
    await expect(moved ? kind : page.locator('[data-place="4"]')).toBeFocused();
    await page.goto('about:blank');
  }
});

test.describe('phone filters', () => {
  test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });
  const unfold = (page: Page, n = 0) => page.getByRole('button', { name: n ? `Filters (${n})` : 'Filters', exact: true });
  const menus = (page: Page) => page.locator('.filters').getByRole('combobox'); // by role: a hidden one doesn't count

  for (const view of ['', '?view=all']) {
    const n = view ? 1 : 0; // the view itself is one of the menus
    test(`PB-24 the menus are folded at first and leave room for three rows; a tap and the keyboard open them: ${view || 'problems'}`, async ({ page }) => {
      await stub(page);
      await open(page, `#/findings${view}`);
      const b = unfold(page, n);
      await expect(b).toHaveAttribute('aria-expanded', 'false');
      expect((await b.boundingBox())!.height).toBeGreaterThanOrEqual(44);
      await expect(menus(page)).toHaveCount(0);
      const nav = (await page.locator('nav').boundingBox())!.y;
      const whole = await rows(page).evaluateAll((trs, y) => trs.filter((tr) => tr.getBoundingClientRect().bottom <= y).length, nav);
      expect(whole, 'rows whole on screen, above the navigation').toBeGreaterThanOrEqual(3);
      await expect(page.getByRole('group', { name: 'Filter by severity' })).toBeInViewport({ ratio: 1 });
      await expect(page.locator('.title-row')).toContainText('the most severe is critical.');
      await expect(page.locator('.filters .count')).toHaveText(view ? '1–10 of 10' : '1–4 of 4');
      await expect(page.locator('.filters .count')).toBeInViewport({ ratio: 1 });
      await axe0(page, 'folded');
      await noHScroll(page);

      await b.tap();
      await expect(b).toHaveAttribute('aria-expanded', 'true');
      await expect(menus(page)).toHaveCount(8);
      expect(await b.evaluate((e) => document.getElementById(e.getAttribute('aria-controls')!)!.querySelectorAll('select').length)).toBe(8);
      await axe0(page, 'unfolded');
      await noHScroll(page);
      await b.focus();
      await page.keyboard.press('Enter');
      await expect(menus(page)).toHaveCount(0);
      await expect(b).toBeFocused();
      await page.keyboard.press('Tab');
      expect(await page.evaluate(() => !!document.activeElement!.closest('.filters')), 'Tab passes the folded menus').toBe(false);
      await b.focus();
      await page.keyboard.press('Space');
      await expect(menus(page)).toHaveCount(8);
      await expect(b).toBeFocused();
      await page.keyboard.press('Tab');
      await expect(menus(page).first()).toBeFocused();
      expect(await page.locator('style, [style]').count(), 'no inline style').toBe(0);
    });
  }

  test('PB-25 the button counts the menus that aren\'t at their default, and picking one keeps them open; a saved link stays folded', async ({ page }) => {
    await stub(page);
    await open(page);
    await unfold(page).tap();
    await page.getByRole('combobox', { name: 'Kind' }).selectOption('dependency');
    await expect(unfold(page, 1)).toHaveAttribute('aria-expanded', 'true');
    await page.getByRole('combobox', { name: 'Status' }).selectOption('all');
    await expect(unfold(page, 2)).toHaveAttribute('aria-expanded', 'true');
    await expect(menus(page)).toHaveCount(8);
    await page.getByRole('combobox', { name: 'Status' }).selectOption('open');
    await expect(unfold(page, 1)).toBeVisible();
    await page.goto('about:blank');
    await open(page, '#/findings?kind=cloud&status=ignored&sort=risk&sev=high'); // the severity shows on its card
    await expect(unfold(page, 3)).toHaveAttribute('aria-expanded', 'false');
    await expect(menus(page)).toHaveCount(0);
    await expect(rows(page)).toHaveCount(1);
    await expect(page.getByRole('group', { name: 'Filter by severity' }).getByRole('button', { pressed: true })).toHaveText(/^High/);
  });

  test('PB-26 when the list took too long, the menus open by themselves and one makes it shorter', async ({ page }) => {
    await stub(page, findings(), (r, url) => (url.pathname.endsWith('/groups') && !url.searchParams.has('kind')
      ? r.fulfill({ status: 503, json: { error: 'the list took too long: filter by asset or kind' } }).then(() => true) : undefined));
    await open(page);
    await expect(page.getByRole('alert').filter({ hasText: 'took too long' })).toBeVisible();
    await expect(unfold(page)).toHaveAttribute('aria-expanded', 'true');
    await axe0(page, 'took too long');
    await page.getByRole('combobox', { name: 'Kind' }).selectOption('secret');
    await expect(rows(page)).toHaveCount(1);
    await expect(unfold(page, 1)).toHaveAttribute('aria-expanded', 'true');
  });
});


// ---- the filters never break into uneven rows ----
const LONGEST = 'kind=dependency&reachable=false&kev=true&status=all&via=vex'; // every menu at its longest option
/** How the menus stand: how many per row, what is cut off, and whether the page scrolls sideways. */
const layout = (page: Page) => page.evaluate(() => {
  const box = document.querySelector('.filters')!, seen = [...box.querySelectorAll('select')].filter((s) => s.checkVisibility());
  const per = (els: Element[]) => { const m = new Map<number, number>(); for (const e of els) { const y = Math.round(e.getBoundingClientRect().top); m.set(y, (m.get(y) ?? 0) + 1); } return [...m.values()].join('+'); };
  const cut = seen.filter((s) => { // narrower than a menu with only the picked option would be
    const c = s.cloneNode() as HTMLSelectElement, { fontSize, padding } = getComputedStyle(s);
    c.add(new Option(s.selectedOptions[0]?.textContent ?? ''));
    Object.assign(c.style, { position: 'absolute', width: 'auto', maxWidth: 'none', fontSize, padding });
    s.after(c);
    const need = c.getBoundingClientRect().width;
    c.remove();
    return s.getBoundingClientRect().width < need - 0.5;
  }).map((s) => s.parentElement!.firstChild!.textContent!.trim());
  const count = box.querySelector('.count')!.getBoundingClientRect();
  const under = seen.some((s) => { const r = s.getBoundingClientRect(); return r.left < count.right && r.right > count.left && r.top < count.bottom && r.bottom > count.top; });
  const [first] = seen, beside = !!first && Math.abs(first.getBoundingClientRect().top - first.parentElement!.getBoundingClientRect().top) < 10;
  return { rows: per(seen), beside, button: !!box.querySelector('button'), cut: cut.join(), under, sideways: Math.max(0, document.documentElement.scrollWidth - innerWidth) };
});
for (const view of ['', '&view=all']) {
  for (const nav of ['closed', 'open']) {
    test(`PB-27 390 to 2200 px: the menus stand in one row, are folded, or open as full rows: ${view ? 'every finding' : 'problems'}, navigation ${nav}`, async ({ page }) => {
      test.setTimeout(180_000);
      await page.addInitScript((n) => localStorage.setItem('berite.rail', n), nav);
      await stub(page);
      await page.setViewportSize({ width: 390, height: 800 });
      await open(page, `#/findings?${LONGEST}${view}`);
      const bad: string[] = [], ones: number[] = [];
      for (const opened of [false, true]) {
        if (opened) { await page.setViewportSize({ width: 390, height: 800 }); await page.getByRole('button', { name: /^Filters/ }).click(); }
        for (let width = 390; width <= 2200; width += 10) {
          await page.setViewportSize({ width, height: 800 });
          await page.evaluate(() => new Promise((r) => { requestAnimationFrame(() => requestAnimationFrame(r)); }));
          const l = await layout(page);
          const fine = l.button ? (opened ? ['4+4', '2+2+2+2'].includes(l.rows) : l.rows === '') : l.rows === '8';
          if (!fine || l.cut || l.under || l.sideways) bad.push(`${width} ${opened ? 'opened' : ''} ${JSON.stringify(l)}`);
          if (l.rows === '8' && !opened) ones.push(width);
          if (nav === 'closed' && width >= 1280 && l.beside !== width >= 1860) bad.push(`${width}: labels ${l.beside ? 'beside' : 'above'}`);
        }
      }
      expect(bad).toEqual([]);
      expect(ones[0], 'one row from here on').toBeLessThanOrEqual(nav === 'closed' ? 1280 : 1280 + 232 - 56);
      expect(ones).toHaveLength((2200 - ones[0]) / 10 + 1);
    });
  }
}

test('PB-36 a 1280 px window with a visible scrollbar and the navigation open: the places stay beside the list', async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('berite.rail', 'open'));
  await stub(page, Array.from({ length: 40 }, (_, i) => pod(i + 1, `Deployment/worker-${i}`)));
  for (const scrollbar of [0, 15, 17]) { // Playwright hides it, so the window is that much narrower
    await page.setViewportSize({ width: 1280 - scrollbar, height: 800 });
    await page.goto('about:blank');
    await open(page);
    const m = await page.evaluate(() => {
      const list = document.querySelector('.list')!.getBoundingClientRect(), p = document.querySelector('#places')!.getBoundingClientRect(), b = document.querySelector('#places-ignore')!.getBoundingClientRect();
      return { beside: p.left >= list.right && p.top <= list.top + 1, ignore: b.bottom <= innerHeight, cut: document.querySelector('.list')!.scrollWidth > document.querySelector('.list')!.clientWidth };
    });
    expect(m, `${scrollbar} px scrollbar`).toEqual({ beside: true, ignore: true, cut: false });
    await noHScroll(page);
  }
});

test('PB-28 resizing and the navigation switch the menus once, and neither the focus nor open menus get lost', async ({ page }) => {
  await stub(page);
  await open(page);
  const kind = page.getByRole('combobox', { name: 'Kind' }), unfold = page.getByRole('button', { name: /^Filters/ });
  await page.evaluate(() => { const w = window as any; w.switches = 0; new MutationObserver(() => { w.switches++; }).observe(document.querySelector('.filters')!, { attributeFilter: ['class'] }); });
  const sweep = async (from: number, to: number) => {
    const before = await page.evaluate(() => (window as any).switches);
    for (let width = from; width !== to; width += Math.sign(to - from)) await page.setViewportSize({ width, height: 800 });
    await page.waitForTimeout(100);
    return await page.evaluate(() => (window as any).switches) - before;
  };
  await kind.focus();
  expect(await sweep(1260, 1200)).toBe(1);
  await expect(kind).toBeFocused();
  await expect(unfold).toHaveAttribute('aria-expanded', 'true'); // it opened around the focus
  expect(await sweep(1200, 1260)).toBe(1);
  await expect(kind).toBeFocused();
  await sweep(1260, 1200);
  await expect(kind, 'still open').toBeVisible();
  await unfold.click();
  await expect(kind).toBeHidden();
  await unfold.focus();
  await sweep(1200, 1260);
  await expect(unfold).toHaveCount(0);
  await expect(page.locator('.filters').getByRole('combobox').first()).toBeFocused();

  await page.setViewportSize({ width: 1280, height: 800 });
  await page.getByRole('button', { name: 'Open menu' }).click();
  await expect(unfold).toHaveAttribute('aria-expanded', 'false');
  await page.getByRole('button', { name: 'Fold menu' }).click();
  await expect(unfold).toHaveCount(0);
  await expect(kind).toBeVisible();
});

test('PB-29 axe 0 in both themes at 1024, 1280 and 1440 px, with the menus and the navigation open and closed', async ({ page }) => {
  await stub(page);
  await open(page);
  const unfold = page.getByRole('button', { name: /^Filters/ });
  for (const width of [1024, 1280, 1440]) {
    await page.setViewportSize({ width, height: 800 });
    for (const nav of ['closed', 'open']) {
      if (nav === 'open') await page.getByRole('button', { name: 'Open menu' }).click();
      await page.waitForTimeout(300); // the navigation has slid
      expect(await unfold.count(), `${width}, navigation ${nav}`).toBe(width === 1024 || (width === 1280 && nav === 'open') ? 1 : 0);
      await axe0(page, `${width}, navigation ${nav}`);
      if (await unfold.count()) {
        await unfold.click();
        await axe0(page, `${width}, navigation ${nav}, menus open`);
        await noHScroll(page);
        await unfold.click();
      }
    }
    await page.getByRole('button', { name: 'Fold menu' }).click();
  }
});

for (const [width, height] of [[1280, 720], [1280, 800], [1366, 768], [1440, 900]]) {
  test(`PB-30 ${width}x${height}: whatever moves the list, the places still end at the window's edge with the Ignore button in sight`, async ({ page }) => {
    await page.addInitScript(() => localStorage.setItem('berite.rail', localStorage.getItem('berite.rail') ?? 'closed')); // from 1300 px on it would start open
    await stub(page, Array.from({ length: 40 }, (_, i) => pod(i + 1, `Deployment/worker-${i}`)));
    const panelNow = async () => { // from the top of the page, once it stands still
      await page.evaluate(() => scrollTo(0, 0));
      await page.waitForTimeout(300);
      return page.evaluate(() => {
        const p = document.querySelector('#places')!.getBoundingClientRect(), b = document.querySelector('#places-ignore')!.getBoundingClientRect();
        return { height: Math.round(p.height), below: Math.round(innerHeight - p.bottom), button: b.top >= 0 && b.bottom <= innerHeight };
      });
    };
    const fresh = async (hash = '#/findings') => { await page.goto('about:blank'); await page.setViewportSize({ width, height }); await open(page, hash); return panelNow(); };
    const want = await fresh(), scanned = await fresh('#/findings?scan=1');
    expect(want).toMatchObject({ below: 16, button: true });
    expect(scanned.height, 'its line above the list costs some height').toBeLessThan(want.height);
    const same = async (what: string, to = want) => expect.soft(await panelNow(), what).toEqual(to);
    const edge = async (what: string) => expect.soft(await panelNow(), what).toMatchObject({ below: 16, button: true });
    const unfold = page.getByRole('button', { name: /^Filters/ });

    for (const opened of [false, true]) {
      await page.goto('about:blank');
      await page.setViewportSize({ width: 1024, height });
      await open(page);
      if (opened) await unfold.click();
      await page.setViewportSize({ width, height });
      await same(`widened from 1024, filters ${opened ? 'open' : 'closed'}`);
    }

    await page.getByRole('button', { name: 'Open menu' }).click();
    await edge('navigation open');
    if (await unfold.count()) { // up to about 1360 px
      const folded = await panelNow();
      await unfold.click();
      await edge('navigation and filters open');
      await unfold.click();
      await same('filters closed again', folded);
    }
    await page.getByRole('button', { name: 'Fold menu' }).click();
    await same('navigation closed again');

    await page.goto('/app/#/findings?scan=1');
    await same('a line above the list appears', scanned);
    await page.locator('.title-row').getByRole('button', { name: 'Show all', exact: true }).click();
    await same('and goes away');

    await page.route('**/readyz', (r) => r.fulfill({ status: 503, body: 'db down' }));
    await page.route(/\/v1\/findings\/7$/, (r) => r.abort()); // a failed call makes the app ask /readyz
    await page.goto('/app/#/findings?p=1&f=7');
    const down = page.getByRole('alert').filter({ hasText: '/readyz' });
    await expect(down).toBeVisible();
    await page.goto('/app/#/findings?p=1');
    await edge('the API is down');
    await page.unroute('**/readyz');
    await down.getByRole('button', { name: 'Check again' }).click();
    await expect(down).toHaveCount(0);
    await same('the API is back');
  });
}

test('PB-37 a click on the open page’s own menu entry reads the list again: a scan may have ended meanwhile', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const store = findings(), late = store.filter((f) => f.rule_id === 'github-pat');
  for (const f of late) store.splice(store.indexOf(f), 1);
  await stub(page, store);
  await open(page);
  const menu = page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: /^Findings/ });
  await expect(row(page, 'github-pat')).toHaveCount(0);
  store.push(...late);
  await menu.click();
  await expect(row(page, 'github-pat')).toBeVisible();
});

test('PB-31 the menu counts again after an ignore and after a restore, and says what the page says', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const store = findings();
  let calls = 0;
  await stub(page, store, (r, url) => {
    if (url.pathname !== '/v1/findings/counts') return undefined;
    calls++;
    const open = new Map(store.filter((f) => f.status === 'open').map((f) => [f.problem, f.kind])), kinds: Record<string, number> = {};
    for (const kind of open.values()) kinds[kind] = (kinds[kind] ?? 0) + 1;
    return r.fulfill({ json: { open: open.size, kinds } }).then(() => true);
  });
  const number = (name: string) => page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: new RegExp(`^${name}`) }).locator('small');
  const all = page.getByRole('group', { name: 'Filter by severity' }).getByRole('button').first();
  await open(page);
  await expect(number('Findings')).toHaveText('4');
  await number('Secrets').click();
  await expect(all).toHaveText(/^All\s*1$/);
  await expect(number('Secrets')).toHaveText('1');
  await expect.poll(() => calls, 'the page, and the click on a kind').toBe(2);
  await panel(page).getByRole('checkbox').first().check();
  await button(page, /^Ignore 1 place…/).click();
  await panel(page).getByRole('radio', { name: 'Accepted risk' }).check();
  await button(page, 'Ignore 1 place').click();
  await expect(number('Findings')).toHaveText('3');
  await expect(number('Secrets'), 'the API leaves out a kind that has none').toHaveCount(0);
  expect(calls).toBe(3);
  await page.getByRole('combobox', { name: 'Status' }).selectOption('ignored');
  await row(page, 'github-pat').click();
  await panel(page).getByRole('checkbox').first().check();
  await button(page, 'Restore 1 place').click();
  await expect(number('Secrets')).toHaveText('1');
  await expect(number('Findings')).toHaveText('4');
  expect(calls).toBe(4);
});
