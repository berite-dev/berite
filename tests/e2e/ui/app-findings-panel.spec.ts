import { test, expect, type Page, type Route } from '@playwright/test';
import { ADMIN, TOKEN, signIn, axe0, ready, noHScroll } from './app-helpers';

// The Findings page's All card, the resizable detail (a WAI-ARIA window splitter whose width is kept in localStorage),
// Expand with Back and Esc, the two-line rows of a narrowed list, and no divider once the detail stacks. A stubbed
// /v1 (page.route) with made-up findings, so any server with a token works, or `vite preview` of the built app.
// Run alone: BERITE_BASE_URL=http://127.0.0.1:4173 BERITE_API_TOKEN=x npx playwright test ui/app-findings-panel --project chromium --project firefox --no-deps
test.use({ viewport: { width: 1280, height: 800 } });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

const REPO = 'https://git.example.com/acme/shop-api';
const T = (d: number) => `2026-12-${d}T09:30:00Z`;
const SEVS = ['critical', 'critical', 'high', 'high', 'high', 'medium', 'medium', 'low', 'low', 'info'];
const FINDINGS = SEVS.map((severity, i) => ({
  id: i + 1, asset: REPO, kind: 'dependency', severity, status: 'open', scanner: 'grype', rule_id: `GHSA-0000-aaaa-000${i}`,
  title: `Made-up flaw ${i + 1} in pkg-${i + 1}`, file: 'package-lock.json', line: null, purl: `pkg:npm/pkg-${i + 1}@1.0.${i}`,
  fixed_in: [`1.0.${i + 1}`], first_seen: T(14), last_seen: T(21), last_seen_scan_id: 7, fingerprint: `h1:${String(i + 1).padStart(16, '0')}`,
  reopen_count: 0, references: [], cwe: [], description: 'Made-up.', risk: 40, epss: 0.1, kev: false, sources: [{ scanner: 'grype', rule_id: `GHSA-0000-aaaa-000${i}` }],
}));

async function stub(page: Page) {
  await page.route(/\/v1\//, (r: Route) => r.fulfill({ json: { enabled: false } })); // OpenProject, Taiga: off
  await page.route(/\/v1\/me$/, (r: Route) => r.fulfill({ json: ADMIN }));
  await page.route(/\/v1\/meta$/, (r: Route) => r.fulfill({ json: { ai: { enabled: false } } }));
  await page.route(/\/v1\/repos(\?|$)/, (r: Route) => r.fulfill({ json: { repos: [{ id: 1, url: REPO }], providers: [] } }));
  await page.route(/\/v1\/scans(\?|$)/, (r: Route) => r.fulfill({ json: { scans: [{ id: 7, repo: REPO, ref: 'main', kind: 'repo', status: 'done', created_at: T(21) }] } }));
  await page.route(/\/v1\/findings(\?|$)/, (r: Route) => r.fulfill({ json: { findings: /status=open/.test(r.request().url()) ? FINDINGS : [] } }));
  await page.route(/\/v1\/findings\/groups\?/, (r: Route) => r.fulfill({ json: { total: { groups: 0, places: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 }, pr_copies: 0, assets: [], groups: [] } })); // the problems list: FP-10 passes through it
}
async function open(page: Page, path = '#/findings') {
  await stub(page);
  await signIn(page, path);
  await ready(page);
}
const ledger = (page: Page) => page.getByRole('group', { name: 'Filter by severity' });
const sep = (page: Page) => page.getByRole('separator', { name: 'Width of the finding details' });
const now = async (page: Page) => Number(await sep(page).getAttribute('aria-valuenow'));
const detailW = async (page: Page) => Math.round((await page.locator('aside.detail').boundingBox())!.width);
const hash = (page: Page) => decodeURIComponent(new URL(page.url()).hash);
async function drag(page: Page, dx: number) {
  const b = (await page.locator('.resizer .grip').boundingBox())!;
  await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2);
  await page.mouse.down();
  await page.mouse.move(b.x + b.width / 2 + dx / 2, b.y + b.height / 2, { steps: 5 });
  await page.mouse.move(b.x + b.width / 2 + dx, b.y + b.height / 2, { steps: 5 });
  await page.mouse.up();
}

test('FP-01 All is first and pressed with every finding; a severity, then All again', async ({ page }) => {
  await open(page);
  await expect(ledger(page).getByRole('button')).toHaveText([/^All\s*10$/, /^Critical\s*2$/, /^High\s*3$/, /^Medium\s*2$/, /^Low\s*2$/, /^Info\s*1$/]);
  const all = ledger(page).getByRole('button', { name: /^All/ });
  await expect(all).toHaveAttribute('aria-pressed', 'true');
  await ledger(page).getByRole('button', { name: /^High/ }).click();
  await expect(all).toHaveAttribute('aria-pressed', 'false');
  await expect(page.locator('.filters .count')).toHaveText('1–3 of 3');
  await expect(all).toHaveText(/10$/); // under the other filters, not the severity
  await all.click();
  await expect(all).toHaveAttribute('aria-pressed', 'true');
  await expect(ledger(page).getByRole('button', { name: /^High/ })).toHaveAttribute('aria-pressed', 'false');
  expect(hash(page)).not.toContain('sev=');
  await expect(page.locator('.filters .count')).toHaveText('1–10 of 10');
  await page.getByRole('combobox', { name: 'Kind' }).selectOption('secret'); // All follows the other filters
  await expect(all).toHaveText(/^All\s*0$/);
});

test('FP-02 dragging the divider widens the detail; the width survives a reload and is the one announced', async ({ page }) => {
  await open(page);
  await expect(sep(page)).toHaveAttribute('aria-valuenow', '360');
  expect(await detailW(page)).toBe(360);
  const y = await page.evaluate(() => scrollY);
  await drag(page, -200);
  expect(await now(page)).toBeGreaterThanOrEqual(555);
  expect(await now(page)).toBeLessThanOrEqual(565);
  expect(await detailW(page)).toBe(await now(page));
  expect(await page.locator('style, [style]').count(), 'the width needs no inline style (APP-CSP)').toBe(0);
  expect(await page.evaluate(() => getSelection()!.toString()), 'no text selected by the drag').toBe('');
  expect(await page.evaluate(() => scrollY), 'no scroll jump').toBe(y);
  await expect(sep(page)).toBeFocused();
  const w = await now(page);
  expect(await page.evaluate(() => localStorage.getItem('berite.detailWidth'))).toBe(String(w));
  await page.reload();
  await ready(page);
  await expect(sep(page)).toHaveAttribute('aria-valuenow', String(w));
  expect(await detailW(page)).toBe(w);
});

test('FP-03 arrows move 40px, Home and End go narrowest and widest; a stored width past the room is announced clamped', async ({ page }) => {
  await page.addInitScript(() => { if (!sessionStorage.getItem('fp')) { sessionStorage.setItem('fp', '1'); localStorage.setItem('berite.detailWidth', '5000'); } });
  await open(page);
  const max = Number(await sep(page).getAttribute('aria-valuemax'));
  expect(max).toBeGreaterThan(320);
  await expect(sep(page)).toHaveAttribute('aria-valuemin', '320');
  await expect(sep(page)).toHaveAttribute('aria-valuenow', String(max)); // 5000 stored, the CSS shows the widest
  expect(await detailW(page)).toBe(max);
  await sep(page).focus();
  await page.keyboard.press('ArrowRight');
  await expect(sep(page)).toHaveAttribute('aria-valuenow', String(max - 40));
  await page.keyboard.press('Home');
  await expect(sep(page)).toHaveAttribute('aria-valuenow', '320');
  await page.keyboard.press('ArrowLeft');
  await expect(sep(page)).toHaveAttribute('aria-valuenow', '360');
  expect(await detailW(page)).toBe(360);
  await page.keyboard.press('End');
  await expect(sep(page)).toHaveAttribute('aria-valuenow', String(max));
  // a smaller window: the max and the value follow what is on screen
  await page.setViewportSize({ width: 1200, height: 800 });
  await expect.poll(() => sep(page).getAttribute('aria-valuemax')).not.toBe(String(max));
  const max2 = Number(await sep(page).getAttribute('aria-valuemax'));
  await expect(sep(page)).toHaveAttribute('aria-valuenow', String(max2));
  expect(await detailW(page)).toBe(max2);
});

test('FP-04 Expand shows the finding alone; Back and Esc bring the list back with focus on the row and the width kept', async ({ page }) => {
  await open(page);
  await sep(page).focus();
  await page.keyboard.press('ArrowLeft');
  await expect(sep(page)).toHaveAttribute('aria-valuenow', '400');
  const row = page.locator('[data-id="2"] .rowbtn'); // the first row: critical, newest id first
  for (const how of ['Back', 'Esc']) {
    await page.getByRole('button', { name: 'Expand' }).click();
    await expect(page.locator('#detail-title')).toBeFocused();
    await expect(page.locator('.list')).toBeHidden();
    await expect(sep(page)).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Expand' })).toHaveCount(0);
    expect(await detailW(page)).toBeGreaterThan(800);
    if (how === 'Back') await page.getByRole('button', { name: 'Back to findings' }).click();
    else await page.keyboard.press('Escape');
    await expect(page.locator('.list'), how).toBeVisible();
    await expect(row, how).toBeFocused();
    await expect(sep(page), how).toHaveAttribute('aria-valuenow', '400');
    await expect(page.getByRole('button', { name: 'Back to findings' })).toHaveCount(0);
  }
});

test('FP-05 a filter or a phone width while expanded shows the list again', async ({ page }) => {
  await open(page, '#/findings?f=3');
  await expect(page.locator('#detail-title')).toHaveText('Made-up flaw 3 in pkg-3');
  await page.getByRole('button', { name: 'Expand' }).click();
  await ledger(page).getByRole('button', { name: /^Critical/ }).click(); // a filter acts on the list
  await expect(page.locator('.list')).toBeVisible();
  await page.locator('[data-id="1"] .rowbtn').click();
  await page.getByRole('button', { name: 'Expand' }).click();
  await expect(page.locator('.list')).toBeHidden();
  await page.setViewportSize({ width: 390, height: 800 });
  await page.getByRole('button', { name: 'Back to findings' }).click(); // one Back, not two
  await expect(page.locator('.list')).toBeVisible();
  await expect(page.locator('[data-id="1"] .rowbtn')).toBeFocused();
});

test('FP-06 a list narrowed under 600px shows two-line rows; a 390 phone has the cards in 2 rows of 3', async ({ page }) => {
  await open(page);
  await expect(page.locator('th.c-src')).toBeVisible();
  await sep(page).focus();
  await page.keyboard.press('End');
  await expect(page.locator('th.c-src')).toBeHidden();
  await expect(page.locator('th.c-loc')).toBeHidden();
  await expect(page.locator('[data-id="1"] .sub.phone')).toBeVisible();
  expect(await page.locator('.list').evaluate((e) => e.scrollWidth - e.clientWidth), 'no sideways scroll in the list').toBeLessThanOrEqual(0);
  await page.setViewportSize({ width: 390, height: 800 });
  const ys = await ledger(page).getByRole('button').evaluateAll((bs) => bs.map((b) => Math.round(b.getBoundingClientRect().top)));
  expect(new Set(ys.slice(0, 3)).size).toBe(1);
  expect(new Set(ys.slice(3)).size).toBe(1);
  expect(ys[3]).toBeGreaterThan(ys[0]);
  await noHScroll(page);
});

test('FP-06b Location shows a cluster object whole, and grows with the list', async ({ page }) => {
  await stub(page);
  const f = { ...FINDINGS[0], asset: 'kubernetes', kind: 'cloud', purl: null, file: null, account: 'made-up-cluster', region: 'kube-system', resource: 'Deployment/hostpath-provisioner', description: 'Deployment/hostpath-provisioner fails "Made-up check"', scanner: 'kubescape', rule_id: 'C-0000', sources: [{ scanner: 'kubescape', rule_id: 'C-0000' }] };
  await page.route(/\/v1\/findings(\?|$)/, (r: Route) => r.fulfill({ json: { findings: /status=open/.test(r.request().url()) ? [f, { ...FINDINGS[1], asset: 'harbor.example.com/tools/api:v2.*' }] : [] } }));
  await signIn(page);
  await ready(page);
  const loc = page.locator('[data-id="1"] .c-loc');
  await expect(loc).toBeHidden(); // no room beside the detail at 1280: the detail names it
  const widths = [];
  for (const width of [1440, 2200]) {
    await page.setViewportSize({ width, height: 800 });
    await expect(loc).toContainText('Deployment/hostpath-provisioner');
    for (const s of await loc.locator('.mono').all()) expect(await s.evaluate((e) => e.scrollWidth - e.clientWidth), `cut at ${width}`).toBeLessThanOrEqual(0);
    widths.push((await loc.locator('.mono').first().boundingBox())!.width);
  }
  expect(widths[1]).toBeGreaterThan(widths[0]);
  // the open menu takes its room from the list, not the Location column
  await page.setViewportSize({ width: 1440, height: 800 });
  await page.getByRole('button', { name: 'Open menu' }).click();
  await expect(page.locator('th.c-src')).toBeHidden();
  await expect(loc).toBeVisible();
  expect((await loc.boundingBox())!.width, 'Location beside the open menu').toBeGreaterThan(110);
  // an image from a registry is cut at its start: the host is the same in every row, the image's name isn't
  const image = page.locator('[data-id="2"] .c-loc .sub');
  await expect(image).toHaveText('harbor.example.com/tools/api:v2.*');
  const [name, cell] = await Promise.all([image.locator('bdi').boundingBox(), image.boundingBox()]);
  expect(name!.width, 'too long for the column').toBeGreaterThan(cell!.width);
  expect(name!.x + name!.width, 'its end shows').toBeLessThanOrEqual(cell!.x + cell!.width + 1);
});

const edge = (page: Page, name: string) => page.getByRole('separator', { name: `Width of the ${name} column` });
const colWidths = (page: Page) => page.locator('.list thead th').evaluateAll((ths) => Object.fromEntries((ths as HTMLElement[]).filter((t) => t.offsetWidth).map((t) => [t.dataset.col, t.offsetWidth]))) as Promise<Record<string, number>>;
// polled: after a resize the widths follow in the next frame
const listFits = (page: Page) => expect.poll(() => page.locator('.list').evaluate((e) => e.scrollWidth - e.clientWidth), 'no sideways scroll in the list').toBeLessThanOrEqual(0);
async function dragEdge(page: Page, name: string, dx: number) {
  const b = (await edge(page, name).boundingBox())!;
  await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2);
  await page.mouse.down();
  await page.mouse.move(b.x + b.width / 2 + dx, b.y + b.height / 2, { steps: 6 });
  await page.mouse.up();
}
const near = (got: number, want: number, what: string) => expect(Math.abs(got - want), `${what}: ${got}, want ${want}`).toBeLessThanOrEqual(2);

test('FP-11 dragging a column edge moves width between its two columns only; it survives a reload; a double-click undoes it', async ({ page }) => {
  await page.setViewportSize({ width: 1600, height: 800 });
  await open(page);
  await expect(page.locator('.col-edge')).toHaveCount(4); // the last column has no edge
  const auto = await colWidths(page);
  // each drag takes from a column with room: with the app's own font Reported by starts at its narrowest
  for (const [name, left, right, dx] of [['Finding', 'finding', 'location', -90], ['Location', 'location', 'source', -40], ['Severity', 'severity', 'finding', 50], ['Reported by', 'source', 'seen', -15]] as const) {
    const before = await colWidths(page);
    await dragEdge(page, name, dx);
    await expect.poll(async () => (await colWidths(page))[left]).not.toBe(before[left]);
    const after = await colWidths(page);
    const moved = after[left] - before[left];
    expect(Math.sign(moved)).toBe(Math.sign(dx));
    for (const k of Object.keys(before)) near(after[k], before[k] + (k === left ? moved : k === right ? -moved : 0), `${name} edge, ${k}`);
    await expect(edge(page, name)).toHaveAttribute('aria-valuenow', String(after[left]));
    await expect(edge(page, name)).toBeFocused();
    await listFits(page);
  }
  expect(await page.locator('style, [style]').count(), 'the widths need no inline style (APP-CSP)').toBe(0);
  expect(await page.evaluate(() => getSelection()!.toString()), 'no text selected by the drag').toBe('');
  const kept = await colWidths(page);
  await page.reload();
  await ready(page);
  await expect.poll(async () => (await colWidths(page)).location).toBe(kept.location);
  for (const [k, w] of Object.entries(await colWidths(page))) near(w, kept[k], `after a reload, ${k}`);
  await edge(page, 'Location').dblclick();
  await expect.poll(async () => (await colWidths(page)).location).toBe(auto.location);
  expect(await colWidths(page)).toEqual(auto);
  expect(await page.evaluate(() => localStorage.getItem('berite.columns'))).toBeNull();
});

test('FP-12 column edges by keyboard: arrows, Home and End stop at the narrowest columns, Enter is automatic again', async ({ page }) => {
  await page.setViewportSize({ width: 1600, height: 800 });
  await open(page);
  const e = edge(page, 'Location');
  const auto = await colWidths(page);
  await e.focus();
  await page.keyboard.press('ArrowLeft');
  await expect.poll(async () => (await colWidths(page)).location).toBeLessThan(auto.location - 15);
  await page.keyboard.press('Home');
  await expect(e).toHaveAttribute('aria-valuenow', (await e.getAttribute('aria-valuemin'))!);
  await page.keyboard.press('End');
  await expect(e).toHaveAttribute('aria-valuenow', (await e.getAttribute('aria-valuemax'))!);
  await listFits(page);
  await axe0(page, 'columns moved');
  await page.keyboard.press('Enter');
  await expect.poll(() => colWidths(page)).toEqual(auto);
});

test('FP-13 kept widths fit a narrower list, the Status column and a phone; a broken value is ignored', async ({ page }) => {
  await page.addInitScript(() => { if (!sessionStorage.getItem('fp')) { sessionStorage.setItem('fp', '1'); localStorage.setItem('berite.columns', '{"severity":300,"finding":300,"location":700,"source":300,"seen":300}'); } });
  await page.setViewportSize({ width: 1900, height: 800 });
  await open(page);
  for (const width of [1900, 1440, 1280, 1180, 1000, 720, 390]) {
    await page.setViewportSize({ width, height: 800 });
    await expect.poll(async () => (await colWidths(page)).finding ?? 200, `Finding at ${width}`).toBeGreaterThanOrEqual(198);
    await listFits(page);
    await noHScroll(page);
  }
  await expect(page.locator('.col-edge')).toHaveCount(0); // a phone's two columns size themselves
  await page.setViewportSize({ width: 1600, height: 800 });
  await page.getByRole('combobox', { name: 'Status' }).selectOption('all');
  await expect(edge(page, 'Last seen')).toBeVisible(); // Status is the last column now
  await expect.poll(async () => (await colWidths(page)).finding).toBeGreaterThanOrEqual(198);
  await listFits(page);
  for (const bad of ['nope', '5', '{"location":"x"}', '[]']) {
    await page.evaluate((v) => localStorage.setItem('berite.columns', v), bad);
    await page.reload();
    await ready(page);
    await expect(page.locator('.list tbody tr').first()).toBeVisible();
    await listFits(page);
  }
});

test('FP-07 a 900px window stacks the detail: no divider and no Expand', async ({ page }) => {
  await page.setViewportSize({ width: 900, height: 800 });
  await open(page);
  await expect(page.locator('#detail-title')).toBeVisible();
  await expect(page.locator('.resizer')).toBeHidden();
  await expect(page.getByRole('button', { name: 'Expand' })).toBeHidden();
  await noHScroll(page);
});

test('FP-08 axe WCAG 2.2 AA: default, widened and expanded, dark and light', async ({ page }) => {
  await open(page);
  await axe0(page, 'default');
  await sep(page).focus();
  await page.keyboard.press('End');
  await axe0(page, 'widened');
  await page.getByRole('button', { name: 'Expand' }).click();
  await axe0(page, 'expanded');
});

test('FP-10 after a failed load of Fixed, the Findings link shows Open without the error, and Retry loads Fixed', async ({ page }) => {
  await open(page);
  let fail = true;
  await page.route(/\/v1\/findings\?status=fixed/, (r: Route) => (fail ? r.fulfill({ status: 500, json: { error: 'database busy' } }) : r.fulfill({ json: { findings: [] } })));
  const status = page.getByRole('combobox', { name: 'Status' });
  const banner = page.getByRole('alert').filter({ hasText: /^Couldn't load findings/ });
  await status.selectOption('fixed');
  await expect(banner).toBeVisible(); // it takes the list's place, filters too
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Findings' }).click(); // back to Open, as problems
  await expect(banner).toBeHidden();
  await page.getByRole('combobox', { name: 'View' }).selectOption('all');
  await expect(banner).toBeHidden();
  await expect(page.locator('tbody .rowbtn')).toHaveCount(FINDINGS.length);
  await status.selectOption('fixed');
  await expect(banner).toBeVisible();
  fail = false;
  await banner.getByRole('button', { name: 'Retry' }).click();
  await expect(banner).toBeHidden();
  await ready(page);
});

test('FP-09 ARIA: the splitter and Expand are named; the splitter has its values', async ({ page }) => {
  await open(page);
  await expect(page.getByRole('main')).toMatchAriaSnapshot(`
    - separator "Width of the finding details"
    - complementary "Made-up flaw 2 in pkg-2":
      - text: critical
      - button "Expand"
      - heading "Made-up flaw 2 in pkg-2" [level=2]
  `);
  // the snapshot carries no values: the attributes, with the max = the grid's width less the list's 420 and the divider
  const max = String(Math.floor(await page.locator('.work').evaluate((e) => e.getBoundingClientRect().width)) - 436);
  for (const [a, v] of [['aria-valuenow', '360'], ['aria-valuemin', '320'], ['aria-valuemax', max], ['aria-orientation', 'vertical'], ['aria-controls', 'detail']])
    await expect(sep(page)).toHaveAttribute(a, v);
});
