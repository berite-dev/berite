import { test, expect, type Page, type Locator } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { readFileSync } from 'node:fs';
import { TOKEN, signIn } from './app-helpers';

// D48 quick wins in the app UI (t_b61363fc, docs/qa/d48.md): container-image scans, the SPDX export, Go reachability
// badges + filter + gap group, and the next-rescan line. Isolated QA stack only (never efe's): D48-01 starts one image
// scan. Needs a DB holding (docs/qa/d48/):
//   BERITE_E2E_D48_IMAGE (default alpine:3.20.3)  an image in the host's Docker with a done image scan
//   BERITE_E2E_D48_REACH (default qa-d48-reach)   a done dir scan with reachable true + false Go findings and a
//                                                  "reachability" gap (a module that can't load offline)
// Env: BERITE_API_TOKEN, BERITE_SCAN_ROOT, optional BERITE_E2E_OUT (screenshots).
// Run: npx playwright test ui/app-d48 --project chromium --no-deps --workers 1
const ROOT = process.env.BERITE_SCAN_ROOT ?? '';
const IMAGE = process.env.BERITE_E2E_D48_IMAGE ?? 'alpine:3.20.3';
const REACH = process.env.BERITE_E2E_D48_REACH ?? 'qa-d48-reach';
const OUT = process.env.BERITE_E2E_OUT ?? '';
const auth = { Authorization: `Bearer ${TOKEN}` };

type Finding = { id: number; asset: string; kind: string; status: string; title: string; purl: string | null;
  reachable: boolean | null };
type Gap = { file: string; count: number; examples: string[]; reason: string; check?: string };
type Scan = { id: number; path: string | null; image: string | null; image_digest: string | null; status: string;
  type: string; coverage_gaps: Gap[] | null; next_rescan_at: string | null; finished_at: string | null };

test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN || !ROOT, 'BERITE_API_TOKEN / BERITE_SCAN_ROOT not set');

const get = async <T>(page: Page, path: string) => (await (await page.request.get(path, { headers: auth })).json()) as T;
async function allFindings(page: Page, q: string) {
  const out: Finding[] = [];
  for (let before = ''; ;) {
    const p = (await get<{ findings: Finding[] }>(page, `/v1/findings?limit=1000&${q}${before}`)).findings;
    out.push(...p);
    if (p.length < 1000) return out;
    before = `&before=${p[p.length - 1].id}`;
  }
}
const scans = async (page: Page) => (await get<{ scans: Scan[] }>(page, '/v1/scans?limit=1000')).scans;
const at = (p: string | null, dir: string) => p === dir || p === `${ROOT}/${dir}`;
const latestDir = async (page: Page, dir: string) => (await scans(page)).find((s) => at(s.path, dir) && s.status === 'done' && s.type === 'scan');
const latestImage = async (page: Page, ref: string) => (await scans(page)).find((s) => s.image === ref && s.status === 'done');

async function axe0(page: Page, what: string) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
}
async function tabTo(page: Page, sel: Locator) {
  for (let i = 0; i < 200; i++) {
    await page.keyboard.press('Tab');
    if (await sel.evaluate((el) => el === document.activeElement).catch(() => false)) {
      const s = await sel.evaluate((el) => getComputedStyle(el));
      expect(s.outlineStyle !== 'none' && s.outlineWidth !== '0px', `focus is visible on ${sel}`).toBe(true);
      return;
    }
  }
  throw new Error(`not reachable with Tab: ${sel}`);
}
const ready = (page: Page) => expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
const reachBox = (page: Page) => page.getByRole('combobox', { name: /^Reachability/ });
const count = (page: Page) => page.locator('.filters .count');
const detail = (page: Page) => page.locator('aside.detail');
const dd = (scope: Locator, dt: string) => scope.locator(`dt:text-is("${dt}") + dd`);
const noHScroll = async (page: Page) =>
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 'no horizontal scroll').toBeLessThanOrEqual(0);
const n = (x: number) => x.toLocaleString('en');

test('D48-01 Container image mode, keyboard only: unknown ref → the API 400 at the field; a local ref → queued, list shows ref + 12-hex image ID', async ({ page }) => {
  test.setTimeout(6 * 60_000); // the worker runs one scan at a time: with BERITE_E2E_D38_START set, a DAST scan is ahead (~3 min)
  await signIn(page, '#/scans');
  await ready(page);
  const mode = page.getByRole('button', { name: 'Container image' });
  await tabTo(page, mode);
  await page.keyboard.press('Enter');
  await expect(mode).toHaveAttribute('aria-pressed', 'true');
  const field = page.getByLabel('Image', { exact: true });
  await expect(page.locator('#scan-path-hint')).toContainText('never pulls');
  await tabTo(page, field);
  await page.keyboard.type('qa-no-such-image:0');
  await page.keyboard.press('Enter');
  const err = page.locator('#scan-start-error');
  await expect(err).toContainText('no such image in this host');
  await expect(field).toHaveAttribute('aria-invalid', 'true');
  await expect(field).toHaveAttribute('aria-describedby', /scan-start-error/);
  await axe0(page, 'image form with error');
  if (OUT) await page.screenshot({ path: `${OUT}/d48-image-error-1280.png`, fullPage: true });
  // a bad reference never reaches Docker: the format 400
  await field.fill('../etc');
  await page.keyboard.press('Enter');
  await expect(err).toContainText('image must be an image reference');
  // a local image: 202, error cleared, the list shows the ref and, once exported, the short image ID
  const before = (await scans(page))[0]?.id ?? 0;
  await field.fill(IMAGE);
  await page.keyboard.press('Enter');
  await expect(err).toHaveText('');
  await expect(field).not.toHaveAttribute('aria-invalid', 'true');
  const mine = async () => (await scans(page)).find((s) => s.id > before && s.image === IMAGE);
  await expect.poll(async () => (await mine())?.image_digest ?? '', { timeout: 5 * 60_000 }).toMatch(/^sha256:[0-9a-f]{64}$/);
  const s = (await mine())!;
  await page.reload();
  await ready(page);
  const row = page.locator('tbody tr', { hasText: `image ${s.image_digest!.slice(7, 19)}` }).first();
  await expect(row).toContainText(IMAGE);
  await axe0(page, 'scans list with image scans');
});

test('D48-02 image scan detail: Image + Image ID, image note, Download SPDX = the API file (SPDX-2.3, same packages)', async ({ page }) => {
  const s = await latestImage(page, IMAGE);
  expect(s, `a done image scan of ${IMAGE}`).toBeTruthy();
  const api = await get<{ spdxVersion: string; packages: unknown[] }>(page, `/v1/scans/${s!.id}/spdx`);
  await signIn(page, `#/scans/${s!.id}`);
  await ready(page);
  const main = page.locator('main');
  await expect(dd(main, 'Image')).toHaveText(IMAGE);
  await expect(dd(main, 'Image ID')).toHaveText(s!.image_digest!.slice(7, 19));
  await expect(dd(main, 'Image ID')).toHaveAttribute('title', s!.image_digest!);
  await expect(main).toContainText('secrets, IaC, licenses and code are not checked in images yet');
  const btn = page.getByRole('button', { name: 'Download SPDX' });
  await expect(page.getByRole('button', { name: 'Download SBOM' })).toBeVisible();
  await tabTo(page, btn);
  const [dl] = await Promise.all([page.waitForEvent('download'), page.keyboard.press('Enter')]);
  expect(dl.suggestedFilename()).toMatch(/\.spdx\.json$/);
  const doc = JSON.parse(readFileSync(await dl.path(), 'utf8'));
  expect(doc.spdxVersion).toBe('SPDX-2.3');
  expect(doc.packages.length, 'same packages as GET /spdx').toBe(api.packages.length);
  await axe0(page, 'image scan detail');
  if (OUT) await page.screenshot({ path: `${OUT}/d48-image-detail-1280.png`, fullPage: true });
  await page.setViewportSize({ width: 375, height: 800 });
  await page.reload();
  await ready(page);
  await noHScroll(page);
  await axe0(page, 'image scan detail 375');
});

test('D48-03 Reachability filter: Any by default = every finding; Reachable / Not reachable / Unknown = the API; badges on rows and detail', async ({ page }) => {
  test.setTimeout(180_000); // QA D66: with a big DB (hermes-agent, ~5,000 findings) the 7 axe runs alone take ~90 s
  const all = await allFindings(page, 'status=all');
  const dep = all.filter((f) => f.kind === 'dependency');
  const want = { true: dep.filter((f) => f.reachable === true), false: dep.filter((f) => f.reachable === false),
    unknown: dep.filter((f) => f.reachable === null) };
  expect(want.true.length && want.false.length, 'reachable true and false findings exist').toBeTruthy();
  for (const [k, v] of Object.entries(want)) expect((await allFindings(page, `status=all&kind=dependency&reachable=${k}`)).length, `API reachable=${k}`).toBe(v.length);
  await signIn(page, '#/findings?status=all');
  await ready(page);
  await expect(reachBox(page)).toHaveValue('');
  await expect(reachBox(page).locator('option:checked')).toHaveText('Any');
  await expect(count(page)).toHaveText(new RegExp(` of ${n(all.length)}$`)); // nothing hidden by default (D33)
  // keyboard: Tab to the filter, arrow through the options
  await tabTo(page, reachBox(page));
  for (const [k, label] of [['true', 'Reachable'], ['false', 'Not reachable'], ['unknown', 'Unknown']] as const) {
    await page.keyboard.press('ArrowDown');
    await expect(reachBox(page)).toHaveValue(k);
    await expect(page).toHaveURL(new RegExp(`reachable=${k}`));
    await expect(count(page)).toHaveText(new RegExp(` of ${n(want[k].length)}$`));
    if (k !== 'unknown') {
      const badge = page.locator('tbody tr .sub', { hasText: label === 'Reachable' ? /Reachable/ : /Not reachable/ });
      await expect(badge.first()).toBeVisible();
      expect(await page.locator('tbody tr').count(), `${label}: one row per finding`).toBe(Math.min(want[k].length, 100));
    }
    await axe0(page, `findings reachable=${k}`);
  }
  // detail of a reachable and a not-reachable finding
  for (const f of [want.true[0], want.false[0]]) {
    await page.goto(`/app/#/findings?status=all&f=${f.id}`);
    await expect(detail(page).getByRole('heading', { level: 2 })).toHaveText(f.title);
    await expect(dd(detail(page), 'Reachability')).toContainText(f.reachable ? 'Reachable: govulncheck found a call path' : 'Not reachable: govulncheck found no call');
    if (OUT) await page.screenshot({ path: `${OUT}/d48-reach-${f.reachable}-1280.png`, fullPage: true });
  }
  // unknown: no Reachability line at all (no guess)
  await page.goto(`/app/#/findings?status=all&f=${want.unknown[0].id}`);
  await expect(detail(page).getByRole('heading', { level: 2 })).toHaveText(want.unknown[0].title);
  await expect(dd(detail(page), 'Reachability')).toHaveCount(0);
  await axe0(page, 'finding detail');
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto('/app/#/findings?status=all&reachable=false');
  await ready(page);
  await noHScroll(page);
  await axe0(page, 'findings reachable=false 375');
});

test('D48-04 "Reachability not checked" gap group names the module and the reason', async ({ page }) => {
  const s = await latestDir(page, REACH);
  const gaps = (s?.coverage_gaps ?? []).filter((g) => g.check === 'reachability');
  expect(gaps.length, `${REACH} has a reachability gap`).toBeGreaterThan(0);
  await signIn(page, `#/scans/${s!.id}`);
  await ready(page);
  const panel = page.getByRole('region', { name: new RegExp(`^Reachability not checked: ${gaps.length} module`) });
  await expect(panel).toBeVisible();
  for (const g of gaps) {
    await expect(panel).toContainText(g.file);
    await expect(panel).toContainText(g.reason.slice(1, 60));
  }
  await axe0(page, 'scan detail reachability gap');
  if (OUT) await page.screenshot({ path: `${OUT}/d48-reach-gap-1280.png`, fullPage: true });
});

test('D48-05 Next rescan line: shown on an asset\'s latest scan only while rescans are on, = next_rescan_at', async ({ page }) => {
  const all = await scans(page);
  const on = all.find((s) => s.next_rescan_at);
  if (!on) {
    // rescans off: no scan carries next_rescan_at and no page shows the line
    await signIn(page, `#/scans/${all.find((s) => s.status === 'done')!.id}`);
    await ready(page);
    await expect(page.getByText('Next rescan')).toHaveCount(0);
    await page.goto('/app/#/repos');
    await ready(page);
    await expect(page.getByText('Next rescan')).toHaveCount(0);
    return;
  }
  await signIn(page, `#/scans/${on.id}`);
  await ready(page);
  await expect(dd(page.locator('main'), 'Next rescan')).toBeVisible();
  const older = all.find((s) => s.status === 'done' && !s.next_rescan_at && s.id < on.id && (s.image ?? s.path) === (on.image ?? on.path));
  if (older) {
    await page.goto(`/app/#/scans/${older.id}`);
    await ready(page);
    await expect(dd(page.locator('main'), 'Next rescan')).toHaveCount(0);
  }
  await axe0(page, 'scan detail next rescan');
  const repo = all.find((s) => (s as Scan & { repo_id: number | null }).repo_id && s.next_rescan_at);
  test.skip(!repo, 'no repo scan with next_rescan_at');
  await page.goto('/app/#/repos');
  await ready(page);
  await expect(page.locator('main').getByText(/^Next rescan/).first()).toBeVisible();
  await axe0(page, 'repos with next rescan');
  if (OUT) await page.screenshot({ path: `${OUT}/d48-repos-next-rescan-1280.png`, fullPage: true });
});
