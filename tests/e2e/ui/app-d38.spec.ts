import { test, expect, type Page, type Locator } from '@playwright/test';
import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { TOKEN, signIn } from './app-helpers';

// D38 DAST in the app UI (t_2f12e3f7, docs/qa/d38.md): URL scan form + errors at the field, DAST rows and detail
// (evidence as text, never rendered), kind filter + deep links, scan list/detail with the target, keyboard only,
// axe 0 dark + light. Needs a stack (isolated QA project only, never efe's) whose DB holds a done DAST scan with
// findings that have evidence, and whose BERITE_DAST_TARGETS does NOT contain http://other:8001.
// Read-only unless BERITE_E2E_D38_START is set to an allow-listed URL (D38-01 then starts one real scan of it).
// Env: BERITE_API_TOKEN, optional BERITE_E2E_D38_TARGET (the scan's target, default http://juice-shop:3000/),
// BERITE_E2E_D38_START, BERITE_E2E_OUT (screenshots).
// Run: npx playwright test ui/app-d38 --project chromium --no-deps --workers 1
const TARGET = process.env.BERITE_E2E_D38_TARGET ?? 'http://juice-shop:3000/';
const START = process.env.BERITE_E2E_D38_START ?? '';
const OUT = process.env.BERITE_E2E_OUT ?? '';
const FID = process.env.BERITE_E2E_D38_FINDING ?? '';
const auth = { Authorization: `Bearer ${TOKEN}` };

type Finding = { id: number; asset: string; kind: string; status: string; severity: string; title: string; rule_id: string;
  url: string | null; method: string | null; parameter: string | null; evidence: string | null; description: string | null;
  resolution: string | null; references: string[] | null; sources: { scanner: string }[] };
type Scan = { id: number; path: string | null; target: string | null; status: string; scanner: string;
  findings_by_kind?: Record<string, number> };

test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

async function api<T>(page: Page, path: string): Promise<{ status: number; body: T }> {
  const r = await page.request.get(path, { headers: auth });
  return { status: r.status(), body: await r.json() };
}
const findings = async (page: Page, q: string) => (await api<{ findings: Finding[] }>(page, `/v1/findings?limit=1000&${q}`)).body.findings;
const scans = async (page: Page) => (await api<{ scans: Scan[] }>(page, '/v1/scans?limit=1000')).body.scans;
async function dastScan(page: Page): Promise<Scan> {
  const s = (await scans(page)).find((x) => x.target === TARGET && x.status === 'done');
  expect(s, `a done DAST scan of ${TARGET}`).toBeTruthy();
  return s!;
}
async function axe0(page: Page, what: string) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
}
async function tabTo(page: Page, sel: Locator) {
  for (let i = 0; i < 150; i++) {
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
const kindBox = (page: Page) => page.getByRole('combobox', { name: /^Kind/ });
const count = (page: Page) => page.locator('.filters .count');
const detail = (page: Page) => page.locator('aside.detail');
const dd = (page: Page, dt: string) => detail(page).locator(`dt:text-is("${dt}") + dd`);
const noHScroll = async (page: Page) =>
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 'no horizontal scroll').toBeLessThanOrEqual(0);

test('D38-01 URL scan form: toggle, off-list and malformed URLs → the API 400 text at the field, nothing created', async ({ page }) => {
  const n0 = (await scans(page)).length;
  await signIn(page, '#/scans');
  await ready(page);
  const url = page.getByRole('button', { name: 'Web app URL' });
  const dir = page.getByRole('button', { name: 'Directory' });
  await expect(dir).toHaveAttribute('aria-pressed', 'true');
  // keyboard: Tab to the toggle, Space switches
  await tabTo(page, url);
  await page.keyboard.press('Space');
  await expect(url).toHaveAttribute('aria-pressed', 'true');
  await expect(dir).toHaveAttribute('aria-pressed', 'false');
  const input = page.getByLabel('URL', { exact: true });
  await expect(input).toHaveAttribute('inputmode', 'url');
  await expect(page.locator('#scan-path-hint')).toContainText('BERITE_DAST_TARGETS');
  const err = page.locator('#scan-start-error');
  for (const [t, msg] of [['http://other:8001', 'target origin http://other:8001 is not in BERITE_DAST_TARGETS'],
    ['http://user@juice-shop:3000', 'user info'], ['https://juice-shop:3000', 'https://juice-shop:3000 is not in'],
    ['http://juice-shop:3000/?q=<b>x</b>', 'query and fragment are not allowed']]) {
    await input.fill(t);
    await page.keyboard.press('Enter');
    await expect(err).toContainText(msg);
    await expect(input).toHaveAttribute('aria-invalid', 'true');
    await expect(input).toHaveAttribute('aria-describedby', /scan-start-error/);
    await expect(err.locator('b')).toHaveCount(0);
  }
  await axe0(page, 'scan form with a URL error');
  if (OUT) await page.screenshot({ path: `${OUT}/d38-form-error-1280.png` });
  expect((await scans(page)).length, 'refused URLs create no scan').toBe(n0);
  if (START) {
    await input.fill(START);
    await page.keyboard.press('Enter');
    await expect(page.locator('.live')).toContainText(/Scan \d+ of .* is (queued|running)\./); // the live line follows the status: an idle worker starts it at once
    await expect(err).toHaveText('');
    await expect(input).not.toHaveAttribute('aria-invalid', 'true');
    expect((await scans(page)).length).toBe(n0 + 1);
  }
});

test('D38-02 DAST detail: URL, method, parameter, evidence as plain text (never rendered), rule, references', async ({ page }) => {
  const fs = (await findings(page, 'kind=dast&status=all')).filter((f) => f.asset === TARGET);
  // BERITE_E2E_D38_FINDING: a finding whose evidence was set to hostile HTML (docs/qa/d38/evil-evidence.sql)
  const f = fs.find((x) => x.id === Number(FID)) ?? fs.find((x) => x.evidence && /[<>]/.test(x.evidence) && x.references?.length);
  expect(f, 'a DAST finding with evidence').toBeTruthy();
  await page.addInitScript(() => { (window as unknown as { __xss: number }).__xss = 0; });
  await signIn(page, `#/findings?kind=dast&status=all&f=${f!.id}`);
  await ready(page);
  await expect(detail(page).getByRole('heading', { level: 2 })).toHaveText(f!.title);
  await expect(dd(page, 'URL')).toHaveText(f!.url!);
  await expect(dd(page, 'Method')).toHaveText(f!.method ?? '—');
  if (f!.parameter) await expect(dd(page, 'Parameter')).toHaveText(f!.parameter);
  const code = dd(page, 'Evidence').locator('pre > code');
  await expect(code).toHaveCount(1);
  expect(await code.evaluate((el) => el.textContent), 'evidence text = the API value').toBe(f!.evidence);
  expect(await code.evaluate((el) => el.children.length), 'evidence creates no elements').toBe(0);
  expect(await page.evaluate(() => (window as unknown as { __xss: number }).__xss), 'no script from evidence ran').toBe(0);
  await expect(dd(page, 'Target')).toHaveText(f!.asset);
  await expect(dd(page, 'Kind')).toHaveText('dast');
  for (const u of f!.references ?? []) {
    const a = dd(page, 'References').locator(`a[href="${u}"]`);
    if (/^https?:\/\//i.test(u)) await expect(a).toHaveAttribute('rel', /noopener/);
    else await expect(a).toHaveCount(0);
  }
  const row = page.locator('tbody tr', { has: page.locator('[aria-current="true"]') });
  await expect(row.locator('.rowbtn + .sub')).toContainText('dast');
  await axe0(page, 'DAST detail 1280');
  if (OUT) await page.screenshot({ path: `${OUT}/d38-detail-1280.png`, fullPage: true });
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto(`/app/#/findings?kind=dast&status=all&f=${f!.id}`);
  await expect(dd(page, 'URL')).toHaveText(f!.url!);
  await noHScroll(page);
  await axe0(page, 'DAST detail 375');
  if (OUT) await page.screenshot({ path: `${OUT}/d38-detail-375.png`, fullPage: true });
});

test('D38-03 kind filter: ?kind=dast deep link (+ severity, status), counts equal the API, the select writes the URL', async ({ page }) => {
  const all = await findings(page, 'kind=dast&status=all');
  expect(all.length).toBeGreaterThan(0);
  expect(new Set(all.map((f) => f.kind))).toEqual(new Set(['dast']));
  expect((await api(page, '/v1/findings?kind=DAST')).status).toBe(400);
  await signIn(page, '#/findings?kind=dast&status=all');
  await ready(page);
  await expect(kindBox(page)).toHaveValue('dast');
  await expect(count(page)).toHaveText(new RegExp(` of ${all.length.toLocaleString('en')}$`));
  expect(new Set((await page.locator('tbody .rowbtn + .sub').allInnerTexts()).map((t) => t.split(' ')[0]))).toEqual(new Set(['dast']));
  for (const sev of ['medium', 'info']) {
    const n = all.filter((f) => f.severity === sev).length;
    await page.goto(`/app/#/findings?kind=dast&status=all&sev=${sev}`);
    await ready(page);
    if (n) await expect(count(page)).toHaveText(new RegExp(` of ${n}$`));
    else await expect(count(page)).toHaveText('None');
  }
  const open = all.filter((f) => f.status === 'open').length;
  await page.goto('/app/#/findings?kind=dast');
  await ready(page);
  await expect(count(page)).toHaveText(new RegExp(` of ${open}$`));
  await page.goto('/app/#/findings?status=all');
  await ready(page);
  await expect(kindBox(page).locator('option', { hasText: 'DAST' })).toHaveAttribute('value', 'dast');
  await kindBox(page).selectOption('dast');
  await expect(page).toHaveURL(/kind=dast/);
});

test('D38-04 keyboard only: Kind → DAST → first row → its detail → a reference link, focus always visible', async ({ page }) => {
  await signIn(page, '#/findings?status=all');
  await ready(page);
  await tabTo(page, kindBox(page));
  for (let i = 0; i < 8 && (await kindBox(page).inputValue()) !== 'dast'; i++) await page.keyboard.press('ArrowDown');
  await expect(kindBox(page)).toHaveValue('dast');
  await expect(page).toHaveURL(/kind=dast/);
  const first = page.locator('tbody .rowbtn').first();
  await tabTo(page, first);
  await page.keyboard.press('Enter');
  await expect(first).toHaveAttribute('aria-current', 'true');
  await expect(dd(page, 'URL')).toBeVisible();
  const ref = dd(page, 'References').getByRole('link').first();
  if (await ref.count()) await tabTo(page, ref);
});

test('D38-05 scans list + scan detail show the target; DAST count; SARIF only; axe dark + light, 1280 + 375', async ({ page }) => {
  const s = await dastScan(page);
  expect(s.path).toBeNull();
  expect(s.scanner).toBe('zap,nuclei');
  const n = s.findings_by_kind?.dast ?? 0;
  expect(n).toBeGreaterThan(0);
  await signIn(page, '#/scans');
  await ready(page);
  await expect(page.locator('main')).toContainText(TARGET);
  await axe0(page, 'scans list');
  await page.goto(`/app/#/scans/${s.id}`);
  await expect(page.locator('main')).toContainText(TARGET);
  await expect(page.locator('.kpis')).toContainText(`${n}\u00a0DAST`);
  await expect(page.getByRole('button', { name: 'Download SBOM' })).toHaveCount(0);
  await expect(page.getByText('No SBOM: a web app scan tests the running app')).toBeVisible();
  const [dl] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download SARIF' }).click()]);
  const log = JSON.parse(readFileSync((await dl.path())!, 'utf8'));
  type R = { suppressions?: unknown[]; locations: { physicalLocation: { artifactLocation: { uri: string } } }[] };
  const results: R[] = log.runs[0].results;
  const uris = results.map((r) => r.locations[0].physicalLocation.artifactLocation.uri);
  // ignored findings stay in the export with a suppression (D34); the open ones = the scan's count
  expect(results.filter((r) => !r.suppressions?.length).length, 'one unsuppressed SARIF result per open finding').toBe(s.findings_by_kind?.dast);
  expect(uris.every((u: string) => u.startsWith(TARGET.replace(/\/$/, ''))), 'SARIF locations are URLs on the target').toBe(true);
  await axe0(page, 'DAST scan detail 1280');
  if (OUT) await page.screenshot({ path: `${OUT}/d38-scan-1280.png`, fullPage: true });
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto(`/app/#/scans/${s.id}`);
  await expect(page.locator('main')).toContainText(TARGET);
  await noHScroll(page);
  await axe0(page, 'DAST scan detail 375');
});
