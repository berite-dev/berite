import { test, expect, type Page, type Locator } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { TOKEN, signIn } from './app-helpers';

// Code scanning (Bandit, gosec, SARIF import) + its severity threshold in the app UI. Isolated stack only: the import
// test imports two small SARIF files into BERITE_E2E_CODE_PATH. Needs a DB holding:
//   BERITE_E2E_CODE_PATH        (default qa-code)     a dir with Bandit + gosec findings and imported findings
//   BERITE_E2E_CODE_GAP_PATH    (default qa-code-gap) a done scan with code gaps (Go type errors, Go not loaded, Python unparsable)
//   BERITE_E2E_CODE_MEDIUM_PATH (default opensible)   a done scan at medium (sast_not_reported.count > 0)
// Env: BERITE_API_TOKEN, BERITE_SCAN_ROOT, BERITE_E2E_CODE_SARIF (dir with codeql.sarif + bad-version-2.0.sarif),
// optional BERITE_E2E_OUT (screenshots). Run: npx playwright test ui/app-code --project chromium --no-deps --workers 1
const ROOT = process.env.BERITE_SCAN_ROOT ?? '';
const FX = process.env.BERITE_E2E_CODE_PATH ?? 'qa-code';
const GAP = process.env.BERITE_E2E_CODE_GAP_PATH ?? 'qa-code-gap';
const OS = process.env.BERITE_E2E_CODE_MEDIUM_PATH ?? 'opensible';
const SARIF = process.env.BERITE_E2E_CODE_SARIF ?? '';
const OUT = process.env.BERITE_E2E_OUT ?? '';
const auth = { Authorization: `Bearer ${TOKEN}` };

type Finding = { id: number; asset: string; kind: string; status: string; severity: string; title: string; rule_id: string;
  scanner: string; file: string | null; line: number | null; snippet: string | null; cwe: string[]; confidence: string | null;
  description: string | null; references: string[]; sources: { scanner: string }[] };
type Gap = { file: string; ecosystem: string; count: number; examples: string[]; reason: string; check?: string };
type Scan = { id: number; path: string | null; status: string; type: string; scanner: string; coverage_gaps: Gap[] | null;
  sast_not_reported: { count: number; by_tool: Record<string, number | null>; min_severity: string } | null };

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
const at = (p: string | null, dir: string) => p === dir || p === `${ROOT}/${dir}`; // the API shows paths under the root relative
const latest = async (page: Page, dir: string) => (await scans(page)).find((s) => at(s.path, dir) && s.status === 'done' && s.type === 'scan');

async function axe0(page: Page, what: string) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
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

test('Code kind filter: ?kind=sast deep link, label "Code", count = API, combinable with severity, rows show file:line', async ({ page }) => {
  const sast = await allFindings(page, 'kind=sast&status=all');
  expect(sast.length, 'sast findings exist').toBeGreaterThan(0);
  expect(new Set(sast.map((f) => f.kind))).toEqual(new Set(['sast']));
  expect((await page.request.get('/v1/findings?kind=code', { headers: auth })).status()).toBe(400);
  await signIn(page, '#/findings?kind=sast&status=all');
  await ready(page);
  await expect(kindBox(page)).toHaveValue('sast');
  await expect(kindBox(page).locator('option:checked')).toHaveText('Code');
  await expect(count(page)).toHaveText(new RegExp(` of ${sast.length.toLocaleString('en')}$`));
  const high = sast.filter((f) => f.severity === 'high');
  await page.goto('/app/#/findings?kind=sast&status=all&sev=high');
  await ready(page);
  await expect(count(page)).toHaveText(high.length ? new RegExp(` of ${high.length.toLocaleString('en')}$`) : /None/);
  // a row: file:line in the location column
  const f = sast.find((x) => x.file && x.line && x.asset === `${ROOT}/${FX}` && x.status === 'open')!;
  // the asset filter keeps the list short whatever else the stack holds: axe over thousands of rows times out
  await page.goto(`/app/#/findings?kind=sast&status=all&repo=${encodeURIComponent(FX)}&f=${f.id}`);
  const row = page.locator('tbody tr', { has: page.locator('[aria-current="true"]') });
  await expect(row.locator('.c-loc')).toContainText(`${f.file}:${f.line}`);
  await axe0(page, 'findings kind=sast');
  await kindBox(page).selectOption('iac');
  await expect(page).toHaveURL(/kind=iac/);
});

test('Code detail: rule, file:line, CWE links, confidence, snippet and hostile SARIF text shown as text only', async ({ page }) => {
  const mine = (await allFindings(page, 'kind=sast&status=all')).filter((f) => f.asset === `${ROOT}/${FX}`);
  const b = mine.find((f) => f.scanner === 'bandit' && f.snippet && f.cwe.length && f.status === 'open');
  expect(b, `an open Bandit finding with a snippet in ${FX}`).toBeTruthy();
  await signIn(page, `#/findings?kind=sast&status=all&repo=${encodeURIComponent(FX)}&f=${b!.id}`);
  await ready(page);
  await expect(detail(page).getByRole('heading', { level: 2 })).toHaveText(b!.title);
  await expect(dd(page, 'Rule')).toHaveText(b!.rule_id);
  await expect(dd(page, 'Location')).toHaveText(`${b!.file}:${b!.line}`);
  const cwe = dd(page, 'CWE').getByRole('link');
  await expect(cwe).toHaveCount(b!.cwe.length);
  await expect(cwe.first()).toHaveAttribute('href', `https://cwe.mitre.org/data/definitions/${b!.cwe[0].slice(4)}.html`);
  await expect(cwe.first()).toHaveAttribute('rel', /noopener/);
  await expect(dd(page, 'Confidence')).toHaveText(b!.confidence ?? 'Not given');
  await expect(dd(page, 'Code').locator('pre')).toHaveText(b!.snippet!.trim());
  await expect(dd(page, 'Reported by')).toHaveText('bandit');
  await axe0(page, 'Bandit detail');
  if (OUT) await page.screenshot({ path: `${OUT}/code-bandit-detail-1280.png`, fullPage: true });
  // an imported result whose message and snippet carry HTML: literal text, no element made from it
  const evil = mine.find((f) => /<script>|<img/.test(f.description ?? '') && f.snippet);
  test.skip(!evil, 'no imported finding with HTML in its message');
  await page.goto(`/app/#/findings?kind=sast&status=all&repo=${encodeURIComponent(FX)}&f=${evil!.id}`);
  await expect(detail(page).getByRole('heading', { level: 2 })).toHaveText(evil!.title);
  await expect(detail(page)).toContainText('<script>');
  expect(await detail(page).locator('script, img, iframe, a[href^="javascript"]').count(), 'no element from SARIF text').toBe(0);
  await expect(dd(page, 'Reported by')).toHaveText(evil!.sources.map((s) => s.scanner).join(', '));
  await axe0(page, 'imported detail');
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto(`/app/#/findings?kind=sast&status=all&repo=${encodeURIComponent(FX)}&f=${b!.id}`);
  await expect(dd(page, 'Rule')).toHaveText(b!.rule_id);
  await noHScroll(page);
  await axe0(page, 'Bandit detail 375');
});

test('Import SARIF form: size before upload, 202 into a directory, the API 400 at the field, > 20 MiB never sent', async ({ page }) => {
  test.skip(!SARIF, 'BERITE_E2E_CODE_SARIF not set');
  await signIn(page, '#/scans');
  await ready(page);
  await page.getByRole('button', { name: 'Import SARIF' }).click();
  await expect(page.getByRole('button', { name: 'Import SARIF' })).toHaveAttribute('aria-pressed', 'true');
  const file = page.getByLabel('SARIF file');
  const err = page.locator('#scan-start-error');
  await axe0(page, 'import form');
  // the API's 400 at the field
  await file.setInputFiles(`${SARIF}/bad-version-2.0.sarif`);
  await expect(page.locator('#scan-path-hint')).toContainText('bad-version-2.0.sarif: ');
  await page.getByLabel('Directory').fill(FX);
  await page.getByRole('button', { name: 'Import', exact: true }).click();
  await expect(err).toHaveText(/Couldn.t import the file: invalid SARIF: version must be "2\.1\.0"/);
  await expect(file).toHaveAttribute('aria-invalid', 'true');
  await expect(file).toHaveAttribute('aria-describedby', /scan-start-error/);
  await axe0(page, 'import form with error');
  if (OUT) await page.screenshot({ path: `${OUT}/code-import-error-1280.png`, fullPage: true });
  // a valid one: 202, a live line, a new import scan
  const before = (await scans(page))[0]?.id ?? 0;
  await file.setInputFiles(`${SARIF}/codeql.sarif`);
  await page.getByRole('button', { name: 'Import', exact: true }).click();
  await expect(page.getByText(/Import \d+ of codeql\.sarif into .*: 4 results, queued\./)).toBeVisible();
  await expect(err).toHaveText('');
  const imp = (await scans(page)).find((s) => s.id > before && s.type === 'import');
  expect(at(imp?.path ?? null, FX), `import path ${imp?.path}`).toBe(true);
  // over 20 MiB: refused in the page, no request
  let posted = 0;
  page.on('request', (r) => { if (r.url().includes('/v1/imports')) posted++; });
  await file.setInputFiles({ name: 'big.sarif', mimeType: 'application/sarif+json', buffer: Buffer.alloc(20 * 1048576 + 1, 32) });
  await expect(err).toHaveText(/limit is 20\u00a0MiB/);
  await page.getByRole('button', { name: 'Import', exact: true }).click();
  await page.waitForTimeout(500);
  expect(posted, 'no upload over 20 MiB').toBe(0);
});

test('scan detail: "Code not checked" gap group with reasons, not-reported line, imports named by tool', async ({ page }) => {
  const g = await latest(page, GAP);
  expect(g, `a done scan of ${GAP}`).toBeTruthy();
  const code = (g!.coverage_gaps ?? []).filter((x) => x.check === 'code');
  expect(code.length, `${GAP} has code gaps`).toBeGreaterThan(0);
  await signIn(page, `#/scans/${g!.id}`);
  await ready(page);
  const panel = page.getByRole('region', { name: new RegExp(`^Code not checked: ${code.length} place`) });
  await expect(panel).toBeVisible();
  for (const x of code) {
    await expect(panel).toContainText(x.file);
    await expect(panel).toContainText(`${x.reason[0].toUpperCase()}${x.reason.slice(1)}`);
  }
  await axe0(page, 'scan detail code gaps');
  if (OUT) await page.screenshot({ path: `${OUT}/code-gaps-1280.png`, fullPage: true });
  const o = (await scans(page)).find((s) => at(s.path, OS) && s.status === 'done' && (s.sast_not_reported?.count ?? 0) > 0);
  expect(o, `a done scan of ${OS} with low findings not reported (threshold medium)`).toBeTruthy();
  const nr = o!.sast_not_reported!;
  await page.goto(`/app/#/scans/${o!.id}`);
  await ready(page);
  await expect(page.locator('.unreported')).toContainText(`${nr.count.toLocaleString('en')} low code findings not reported`);
  // the line names tools as the gaps do ("Bandit", "gosec"), so the case is not checked
  for (const [t, c] of Object.entries(nr.by_tool)) if (c) await expect(page.locator('.unreported')).toContainText(new RegExp(`${t} ${c.toLocaleString('en')}`, 'i'));
  const imp = (await scans(page)).find((s) => s.type === 'import' && s.status === 'done');
  test.skip(!imp, 'no import');
  await page.goto('/app/#/scans');
  await ready(page);
  await expect(page.locator('main')).toContainText(`Import · ${imp!.scanner.split(',').join(', ')}`);
  await page.goto(`/app/#/scans/${imp!.id}`);
  await ready(page);
  await expect(page.locator('main')).toContainText('Import');
  await expect(page.locator('.unreported')).toHaveCount(0); // imports are never filtered
  await axe0(page, 'import scan detail');
});

test('keyboard only: Kind → Code, first row → detail → CWE link; Start scan → Import SARIF mode', async ({ page }) => {
  await signIn(page, '#/findings?status=all');
  await ready(page);
  await tabTo(page, kindBox(page));
  for (let i = 0; i < 8 && (await kindBox(page).inputValue()) !== 'sast'; i++) await page.keyboard.press('ArrowDown');
  await expect(kindBox(page)).toHaveValue('sast');
  await expect(page).toHaveURL(/kind=sast/);
  const first = page.locator('tbody .rowbtn').first();
  await tabTo(page, first);
  const name = await first.innerText();
  await page.keyboard.press('Enter');
  await expect(first).toHaveAttribute('aria-current', 'true');
  await expect(detail(page).getByRole('heading', { level: 2 })).toHaveText(name);
  const cwe = dd(page, 'CWE').getByRole('link').first();
  if (await cwe.count()) await tabTo(page, cwe);
  await page.goto('/app/#/scans');
  await ready(page);
  const btn = page.getByRole('button', { name: 'Import SARIF' });
  await tabTo(page, btn);
  await page.keyboard.press('Enter');
  await expect(btn).toHaveAttribute('aria-pressed', 'true');
  await tabTo(page, page.getByLabel('SARIF file'));
  await tabTo(page, page.getByLabel('Into'));
});
