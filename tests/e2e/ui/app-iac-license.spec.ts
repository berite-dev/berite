import { test, expect, type Page, type Locator } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { TOKEN, signIn } from './app-helpers';

// IaC and license findings in the app UI: kind filter + deep links, IaC and license details, per-kind counts and
// both coverage-gap groups on Scan detail, keyboard only, axe 0 dark + light. Read-only: it never scans or triages.
// Isolated stack only, whose DB holds done scans of:
//   BERITE_E2E_IAC_PATH      (default opensible)   a repo with IaC findings (refs, resolution, resource) and licenses gaps
//   BERITE_E2E_LICENSE_PATH  (default qa-license)  a package-lock v3 repo with a BUSL-1.1 (medium) + a no-license (low) finding
//   BERITE_E2E_COVERAGE_PATH (default qa-coverage) package.json + pyproject.toml without lockfiles
// Env: BERITE_API_TOKEN, BERITE_SCAN_ROOT, optional BERITE_E2E_OUT (screenshots).
// Run: npx playwright test ui/app-iac-license --project chromium --no-deps --workers 1
const ROOT = process.env.BERITE_SCAN_ROOT ?? '';
const IAC = process.env.BERITE_E2E_IAC_PATH ?? 'opensible';
const LIC = process.env.BERITE_E2E_LICENSE_PATH ?? 'qa-license';
const COV = process.env.BERITE_E2E_COVERAGE_PATH ?? 'qa-coverage';
const OUT = process.env.BERITE_E2E_OUT ?? '';
const auth = { Authorization: `Bearer ${TOKEN}` };

type Finding = { id: number; asset: string; kind: string; status: string; severity: string; title: string; rule_id: string;
  file: string | null; line: number | null; resource: string | null; description: string | null; resolution: string | null;
  references: string[] | null; license: string | null; purl: string | null };
type Gap = { file: string; ecosystem: string; count: number; examples: string[]; reason: string; check?: string; fix?: string };
type Scan = { id: number; path: string; status: string; type?: string; findings_by_kind?: Record<string, number>; coverage_gaps: Gap[] | null;
  unchecked_dependencies: number | null };

test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN || !ROOT, 'BERITE_API_TOKEN / BERITE_SCAN_ROOT not set');

async function api<T>(page: Page, path: string): Promise<{ status: number; body: T }> {
  const r = await page.request.get(path, { headers: auth });
  return { status: r.status(), body: await r.json() };
}
async function findings(page: Page, q: string): Promise<Finding[]> {
  const all: Finding[] = []; // pages of 1000 via before=<last id> (SARIF imports push a DB past 1000)
  for (let before = '';;) {
    const p = (await api<{ findings: Finding[] }>(page, `/v1/findings?limit=1000&${q}${before}`)).body.findings;
    all.push(...p);
    if (p.length < 1000) return all;
    before = `&before=${p[p.length - 1].id}`;
  }
}
async function latestScan(page: Page, dir: string): Promise<Scan> {
  const s = (await api<{ scans: Scan[] }>(page, '/v1/scans?limit=100')).body.scans
    .find((x) => (x.path === dir || x.path === `${ROOT}/${dir}`) && x.status === 'done' && x.type !== 'import');
  expect(s, `a done scan of ${dir}`).toBeTruthy();
  return s!;
}

async function axe0(page: Page, what: string) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
}
/** Tab until the locator has focus; the focus must be visible. */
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
/** The <dd> right after the <dt> with this text, in the detail. */
const dd = (page: Page, dt: string) => detail(page).locator(`dt:text-is("${dt}") + dd`);

test('kind filter: ?kind=iac|license|all deep links, combinable with status + severity, counts equal the API', async ({ page }) => {
  // API first: kind filters, combines with status, rejects unknown kinds
  for (const k of ['iac', 'license']) {
    const fs = await findings(page, `kind=${k}&status=all`);
    expect(fs.length, `${k} findings exist`).toBeGreaterThan(0);
    expect(new Set(fs.map((f) => f.kind))).toEqual(new Set([k]));
    const open = await findings(page, `kind=${k}&status=open`);
    expect(open.every((f) => f.kind === k && f.status === 'open')).toBe(true);
  }
  expect((await api(page, '/v1/findings?kind=IaC')).status).toBe(400);
  expect((await api(page, '/v1/findings?kind=licence')).status).toBe(400);
  const all = await findings(page, 'status=all');
  expect((await findings(page, 'kind=all&status=all')).length).toBe(all.length);

  await signIn(page, '#/findings?kind=iac&status=all');
  await ready(page);
  await expect(kindBox(page)).toHaveValue('iac');
  const iac = all.filter((f) => f.kind === 'iac');
  await expect(count(page)).toHaveText(new RegExp(` of ${iac.length.toLocaleString('en')}$`));
  expect(new Set((await page.locator('tbody .rowbtn + .sub').allInnerTexts()).map((t) => t.split(' ')[0]))).toEqual(new Set(['iac']));

  // combined with a severity in the URL
  const crit = iac.filter((f) => f.severity === 'critical');
  await page.goto('/app/#/findings?kind=iac&status=all&sev=critical');
  await ready(page);
  if (crit.length) await expect(count(page)).toHaveText(new RegExp(` of ${crit.length}$`));
  else await expect(count(page)).toHaveText('None');

  await page.goto('/app/#/findings?kind=license&status=all');
  await ready(page);
  await expect(kindBox(page)).toHaveValue('license');
  await expect(count(page)).toHaveText(new RegExp(` of ${all.filter((f) => f.kind === 'license').length}$`));

  await page.goto('/app/#/findings?kind=all&status=all');
  await ready(page);
  await expect(kindBox(page)).toHaveValue('');
  await expect(count(page)).toHaveText(new RegExp(` of ${all.length.toLocaleString('en')}$`));

  // the select writes the URL (shareable), the options name the new kinds
  await expect(kindBox(page).locator('option')).toHaveText(['All kinds', 'Secrets', 'Dependencies', 'IaC', 'Licenses', 'DAST', 'Code', 'Cloud', 'Crypto'].map((t) => new RegExp(t)));
  await kindBox(page).selectOption('license');
  await expect(page).toHaveURL(/kind=license/);
});

test('IaC detail: check id, file:line, resource, what is wrong, resolution, references (deep link ?f=)', async ({ page }) => {
  const iac = (await findings(page, 'kind=iac&status=all')).filter((f) => f.asset === `${ROOT}/${IAC}`);
  const f = iac.find((x) => x.line && x.resource && x.description && x.resolution && x.references?.length);
  expect(f, `an IaC finding in ${IAC} with every field`).toBeTruthy();
  await signIn(page, `#/findings?kind=iac&status=all&f=${f!.id}`);
  await ready(page);
  await expect(detail(page).getByRole('heading', { level: 2 })).toHaveText(f!.title);
  await expect(dd(page, 'Check')).toHaveText(f!.rule_id);
  await expect(dd(page, 'Location')).toHaveText(`${f!.file}:${f!.line}`);
  await expect(dd(page, 'Resource')).toHaveText(f!.resource!);
  await expect(dd(page, 'What’s wrong')).toHaveText(f!.description!);
  await expect(dd(page, 'Resolution')).toHaveText(f!.resolution!);
  const refs = dd(page, 'References').getByRole('link');
  await expect(refs).toHaveCount(f!.references!.length);
  for (const [i, u] of f!.references!.entries()) {
    await expect(refs.nth(i)).toHaveAttribute('href', u);
    await expect(refs.nth(i)).toHaveAttribute('rel', /noopener/);
  }
  await expect(dd(page, 'Kind')).toHaveText('iac');
  // the row: title, then "iac · <check id> · <resource>"
  const row = page.locator('tbody tr', { has: page.locator('[aria-current="true"]') });
  await expect(row.locator('.rowbtn + .sub')).toContainText(`iac · ${f!.rule_id} · ${f!.resource}`);
  await axe0(page, 'IaC detail 1280');
  if (OUT) await page.screenshot({ path: `${OUT}/kinds-iac-detail-1280.png`, fullPage: true });
  // a Dockerfile check has no line and no resource: Location is the file alone, no empty Resource row
  const ds = iac.find((x) => !x.line && !x.resource);
  if (ds) {
    await page.goto(`/app/#/findings?kind=iac&status=all&f=${ds.id}`);
    await expect(dd(page, 'Location')).toHaveText(ds.file!);
    await expect(detail(page).locator('dt:text-is("Resource")')).toHaveCount(0);
  }
  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto(`/app/#/findings?kind=iac&status=all&f=${f!.id}`);
  await expect(dd(page, 'Check')).toHaveText(f!.rule_id);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 'no horizontal scroll at 375').toBeLessThanOrEqual(0);
  await axe0(page, 'IaC detail 375');
});

test('license detail: deny-list hit (medium) and no license (low), purl, lockfile, why', async ({ page }) => {
  const lic = (await findings(page, 'kind=license&status=open')).filter((f) => f.asset === `${ROOT}/${LIC}`);
  const denied = lic.find((x) => x.rule_id === 'license-denied' && x.license === 'BUSL-1.1');
  const unknown = lic.find((x) => x.rule_id === 'license-unknown');
  expect(denied?.severity, `a BUSL-1.1 finding in ${LIC}`).toBe('medium');
  expect(unknown?.severity, `a no-license finding in ${LIC}`).toBe('low');
  expect(lic.filter((x) => /GPL/.test(x.license ?? '')), 'GPL/AGPL/LGPL make no finding (default deny list)').toEqual([]);

  await signIn(page, `#/findings?kind=license&f=${denied!.id}`);
  await ready(page);
  await expect(detail(page).getByRole('heading', { level: 2 })).toHaveText(denied!.title);
  await expect(dd(page, 'Rule')).toHaveText('license-denied');
  await expect(dd(page, 'License')).toHaveText('BUSL-1.1');
  await expect(dd(page, 'Why')).toContainText('BUSL-1.1 is on the license deny list');
  await expect(dd(page, 'Found in')).toHaveText(denied!.file!);
  await expect(dd(page, 'Package URL')).toHaveText(denied!.purl!);
  await expect(page.locator('tbody tr', { has: page.locator('[aria-current="true"]') }).locator('.sev')).toHaveText(/medium/i);
  await axe0(page, 'license detail (denied)');
  if (OUT) await page.screenshot({ path: `${OUT}/kinds-license-denied-1280.png`, fullPage: true });

  await page.goto(`/app/#/findings?kind=license&f=${unknown!.id}`);
  await expect(dd(page, 'License')).toHaveText('No license found');
  await expect(dd(page, 'Why')).toContainText('lists this package without a license');
  await axe0(page, 'license detail (unknown)');
});

test('keyboard only: Kind → IaC → first row → its detail → a reference link, focus always visible', async ({ page }) => {
  await signIn(page, '#/findings?status=all');
  await ready(page);
  await tabTo(page, kindBox(page));
  // a closed native select changes with the arrow keys; step until IaC
  for (let i = 0; i < 5 && (await kindBox(page).inputValue()) !== 'iac'; i++) await page.keyboard.press('ArrowDown');
  await expect(kindBox(page)).toHaveValue('iac');
  await expect(page).toHaveURL(/kind=iac/);
  const first = page.locator('tbody .rowbtn').first();
  await tabTo(page, first);
  const name = await first.innerText();
  await page.keyboard.press('Enter');
  await expect(first).toHaveAttribute('aria-current', 'true');
  await expect(detail(page).getByRole('heading', { level: 2 })).toHaveText(name);
  await expect(dd(page, 'Check')).toBeVisible();
  const ref = dd(page, 'References').getByRole('link').first();
  if (await ref.count()) await tabTo(page, ref);
});

test('scan detail: per-kind counts, vulnerabilities + licenses gap groups, lockfile hint; axe dark + light', async ({ page }) => {
  const s = await latestScan(page, IAC);
  const byKind = s.findings_by_kind ?? {};
  expect(byKind.iac, `${IAC} has IaC findings`).toBeGreaterThan(0);
  const lic = (s.coverage_gaps ?? []).filter((g) => g.check === 'licenses');
  const vul = (s.coverage_gaps ?? []).filter((g) => (g.check ?? 'vulnerabilities') === 'vulnerabilities');
  expect((s.coverage_gaps ?? []).every((g) => ['vulnerabilities', 'licenses', 'code', 'reachability', 'iac'].includes(g.check ?? '')), 'every gap carries check').toBe(true);
  expect(lic.length, `${IAC} has licenses gaps`).toBeGreaterThan(0);
  await signIn(page, `#/scans/${s.id}`);
  const kpi = page.locator('.kpis .kpi-sub').first();
  await expect(kpi).toContainText(`${byKind.iac}\u00a0IaC`);
  const total = lic.reduce((n, g) => n + g.count, 0);
  const panel = page.getByRole('region', { name: `Licenses not checked: ${total} packages` });
  await expect(panel).toBeVisible();
  await expect(panel.locator('li')).toHaveCount(lic.length);
  for (const g of lic) await expect(panel).toContainText(`${g.reason[0].toUpperCase()}${g.reason.slice(1)}.`);
  // non-Go license gaps have nothing to pin or add; only Go gaps' module-cache sentences say "then scan again", each once
  const says = [...new Set(lic.map((g) => g.fix ?? '').filter((f) => f.includes(' ')))];
  await expect(panel.locator('p', { hasText: 'then scan again' })).toHaveCount(says.length);
  for (const f of says) await expect(panel.locator('p', { hasText: `${f.replaceAll('`', '')}.` })).toHaveCount(1);
  if (vul.length) await expect(page.getByRole('region', { name: `Vulnerabilities not checked: ${s.unchecked_dependencies} dependencies` })).toBeVisible();
  await axe0(page, 'scan detail with both gap groups');
  if (OUT) await page.screenshot({ path: `${OUT}/kinds-scan-gaps-1280.png`, fullPage: true });

  const c = await latestScan(page, COV);
  const gaps = c.coverage_gaps ?? [];
  expect(gaps.map((g) => [g.file, g.fix, g.check]).sort(), `${COV}: one lockfile gap per manifest`)
    .toEqual([['node/package.json', 'lockfile', 'vulnerabilities'], ['py/pyproject.toml', 'lockfile', 'vulnerabilities']]);
  await page.goto(`/app/#/scans/${c.id}`);
  const vp = page.getByRole('region', { name: `Vulnerabilities not checked: ${c.unchecked_dependencies} dependencies` });
  await expect(vp).toContainText('Add a lockfile, then scan again.');
  await expect(vp).not.toContainText('Pin exact versions');
  for (const g of gaps) await expect(vp).toContainText(`${g.reason[0].toUpperCase()}${g.reason.slice(1)}.`);
  await axe0(page, 'scan detail with lockfile gaps');
});

test('a Go code gap shows its fix sentence once, the backtick part as code; axe dark + light', async ({ page }) => {
  const fix = "Set BERITE_GO_MODCACHE (worker and docker-guard) to a Go module cache that holds this module's dependencies, for example the path `go env GOMODCACHE` prints, then scan again";
  const reason = 'gosec could not type-check this package offline (module dependencies are not downloaded): its AST rules ran, its SSA-based checks did not, and type-based rules may miss findings';
  const gap = (file: string) => ({ file, check: 'code', ecosystem: 'Go', count: 1, examples: ['could not import example.com/dep'], reason, fix });
  const T0 = '2026-11-27T08:00:00Z';
  const scan = { id: 1, path: 'goapp', status: 'done', type: 'scan', scanner: 'gosec', created_at: T0, started_at: T0, finished_at: T0,
    findings: 0, new_findings: 0, fixed_findings: 0, raw_findings: 0, dup_ratio: null, coverage_gaps: [gap('cmd/app'), gap('internal/db')] };
  // a stubbed scan, so the test needs no Go module in the scan root
  await page.route(/\/v1\/scans\/1$/, (r) => r.fulfill({ json: scan }));
  await page.route(/\/v1\/findings(\?|$)/, (r) => r.fulfill({ json: { findings: [] } }));
  await signIn(page, '#/scans/1');
  const panel = page.getByRole('region', { name: 'Code not checked: 2 places' });
  const line = panel.locator('p', { hasText: 'then scan again' });
  await expect(line).toHaveCount(1); // two gaps, one sentence
  await expect(line).toHaveText(`${fix.replaceAll('`', '')}.`);
  await expect(line.locator('code')).toHaveText('go env GOMODCACHE');
  await axe0(page, 'scan with a Go code gap');
});
