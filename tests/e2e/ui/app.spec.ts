import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { TOKEN, signIn } from './app-helpers';

// The app UI at /app/: sign-in, start scan → live status → findings → SBOM/SARIF, states.
// Needs BERITE_API_TOKEN (the server's). The start-scan flow also needs BERITE_E2E_SCAN_PATH, a directory under the
// server's BERITE_SCAN_ROOT (e.g. `berite` with the root at ~/Projects); without it that test is skipped.
// Run alone: BERITE_BASE_URL=http://127.0.0.1:8090 npx playwright test ui/app --project chromium --no-deps
const SCAN_PATH = process.env.BERITE_E2E_SCAN_PATH ?? '';

// the app sends its own bearer header from the token typed into it; the suite-wide header would hide 401s
test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

test('APP-01 a wrong token brings the prompt back; sign out clears the tab’s token', async ({ page }) => {
  await page.goto('/app/#/findings');
  await page.getByLabel('API token').fill('not-the-token');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('alert')).toContainText('The token was not accepted');
  await expect(page.getByLabel('API token')).toBeVisible();
  expect(await page.evaluate(() => sessionStorage.getItem('berite.token'))).toBeNull();

  await page.getByLabel('API token').fill(TOKEN);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Findings' })).toBeVisible();
  expect(await page.evaluate(() => localStorage.length)).toBe(0); // sessionStorage only

  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByLabel('API token')).toBeVisible();
  expect(await page.evaluate(() => sessionStorage.getItem('berite.token'))).toBeNull();
});

test('APP-02 start a scan → live status → scan detail → SBOM + SARIF → findings with fingerprint', async ({ page }) => {
  test.skip(!SCAN_PATH, 'BERITE_E2E_SCAN_PATH not set');
  test.setTimeout(6 * 60_000);
  await signIn(page, '#/scans');
  await expect(page.getByRole('heading', { level: 1, name: 'Scans' })).toBeVisible();

  await page.getByLabel('Directory').fill(SCAN_PATH);
  await page.getByRole('button', { name: 'Start scan' }).click();
  const live = page.locator('.live[aria-live="polite"]');
  await expect(live).toContainText(/is (queued|running)/);
  const id = Number(/Scan (\d+)/.exec(await live.innerText())![1]);

  // no polling while the tab is hidden, and it resumes when the tab is back
  const polls: string[] = [];
  page.on('request', (r) => { if (r.url().includes('/v1/scans')) polls.push(r.url()); });
  const setHidden = (hidden: boolean) => page.evaluate((h) => {
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => h });
    document.dispatchEvent(new Event('visibilitychange'));
  }, hidden);
  await setHidden(true);
  await page.waitForTimeout(2500); // one in-flight poll may still land
  const whileHidden = polls.length;
  await page.waitForTimeout(5000);
  expect(polls.length, 'no /v1/scans requests while hidden').toBe(whileHidden);
  await setHidden(false);

  await expect(live).toContainText(`Scan ${id} of ${SCAN_PATH} finished in`, { timeout: 5 * 60_000 });
  const settled = polls.length;
  await page.waitForTimeout(5000);
  // the dev DB is shared: another client's queued/running scan rightly keeps the list polling
  const others = (await (await page.request.get('/v1/scans?limit=100', { headers: { Authorization: `Bearer ${TOKEN}` } })).json())
    .scans.filter((s: { status: string; created_at: string; started_at: string | null; progress: { updated_at: string } | null }) => // the app's isLive() (progress heartbeat)
      s.status === 'queued' ||
      (s.status === 'running' && (s.progress ? Date.now() - Date.parse(s.progress.updated_at) < 120_000 : Date.now() - Date.parse(s.started_at ?? s.created_at) < 1_200_000)));
  if (!others.length) expect(polls.length, 'polling stops once nothing is queued or running').toBe(settled);

  await page.getByRole('link', { name: `Scan ${id}`, exact: true }).click();
  await expect(page.getByRole('heading', { level: 1, name: `Scan ${id} of ${SCAN_PATH}` })).toBeVisible();
  await expect(page.locator('.kpis')).toContainText('Dup ratio');

  const [sbom] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download CycloneDX' }).click()]);
  expect(sbom.suggestedFilename()).toBe(`berite-${SCAN_PATH.replace(/[^\w.-]+/g, '_')}-scan-${id}.cdx.json`);
  const bom = JSON.parse(readFileSync((await sbom.path())!, 'utf8'));
  expect(bom.bomFormat).toBe('CycloneDX');
  const [sarif] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download JSON' }).click()]);
  expect(sarif.suggestedFilename()).toBe(`berite-${SCAN_PATH.replace(/[^\w.-]+/g, '_')}-scan-${id}.sarif.json`);
  const log = JSON.parse(readFileSync((await sarif.path())!, 'utf8'));
  expect(log.version).toBe('2.1.0');

  const found = page.locator('#found-h');
  await expect(found).toContainText(/\d/);
  if (await page.getByRole('link', { name: 'View all in Findings' }).count()) {
    await page.getByRole('link', { name: 'View all in Findings' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Findings' })).toBeVisible();
    await page.getByRole('combobox', { name: 'View' }).selectOption('all'); // the link opens the problems list; its filters stay
    // the asset filter: "Repository" on a stack of directories only, "Asset" once images or targets are in it too (APP-06)
    await expect(page.getByRole('combobox', { name: /^(Repository|Asset)\b/ })).toHaveValue(SCAN_PATH);
    await page.locator('tbody .rowbtn').first().click();
    await expect(page.locator('.detail dd.fp .mono')).toHaveText(/^[0-9a-f]{8}…$/);
    await expect(page.locator('.detail h3').first()).toHaveText(/^(Source|Merged from \d+ sources)$/); // "AI assist" is the second h3
  }
});

test('APP-03 a failed scan says why in plain words', async ({ page }) => {
  await page.route('**/v1/scans/999999', (r) => r.fulfill({ json: {
    id: 999999, path: 'demo', scanner: 'gitleaks,syft,grype,osv-scanner', status: 'failed', error: 'vulndb_stale',
    findings: null, new_findings: null, fixed_findings: null, raw_findings: null, dup_ratio: null,
    created_at: new Date().toISOString(), started_at: new Date().toISOString(), finished_at: new Date().toISOString(),
  } }));
  await signIn(page, '#/scans/999999');
  await expect(page.locator('.failure')).toContainText('The vulnerability database is out of date.');
  await expect(page.getByRole('button', { name: 'Download CycloneDX' })).toBeDisabled();
});

test('APP-04 empty: no scans yet → one clear "start your first scan"', async ({ page }) => {
  await page.route(/\/v1\/scans(\?|$)/, (r) => (r.request().method() === 'GET' ? r.fulfill({ json: { scans: [] } }) : r.continue()));
  await page.route(/\/v1\/findings(\?|$)/, (r) => r.fulfill({ json: { findings: [] } }));
  await signIn(page);
  await expect(page.getByText('No findings yet')).toBeVisible();
  await page.getByRole('link', { name: 'Start your first scan' }).click();
  await expect(page.getByText('Start your first scan')).toBeVisible();
  await expect(page.getByLabel('Directory')).toBeVisible();
});

// the Findings header, asset filter and detail name what the findings are on: images (a scan's `image`) and SBOM
// products (sbom://<product>) by their own word, mixed kinds by the neutral "Asset" in the filter. An SBOM product is
// named "<product> (SBOM)" as on the Scans page (the detail's SBOM product row: the bare name), never by its stored
// sbom:// asset. Stubbed /v1/findings + /v1/scans.
const T0 = '2026-12-01T08:00:00Z';
const fnd = (id: number, asset: string, severity: string, kind = 'dependency') => ({ id, asset, kind, severity, status: 'open',
  scanner: 'grype', rule_id: `CVE-2026-${id}`, title: `CVE-2026-${id}`, file: 'lib/apk/db/installed', line: null, first_seen: T0,
  last_seen: T0, last_seen_scan_id: 1, fingerprint: `h1:${String(id).padStart(16, '0')}`, reopen_count: 0, references: [],
  description: '', sources: [{ scanner: 'grype', rule_id: `CVE-2026-${id}` }], purl: 'pkg:apk/alpine/openssl@3.3.2-r0', fixed_in: [] });
const scan = (id: number, what: object) => ({ id, status: 'done', type: 'scan', created_at: T0, started_at: T0, finished_at: T0,
  findings: 1, new_findings: 1, fixed_findings: 0, coverage_gaps: [], ...what });
const IMG = [fnd(1, 'shop-api:1.4', 'high'), fnd(2, 'shop-api:1.4', 'medium', 'crypto'), fnd(3, 'shop-web:2.0', 'low')];
const SBOM = [fnd(4, 'sbom://Shop', 'critical'), fnd(5, 'sbom://Shop', 'low')];
const PATH = [fnd(6, '/scans/shop', 'medium')];
const SCANS = [scan(1, { image: 'shop-api:1.4' }), scan(2, { image: 'shop-web:2.0' }),
  scan(3, { sbom: { product: 'Shop' } }), scan(4, { path: 'shop' })];
// each case: the header, the filter's label and first option, and [finding id, its detail's asset row, the asset]
for (const [name, findings, header, label, all, detail] of [
  ['image only', IMG, '3 open findings across 2 images; the most severe is high.', 'Image', 'All images',
    [[1, 'Image', 'shop-api:1.4'], [2, 'Image', 'shop-api:1.4']]],
  ['SBOM only', SBOM, '2 open findings across 1 SBOM product; the most severe is critical.', 'SBOM product', 'All SBOM products',
    [[4, 'SBOM product', 'Shop']]],
  ['mixed', [...PATH, ...IMG, ...SBOM], '6 open findings across 1 repository, 2 images and 1 SBOM product; the most severe is critical.', 'Asset', 'All assets',
    [[6, 'Repository', 'shop'], [3, 'Image', 'shop-web:2.0'], [5, 'SBOM product', 'Shop']]],
] as const) {
  test(`APP-06 Findings header, asset filter and detail, ${name}: ${label} / ${all}`, async ({ page }) => {
    await page.route(/\/v1\/findings(\?|$)/, (r) => r.fulfill({ json: { findings } }));
    await page.route(/\/v1\/scans(\?|$)/, (r) => r.fulfill({ json: { scans: SCANS } }));
    await signIn(page);
    await expect(page.locator('.title-row p.sub').first()).toHaveText(header);
    const filter = page.locator('label.filter').first();
    expect(await filter.evaluate((l) => l.firstChild?.textContent?.trim())).toBe(label);
    await expect(filter.locator('option').first()).toHaveText(all);
    await expect(page.getByRole('combobox', { name: new RegExp(`^${label}`) })).toBeVisible();
    for (const [id, dt, asset] of detail) {
      await page.locator(`tr[data-id="${id}"] .rowbtn`).click();
      await expect(page.locator(`aside.detail dt:text-is("${dt}") + dd`), `finding ${id}`).toHaveText(asset);
      if (dt !== 'Repository') await expect(page.locator('aside.detail dt:text-is("Repository")'), `finding ${id}`).toHaveCount(0);
    }
    // the header, the filter's options, the rows and the detail
    await expect(page.locator('main')).not.toContainText('sbom://');
  });
}

test('APP-05 API down: /readyz failing shows the banner, and it clears', async ({ page }) => {
  await signIn(page, '#/scans');
  await page.route('**/readyz', (r) => r.fulfill({ status: 503, body: 'db down' }));
  await page.route(/\/v1\//, (r) => r.abort());
  await page.getByRole('link', { name: /^Findings( [\d,]+)?$/ }).click(); // the entry has a number once it is known
  await expect(page.getByRole('alert').filter({ hasText: '/readyz' })).toBeVisible();
  await page.unroute('**/readyz');
  await page.unroute(/\/v1\//);
  await page.getByRole('button', { name: 'Check again' }).click();
  await expect(page.getByRole('alert').filter({ hasText: '/readyz' })).toBeHidden();
});
