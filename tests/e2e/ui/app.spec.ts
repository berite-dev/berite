import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { TOKEN, signIn } from './app-helpers';

// The app UI at /app/ (task t_72c4ea6c): sign-in, start scan → live status → findings → SBOM/SARIF, states.
// Needs BERITE_API_TOKEN (the server's). The start-scan flow also needs BERITE_E2E_SCAN_PATH, a directory under the
// server's BERITE_SCAN_ROOT (e.g. `berite` with the root at ~/Projects); without it that test is skipped.
// Run alone: BERITE_BASE_URL=http://127.0.0.1:8090 npx playwright test ui/app --project chromium --no-deps
const SCAN_PATH = process.env.BERITE_E2E_SCAN_PATH ?? '';

// the app sends its own bearer header from the token typed into it; the suite-wide header would hide 401s
test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

test('APP-01 a wrong token brings the prompt back; sign out clears the tab’s token', async ({ page }) => {
  await page.goto('/app/');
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

  // D15: no polling while the tab is hidden, and it resumes when the tab is back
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
    .scans.filter((s: { status: string; created_at: string; started_at: string | null; progress: { updated_at: string } | null }) => // the app's isLive() (D71: the heartbeat)
      (s.status === 'queued' && Date.now() - Date.parse(s.created_at) < 3_600_000) ||
      (s.status === 'running' && (s.progress ? Date.now() - Date.parse(s.progress.updated_at) < 120_000 : Date.now() - Date.parse(s.started_at ?? s.created_at) < 1_200_000)));
  if (!others.length) expect(polls.length, 'polling stops once nothing is queued or running').toBe(settled);

  await page.getByRole('link', { name: `Scan ${id}`, exact: true }).click();
  await expect(page.getByRole('heading', { level: 1, name: `Scan ${id} of ${SCAN_PATH}` })).toBeVisible();
  await expect(page.locator('.kpis')).toContainText('Dup ratio');

  const [sbom] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download SBOM' }).click()]);
  expect(sbom.suggestedFilename()).toBe(`berite-${SCAN_PATH.replace(/[^\w.-]+/g, '_')}-scan-${id}.cdx.json`);
  const bom = JSON.parse(readFileSync((await sbom.path())!, 'utf8'));
  expect(bom.bomFormat).toBe('CycloneDX');
  const [sarif] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Download SARIF' }).click()]);
  const log = JSON.parse(readFileSync((await sarif.path())!, 'utf8'));
  expect(log.version).toBe('2.1.0');

  const found = page.locator('#found-h');
  await expect(found).toContainText(/\d/);
  if (await page.getByRole('link', { name: 'View all in Findings' }).count()) {
    await page.getByRole('link', { name: 'View all in Findings' }).click();
    await expect(page.getByRole('heading', { level: 1, name: 'Findings' })).toBeVisible();
    await expect(page.getByLabel('Repository')).toHaveValue(SCAN_PATH);
    await page.locator('tbody .rowbtn').first().click();
    await expect(page.locator('.detail dd.fp .mono')).toHaveText(/^[0-9a-f]{8}…$/);
    await expect(page.locator('.detail h3').first()).toHaveText(/^(Source|Merged from \d+ sources)$/); // D40: "AI assist" is the second h3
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
  await expect(page.getByRole('button', { name: 'Download SBOM' })).toBeDisabled();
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

test('APP-05 API down: /readyz failing shows the banner, and it clears', async ({ page }) => {
  await signIn(page, '#/scans');
  await page.route('**/readyz', (r) => r.fulfill({ status: 503, body: 'db down' }));
  await page.route(/\/v1\//, (r) => r.abort());
  await page.getByRole('link', { name: 'Findings', exact: true }).click();
  await expect(page.getByRole('alert').filter({ hasText: '/readyz' })).toBeVisible();
  await page.unroute('**/readyz');
  await page.unroute(/\/v1\//);
  await page.getByRole('button', { name: 'Check again' }).click();
  await expect(page.getByRole('alert').filter({ hasText: '/readyz' })).toBeHidden();
});
