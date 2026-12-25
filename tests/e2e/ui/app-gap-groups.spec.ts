import { test, expect } from '@playwright/test';
import { signIn } from './app-helpers';

// A scan whose Gitleaks or Betterleaks did not finish ends `done` with a `secrets` gap per scanner; the Scan page must
// say so, or the scan looks clean. A gap whose check the app doesn't know yet goes to one catch-all group instead of
// vanishing. Stubbed /v1/scans/1 + /v1/findings. Run: npx playwright test ui/app-gap-groups --project chromium --no-deps --workers 1
const T0 = '2026-12-07T08:00:00Z';
// internal/scan secretsOOMReason and the Betterleaks "scan incomplete" reason
const OOM = 'Gitleaks ran out of memory, so it checked no file for secrets and its earlier secret findings stay open';
const INCOMPLETE = 'Betterleaks did not finish its scan, so it did not check every file for secrets and its earlier secret findings stay open';
// internal/scan zapCutReason
const CUT = 'ZAP did not finish its one-minute crawl, so it did not check every page and its earlier findings stay open';
const NEW = 'Newtool could not read 3 files, so they were not checked';
const SCAN = { id: 1, path: 'glrepo', status: 'done', type: 'scan', scanner: 'gitleaks,betterleaks', created_at: T0, started_at: T0, finished_at: T0,
  findings: 0, new_findings: 0, fixed_findings: 0, raw_findings: 0, dup_ratio: null,
  coverage_gaps: [
    { file: '.', check: 'secrets', scanner: 'gitleaks', ecosystem: '', count: 1, examples: ['killed at its memory limit'], reason: OOM },
    { file: '.', check: 'secrets', scanner: 'betterleaks', ecosystem: '', count: 1, examples: ['scan incomplete'], reason: INCOMPLETE },
    { file: '.', check: 'dast', ecosystem: '', count: 1, examples: [], reason: CUT },
    { file: 'lib/a.bin', check: 'no-such-check-yet', ecosystem: '', count: 3, examples: ['a.bin'], reason: NEW },
    { file: 'app.py', check: 'code', ecosystem: 'Python', count: 2, examples: ['syntax error'], reason: 'Bandit could not parse it' },
    { file: 'package-lock.json', check: 'vulnerabilities', ecosystem: 'npm', count: 1, examples: [], reason: 'no package found in this lockfile' },
  ] };

test.beforeEach(async ({ page }) => {
  await page.route(/\/v1\/findings(\?|$)/, (r) => r.fulfill({ json: { findings: [] } }));
  await page.route(/\/v1\/scans(\?|$)/, (r) => r.fulfill({ json: { scans: [SCAN] } }));
  await page.route(/\/v1\/scans\/1$/, (r) => r.fulfill({ json: SCAN }));
});

test('GG-01 each secrets scanner\'s gap shows under "Secrets not fully checked" with its reason; an unknown check shows under "Other checks not run"', async ({ page }) => {
  await signIn(page, '#/scans/1');
  // one scanner may have checked every file while the other did not, so the heading must not say "not checked"
  const secrets = page.getByRole('region', { name: 'Secrets not fully checked: 2 problems' });
  await expect(secrets.getByRole('heading', { level: 2 })).toHaveText('Secrets not fully checked: 2 problems');
  const rows = secrets.locator('li');
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText('Whole scan');
  await expect(rows.nth(0)).toContainText(`${OOM}.`);
  await expect(rows.nth(0)).toContainText('killed at its memory limit');
  await expect(rows.nth(1)).toContainText('Whole scan');
  await expect(rows.nth(1)).toContainText(`${INCOMPLETE}.`);
  await expect(rows.nth(1)).toContainText('scan incomplete');
  await expect(page.getByRole('region', { name: 'Web app not fully checked: 1 problem' }).locator('li')).toContainText(`${CUT}.`);
  const other = page.getByRole('region', { name: 'Other checks not run: 1 problem' });
  await expect(other.getByRole('heading', { level: 2 })).toBeVisible();
  await expect(other.locator('li .mono')).toHaveText('lib/a.bin');
  await expect(other.locator('li')).toContainText(`${NEW}.`);
  // the known groups keep their order; the catch-all comes last
  await expect(page.locator('section.gaps h2')).toHaveText(['Vulnerabilities not checked: 1 dependency', 'Code not checked: 1 place', 'Secrets not fully checked: 2 problems', 'Web app not fully checked: 1 problem', 'Other checks not run: 1 problem']);
  // a gap with no names (an unreadable manifest) must not end in ", and 1 more"
  await expect(page.locator('section.gaps li').first()).toHaveText(/no package found in this lockfile\.\s*$/i);
  await expect(page.locator('dt:text-is("Scanners") + dd')).toHaveText('gitleaks, betterleaks');
});
