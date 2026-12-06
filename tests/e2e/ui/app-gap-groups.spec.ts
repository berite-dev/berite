import { test, expect } from '@playwright/test';
import { signIn } from './app-helpers';

// A scan whose Gitleaks ran out of memory ends `done` with a `secrets` gap; the Scan page must say so, or the scan
// looks clean. A gap whose check the app doesn't know yet goes to one catch-all group instead of vanishing.
// Stubbed /v1/scans/1 + /v1/findings. Run: npx playwright test ui/app-gap-groups --project chromium --no-deps --workers 1
const T0 = '2026-12-07T08:00:00Z';
// internal/scan gitleaksOOMReason
const OOM = 'Gitleaks ran out of memory, so no file was checked for secrets and earlier secret findings stay open';
const NEW = 'Newtool could not read 3 files, so they were not checked';
const SCAN = { id: 1, path: 'glrepo', status: 'done', type: 'scan', scanner: 'gitleaks', created_at: T0, started_at: T0, finished_at: T0,
  findings: 0, new_findings: 0, fixed_findings: 0, raw_findings: 0, dup_ratio: null,
  coverage_gaps: [
    { file: '.', check: 'secrets', ecosystem: '', count: 1, examples: ['killed at its memory limit'], reason: OOM },
    { file: 'lib/a.bin', check: 'no-such-check-yet', ecosystem: '', count: 3, examples: ['a.bin'], reason: NEW },
    { file: 'app.py', check: 'code', ecosystem: 'Python', count: 2, examples: ['syntax error'], reason: 'Bandit could not parse it' },
  ] };

test.beforeEach(async ({ page }) => {
  await page.route(/\/v1\/findings(\?|$)/, (r) => r.fulfill({ json: { findings: [] } }));
  await page.route(/\/v1\/scans(\?|$)/, (r) => r.fulfill({ json: { scans: [SCAN] } }));
  await page.route(/\/v1\/scans\/1$/, (r) => r.fulfill({ json: SCAN }));
});

test('GG-01 a secrets gap shows "Secrets not checked" with its reason; an unknown check shows under "Other checks not run"', async ({ page }) => {
  await signIn(page, '#/scans/1');
  const secrets = page.getByRole('region', { name: 'Secrets not checked: 1 problem' });
  await expect(secrets.getByRole('heading', { level: 2 })).toHaveText('Secrets not checked: 1 problem');
  await expect(secrets.locator('li')).toHaveCount(1);
  await expect(secrets.locator('li')).toContainText('Whole scan');
  await expect(secrets.locator('li')).toContainText(`${OOM}.`);
  const other = page.getByRole('region', { name: 'Other checks not run: 1 problem' });
  await expect(other.getByRole('heading', { level: 2 })).toBeVisible();
  await expect(other.locator('li .mono')).toHaveText('lib/a.bin');
  await expect(other.locator('li')).toContainText(`${NEW}.`);
  // the known groups keep their order; the catch-all comes last
  await expect(page.locator('section.gaps h2')).toHaveText(['Code not checked: 1 place', 'Secrets not checked: 1 problem', 'Other checks not run: 1 problem']);
});
