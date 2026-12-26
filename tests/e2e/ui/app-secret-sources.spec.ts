import { test, expect } from '@playwright/test';
import { signIn, axe0 } from './app-helpers';

// Gitleaks and Betterleaks run on the same files; a secret both report is one finding with two sources, and a secret
// only Betterleaks reports names it alone (at the severity its confidence gave). The list, the detail and the scan
// page must show that. Stubbed /v1/findings + /v1/scans.
// Run: npx playwright test ui/app-secret-sources --project chromium --project firefox --no-deps --workers 1
const T0 = '2026-12-19T08:00:00Z';
const SCAN = { id: 1, path: 'shop', status: 'done', type: 'scan', scanner: 'gitleaks,betterleaks', created_at: T0, started_at: T0, finished_at: T0,
  findings: 2, new_findings: 2, fixed_findings: 0, raw_findings: 3, dup_ratio: 1.5, coverage_gaps: [], progress: null };
// shaped like a real scan's rows: the title is the rule id, sources come sorted by scanner
const secret = (id: number, severity: string, rule: string, file: string, sources: { scanner: string; rule_id: string }[]) => ({
  id, asset: 'shop', kind: 'secret', severity, status: 'open', scanner: sources.at(-1)!.scanner, rule_id: rule, title: rule,
  file, line: 2, first_seen: T0, last_seen: T0, last_seen_scan_id: 1, fingerprint: `h1:000000000000000${id}`, reopen_count: 0,
  references: [], description: '', cwe: [], sources, fixed_in: [], kev: null, epss: null, risk: null });
const BOTH = secret(1, 'high', 'github-pat', 'config/settings.py', [{ scanner: 'betterleaks', rule_id: 'github-pat' }, { scanner: 'gitleaks', rule_id: 'github-pat' }]);
const ONE = secret(2, 'low', 'generic-password', 'tests/fixture.env', [{ scanner: 'betterleaks', rule_id: 'generic-password' }]);

test.beforeEach(async ({ page }) => {
  await page.route(/\/v1\/findings(\?|$)/, (r) => r.fulfill({ json: { findings: /status=(fixed|ignored)/.test(r.request().url()) ? [] : [BOTH, ONE] } }));
  await page.route(/\/v1\/scans(\?|$)/, (r) => r.fulfill({ json: { scans: [SCAN] } }));
  await page.route(/\/v1\/scans\/1$/, (r) => r.fulfill({ json: SCAN }));
});

test('SS-01 a secret both scanners found lists both sources; a Betterleaks-only secret names Betterleaks', async ({ page }) => {
  await signIn(page, '#/findings?kind=secret');
  const both = page.locator('[data-id="1"]');
  await expect(both.locator('.tag', { hasText: 'sources' })).toHaveText('2 sources');
  await expect(page.locator('[data-id="2"]')).toContainText('betterleaks');

  await page.goto('/app/#/findings?view=all&kind=secret&f=1');
  const detail = page.locator('aside.detail');
  await expect(detail.getByRole('heading', { level: 3, name: 'Merged from 2 sources' })).toBeVisible();
  await expect(detail.locator('ul.sources li')).toHaveText([/betterleaks\s*github-pat/, /gitleaks\s*github-pat/]);
  await axe0(page, 'two-source secret');

  await page.goto('/app/#/findings?view=all&kind=secret&f=2');
  await expect(detail.getByRole('heading', { level: 3, name: 'Source', exact: true })).toBeVisible();
  await expect(detail.locator('ul.sources li')).toHaveText([/betterleaks\s*generic-password/]);
  await expect(detail.locator('.sev')).toHaveText('low');
});

test('SS-02 the scan page names both scanners and marks the two-source secret', async ({ page }) => {
  await signIn(page, '#/scans/1');
  await expect(page.locator('dt:text-is("Scanners") + dd')).toHaveText('gitleaks, betterleaks');
  const rows = page.locator('section.found tbody tr');
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0).locator('td.c-src')).toHaveText('2 sources');
  await expect(rows.nth(1).locator('td.c-src')).toHaveText('betterleaks');
  await axe0(page, 'scan with a two-source secret');
});
