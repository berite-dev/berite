import { test, expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { signIn } from './app-helpers';

// IaC has two scanners: an IaC finding Opengrep reported (alone or merged with Trivy's) shows its code, CWE,
// confidence and who reported it, as a code finding does; a Trivy-only one shows none of those rows. Opengrep's iac
// gaps name the file type and count errors; Trivy's count ignore comments, as before.
// Stubbed /v1/findings + /v1/scans. Run: npx playwright test ui/app-iac-opengrep --project chromium --no-deps --workers 1
const OUT = process.env.BERITE_E2E_OUT ?? '';
const T0 = '2026-12-09T08:00:00Z';
const base = { asset: '/src/app', kind: 'iac', status: 'open', first_seen: T0, last_seen: T0, last_seen_scan_id: 1, reopen_count: 0,
  references: [], file: 'Dockerfile', line: 3 };
const TRIVY = { ...base, id: 1, severity: 'high', scanner: 'trivy', rule_id: 'DS-0002', title: 'Image user should not be root',
  resource: null, description: 'Running containers as root is risky.', resolution: 'Add a USER line with a non-root user.', cwe: [],
  fingerprint: 'h1:0000000000000001', sources: [{ scanner: 'trivy', rule_id: 'DS-0002' }] };
const OG = { ...base, id: 2, severity: 'medium', scanner: 'opengrep', rule_id: 'berite.iac.terraform.public-bucket', title: 'Bucket is public',
  file: 'infra/main.tf', line: 7, resource: null, resolution: null, description: 'The bucket ACL lets anyone read it.', cwe: ['CWE-732'],
  confidence: 'high', snippet: 'acl = "public-read"', fingerprint: 'h1:0000000000000002',
  sources: [{ scanner: 'opengrep', rule_id: 'berite.iac.terraform.public-bucket' }] };
const MERGED = { ...TRIVY, id: 3, file: 'web/Dockerfile', cwe: ['CWE-250'], confidence: 'medium', snippet: 'USER root',
  fingerprint: 'h1:0000000000000003', sources: [{ scanner: 'trivy', rule_id: 'DS-0002' }, { scanner: 'opengrep', rule_id: 'berite.iac.dockerfile.user-root' }] };

// internal/scan trivyIgnoreReason, opengrepBlind and opengrepPartial
const IGNORE = 'has an inline Trivy ignore comment, so Trivy may hide misconfigurations in it: its earlier findings stay open, and new ones may be missing';
const trivyGap = { file: 'infra/main.tf', check: 'iac', ecosystem: '', count: 2, examples: ['AVD-AWS-0107', 'AVD-AWS-0086'], reason: IGNORE };
const scan = (id: number, gaps: object[]) => ({ id, path: 'app', status: 'done', type: 'scan', scanner: 'trivy', created_at: T0, started_at: T0,
  finished_at: T0, findings: 0, new_findings: 0, fixed_findings: 0, raw_findings: 0, dup_ratio: null, coverage_gaps: gaps });
const BOTH = scan(1, [trivyGap,
  { file: 'Dockerfile', check: 'iac', ecosystem: 'Dockerfile', count: 1, examples: ['PartialParsing: x'],
    reason: 'Opengrep checked this file only in part (PartialParsing: x): findings in the rest may be missing, so its earlier findings stay open' },
  { file: 'infra/main.tf', check: 'iac', ecosystem: 'Terraform', count: 1, examples: ['skipped: exceeded_size_limit'],
    reason: 'Opengrep could not check this file (skipped: exceeded_size_limit), so its earlier findings stay open' }]);
const TRIVY_ONLY = scan(2, [trivyGap]);

const detail = (page: Page) => page.locator('aside.detail');
const dd = (page: Page, dt: string) => detail(page).locator(`dt:text-is("${dt}") + dd`);
async function axe0(page: Page, what: string) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
}

test.beforeEach(async ({ page }) => {
  await page.route(/\/v1\/findings(\?|$)/, (r) => r.fulfill({ json: { findings: [TRIVY, OG, MERGED] } }));
  await page.route(/\/v1\/scans(\?|$)/, (r) => r.fulfill({ json: { scans: [BOTH, TRIVY_ONLY] } }));
  await page.route(/\/v1\/scans\/1$/, (r) => r.fulfill({ json: BOTH }));
  await page.route(/\/v1\/scans\/2$/, (r) => r.fulfill({ json: TRIVY_ONLY }));
});

test('IO-01 Opengrep-only and merged IaC findings show code, CWE, confidence and reporters; Trivy-only shows none', async ({ page }) => {
  await signIn(page, '#/findings?kind=iac&status=all&f=2');
  await expect(dd(page, 'CWE').getByRole('link')).toHaveText('CWE-732');
  await expect(dd(page, 'Confidence')).toHaveText('high');
  await expect(dd(page, 'Code').locator('pre')).toHaveText(OG.snippet);
  await expect(dd(page, 'Reported by')).toHaveText('opengrep');
  await expect(detail(page).locator('dt:text-is("Resolution")')).toHaveCount(0);
  await axe0(page, 'Opengrep IaC detail');
  if (OUT) await page.screenshot({ path: `${OUT}/iac-opengrep-only-1280.png`, fullPage: true });

  await page.goto('/app/#/findings?kind=iac&status=all&f=3');
  await expect(dd(page, 'Code').locator('pre')).toHaveText('USER root');
  await expect(dd(page, 'CWE')).toHaveText('CWE-250');
  await expect(dd(page, 'Confidence')).toHaveText('medium');
  await expect(dd(page, 'Reported by')).toHaveText('trivy, opengrep');
  await expect(dd(page, 'Resolution')).toHaveText(MERGED.resolution);
  await expect(detail(page).getByRole('heading', { name: 'Merged from 2 sources' })).toBeVisible();
  await axe0(page, 'merged IaC detail');
  if (OUT) await page.screenshot({ path: `${OUT}/iac-merged-1280.png`, fullPage: true });

  await page.goto('/app/#/findings?kind=iac&status=all&f=1');
  await expect(dd(page, 'Check')).toHaveText('DS-0002');
  for (const dt of ['CWE', 'Confidence', 'Code', 'Reported by']) await expect(detail(page).locator(`dt:text-is("${dt}")`)).toHaveCount(0);
  await expect(detail(page).getByRole('heading', { name: 'Source', exact: true })).toBeVisible();
  if (OUT) await page.screenshot({ path: `${OUT}/iac-trivy-only-1280.png`, fullPage: true });

  await page.setViewportSize({ width: 375, height: 800 });
  await page.goto('/app/#/findings?kind=iac&status=all&f=3');
  await expect(dd(page, 'Code').locator('pre')).toHaveText('USER root');
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 'no horizontal scroll at 375').toBeLessThanOrEqual(0);
  if (OUT) await page.screenshot({ path: `${OUT}/iac-merged-375.png`, fullPage: true });
});

test('IO-02 an Opengrep iac gap counts its file type\'s errors; Trivy\'s still counts ignore comments; a file is counted once', async ({ page }) => {
  await signIn(page, '#/scans/1');
  const panel = page.getByRole('region', { name: 'IaC not fully checked: 2 files' });
  await expect(panel.locator('li > span:first-child')).toHaveText(['infra/main.tf · 2 ignore comments', 'Dockerfile · 1 Dockerfile error', 'infra/main.tf · 1 Terraform error']);
  await expect(panel.locator('li').nth(2)).toContainText('Opengrep could not check this file (skipped: exceeded_size_limit), so its earlier findings stay open.');
  await axe0(page, 'scan with Trivy and Opengrep iac gaps');
  if (OUT) await page.screenshot({ path: `${OUT}/iac-gaps-both-1280.png`, fullPage: true });

  await page.goto('/app/#/scans/2');
  const trivy = page.getByRole('region', { name: 'IaC not fully checked: 1 file' });
  await expect(trivy.locator('li > span:first-child')).toHaveText(['infra/main.tf · 2 ignore comments']);
  await expect(trivy.locator('li')).toContainText(`${IGNORE[0].toUpperCase()}${IGNORE.slice(1)}.`);
  if (OUT) await page.screenshot({ path: `${OUT}/iac-gaps-trivy-only-1280.png`, fullPage: true });
});
