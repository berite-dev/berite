import { test, expect, type Page, type Route } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { signIn } from './app-helpers';

// D72 "Known exploited" + EPSS in the app (t_113c9d12): the row badge and EPSS %, the detail's risk with its why, the
// "Most urgent first" order (sort=risk) and the "Known exploited" filter (kev=true), both kept in the URL hash.
// Stubbed /v1/findings + /v1/scans (page.route), so any running Berite serves the app; only the token prompt is real.
// Env: BERITE_API_TOKEN, optional BERITE_E2E_OUT (screenshots).
// Run: npx playwright test ui/app-d72 --project chromium --no-deps --workers 1
const OUT = process.env.BERITE_E2E_OUT ?? '';
const ASSET = '/scans/shop';
const T0 = '2026-11-19T08:00:00Z';

const base = { asset: ASSET, kind: 'dependency', status: 'open', file: 'pom.xml', line: null, first_seen: T0, last_seen: T0,
  last_seen_scan_id: 1, fingerprint: 'h1:0123456789abcdef', reachable: null, reopen_count: 0, references: [], description: '',
  kev: null, kev_ransomware: null, kev_added: null, epss: null, epss_percentile: null, risk: null };
const dep = (id: number, name: string, ver: string, cve: string, severity: string, extra: object) => ({ ...base, id, severity,
  rule_id: cve, title: cve, purl: `pkg:maven/${name}@${ver}`, fixed_in: ['9.9.9'],
  sources: [{ scanner: 'grype', rule_id: cve }, { scanner: 'osv-scanner', rule_id: cve }], scanner: 'grype', ...extra });
// ids: the default order (most severe first, then id desc) and the risk order differ, so the test can tell them apart
const FINDINGS = [
  // kev + ransomware: log4j as Grype's DB of 11-16 has it (epss 0.99999 → ">99%", risk 100)
  dep(11, 'org.apache.logging.log4j/log4j-core', '2.14.1', 'CVE-2021-44228', 'critical',
    { kev: true, kev_ransomware: true, kev_added: '2021-12-10', epss: 0.99999, epss_percentile: 1, risk: 100 }),
  // kev only: a KEV entry, no known ransomware use, no EPSS → risk not rated
  dep(12, 'org.example/kev-only', '1.0.0', 'CVE-2024-0001', 'high', { kev: true, kev_ransomware: false, kev_added: '2024-02-01' }),
  // epss only: Grype-rated (kev false), EPSS 97%
  dep(13, 'org.example/epss-only', '2.0.0', 'CVE-2023-0002', 'high', { kev: false, epss: 0.9712, epss_percentile: 0.99, risk: 61.3 }),
  // all null: only OSV-Scanner reported it
  { ...dep(14, 'org.example/osv-only', '3.0.0', 'GHSA-aaaa-bbbb-cccc', 'critical', {}), sources: [{ scanner: 'osv-scanner', rule_id: 'GHSA-aaaa-bbbb-cccc' }], scanner: 'osv-scanner' },
  // a small EPSS: never "0%"
  dep(15, 'org.example/low-epss', '4.0.0', 'CVE-2022-0003', 'medium', { kev: false, epss: 0.0004, epss_percentile: 0.1, risk: 0.4 }),
];
const SCANS = [{ id: 1, path: 'shop', status: 'done', type: 'scan', scanner: 'syft,grype,osv-scanner', created_at: T0, started_at: T0,
  finished_at: T0, findings: 5, new_findings: 5, fixed_findings: 0, raw_findings: 8, dup_ratio: 0.4, coverage_gaps: [] }];

async function stub(page: Page) {
  await page.route(/\/v1\/findings(\?|$)/, (r: Route) => r.fulfill({ json: { findings: FINDINGS } }));
  await page.route(/\/v1\/scans(\?|$)/, (r: Route) => r.fulfill({ json: { scans: SCANS } }));
}
const ready = (page: Page) => expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
const row = (page: Page, id: number) => page.locator(`tr[data-id="${id}"]`);
const ids = async (page: Page) => (await page.locator('tbody tr[data-id]').evaluateAll((rs) => rs.map((r) => Number(r.getAttribute('data-id')))));
const risk = (page: Page) => page.locator('aside.detail dt:text-is("Risk") + dd');
const hash = (page: Page) => new URL(page.url()).hash;

async function axe0(page: Page, what: string) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
}

test.beforeEach(async ({ page }) => { await stub(page); });

test('D72-01 rows: kev + ransomware, kev only, EPSS only, all null; EPSS as a percent, never 0%', async ({ page }) => {
  await signIn(page, '#/findings?kind=dependency');
  await ready(page);
  // the badge holds "Known exploited" only, so a 768px table keeps its Location column; "· ransomware" follows it
  await expect(row(page, 11).locator('.tag.kev')).toHaveText('Known exploited');
  await expect(row(page, 11).locator('.sub').first()).toContainText('Known exploited · ransomware · EPSS >99%');
  await expect(row(page, 12).locator('.tag.kev')).toHaveText('Known exploited');
  await expect(row(page, 12).locator('.sub').first()).not.toContainText('ransomware');
  await expect(row(page, 12).locator('.sub').first()).not.toContainText('EPSS');
  await expect(row(page, 13).locator('.tag.kev')).toHaveCount(0);
  await expect(row(page, 13).locator('.sub').first()).toContainText('EPSS 97%');
  await expect(row(page, 14).locator('.tag.kev')).toHaveCount(0);
  await expect(row(page, 14).locator('.sub').first()).not.toContainText('EPSS');
  await expect(row(page, 15).locator('.sub').first()).toContainText('EPSS <1%');
  await expect(page.locator('tbody')).not.toContainText('EPSS 0%');
  // the badge is text in the text colour, not a severity colour
  const c = await row(page, 11).locator('.tag.kev').evaluate((el) => getComputedStyle(el).color);
  const sev = await row(page, 11).locator('.sev').evaluate((el) => getComputedStyle(el).color);
  expect(c).not.toBe(sev);
  // a screen reader's row name carries both
  await expect(row(page, 11).locator('.rowbtn')).toHaveAttribute('aria-label', /Known exploited · ransomware, EPSS >99%/);
  // at 768 the badge must not squeeze the Location column to one character (it did with "· ransomware" in the badge)
  await page.setViewportSize({ width: 768, height: 1024 });
  expect((await row(page, 11).locator('.c-loc .mono').first().boundingBox())!.width, 'Location column at 768').toBeGreaterThan(80);
  await page.setViewportSize({ width: 1280, height: 720 });
  await axe0(page, 'list');
});

test('D72-02 detail: risk with its why; not rated says why', async ({ page }) => {
  await signIn(page, '#/findings?f=11');
  await ready(page);
  await expect(risk(page)).toHaveText('100 / 100Known exploited (CISA KEV) · ransomware · EPSS >99% · Critical severity');
  await expect(risk(page).locator('.why')).toBeVisible();
  await row(page, 13).locator('.rowbtn').click();
  await expect(risk(page)).toHaveText('61 / 100EPSS 97% · High severity');
  await row(page, 12).locator('.rowbtn').click();
  await expect(risk(page)).toHaveText('Not rated (no EPSS score for it yet)Known exploited (CISA KEV) · High severity');
  await row(page, 14).locator('.rowbtn').click();
  await expect(risk(page)).toHaveText('Not rated (only reported by a scanner without exploit data)');
  await expect(risk(page).locator('.why')).toHaveCount(0);
  await row(page, 15).locator('.rowbtn').click();
  await expect(risk(page)).toHaveText('<1 / 100EPSS <1% · Medium severity'); // rated, so never "0 / 100"
  await axe0(page, 'detail');
});

test('D72-03 order: default stays most severe first; "Most urgent first" = risk desc, not rated last', async ({ page }) => {
  await signIn(page);
  await ready(page);
  const order = page.getByRole('combobox', { name: 'Order' });
  await expect(order).toHaveValue('');
  expect(await ids(page)).toEqual([14, 11, 13, 12, 15]);
  await order.selectOption({ label: 'Most urgent first' });
  await expect.poll(() => hash(page)).toContain('sort=risk');
  expect(await ids(page)).toEqual([11, 13, 15, 14, 12]);
  await expect(page.locator('table caption')).toHaveText(/most urgent first/);
});

test('D72-04 "Known exploited" filter = kev true only; the ledger and count follow', async ({ page }) => {
  await signIn(page);
  await ready(page);
  await page.getByRole('combobox', { name: 'Exploits' }).selectOption({ label: 'Known exploited' });
  await expect.poll(() => hash(page)).toContain('kev=true');
  expect((await ids(page)).sort()).toEqual([11, 12]);
  await expect(page.locator('.filters .count')).toHaveText('1–2 of 2');
  // "Show all" from an empty result clears it too
  await page.getByRole('button', { name: /^Medium/ }).click();
  await page.getByRole('button', { name: 'Show all' }).click();
  await expect.poll(() => hash(page)).not.toContain('kev=');
  await expect(page.locator('.filters .count')).toHaveText('1–5 of 5');
});

test('D72-05 hash round-trip: kev=true&sort=risk survives a reload and a row pick; changing one keeps the other', async ({ page }) => {
  await signIn(page, '#/findings?kev=true&sort=risk');
  await ready(page);
  await expect(page.getByRole('combobox', { name: 'Exploits' })).toHaveValue('true');
  await expect(page.getByRole('combobox', { name: 'Order' })).toHaveValue('risk');
  expect(await ids(page)).toEqual([11, 12]);
  await page.reload();
  await ready(page);
  expect(await ids(page)).toEqual([11, 12]);
  await row(page, 12).locator('.rowbtn').click();
  await expect.poll(() => hash(page)).toMatch(/kev=true.*sort=risk.*f=12|f=12.*kev=true/);
  expect(hash(page)).toContain('sort=risk');
  await page.getByRole('combobox', { name: 'Order' }).selectOption('');
  await expect.poll(() => hash(page)).not.toContain('sort=');
  expect(hash(page)).toContain('kev=true');
});

test('D69 c0 EOL gap: the whole-scan "vulnerabilities" gap reads in one item at 1440 and 390', async ({ page }) => {
  const gap = { file: '.', check: 'vulnerabilities', ecosystem: 'ubuntu 18.04', count: 89, fix: '',
    examples: ['apt', 'base-files', 'bash', 'bsdutils', 'coreutils'], reason: 'ubuntu 18.04 is end-of-life, so vulnerability data for its 89 packages is incomplete' };
  const scan = { ...SCANS[0], path: null, image: 'ubuntu:18.04', image_digest: 'sha256:' + 'a'.repeat(64), coverage_gaps: [gap], unchecked_dependencies: 89 };
  await page.route(/\/v1\/scans\/1$/, (r: Route) => r.fulfill({ json: scan }));
  await signIn(page, '#/scans/1');
  const panel = page.getByRole('region', { name: 'Vulnerabilities not checked: 89 dependencies' });
  await expect(panel).toContainText('Whole scan · ubuntu 18.04');
  await expect(panel).toContainText('Ubuntu 18.04 is end-of-life, so vulnerability data for its 89 packages is incomplete.');
  await expect(panel).toContainText('apt, base-files, bash, bsdutils, coreutils, and 84 more');
  for (const [w, h] of [[1440, 900], [390, 844]]) {
    await page.setViewportSize({ width: w, height: h });
    expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 'no horizontal scroll').toBeLessThanOrEqual(0);
    for (const colorScheme of ['dark', 'light'] as const) {
      await page.emulateMedia({ colorScheme });
      if (OUT) await panel.screenshot({ path: `${OUT}/eol-gap-${w}-${colorScheme}.png` });
    }
  }
  await axe0(page, 'scan with EOL gap');
});

test('D72-06 screenshots: list with badges + detail at 1440 and 390, dark and light', async ({ page }) => {
  test.skip(!OUT, 'BERITE_E2E_OUT not set');
  await signIn(page, '#/findings?kind=dependency&sort=risk&f=11');
  await ready(page);
  for (const [w, h] of [[1440, 900], [390, 844]]) {
    await page.setViewportSize({ width: w, height: h });
    for (const colorScheme of ['dark', 'light'] as const) {
      await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
      if (w === 390) {
        await page.goto('/app/#/findings?kind=dependency&sort=risk');
        await ready(page);
        await page.screenshot({ path: `${OUT}/list-${w}-${colorScheme}.png`, fullPage: true });
        await row(page, 11).locator('.rowbtn').click();
        await page.screenshot({ path: `${OUT}/detail-${w}-${colorScheme}.png`, fullPage: true });
      } else {
        await page.goto('/app/#/findings?kind=dependency&sort=risk&f=11');
        await ready(page);
        await page.screenshot({ path: `${OUT}/list-detail-${w}-${colorScheme}.png` });
      }
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 'no horizontal scroll').toBeLessThanOrEqual(0);
    }
  }
});
