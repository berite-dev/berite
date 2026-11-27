import { test, expect, type Page, type Locator } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { TOKEN, signIn } from './app-helpers';

// Cloud scanning (Prowler) + the Network panel and landing in the app UI. Isolated stack only. Works in every cloud
// config: whether AWS is on is read from GET /v1/outbound (the worker reports it), so the same spec runs on a stack
// without cloud credentials (form → the 400 at the field) and on one with Floci (form → queued). The finding and
// cloud scan tests need a done AWS scan with cloud findings + cloud gaps; they skip without one.
// Env: BERITE_API_TOKEN, optional BERITE_E2E_OUT (screenshots), BERITE_E2E_D47_START=1 (the form test starts a scan).
// Run: npx playwright test ui/app-d47 --project chromium --no-deps --workers 1
const OUT = process.env.BERITE_E2E_OUT ?? '';
const auth = { Authorization: `Bearer ${TOKEN}` };

type Finding = { id: number; kind: string; status: string; title: string; description: string; rule_id: string;
  resource: string; account: string; region: string; service: string; resolution: string; asset: string;
  compliance: Record<string, string[]> | null; references: string[] | null };
type Gap = { check?: string; service?: string; count: number; reason: string; examples: string[] };
type Scan = { id: number; cloud: string | null; status: string; cloud_accounts: string[] | null; findings: number | null;
  cloud_results: { pass: number; fail: number; manual: number; muted: number } | null; coverage_gaps: Gap[] | null };
type Dest = { host: string; feature: string; internal: boolean };

test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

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
const lastCloud = async (page: Page) => (await scans(page)).find((s) => s.cloud === 'aws' && s.status === 'done' && (s.findings ?? 0) > 0);
const outbound = async (page: Page) => (await get<{ destinations: Dest[] }>(page, '/v1/outbound')).destinations;
const awsOn = async (page: Page) => (await outbound(page)).some((d) => /^AWS cloud/.test(d.feature));

async function axe0(page: Page, what: string) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    await page.waitForTimeout(400); // the landing's buttons animate background-color (160 ms): axe mid-transition saw a false contrast fail
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
}
async function tabTo(page: Page, sel: Locator) {
  for (let i = 0; i < 200; i++) {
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
const dd = (scope: Locator, dt: string) => scope.locator(`dt:text-is("${dt}") + dd`);
const noHScroll = async (page: Page) =>
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 'no horizontal scroll').toBeLessThanOrEqual(0);
const n = (x: number) => x.toLocaleString('en');

test('D47-01 Cloud account mode, keyboard only: an unconfigured provider → the API 400 at the field + restart hint; AWS → queued or the 400', async ({ page }) => {
  const on = await awsOn(page);
  test.skip((await outbound(page)).some((d) => /^(Azure|GCP) cloud/.test(d.feature)), 'Azure/GCP configured: this test needs them off');
  await signIn(page, '#/scans');
  await ready(page);
  const mode = page.getByRole('button', { name: 'Cloud account' });
  await tabTo(page, mode);
  await page.keyboard.press('Enter');
  await expect(mode).toHaveAttribute('aria-pressed', 'true');
  const sel = page.getByLabel('Provider');
  await expect(page.locator('#scan-path-hint')).toContainText('credentials stay on the worker');
  await tabTo(page, sel);
  await expect(sel.locator('option')).toHaveText(['AWS', 'Azure', 'GCP']);
  await sel.selectOption('azure'); // a keyboard user does this with the arrows; Playwright's arrows on a closed <select> are browser-specific
  await expect(sel).toBeFocused();
  const err = page.locator('#scan-start-error');
  const start = page.getByRole('button', { name: 'Start scan' });
  const before = (await scans(page))[0]?.id ?? 0;
  await tabTo(page, start); // Enter on a <select> does not submit a form (no implicit submission): Tab to the button
  await page.keyboard.press('Enter');
  await expect(err).toHaveText("Couldn't start the scan: cloud scanning not configured: set BERITE_AZURE_TENANT_ID, BERITE_AZURE_CLIENT_ID and BERITE_AZURE_CLIENT_SECRET for the worker. Then restart the worker.");
  await expect(sel).toHaveAttribute('aria-invalid', 'true');
  await expect(sel).toHaveAttribute('aria-describedby', /scan-start-error/);
  await axe0(page, 'cloud form with the not-configured error');
  if (OUT) await page.screenshot({ path: `${OUT}/d47-cloud-not-configured-1280.png`, fullPage: true });
  await sel.selectOption('gcp');
  await expect(err).toHaveText(''); // a new provider clears the old error
  await start.press('Enter');
  await expect(err).toContainText('set BERITE_GCP_CREDENTIALS_FILE for the worker. Then restart the worker.');
  await sel.selectOption('aws');
  if (!on) {
    await start.press('Enter');
    await expect(err).toContainText('cloud scanning not configured: set BERITE_AWS_ACCESS_KEY_ID and BERITE_AWS_SECRET_ACCESS_KEY for the worker');
  } else if (process.env.BERITE_E2E_D47_START === '1') {
    await start.press('Enter');
    // queued, or the API's 429 at the field when an AWS scan finished < BERITE_CLOUD_MIN_INTERVAL (default 1h) ago
    const queued = page.locator('p.live').filter({ hasText: /^Scan \d+ of AWS is (queued|running)\.$/ }); // the live line follows the scan's status
    const cooldown = err.filter({ hasText: /^Couldn't start the scan: a aws scan finished less than \S+ ago \(BERITE_CLOUD_MIN_INTERVAL\): try again in \d+s\.$/ });
    await expect(queued.or(cooldown)).toBeVisible();
    if (await queued.count()) await expect.poll(async () => (await scans(page)).find((s) => s.id > before)?.cloud ?? '').toBe('aws');
    else await expect(sel).toHaveAttribute('aria-invalid', 'true');
  }
  expect((await scans(page)).filter((s) => s.id > before && s.cloud !== 'aws'), 'no scan created by a 400').toEqual([]);
  await page.setViewportSize({ width: 375, height: 800 });
  await noHScroll(page);
  await axe0(page, 'cloud form 375');
});

test('D47-02 Kind "Cloud" filter (keyboard) = GET ?kind=cloud; rows named by the failure text; no credentials on the page', async ({ page }) => {
  test.skip(!(await lastCloud(page)), 'no done AWS scan');
  const api = await allFindings(page, 'kind=cloud&status=open'); // the app's default status filter is open
  await signIn(page, '#/findings');
  await ready(page);
  const kind = page.getByRole('combobox', { name: /^Kind/ });
  await tabTo(page, kind);
  await kind.selectOption('cloud');
  await expect(page).toHaveURL(/kind=cloud/);
  await ready(page);
  await expect(page.locator('.filters .count')).toHaveText(new RegExp(`${n(api.length)}$`));
  const rows = page.locator('tbody tr .rowbtn');
  await expect(rows.first()).toBeVisible();
  const shown = await rows.allTextContents();
  const byDesc = new Set(api.map((f) => f.description?.trim() || `Failed: ${f.title}`));
  for (const t of shown) expect(byDesc.has(t.trim()), `row "${t}" is a finding's failure text`).toBe(true);
  expect(await page.locator('tbody tr').filter({ hasNotText: 'Cloud' }).count(), 'every row is a Cloud row').toBe(0);
  const html = await page.content();
  expect(html).not.toMatch(/AKIA[0-9A-Z]{16}/);
  await axe0(page, 'cloud findings list');
  if (OUT) await page.screenshot({ path: `${OUT}/d47-findings-cloud-1280.png` });
  await page.setViewportSize({ width: 375, height: 800 });
  await noHScroll(page);
  await axe0(page, 'cloud findings list 375');
});

test('D47-03 cloud finding detail (deep link + keyboard): check, service, ARN, account, region, remediation, compliance = API', async ({ page }) => {
  test.skip(!(await lastCloud(page)), 'no done AWS scan');
  const aws = (await allFindings(page, 'kind=cloud')).filter((x) => x.asset === 'aws'); // Azure/GCP ones have other labels (app-cloud-providers.spec.ts)
  const f = aws.find((x) => x.rule_id === 'ec2_instance_imdsv2_enabled') ?? aws[0];
  await signIn(page, `#/findings?kind=cloud&f=${f.id}`);
  await ready(page);
  const d = page.locator('aside.detail');
  await expect(d.locator('#detail-title')).toHaveText(f.description.trim() || `Failed: ${f.title}`);
  await expect(dd(d, 'Check')).toContainText(f.rule_id);
  await expect(dd(d, 'Check')).toContainText(f.title);
  await expect(dd(d, 'Service')).toHaveText(f.service);
  await expect(dd(d, 'Resource ARN')).toHaveText(f.resource);
  await expect(dd(d, 'Account')).toContainText(f.account);
  await expect(dd(d, 'Region')).toHaveText(f.region);
  await expect(dd(d, 'Remediation')).not.toBeEmpty();
  if (f.compliance && Object.keys(f.compliance).length) {
    const sum = d.locator('details.compliance summary');
    await tabTo(page, sum);
    await page.keyboard.press('Enter');
    await expect(d.locator('details.compliance')).toHaveAttribute('open', '');
    await expect(d.locator('details.compliance li')).toHaveCount(Object.keys(f.compliance).length);
  }
  // keyboard: the row button of another finding opens its detail
  const other = page.locator('tbody tr .rowbtn').nth(1);
  await tabTo(page, other);
  await page.keyboard.press('Enter');
  await expect(page.locator('tbody tr').nth(1)).toHaveClass(/is-selected/);
  await expect(other).toHaveAttribute('aria-current', 'true');
  await expect(d.locator('#detail-title')).toBeFocused(); // the app moves focus into the detail at every width (WCAG 2.4.3)
  await axe0(page, 'cloud finding detail');
  if (OUT) await page.screenshot({ path: `${OUT}/d47-finding-detail-1280.png`, fullPage: true });
});

test('D47-04 cloud scan page: "AWS · <account>", check tally, SARIF only, "Cloud checks not run" = the API gaps with reasons', async ({ page }) => {
  const s = await lastCloud(page);
  test.skip(!s, 'no done AWS scan');
  const gaps = (s!.coverage_gaps ?? []).filter((g) => g.check === 'cloud');
  await signIn(page, `#/scans/${s!.id}`);
  await ready(page);
  const main = page.locator('main');
  await expect(main.locator('h1')).toContainText(`AWS · ${s!.cloud_accounts![0]}`);
  await expect(dd(main, 'Provider')).toHaveText('AWS');
  await expect(dd(main, 'Account')).toHaveText(s!.cloud_accounts!.join(', '));
  const r = s!.cloud_results!;
  await expect(dd(main, 'Check results')).toHaveText(`${n(r.fail)} failed, ${n(r.pass)} passed, ${n(r.manual)} to check by hand${r.muted ? `, ${n(r.muted)} muted` : ''}`);
  await expect(page.getByRole('button', { name: 'Download SARIF' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Download SBOM' })).toHaveCount(0);
  const sec = page.locator('section[aria-labelledby="gaps-cloud-h"]');
  if (gaps.length) {
    const svcs = new Set(gaps.map((g) => g.service));
    await expect(sec.locator('h2')).toHaveText(`Cloud checks not run: ${svcs.size} ${svcs.size === 1 ? 'service' : 'services'}`);
    for (const reason of new Set(gaps.map((g) => g.reason))) await expect(sec.locator('h3', { hasText: reason.slice(1, 40) })).toHaveCount(1);
    const listed = (await sec.locator('.gap-reason p.mono').allTextContents()).flatMap((t) => t.split(', '));
    expect(new Set(listed)).toEqual(svcs);
    const det = sec.locator('details').first();
    const wasOpen = await det.evaluate((el) => (el as HTMLDetailsElement).open);
    await tabTo(page, det.locator('summary'));
    await page.keyboard.press('Enter');
    expect(await det.evaluate((el) => (el as HTMLDetailsElement).open), 'Enter toggles the failed calls').toBe(!wasOpen);
  } else await expect(sec).toHaveCount(0);
  await axe0(page, 'cloud scan page');
  if (OUT) await page.screenshot({ path: `${OUT}/d47-scan-1280.png`, fullPage: true });
  await page.setViewportSize({ width: 375, height: 800 });
  await noHScroll(page);
  await axe0(page, 'cloud scan page 375');
});

test('D50-01 Network panel lists exactly GET /v1/outbound (per feature, "your network" = internal) — run per config', async ({ page }) => {
  const dest = await outbound(page);
  await signIn(page, '#/network');
  await ready(page);
  const rows = page.locator('table.network tbody tr');
  const features = [...new Set(dest.map((d) => d.feature))];
  await expect(rows).toHaveCount(features.length);
  for (const f of features) {
    const row = rows.filter({ has: page.locator('th', { hasText: f.slice(1) }) });
    const want = dest.filter((d) => d.feature === f).map((d) => d.host + (d.internal ? ' · your network' : ''));
    expect((await row.locator('li').allTextContents()).map((t) => t.replace(/\s+/g, ' ').trim()), f).toEqual(want);
  }
  await axe0(page, 'network panel');
  if (OUT) await page.screenshot({ path: `${OUT}/d50-network-${(await awsOn(page)) ? 'aws' : 'off'}-1280.png`, fullPage: true });
  await page.setViewportSize({ width: 375, height: 800 });
  await noHScroll(page);
});

test('D50-02 landing: the self-hosted promise replaced "sealed and offline"; axe 0 dark + light', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('.promise')).toHaveText('Self-hosted: your code, findings and credentials stay on your servers.');
  const text = await page.locator('body').innerText();
  expect(text).not.toMatch(/sealed|offline|Runs in your network/i);
  await axe0(page, 'landing');
});
