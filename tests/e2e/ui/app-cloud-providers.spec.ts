import { test, expect, type Page, type Locator } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { TOKEN, signIn } from './app-helpers';

// Azure and Google Cloud scans in the app UI (same views as AWS, provider words from the app: Subscription or tenant /
// Resource ID / Location for Azure, Project / Resource / Region for GCP). Isolated stack only, with the provider configured
// (e.g. against local emulators). The finding and scan page tests need a done scan of that provider with findings;
// they skip without one. Env: BERITE_API_TOKEN, optional BERITE_E2E_OUT (screenshots), BERITE_E2E_CLOUD_START=1 (the form
// test starts real scans; otherwise it stops before Start scan).
// Run: npx playwright test ui/app-cloud-providers --project chromium --no-deps --workers 1
const OUT = process.env.BERITE_E2E_OUT ?? '';
const auth = { Authorization: `Bearer ${TOKEN}` };
const WORDS = { azure: ['Azure', 'Subscription or tenant', 'Resource ID', 'Location'], gcp: ['GCP', 'Project', 'Resource', 'Region'] } as const;
type P = keyof typeof WORDS;

type Finding = { id: number; kind: string; status: string; title: string; description: string; rule_id: string;
  resource: string; account: string; region: string; service: string; resolution: string; asset: string;
  compliance: Record<string, string[]> | null };
type Gap = { check?: string; service?: string; count: number; reason: string };
type Scan = { id: number; cloud: string | null; status: string; cloud_accounts: string[] | null; findings: number | null;
  cloud_results: { pass: number; fail: number; manual: number; muted: number } | null; coverage_gaps: Gap[] | null };
type Dest = { host: string; feature: string };

test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

const get = async <T>(page: Page, path: string) => (await (await page.request.get(path, { headers: auth })).json()) as T;
const scans = async (page: Page) => (await get<{ scans: Scan[] }>(page, '/v1/scans?limit=1000')).scans;
const lastDone = async (page: Page, p: P) => (await scans(page)).find((s) => s.cloud === p && s.status === 'done' && (s.findings ?? 0) > 0);
const on = async (page: Page, p: P) =>
  (await get<{ destinations: Dest[] }>(page, '/v1/outbound')).destinations.some((d) => d.feature.startsWith(`${p === 'azure' ? 'Azure' : 'GCP'} cloud`));
const cloudFindings = async (page: Page, p: P) =>
  (await get<{ findings: Finding[] }>(page, '/v1/findings?limit=1000&kind=cloud&status=open')).findings.filter((f) => f.asset === p);

async function axe0(page: Page, what: string) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    await page.waitForTimeout(400);
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
}
async function tabTo(page: Page, sel: Locator) {
  for (let i = 0; i < 200; i++) {
    await page.keyboard.press('Tab');
    if (await sel.evaluate((el) => el === document.activeElement).catch(() => false)) return;
  }
  throw new Error(`not reachable with Tab: ${sel}`);
}
const ready = (page: Page) => expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
const dd = (scope: Locator, dt: string) => scope.locator(`dt:text-is("${dt}") + dd`);
const n = (x: number) => x.toLocaleString('en');

for (const p of ['azure', 'gcp'] as const) {
  const [name, acct, res, loc] = WORDS[p];

  test(`CLOUD-01 ${name}: Cloud account form (keyboard) names the ${acct.toLowerCase()} and starts a scan, or shows the API's 429 at the field`, async ({ page }) => {
    test.skip(!(await on(page, p)), `${name} not configured`);
    await signIn(page, '#/scans');
    await ready(page);
    const mode = page.getByRole('button', { name: 'Cloud account' });
    await tabTo(page, mode);
    await page.keyboard.press('Enter');
    const sel = page.getByLabel('Provider');
    await sel.selectOption(p);
    await expect(page.locator('#scan-path-hint')).toContainText(`Read-only checks of the ${acct.toLowerCase()} the worker`);
    test.skip(process.env.BERITE_E2E_CLOUD_START !== '1', 'BERITE_E2E_CLOUD_START not set: no scan started');
    const before = (await scans(page))[0]?.id ?? 0;
    const start = page.getByRole('button', { name: 'Start scan' });
    await tabTo(page, start);
    await page.keyboard.press('Enter');
    const queued = page.locator('p.live').filter({ hasText: new RegExp(`^Scan \\d+ of ${name} is (queued|running)\\.$`) });
    const cooldown = page.locator('#scan-start-error').filter({ hasText: new RegExp(`^Couldn't start the scan: a ${p} scan finished less than \\S+ ago \\(BERITE_CLOUD_MIN_INTERVAL\\): try again in \\d+s\\.$`) });
    await expect(queued.or(cooldown)).toBeVisible();
    if (await queued.count()) await expect.poll(async () => (await scans(page)).find((s) => s.id > before)?.cloud ?? '').toBe(p);
    await axe0(page, `${name} form`);
  });

  test(`CLOUD-02 ${name} finding detail: check, service, ${res}, ${acct}, ${loc}, remediation, compliance = API`, async ({ page }) => {
    test.skip(!(await lastDone(page, p)), `no done ${name} scan`);
    const fs = await cloudFindings(page, p);
    const f = fs.find((x) => /network_ssh_internet_access_restricted|cloudstorage_bucket_public_access/.test(x.rule_id)) ?? fs[0];
    await signIn(page, `#/findings?kind=cloud&f=${f.id}`);
    await ready(page);
    const d = page.locator('aside.detail');
    await expect(d.locator('#detail-title')).toHaveText(f.description.trim() || `Failed: ${f.title}`);
    await expect(dd(d, 'Check')).toContainText(f.rule_id);
    await expect(dd(d, 'Service')).toHaveText(f.service);
    await expect(dd(d, res)).toHaveText(f.resource);
    await expect(dd(d, acct)).toContainText(f.account);
    await expect(dd(d, loc)).toHaveText(f.region);
    await expect(dd(d, 'Remediation')).not.toBeEmpty();
    if (f.compliance && Object.keys(f.compliance).length) {
      await d.locator('details.compliance summary').click();
      await expect(d.locator('details.compliance li')).toHaveCount(Object.keys(f.compliance).length);
    }
    await axe0(page, `${name} finding detail`);
    if (OUT) await page.screenshot({ path: `${OUT}/cloud-${p}-finding-1280.png`, fullPage: true });
  });

  test(`CLOUD-03 ${name} scan page: "${name} · <${acct.toLowerCase()}>", ${acct}, check tally, gaps = API`, async ({ page }) => {
    const s = await lastDone(page, p);
    test.skip(!s, `no done ${name} scan`);
    await signIn(page, `#/scans/${s!.id}`);
    await ready(page);
    const main = page.locator('main');
    await expect(main.locator('h1')).toContainText(`${name} · ${s!.cloud_accounts![0]}`);
    await expect(dd(main, 'Provider')).toHaveText(name);
    await expect(dd(main, acct)).toHaveText(s!.cloud_accounts!.join(', '));
    const r = s!.cloud_results!;
    await expect(dd(main, 'Check results')).toHaveText(`${n(r.fail)} failed, ${n(r.pass)} passed, ${n(r.manual)} to check by hand${r.muted ? `, ${n(r.muted)} muted` : ''}`);
    const gaps = (s!.coverage_gaps ?? []).filter((g) => g.check === 'cloud');
    const sec = page.locator('section[aria-labelledby="gaps-cloud-h"]');
    const svcs = new Set(gaps.map((g) => g.service));
    await expect(sec.locator('h2')).toHaveText(`Cloud checks not run: ${svcs.size} ${svcs.size === 1 ? 'service' : 'services'}`);
    const listed = (await sec.locator('.gap-reason p.mono').allTextContents()).flatMap((t) => t.split(', '));
    expect(new Set(listed)).toEqual(svcs);
    await axe0(page, `${name} scan page`);
    if (OUT) await page.screenshot({ path: `${OUT}/cloud-${p}-scan-1280.png`, fullPage: true });
  });
}
