import { test, expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { TOKEN, signIn } from './app-helpers';

// Crypto findings in the app: the scan page's crypto inventory line, the per-kind count and the CBOM export text of an
// image scan, the Crypto kind filter and chip, the detail rows of a certificate, a key and a key algorithm, and the gap
// of a crypto run that did not finish. Needs a done image scan of BERITE_E2E_CRYPTO_IMAGE (skipped without it), an image
// holding /app/expired.crt (expired 2021-01-01), /app/weak.key (RSA-1024), /app/server.key (RSA-2048), one certificate
// that expires within 30 days and a key under node_modules/x/test/fixtures/.
// Env: BERITE_API_TOKEN, BERITE_E2E_CRYPTO_IMAGE, optional BERITE_E2E_OUT (screenshots).
// Run: npx playwright test ui/app-crypto --project chromium --no-deps --workers 1
const IMAGE = process.env.BERITE_E2E_CRYPTO_IMAGE ?? '';
const OUT = process.env.BERITE_E2E_OUT ?? '';
const auth = { Authorization: `Bearer ${TOKEN}` };

type Inventory = { certificates: number; keys: number; private_keys: number; algorithms: number; trust_store: number };
type Gap = { file: string; check?: string; count: number; examples: string[]; reason: string };
type Scan = { id: number; image: string | null; status: string; crypto: Inventory | null; findings_by_kind: Record<string, number>; coverage_gaps: Gap[] | null };
type Finding = { id: number; asset: string; kind: string; rule_id: string; title: string; file: string; resource: string; status: string;
  confidence: string | null; description: string; resolution: string; last_seen_scan_id: number };

test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN || !IMAGE, 'BERITE_API_TOKEN / BERITE_E2E_CRYPTO_IMAGE not set');

const get = async <T>(page: Page, path: string) => (await (await page.request.get(path, { headers: auth })).json()) as T;
async function latest(page: Page) {
  const s = (await get<{ scans: Scan[] }>(page, '/v1/scans?limit=1000')).scans.find((x) => x.image === IMAGE && x.status === 'done' && x.crypto);
  expect(s, `a done image scan of ${IMAGE} with a crypto inventory`).toBeTruthy();
  const fs = (await get<{ findings: Finding[] }>(page, '/v1/findings?kind=crypto&status=all&limit=1000')).findings.filter((f) => f.asset === IMAGE);
  return { scan: s!, fs };
}
const pick = (fs: Finding[], rule: string, file: string) => {
  const f = fs.find((x) => x.rule_id === `berite.crypto.${rule}` && x.file === file);
  expect(f, `${rule} at ${file}`).toBeTruthy();
  return f!;
};

const ready = (page: Page) => expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
const dd = (page: Page, dt: string) => page.locator(`aside.detail dt:text-is("${dt}") + dd`);
const n = (x: number, one: string) => `${x.toLocaleString('en')} ${x === 1 ? one : `${one}s`}`;
/** axe 0 (WCAG 2.2 AA) in dark and light at desktop and phone width, no sideways scroll, a screenshot of each. */
async function everyLook(page: Page, name: string) {
  for (const width of [1280, 390]) {
    await page.setViewportSize({ width, height: 900 });
    for (const colorScheme of ['dark', 'light'] as const) {
      await page.emulateMedia({ colorScheme });
      expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), `no sideways scroll at ${width}`).toBeLessThanOrEqual(0);
      const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
      expect(violations.map((v) => `${v.id}: ${v.nodes.map((x) => x.target.join(' ')).join(' | ')}`), `axe ${name} ${colorScheme} ${width}`).toEqual([]);
      if (OUT) await page.screenshot({ path: `${OUT}/${name}-${width}-${colorScheme}.png`, fullPage: true });
    }
  }
  await page.setViewportSize({ width: 1280, height: 900 });
}

test('image scan: the crypto inventory line, the crypto count, the CBOM export text, the Crypto filter and chip', async ({ page }) => {
  test.setTimeout(180_000);
  const { scan, fs } = await latest(page);
  const c = scan.crypto!;
  await signIn(page, `#/scans/${scan.id}`);
  await ready(page);
  const line = page.locator('p.unreported').filter({ hasText: 'Crypto inventory' });
  await expect(line).toHaveText(`Crypto inventory: ${n(c.certificates, 'certificate')}, ${n(c.keys, 'key')}${c.private_keys ? ` (${c.private_keys} private)` : ''}, ${n(c.algorithms, 'algorithm')}` +
    `${c.trust_store ? ` · ${n(c.trust_store, 'trust-store certificate')} not checked` : ''}.`);
  await expect(page.locator('.kpis dd.kpi-sub').first()).toContainText(`${scan.findings_by_kind.crypto}\u00a0crypto findings`);
  await expect(page.locator('#sbom-what')).toHaveText('CycloneDX JSON: every component the scan found, and the image’s certificates, keys and algorithms (CBOM).');
  await expect(page.locator('#spdx-what')).toContainText('without the CBOM');
  await expect(page.locator('main')).toContainText('and its certificates and keys. Licenses and code are not checked in images yet.');
  await expect(page.getByRole('heading', { name: /^Crypto not fully checked/ })).toHaveCount(0);
  await everyLook(page, 'crypto-scan');

  // the Kind filter: Crypto lists the open crypto findings, each row says its kind
  await page.goto('/app/#/findings');
  await ready(page);
  const kind = page.getByRole('combobox', { name: /^Kind/ });
  await kind.selectOption({ label: 'Crypto' });
  await expect(page).toHaveURL(/kind=crypto/);
  await ready(page);
  const open = (await get<{ findings: Finding[] }>(page, '/v1/findings?kind=crypto&status=open&limit=1000')).findings;
  await expect(page.locator('.filters .count')).toHaveText(new RegExp(` of ${open.length}$`));
  const rows = page.locator('tbody tr[data-id]');
  await expect(rows).toHaveCount(Math.min(open.length, 100));
  for (const sub of await rows.locator('td:nth-child(2) .sub:not(.phone)').allInnerTexts()) expect(sub).toMatch(/^Crypto · berite\.crypto\./);
  const weak = pick(fs, 'weak-key', '/app/weak.key');
  await expect(page.locator(`tr[data-id="${weak.id}"] .rowbtn`)).toHaveAccessibleName(new RegExp(`^${weak.title.replace(/[()]/g, '\\$&')}, berite\\.crypto\\.weak-key, /app/weak\\.key in ${IMAGE}, ${weak.resource}`));
  await everyLook(page, 'crypto-list');
});

test('crypto finding detail: certificate, key and key algorithm rows with path, layer and confidence', async ({ page }) => {
  test.setTimeout(240_000);
  const { fs } = await latest(page);
  const expired = pick(fs, 'cert-expired', '/app/expired.crt');
  await signIn(page, `#/findings?kind=crypto&status=all&f=${expired.id}`);
  await ready(page);
  await expect(page.locator('aside.detail h2')).toHaveText(expired.title);
  const subject = /^Certificate: (.*)$/m.exec(expired.description)![1];
  for (const [dt, v] of [['Rule', 'berite.crypto.cert-expired'], ['Asset', 'Certificate'], ['Subject', subject], ['Issuer', /^Issuer: (.*)$/m.exec(expired.description)![1]],
    ['Valid until', '2021-01-01'], ['Path', '/app/expired.crt'], ['Layer', expired.resource], ['Image', IMAGE], ['Kind', 'Crypto'], ['Resolution', expired.resolution]]) {
    await expect(dd(page, dt), dt).toHaveText(v);
  }
  await expect(dd(page, 'Valid from')).toHaveText(/^\d{4}-\d\d-\d\d$/);
  // the description is shown as rows, the layer under its own name
  for (const dt of ['What’s wrong', 'Resource', 'Location', 'Repository', 'Confidence']) await expect(dd(page, dt), dt).toHaveCount(0);
  await everyLook(page, 'crypto-detail-cert');

  // a key algorithm: its name, parameters and security level
  const weak = pick(fs, 'weak-key', '/app/weak.key');
  await page.goto(`/app/#/findings?kind=crypto&status=all&f=${weak.id}`);
  await ready(page);
  await expect(dd(page, 'Asset')).toHaveText('Key algorithm');
  await expect(dd(page, 'Algorithm')).toHaveText(/^RSA-1024 /);
  await expect(dd(page, 'Parameters')).toHaveText('1024');
  await expect(dd(page, 'Security level')).toHaveText('80 bits');
  await expect(dd(page, 'Path')).toHaveText('/app/weak.key');
  // a private key: the key, and no confidence row for a key the image ships outside a test folder
  const key = pick(fs, 'private-key', '/app/server.key');
  await page.goto(`/app/#/findings?kind=crypto&status=all&f=${key.id}`);
  await ready(page);
  await expect(dd(page, 'Asset')).toHaveText('Private key');
  await expect(dd(page, 'Key')).toHaveText(/^RSA-2048 private key$/);
  await expect(dd(page, 'Confidence')).toHaveCount(0);
  // a key in a dependency's test folder: low confidence, said why
  const fixture = fs.find((f) => f.file.startsWith('/app/node_modules/x/test/fixtures/'));
  expect(fixture?.confidence, 'a key under a dependency test folder').toBe('low');
  await page.goto(`/app/#/findings?kind=crypto&status=all&f=${fixture!.id}`);
  await ready(page);
  await expect(dd(page, 'Confidence')).toHaveText('Low: found only in a dependency’s test folder, so it is likely test data.');
  await everyLook(page, 'crypto-detail-key');
});

test('a crypto run that did not finish: the gap names the cause once, and no inventory line', async ({ page }) => {
  const { scan } = await latest(page);
  const reason = "Trivy's crypto inventory did not finish (Trivy failed), so crypto checks did not run: earlier crypto findings stay open";
  // the scan as the API returns it after a blind crypto run: crypto null, one whole-scan gap
  await page.route(new RegExp(`/v1/scans/${scan.id}$`), async (route) => {
    const body = await (await route.fetch()).json();
    await route.fulfill({ json: { ...body, crypto: null, coverage_gaps: [{ file: '.', check: 'crypto', count: 1, examples: ['Trivy failed'], reason }] } });
  });
  await signIn(page, `#/scans/${scan.id}`);
  await ready(page);
  await expect(page.getByRole('heading', { name: 'Crypto not fully checked: 1 problem' })).toBeVisible();
  const gap = page.locator('section[aria-labelledby="gaps-crypto-h"] li');
  await expect(gap.locator('span').nth(0)).toHaveText('Whole scan');
  await expect(gap.locator('span').nth(1)).toHaveText(`${reason}.`);
  await expect(gap.locator('span.muted').last()).toHaveText('');
  await expect(page.locator('p.unreported').filter({ hasText: 'Crypto inventory' })).toHaveCount(0);
  await expect(page.locator('#sbom-what')).toHaveText('CycloneDX JSON: every component the scan found.');
  await everyLook(page, 'crypto-gap');
});
