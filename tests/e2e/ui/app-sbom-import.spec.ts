import { test, expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { readFileSync, writeFileSync } from 'node:fs';
import { TOKEN, signIn } from './app-helpers';

// SBOM import in the app: the Import SBOM mode of the scan form and the scan page of an SBOM import. Isolated stack
// only: it imports small CycloneDX and SPDX files under fresh product names, so a vulnerability DB must be in place.
// Env: BERITE_API_TOKEN, optional BERITE_E2E_OUT (screenshots).
// Run: npx playwright test ui/app-sbom-import --project chromium --no-deps --workers 1
const OUT = process.env.BERITE_E2E_OUT ?? '';
const auth = { Authorization: `Bearer ${TOKEN}` };
const RUN = Date.now().toString(36); // fresh products on every run: a product's next SBOM fixes the last one's findings

type Sbom = { format: string; spec_version: string; product: string; version: string; components: number; without_purl: number;
  previous_components: number | null; warning?: string };
type Scan = { id: number; path: string | null; type: string; status: string; error: string | null; fixed_findings: number | null;
  sbom: Sbom | null };

test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

const purl = (n: string, v: string, type = 'npm') => `pkg:${type}/${n}@${v}`;
const cdx = (product: string | null, version: string, components: object[]) => JSON.stringify({
  bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
  ...(product && { metadata: { component: { type: 'application', name: product, version } } }), components,
});
// 5 components: two with known advisories, one without a package URL, one of a type no matcher reads
const v1 = (product: string | null) => cdx(product, '2.4.1', [
  { type: 'library', name: 'lodash', version: '4.17.20', purl: purl('lodash', '4.17.20'), licenses: [{ license: { id: 'MIT' } }] },
  { type: 'library', name: 'minimist', version: '1.2.5', purl: purl('minimist', '1.2.5') },
  { type: 'library', name: 'left-pad', version: '1.3.0', purl: purl('left-pad', '1.3.0'), licenses: [{ license: { id: 'MIT' } }] },
  { type: 'library', name: 'vendor-blob', version: '7' },
  { type: 'application', name: 'tool', version: '2', purl: purl('tool', '2', 'generic') },
]);
// the next version lists 1 of the 5: under half, so the scan page must warn
const broken = (product: string) => cdx(product, '2.6.0', [
  { type: 'library', name: 'left-pad', version: '1.3.0', purl: purl('left-pad', '1.3.0'), licenses: [{ license: { id: 'MIT' } }] },
]);
const spdx = (product: string) => JSON.stringify({
  SPDXID: 'SPDXRef-DOCUMENT', spdxVersion: 'SPDX-2.3', dataLicense: 'CC0-1.0', name: product,
  documentNamespace: 'https://example.invalid/spdx/e2e', creationInfo: { created: '2026-11-29T00:00:00Z', creators: ['Tool: e2e'] },
  packages: [
    { SPDXID: 'SPDXRef-root', name: product, versionInfo: '1.0.0', downloadLocation: 'NOASSERTION' },
    { SPDXID: 'SPDXRef-lodash', name: 'lodash', versionInfo: '4.17.20', downloadLocation: 'NOASSERTION', licenseConcluded: 'MIT',
      externalRefs: [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: purl('lodash', '4.17.20') }] },
  ],
  relationships: [{ spdxElementId: 'SPDXRef-DOCUMENT', relationshipType: 'DESCRIBES', relatedSpdxElement: 'SPDXRef-root' }],
});
const file = (name: string, body: string) => ({ name, mimeType: 'application/json', buffer: Buffer.from(body) });

const get = async <T>(page: Page, path: string) => (await (await page.request.get(path, { headers: auth })).json()) as T;
async function post(page: Page, name: string, body: string) {
  const r = await page.request.post(`/v1/imports?name=${encodeURIComponent(name)}`, { headers: { ...auth, 'Content-Type': 'application/vnd.cyclonedx+json' }, data: body });
  expect(r.status(), await r.text()).toBe(202);
  return ((await r.json()) as { id: number }).id;
}
async function finished(page: Page, id: number) {
  let s: Scan | undefined;
  await expect.poll(async () => (s = await get<Scan>(page, `/v1/scans/${id}`)).status, { timeout: 240_000, intervals: [2000] }).toMatch(/^(done|failed|canceled)$/);
  expect(s!.status, `scan ${id}: ${s!.error}`).toBe('done');
  return s!;
}
async function axe0(page: Page, what: string) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
}
const noHScroll = async (page: Page) =>
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 'no horizontal scroll').toBeLessThanOrEqual(0);
const ready = (page: Page) => expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
async function sbomMode(page: Page) {
  await signIn(page, '#/scans');
  await ready(page);
  const mode = page.getByRole('group', { name: 'What to scan' }).getByRole('button', { name: 'Import SBOM' });
  await mode.click();
  await expect(mode).toHaveAttribute('aria-pressed', 'true');
}

test('Import SBOM form: the hint, the API\'s refusals at the right field, over 50 MiB never sent', async ({ page }) => {
  await sbomMode(page);
  const pick = page.getByLabel('SBOM file');
  const product = page.getByLabel('Product');
  const err = page.locator('#scan-start-error');
  const go = page.getByRole('button', { name: 'Import', exact: true });
  await expect(product).not.toHaveAttribute('required');
  await expect(page.locator('#scan-path-hint')).toHaveText(/CycloneDX or SPDX JSON, up to 50\u00a0MiB\..*without the version: the next SBOM then marks what it no longer lists as fixed\./s);
  await axe0(page, 'SBOM form');

  // an SBOM the API refuses: its own words at the file field
  await pick.setInputFiles(file('old.cdx.json', JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.2', components: [] })));
  await expect(page.locator('#scan-path-hint')).toContainText('old.cdx.json: ');
  await go.click();
  await expect(err).toHaveText("Couldn't import the file: invalid SBOM: specVersion must be 1.4, 1.5, 1.6 or 1.7.");
  await expect(pick).toHaveAttribute('aria-invalid', 'true');
  await expect(product).not.toHaveAttribute('aria-invalid');

  // no product in the SBOM and none typed: the error points at Product
  await pick.setInputFiles(file('anon.cdx.json', v1(null)));
  await go.click();
  await expect(err).toHaveText("Couldn't import the file: this SBOM names no product. Type a name under Product.");
  await expect(product).toHaveAttribute('aria-invalid', 'true');
  await expect(pick).not.toHaveAttribute('aria-invalid');
  // an SBOM naming a product that has imports, Product empty: refused at Product, which then holds the name
  const taken = `e2e-taken-${RUN}`;
  await post(page, taken, v1(null));
  await pick.setInputFiles(file('taken.cdx.json', v1(taken)));
  await go.click();
  await expect(err).toHaveText(`Couldn't import the file: this SBOM names an existing product, ${taken}. Product now has its name: import again to add this file as a version of it.`);
  await expect(product).toHaveAttribute('aria-invalid', 'true');
  await expect(product).toHaveValue(taken);
  await axe0(page, 'SBOM form with an error');
  if (OUT) await page.screenshot({ path: `${OUT}/sbom-form-error-1280.png`, fullPage: true });

  // over 50 MiB: refused in the page, no request (Playwright takes a buffer that big only from a file)
  let posted = 0;
  page.on('request', (r) => { if (r.url().includes('/v1/imports')) posted++; });
  const big = test.info().outputPath('big.cdx.json');
  writeFileSync(big, Buffer.alloc(50 * 1048576 + 1, 32));
  await pick.setInputFiles(big);
  await expect(err).toHaveText(/This file is 50\.0\u00a0MiB; the limit is 50\u00a0MiB\./);
  await go.click();
  await page.waitForTimeout(500);
  expect(posted, 'no upload over 50 MiB').toBe(0);

  // another mode and back: the file and its error are gone
  await page.getByRole('button', { name: 'Import SARIF' }).click();
  await page.getByRole('button', { name: 'Import SBOM' }).click();
  await expect(err).toHaveText('');
  await expect(page.locator('#scan-path-hint')).not.toContainText('big.cdx.json');
});

test('Import SBOM form: CycloneDX and SPDX go with their own type, the live line names the product, the datalist offers it next time', async ({ page }) => {
  const name = `e2e-gateway-${RUN}`;
  const fromFile = `e2e-spdx-${RUN}`;
  await sbomMode(page);
  const types: string[] = [];
  page.on('request', (r) => { if (r.url().includes('/v1/imports')) types.push(`${new URL(r.url()).search} ${r.headers()['content-type']}`); });

  // CycloneDX under a typed product
  await page.getByLabel('SBOM file').setInputFiles(file('gateway.json', v1('the-name-inside')));
  await page.getByLabel('Product').fill(name);
  await page.getByRole('button', { name: 'Import', exact: true }).click();
  await expect(page.locator('.live')).toHaveText(new RegExp(`^Import \\d+ of gateway\\.json as ${name}: 5 components, 1 without a package URL, queued\\.$`));
  await expect(page.getByLabel('Product')).toHaveValue('');
  // SPDX with Product empty: the name inside the SBOM
  await page.getByLabel('SBOM file').setInputFiles(file('app.spdx.json', spdx(fromFile)));
  await page.getByRole('button', { name: 'Import', exact: true }).click();
  await expect(page.locator('.live')).toHaveText(new RegExp(`^Import \\d+ of app\\.spdx\\.json as ${fromFile}: 1 component, queued\\.$`));
  expect(types).toEqual([`?name=${name} application/vnd.cyclonedx+json`, ' application/spdx+json']);

  // the list names an SBOM import by its product; the datalist offers both products, and no sbom:// path elsewhere
  await expect(page.getByRole('row').filter({ hasText: `${name} (SBOM)` }).first()).toBeVisible();
  await expect(page.locator(`#scan-paths option[value="${name}"]`)).toHaveCount(1);
  await expect(page.locator(`#scan-paths option[value="${fromFile}"]`)).toHaveCount(1);
  await page.getByRole('button', { name: 'Directory' }).click();
  await expect(page.locator('#scan-paths option[value^="sbom://"]')).toHaveCount(0);
  await expect(page.locator(`#scan-paths option[value="${name}"]`)).toHaveCount(0);
});

test('SBOM scan page: the product line, all three exports, the component-drop warning', async ({ page }) => {
  test.setTimeout(600_000);
  const name = `e2e-drop-${RUN}`;
  const first = await finished(page, await post(page, name, v1(null)));
  const next = await finished(page, await post(page, name, broken(name)));
  expect(first.sbom?.warning, 'a first SBOM has nothing to compare with').toBeUndefined();
  expect(next.sbom?.previous_components).toBe(5);
  expect(next.sbom?.warning).toBe('This SBOM lists 1 component, the last one listed 5. Findings missing from it were marked fixed.');
  expect(next.fixed_findings ?? 0, 'the broken SBOM fixed what it no longer lists').toBeGreaterThan(0);

  // the first one: its line with the components no database could match, no warning
  await signIn(page, `#/scans/${first.id}`);
  await ready(page);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(`Scan ${first.id} of ${name} (SBOM)`);
  await expect(page.getByText(`${name} · CycloneDX 1.6 · 5 components (1 without a package URL, not checked)`, { exact: true })).toBeVisible();
  await expect(page.locator('.caution')).toHaveCount(0);
  // its two whole-scan gaps: a purl type no database reads, and components without a purl (no ecosystem to name)
  expect((await page.locator('.gaps li > span:first-child').allInnerTexts()).sort()).toEqual(['Whole scan', 'Whole scan · generic']);

  // the next one: the warning in full, what it fixed, and the three exports
  await page.goto(`/app/#/scans/${next.id}`);
  await ready(page);
  await expect(page.getByText(`${name} 2.6.0 · CycloneDX 1.6 · 1 component`, { exact: true })).toBeVisible();
  const warn = page.locator('.caution');
  await expect(warn).toContainText(next.sbom!.warning!);
  await expect(warn).toContainText('import a complete one under the same product');
  await expect(page.locator('.kpis div').filter({ hasText: 'Fixed by this scan' }).locator('dd')).toHaveText(String(next.fixed_findings));
  await expect(page.locator('#sbom-what')).toHaveText(/normalised from your upload/);
  for (const [label, ext] of [['Download SBOM', 'cdx.json'], ['Download SPDX', 'spdx.json'], ['Download SARIF', 'sarif']]) {
    const [d] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: label }).click()]);
    expect(d.suggestedFilename()).toBe(`berite-${name}-scan-${next.id}.${ext}`);
    const doc = JSON.parse(readFileSync((await d.path())!, 'utf8'));
    if (ext === 'cdx.json') expect(doc.metadata.component.name).toBe(name);
    if (ext === 'spdx.json') expect(doc.spdxVersion).toBe('SPDX-2.3');
    if (ext === 'sarif') expect(doc.version).toBe('2.1.0');
  }
  await expect(page.locator('.pair .field-error')).toHaveText('');
  await axe0(page, 'SBOM scan page 1280');
  if (OUT) await page.screenshot({ path: `${OUT}/sbom-scan-1280.png`, fullPage: true });
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(warn).toBeVisible();
  await noHScroll(page);
  await axe0(page, 'SBOM scan page 390');
  if (OUT) await page.screenshot({ path: `${OUT}/sbom-scan-390.png`, fullPage: true });
});
