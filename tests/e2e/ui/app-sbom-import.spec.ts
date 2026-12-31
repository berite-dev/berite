import { test, expect, type Page, type Route } from '@playwright/test';
import { readFileSync, writeFileSync } from 'node:fs';
import { ADMIN, TOKEN, signIn, axe0, breakOff, ready, noHScroll } from './app-helpers';

// SBOM import in the app: the Import SBOM mode of the scan form and the scan page of an SBOM import. Isolated stack
// only: it imports small CycloneDX and SPDX files under fresh product names, so a vulnerability DB must be in place.
// The CSV tests at the end stub /v1, so any running Berite serves them: add `-g CSV`.
// Env: BERITE_API_TOKEN, optional BERITE_E2E_OUT (screenshots).
// Run: npx playwright test ui/app-sbom-import --project chromium --no-deps --workers 1
const OUT = process.env.BERITE_E2E_OUT ?? '';
const auth = { Authorization: `Bearer ${TOKEN}` };
const RUN = Date.now().toString(36); // fresh products on every run: a product's next SBOM fixes the last one's findings

type Sbom = { format: string; spec_version: string; product: string; version: string; components: number; without_purl: number;
  previous_components: number | null; warning?: string };
type Scan = { id: number; path: string | null; type: string; status: string; error: string | null; fixed_findings: number | null;
  sbom: Sbom | null };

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

const panel = (page: Page) => page.getByRole('region', { name: 'Exports' });
/** One part of the Exports panel: a list named by its heading, as both have a "Download CSV". */
const part = (page: Page, name: 'SBOM' | 'Findings') => panel(page).getByRole('list', { name, exact: true });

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
  await expect(page.locator('#scan-path-hint')).toHaveText(/CycloneDX or SPDX JSON, or a CSV table, up to 50\u00a0MiB\..*without the version: the next SBOM then marks what it no longer lists as fixed\./s);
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

test('SBOM scan page: the product line, all five exports, the component-drop warning', async ({ page }) => {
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

  // the next one: the warning in full, what it fixed, and the five exports
  await page.goto(`/app/#/scans/${next.id}`);
  await ready(page);
  await expect(page.getByText(`${name} 2.6.0 · CycloneDX 1.6 · 1 component`, { exact: true })).toBeVisible();
  const warn = page.locator('.caution');
  await expect(warn).toContainText(next.sbom!.warning!);
  await expect(warn).toContainText('import a complete one under the same product');
  await expect(page.locator('.kpis div').filter({ hasText: 'Fixed by this scan' }).locator('dd')).toHaveText(String(next.fixed_findings));
  await expect(page.locator('#sbom-what')).toHaveText(/normalised from your upload/);
  for (const [list, label, ext] of [['SBOM', 'Download CycloneDX', 'cdx.json'], ['SBOM', 'Download SPDX', 'spdx.json'], ['SBOM', 'Download CSV', 'sbom.csv'], ['Findings', 'Download JSON', 'sarif.json'], ['Findings', 'Download CSV', 'findings.csv']] as const) {
    const [d] = await Promise.all([page.waitForEvent('download'), part(page, list).getByRole('button', { name: label, exact: true }).click()]);
    expect(d.suggestedFilename()).toBe(`berite-${name}-scan-${next.id}.${ext}`);
    const text = readFileSync((await d.path())!, 'utf8');
    if (ext === 'sbom.csv') expect(text).toBe('\uFEFFname,version,purl,type,group,cpe,licenses\r\nleft-pad,1.3.0,pkg:npm/left-pad@1.3.0,library,,,MIT\r\n');
    if (ext === 'findings.csv') expect(text).toMatch(/^\uFEFFid,severity,status,kind,title,/);
    if (ext.endsWith('.csv')) continue;
    const doc = JSON.parse(text);
    if (ext === 'cdx.json') expect(doc.metadata.component.name).toBe(name);
    if (ext === 'spdx.json') expect(doc.spdxVersion).toBe('SPDX-2.3');
    if (ext === 'sarif.json') expect(doc.version).toBe('2.1.0');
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

// ---- CSV: the table as an import and both tables as exports. Stubbed /v1. ----
const BOM = '\uFEFF';
const T0 = '2026-12-28T08:00:00Z';
const done = { id: 7, path: 'shop', target: null, repo: null, image: null, cloud: null, status: 'done', type: 'scan', scanner: 'syft', error: null, created_at: T0, started_at: T0, finished_at: T0,
  findings: 2, new_findings: 2, fixed_findings: 0, raw_findings: 2, dup_ratio: 1, coverage_gaps: [], sbom: null as object | null };
const table = { format: 'CSV', product: 'shop-api', version: '', components: 6, without_purl: 1, previous_components: null }; // the API leaves spec_version out
const csvFile = (name: string, body = 'name,version,ecosystem,supplier\nlodash,4.17.20,npm,ACME\n') => ({ name, mimeType: name.endsWith('.csv') ? 'text/csv' : 'text/plain', buffer: Buffer.from(body) });
/** /v1 with this one scan; `on` may answer a request itself. */
async function stub(page: Page, scan: object, on: (r: Route, url: URL) => Promise<unknown> | undefined = () => undefined) {
  await page.route(/\/v1\//, async (r) => {
    const url = new URL(r.request().url());
    if (await on(r, url)) return;
    await r.fulfill({ json: url.pathname === '/v1/me' ? ADMIN : /\/scans\/\d+$/.test(url.pathname) ? scan : { scans: [scan], findings: [], documents: [], repos: [], providers: [] } });
  });
}
const exportNames = (page: Page) => panel(page).getByRole('button');
/** The panel from top to bottom: its headings and buttons. */
const outline = (page: Page) => panel(page).getByRole('heading').or(exportNames(page));

test('CSV-01 exports: SBOM and Findings, each a list under its heading; every button has a sentence, asks with the cookie alone and saves its own file as it came', async ({ page }) => {
  const asked: string[] = [];
  const body: Record<string, string> = { '/v1/scans/7/sbom': '{"bomFormat":"CycloneDX"}\n', '/v1/scans/7/spdx': '{"spdxVersion":"SPDX-2.3"}\n', '/v1/scans/7/sbom.csv': `${BOM}name,version\r\nşehir,1.0\r\n`,
    '/v1/scans/7/sarif': '{"version":"2.1.0"}\n', '/v1/findings.csv': `${BOM}id,severity\r\n4,high\r\n` };
  let scan: object = { ...done, sbom: table, type: 'sbom', path: 'sbom://shop-api' };
  await stub(page, {}, (r, url) => {
    if (/\/scans\/7$/.test(url.pathname)) return r.fulfill({ json: scan }).then(() => true);
    if (!body[url.pathname]) return undefined;
    asked.push(`${url.pathname}${url.search} ${r.request().headers().authorization ?? 'no header'}`);
    return r.fulfill({ contentType: url.pathname.endsWith('.csv') ? 'text/csv; charset=utf-8' : 'application/json', body: body[url.pathname] }).then(() => true);
  });
  await signIn(page, '#/scans/7');
  await ready(page);
  await expect(page.getByText('shop-api · CSV · 6 components (1 without a package URL, not checked)', { exact: true })).toBeVisible();
  await expect(outline(page)).toHaveText(['Exports', 'SBOM', 'Download CycloneDX', 'Download SPDX', 'Download CSV', 'Findings', 'Download JSON', 'Download CSV']);
  await expect(panel(page).getByRole('heading', { level: 3 })).toHaveText(['SBOM', 'Findings']);
  await expect(part(page, 'SBOM').getByRole('button')).toHaveText(['Download CycloneDX', 'Download SPDX', 'Download CSV']);
  await expect(part(page, 'Findings').getByRole('button')).toHaveText(['Download JSON', 'Download CSV']);
  for (const [list, name, what, ext, path] of [
    ['SBOM', 'Download CycloneDX', 'CycloneDX JSON: Berite’s copy, normalised from your upload; the components it matched.', 'cdx.json', '/v1/scans/7/sbom'],
    ['SBOM', 'Download SPDX', 'SPDX 2.3 JSON: the same components, for tools that read SPDX.', 'spdx.json', '/v1/scans/7/spdx'],
    ['SBOM', 'Download CSV', 'CSV: the same components as a table, for Excel and other spreadsheets.', 'sbom.csv', '/v1/scans/7/sbom.csv'],
    ['Findings', 'Download JSON', 'SARIF 2.1.0: this scan’s findings, one result per finding with the scanners that found it.', 'sarif.json', '/v1/scans/7/sarif'],
    ['Findings', 'Download CSV', 'CSV: the findings last seen in this scan as a table, for Excel and other spreadsheets.', 'findings.csv', '/v1/findings.csv']] as const) {
    const b = part(page, list).getByRole('button', { name, exact: true });
    await expect(b).toHaveAccessibleDescription(what);
    const [d] = await Promise.all([page.waitForEvent('download'), b.click()]);
    expect(d.suggestedFilename()).toBe(`berite-shop-api-scan-7.${ext}`);
    expect(readFileSync((await d.path())!, 'utf8')).toBe(body[path]);
  }
  expect(asked).toEqual(['/v1/scans/7/sbom', '/v1/scans/7/spdx', '/v1/scans/7/sbom.csv', '/v1/scans/7/sarif', '/v1/findings.csv?scan=7'].map((p) => `${p} no header`)); // a header would count, and not the cookie

  scan = { ...done, status: 'failed', error: 'scanner_failed' };
  await page.reload();
  await ready(page);
  await expect(exportNames(page)).toHaveCount(5);
  for (const b of await exportNames(page).all()) await expect(b).toBeDisabled();
});

test('CSV-09 exports of a scan without an SBOM: only the Findings part, with no empty SBOM heading, and why', async ({ page }) => {
  let scan: object = {};
  await stub(page, {}, (r, url) => (/\/scans\/7$/.test(url.pathname) ? r.fulfill({ json: scan }).then(() => true) : undefined));
  await signIn(page, '#/scans');
  for (const [what, no] of Object.entries({ target: { target: 'http://shop.test', path: null }, cloud: { cloud: 'aws', cloud_accounts: ['0'], path: null }, cluster: { cloud: 'kubernetes', cloud_accounts: ['demo'], path: null }, import: { type: 'import' } })) {
    scan = { ...done, ...no };
    await page.goto('about:blank');
    await page.goto('/app/#/scans/7');
    await ready(page);
    await expect(outline(page), what).toHaveText(['Exports', 'Findings', 'Download JSON', 'Download CSV']);
    await expect(part(page, 'Findings').getByRole('button'), what).toHaveText(['Download JSON', 'Download CSV']);
    await expect(panel(page).getByRole('list'), what).toHaveCount(1);
    await expect(panel(page).getByText(/^No SBOM: /), what).toBeVisible();
  }
});

test('CSV-02 exports: a download that breaks off says which file it was and saves nothing, and the next one works', async ({ page }) => {
  let cut = true, saved = 0;
  page.on('download', () => { saved++; });
  await stub(page, done, (r, url) => (!/\/(sbom|spdx|sbom\.csv|sarif|findings\.csv)$/.test(url.pathname) ? undefined : (cut ? breakOff(r) : r.fulfill({ contentType: 'text/csv', body: `${BOM}id\r\n` })).then(() => true)));
  await signIn(page, '#/scans/7');
  await ready(page);
  const alert = panel(page).getByRole('alert');
  for (const [list, name, file] of [['Findings', 'Download CSV', 'findings CSV'], ['Findings', 'Download JSON', 'findings JSON'], ['SBOM', 'Download CycloneDX', 'CycloneDX SBOM'], ['SBOM', 'Download SPDX', 'SPDX SBOM'], ['SBOM', 'Download CSV', 'SBOM CSV']] as const) {
    await part(page, list).getByRole('button', { name, exact: true }).click();
    await expect(alert).toHaveText(`Couldn't download the ${file}: the file arrived cut off.`);
  }
  await axe0(page, 'a download that broke off');
  expect(saved, 'half a file').toBe(0);
  cut = false;
  await Promise.all([page.waitForEvent('download'), part(page, 'SBOM').getByRole('button', { name: 'Download CSV' }).click()]);
  await expect(alert, 'the message is gone').toHaveCount(0);
});

test('CSV-03 exports, keyboard only: Tab reaches both, and while one downloads its button says so, keeps the focus and sends nothing twice', async ({ page }) => {
  let release = () => {}, asked = 0;
  await stub(page, done, (r, url) => {
    if (!url.pathname.endsWith('.csv')) return undefined;
    asked++;
    return new Promise<void>((go) => { release = go; }).then(() => r.fulfill({ contentType: 'text/csv', body: `${BOM}id\r\n` })).then(() => true);
  });
  await signIn(page, '#/scans/7');
  await ready(page);
  await page.getByRole('button', { name: 'Download SPDX' }).focus();
  for (const [list, tabs] of [['SBOM', 1], ['Findings', 2]] as const) {
    for (let i = 0; i < tabs; i++) await page.keyboard.press('Tab');
    const csv = part(page, list).getByRole('button').last();
    await expect(csv).toBeFocused();
    await expect(csv).toHaveText('Download CSV');
    const before = asked;
    await page.keyboard.press('Enter');
    await expect(page.locator(':focus')).toHaveText('Downloading…');
    await expect(page.locator(':focus')).toHaveAttribute('aria-disabled', 'true');
    await page.keyboard.press('Enter');
    await page.waitForTimeout(300);
    expect(asked - before, 'one request').toBe(1);
    await Promise.all([page.waitForEvent('download'), release()]);
    await expect(csv).toBeFocused();
    await expect(csv).toHaveText('Download CSV');
  }
});

test('CSV-04 import: a table goes as text/csv, as it is, by its name or its first row; without a product it is not sent', async ({ page }) => {
  const sent: string[] = [];
  await stub(page, done, (r, url) => {
    if (!url.pathname.endsWith('/imports')) return undefined;
    sent.push(`${url.search} ${r.request().headers()['content-type']} ${r.request().postDataBuffer()?.toString('latin1')}`);
    return r.fulfill({ status: 202, json: { id: 8, status: 'queued', product: 'shop-api', components: 1, without_purl: 0, ignored_columns: [] } }).then(() => true);
  });
  await sbomMode(page);
  const pick = page.getByLabel('SBOM file'), product = page.getByLabel('Product'), go = page.getByRole('button', { name: 'Import', exact: true });
  await expect(pick).toHaveAttribute('accept', /(^|,)\.csv(,|$)/);
  await expect(pick).toHaveAccessibleDescription(/The first row of a CSV names its columns\. name is required; version, purl, ecosystem, group, licenses, type and cpe count too\./);
  await expect(page.getByRole('link', { name: 'What goes in each column' })).toHaveAttribute('href', '/docs/use/sbom-import/#import-a-table-csv');
  await expect(page.getByRole('link', { name: 'example file' })).toHaveAttribute('href', '/docs/assets/shop-api.csv');

  for (const name of ['shop.csv', 'SHOP.CSV', 'components.txt']) {
    await pick.setInputFiles(csvFile(name));
    await product.fill('  ');
    await go.click();
    await expect(page.locator('#scan-start-error')).toHaveText('A CSV file names no product. Type a name under Product.');
    await expect(product, name).toBeFocused();
    await expect(product).toHaveAttribute('aria-invalid', 'true');
    await expect(product).toHaveAccessibleDescription(/A CSV file names no product\./);
    await expect(pick).not.toHaveAttribute('aria-invalid');
  }
  expect(sent, 'nothing without a product').toEqual([]);
  await axe0(page, 'the product is missing');

  const latin1 = Buffer.concat([Buffer.from('name;version\n'), Buffer.from([0xfe]), Buffer.from('ehir;1\n')]); // ş in Turkey's old encoding: the API must see it to refuse it
  for (const [file, body] of [[csvFile('shop.csv', `${BOM}name\nlodash\n`), Buffer.from(`${BOM}name\nlodash\n`)], [{ ...csvFile('list'), buffer: latin1 }, latin1]] as const) {
    sent.length = 0;
    await pick.setInputFiles(file);
    await product.fill('shop-api');
    await go.click();
    await expect.poll(() => sent).toEqual([`?name=shop-api text/csv ${body.toString('latin1')}`]);
    await expect(product).toHaveValue('');
  }
  // a .json name is no table, whatever is in it: the API says what is wrong with it
  sent.length = 0;
  await pick.setInputFiles({ ...csvFile('shop.json'), mimeType: 'application/json' });
  await go.click();
  await expect.poll(() => sent.map((s) => s.split(' ')[1])).toEqual(['application/vnd.cyclonedx+json']);
});

test('CSV-05 import: the ignored columns stay in sight while the import goes on, thousands of them are cut short, and another import replaces them', async ({ page }) => {
  let ignored: string[] | undefined = ['supplier'], next = 8;
  const scans: object[] = [];
  await stub(page, done, (r, url) => {
    if (url.pathname.endsWith('/scans')) return r.fulfill({ json: { scans } }).then(() => true);
    if (!url.pathname.endsWith('/imports')) return undefined;
    scans.unshift({ ...done, id: next, path: 'sbom://shop-api', type: 'sbom', sbom: table, status: 'queued', started_at: null, finished_at: null });
    return r.fulfill({ status: 202, json: { id: next++, status: 'queued', product: 'shop-api', components: 6, without_purl: 1, ignored_columns: ignored } }).then(() => true);
  });
  await sbomMode(page);
  const live = page.locator('.live[aria-live="polite"]');
  const send = async (name: string) => {
    await page.getByLabel('SBOM file').setInputFiles(name.endsWith('.csv') ? csvFile(name) : file(name, v1(null)));
    await page.getByLabel('Product').fill('shop-api');
    await page.getByRole('button', { name: 'Import', exact: true }).click();
  };
  await send('shop.csv');
  await expect(live).toHaveText('Import 8 of shop.csv as shop-api: 6 components, 1 without a package URL, queued. 1 column ignored: supplier.');
  Object.assign(scans[0], { status: 'done', started_at: T0, finished_at: T0, findings: 3, new_findings: 3 });
  await expect(live).toHaveText('Scan 8 of shop-api (SBOM) finished in 0\u00a0s: 3 open findings, 3 new. 1 column ignored: supplier.');

  ignored = Array.from({ length: 1200 }, (_, i) => `${'<b>x</b>'.repeat(6)}${i}`);
  await page.setViewportSize({ width: 390, height: 844 });
  await send('wide.csv');
  await expect(live).toContainText(` 1,200 columns ignored: ${ignored.slice(0, 10).join(', ')} and 1,190 more.`);
  await noHScroll(page);
  await axe0(page, 'ignored columns, 390 px');

  ignored = [];
  await send('clean.csv');
  await expect(live).toHaveText('Import 10 of clean.csv as shop-api: 6 components, 1 without a package URL, queued.');
  ignored = undefined; // CycloneDX: the API has no such field
  await send('shop.cdx.json');
  await expect(live).toHaveText('Import 11 of shop.cdx.json as shop-api: 6 components, 1 without a package URL, queued.');
});

test('CSV-06 import, keyboard only: an error that names a row is said at the file, and the fixed file goes through', async ({ page }) => {
  const errors = ['invalid SBOM: row 3: name is required', 'invalid SBOM: row 3 is over 128 KiB: is a double quote never closed?',
    'invalid SBOM: row 2 is not UTF-8 text: save the file as UTF-8 (in Excel: "CSV UTF-8 (Comma delimited)")'];
  const left = [...errors];
  await stub(page, done, (r, url) => {
    if (!url.pathname.endsWith('/imports')) return undefined;
    const error = left.shift();
    return r.fulfill(error ? { status: 400, json: { error } } : { status: 202, json: { id: 8, status: 'queued', product: 'shop-api', components: 1, without_purl: 0, ignored_columns: [] } }).then(() => true);
  });
  await sbomMode(page);
  await page.getByRole('button', { name: 'Import SBOM' }).focus();
  await page.keyboard.press('Tab');
  const pick = page.getByLabel('SBOM file');
  await expect(pick).toBeFocused();
  const [chooser] = await Promise.all([page.waitForEvent('filechooser'), page.keyboard.press('Space')]);
  await chooser.setFiles(csvFile('shop.csv'));
  await page.keyboard.press('Tab');
  await expect(page.getByLabel('Product')).toBeFocused();
  await page.keyboard.type('shop-api');
  for (const e of errors) {
    await page.keyboard.press('Enter');
    await expect(page.locator('#scan-start-error')).toHaveText(`Couldn't import the file: ${e}${e.endsWith('?') ? '' : '.'}`);
    await expect(pick).toHaveAttribute('aria-invalid', 'true');
    await expect(pick).toHaveAccessibleDescription(/row \d/);
    await expect(page.getByLabel('Product'), 'the name stays for the next try').toHaveValue('shop-api');
  }
  await axe0(page, 'an error that names a row');
  await page.keyboard.press('Enter');
  await expect(page.locator('.live')).toHaveText('Import 8 of shop.csv as shop-api: 1 component, queued.');
  await expect(page.locator('#scan-start-error')).toHaveText('');
});

test('CSV-08 import: a file edited after it was chosen, as an error that names a row asks for, says to choose it again or goes as it is now', async ({ page, browserName }) => {
  const sent: string[] = [], path = test.info().outputPath('shop.csv');
  await stub(page, done, (r, url) => {
    if (!url.pathname.endsWith('/imports')) return undefined;
    sent.push(r.request().postDataBuffer()?.toString() ?? '');
    return r.fulfill({ status: 202, json: { id: 8, status: 'queued', product: 'shop-api', components: 1, without_purl: 0, ignored_columns: [] } }).then(() => true);
  });
  await sbomMode(page);
  const pick = page.getByLabel('SBOM file'), go = page.getByRole('button', { name: 'Import', exact: true });
  writeFileSync(path, 'name\n\n');
  await pick.setInputFiles(path);
  await page.getByLabel('Product').fill('shop-api');
  writeFileSync(path, 'name\nlodash\n');
  if (browserName === 'chromium') { // Firefox reads the file as it is now
    await go.click();
    await expect(page.locator('#scan-start-error')).toHaveText("Couldn't import the file: it has changed since you chose it. Choose it again.");
    expect(sent).toEqual([]);
    // choosing the same file again: Chromium sends `cancel` where Playwright sends `change`
    await pick.evaluate((e) => e.parentElement!.addEventListener('change', (ev) => { ev.stopPropagation(); e.dispatchEvent(new Event('cancel', { bubbles: true })); }, { capture: true }));
    await pick.setInputFiles(path);
    await expect(page.locator('#scan-start-error')).toHaveText('');
  }
  await go.click();
  await expect.poll(() => sent).toEqual(['name\nlodash\n']);
});

for (const [width, height] of [[1280, 800], [768, 1024], [390, 844], [320, 640]]) {
  test(`CSV-07 the Exports panel and the SBOM form at ${width} px: axe 0 in both themes, whole button labels, no sideways scrolling`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    await stub(page, { ...done, sbom: table });
    await signIn(page, '#/scans/7');
    await ready(page);
    await axe0(page, 'exports');
    await noHScroll(page);
    // the text of a button keeps its padding: at least 10 px to each side
    expect(await exportNames(page).evaluateAll((bs) => bs.filter((b) => { const t = document.createRange(); t.selectNodeContents(b); const i = t.getBoundingClientRect(), o = b.getBoundingClientRect(); return i.left - o.left < 10 || o.right - i.right < 10; }).map((b) => b.textContent))).toEqual([]);
    if (width === 1280) { // the sentences beside the buttons have one and two lines
      const [a, b, c] = await part(page, 'SBOM').getByRole('button').evaluateAll((bs) => bs.map((e) => e.getBoundingClientRect().top));
      expect(c - b, 'the same distance between the buttons').toBeCloseTo(b - a, 0);
    }
    await page.goto('/app/#/scans');
    await page.getByRole('button', { name: 'Import SBOM' }).click();
    await axe0(page, 'SBOM form');
    await noHScroll(page);
    expect(await page.locator('style, [style]').count(), 'no inline style').toBe(0);
  });
}
