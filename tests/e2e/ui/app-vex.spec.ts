import { test, expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { writeFileSync } from 'node:fs';
import { TOKEN, signIn } from './app-helpers';

// VEX in the app: the "VEX" chip on findings a VEX statement ignores, the VEX row in the finding detail (status,
// justification, statement, action, author or file), the scan's VEX line and gaps, and the asset's VEX documents
// with upload and delete. Isolated stack only: two tests import small SBOMs under fresh product names (a vulnerability
// DB must be in place); the third reads a done scan of BERITE_E2E_VEX_PATH (default fe-vex), a dir holding
//   package-lock.json  lodash 4.17.15, minimist 1.2.5, 0-shadowenv 1.0.0 (malware, MAL-2022-10)
//   .openvex.json      lodash CVE-2021-23337 not_affected (vulnerable_code_not_in_execute_path, "_.template is never
//                      called"), MAL-2022-10 not_affected (refused: VEX never ignores malware)
// Env: BERITE_API_TOKEN, optional BERITE_E2E_VEX_PATH, BERITE_E2E_OUT (screenshots).
// Run: npx playwright test ui/app-vex --project chromium --no-deps --workers 1
const DIR = process.env.BERITE_E2E_VEX_PATH ?? 'fe-vex';
const OUT = process.env.BERITE_E2E_OUT ?? '';
const auth = { Authorization: `Bearer ${TOKEN}` };
const RUN = Date.now().toString(36); // fresh products on every run: a product's next SBOM replaces its VEX

type Vex = { files: number; documents: number; statements: number; ignored: number; affected: number; under_investigation: number; unmatched: number; versionless: number };
type Gap = { file: string; check?: string; count: number; examples: string[]; reason: string };
type Scan = { id: number; path: string | null; status: string; error: string | null; vex: Vex | null; coverage_gaps: Gap[] | null };
type FindingVex = { status: string; justification: string; statement: string; action: string; source: string; document_id: number | null; timestamp: string };
type Finding = { id: number; asset: string; rule_id: string; purl: string; status: string; ignored_reason: string | null; vex: FindingVex | null; last_seen_scan_id: number };
type Doc = { id: number; source: string; scan_id: number | null; author: string; version: number; statements: number; matched: number };

test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

const purl = (n: string, v: string) => `pkg:npm/${n}@${v}`;
const COMPONENTS = [['lodash', '4.17.15'], ['minimist', '1.2.5'], ['0-shadowenv', '1.0.0']]
  .map(([n, v]) => ({ 'bom-ref': `${n}-ref`, type: 'library', name: n, version: v, purl: purl(n, v) }));
// an SBOM of the three packages, with the vendor's VEX inside it when `vulns` are given
const sbom = (product: string, vulns: object[] = []) => JSON.stringify({
  bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: `urn:uuid:7c4f1b52-0b7e-4d8e-9a51-${Date.now().toString(16).padStart(12, '0')}`, version: 1,
  metadata: { timestamp: '2026-11-28T12:00:00Z', authors: [{ name: 'acme psirt' }], component: { type: 'application', name: product, version: '2.0' } },
  components: COMPONENTS, ...(vulns.length && { vulnerabilities: vulns }),
});
const EMBEDDED = [
  { id: 'CVE-2020-8203', analysis: { state: 'not_affected', justification: 'code_not_reachable', detail: 'zipObjectDeep is not used' }, affects: [{ ref: 'lodash-ref' }] },
  { id: 'CVE-2021-23337', analysis: { state: 'in_triage' }, affects: [{ ref: 'lodash-ref' }] },
  { id: 'CVE-2021-44906', analysis: { state: 'exploitable', detail: 'argv comes from the request', response: ['update'] }, affects: [{ ref: 'minimist-ref' }] },
  { id: 'MAL-2022-10', analysis: { state: 'false_positive' }, affects: [{ ref: '0-shadowenv-ref' }] },
];
const OPENVEX = JSON.stringify({
  '@context': 'https://openvex.dev/ns/v0.2.0', '@id': `https://vendor.example/vex/${RUN}`, author: 'vendor psirt', timestamp: '2026-12-01T12:00:00Z', version: 1,
  statements: [{ vulnerability: { name: 'CVE-2021-44906' }, products: [{ '@id': 'pkg:npm/minimist' }], status: 'not_affected',
    justification: 'inline_mitigations_already_exist', impact_statement: 'argv is parsed from constants only' }],
});
const file = (name: string, body: string) => ({ name, mimeType: 'application/json', buffer: Buffer.from(body) });

const get = async <T>(page: Page, path: string) => (await (await page.request.get(path, { headers: auth })).json()) as T;
async function importSbom(page: Page, name: string, body: string) {
  const r = await page.request.post(`/v1/imports?name=${encodeURIComponent(name)}`, { headers: { ...auth, 'Content-Type': 'application/vnd.cyclonedx+json' }, data: body });
  expect(r.status(), await r.text()).toBe(202);
  const id = ((await r.json()) as { id: number }).id;
  let s: Scan | undefined;
  await expect.poll(async () => (s = await get<Scan>(page, `/v1/scans/${id}`)).status, { timeout: 240_000, intervals: [2000] }).toMatch(/^(done|failed|canceled)$/);
  expect(s!.status, `scan ${id}: ${s!.error}`).toBe('done');
  return s!;
}
const findings = async (page: Page, asset: string) => (await get<{ findings: Finding[] }>(page, '/v1/findings?limit=1000')).findings.filter((f) => f.asset === asset);
const one = (fs: Finding[], rule: string, pkg: string) => {
  const f = fs.find((x) => x.rule_id === rule && x.purl.includes(`/${pkg}@`));
  expect(f, `${rule} on ${pkg}`).toBeTruthy();
  return f!;
};

const ready = (page: Page) => expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
const noHScroll = async (page: Page) =>
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 'no horizontal scroll').toBeLessThanOrEqual(0);
/** axe 0 (WCAG 2.2 AA) in dark and light at desktop and phone width, no sideways scroll on the phone, a screenshot of each. */
async function everyLook(page: Page, name: string) {
  for (const width of [1280, 390]) {
    await page.setViewportSize({ width, height: 900 });
    for (const colorScheme of ['dark', 'light'] as const) {
      await page.emulateMedia({ colorScheme });
      await noHScroll(page);
      const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
      expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${name} ${colorScheme} ${width}`).toEqual([]);
      if (OUT) await page.screenshot({ path: `${OUT}/${name}-${colorScheme}-${width}.png`, fullPage: true });
    }
  }
  await page.setViewportSize({ width: 1280, height: 900 });
}
// the row's parts are blocks, so its text is read as the eye sees it: one space where a line breaks
const vexRow = (page: Page) => expect.poll(async () => (await page.locator('aside.detail dt:text-is("VEX") + dd').innerText()).replace(/\s+/g, ' ').trim());
const dd = (page: Page, dt: string) => page.locator(`aside.detail dt:text-is("${dt}") + dd`);

test('VEX inside an imported SBOM: the scan line, the malware gap, the chip and the VEX row of each status', async ({ page }) => {
  test.setTimeout(420_000);
  const name = `e2e-vex-${RUN}`;
  const scan = await importSbom(page, name, sbom(name, EMBEDDED));
  expect(scan.vex).toEqual({ files: 0, documents: 1, statements: 4, ignored: 1, affected: 1, under_investigation: 1, unmatched: 0, versionless: 0 });
  const fs = await findings(page, `sbom://${name}`);
  const ignored = one(fs, 'CVE-2020-8203', 'lodash');
  const triage = one(fs, 'CVE-2021-23337', 'lodash');
  const affected = one(fs, 'CVE-2021-44906', 'minimist');
  expect([ignored.status, ignored.ignored_reason, triage.status, affected.status]).toEqual(['ignored', 'vex', 'open', 'open']);
  const [doc] = (await get<{ documents: Doc[] }>(page, `/v1/vex?asset=${encodeURIComponent(`sbom://${name}`)}`)).documents;

  // the scan page: the line with what stays open, the malware statement as a gap, the document in the asset's panel
  await signIn(page, `#/scans/${scan.id}`);
  await ready(page);
  const line = page.locator('p.unreported').filter({ hasText: 'ignored by VEX' });
  await expect(line).toHaveText('When this scan ran, 1 finding was ignored by VEX (1 document, 4 statements). 1 affected and 1 under investigation stayed open. Show it');
  await expect(page.getByRole('heading', { name: 'VEX not fully applied: 1 problem' })).toBeVisible();
  const gap = page.locator('section[aria-labelledby="gaps-vex-h"] li');
  await expect(gap).toContainText('Whole scan');
  await expect(gap).toContainText('VEX can\'t ignore malware');
  await expect(gap).toContainText('GHSA-5h8r-gv8j-cx9h');
  const panel = page.getByRole('region', { name: /^VEX documents/ });
  await expect(panel.getByRole('heading')).toHaveText('VEX documents 1');
  await expect(panel.locator('.vex-docs li')).toHaveCount(1);
  await expect(panel.locator('.vex-doc')).toHaveText(new RegExp(`^acme psirt\\s*urn:uuid:\\S+\\s*CycloneDX v1 · 4 statements, ${doc.matched} findings matched · in the SBOM of scan ${scan.id}$`));
  await expect(panel.locator('.vex-tree')).toHaveCount(0); // an SBOM has no tree of its own
  await everyLook(page, 'vex-sbom-scan');

  // "Show it": the ignored one, with its chip and the row's status
  await line.getByRole('link', { name: 'Show it' }).click();
  await expect(page).toHaveURL(/via=vex/);
  await ready(page);
  const rows = page.locator('tbody tr[data-id]');
  await expect(rows).toHaveCount(1);
  await expect(rows.first().locator('.tag', { hasText: /^VEX$/ })).toBeVisible();
  await expect(rows.first().locator('.rowbtn')).toHaveAccessibleName(/, ignored by VEX$/);
  await expect(page.getByLabel('Triage')).toHaveValue('vex');

  // its detail: the statement, who said it, and how to restore it; no Restore button
  await vexRow(page).toBe('Not affected · code_not_reachable “zipObjectDeep is not used” From acme psirt, document v1 in the imported SBOM · 2026-11-28');
  await expect(dd(page, 'Status')).toHaveText('ignored by VEX');
  await expect(dd(page, 'Note')).toHaveCount(0);
  await expect(page.locator('.triage .hint').first()).toHaveText(`Change or delete the VEX statement to restore it: delete its document on the page of scan ${scan.id}, or import the product’s next SBOM without it, and it reopens at once.`);
  await expect(page.getByRole('button', { name: /^(Restore|Ignore…)$/ })).toHaveCount(0);
  await everyLook(page, 'vex-ignored-detail');

  // affected: open, the action shown, still ignorable by hand
  await page.goto(`/app/#/findings?status=all&repo=${encodeURIComponent(`sbom://${name}`)}&f=${affected.id}`);
  await ready(page);
  await vexRow(page).toBe('Affected “argv comes from the request” Action: update From acme psirt, document v1 in the imported SBOM · 2026-11-28');
  await expect(dd(page, 'Status')).toHaveText('open');
  await expect(page.getByRole('button', { name: 'Ignore…' })).toBeVisible();
  await expect(page.locator(`tbody tr[data-id="${affected.id}"] .tag`, { hasText: /^VEX$/ })).toHaveCount(0); // the chip is for ignored ones
  await everyLook(page, 'vex-affected-detail');
  // under investigation: open, the status alone
  await page.goto(`/app/#/findings?status=all&repo=${encodeURIComponent(`sbom://${name}`)}&f=${triage.id}`);
  await ready(page);
  await vexRow(page).toBe('Under investigation From acme psirt, document v1 in the imported SBOM · 2026-11-28');
  // the malware statement: shown, and said to be refused
  const malware = fs.find((x) => x.rule_id === 'GHSA-5h8r-gv8j-cx9h');
  expect(malware?.status, 'malware stays open whatever the VEX says').toBe('open');
  await page.goto(`/app/#/findings?status=all&repo=${encodeURIComponent(`sbom://${name}`)}&f=${malware!.id}`);
  await ready(page);
  await vexRow(page).toBe('Not affected · false_positive Not applied: VEX never ignores malware. From acme psirt, document v1 in the imported SBOM · 2026-11-28');
});

test('VEX documents panel: upload, a refused upload at the field, the delete confirm with what reopens', async ({ page }) => {
  test.setTimeout(420_000);
  const name = `e2e-vexup-${RUN}`;
  const scan = await importSbom(page, name, sbom(name));
  expect(scan.vex, 'no VEX yet').toBeNull();
  const asset = `sbom://${name}`;
  const minimist = one(await findings(page, asset), 'CVE-2021-44906', 'minimist');
  expect(minimist.status).toBe('open');

  await signIn(page, `#/scans/${scan.id}`);
  await ready(page);
  await expect(page.locator('p.unreported').filter({ hasText: 'VEX' })).toHaveCount(0);
  const panel = page.getByRole('region', { name: /^VEX documents/ });
  await expect(panel.getByText('No documents for this asset yet.')).toBeVisible();
  const pick = panel.getByLabel('VEX file');
  const upload = panel.getByRole('button', { name: 'Upload VEX' });
  const err = panel.locator('#vex-error');
  const live = panel.getByRole('status');

  // nothing picked, then over 5 MiB: said at the field, nothing sent
  let posted = 0;
  page.on('request', (r) => { if (r.url().includes('/v1/vex') && r.method() === 'POST') posted++; });
  await upload.click();
  await expect(err).toHaveText('Choose a VEX file first.');
  await expect(pick).toBeFocused();
  const big = test.info().outputPath('big.vex.json');
  writeFileSync(big, Buffer.alloc(5 * 1048576 + 1, 32));
  await pick.setInputFiles(big);
  await expect(err).toHaveText(/^This file is 5\.0\u00a0MiB; the limit is 5\u00a0MiB\.$/);
  await expect(pick).toHaveAttribute('aria-invalid', 'true');
  await upload.click();
  await page.waitForTimeout(500);
  expect(posted, 'no upload over 5 MiB').toBe(0);

  // an OpenVEX file: applied at once, listed, its finding ignored
  await pick.setInputFiles(file('vendor.vex.json', OPENVEX));
  await expect(err).toHaveText('');
  await expect(panel.locator('#vex-file-hint')).toContainText('vendor.vex.json: ');
  await upload.click();
  await expect(live).toHaveText('Uploaded vendor.vex.json: 1 statement, 1 finding matched, 1 now ignored.');
  await expect(panel.locator('.vex-doc')).toHaveText(new RegExp(`^vendor psirt\\s*https://vendor\\.example/vex/${RUN}\\s*OpenVEX v1 · 1 statement, 1 finding matched · uploaded \\d{4}-\\d\\d-\\d\\d \\d\\d:\\d\\d$`));
  expect((await get<Finding>(page, `/v1/findings/${minimist.id}`)).ignored_reason).toBe('vex');
  // the same document again: the API's 409 at the file field
  await pick.setInputFiles(file('vendor.vex.json', OPENVEX));
  await upload.click();
  await expect(err).toHaveText('Couldn\'t upload the file: this asset has the document at version 1 already; upload a higher version to replace it.');
  await expect(pick).toHaveAttribute('aria-invalid', 'true');
  await everyLook(page, 'vex-panel');

  // the finding names the upload and how to restore it
  await page.goto(`/app/#/findings?status=all&repo=${encodeURIComponent(asset)}&f=${minimist.id}`);
  await ready(page);
  await vexRow(page).toBe('Not affected · inline_mitigations_already_exist “argv is parsed from constants only” From vendor psirt, document v1 · 2026-12-01');
  await expect(page.locator('.triage .hint').first()).toContainText('or upload a newer version without it, and it reopens at once.');

  // delete: a one-step confirm that says what reopens; Cancel has focus, Esc says no
  await page.goto(`/app/#/scans/${scan.id}`);
  await ready(page);
  const del = panel.getByRole('button', { name: 'Delete the document by vendor psirt' });
  await del.click();
  const ask = panel.getByRole('group', { name: /^Delete this document\?/ });
  await expect(ask).toHaveAccessibleName('Delete this document? 1 finding it ignores reopens now, unless another VEX statement covers it.');
  await expect(ask.getByRole('button', { name: 'Cancel' })).toBeFocused();
  if (OUT) await page.screenshot({ path: `${OUT}/vex-delete-confirm-1280.png`, fullPage: true });
  await page.keyboard.press('Escape');
  await expect(ask).toHaveCount(0);
  await expect(del).toBeFocused();
  await del.click();
  await ask.getByRole('button', { name: 'Delete', exact: true }).click();
  await expect(live).toHaveText('Deleted the document by vendor psirt.');
  await expect(panel.getByText('No documents for this asset yet.')).toBeVisible();
  await expect(pick).toBeFocused();
  expect((await get<Finding>(page, `/v1/findings/${minimist.id}`)).status, 'reopened at once').toBe('open');
});

test('VEX from a repo file: the scan line counts the file, the detail names it and says to edit it', async ({ page }) => {
  await page.goto('/app/');
  const scan = (await get<{ scans: Scan[] }>(page, '/v1/scans?limit=1000')).scans
    .find((s) => s.status === 'done' && (s.path === DIR || !!s.path?.endsWith(`/${DIR}`)));
  test.skip(!scan, `no done scan of ${DIR}`);
  const full = await get<Scan>(page, `/v1/scans/${scan!.id}`);
  expect(full.vex).toMatchObject({ files: 1, statements: 2, ignored: 1 });
  const f = (await get<{ findings: Finding[] }>(page, '/v1/findings?status=ignored&limit=1000')).findings
    .find((x) => x.ignored_reason === 'vex' && x.rule_id === 'CVE-2021-23337' && x.last_seen_scan_id === scan!.id);
  expect(f, 'lodash CVE-2021-23337 ignored by .openvex.json').toBeTruthy();

  await signIn(page, `#/scans/${scan!.id}`);
  await ready(page);
  await expect(page.locator('p.unreported').filter({ hasText: 'ignored by VEX' })).toHaveText(/^When this scan ran, 1 finding was ignored by VEX \(1 file, 2 statements(, \d+ matched nothing)?\)\. Show it$/);
  await expect(page.getByRole('heading', { name: 'VEX not fully applied: 1 problem' })).toBeVisible();
  await expect(page.locator('.vex-tree')).toContainText('.openvex.json');

  await page.goto(`/app/#/findings?status=ignored&f=${f!.id}`);
  await ready(page);
  await vexRow(page).toBe('Not affected · vulnerable_code_not_in_execute_path “_.template is never called” From .openvex.json · 2026-11-30');
  await expect(page.locator('.triage .hint').first()).toHaveText('Change or delete the VEX statement to restore it: edit .openvex.json, and the next scan reopens it.');
  await expect(page.getByRole('button', { name: 'Restore' })).toHaveCount(0);
  await everyLook(page, 'vex-file-detail');
});
