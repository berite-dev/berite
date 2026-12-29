import { test, expect } from '@playwright/test';
import { signIn } from './app-helpers';

// A finding's file is stored raw (fix detection matches tracked paths), so it can hold hidden runes. The app
// writes each one out as \u{…} (format.js `reveal`): in the Findings rows, the detail (Location, a license's Found in, a
// crypto Path), the Scan page's findings table and its coverage gaps (file, reason, examples of rows stored before the API
// cleaned them). An RLO stays text, so `n<RLO>yp.exe` can't show as "nexe.py"; a plain name shows unchanged.
// Stubbed /v1/findings + /v1/scans. Run: npx playwright test ui/app-hidden-runes --project chromium --no-deps --workers 1
const RUNES: [string, number][] = [['ZWSP', 0x200b], ['RLO', 0x202e], ['LRI', 0x2066], ['VS16', 0xfe0f], ['VS17', 0xe0100],
  ['tag A', 0xe0041], ['Hangul filler', 0x3164], ['Hangul choseong filler', 0x115f], ['halfwidth Hangul filler', 0xffa0],
  ['CGJ', 0x034f], ['Mongolian FVS1', 0x180b], ['soft hyphen', 0x00ad], ['WJ', 0x2060], ['BOM', 0xfeff], ['U+17B4', 0x17b4],
  ['LINE SEPARATOR', 0x2028], ['PARAGRAPH SEPARATOR', 0x2029], ['BEL', 0x07]];
const raw = (cp: number) => `src/n${String.fromCodePoint(cp)}yp.exe`;
const esc = (cp: number) => `src/n\\u{${cp.toString(16).toUpperCase()}}yp.exe`;
const RLO = String.fromCodePoint(0x202e);
const PLAIN = 'src/dir with space/ñ/日本語/app_v2.py'; // must render as is

const T0 = '2026-12-05T08:00:00Z';
const fnd = (id: number, file: string, kind = 'sast', more: object = {}) => ({ id, asset: '/scans/shop', kind, severity: 'high',
  status: 'open', scanner: 'bandit', rule_id: `B${id}`, title: `Rule ${id}`, file, line: 1, first_seen: T0, last_seen: T0,
  last_seen_scan_id: 1, fingerprint: `h1:${String(id).padStart(16, '0')}`, reopen_count: 0, references: [], description: '',
  sources: [{ scanner: 'bandit', rule_id: `B${id}` }], cwe: [], ...more });
const FINDINGS = [...RUNES.map(([, cp], i) => fnd(i + 1, raw(cp))), fnd(100, PLAIN),
  fnd(101, `go${RLO}mod.sum`, 'license', { line: null, scanner: 'trivy', rule_id: 'license-unknown', license: 'unknown', purl: 'pkg:golang/x@1.0.0' }),
  fnd(102, `/app/x${RLO}yek.crt`, 'crypto', { line: null, scanner: 'berite', rule_id: 'berite.crypto.cert-expired', resource: 'sha256:0' })];
const gap = (file: string, reason: string, examples: string[]) => ({ file, check: 'code', ecosystem: 'JavaScript', count: 1, examples, reason });
const SCAN = { id: 1, path: 'shop', status: 'done', type: 'scan', scanner: 'opengrep', created_at: T0, started_at: T0, finished_at: T0,
  findings: FINDINGS.length, new_findings: 0, fixed_findings: 0, raw_findings: FINDINGS.length, dup_ratio: null,
  coverage_gaps: [gap(raw(0x202e), `Opengrep parsed it in part: var x${String.fromCodePoint(0x200b, 0x202e)}y = ;`, [`x${String.fromCodePoint(0xe0041, 0xfe0f)}`]),
    gap(PLAIN, 'Opengrep could not parse it', ['function f( {'])] };

test.beforeEach(async ({ page }) => {
  await page.route(/\/v1\/findings(\?|$)/, (r) => r.fulfill({ json: { findings: FINDINGS } }));
  await page.route(/\/v1\/scans(\?|$)/, (r) => r.fulfill({ json: { scans: [SCAN] } }));
  await page.route(/\/v1\/scans\/1$/, (r) => r.fulfill({ json: SCAN }));
});

test('HR-01 Findings: every hidden rune in a file name shows as \\u{…} in the row and the detail; a plain name as is', async ({ page }) => {
  await signIn(page, '#/findings?status=all');
  const loc = (id: number) => page.locator(`tr[data-id="${id}"] .c-loc .mono:not(.sub) bdi`);
  const dd = (dt: string) => page.locator(`aside.detail dt:text-is("${dt}") + dd`);
  for (const [i, [name, cp]] of RUNES.entries()) await expect(loc(i + 1), name).toHaveText(`${esc(cp)}:1`);
  await expect(loc(100)).toHaveText(`${PLAIN}:1`);
  await page.locator('tr[data-id="2"] .rowbtn').click();
  await expect(dd('Location')).toHaveText(`${esc(0x202e)}:1`);
  await page.locator('tr[data-id="100"] .rowbtn').click();
  await expect(dd('Location')).toHaveText(`${PLAIN}:1`);
  await page.locator('tr[data-id="101"] .rowbtn').click();
  await expect(dd('Found in')).toHaveText('go\\u{202E}mod.sum');
  await expect(dd('Why')).toContainText('go\\u{202E}mod.sum lists this package');
  await page.locator('tr[data-id="102"] .rowbtn').click();
  await expect(dd('Path')).toHaveText('/app/x\\u{202E}yek.crt');
  // no hidden rune reaches the page's text, so nothing can reorder or hide part of a name
  expect(await page.locator('main').evaluate((m) => /(?![\t\n\r])[\p{Cc}\p{Cf}\p{DI}\p{VS}\u2028\u2029]/u.test(m.textContent ?? ''))).toBe(false);
});

test('HR-02 Scan page: the findings table and a coverage gap\'s file, reason and examples show hidden runes as \\u{…}', async ({ page }) => {
  await signIn(page, '#/scans/1');
  await expect(page.locator('.found tbody tr').first()).toBeVisible();
  // the table's 8 rows (its own order): each location as the Findings page shows it
  await expect(page.locator('.found .c-loc bdi')).toHaveCount(8);
  const locs = [...RUNES.map(([, cp]) => `${esc(cp)}:1`), `${PLAIN}:1`, 'x@1.0.0', '/app/x\\u{202E}yek.crt'];
  for (const t of await page.locator('.found .c-loc bdi').allTextContents()) expect(locs).toContain(t);
  const panel = page.getByRole('region', { name: /^Code not checked/ });
  const [rlo, plain] = [panel.locator('li').nth(0), panel.locator('li').nth(1)];
  await expect(rlo.locator('.mono')).toHaveText(esc(0x202e));
  await expect(rlo).toContainText('Opengrep parsed it in part: var x\\u{200B}\\u{202E}y = ;.');
  await expect(rlo).toContainText('x\\u{E0041}\\u{FE0F}');
  await expect(plain.locator('.mono')).toHaveText(PLAIN);
  await expect(plain).toContainText('Opengrep could not parse it.');
  expect(await page.locator('main').evaluate((m) => /(?![\t\n\r])[\p{Cc}\p{Cf}\p{DI}\p{VS}\u2028\u2029]/u.test(m.textContent ?? ''))).toBe(false);
});
