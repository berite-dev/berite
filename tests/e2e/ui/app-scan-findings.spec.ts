import { test, expect, type Page } from '@playwright/test';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { TOKEN, signIn } from './app-helpers';

// One Scan page view reads only that scan's findings (GET /v1/findings?scan=<id>), plus the ignored list its VEX panel
// counts, never every finding. Seeds a stack with a few thousand findings: one SARIF import of 3,000 results into
// e2e-scan-bulk, then one of 1 result there, so 2,999 turn fixed (only while the stack holds fewer than 3,000), then 3
// results into e2e-scan-page, the scan the page shows.
// Env: BERITE_API_TOKEN, BERITE_SCAN_ROOT (host path of the server's root).
// Run: npx playwright test ui/app-scan-findings --project chromium --no-deps --workers 1
const ROOT = process.env.BERITE_SCAN_ROOT ?? '';
const auth = { Authorization: `Bearer ${TOKEN}` };
test.skip(!TOKEN || !ROOT, 'BERITE_API_TOKEN / BERITE_SCAN_ROOT not set');

const sarif = (tool: string, n: number) => JSON.stringify({ version: '2.1.0', runs: [{
  tool: { driver: { name: tool, rules: [{ id: 'DEMO001', shortDescription: { text: 'Demo issue' } }] } },
  results: Array.from({ length: n }, (_, i) => ({ ruleId: 'DEMO001', level: 'error', message: { text: `Demo issue number ${i} in a generated file` },
    locations: [{ physicalLocation: { artifactLocation: { uri: `src/gen/mod${i}.py` }, region: { startLine: 1 + (i % 50) } } }] })) }] });

/** Imports a SARIF file of n results into ROOT/dir and waits for its scan; the scan id. */
async function importSarif(page: Page, dir: string, tool: string, n: number) {
  mkdirSync(join(ROOT, dir), { recursive: true });
  const r = await page.request.post(`/v1/imports?path=${encodeURIComponent(join(ROOT, dir))}`, {
    headers: { ...auth, 'Content-Type': 'application/sarif+json' }, data: sarif(tool, n) });
  expect(r.status(), await r.text()).toBe(202);
  const { id } = await r.json();
  await expect.poll(async () => (await (await page.request.get(`/v1/scans/${id}`, { headers: auth })).json()).status,
    { timeout: 240_000, intervals: [2_000] }).toBe('done');
  return id as number;
}
async function count(page: Page, q: string) {
  let n = 0;
  for (let before = ''; ;) {
    const p = (await (await page.request.get(`/v1/findings?limit=1000${q}${before}`, { headers: auth })).json()).findings;
    n += p.length;
    if (p.length < 1000) return n;
    before = `&before=${p.at(-1).id}`;
  }
}

test('a Scan page view reads only its scan\'s findings, not every finding', async ({ page }) => {
  test.setTimeout(10 * 60_000);
  // the bulk turns fixed at once (an import fixes its tool's results it no longer has), so the open views other specs
  // check stay small
  if (await count(page, '') < 3000) for (const n of [3000, 1]) await importSarif(page, 'e2e-scan-bulk', 'bulk-checker', n);
  const id = await importSarif(page, 'e2e-scan-page', 'scan-page-checker', 3);
  const total = await count(page, ''), ignored = await count(page, '&status=ignored');

  await signIn(page, '#/scans');
  const seen: Promise<{ q: URLSearchParams; bytes: number; rows: number }>[] = [];
  page.on('response', (r) => {
    const u = new URL(r.url());
    if (u.pathname === '/v1/findings') seen.push(r.body().then((b) => ({ q: u.searchParams, bytes: b.length, rows: JSON.parse(b.toString()).findings.length })));
  });
  await page.goto(`/app/#/scans/${id}`);
  await expect(page.locator('#found-h .count')).toHaveText('3');
  await expect(page.locator('.panel.found tbody tr')).toHaveCount(3);
  const got = await Promise.all(seen);
  const bytes = got.reduce((n, g) => n + g.bytes, 0), rows = got.reduce((n, g) => n + g.rows, 0);
  console.log(`scan page ${id}, ${total} findings on the stack (${ignored} ignored): ${got.length} findings requests, ${bytes} bytes, ${rows} rows: ${got.map((g) => `?${g.q}`).join(' ; ')}`);

  expect(total, 'a stack with a few thousand findings').toBeGreaterThanOrEqual(3000);
  expect(got.filter((g) => g.q.get('scan') !== String(id) && g.q.get('status') !== 'ignored').map((g) => `?${g.q}`), 'no list of every finding').toEqual([]);
  expect(got.filter((g) => g.q.get('scan') === String(id)).map((g) => g.rows), 'this scan\'s findings in one request').toEqual([3]);
  expect(rows, 'rows read: this scan\'s + the ignored ones').toBeLessThanOrEqual(3 + ignored);
});
