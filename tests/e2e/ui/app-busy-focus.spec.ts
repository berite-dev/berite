import { test, expect, type Page, type Route } from '@playwright/test';
import { signIn } from './app-helpers';

// A busy Import / Upload VEX button is aria-disabled, not disabled: a disabled button drops keyboard focus to <body>, so
// a keyboard user lost their place and a screen reader said nothing. Focus stays on the button while the request runs,
// and a second Enter sends nothing. Stubbed /v1/scans, /v1/imports, /v1/findings and /v1/vex, held until released.
// Run: npx playwright test ui/app-busy-focus --project chromium --no-deps --workers 1
const T0 = '2026-12-05T08:00:00Z';
const SCAN = { id: 1, path: 'shop', status: 'done', type: 'scan', scanner: 'opengrep', created_at: T0, started_at: T0, finished_at: T0,
  findings: 0, new_findings: 0, fixed_findings: 0, raw_findings: 0, dup_ratio: null, coverage_gaps: null };
const file = (name: string, body: object) => ({ name, mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(body)) });

/** Holds every POST to `url` until release(); counts them. */
async function hold(page: Page, url: RegExp, json: object) {
  let release = () => {};
  const held = new Promise<void>((r) => { release = r; });
  const posts: number[] = [];
  await page.route(url, async (r: Route) => {
    if (r.request().method() !== 'POST') return r.fallback();
    posts.push(posts.length + 1);
    await held;
    await r.fulfill({ json });
  });
  return { posts, release };
}

/** Enter on the focused button, then: still focused and aria-disabled while busy, a second Enter sends nothing. */
async function enterTwice(page: Page, button: string, busy: string, posts: number[], release: () => void) {
  await expect(page.locator(':focus')).toHaveText(button);
  await page.keyboard.press('Enter');
  const b = page.getByRole('button', { name: busy, exact: true });
  await expect.poll(() => posts.length).toBe(1);
  expect(await b.evaluate((el) => el === document.activeElement), 'focus stays on the busy button').toBe(true);
  await expect(b).toHaveAttribute('aria-disabled', 'true'); // a screen reader hears it's unavailable
  await page.keyboard.press('Enter');
  await page.waitForTimeout(300); // a second POST would be routed by now
  expect(posts.length, 'one request').toBe(1);
  release();
  const done = page.getByRole('button', { name: button, exact: true });
  await expect(done).toHaveAttribute('aria-disabled', 'false');
  expect(await done.evaluate((el) => el === document.activeElement), 'focus is still there after the request').toBe(true);
}

test('BF-01 Import SBOM: Tab to Import, Enter; focus stays on it while busy and a second Enter sends nothing', async ({ page }) => {
  await page.route(/\/v1\/scans(\?|$)/, (r) => r.fulfill({ json: { scans: [] } }));
  const { posts, release } = await hold(page, /\/v1\/imports\?/, { id: 7, product: 'shop', components: 3, without_purl: 0 });
  await signIn(page, '#/scans');
  await page.getByRole('group', { name: 'What to scan' }).getByRole('button', { name: 'Import SBOM' }).click();
  await page.getByLabel('SBOM file').setInputFiles(file('shop.cdx.json', { bomFormat: 'CycloneDX', specVersion: '1.5', components: [] }));
  await page.getByLabel('Product').fill('shop');
  await page.keyboard.press('Tab');
  await enterTwice(page, 'Import', 'Importing…', posts, release);
  await expect(page.getByText('Import 7 of shop.cdx.json as shop: 3 components, queued.')).toBeVisible();
});

test('BF-02 Upload VEX: Tab to Upload VEX, Enter; focus stays on it while busy and a second Enter sends nothing', async ({ page }) => {
  await page.route(/\/v1\/scans(\?|$)/, (r) => r.fulfill({ json: { scans: [SCAN] } }));
  await page.route(/\/v1\/scans\/1$/, (r) => r.fulfill({ json: SCAN }));
  await page.route(/\/v1\/findings(\?|$)/, (r) => r.fulfill({ json: { findings: [] } }));
  await page.route(/\/v1\/vex\?/, (r) => (r.request().method() === 'GET' ? r.fulfill({ json: { documents: [] } }) : r.fallback()));
  const { posts, release } = await hold(page, /\/v1\/vex\?/, { statements: 1, matched: 0, ignored: 0, unmatched: 1 });
  await signIn(page, '#/scans/1');
  const panel = page.getByRole('region', { name: /^VEX documents/ });
  await expect(panel.getByText('No documents for this asset yet.')).toBeVisible();
  const pick = panel.getByLabel('VEX file');
  await pick.setInputFiles(file('team.openvex.json', { '@context': 'https://openvex.dev/ns/v0.2.0', statements: [] }));
  await pick.focus();
  await page.keyboard.press('Tab');
  await enterTwice(page, 'Upload VEX', 'Uploading…', posts, release);
  await expect(panel.getByRole('status')).toHaveText('Uploaded team.openvex.json: 1 statement, 0 findings matched, 0 now ignored, 1 matched nothing.');
});
