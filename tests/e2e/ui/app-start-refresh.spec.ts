import { test, expect, type Page, type Route } from '@playwright/test';
import { signIn, ready } from './app-helpers';

// A scan that started stays started: when the list read right after the POST fails, the page must not say
// "Couldn't start the scan" (a person would start it again). Stubbed /v1: the POST answers 202, every later
// GET /v1/scans answers 500.
// Env: BERITE_API_TOKEN. Run: npx playwright test ui/app-start-refresh --project chromium --no-deps --workers 1
const T0 = '2026-12-14T08:00:00Z';
const REPO = { id: 1, provider: 'github', url: 'https://github.com/acme/app', full_name: 'acme/app', created_at: T0 };

/** /v1/scans: an empty list until the POST, then 500; counts the POSTs and the failed GETs. */
async function api(page: Page) {
  const n = { posts: 0, failed: 0 };
  await page.route(/\/v1\/scans(\?|$)/, (r: Route) => {
    if (r.request().method() === 'POST') { n.posts++; return r.fulfill({ status: 202, json: { id: 9, status: 'queued' } }); }
    if (!n.posts) return r.fulfill({ json: { scans: [] } });
    n.failed++;
    return r.fulfill({ status: 500, body: 'database is down' });
  });
  await page.route(/\/v1\/repos(\?|$)/, (r: Route) => r.fulfill({ json: { repos: [REPO], providers: [{ name: 'github', host: 'github.com', token_set: true, webhook: true }] } }));
  return n;
}

test('Scans: Start scan answered 202, the list read after it fails: queued, no "Couldn\'t start"', async ({ page }) => {
  const n = await api(page);
  await signIn(page, '#/scans');
  await ready(page);
  await page.getByLabel('Directory').fill('shop');
  await page.getByRole('button', { name: 'Start scan' }).click();
  await expect.poll(() => n.failed).toBeGreaterThan(0);
  await expect(page.getByRole('button', { name: 'Start scan' })).toHaveAttribute('aria-disabled', 'false');
  await expect(page.getByText('Scan 9 of shop is queued.')).toBeVisible();
  await expect(page.locator('#scan-start-error')).toHaveText('');
  expect(n.posts).toBe(1);
});

test('Repos: a row\'s Start scan answered 202, the list read after it fails: queued, the form closes', async ({ page }) => {
  const n = await api(page);
  await signIn(page, '#/repos');
  await ready(page);
  await page.locator('#scan-1').click();
  await page.getByRole('form', { name: 'Scan acme/app' }).getByRole('button', { name: 'Start scan' }).click();
  await expect.poll(() => n.failed).toBeGreaterThan(0);
  await expect(page.getByRole('form', { name: 'Scan acme/app' })).toHaveCount(0);
  await expect(page.getByText('Scan 9 of acme/app@HEAD is queued.')).toBeVisible();
  await expect(page.getByText(/Couldn't start/)).toHaveCount(0);
  expect(n.posts).toBe(1);
});
