import { test, expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { TOKEN, signIn } from './app-helpers';

// .beriteignore in the app UI: an ignore_file finding's detail (pattern + line, no Restore), the
// Status filter's Ignored rows with their reason, and the scan's "N ignored by .beriteignore" + its gaps. Read-only.
// Isolated stack only. Needs a done scan of BERITE_E2E_IGNORE_FILE_PATH (default qa-ignore-file) holding:
//   .beriteignore  "# …", "fixtures/" (line 2), "**" (over-broad), "[abc" (bad line)
//   fixtures/app.py + src/app.py  the same Bandit findings (B404, B602, B307): fixtures/ ignored, src/ open
// Env: BERITE_API_TOKEN, optional BERITE_E2E_IGNORE_FILE_PATH, BERITE_E2E_OUT (screenshots).
// Run: npx playwright test ui/app-ignore-file --project chromium --no-deps --workers 1
const DIR = process.env.BERITE_E2E_IGNORE_FILE_PATH ?? 'qa-ignore-file';
const OUT = process.env.BERITE_E2E_OUT ?? '';
const auth = { Authorization: `Bearer ${TOKEN}` };

type Scan = { id: number; path: string | null; status: string; ignore_file: { patterns: number; ignored: number; gaps: number } | null };
type Finding = { id: number; file: string; rule_id: string; status: string; ignored_reason: string | null; ignored_note: string | null; last_seen_scan_id: number };

test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

const get = async <T>(page: Page, path: string) => (await (await page.request.get(path, { headers: auth })).json()) as T;
const latest = async (page: Page) => (await get<{ scans: Scan[] }>(page, '/v1/scans?limit=1000')).scans
  .find((s) => s.status === 'done' && (s.path === DIR || !!s.path?.endsWith(`/${DIR}`)));
const fileIgnored = async (page: Page, scan: number) => (await get<{ findings: Finding[] }>(page, '/v1/findings?status=ignored&limit=1000')).findings
  .filter((f) => f.ignored_reason === 'ignore_file' && f.last_seen_scan_id === scan);

const ready = (page: Page) => expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
const noHScroll = async (page: Page) =>
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 'no horizontal scroll').toBeLessThanOrEqual(0);
const WIDTHS = [1280, 360];

/** axe 0 and no horizontal scroll in dark + light at desktop and phone width, with a screenshot of each. */
async function everyLook(page: Page, name: string, check?: () => Promise<void>) {
  for (const width of WIDTHS) {
    await page.setViewportSize({ width, height: 900 });
    for (const colorScheme of ['dark', 'light'] as const) {
      await page.emulateMedia({ colorScheme });
      await check?.();
      await noHScroll(page);
      const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
      expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${name} ${colorScheme} ${width}`).toEqual([]);
      if (OUT) await page.screenshot({ path: `${OUT}/${name}-${colorScheme}-${width}.png`, fullPage: true });
    }
  }
}

test('an ignore_file finding: "ignored by .beriteignore", its pattern and line, no Restore, "Edit .beriteignore to restore it"', async ({ page }) => {
  await page.goto('/app/');
  const scan = await latest(page);
  expect(scan, `a done scan of ${DIR}`).toBeTruthy();
  const f = (await fileIgnored(page, scan!.id)).find((x) => x.rule_id === 'B602');
  expect(f, 'B602 under fixtures/ is ignored by the file').toBeTruthy();
  await signIn(page, `#/findings?status=ignored&f=${f!.id}`);
  await ready(page);
  const detail = page.locator('aside.detail');
  const dd = (dt: string) => detail.locator(`dt:text-is("${dt}") + dd`);
  await everyLook(page, 'ignore-finding', async () => {
    await expect(dd('Status')).toHaveText('ignored by .beriteignore');
    await expect(dd('Pattern')).toHaveText(f!.ignored_note!);
    await expect(dd('Pattern')).toHaveText('fixtures/ (line 2)');
    await expect(detail.locator('dt:text-is("Note")')).toHaveCount(0);
    await expect(detail.getByText('Edit .beriteignore to restore it')).toBeVisible();
    await expect(detail.getByRole('button', { name: /^Restore/ })).toHaveCount(0);
    await expect(detail.getByRole('button', { name: /^Ignore/ })).toHaveCount(0);
  });
});

test('Status = Ignored lists the file-ignored rows with their reason; Open lists only the same code outside fixtures/', async ({ page }) => {
  await signIn(page, `#/findings?status=ignored&repo=${encodeURIComponent(DIR)}`); // repo filter: the list shows 100 rows
  await ready(page);
  const scan = (await latest(page))!;
  const ids = (await fileIgnored(page, scan.id)).map((f) => String(f.id));
  expect(ids.length, 'ignore_file findings in the scan').toBe(scan.ignore_file!.ignored);
  await expect(page.getByLabel('Status')).toHaveValue('ignored');
  for (const id of ids) {
    const row = page.locator(`tr[data-id="${id}"]`);
    await expect(row.locator('.rowbtn')).toHaveAccessibleName(/, ignored by \.beriteignore$/);
    await expect(row.locator('.c-status')).toContainText('ignored');
    await expect(row.locator('.c-status .sub')).toHaveText('.beriteignore');
  }
  await everyLook(page, 'ignored', async () => {
    const row = page.locator(`tr[data-id="${ids[0]}"]`);
    // the reason stays visible on a phone, where the Status column is hidden
    const phone = (page.viewportSize()?.width ?? 0) <= 700;
    await expect(phone ? row.locator('.sub.phone') : row.locator('.c-status .sub')).toBeVisible();
    if (phone) await expect(row.locator('.sub.phone')).toContainText('ignored by .beriteignore');
  });
  await page.getByLabel('Status').selectOption('open');
  await ready(page);
  for (const id of ids) await expect(page.locator(`tr[data-id="${id}"]`)).toHaveCount(0);
  // how many src/ twins are open depends on BERITE_SAST_MIN_SEVERITY, so the API says how many rows to expect
  const srcOpen = (await get<{ findings: Finding[] }>(page, '/v1/findings?status=open&limit=1000')).findings
    .filter((f) => f.file === 'src/app.py' && f.last_seen_scan_id === scan.id).length;
  expect(srcOpen, 'open src/app.py findings in the scan').toBeGreaterThan(0);
  const openNames = await page.locator('.rowbtn').evaluateAll((els) => els.map((e) => e.getAttribute('aria-label') ?? ''));
  // the list is filtered to DIR (repo=), so row names leave out "in <repo>"
  await expect(page).toHaveURL(new RegExp(`repo=${DIR}`));
  expect(openNames.filter((n) => n.includes(`src/app.py`)).length, 'the src/ twins stay open').toBe(srcOpen);
  expect(openNames.some((n) => n.includes('fixtures/app.py')), 'no fixtures/ row is open').toBe(false);
});

test('Scan detail: "N findings ignored by .beriteignore", and its bad + over-broad lines as a coverage gap', async ({ page }) => {
  await page.goto('/app/');
  const scan = (await latest(page))!;
  await signIn(page, `#/scans/${scan.id}`);
  await ready(page);
  const gaps = page.getByRole('region', { name: /^\.beriteignore not fully applied/ });
  await everyLook(page, 'ignore-scan', async () => {
    await expect(page.getByText(`${scan.ignore_file!.ignored} findings ignored by .beriteignore (1 pattern).`)).toBeVisible();
    await expect(gaps.getByRole('heading', { level: 2 })).toHaveText('.beriteignore not fully applied: 2 problems');
    await expect(gaps.locator('li')).toHaveCount(2);
    await expect(gaps).toContainText('These .beriteignore lines could not be read, so they were not applied.');
    await expect(gaps).toContainText('line 4: [abc (unclosed [)');
    await expect(gaps).toContainText('These .beriteignore patterns match half or more of the scanned files, so they were not applied; name the folders or files to ignore instead.');
    await expect(gaps).toContainText('line 3: **');
  });
});
