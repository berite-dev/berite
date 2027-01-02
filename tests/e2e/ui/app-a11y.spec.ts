import { test, expect, type Locator, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { TOKEN, account, signIn, ready } from './app-helpers';
import { contrast } from '../helpers';

// The app UI at /app/: axe WCAG 2.2 AA on every view in dark + light at 1280 and 375 px, the keyboard flow,
// and CSP (`default-src 'self'` from the Go server: no violations, no third-party requests).
// Run alone: BERITE_BASE_URL=http://127.0.0.1:8090 npx playwright test ui/app-a11y --project chromium --no-deps
const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

async function axeViolations(page: Page) {
  const { violations } = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
  return violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`);
}

/** The newest finished scan, so the detail view has real counts and findings. */
async function doneScanId(page: Page, needSbom = true) {
  const res = await page.request.get('/v1/scans?limit=100', { headers: { Authorization: `Bearer ${TOKEN}` } });
  // a relative path = scanned under this server's root, so its SBOM is in this server's blob dir (test runs leave others)
  const scans = (await res.json()).scans;
  const scan = scans.find((s: { status: string; path: string | null; findings: number | null; type?: string }) =>
    s.status === 'done' && s.findings && !!s.path && !s.path.startsWith('/') /* a DAST scan has path null */
    && s.type !== 'import' /* an import has no SBOM */);
  // CI has no scanner images, only an imported SARIF: the scan detail view still renders without an SBOM
  const any = needSbom ? undefined : scans.find((s: { status: string; findings: number | null }) => s.status === 'done' && s.findings);
  return (scan ?? any)?.id as number | undefined;
}

const VIEWS: [string, (page: Page) => Promise<string>][] = [
  ['dashboard', async () => '#/dashboard'],
  ['problems', async () => '#/findings?view=problems'],
  ['findings', async () => '#/findings'],
  ['finding detail', async () => '#/findings?status=all&f='], // f= empty: wide screens open the first row
  ['scans', async () => '#/scans'],
  ['scan detail', async (page) => `#/scans/${await doneScanId(page, false)}`],
  ['network', async () => '#/network'], // the destinations and the Chat panel
  ['my account', async () => '#/account'],
  ['users', async () => '#/users'],
  ['new account', async () => '#/users?open=new'],
  ['log', async () => '#/log'],
];

for (const scheme of ['dark', 'light'] as const) {
  for (const width of [1280, 375]) {
    test(`APP-A11Y sign-in, ${scheme}, ${width}px: axe 0`, async ({ page }) => {
      await page.setViewportSize({ width, height: 860 });
      await page.emulateMedia({ colorScheme: scheme });
      await page.goto('/app/');
      await expect(page.getByLabel('Password')).toBeVisible();
      expect(await axeViolations(page)).toEqual([]);
    });
    for (const [name, route] of VIEWS) {
      test(`APP-A11Y ${name}, ${scheme}, ${width}px: axe 0, no horizontal scroll`, async ({ page }) => {
        await page.setViewportSize({ width, height: 860 });
        await page.emulateMedia({ colorScheme: scheme });
        await signIn(page, await route(page));
        await expect(page.locator('main :is(h1, h2):visible').first()).toBeVisible(); // on a phone an open panel hides the h1
        await ready(page); // loaded
        if (name === 'finding detail' && width < 700) await page.locator('tbody .rowbtn').first().click();
        expect(await axeViolations(page)).toEqual([]);
        const { scroll, client } = await page.evaluate(() => ({
          scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth,
        }));
        expect(scroll).toBeLessThanOrEqual(client);
      });
    }
  }
}

test('APP-KBD keyboard only: sign in → Scans → a scan → Download CycloneDX → Findings → a finding', async ({ page }) => {
  const id = await doneScanId(page);
  test.skip(!id, 'needs a scanned folder with an SBOM (CI has no scanner images)');
  await page.goto('/app/#/findings');
  const tabTo = async (target: Locator, key = 'Tab') => {
    for (let i = 0; i < 80; i++) {
      await page.keyboard.press(key);
      if (await target.evaluate((el) => el === document.activeElement)) {
        const s = await target.evaluate((el) => getComputedStyle(el));
        expect(s.outlineStyle !== 'none' && s.outlineWidth !== '0px', 'focus is visible').toBe(true);
        return;
      }
    }
    throw new Error(`not reachable with Tab: ${target}`);
  };
  const { name, password } = account('admin');
  await expect(page.getByLabel('Name')).toBeFocused();
  await page.keyboard.type(name);
  await tabTo(page.getByLabel('Password'));
  await page.keyboard.type(password);
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { level: 1, name: 'Findings' })).toBeVisible();

  await tabTo(page.getByRole('link', { name: /^Scans( \d+ active)?$/ }), 'Shift+Tab'); // focus starts in main after sign-in
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { level: 1, name: 'Scans' })).toBeVisible();
  await tabTo(page.getByLabel('Directory')); // the main job is reachable
  const link = page.getByRole('link', { name: `Scan ${id}`, exact: true });
  await tabTo(link);
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { level: 1, name: new RegExp(`^Scan ${id} of`) })).toBeVisible();
  await tabTo(page.getByRole('button', { name: 'Download CycloneDX' }));
  const [dl] = await Promise.all([page.waitForEvent('download'), page.keyboard.press('Enter')]);
  expect(dl.suggestedFilename()).toMatch(/\.cdx\.json$/);

  await tabTo(page.getByRole('link', { name: /^Findings( [\d,]+)?$/ }), 'Shift+Tab');
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { level: 1, name: 'Findings' })).toBeVisible();
  await tabTo(page.getByRole('combobox', { name: 'View' })); // the link opens the problems list
  await page.keyboard.type('Every');
  await expect(page).toHaveURL(/view=all/);
  await ready(page);
  const second = page.locator('tbody .rowbtn').nth(1);
  await tabTo(second);
  const title = await second.innerText();
  await page.keyboard.press('Enter');
  await expect(page.locator('#detail-title')).toHaveText(title);
});

// WCAG 2.4.3: on a wide screen the detail comes after the whole table; picking a row moves focus into it.
test('APP-KBD-DETAIL 1440px: a keyboard pick reaches "Ignore…" in 5 Tabs or fewer, Esc returns to the row', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await signIn(page, '#/findings');
  await ready(page);
  const row = page.locator('tbody .rowbtn').first();
  test.skip(!(await row.count()), 'needs a done scan with open findings');
  await row.focus();
  await page.keyboard.press('Enter');
  await expect(page.locator('#detail-title')).toBeFocused();
  const ignore = page.getByRole('button', { name: 'Ignore…' });
  let tabs = 0;
  while (tabs < 5 && !(await ignore.evaluate((el) => el === document.activeElement))) { await page.keyboard.press('Tab'); tabs++; }
  await expect(ignore).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(row).toBeFocused();
});

test('APP-CSP the app runs under the server’s CSP: header set, 0 violations, 0 third-party requests', async ({ page, baseURL }) => {
  const problems: string[] = [];
  page.on('console', (m) => { if (/Content.Security.Policy|Refused to/i.test(m.text())) problems.push(m.text()); });
  page.on('request', (r) => { if (new URL(r.url()).origin !== new URL(baseURL!).origin) problems.push(`third-party ${r.url()}`); });
  const res = await page.goto('/app/');
  expect(res!.headers()['content-security-policy']).toContain("default-src 'self'");
  await page.evaluate(() => document.addEventListener('securitypolicyviolation', (e) => console.error(`Refused to: CSP ${e.violatedDirective}`)));
  await signIn(page, '#/scans');
  await page.getByRole('link', { name: /^Findings( [\d,]+)?$/ }).click();
  await ready(page);
  await page.locator('tbody .rowbtn').first().click();
  expect(problems).toEqual([]);
  expect(await page.locator('style, [style]').count(), 'no inline styles in the DOM').toBe(0);
});

// The selected scan mode needs a cue of 3:1 or more (fill against the group, or its own mark against its fill).
test('Scans: the selected "What to scan" mode stands out at 3:1 in dark and light, wide and phone', async ({ page }) => {
  await signIn(page, '#/scans');
  for (const scheme of ['dark', 'light'] as const) {
    for (const width of [1280, 375]) {
      await page.setViewportSize({ width, height: 860 });
      await page.emulateMedia({ colorScheme: scheme });
      const web = page.getByRole('group', { name: 'What to scan' }).getByRole('button', { name: 'Web app URL' });
      await web.click();
      await page.mouse.move(0, 0); // no hover state
      await expect(web).toHaveAttribute('aria-pressed', 'true');
      const c = await web.evaluate((el) => {
        const bg = (e: Element) => getComputedStyle(e).backgroundColor;
        const other = el.parentElement!.querySelector('[aria-pressed="false"]')!;
        const group = bg(other) === 'rgba(0, 0, 0, 0)' ? bg(el.parentElement!) : bg(other);
        return { on: bg(el), group, mark: getComputedStyle(el).boxShadow.match(/rgba?\([^)]*\)/)?.[0] ?? bg(el) };
      });
      const cue = Math.max(contrast(c.on, c.group), contrast(c.mark, c.on));
      expect(cue, `${scheme} ${width}px: ${JSON.stringify(c)}`).toBeGreaterThanOrEqual(3);
    }
  }
});

// WCAG 1.4.12: a reader's own text spacing makes the scan form wider, and the title beside it must not pay for it.
test('Scans, 1440px with wide text spacing: the title stays one line, and the form goes under it', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await signIn(page, '#/scans');
  await ready(page);
  await page.evaluate(() => {
    const own = new CSSStyleSheet();
    own.replaceSync('* { line-height: 1.5 !important; letter-spacing: 0.12em !important; word-spacing: 0.16em !important; }');
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, own];
  });
  const lines = (sel: string) => page.locator(sel).first().evaluate((el) => el.getBoundingClientRect().height / parseFloat(getComputedStyle(el).lineHeight));
  expect(await lines('main h1')).toBeLessThan(1.5);
  expect(await lines('.title-row .sub'), 'the summary').toBeLessThan(6);
});

// WCAG 1.4.12: with that spacing a mode's name can need two lines, and its button must grow with it instead of cutting it.
test('Scans with wide text spacing: no "What to scan" mode is cut, from wide to phone', async ({ page }) => {
  await signIn(page, '#/scans');
  await ready(page);
  await page.evaluate(() => {
    const own = new CSSStyleSheet();
    own.replaceSync('* { line-height: 1.5 !important; letter-spacing: 0.12em !important; word-spacing: 0.16em !important; }');
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, own];
  });
  const modes = page.getByRole('group', { name: 'What to scan' }).getByRole('button');
  await expect(modes).toHaveCount(8);
  for (const width of [1440, 960, 890, 760, 375, 320]) {
    await page.setViewportSize({ width, height: 860 });
    const cut = await modes.evaluateAll((all) => all.filter((b) => b.scrollHeight > b.clientHeight + 1 || b.scrollWidth > b.clientWidth + 1).map((b) => b.textContent!.trim()));
    expect(cut, `${width}px`).toEqual([]);
  }
});

// WCAG 1.4.12: with that spacing the filter needs a row of its own instead of running under the panel or out of the page.
test('Integrations with wide text spacing: every state filter can be read, with and without a panel', async ({ page }) => {
  await signIn(page, '#/integrations');
  await ready(page);
  await page.evaluate(() => {
    const own = new CSSStyleSheet();
    own.replaceSync('* { line-height: 1.5 !important; letter-spacing: 0.12em !important; word-spacing: 0.16em !important; }');
    document.adoptedStyleSheets = [...document.adoptedStyleSheets, own];
  });
  const filters = page.getByRole('group', { name: 'State', exact: true }).getByRole('button');
  for (const [hash, widths] of [['#/integrations', [1600, 1056, 870, 594, 322]], ['#/integrations?open=gitea', [1600, 1456, 1280, 960]]] as const) {
    await page.evaluate((h) => { location.hash = h; }, hash);
    await expect(page.locator('.ints.with-side')).toHaveCount(hash.includes('open') ? 1 : 0);
    for (const width of widths) {
      await page.setViewportSize({ width, height: 860 });
      const cut = await filters.evaluateAll((all) => all.filter((b) => b.scrollWidth > b.clientWidth + 1 || b.scrollHeight > b.clientHeight + 1 || b.getBoundingClientRect().right > b.closest('.ints-list')!.getBoundingClientRect().right + 1).map((b) => b.textContent!.trim()));
      expect.soft(cut, `${hash} ${width}px`).toEqual([]);
    }
  }
});

// WCAG 2.4.7: the panel covers the page there, so the button behind it must not take the focus.
test('Users, 390px with the form open: "New account" behind it is gone', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 860 });
  await signIn(page, '#/users?open=new');
  await ready(page);
  await expect(page.locator('.side')).toBeVisible();
  await expect(page.locator('#open-new')).toBeHidden();
});
