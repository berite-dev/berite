import { test, expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { TOKEN, signIn } from './app-helpers';

// The app shell and the scan start form: the rail opens and closes from its own button and remembers the choice,
// and each control in the start form is as wide as what it holds.
// Run alone: BERITE_BASE_URL=http://127.0.0.1:8090 npx playwright test ui/app-shell --project chromium --no-deps
test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
const MODES = ['Directory', 'Web app URL', 'Container image', 'Repository', 'Cloud account', 'Kubernetes cluster', 'Import SARIF', 'Import SBOM'];
// a closed select keeps this much beside its text for the arrow; an option in a group is indented in the list
const ARROW = 24;
const GROUP_INDENT = 16;

const box = async (page: Page, selector: string) => (await page.locator(selector).boundingBox())!;

test('the rail opens and closes from its toggle, shows its labels when open and keeps the choice after a reload', async ({ page }) => {
  await page.setViewportSize({ width: 1100, height: 800 });
  await page.emulateMedia({ reducedMotion: 'reduce' }); // no width animation, so boxes are final at once
  await signIn(page);
  const rail = page.getByRole('navigation', { name: 'Main' });
  const label = rail.getByRole('link', { name: 'Scans' }).locator('span');
  const open = rail.getByRole('button', { name: 'Open menu' });
  const close = rail.getByRole('button', { name: 'Fold menu' });

  // closed by default in a window this narrow: the 56px icon rail, labels only for screen readers
  await expect(open).toHaveAttribute('aria-expanded', 'false');
  await expect(open).toHaveAttribute('aria-controls', (await rail.getAttribute('id'))!);
  expect((await box(page, 'nav.rail')).width).toBe(56);
  expect((await label.boundingBox())!.width).toBeLessThanOrEqual(1);
  const closedX = (await box(page, '#main')).x;
  expect(await page.locator('.shell').evaluate((e) => getComputedStyle(e).transitionDuration)).toBe('0s');

  // by keyboard (Tab from Sign out), with a visible focus ring
  await rail.getByRole('button', { name: 'Sign out' }).focus();
  await page.keyboard.press('Tab');
  await expect(open).toBeFocused();
  expect(await open.evaluate((e) => getComputedStyle(e).outlineStyle)).not.toBe('none');
  await page.keyboard.press('Enter');
  await expect(close).toHaveAttribute('aria-expanded', 'true');
  await expect(close).toBeFocused();
  for (const name of ['Dashboard', 'Findings', 'Scans', 'Repositories', 'Network', 'Sign out', 'Fold menu']) {
    const span = rail.getByRole(name === 'Sign out' || name === 'Fold menu' ? 'button' : 'link', { name }).locator('span');
    expect((await span.boundingBox())!.width, `${name} label shown`).toBeGreaterThan(20);
  }
  // the canvas moves beside the open rail, never under it
  const railBox = await box(page, 'nav.rail');
  expect((await box(page, '#main')).x).toBeGreaterThanOrEqual(railBox.x + railBox.width);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(1100);

  // the choice survives a reload, and so does closing it again
  await page.reload();
  await expect(close).toHaveAttribute('aria-expanded', 'true');
  expect((await label.boundingBox())!.width).toBeGreaterThan(20);
  await close.click();
  await expect(open).toHaveAttribute('aria-expanded', 'false');
  await page.reload();
  await expect(open).toHaveAttribute('aria-expanded', 'false');
  expect((await box(page, '#main')).x).toBe(closedX);
  expect(await page.evaluate(() => localStorage.getItem('berite.rail'))).toBe('closed');
});

test('on a phone the menu is a bottom bar, even when it was left open; the toggle is hidden', async ({ page }) => {
  await page.setViewportSize({ width: 1100, height: 800 });
  await signIn(page);
  await page.getByRole('button', { name: 'Open menu' }).click();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.getByRole('button', { name: 'Fold menu' })).toBeHidden();
  const bar = await box(page, 'nav.tabs');
  expect(bar.height).toBe(56);
  expect(bar.y + bar.height).toBe(844);
  expect(bar.width).toBe(390);
  await page.getByRole('button', { name: 'More' }).click(); // the whole menu has no toggle either
  await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible();
  await expect(page.getByRole('button', { name: /^(Fold|Open) menu$/ })).toHaveCount(0);
});

for (const scheme of ['dark', 'light'] as const) {
  test(`the open rail, ${scheme}: axe 0`, async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 860 });
    await page.emulateMedia({ colorScheme: scheme, reducedMotion: 'reduce' });
    await signIn(page, '#/scans');
    await page.getByRole('button', { name: 'Open menu' }).click();
    await expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
    const { violations } = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`)).toEqual([]);
  });
}

test('the scans title row fits from 1440 px down to an 800 px canvas, rail open or closed', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.setViewportSize({ width: 1440, height: 800 });
  await page.addInitScript(() => localStorage.setItem('berite.rail', 'closed')); // this wide, it would start open
  await signIn(page, '#/scans');
  for (const open of [false, true]) {
    if (open) await page.getByRole('button', { name: 'Open menu' }).click();
    // 856 and 1032: an 800 px canvas with the rail closed and open; 1201: the first width with the form beside the title
    for (const width of [1440, 1280, 1201, 1101, 1032, 984, 856]) {
      await page.setViewportSize({ width, height: 800 });
      const m = await page.evaluate(() => ({
        scroll: document.documentElement.scrollWidth,
        seg: document.querySelector('.start .seg')!.getBoundingClientRect().right,
        main: document.querySelector('#main')!.getBoundingClientRect().right,
      }));
      expect(m.scroll, `${width}px, rail ${open ? 'open' : 'closed'}`).toBeLessThanOrEqual(width);
      expect(m.seg, `${width}px, rail ${open ? 'open' : 'closed'}: the mode row inside the canvas`).toBeLessThanOrEqual(m.main - 32 + 0.5); // 32: the canvas padding
    }
  }
});

test('each scan mode at 1100 px: the button fits its label, a select its longest option, and nothing moves between modes', async ({ page }) => {
  await page.setViewportSize({ width: 1100, height: 800 });
  await signIn(page, '#/scans');
  const starts = new Set<number>();
  for (const mode of MODES) {
    await page.getByRole('group', { name: 'What to scan' }).getByRole('button', { name: mode }).click();
    const m = await page.locator('form.start').evaluate((f, indent) => {
      const ctx = document.createElement('canvas').getContext('2d')!;
      const text = (el: Element, s: string) => {
        const cs = getComputedStyle(el);
        ctx.font = `${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`;
        return ctx.measureText(s).width;
      };
      const edges = (el: Element) => {
        const cs = getComputedStyle(el);
        return ['paddingLeft', 'paddingRight', 'borderLeftWidth', 'borderRightWidth'].reduce((n, k) => n + parseFloat(cs[k as 'paddingLeft']), 0);
      };
      const btn = f.querySelector('button[type="submit"]');
      const r = (el: Element | null) => el?.getBoundingClientRect();
      return {
        button: btn && { width: r(btn)!.width, fits: text(btn, btn.textContent!.trim()) + edges(btn) },
        selects: [...f.querySelectorAll('select')].map((s) => ({
          id: s.id, width: r(s)!.width,
          fits: Math.max(...[...s.options].map((o) => text(s, o.text) + (o.parentElement!.tagName === 'OPTGROUP' ? indent : 0))) + edges(s),
        })),
        inputs: [...f.querySelectorAll('input.input')].map((i) => r(i)!.width),
        first: r(f.querySelector('.input, .select, .file'))?.x,
        hint: r(f.querySelector('.hint')), form: r(f),
        scroll: document.documentElement.scrollWidth,
      };
    }, GROUP_INDENT);
    if (m.button) expect(m.button.width, `${mode}: Start scan button`).toBeLessThanOrEqual(m.button.fits + 2);
    for (const s of m.selects) expect(s.width, `${mode}: select #${s.id}`).toBeLessThanOrEqual(s.fits + ARROW);
    for (const w of m.inputs) expect(w, `${mode}: a text field fits a typical value`).toBeGreaterThanOrEqual(260);
    // the hint wraps under the controls, inside the form
    expect(m.hint!.x, `${mode}: hint`).toBeGreaterThanOrEqual(m.form!.x);
    expect(m.hint!.right, `${mode}: hint`).toBeLessThanOrEqual(m.form!.right + 0.5);
    expect(m.scroll).toBeLessThanOrEqual(1100);
    if (m.first !== undefined) starts.add(Math.round(m.first));
  }
  expect([...starts], 'the first control starts at one x in every mode').toHaveLength(1);
});

// beside the open menu a window just over the phone's 700 px leaves the form less room than on a phone
test('each scan form fits its page at 720, 768 and 815 px, menu open and folded: no sideways scrolling', async ({ page }) => {
  const repo = { id: 1, provider: 'github', url: 'https://github.com/acme/app', full_name: 'acme/app', created_at: '2026-12-01T08:00:00Z' };
  await page.route(/\/v1\/repos(\?|$)/, (r) => r.fulfill({ json: { repos: [repo], providers: [], worker: 'running' } }));
  const queued = { id: 8, path: 'sbom://payments-gateway', status: 'queued', type: 'sbom', scanner: 'grype,osv-scanner,grant', created_at: '2026-12-01T08:00:00Z', // its text and its bar take room from the other columns
    sbom: { format: 'CycloneDX', product: 'payments-gateway', version: '2.4.1', components: 5, spec_version: '1.6', without_purl: 1 } };
  await page.route(/\/v1\/scans(\?|$)/, (r) => r.fulfill({ json: { scans: [queued] } }));
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.setViewportSize({ width: 768, height: 800 });
  await signIn(page, '#/scans');
  for (const open of [false, true]) {
    if (open) await page.getByRole('button', { name: 'Open menu' }).click();
    for (const mode of MODES) {
      await page.getByRole('group', { name: 'What to scan' }).getByRole('button', { name: mode }).click();
      for (const width of [720, 768, 815]) {
        await page.setViewportSize({ width, height: 800 });
        const m = await page.evaluate(() => {
          const right = (s: string) => Math.max(...[...document.querySelectorAll(s)].map((e) => e.getBoundingClientRect().right));
          return { scroll: document.documentElement.scrollWidth, controls: right('form.start :is(input, select, button, p, .seg)'), main: right('#main'),
            cut: [...document.querySelectorAll('form.start .seg button, table.scans th')].filter((e) => e.scrollHeight > e.clientHeight + 1 || e.scrollWidth > e.clientWidth + 1).map((e) => e.textContent) };
        });
        const what = `${mode}, ${width}px, menu ${open ? 'open' : 'folded'}`;
        expect.soft(m.scroll, what).toBeLessThanOrEqual(width);
        expect.soft(m.controls, `${what}: inside the page`).toBeLessThanOrEqual(m.main - 32 + 0.5); // 32: the canvas padding
        expect.soft(m.cut, `${what}: no label is cut`).toEqual([]);
      }
    }
  }
});

// the theme switch: no attribute follows the system; data-theme="light|dark" forces one, kept in localStorage
const BG = { light: 'rgb(243, 246, 251)', dark: 'rgb(10, 16, 32)' };
const look = (page: Page) => page.evaluate(() => ({
  bg: getComputedStyle(document.body).backgroundColor,
  scheme: getComputedStyle(document.documentElement).colorScheme,
  theme: document.documentElement.dataset.theme ?? null,
}));
const forceTheme = (page: Page, theme: string) => page.addInitScript((t) => localStorage.setItem('berite.theme', t), theme);

test('the theme switch cycles system, light and dark by keyboard and keeps the choice after a reload', async ({ page }) => {
  await page.setViewportSize({ width: 1100, height: 800 });
  await page.emulateMedia({ colorScheme: 'dark', reducedMotion: 'reduce' }); // the rail opens at once, so label boxes are final
  await signIn(page);
  const rail = page.getByRole('navigation', { name: 'Main' });
  const sw = rail.getByRole('button', { name: /^Theme: / });

  // System by default: no attribute, today's look
  await expect(sw).toHaveAccessibleName('Theme: System. Switch to light theme');
  expect(await look(page)).toEqual({ bg: BG.dark, scheme: 'light dark', theme: null });

  // by keyboard, right after Docs, with a focus ring; it sits above Sign out
  await rail.getByRole('link', { name: 'Docs' }).focus();
  await page.keyboard.press('Tab');
  await expect(sw).toBeFocused();
  expect(await sw.evaluate((e) => getComputedStyle(e).outlineStyle)).not.toBe('none');
  expect((await sw.boundingBox())!.y).toBeLessThan((await rail.getByRole('button', { name: 'Sign out' }).boundingBox())!.y);

  await page.keyboard.press('Enter');
  await expect(sw).toHaveAccessibleName('Theme: Light. Switch to dark theme');
  expect(await look(page)).toEqual({ bg: BG.light, scheme: 'light', theme: 'light' });
  await page.keyboard.press('Enter');
  await expect(sw).toHaveAccessibleName('Theme: Dark. Switch to system theme');
  expect(await look(page)).toEqual({ bg: BG.dark, scheme: 'dark', theme: 'dark' });
  await page.keyboard.press('Enter');
  await expect(sw).toHaveAccessibleName('Theme: System. Switch to light theme');
  expect(await look(page)).toEqual({ bg: BG.dark, scheme: 'light dark', theme: null });

  // the open rail shows the choice as a label
  await rail.getByRole('button', { name: 'Open menu' }).click();
  await expect(sw.locator('span')).toHaveText('Theme: System');
  expect((await sw.locator('span').boundingBox())!.width).toBeGreaterThan(20);

  // the choice survives a reload, and so does going back to System
  await sw.click();
  await page.reload();
  await expect(sw).toHaveAccessibleName('Theme: Light. Switch to dark theme');
  expect(await look(page)).toEqual({ bg: BG.light, scheme: 'light', theme: 'light' });
  expect(await page.evaluate(() => localStorage.getItem('berite.theme'))).toBe('light');
  await sw.click();
  await sw.click();
  await page.reload();
  expect(await look(page)).toEqual({ bg: BG.dark, scheme: 'light dark', theme: null });
  expect(await page.evaluate(() => document.cookie)).toBe('');
});

for (const [system, forced] of [['dark', 'light'], ['light', 'dark']] as const) {
  test(`with the system ${system}, the choice ${forced} wins, also in the browser's theme colour`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: system });
    await signIn(page);
    expect(await look(page)).toEqual({ bg: BG[system], scheme: 'light dark', theme: null });
    await forceTheme(page, forced);
    await page.reload();
    expect(await look(page)).toEqual({ bg: BG[forced], scheme: forced, theme: forced });
    expect(await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--rule').trim()))
      .toBe(forced === 'light' ? '#e2e7f0' : '#1b2640'); // app.css' own light-dark pair follows too
    // the menu is dark in both themes, so the brand mark keeps the dark theme's blue
    expect(await page.locator('.mark svg').evaluate((e) => getComputedStyle(e).fill)).toBe('rgb(110, 168, 255)');
    expect(await page.locator('meta[name="color-scheme"]').getAttribute('content')).toBe(forced);
    expect(await page.evaluate(() => [...document.querySelectorAll('meta[name="theme-color"]')]
      .filter((m) => matchMedia((m as HTMLMetaElement).media).matches).map((m) => (m as HTMLMetaElement).content)))
      .toEqual([forced === 'light' ? '#f3f6fb' : '#0a1020']);
  });
}

test('a stored theme is on the first frame, even when the app script is slow', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'dark' });
  await signIn(page);
  await forceTheme(page, 'light');
  // record every frame from the very first one; the script arrives 600 ms late
  await page.addInitScript(() => {
    const w = window as unknown as { frames_: string[] };
    w.frames_ = [];
    const tick = () => {
      w.frames_.push(document.body ? getComputedStyle(document.body).backgroundColor : 'none');
      if (w.frames_.length < 30) requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  });
  await page.route('**/app/assets/*.js', async (r) => { await new Promise((ok) => setTimeout(ok, 600)); await r.continue(); });
  await page.reload();
  await expect.poll(() => page.evaluate(() => (window as unknown as { frames_: string[] }).frames_.length)).toBe(30);
  expect(new Set(await page.evaluate(() => (window as unknown as { frames_: string[] }).frames_))).toEqual(new Set([BG.light]));
});

test('on a phone the theme switch is in the whole menu, between Docs and Sign out, and every label of the bar fits down to 320 px', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.emulateMedia({ colorScheme: 'dark' });
  await signIn(page);
  const nav = page.getByRole('navigation', { name: 'Main' });
  const sw = nav.getByRole('button', { name: /^Theme: / });
  await nav.getByRole('button', { name: 'More' }).click();
  const b = (await sw.boundingBox())!;
  expect(b.width).toBeGreaterThanOrEqual(44);
  expect(b.height).toBeGreaterThanOrEqual(44);
  expect(b.y).toBeGreaterThan((await nav.getByRole('link', { name: 'Docs' }).boundingBox())!.y);
  expect(b.y).toBeLessThan((await nav.getByRole('button', { name: 'Sign out' }).boundingBox())!.y);
  await sw.click();
  expect(await look(page)).toEqual({ bg: BG.light, scheme: 'light', theme: 'light' });
  await expect(sw).toHaveAccessibleName('Theme: Light. Switch to dark theme');
  await nav.getByRole('button', { name: 'Close menu' }).click();
  for (const width of [390, 360, 320]) {
    await page.setViewportSize({ width, height: 844 });
    const m = await page.evaluate(() => ({
      page: document.documentElement.scrollWidth,
      items: document.querySelectorAll('nav.tabs span').length,
      cut: [...document.querySelectorAll('nav.tabs span')].filter((s) => s.scrollWidth > s.parentElement!.clientWidth || s.getBoundingClientRect().right > innerWidth).map((s) => s.textContent),
    }));
    expect(m.page, `${width}px`).toBeLessThanOrEqual(width);
    expect(m.items).toBe(5);
    expect(m.cut, `${width}px: labels wider than their item`).toEqual([]);
  }
  await nav.getByRole('button', { name: 'More' }).click();
  await sw.click();
  await expect(sw).toHaveAccessibleName('Theme: Dark. Switch to system theme');
});

for (const theme of ['light', 'dark'] as const) {
  for (const [screen, hash] of [['findings', '#/findings'], ['scans', '#/scans']]) {
    test(`axe 0 on ${screen}, forced ${theme} under the opposite system theme`, async ({ page }) => {
      await page.setViewportSize({ width: 1280, height: 860 });
      await page.emulateMedia({ colorScheme: theme === 'light' ? 'dark' : 'light', reducedMotion: 'reduce' });
      await forceTheme(page, theme);
      await signIn(page, hash);
      await expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
      expect((await look(page)).bg).toBe(BG[theme]);
      const { violations } = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
      expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`)).toEqual([]);
    });
  }
}

// ---- the menu itself, on a stubbed /v1, so its numbers are known ----
const COUNTS = { open: 1047, kinds: { dependency: 1000, sast: 21, secret: 12, iac: 8, cloud: 6 } };
/** Answers /v1; a number in `answers` is an error status, a function may wait. Returns what was asked for. */
async function stub(page: Page, answers: Record<string, any> = {}) {
  const asked: string[] = [], now = new Date().toISOString();
  const all: Record<string, any> = {
    '/v1/findings/counts': COUNTS, '/v1/repos': { repos: [{ id: 1, provider: 'github', url: 'https://github.com/acme/a', full_name: 'acme/a' }], providers: [] },
    '/v1/scans': { scans: [{ id: 3, path: 'c', status: 'queued', created_at: now }, { id: 2, path: 'b', status: 'running', created_at: now, started_at: now }, { id: 1, path: 'a', status: 'done', created_at: now }] },
    '/v1/taiga': { enabled: true, host: 'taiga.example.org', token_set: true, projects: [], refreshed_at: now, error: 'taiga_auth', message: null },
    '/v1/openproject': { enabled: false }, '/v1/chat': { server: null }, '/v1/outbound': { destinations: [] }, '/v1/meta': { ai: { enabled: false }, mcp: { enabled: false } }, '/v1/findings': { findings: [] },
    '/v1/findings/groups': { total: { groups: 0, places: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 }, pr_copies: 0, assets: [], groups: [] }, ...answers };
  await page.route(/\/(v1|readyz)\b/, async (r) => {
    const { pathname } = new URL(r.request().url());
    asked.push(pathname);
    const a = typeof all[pathname] === 'function' ? await all[pathname]() : all[pathname];
    await (typeof a === 'number' ? r.fulfill({ status: a, json: { error: 'internal error' } }) : r.fulfill({ json: a ?? {} })).catch(() => {}); // the page may be gone by then
  });
  return asked;
}
async function start(page: Page, hash = '#/network', rail = '') {
  await page.addInitScript(([t, r]) => { sessionStorage.setItem('berite.token', t); if (r) localStorage.setItem('berite.rail', r); }, [TOKEN, rail]);
  await page.goto(`/app/${hash}`);
  await expect(page.locator('main h1')).toBeVisible();
}
const main = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const entry = (page: Page, name: string) => main(page).locator('.nav').filter({ has: page.getByText(name, { exact: true }) });
/** The number an entry shows; '' for none. */
const number = async (page: Page, name: string) => (await entry(page, name).locator('small').allInnerTexts()).join('').trim();

test('the menu: its groups in order, the numbers of the API, and one current page', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await stub(page);
  await start(page);
  await expect(main(page).locator('.nav > span')).toHaveText(['Dashboard', 'Findings', 'Scans', 'Repositories', 'Network', 'Dependencies', 'Code', 'Secrets', 'IaC', 'Cloud', 'DAST', 'Licenses', 'Crypto', 'Integrations', 'Docs', 'Theme: System', 'Sign out', 'Fold menu']);
  await expect(main(page).getByRole('list', { name: 'Findings by kind' }).getByRole('link')).toHaveCount(8);
  await expect(main(page).getByRole('list', { name: 'Settings' }).getByRole('link')).toHaveAccessibleName('Integrations 1 needs attention');
  await expect(entry(page, 'Findings')).toHaveAccessibleName('Findings 1,047');
  expect(Object.fromEntries(await Promise.all(['Findings', 'Scans', 'Repositories', 'Network', 'Dependencies', 'Code', 'Secrets', 'IaC', 'Cloud', 'DAST', 'Crypto'].map(async (n) => [n, await number(page, n)]))))
    .toEqual({ Findings: '1,047', Scans: '2 active', Repositories: '1', Network: '', Dependencies: '1,000', Code: '21', Secrets: '12', IaC: '8', Cloud: '6', DAST: '', Crypto: '' });
  await expect(main(page).locator('[aria-current]')).toHaveText(/Network/);
  await expect(entry(page, 'Docs')).toHaveAttribute('href', '/docs/');
  // a kind opens today's page with its real filter, and only that entry is the current one
  await entry(page, 'Secrets').click();
  await expect(page).toHaveURL(/#\/findings\?kind=secret$/);
  await expect(main(page).locator('[aria-current]')).toHaveText(/Secrets/);
  await entry(page, 'Findings').click();
  await expect(page).toHaveURL(/#\/findings$/);
  await expect(main(page).locator('[aria-current]')).toHaveText(/Findings/);
  await entry(page, 'Fold menu').click();
  await page.goto('/app/#/findings?kind=secret&status=all'); // a saved link; folded, the kinds stay
  await expect(main(page).locator('[aria-current]')).toHaveText(/Secrets/);
});

test('a number that is not known is not shown, and never as 0', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const answers: Record<string, any> = { '/v1/findings/counts': 500, '/v1/repos': 500, '/v1/scans': 500, '/v1/taiga': 500 };
  for (const [what, counts] of [['a failed call', 500], ['no such call', 404], ['no fields', {}], ['no kinds', { open: null }], ['not a number', { open: '5', kinds: { secret: null } }]] as const) {
    await page.unrouteAll();
    await stub(page, { ...answers, '/v1/findings/counts': counts });
    await page.goto('about:blank');
    await start(page, '#/network', 'open');
    await page.waitForLoadState('networkidle');
    await expect(main(page).locator('small'), what).toHaveCount(0);
  }
  // the numbers it had go away when a later call fails
  await page.unrouteAll();
  const counts = [COUNTS, 500];
  await stub(page, { '/v1/findings/counts': () => counts.shift() });
  await page.goto('about:blank');
  await start(page);
  await expect(entry(page, 'Findings').locator('small')).toHaveText('1,047');
  await entry(page, 'Scans').click();
  await expect(entry(page, 'Findings').locator('small')).toHaveCount(0);
});

test('one counts call per page and per kind, one at a time, none for a filter, and no page waits for it', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  let release = (_: unknown) => {};
  const asked = await stub(page, { '/v1/findings/counts': () => new Promise((r) => { release = r; }) });
  const calls = () => asked.filter((p) => p === '/v1/findings/counts').length;
  await start(page, '#/findings');
  await expect(page.locator('.skel'), 'the list is there while the numbers are not').toHaveCount(0);
  await expect(entry(page, 'Findings').locator('small')).toHaveCount(0);
  await expect.poll(calls).toBe(1);
  // whatever is clicked while a call is under way is one more call after it
  await entry(page, 'Secrets').click();
  await entry(page, 'Code').click();
  await expect(page).toHaveURL(/kind=sast/);
  await page.waitForTimeout(300);
  expect(calls()).toBe(1);
  release(COUNTS);
  await expect(entry(page, 'Findings').locator('small')).toHaveText('1,047');
  const next = async (n: number) => { // exactly n calls, and the last one answered
    await expect.poll(calls).toBe(n);
    release(COUNTS);
    await page.waitForTimeout(300);
    expect(calls()).toBe(n);
  };
  await next(2);
  await entry(page, 'Secrets').click();
  await next(3);
  await page.getByRole('combobox', { name: 'Status' }).selectOption('ignored');
  await expect(page).toHaveURL(/status=ignored/);
  await next(3);
  await entry(page, 'Network').click();
  await next(4);
});

test('when a scan ends, the numbers load again on the page that is open, and then the menu asks no more', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  const now = new Date().toISOString();
  let ended = false;
  const asked = await stub(page, {
    '/v1/scans': () => ({ scans: [{ id: 2, path: 'b', status: ended ? 'done' : 'running', created_at: now, started_at: now, finished_at: ended ? now : null }] }),
    '/v1/findings/counts': () => (ended ? { open: 1050, kinds: { ...COUNTS.kinds, sast: 24 } } : COUNTS),
  });
  await start(page, '#/findings');
  await expect(entry(page, 'Scans').locator('small')).toHaveText('1 active');
  await expect(entry(page, 'Code').locator('small')).toHaveText('21');
  ended = true;
  await expect(entry(page, 'Code').locator('small')).toHaveText('24', { timeout: 15_000 });
  await expect(entry(page, 'Findings').locator('small')).toHaveText('1,050');
  await expect(entry(page, 'Scans').locator('small')).toHaveCount(0);
  const n = asked.length;
  await page.waitForTimeout(7_000);
  expect(asked.slice(n)).toEqual([]);
});

test('folded: each entry keeps its name, and shows it beside the bar for the mouse and for the keyboard', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await stub(page);
  await start(page, '#/network', 'closed');
  await expect(main(page).getByRole('link')).toHaveCount(16); // Berite, five pages, eight kinds, Integrations, Docs
  const names = ['Dashboard', 'Findings', 'Scans', 'Repositories', 'Network', 'Dependencies', 'Code', 'Secrets', 'IaC', 'Cloud', 'DAST', 'Licenses', 'Crypto', 'Integrations', 'Docs', 'Theme: System', 'Sign out', 'Open menu'];
  const tip = page.locator('.tip');
  for (const name of names) {
    await entry(page, name).hover();
    await expect(tip).toHaveText(name);
    const [t, e] = [(await tip.boundingBox())!, (await entry(page, name).boundingBox())!];
    expect(Math.abs(t.y + t.height / 2 - e.y - e.height / 2), `${name}: level with its icon`).toBeLessThanOrEqual(1.5);
    expect(t.x).toBeGreaterThanOrEqual(56);
  }
  await expect(tip).toBeVisible();
  await tip.hover(); // WCAG 1.4.13: the pointer can move onto it
  await expect(tip).toHaveText('Open menu');
  await page.mouse.move(700, 400);
  await expect(tip).toHaveCount(0);
  await page.locator('.mark').focus();
  for (const name of names) {
    await page.keyboard.press('Tab');
    await expect(entry(page, name)).toBeFocused();
    await expect(tip).toHaveText(name);
  }
  await page.keyboard.press('Escape');
  await expect(tip).toHaveCount(0);
  await expect(entry(page, 'Open menu')).toBeFocused();
  await expect(entry(page, 'Integrations')).toHaveAccessibleName('Integrations 1 needs attention');
  await expect(entry(page, 'Integrations').locator('.glyph')).toBeVisible();
  await page.keyboard.press('Enter');
  await expect(entry(page, 'Fold menu')).toBeFocused();
  await entry(page, 'Scans').hover();
  await expect(tip, 'open, the labels are there').toHaveCount(0);
});

test('no icon moves when the menu folds or opens', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await stub(page);
  await start(page, '#/network', 'open');
  await expect(entry(page, 'Integrations')).toContainText('needs attention');
  const icons = () => page.locator('.rail .nav > svg').evaluateAll((l) => l.map((e) => { const { x, y } = e.getBoundingClientRect(); return [x, y]; }));
  const open = await icons();
  expect(open).toHaveLength(18);
  await entry(page, 'Fold menu').click();
  await expect(entry(page, 'Open menu')).toBeVisible();
  expect(await icons()).toEqual(open);
});

test('folded, every icon fits a small laptop without scrolling', async ({ page }) => {
  await page.setViewportSize({ width: 1366, height: 650 });
  await stub(page);
  await start(page, '#/network', 'closed');
  await expect(entry(page, 'Crypto').locator('svg')).toBeVisible();
  for (const height of [650, 729, 730]) { // 730: from here on the groups are as far apart as in the open menu
    await page.setViewportSize({ width: 1366, height });
    expect(await page.locator('.rail-list').evaluate((e) => e.scrollHeight - e.clientHeight), `${height}px`).toBe(0);
  }
});

test('in a low window the menu scrolls by itself, never the page, and Tab brings each entry into sight', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 420 });
  await stub(page);
  await start(page, '#/network', 'open');
  await page.waitForLoadState('networkidle');
  const list = page.locator('.rail-list');
  expect(await list.evaluate((e) => e.scrollHeight > e.clientHeight)).toBe(true);
  await list.hover();
  await page.mouse.wheel(0, 2000);
  await expect(entry(page, 'Integrations')).toBeInViewport({ ratio: 1 });
  await page.mouse.wheel(0, 2000); // at its end, the wheel does not go on to the page
  await page.waitForTimeout(200);
  expect(await page.evaluate(() => scrollY)).toBe(0);
  const bar = await box(page, 'nav.rail');
  expect(bar).toMatchObject({ y: 0, height: 420 });
  await page.locator('.mark').focus();
  for (const name of ['Dashboard', 'Findings', 'Scans', 'Repositories', 'Network', 'Dependencies', 'Code', 'Secrets', 'IaC', 'Cloud', 'DAST', 'Licenses', 'Crypto', 'Integrations', 'Docs', 'Theme: System', 'Sign out', 'Fold menu']) {
    await page.keyboard.press('Tab');
    if (await list.evaluate((e) => e === document.activeElement)) await page.keyboard.press('Tab'); // Firefox stops at a scrolling box
    await expect(entry(page, name)).toBeFocused();
    await expect(entry(page, name)).toBeInViewport({ ratio: 1 });
  }
  expect(await page.evaluate(() => scrollY)).toBe(0);
});

test('the phone: a bar with five entries; More opens the whole menu, which holds the focus until it closes', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await stub(page);
  await start(page, '#/scans');
  await expect(main(page).locator('span')).toHaveText(['Dashboard', 'Findings', 'Scans', 'Repositories', 'More']);
  await expect(main(page).locator('[aria-current]')).toHaveText('Scans');
  const more = main(page).getByRole('button', { name: 'More' });
  await more.press('Enter');
  const close = main(page).getByRole('button', { name: 'Close menu' });
  await expect(close).toBeFocused();
  await expect(page.locator('main')).toHaveJSProperty('inert', true);
  for (const name of ['Network', 'Licenses', 'Integrations', 'Docs', 'Sign out']) expect((await entry(page, name).boundingBox())!.height, name).toBeGreaterThanOrEqual(44);
  expect(await number(page, 'Dependencies')).toBe('1,000');
  await page.keyboard.press('Escape');
  await expect(more).toBeFocused();
  await more.click();
  await close.click();
  await expect(more).toBeFocused();
  await more.click();
  await entry(page, 'Scans').click(); // the page it is on
  await expect(close).toHaveCount(0);
  await expect(page.locator('main')).toBeFocused();
  await more.click();
  await entry(page, 'Secrets').click();
  await expect(page).toHaveURL(/kind=secret/);
  await expect(page.locator('main')).toBeFocused();
  await expect(page.locator('main')).toHaveJSProperty('inert', false);
  await more.click();
  await page.goBack();
  await expect(close).toHaveCount(0);
});

test('it starts open where a list and its detail still fit beside it, and folded in a narrower window', async ({ page }) => {
  await stub(page);
  for (const [width, state] of [[1300, 'Fold menu'], [1299, 'Open menu']] as const) {
    await page.setViewportSize({ width, height: 800 });
    await page.goto('about:blank');
    await start(page);
    await expect(main(page).getByRole('button', { name: state })).toBeVisible();
  }
});

test('the dark bar in both themes, open, folded and on the phone: axe 0, readable labels, 24 px targets, no style in the page', async ({ page }) => {
  test.setTimeout(120_000);
  await stub(page);
  for (const [what, width, rail] of [['open', 1440, 'open'], ['folded', 1440, 'closed'], ['phone', 390, ''], ['whole menu', 390, '']] as const) {
    await page.setViewportSize({ width, height: 844 });
    for (const colorScheme of ['light', 'dark'] as const) {
      await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
      await page.goto('about:blank');
      await start(page, '#/network', rail);
      await page.waitForLoadState('networkidle');
      if (what === 'whole menu') await page.getByRole('button', { name: 'More' }).click();
      const { violations } = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
      expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `${what} ${colorScheme}`).toEqual([]);
      // axe passes over text in its own background's colour, so the ratios are worked out here too: text 4.5, icons 3
      const poor = await main(page).evaluate((nav) => {
        const rgb = (c: string) => c.match(/[\d.]+/g)!.map(Number);
        const lum = (c: string) => { const [r, g, b] = rgb(c).map((v) => (v / 255 <= 0.04045 ? v / 255 / 12.92 : ((v / 255 + 0.055) / 1.055) ** 2.4)); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
        const ground = (e: Element): string => { const c = getComputedStyle(e).backgroundColor; return rgb(c)[3] === 0 ? ground(e.parentElement!) : c; };
        const ratio = (e: Element) => { const [a, b] = [lum(getComputedStyle(e).color), lum(ground(e))].sort((x, y) => y - x); return (a + 0.05) / (b + 0.05); };
        return [...nav.querySelectorAll('span, small, p, svg')].filter((e) => ratio(e) < (e.tagName === 'svg' ? 3 : 4.5)).map((e) => `${e.tagName} ${e.textContent} ${ratio(e).toFixed(2)}`);
      });
      expect(poor, `${what} ${colorScheme}`).toEqual([]);
      const small = await main(page).locator('a, button').evaluateAll((l) => l.map((e) => e.getBoundingClientRect()).filter((r) => r.width < 24 || r.height < 24).length);
      expect(small, `${what}: targets under 24 px`).toBe(0);
      expect(await page.locator('style, [style]').count(), `${what}: no style`).toBe(0);
    }
  }
});
