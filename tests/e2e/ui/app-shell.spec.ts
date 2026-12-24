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
  const close = rail.getByRole('button', { name: 'Close menu' });

  // closed by default: the 56px icon rail, labels only for screen readers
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
  for (const name of ['Findings', 'Scans', 'Repositories', 'Network', 'Sign out', 'Close menu']) {
    const span = rail.getByRole(name === 'Sign out' || name === 'Close menu' ? 'button' : 'link', { name }).locator('span');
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

test('on a phone the rail stays a bottom bar and the toggle is hidden, even when it was left open', async ({ page }) => {
  await page.setViewportSize({ width: 1100, height: 800 });
  await signIn(page);
  await page.getByRole('button', { name: 'Open menu' }).click();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.getByRole('button', { name: 'Close menu' })).toBeHidden();
  const rail = await box(page, 'nav.rail');
  expect(rail.height).toBe(56);
  expect(rail.y + rail.height).toBe(844);
  expect(rail.width).toBe(390);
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
  await signIn(page, '#/scans');
  for (const open of [false, true]) {
    if (open) await page.getByRole('button', { name: 'Open menu' }).click();
    // 856 and 984: an 800 px canvas with the rail closed and open; 1201: the first width with the form beside the title
    for (const width of [1440, 1280, 1201, 1101, 984, 856]) {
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

  // by keyboard, right after Network, with a focus ring; it sits above Sign out
  await rail.getByRole('link', { name: 'Network' }).focus();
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
    // the brand mark draws the forced theme's master
    const fill = (cls: string) => page.locator(`.mark .${cls}`).evaluate((e) => getComputedStyle(e).fill);
    expect(await fill(forced === 'light' ? 'on-dark' : 'on-light')).toBe('rgba(0, 0, 0, 0)');
    expect(await fill(forced === 'light' ? 'on-light' : 'on-dark')).not.toBe('rgba(0, 0, 0, 0)');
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

test('on a phone the theme switch is an icon in the bottom bar, between Network and Sign out', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.emulateMedia({ colorScheme: 'dark' });
  await signIn(page);
  const rail = page.getByRole('navigation', { name: 'Main' });
  const sw = rail.getByRole('button', { name: /^Theme: / });
  const b = (await sw.boundingBox())!;
  const bar = await box(page, 'nav.rail');
  expect(b.width).toBeGreaterThanOrEqual(44);
  expect(b.height).toBeGreaterThanOrEqual(44);
  expect(b.y).toBeGreaterThanOrEqual(bar.y);
  expect(b.x).toBeGreaterThan((await rail.getByRole('link', { name: 'Network' }).boundingBox())!.x);
  expect(b.x).toBeLessThan((await rail.getByRole('button', { name: 'Sign out' }).boundingBox())!.x);
  await sw.click();
  expect(await look(page)).toEqual({ bg: BG.light, scheme: 'light', theme: 'light' });
  await expect(sw).toHaveAccessibleName('Theme: Light. Switch to dark theme');
  // every label fits the bar down to a 360 px phone; below that the bar scrolls sideways and no label is cut
  for (const width of [390, 360, 320]) {
    await page.setViewportSize({ width, height: 844 });
    const m = await page.evaluate(() => ({
      page: document.documentElement.scrollWidth,
      cut: [...document.querySelectorAll('nav.rail .nav span')].filter((s) => (s as HTMLElement).offsetParent && s.scrollWidth > s.parentElement!.clientWidth).map((s) => s.textContent),
    }));
    expect(m.page, `${width}px`).toBeLessThanOrEqual(width);
    expect(m.cut, `${width}px: labels wider than their item`).toEqual([]);
  }
  await sw.click(); // scrolled into view, still one tap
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
