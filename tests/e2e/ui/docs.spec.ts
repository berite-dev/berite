import { test, expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { contrast } from '../helpers';

test.describe.configure({ timeout: 60_000 });

// The public docs at /docs/ (Zensical): axe, CSP + no third-party requests, internal links.
const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
// 4 page types: landing grid, numbered steps + admonitions, wide reference tables, API page with long code blocks.
const DOC_PAGES = ['/docs/', '/docs/run/install/', '/docs/run/configuration/', '/docs/api/scans/'];

// Collects CSP violations and requests to other origins; call before page.goto.
async function watch(page: Page, origin: string) {
  const thirdParty: string[] = [];
  page.on('request', (r) => {
    const u = new URL(r.url());
    if (/^(https?|wss?):$/.test(u.protocol) && u.origin !== origin) thirdParty.push(r.url());
  });
  await page.addInitScript(() => {
    (window as any).__csp = [];
    document.addEventListener('securitypolicyviolation', (e) =>
      (window as any).__csp.push(`${e.violatedDirective} ${e.blockedURI}`),
    );
  });
  return { thirdParty, csp: () => page.evaluate(() => (window as any).__csp as string[]) };
}

async function openSearch(page: Page) {
  await page.locator('.md-search__button').click(); // opens a <dialog> in an open shadow root
  await page.locator('dialog[open] input[aria-label="Search"]').fill('fingerprint');
  await expect(page.locator('dialog[open] li').first()).toBeVisible(); // results rendered
  // The dialog fades in; axe on a half-faded dialog reports contrast failures that a reader never sees.
  await page.locator('dialog[open]').evaluate((d) => Promise.all((d.getRootNode() as ShadowRoot).getAnimations().map((a) => a.finished)));
}

for (const scheme of ['dark', 'light'] as const) {
  for (const path of [...DOC_PAGES, 'search']) {
    test(`TC-57 TC-58 docs axe 0, CSP 0, no third-party (${scheme}): ${path}`, async ({ page, baseURL }) => {
      await page.emulateMedia({ colorScheme: scheme });
      const w = await watch(page, new URL(baseURL!).origin);
      await page.goto(path === 'search' ? '/docs/run/install/' : path);
      await page.waitForLoadState('networkidle');
      if (path === 'search') await openSearch(page);
      const { violations } = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
      // A search result is named by its visible title; its path and snippet are the description, so 2.5.3 holds.
      const result = (id: string, target: unknown[]) => id === 'label-content-name-mismatch' && /-results-\d+$/.test(String(target.at(-1)));
      const found = violations.map((v) => ({ ...v, nodes: v.nodes.filter((n) => !result(v.id, n.target)) })).filter((v) => v.nodes.length);
      expect(found.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`)).toEqual([]);
      expect(await w.csp()).toEqual([]);
      expect(w.thirdParty).toEqual([]);
    });
  }
}

test('TC-58 positive control: the CSP watcher catches an outside image', async ({ page, baseURL }) => {
  const w = await watch(page, new URL(baseURL!).origin);
  await page.goto('/docs/');
  await page.evaluate(() => { const i = new Image(); i.src = 'https://example.invalid/x.png'; document.body.append(i); });
  await expect.poll(w.csp).toContainEqual(expect.stringContaining('example.invalid'));
});

test('TC-59 docs: every internal link and #anchor resolves', async ({ request }) => {
  const seen = new Map<string, Set<string> | null>(); // page -> ids (null = not HTML)
  const anchors: [string, string, string][] = [];
  const broken: string[] = [];
  const todo = ['/docs/'];
  while (todo.length) {
    const path = todo.pop()!;
    if (seen.has(path)) continue;
    const r = await request.get(path);
    if (!r.ok()) { broken.push(`${path} ${r.status()}`); seen.set(path, null); continue; }
    if (!(r.headers()['content-type'] ?? '').includes('text/html')) { seen.set(path, null); continue; }
    const html = (await r.text()).replace(/<pre[\s\S]*?<\/pre>/g, ''); // code samples quote markup, they don't link
    seen.set(path, new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1])));
    for (const [, href] of html.matchAll(/\s(?:href|src)="([^"]+)"/g)) {
      const u = new URL(href.replaceAll('&amp;', '&'), `http://x${path}`);
      if (u.host !== 'x') continue; // external: not fetched
      if (!u.pathname.startsWith('/docs/')) { if (!seen.has(u.pathname)) todo.push(u.pathname); continue; }
      todo.push(u.pathname);
      // #only-light / #only-dark on images pick the theme variant (Zensical), they are not anchors
      if (u.hash && !/^#only-(light|dark)$/.test(u.hash)) anchors.push([path, u.pathname, decodeURIComponent(u.hash.slice(1))]);
    }
  }
  for (const [from, to, id] of anchors) if (to.startsWith('/docs/') && !seen.get(to)?.has(id)) broken.push(`${from} -> ${to}#${id}`);
  expect([...seen.keys()].filter((p) => p.startsWith('/docs/') && seen.get(p)).length).toBeGreaterThanOrEqual(36);
  expect(broken).toEqual([]);
});

// A long error answer in a table's first column must not push "Why" off-screen on a desktop (phones may scroll).
test('DOCS-TABLES /docs/api/scans/ at 1440: no table is wider than its column', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/docs/api/scans/');
  const { column, tables } = await page.evaluate(() => ({
    column: document.querySelector('.md-content__inner')!.getBoundingClientRect().width,
    tables: [...document.querySelectorAll('.md-typeset__table table')].map((t) => t.getBoundingClientRect().width),
  }));
  expect(tables.length).toBeGreaterThan(1);
  expect(tables.filter((w) => w > column + 0.5), `column ${column}px`).toEqual([]);
});

/** Presses Tab until `test` holds for the focused element; false after `max` presses. */
async function tabTo(page: Page, test: (el: Element) => boolean, max = 40) {
  for (let i = 0; i < max; i++) {
    await page.keyboard.press('Tab');
    if (await page.evaluate(`(${test})(document.activeElement)`)) return true;
  }
  return false;
}

// Below the drawer and the "On this page" breakpoints both panels are hidden; their links must not take focus there.
for (const scheme of ['dark', 'light'] as const) {
  test(`docs at 390px, ${scheme}: no Tab stop is off-screen or covered`, async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto('/docs/run/configuration/'); // long page: a full nav section and 8 "On this page" links
    const bad: string[] = [];
    for (let i = 0; i < 40; i++) {
      await page.keyboard.press('Tab');
      await page.waitForTimeout(50); // let the browser scroll the focused element into view
      const problem = await page.evaluate(() => {
        const el = document.activeElement!;
        const r = el.getBoundingClientRect();
        const name = `${el.tagName} "${(el.getAttribute('aria-label') ?? el.textContent ?? '').trim().slice(0, 40)}"`;
        if (r.right <= 0 || r.bottom <= 0 || r.left >= innerWidth || r.top >= innerHeight) return `${name} off-screen at ${Math.round(r.x)},${Math.round(r.y)}`;
        const x = Math.min(Math.max(r.x + r.width / 2, 0), innerWidth - 1);
        const y = Math.min(Math.max(r.y + r.height / 2, 0), innerHeight - 1);
        const hit = document.elementFromPoint(x, y);
        const labels = [...((el as HTMLInputElement).labels ?? [])];
        if (hit && !el.contains(hit) && !hit.contains(el) && !labels.some((l) => l.contains(hit)))
          return `${name} covered by ${hit.tagName}.${hit.className}`;
        return '';
      });
      if (problem) bad.push(problem);
    }
    expect(bad).toEqual([]);
  });

  test(`docs at 390px, ${scheme}: the menu button opens and closes the nav drawer from the keyboard`, async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto('/docs/run/configuration/');
    const button = page.getByRole('button', { name: 'Navigation' });
    expect(await tabTo(page, (el) => el.matches('label[for="__drawer"]'), 3), 'menu button reached by Tab').toBe(true);
    await expect(button).toBeFocused();
    await expect(button).toHaveAttribute('aria-expanded', 'false');
    expect(await button.evaluate((el) => getComputedStyle(el).outlineStyle)).not.toBe('none');
    await page.keyboard.press('Enter');
    await expect(page.locator('#__drawer')).toBeChecked();
    await expect(button).toHaveAttribute('aria-expanded', 'true');
    await expect(page.locator('.md-sidebar--primary :focus')).toBeInViewport();
    await page.keyboard.press('Escape');
    await expect(page.locator('#__drawer')).not.toBeChecked();
    await expect(button).toBeFocused();
    await expect(button).toHaveAttribute('aria-expanded', 'false');
  });
}

// The focused theme toggle shows the theme's accent ring in both schemes, at 3:1 or more against the header.
test('docs: the focused theme toggle has a 3:1 ring in light and dark', async ({ page }) => {
  for (const scheme of ['light', 'dark'] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto('/docs/');
    expect(await tabTo(page, (el) => el.matches('[name="__palette"]'))).toBe(true);
    const { style, ring, header } = await page.evaluate(() => {
      const s = getComputedStyle(document.querySelector('form[data-md-component="palette"] label:not([hidden])')!);
      return { style: s.outlineStyle, ring: s.outlineColor, header: getComputedStyle(document.querySelector('.md-header')!).backgroundColor };
    });
    expect(style, scheme).not.toBe('none');
    expect(contrast(ring, header), `${scheme}: ${ring} on ${header}`).toBeGreaterThanOrEqual(3);
  }
});

// The theme radios' names must say what selecting them does; the theme reuses one name for two different controls.
test('docs: each theme radio is named for the scheme it selects, from a light or dark system', async ({ page }) => {
  for (const scheme of ['light', 'dark'] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto('/docs/');
    await page.evaluate(() => localStorage.clear());
    await page.reload();
    expect(await tabTo(page, (el) => el.matches('[name="__palette"]'))).toBe(true);
    const seen: string[] = [];
    for (const key of ['Space', 'ArrowDown', 'ArrowDown']) { // select, then move to the other radio and back
      await page.keyboard.press(key);
      const { name, now } = await page.evaluate(() => ({
        name: document.activeElement!.getAttribute('aria-label') ?? '',
        now: document.body.getAttribute('data-md-color-scheme') === 'slate' ? 'dark' : 'light',
      }));
      seen.push(`${scheme} system, ${key}: "${name}" -> ${now}`);
      expect(name.toLowerCase(), seen.join('; ')).toContain(now);
      expect(name.toLowerCase(), seen.join('; ')).not.toContain(now === 'dark' ? 'light' : 'dark');
    }
  }
});
