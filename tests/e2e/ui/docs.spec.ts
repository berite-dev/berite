import { test, expect, type Page } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

test.describe.configure({ timeout: 60_000 });

// D54 public docs at /docs/ (Zensical). TC-57 axe, TC-58 CSP + no third-party requests, TC-59 internal links.
const WCAG_TAGS = ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'];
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
      expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`)).toEqual([]);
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

// D65: a long error answer in a table's first column must not push "Why" off-screen on a desktop (phones may scroll).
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
