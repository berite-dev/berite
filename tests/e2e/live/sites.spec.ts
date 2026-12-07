import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { axeViolations, openSearch } from '../helpers';

// The deployed sites as a visitor's browser sees them (a real Chrome user agent): catches what only production adds or
// drops, such as a script the CDN injects or a file the deploy left out. Read-only GETs, one page at a time.
const SITES = {
  landing: {
    origin: new URL(process.env.LANDING_URL ?? 'https://berite.dev').origin,
    pages: ['/', '/accessibility', '/privacy', '/blog/', '/does-not-exist'],
  },
  docs: {
    origin: new URL(process.env.DOCS_URL ?? 'https://docs.berite.dev').origin,
    pages: ['/', '/run/install/', '/run/configuration/', '/api/scans/', 'search'],
  },
};
// A local stand-in (python3 -m http.server) sends no headers; this skips only the CSP header comparison.
const checkHeader = !process.env.SITE_CHECK_NO_CSP_HEADER;
const deployedCsp = (site: string) =>
  readFileSync(join(__dirname, '..', '..', '..', 'deploy', 'sites', site, '_headers'), 'utf8')
    .match(/^\s*Content-Security-Policy:\s*(.+?)\s*$/m)![1];

for (const [site, { origin, pages }] of Object.entries(SITES)) {
  for (const path of pages) {
    for (const scheme of ['light', 'dark'] as const) {
      test(`${site} ${path} (${scheme}): axe 0, CSP 0, nothing from other hosts, every file loads, CSP header`, async ({ page }) => {
        const outside: string[] = [];
        const broken: string[] = [];
        // Other hosts are recorded and aborted, so the check itself never contacts them.
        await page.route('**/*', (route) => {
          if (new URL(route.request().url()).origin === origin) return route.continue();
          outside.push(route.request().url());
          return route.abort();
        });
        page.on('response', (r) => {
          const q = r.request();
          if (new URL(q.url()).origin === origin && !q.isNavigationRequest() && !r.ok() && r.status() !== 304) broken.push(`${r.status()} ${q.url()}`);
        });
        page.on('requestfailed', (q) => {
          if (new URL(q.url()).origin === origin) broken.push(`${q.failure()?.errorText} ${q.url()}`);
        });
        await page.addInitScript(() => {
          (window as any).__csp = [];
          document.addEventListener('securitypolicyviolation', (e) => (window as any).__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
        });
        // reduced motion: axe on a section caught mid fade-in reports contrast that no reader sees
        await page.emulateMedia({ colorScheme: scheme, reducedMotion: 'reduce' });
        const res = (await page.goto(origin + (path === 'search' ? '/run/install/' : path)))!;
        await page.waitForLoadState('networkidle');
        if (path === 'search') await openSearch(page);

        // soft: one run lists every problem of the page, not only the first
        expect.soft(res.status(), 'page status').toBe(path === '/does-not-exist' ? 404 : 200);
        const html = await res.text();
        expect.soft(html.match(/.{0,80}cloudflareinsights.{0,80}/g) ?? [], 'cloudflareinsights in the HTML').toEqual([]);
        expect.soft(html.match(/<script[^>]*\/cdn-cgi\/[^>]*>/g) ?? [], '/cdn-cgi/ script in the HTML').toEqual([]);
        if (checkHeader) expect.soft(res.headers()['content-security-policy'], `CSP header = deploy/sites/${site}/_headers`).toBe(deployedCsp(site));
        expect.soft(await axeViolations(page), 'axe WCAG 2.2 AA').toEqual([]);
        expect.soft(await page.evaluate(() => (window as any).__csp), 'CSP violations').toEqual([]);
        expect.soft(outside, 'requests to other hosts').toEqual([]);
        expect.soft(broken, 'same-origin files that did not answer 2xx or 304').toEqual([]);
      });
    }
  }
}

test('landing /.well-known/security.txt: 200, Contact, Expires at least 30 days ahead', async ({ request }) => {
  const r = await request.get(`${SITES.landing.origin}/.well-known/security.txt`);
  expect(r.status()).toBe(200);
  const body = await r.text();
  expect(body).toMatch(/^Contact: \S+/m);
  const expires = body.match(/^Expires: (.+)$/m)?.[1] ?? '';
  expect(Date.parse(expires) - Date.now(), `Expires: ${expires}`).toBeGreaterThanOrEqual(30 * 24 * 3600 * 1000);
});

for (const [site, { origin }] of Object.entries(SITES)) {
  test(`${site}: http:// answers 301 to https://`, async ({ request }) => {
    test.skip(!origin.startsWith('https://'), 'local stand-in without TLS');
    const r = await request.get(origin.replace('https://', 'http://') + '/', { maxRedirects: 0 });
    expect(r.status()).toBe(301);
    expect(r.headers()['location']).toBe(origin + '/');
  });
}
