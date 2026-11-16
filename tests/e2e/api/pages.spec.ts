import { test, expect } from '@playwright/test';
import { PAGES, TEXT_FILES, rand } from '../helpers';

for (const path of PAGES) {
  test(`TC-09 static page ${path} → 200 text/html`, async ({ request }) => {
    const res = await request.get(path);
    expect(res.status()).toBe(200);
    expect(res.headers()['content-type']).toMatch(/^text\/html;\s*charset=utf-8/i);
  });
}

test('TC-10 unknown paths → 404', async ({ request }) => {
  for (const path of [`/nope-${rand()}`, `/nope-${rand()}.html`, `/api/nope-${rand()}`, `/v1/nope-${rand()}`]) {
    expect((await request.get(path)).status(), path).toBe(404);
  }
});

test('TC-11 static path traversal never leaks files outside BERITE_WEB_DIR', async ({ request }) => {
  // Encoded slashes survive client-side URL normalisation and reach the server as-is.
  for (const path of [
    '/..%2fgo.mod', '/..%2f..%2fgo.mod', '/..%2f..%2f..%2f..%2f..%2fetc%2fpasswd',
    '/%2e%2e%2f%2e%2e%2fgo.mod', '/..\\..\\go.mod', '/.git/config', '/.env',
  ]) {
    const res = await request.get(path, { maxRedirects: 0 });
    const body = await res.text();
    expect(body, path).not.toContain('module github.com/berite-dev/berite');
    expect(body, path).not.toMatch(/root:.*:0:0:/);
    expect(body, path).not.toContain('[core]');
    expect(res.status(), path).not.toBe(500);
  }
});

// SEC-10 regression: dot segments (.env, .git/, editor state) are never served; /.well-known/ is the one exception.
test('TC-43 dotfile paths → 404 page; /.well-known/ still served', async ({ request }) => {
  for (const path of ['/.env', '/.git/config', '/.git/', '/.DS_Store', '/.hidden/index.html', '/.well-known/../.env']) {
    const res = await request.get(path, { maxRedirects: 0 });
    expect(res.status(), path).toBe(404);
    expect(res.headers()['content-type'], path).toMatch(/^text\/html/);
  }
  expect((await request.get('/.well-known/security.txt')).status()).toBe(200);
});

// Brief "Static extras" (D24, D26): plain-text files, linked from every page's footer.
test('TC-39 /lawyers.txt, /humans.txt, /.well-known/security.txt → 200 text/plain, linked from every footer', async ({ request }) => {
  for (const path of TEXT_FILES) {
    const res = await request.get(path);
    expect(res.status(), path).toBe(200);
    expect(res.headers()['content-type'], path).toMatch(/^text\/plain;\s*charset=utf-8/i);
  }
  const sec = await (await request.get('/.well-known/security.txt')).text();
  expect(sec, 'RFC 9116 required fields').toMatch(/^Contact: \S+/m);
  const expires = sec.match(/^Expires: (\S+)/m)?.[1];
  expect(Date.parse(expires ?? ''), 'Expires is a future date').toBeGreaterThan(Date.now());
  for (const page of PAGES) {
    const footer = (await (await request.get(page)).text()).match(/<footer[\s\S]*?<\/footer>/)?.[0] ?? '';
    for (const path of TEXT_FILES) expect(footer, `${page} footer links ${path}`).toContain(`href="${path}"`);
  }
});

// SEC-11 regression, D59 version: the site has no forms, so the notice says it collects nothing and names the one
// record (server logs), and gives the contact address (live since 2026-11-16, D58).
test('TC-52 privacy notice: no forms, no cookies, no analytics; server logs explained (D59)', async ({ request }) => {
  const text = (await (await request.get('/privacy.html')).text()).replace(/<[^>]+>/g, ' ');
  expect(text).toMatch(/no forms/i);
  expect(text).toMatch(/no cookies/i);
  expect(text).toMatch(/no analytics/i);
  expect(text).toContain('hello@berite.dev');
  expect(text).toMatch(/server log/i);
});

test('TC-12 no directory listings for asset directories', async ({ request }) => {
  const html = await (await request.get('/')).text();
  const dirs = new Set<string>(['/']);
  for (const [, ref] of html.matchAll(/(?:href|src)="(\/[^"?#]*\/)[^"/?#]+"/g)) dirs.add(ref);
  for (const dir of [...dirs].filter((d) => d !== '/')) {
    const res = await request.get(dir, { maxRedirects: 0 });
    // Go's http.FileServer listing is a <pre> of <a href> lines.
    expect(await res.text(), dir).not.toMatch(/<pre>\s*<a href=/);
  }
});
