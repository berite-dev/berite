import { test, expect } from '@playwright/test';

for (const path of ['/', '/privacy.html', '/healthz', '/v1/meta']) {
  test(`TC-21 security headers on ${path}`, async ({ request }) => {
    const res = await request.get(path);
    const h = res.headers();
    expect(h['x-content-type-options']).toBe('nosniff');
    // SEC-14 regression: set on every response.
    expect(h['permissions-policy'], 'Permissions-Policy').toMatch(/camera=\(\)/);
    expect(h['cross-origin-opener-policy']).toBe('same-origin');
    expect(h['cross-origin-resource-policy']).toBe('same-origin');
    if (!(h['content-type'] ?? '').startsWith('text/html')) return;

    const csp = h['content-security-policy'] ?? '';
    expect(csp, 'CSP present').toContain('default-src');
    // No third-party origins or wildcards allowed (brief: no CDN, fonts, analytics).
    expect(csp).not.toMatch(/https?:|(^|\s)\*(\s|;|$)/);
    expect(csp).not.toMatch(/script-src[^;]*'unsafe-(inline|eval)'/);
    const framing = /frame-ancestors\s+('none'|'self')/.test(csp) || /^(DENY|SAMEORIGIN)$/i.test(h['x-frame-options'] ?? '');
    expect(framing, 'clickjacking protection').toBe(true);
    expect(h['referrer-policy']).toMatch(/^(no-referrer|same-origin|strict-origin|strict-origin-when-cross-origin)$/);
  });
}

// SEC-14 regression: API data must not land in browser or proxy caches.
test('TC-42 /v1/* responses carry Cache-Control: no-store', async ({ request }) => {
  for (const path of ['/v1/meta', '/v1/findings?limit=1', '/v1/scans/999999999']) {
    expect((await request.get(path)).headers()['cache-control'], path).toBe('no-store');
  }
});
