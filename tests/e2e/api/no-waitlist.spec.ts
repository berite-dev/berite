import { test, expect } from '@playwright/test';

// D59 regression: the waitlist is gone (route, form, thanks/busy/error pages) and must not come back by accident.
test('TC-60 no waitlist: POST /api/waitlist refused, / has no form or "waitlist", deleted pages 404 (D59)', async ({ request }) => {
  const post = await request.post('/api/waitlist', { form: { email: 'qa@example.com', consent: 'yes' }, maxRedirects: 0 });
  // Card asked for 404; the `GET /` static route makes every unknown POST a 405 (t_3c0a9456, HOLD). Either means gone.
  expect([404, 405], 'POST /api/waitlist').toContain(post.status());
  expect((await request.get('/api/waitlist')).status(), 'GET /api/waitlist').toBe(404);

  const home = await request.get('/');
  expect(home.status()).toBe(200);
  const html = await home.text();
  expect(html, '<form> on /').not.toMatch(/<form\b/i);
  expect(html, '"waitlist" on /').not.toMatch(/waitlist/i);

  for (const path of ['/thanks.html', '/waitlist-busy.html', '/waitlist-error.html']) {
    expect((await request.get(path)).status(), path).toBe(404);
  }
});
