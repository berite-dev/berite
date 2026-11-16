import { test, expect } from '@playwright/test';

test('TC-13 GET /healthz → 200', async ({ request }) => {
  expect((await request.get('/healthz')).status()).toBe(200);
});

test('TC-14 GET /readyz → 200 (DB reachable)', async ({ request }) => {
  expect((await request.get('/readyz')).status()).toBe(200);
});

test('TC-15 GET /v1/meta → version + AGPL §13 source URL', async ({ request }) => {
  const res = await request.get('/v1/meta');
  expect(res.status()).toBe(200);
  expect(res.headers()['content-type']).toContain('application/json');
  const body = await res.json();
  expect(typeof body.version).toBe('string');
  expect(body.version).not.toBe('');
  // Field name for the source URL isn't fixed by the contract; any http(s) URL value counts.
  expect(JSON.stringify(body)).toMatch(/"https?:\/\/[^"]+"/);
});
