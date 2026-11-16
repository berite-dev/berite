import { test, expect, request as pw } from '@playwright/test';

// SEC-01 regressions: the scan API fails closed (bearer token) and refuses foreign Host names (DNS rebinding).
const V1 = [
  ['GET', '/v1/findings'],
  ['GET', '/v1/scans/1'],
  ['POST', '/v1/scans'],
] as const;

test('TC-40 /v1 scan routes need the bearer token: none or a wrong one → 401', async ({ baseURL, request }) => {
  test.skip(!process.env.BERITE_API_TOKEN, 'set BERITE_API_TOKEN (from .env) so the positive control can run');
  for (const auth of [undefined, 'Bearer wrong-token', 'Basic Zm9vOmJhcg==', `bearer ${process.env.BERITE_API_TOKEN}x`]) {
    const ctx = await pw.newContext({ baseURL, extraHTTPHeaders: auth ? { Authorization: auth } : {} });
    for (const [method, path] of V1) {
      const res = await ctx.fetch(path, { method, data: method === 'POST' ? { path: 'x' } : undefined });
      expect(res.status(), `${method} ${path} with ${auth ? auth.split(' ')[0] + ' …' : 'no header'}`).toBe(401);
    }
    await ctx.dispose();
  }
  // Positive control: the suite's token works; /v1/meta stays public (AGPL §13 source link).
  expect((await request.get('/v1/findings?limit=1')).status()).toBe(200);
  const anon = await pw.newContext({ baseURL });
  expect((await anon.get('/v1/meta')).status()).toBe(200);
  await anon.dispose();
});

test('TC-41 /v1 routes reject a Host outside BERITE_ALLOWED_HOSTS with 421', async ({ request }) => {
  for (const [method, path] of V1) {
    const res = await request.fetch(path, {
      method,
      headers: { Host: 'rebind.attacker.example' },
      data: method === 'POST' ? { path: 'x' } : undefined,
    });
    expect(res.status(), `${method} ${path}`).toBe(421);
  }
  expect((await request.get('/v1/findings?limit=1', { headers: { Host: 'localhost:8080' } })).status()).toBe(200);
});
