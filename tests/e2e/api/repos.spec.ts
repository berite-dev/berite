import { test, expect } from '@playwright/test';

// D39 /v1/repos + repo scan requests (t_f1bc8775, docs/qa/d39.md). Stack-agnostic: the GitLab host comes from
// GET /v1/repos providers, so it runs dormant or configured. Adds and deletes one throwaway repo; creates no scan.
// Needs BERITE_API_TOKEN (playwright.config.ts sends it). Isolated stacks only, never efe's.
// Run: npx playwright test api/repos --project api --no-deps
test.skip(!process.env.BERITE_API_TOKEN, 'BERITE_API_TOKEN not set');

test('D39-API-01 URL validation: http, other hosts, credentials, odd paths → 400 with a reason; nothing stored', async ({ request }) => {
  const before = await (await request.get('/v1/repos')).json();
  const gl = before.providers.find((p: { name: string }) => p.name === 'gitlab').host;
  const bad = ['http://github.com/a/b', 'https://evil.example/a/b', 'https://github.com.evil.example/a/b', 'https://github.com./a/b',
    'https://github.com:443/a/b', 'https://u:p@github.com/a/b', 'https://tok@github.com/a/b', `https://x@${gl}/g/p`, 'https://github.com/a',
    'https://github.com/a/b/c', 'https://github.com/a/b?x=1', 'https://github.com/a/b#x', 'https://github.com/../a/b', 'https://github.com/a/%2e%2e',
    'https://github.com/a%2fb/c', 'https://github.com/-a/b', 'https://github.com/a/b.git.git', 'git@github.com:a/b.git', 'ssh://git@github.com/a/b',
    'file:///etc', '', 'https://gіthub.com/a/b', `https://${gl}/g`];
  for (const url of bad) {
    const r = await request.post('/v1/repos', { data: { url } });
    expect(r.status(), url).toBe(400);
    expect((await r.json()).error, url).toMatch(/url must be|host must be/);
  }
  expect((await (await request.get('/v1/repos')).json()).repos.length, 'nothing stored').toBe(before.repos.length);
  expect((await request.post('/v1/repos', { data: 'url=https://github.com/a/b', headers: { 'Content-Type': 'application/x-www-form-urlencoded' } })).status()).toBe(415);
  expect((await request.get('/v1/repos', { headers: { Authorization: '' } })).status()).toBe(401);
});

test('D39-API-02 add (201, canonical) / duplicate (200, same id) / list / bad refs 400 / delete 204 then 404', async ({ request }) => {
  const name = `qa-e2e/d39api-${Date.now()}`;
  const r1 = await request.post('/v1/repos', { data: { url: `https://GitHub.com/${name}.git/` } });
  expect(r1.status()).toBe(201);
  const repo = await r1.json();
  expect(repo).toMatchObject({ provider: 'github', url: `https://github.com/${name}`, full_name: name });
  const r2 = await request.post('/v1/repos', { data: { url: `https://github.com/${name.toUpperCase()}` } });
  expect(r2.status()).toBe(200);
  expect((await r2.json()).id).toBe(repo.id);
  const list = await (await request.get('/v1/repos')).json();
  expect(list.repos.filter((x: { id: number }) => x.id === repo.id)).toHaveLength(1);
  expect(JSON.stringify(list)).not.toMatch(/token"|secret/i);
  const n0 = (await (await request.get('/v1/scans?limit=1000')).json()).scans.length;
  for (const ref of ['--upload-pack=x', 'a..b', 'main:x', '+main', 'x y', '', 'x.lock', '$(id)']) {
    expect((await request.post('/v1/scans', { data: { repo_id: repo.id, ref } })).status(), ref).toBe(400);
  }
  expect((await request.post('/v1/scans', { data: { repo_id: repo.id, path: 'x' } })).status()).toBe(400);
  expect((await request.post('/v1/scans', { data: { repo_id: 99999999 } })).status()).toBe(400);
  expect((await (await request.get('/v1/scans?limit=1000')).json()).scans.length, 'no scan created').toBe(n0);
  expect((await request.delete(`/v1/repos/${repo.id}`)).status()).toBe(204);
  expect((await request.delete(`/v1/repos/${repo.id}`)).status()).toBe(404);
  expect((await request.delete('/v1/repos/abc')).status()).toBe(404);
});

test('D39-API-03 webhooks: 404 while the secret is unset, else unsigned/badly signed → 401', async ({ request }) => {
  const { providers } = await (await request.get('/v1/repos')).json();
  for (const p of providers as { name: string; webhook: boolean }[]) {
    const r = await request.post(`/v1/hooks/${p.name}`, { data: { zen: 'x' }, headers: { Authorization: '', 'X-GitHub-Event': 'ping', 'X-Gitlab-Event': 'Push Hook', 'X-Hub-Signature-256': 'sha256=00', 'X-Gitlab-Token': 'x' } });
    expect(r.status(), `${p.name} webhook ${p.webhook ? 'on' : 'off'}`).toBe(p.webhook ? 401 : 404);
  }
});
