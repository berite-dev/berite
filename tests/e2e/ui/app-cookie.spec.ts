import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, test, type Browser, type BrowserContext, type Page } from '@playwright/test';

// What browsers do with Berite's cookie on this computer, behind an HTTPS proxy, and next to another app that wants it.
// The stack must answer to berite.example.test: BERITE_ALLOWED_HOSTS=localhost,127.0.0.1,::1,berite.localhost,berite.example.test
// BERITE_ADMIN is the command for its accounts, if the stack isn't this folder's Compose project.
const [ADMIN, ...ADMIN_ARGS] = (process.env.BERITE_ADMIN ?? 'docker compose exec -T api /berite admin').split(' ');
const SITE = 'berite.example.test';
const SISTER = 'other.example.test';

test.use({
  ignoreHTTPSErrors: true,
  launchOptions: async ({ browserName }, use) => {
    await use(browserName === 'firefox' ? { firefoxUserPrefs: { 'network.dns.localDomains': `${SITE},${SISTER}` } }
      : { args: ['--host-resolver-rules=MAP *.example.test 127.0.0.1'] });
  },
});
test.describe.configure({ mode: 'serial' });

type Account = { name: string; password: string };
let efe: Account, eve: Account;
let berite: URL;
const servers: http.Server[] = [];
const ports = { passes: 0, changes: 0, other: 0, otherTLS: 0 };
let cookiesSent = ''; // what the last request through a proxy carried

const listen = (s: http.Server) => new Promise<number>((up) => {
  servers.push(s);
  s.listen(0, '127.0.0.1', () => up((s.address() as AddressInfo).port));
});

/** Makes an account with the command on the server, and its password with the link. */
async function account(): Promise<Account> {
  const name = `e2e-${randomBytes(4).toString('hex')}`, password = randomBytes(12).toString('hex');
  const secret = execFileSync(ADMIN, [...ADMIN_ARGS, name], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }).match(/#\/link\/([\w-]+)/)?.[1];
  const res = await fetch(new URL('/v1/link', berite), { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ secret, password }) });
  expect(res.status, 'the link sets a password').toBe(204);
  return { name, password };
}

test.beforeAll(async ({}, info) => {
  berite = new URL(info.project.use.baseURL!);
  [efe, eve] = [await account(), await account()];
  const dir = mkdtempSync(join(tmpdir(), 'berite-cookie-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '2', '-subj', '/CN=berite-e2e',
    '-addext', `subjectAltName=DNS:*.example.test,DNS:berite.localhost`, '-keyout', join(dir, 'key'), '-out', join(dir, 'cert')], { stdio: 'ignore' });
  const tls = { key: readFileSync(join(dir, 'key')), cert: readFileSync(join(dir, 'cert')) };
  rmSync(dir, { recursive: true });

  // A reverse proxy that passes the Host header on, and one that doesn't, as nginx does unless it's told to.
  const proxy = (pass: boolean) => https.createServer(tls, (q, a) => {
    cookiesSent = q.headers.cookie ?? '';
    q.pipe(http.request(new URL(q.url!, berite), { method: q.method, headers: { ...q.headers, host: pass ? q.headers.host : berite.host } }, (r) => {
      a.writeHead(r.statusCode!, r.rawHeaders);
      r.pipe(a);
    }));
  });
  // Another app: /got answers with the cookies it receives, /toss?set=… sets cookies.
  const other = (q: http.IncomingMessage, a: http.ServerResponse) => {
    const u = new URL(q.url!, 'http://x');
    a.setHeader('Set-Cookie', u.searchParams.getAll('set'));
    a.end(u.pathname === '/got' ? q.headers.cookie ?? '' : 'ok');
  };
  ports.passes = await listen(proxy(true));
  ports.changes = await listen(proxy(false));
  ports.other = await listen(http.createServer(other));
  ports.otherTLS = await listen(https.createServer(tls, other));
});

test.afterAll(async () => {
  for (const s of servers) { s.close(); s.closeAllConnections(); }
  if (!eve) return;
  // Leave no Admin behind. The last one can't be switched off (then the stack had none before): nobody knows its password.
  const post = (path: string, method: string, body: object, cookie = '') => fetch(new URL(path, berite), { method, body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json', Origin: berite.origin, Cookie: cookie } });
  const signedIn = await post('/v1/session', 'POST', efe);
  const cookie = signedIn.headers.getSetCookie().map((c) => c.split(';')[0]).find((c) => /^berite_session=./.test(c)) ?? '';
  const { accounts } = await (await fetch(new URL('/v1/accounts', berite), { headers: { Cookie: cookie } })).json() as { accounts: { id: number; name: string }[] };
  await post('/v1/me/password', 'PUT', { old: efe.password, password: randomBytes(32).toString('hex') }, cookie);
  for (const { name } of [eve, efe]) await post(`/v1/accounts/${accounts.find((a) => a.name === name)!.id}`, 'PATCH', { active: false }, cookie);
});

/** Opens a page of Berite at this address; it needs only the address, not the app. */
async function open(ctx: BrowserContext, base: string) {
  const page = await ctx.newPage();
  await page.goto(`${base}/healthz`);
  return page;
}

/** A fetch by the page itself, as the app does it. */
const ask = (page: Page, method: string, path: string, body?: object) => page.evaluate(async ([m, p, b]) => {
  const r = await fetch(p!, { method: m!, headers: b ? { 'Content-Type': 'application/json' } : {}, body: b });
  return { status: r.status, body: await r.text() };
}, [method, path, body && JSON.stringify(body)]);

async function signIn(page: Page, who: Account) {
  const r = await ask(page, 'POST', '/v1/session', who);
  expect(r.status, r.body).toBe(200);
}

/** Berite's cookies in the browser, whatever address they are for. */
const jar = async (ctx: BrowserContext) => (await ctx.cookies()).filter((c) => c.name.includes('berite')).sort((a, b) => a.name.localeCompare(b.name));

/** The name /v1/me answers with, by fetch and by opening it as a link does, or the status. */
async function who(page: Page) {
  const seen = (status: number, body: string) => (status === 200 ? JSON.parse(body).name as string : `${status} ${JSON.parse(body).error}`);
  const f = await ask(page, 'GET', '/v1/me');
  const link = await page.evaluate(() => { const a = document.createElement('a'); a.href = '/v1/me'; a.textContent = 'me'; document.body.append(a); })
    .then(() => Promise.all([page.waitForResponse((r) => r.url().endsWith('/v1/me')), page.getByText('me', { exact: true }).click()]));
  const l = seen(link[0].status(), await link[0].text());
  await page.goto(new URL('/healthz', page.url()).href);
  expect(l, 'a link gets the same answer as a fetch').toBe(seen(f.status, f.body));
  return l;
}

const newContext = (browser: Browser) => browser.newContext({ ignoreHTTPSErrors: true });

for (const proxy of ['passes', 'changes'] as const) {
  const title = `behind an HTTPS proxy that ${proxy} the Host header${proxy === 'passes' ? ' on' : ''}`;
  const base = () => `https://${SITE}:${ports[proxy]}`;

  test(`${title}: a __Host- cookie with Secure, kept and sent, and no other app gets it`, async ({ browser }) => {
    const ctx = await newContext(browser);
    const page = await open(ctx, base());
    await signIn(page, efe);
    const cookies = await jar(ctx);
    expect(cookies.map((c) => c.name)).toEqual(['__Host-berite_known', '__Host-berite_session']);
    for (const c of cookies) expect(c).toMatchObject({ domain: SITE, path: '/', secure: true, httpOnly: true, sameSite: 'Lax' });
    expect(await who(page)).toBe(efe.name);
    expect(cookiesSent).toContain('__Host-berite_session=');
    expect(await page.evaluate(() => document.cookie), 'scripts see no cookie').toBe('');
    for (const [app, host] of [['plain HTTP, another port', SITE], ['a sister name', SISTER]]) {
      await page.goto(`http://${host}:${ports.other}/got`);
      expect(await page.locator('body').innerText(), app).toBe('');
    }
    await page.goto(`${base()}/healthz`);
    expect((await ask(page, 'DELETE', '/v1/session')).status).toBe(204);
    expect((await jar(ctx)).map((c) => c.name), 'signing out deletes the cookie').toEqual(['__Host-berite_known']);
    await ctx.close();
  });

  test(`${title}: a sister name can't take the place of whoever is signed in`, async ({ browser }) => {
    const evil = await newContext(browser); // where Eve gets the session she plants
    const hers = await open(evil, `http://berite.localhost:${berite.port}`);
    await signIn(hers, eve);
    const planted = (await jar(evil)).find((c) => c.name === 'berite_session')!.value;
    await evil.close();

    const ctx = await newContext(browser);
    const page = await open(ctx, base());
    await signIn(page, efe);
    const toss = `/toss?${new URLSearchParams([`berite_session=${planted}; Domain=example.test; Path=/`,
      `__Host-berite_session=${planted}; Domain=example.test; Path=/; Secure`, `__Host-berite_session=${planted}; Path=/; Secure`].map((c) => ['set', c]))}`;
    for (const app of [`http://${SISTER}:${ports.other}`, `https://${SISTER}:${ports.otherTLS}`]) {
      await page.goto(app + toss);
      await page.goto(`${base()}/healthz`);
      expect(await who(page), app).toBe(efe.name);
      expect(cookiesSent, 'the plain cookie arrives').toContain(`berite_session=${planted}`);
      expect(cookiesSent, 'the __Host- one does not').not.toContain(`__Host-berite_session=${planted}`);
    }
    await ctx.close();

    // Nobody is signed in: her cookie may at most show her account, and never change anything.
    const empty = await newContext(browser);
    const p = await empty.newPage();
    await p.goto(`https://${SISTER}:${ports.otherTLS}${toss}`);
    await p.goto(`${base()}/healthz`);
    expect(await who(p)).toBe(proxy === 'passes' ? '401 not signed in' : eve.name);
    expect(cookiesSent).toContain(`berite_session=${planted}`);
    for (const [method, path, body] of [['DELETE', '/v1/session'], ['DELETE', '/v1/sessions'], ['PUT', '/v1/me/password', { old: eve.password, password: eve.password }],
      ['POST', '/v1/accounts', { name: 'x', role: 'viewer', confirm: eve.password }]] as [string, string, object?][]) {
      expect((await ask(p, method, path, body)).status, `${method} ${path}`).toBe(401);
    }
    await signIn(p, efe); // and signing in works next to it
    expect(await who(p)).toBe(efe.name);
    await empty.close();
  });
}

for (const host of ['berite.localhost', '127.0.0.1', 'localhost']) {
  test(`on http://${host}: a plain cookie without Secure, kept and sent`, async ({ browser }) => {
    const ctx = await newContext(browser);
    const page = await open(ctx, `http://${host}:${berite.port}`);
    await signIn(page, efe);
    const cookies = await jar(ctx);
    expect(cookies.map((c) => c.name)).toEqual(['berite_known', 'berite_session']);
    for (const c of cookies) expect(c).toMatchObject({ domain: host, path: '/', secure: false, httpOnly: true, sameSite: 'Lax' });
    expect(await who(page)).toBe(efe.name);
    expect((await ask(page, 'DELETE', '/v1/session')).status).toBe(204);
    expect((await jar(ctx)).map((c) => c.name)).toEqual(['berite_known']);
    await ctx.close();
  });
}

test('a dead session from https://berite.localhost does not stop signing in on http://berite.localhost', async ({ browser }) => {
  const ctx = await newContext(browser);
  const page = await open(ctx, `https://berite.localhost:${ports.passes}`);
  await signIn(page, efe);
  expect((await jar(ctx)).map((c) => c.name)).toEqual(['__Host-berite_known', '__Host-berite_session']);
  const elsewhere = await newContext(browser);
  const phone = await open(elsewhere, `http://127.0.0.1:${berite.port}`);
  await signIn(phone, efe);
  expect((await ask(phone, 'DELETE', '/v1/sessions')).status).toBe(204);
  await elsewhere.close();
  expect(await who(page)).toBe('401 not signed in');
  await page.goto(`http://berite.localhost:${berite.port}/healthz`);
  await signIn(page, efe);
  expect(await who(page)).toBe(efe.name);
  await ctx.close();
});
