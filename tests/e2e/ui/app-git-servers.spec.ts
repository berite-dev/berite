import { test, expect, type Page } from '@playwright/test';
import { ADMIN, TOKEN, axe0, noHScroll, ready } from './app-helpers';

// Git servers saved in the browser, on Integrations and Repositories. A small stand-in for /v1 keeps the servers, so every
// step is a click of an Admin and every check is what he sees or what was sent. No server and no real login is needed.
// Env: BERITE_API_TOKEN (any value), optional BERITE_E2E_OUT (screenshots).
const OUT = process.env.BERITE_E2E_OUT ?? '';
test.use({ viewport: { width: 1280, height: 800 } });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

const SAVED = '2026-12-20T08:12:00Z', START = '2026-12-10T08:00:00Z', PASSWORD = 'four words in a row', PEM = '-----BEGIN CERTIFICATE-----\nMADEUP\n-----END CERTIFICATE-----';
type Conn = { id: number; kind: string; name: string; settings: Record<string, string>; login_set: boolean; saved_at: string | null; state: string | null; checked_at: string | null; testing: boolean; webhook: boolean; repos: number; old_hook: boolean };
type Repo = { id: number; provider: string; url: string; full_name: string; created_at: string; connection: number | null };
type Env = { kind: string; state: string; reason: string | null; settings: string[] };
type Body = { kind?: string; name?: string; settings?: Record<string, string>; login?: { token: string }; confirm?: string; connection?: number; url?: string };
const conn = (id: number, kind: string, address: string, more: Partial<Conn> = {}): Conn => ({ id, kind, name: address.slice(8), settings: kind === 'github' ? { address } : { address, ca: '' }, login_set: true, saved_at: SAVED,
  state: 'works', checked_at: SAVED, testing: false, webhook: false, repos: 0, old_hook: false, ...more });
/** As Berite comes: github.com and gitlab.com without a login. */
const SEEDED = () => [conn(1, 'github', 'https://github.com', { login_set: false, saved_at: null, state: null, checked_at: null }), conn(2, 'gitlab', 'https://gitlab.com', { login_set: false, saved_at: null, state: null, checked_at: null })];
const repo = (id: number, provider: string, host: string, connection: number | null, full_name = `acme/app-${id}`): Repo => ({ id, provider, url: `https://${host}/${full_name}`, full_name, created_at: SAVED, connection });

/** The stand-in. `answer` is what the next test of a login finds, null = no worker answers; `refuse` what the next change is refused with. */
class Fake {
  connections = SEEDED();
  repos: Repo[] = [];
  env: Env[] = [];
  scans: object[] = [];
  key_set = true;
  old_key = 0;
  worker = 'running';
  me: object = ADMIN;
  answer: string | null = 'works';
  /** How long a test takes; 0 = its answer is there before the page reads again. */
  wait = 1200;
  refuse: [number, string] | null = null;
  /** The provider entries of .env, for the kinds that go on from there. */
  fromEnv: object[] = [];
  sent: [string, string, Body][] = [];
  asked: string[] = [];

  async start(page: Page) {
    await page.route(/\/(v1|readyz)\b/, async (r) => {
      const { pathname } = new URL(r.request().url()), method = r.request().method();
      this.asked.push(`${method} ${pathname}`);
      const body: Body = method === 'GET' ? {} : r.request().postDataJSON() ?? {};
      if (method !== 'GET') this.sent.push([method, pathname, body]);
      const [status, json] = this.reply(method, pathname, body);
      await r.fulfill(status === 204 ? { status } : { status, json });
    });
  }

  reply(method: string, path: string, body: Body): [number, unknown] {
    const at = /^\/v1\/connections(?:\/(\d+)(?:\/(test|hook))?)?$/.exec(path);
    if (method === 'GET' && at) return [200, { connections: this.connections, key_set: this.key_set, old_key: this.old_key, env: this.env }];
    if (at) {
      if (this.refuse) { const [status, error] = this.refuse; this.refuse = null; return [status, { error }]; }
      if ((method === 'PUT' || at[2] === 'hook' || (method === 'POST' && !at[1])) && body.confirm !== PASSWORD) return [403, { error: 'your password is wrong' }];
      const now = new Date().toISOString();
      if (!at[1]) {
        const c = conn(Math.max(...this.connections.map((x) => x.id)) + 1, body.kind!, body.settings!.address, { name: body.name!, settings: body.settings!, login_set: !!body.login!.token, saved_at: now, state: null, checked_at: null });
        this.connections.push(c);
        return [201, { ...c }];
      }
      const c = this.connections.find((x) => x.id === Number(at[1]));
      if (!c) return [404, { error: 'connection not found' }];
      if (method === 'DELETE') { this.connections = this.connections.filter((x) => x !== c); return [204, null]; }
      if (method === 'PATCH') c.name = body.name!;
      if (method === 'PUT') Object.assign(c, { webhook: c.webhook && c.settings.address === body.settings!.address, settings: body.settings, login_set: !!body.login!.token, saved_at: now, state: null, checked_at: null });
      if (at[2] === 'hook') { c.webhook = true; return [201, { secret: 'made-up-webhook-secret', connection: c }]; }
      if (at[2] === 'test') {
        const end = () => { c.testing = false; if (this.answer) Object.assign(c, { state: this.answer, checked_at: new Date().toISOString() }); };
        c.testing = true;
        if (!this.wait) { const reply = { ...c }; end(); return [202, reply]; }
        setTimeout(end, this.wait);
      }
      return [200, { ...c }];
    }
    if (method === 'POST' && path === '/v1/repos') {
      const host = body.url!.split('/')[2], c = this.connections.find((x) => x.id === body.connection) ?? this.connections.find((x) => x.settings.address === `https://${host}`)!;
      const old = this.repos.find((x) => x.url === body.url);
      if (old) { old.connection = c.id; return [200, { ...old }]; }
      this.repos.unshift(repo(this.repos.length + 50, c.kind, host, c.id, body.url!.split('/').slice(3).join('/')));
      return [201, this.repos[0]];
    }
    const providers = [...this.connections.filter((c) => c.saved_at || c.state), ...this.fromEnv, ...this.connections.filter((c) => !c.saved_at && !c.state && !this.fromEnv.some((e) => (e as { name: string }).name === c.kind))].map((c) => ('settings' in c ? {
      name: (c as Conn).kind, host: (c as Conn).settings.address.slice(8), title: (c as Conn).name, connection: (c as Conn).id, saved_at: (c as Conn).saved_at, token_set: (c as Conn).login_set, webhook: (c as Conn).webhook, since: START,
      checked_at: (c as Conn).checked_at, check_error: [null, 'works'].includes((c as Conn).state) ? null : (c as Conn).state } : c));
    const answers: Record<string, unknown> = {
      '/v1/me': this.me, '/v1/repos': { repos: this.repos, worker: this.worker, providers }, '/v1/scans': { scans: this.scans },
      '/v1/meta': { name: 'berite', version: '0.0.0', ai: { enabled: false }, mcp: { enabled: false } }, '/v1/openproject': { enabled: false }, '/v1/taiga': { enabled: false }, '/v1/chat': { server: null },
      '/v1/registry': { host: null, lines: [], login_set: null }, '/v1/outbound': { destinations: [] }, '/v1/findings/counts': { open: 0, kinds: {} },
    };
    return [200, answers[path] ?? {}];
  }
}

async function open(page: Page, hash: string) {
  await page.goto('about:blank');
  await page.goto(`/app/#/${hash}`);
  await ready(page);
  await expect(page.locator('main :is(h1, h2):visible').first()).toBeVisible();
}
const side = (page: Page) => page.getByRole('complementary');
const press = (page: Page, name: string | RegExp) => side(page).getByRole('button', { name, exact: typeof name === 'string' }).click();
const field = (page: Page, name: string) => side(page).getByLabel(name, { exact: true });
const state = (page: Page) => side(page).locator('.int-state');
const card = (page: Page, name: string) => page.locator('.ints-group li').filter({ has: page.getByRole('heading', { level: 3, name, exact: true }) });
const said = (page: Page) => side(page).getByRole('status').first();
const primary = (page: Page) => side(page).locator('.btn.primary');
async function type(page: Page, fields: Record<string, string>) { for (const [name, text] of Object.entries(fields)) await field(page, name).fill(text); }
const two = (fake: Fake, more: Partial<Conn> = {}) => fake.connections.push(conn(4, 'gitea', 'https://git.example.org', { repos: 3 }), conn(5, 'gitea', 'https://code.example.org:3000', { name: 'Build server', ...more }));

test('GS-01 from nothing to a server that works: address, token, password; the test follows by itself and nothing is restarted', async ({ page }) => {
  const fake = new Fake();
  await fake.start(page);
  await open(page, 'integrations');
  await card(page, 'GitLab').getByRole('link', { name: 'Set up: GitLab' }).click();
  await expect(side(page).getByRole('heading', { level: 2 })).toBeFocused();
  await expect(side(page).getByRole('heading', { level: 3 })).toHaveText('Set it up');
  await expect(side(page)).not.toContainText(/restart|\.env/);
  await expect(field(page, 'Address'), 'gitlab.com is the usual one').toHaveValue('https://gitlab.com');
  await expect(primary(page), 'one main action').toHaveText(['Save and test']);
  await type(page, { Address: ' GitLab.Example.org/ ', 'Access token': ' made-up-token\n', 'Your own password': PASSWORD });
  await press(page, 'Save and test');
  await expect(said(page)).toHaveText('Testing gitlab.example.org…');
  await expect(state(page).first()).toHaveText('Not checked, testing now');
  await expect(said(page)).toHaveText('Tested gitlab.example.org: Connected, token accepted.', { timeout: 10_000 });
  expect(fake.sent).toEqual([['POST', '/v1/connections', { kind: 'gitlab', name: 'gitlab.example.org', settings: { address: 'https://gitlab.example.org', ca: '' }, login: { token: 'made-up-token' }, confirm: PASSWORD }],
    ['POST', '/v1/connections/3/test', {}]]);
  await expect(card(page, 'GitLab').locator('.int-state')).toHaveText('Connected, token accepted');
  // gitlab.com is still there, for public repositories
  await expect(side(page).getByRole('heading', { level: 3 })).toHaveText(['gitlab.example.org', 'gitlab.com']);
  await expect(side(page).getByRole('button', { name: 'gitlab.example.org', exact: true })).toHaveAttribute('aria-expanded', 'true');
  await expect(primary(page), 'what comes next').toHaveText(['Add a repository']);
  await primary(page).click();
  await expect(page).toHaveURL(/#\/repos$/);
  await expect(page.locator('#repo-url-hint')).toContainText('An https URL on gitlab.example.org, github.com or gitlab.com,');
});

test('GS-02 github.com and gitlab.com are there already: the first login goes into them, a second one beside them', async ({ page }) => {
  const fake = new Fake();
  await fake.start(page);
  await open(page, 'integrations?open=github');
  await expect(field(page, 'Address'), 'GitHub has one address').toHaveCount(0);
  await type(page, { 'Access token': 'made-up-1', 'Your own password': PASSWORD });
  await press(page, 'Save and test');
  await expect(said(page)).toHaveText('Tested github.com: Connected, token accepted.', { timeout: 10_000 });
  await press(page, 'Add another server');
  await expect(side(page).getByRole('heading', { level: 3 })).toHaveText('Add a GitHub server');
  await type(page, { 'Access token': 'made-up-2', 'Your own password': PASSWORD });
  await press(page, 'Save and test');
  await expect(said(page)).toHaveText('Tested github.com 2: Connected, token accepted.', { timeout: 10_000 });
  await open(page, 'integrations?open=gitlab');
  await type(page, { 'Access token': 'made-up-3', 'Your own password': PASSWORD });
  await press(page, 'Save and test');
  await expect(said(page)).toHaveText('Tested gitlab.com: Connected, token accepted.', { timeout: 10_000 });
  expect(fake.sent.filter(([, path]) => !path.endsWith('/test')).map(([method, path, b]) => [method, path, b.name])).toEqual([['PUT', '/v1/connections/1', undefined], ['POST', '/v1/connections', 'github.com 2'], ['PUT', '/v1/connections/2', undefined]]);
  await expect(card(page, 'GitHub').locator('.int-state')).toHaveText('Connected, 2 servers');
});

test('GS-03 Forgejo has its own way in, and its servers are in the list of Gitea', async ({ page }) => {
  const fake = new Fake();
  await fake.start(page);
  await open(page, 'integrations');
  await card(page, 'Forgejo').getByRole('link').click();
  await expect(side(page)).toContainText('Make a user for Berite in Forgejo');
  await type(page, { Address: 'https://forge.example.org:3000', 'Your own password': PASSWORD });
  await press(page, 'Save and test');
  await expect(side(page).getByRole('heading', { level: 2 })).toHaveText('Gitea');
  await expect(state(page), 'an empty token is allowed here').toHaveText('Not set up, public repositories only');
  await expect(primary(page)).toHaveText(['Add a login']);
  expect(fake.sent.map(([method, path, b]) => [method, path, b.kind, b.login])).toEqual([['POST', '/v1/connections', 'gitea', { token: '' }]]);
  await open(page, 'integrations?open=forgejo');
  await expect(state(page)).toHaveText('Not known');
  await expect(side(page)).toContainText('Your Gitea and Forgejo servers are in one list, under Gitea: Berite can’t tell the two apart.');
  await side(page).getByRole('link', { name: 'Open Gitea' }).click();
  await expect(side(page).getByRole('heading', { level: 2 })).toHaveText('Gitea');
});

test('GS-04 a second server: each has its state, the card names the one that is broken and opens it', async ({ page }) => {
  const fake = new Fake();
  two(fake, { state: 'refused' });
  await fake.start(page);
  await open(page, 'integrations');
  await expect(card(page, 'Gitea').locator('.int-state')).toHaveText('Needs attention, Build server: login not accepted');
  await card(page, 'Gitea').getByRole('link', { name: 'Fix: Gitea' }).click();
  await expect(state(page)).toHaveText(['Connected, token accepted', 'Needs attention, login not accepted']);
  await expect(side(page).locator('dl')).toHaveCount(1);
  await expect(side(page)).toContainText('Gitea doesn’t accept the token: it is wrong, deleted or expired, or its user is blocked. Make a new one and change the login.');
  await expect(primary(page)).toHaveText(['Change the login']);
  await press(page, 'git.example.org');
  await expect(side(page).getByRole('button', { name: 'git.example.org', exact: true })).toHaveAttribute('aria-expanded', 'true');
  await expect(side(page).getByRole('button', { name: 'Build server', exact: true })).toHaveAttribute('aria-expanded', 'false');
  await expect(primary(page)).toHaveText(['Test']);
  await press(page, 'git.example.org');
  await expect(side(page).locator('dl')).toHaveCount(0);

  await press(page, 'Add another server');
  await expect(field(page, 'Address')).toBeFocused();
  await type(page, { Address: 'https://git.example.org', 'Access token': 'x', Name: 'Team B', 'Your own password': PASSWORD });
  await press(page, 'Save and test');
  await expect(said(page)).toHaveText('Tested Team B: Connected, token accepted.', { timeout: 10_000 });
  await expect(side(page).getByRole('heading', { level: 3 })).toHaveText(['git.example.org', 'Build server', 'Team B']);
});

test('GS-05 rename, change a login, test again and delete', async ({ page }) => {
  const fake = new Fake();
  fake.connections.push(conn(4, 'gitea', 'https://git.example.org', { repos: 3, webhook: true, settings: { address: 'https://git.example.org', ca: PEM } }));
  await fake.start(page);
  await open(page, 'integrations?open=gitea');
  await press(page, 'Rename git.example.org');
  await expect(field(page, 'Name')).toBeFocused();
  await expect(field(page, 'Name')).toHaveValue('git.example.org');
  fake.refuse = [409, 'this name is taken'];
  await type(page, { Name: 'gitlab.com' });
  await press(page, 'Save the name');
  await expect(side(page).getByRole('alert')).toHaveText('This name is taken.');
  await type(page, { Name: 'Our Gitea' });
  await press(page, 'Save the name');
  await expect(side(page).getByRole('heading', { level: 3, name: 'Our Gitea' })).toBeFocused();

  // the address alone can't be changed: the token is typed again
  await press(page, 'Change the address of Our Gitea');
  await expect(field(page, 'Address')).toBeFocused();
  await expect(field(page, 'Address')).toHaveAccessibleDescription(/its webhook stops until you make a new secret/);
  await expect(field(page, 'The CA’s certificate'), 'the certificate isn’t secret, so it stays').toHaveValue(PEM);
  await expect(field(page, 'Access token')).toHaveAttribute('required', '');
  await type(page, { Address: 'https://git.example.org:8443', 'Your own password': PASSWORD });
  await press(page, 'Save and test');
  expect(fake.sent.filter(([method]) => method === 'PUT'), 'nothing is sent without a token').toEqual([]);
  fake.answer = 'unreachable';
  await type(page, { 'Access token': 'made-up-4' });
  await press(page, 'Save and test');
  await expect(said(page)).toHaveText('Tested Our Gitea: Needs attention, not reachable.', { timeout: 10_000 });
  await expect(side(page).getByRole('button', { name: 'Set up the webhook of Our Gitea' }), 'another address is another server').toBeVisible();
  fake.connections.at(-1)!.webhook = true; // somebody made a new secret
  expect(fake.sent.at(-2)).toEqual(['PUT', '/v1/connections/4', { settings: { address: 'https://git.example.org:8443', ca: PEM }, login: { token: 'made-up-4' }, confirm: PASSWORD }]);

  fake.answer = 'works';
  await press(page, 'Test');
  await expect(side(page).getByRole('button', { name: 'Testing…' })).toHaveAttribute('aria-disabled', 'true');
  await expect(said(page)).toHaveText('Tested Our Gitea: Connected, token accepted.', { timeout: 10_000 });

  await press(page, 'Delete Our Gitea');
  await expect(side(page).getByRole('button', { name: 'Cancel' }), 'the safe choice has the focus').toBeFocused();
  await expect(side(page).locator('.side-steps')).toContainText('3 repositories can’t be scanned any more, until you save a server with this address again. Findings and scans stay. Its token is deleted for good. Its webhook stops working.');
  await press(page, 'Cancel');
  expect(fake.sent.filter(([method]) => method === 'DELETE')).toEqual([]);
  await press(page, 'Delete Our Gitea');
  await press(page, 'Delete Our Gitea'); // the question's own button
  await expect(said(page)).toHaveText('Deleted Our Gitea.');
  await expect(side(page).getByRole('heading', { level: 3 })).toHaveText('Set it up');
  await expect(side(page).getByRole('heading', { level: 2 })).toBeFocused();
  await expect(card(page, 'Gitea').locator('.int-state')).toHaveText('Not set up');
});

test('GS-06 the webhook: its address with a copy button, and its secret once', async ({ page, browserName, baseURL }) => {
  if (browserName === 'chromium') await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
  const fake = new Fake();
  fake.connections.push(conn(4, 'gitea', 'https://git.example.org', { repos: 1, old_hook: true }));
  await fake.start(page);
  await open(page, 'integrations?open=gitea');
  await press(page, 'Set up the webhook of git.example.org');
  const address = `${new URL(baseURL!).origin}/v1/hooks/c/4`, copied = () => page.evaluate(() => navigator.clipboard.readText());
  await expect(side(page).locator('.copy pre')).toHaveText([address]);
  await expect(side(page)).toContainText('The old one, /v1/hooks/gitea, goes on working with the secret from .env.');
  await press(page, 'Copy the address');
  await expect(side(page).getByText('Copied.')).toBeVisible();
  if (browserName === 'chromium') expect(await copied()).toBe(address);
  await type(page, { 'Your own password': 'wrong' });
  await press(page, 'Make the secret');
  await expect(side(page).getByRole('alert')).toHaveText('Your password is wrong.');
  await type(page, { 'Your own password': PASSWORD });
  await press(page, 'Make the secret');
  await expect(side(page).locator('.once')).toContainText('Copy the secret now. Berite shows it only this once.');
  await expect(side(page).locator('.copy pre')).toHaveText([address, 'made-up-webhook-secret']);
  await press(page, 'Copy the secret');
  if (browserName === 'chromium') await expect.poll(copied).toBe('made-up-webhook-secret');
  await press(page, 'Done');
  await expect(page.locator('body')).not.toContainText('made-up-webhook-secret');
  await press(page, 'Show the webhook of git.example.org');
  await expect(side(page)).toContainText('There is a secret already, and Berite can’t show it again. A new one replaces it at once, so put it into Gitea too.');
  await expect(side(page).locator('.copy pre')).toHaveText([address]);
  await expect(side(page).getByRole('button', { name: 'Make a new secret' })).toBeVisible();
});

test('GS-07 a saved token is nowhere in the page again; the field says when it was saved', async ({ page }) => {
  const fake = new Fake(), secret = 'made-up-token-1234567890';
  await fake.start(page);
  await open(page, 'integrations?open=gitea');
  await expect(field(page, 'Access token')).toHaveAttribute('type', 'password');
  await expect(field(page, 'Access token'), 'no browser fills in the password for Berite here').toHaveAttribute('autocomplete', 'off');
  await type(page, { Address: 'https://git.example.org', 'Access token': secret, 'Your own password': PASSWORD });
  await press(page, 'Save and test');
  await expect(said(page)).toHaveText(/^Tested/, { timeout: 10_000 });
  await expect(side(page).locator('dd').nth(1)).toContainText(/^Saved \d{4}-\d\d-\d\d \d\d:\d\d/);
  await press(page, 'Change the token of git.example.org');
  await expect(field(page, 'Access token')).toHaveValue('');
  await expect(field(page, 'Access token')).toHaveAccessibleDescription(/^The token saved on \d{4}-\d\d-\d\d \d\d:\d\d can’t be shown or used again\. Type one also if only the address changes\.$/);
  await type(page, { 'Access token': secret });
  await press(page, 'Cancel');
  await press(page, 'Change the token of git.example.org');
  await expect(field(page, 'Access token'), 'not even one that wasn’t sent').toHaveValue('');
  const kept = await page.evaluate(() => JSON.stringify([document.documentElement.outerHTML, [...document.querySelectorAll('input, textarea')].map((e) => (e as HTMLInputElement).value), { ...localStorage }, { ...sessionStorage }, location.href]));
  for (const part of [secret, secret.slice(0, 12), secret.slice(-6), PASSWORD]) expect(kept).not.toContain(part);
});

test('GS-08 a refused field is marked and keeps the password; a wrong password asks for that alone', async ({ page }) => {
  const fake = new Fake();
  two(fake);
  await fake.start(page);
  await open(page, 'integrations?open=gitea');
  await press(page, 'Add another server');
  await type(page, { Address: 'https://localhost', 'Access token': 'x', 'Your own password': PASSWORD });
  for (const [error, name, text] of [
    ['address leads to the machine Berite runs on, or to no server at all (localhost, 127.0.0.0/8, 0.0.0.0/8, 169.254.0.0/16)', 'Address', 'Address leads to the machine Berite runs on, or to no server at all (localhost, 127.0.0.0/8, 0.0.0.0/8, 169.254.0.0/16).'],
    ['address: Berite never connects to port 80, 3128 or 10250', 'Address', 'Address: Berite never connects to port 80, 3128 or 10250.'],
    ['token must be at most 4096 letters, digits and signs, without a space or a line break', 'Access token', 'Token must be at most 4096 letters, digits and signs, without a space or a line break.'],
    ['ca holds a private key: leave only the certificates', 'The CA’s certificate', 'The certificate holds a private key: leave only the certificates.'],
    ['this name is taken', 'Name', 'This name is taken.'],
  ]) {
    fake.refuse = [400, error];
    await press(page, 'Save and test');
    await expect(side(page).getByRole('alert')).toHaveText(text);
    await expect(field(page, name)).toBeFocused();
    await expect(field(page, name)).toHaveAttribute('aria-invalid', 'true');
    await expect(field(page, name)).toHaveAccessibleDescription(new RegExp(text.slice(0, 20).replace(/[()]/g, '.')));
    await expect(side(page).locator('[aria-invalid]')).toHaveCount(1);
    await expect(field(page, 'Your own password')).toHaveValue(PASSWORD);
  }
  await type(page, { 'Your own password': 'wrong' });
  await press(page, 'Save and test');
  await expect(side(page).getByRole('alert')).toHaveText('Your password is wrong.');
  await expect(field(page, 'Your own password')).toBeFocused();
  await expect(field(page, 'Your own password')).toHaveValue('');
  await expect(field(page, 'Access token')).toHaveValue('x');
  await expect(side(page).locator('[aria-invalid]')).toHaveCount(0);
});

test('GS-09 nobody answers the test: after the wait the page says so, and why when it knows', async ({ page }) => {
  const fake = new Fake();
  two(fake);
  fake.answer = null;
  await fake.start(page);
  await open(page, 'integrations?open=gitea&server=4');
  await press(page, 'Test');
  await expect(said(page)).toHaveText('No answer within a minute. Test it again.', { timeout: 10_000 });
  await expect(state(page).first(), 'the last answer still counts').toHaveText('Connected, token accepted');
  fake.worker = 'stopped';
  await press(page, 'Test');
  await expect(said(page)).toHaveText(/^No answer within a minute\. Berite’s worker isn’t running/, { timeout: 10_000 });
  await expect(state(page).first()).toHaveText('Not checked, the worker isn’t running');
});

test('GS-19 an answer that is there before the page reads again is told too, for a test and for a new login', async ({ page }) => {
  const fake = new Fake();
  two(fake);
  fake.wait = 0;
  await fake.start(page);
  await open(page, 'integrations?open=gitea&server=4');
  await press(page, 'Test');
  await expect(said(page)).toHaveText('Tested git.example.org: Connected, token accepted.', { timeout: 10_000 });
  fake.answer = 'refused';
  await press(page, 'Change the token of git.example.org');
  await type(page, { 'Access token': 'made-up-token', 'Your own password': PASSWORD });
  await press(page, 'Save and test');
  await expect(said(page)).toHaveText('Tested git.example.org: Needs attention, login not accepted.', { timeout: 10_000 });
  await press(page, 'Add another server');
  await type(page, { Address: 'new.example.org', 'Access token': 'made-up-token', 'Your own password': PASSWORD });
  await press(page, 'Save and test');
  await expect(said(page)).toHaveText('Tested new.example.org: Needs attention, login not accepted.', { timeout: 10_000 });
});

test('GS-20 a Gitea repository stays one after its server was deleted: pull request #7, not merge request !7', async ({ page }) => {
  const fake = new Fake();
  fake.repos = [repo(7, 'gitea', 'git.example.org', 4)];
  fake.scans = [{ id: 9, repo: fake.repos[0].url, repo_id: 7, pr: 7, ref: 'a'.repeat(40), commit: 'a'.repeat(40), status: 'done', error: null, created_at: SAVED, started_at: SAVED, finished_at: SAVED, findings: 1 }];
  await fake.start(page);
  await open(page, 'repos');
  await expect(page.locator('table.repos tbody')).toContainText('#7');
  await expect(page.locator('table.repos tbody')).not.toContainText('!7');
});

test('GS-21 a login from .env that was deleted here: the panel doesn’t say that Berite has it', async ({ page }) => {
  const fake = new Fake();
  fake.env = [{ kind: 'gitlab', state: 'taken', reason: null, settings: ['BERITE_GITLAB_TOKEN', 'BERITE_GITLAB_URL'] }];
  await fake.start(page);
  await open(page, 'integrations?open=gitlab');
  await expect(side(page).locator('.env-lines')).toHaveText('Berite saved the login from .env once. It was deleted here since, so nothing uses it any more. You can delete from .env:BERITE_GITLAB_TOKENBERITE_GITLAB_URL');
});

const PROVIDER = (name: string, host: string, more: object = {}) => ({ name, host, title: null, connection: null, saved_at: null, token_set: true, webhook: false, since: START, checked_at: SAVED, check_error: null, ...more });
test('GS-10 without a key: what .env sets works and can be changed there, and the line to add is named, for Compose and Helm', async ({ page }) => {
  const fake = new Fake();
  fake.key_set = false;
  fake.fromEnv = [PROVIDER('github', 'github.com'), PROVIDER('gitlab', 'gitlab.com', { token_set: false, checked_at: null })];
  fake.env = [{ kind: 'github', state: 'env', reason: null, settings: ['BERITE_GITHUB_TOKEN'] }];
  await fake.start(page);
  await open(page, 'integrations?open=github');
  await expect(state(page).first()).toHaveText('Connected');
  await expect(side(page).getByRole('heading', { level: 3 })).toHaveText(['Change it', 'Save it here instead']);
  await expect(side(page)).toContainText('This login comes from .env.');
  await expect(side(page).locator('.copy pre')).toHaveText(['BERITE_GITHUB_TOKEN=\nBERITE_GITHUB_WEBHOOK_SECRET=', 'docker compose up -d', 'openssl rand -hex 32', 'BERITE_CONNECTION_KEY=', 'docker compose up -d']);
  await open(page, 'integrations?open=gitlab');
  await expect(side(page).getByRole('heading', { level: 3 }), 'a new one is saved here, not in .env').toHaveText(['Set it up']);
  await expect(side(page)).toContainText('Berite needs a key once. Then you type in the address and the login on this page, without a restart.');
  await expect(side(page).locator('.copy pre')).toHaveText(['openssl rand -hex 32', 'BERITE_CONNECTION_KEY=', 'docker compose up -d']);
  await press(page, 'Helm');
  await expect(side(page).locator('ol')).toContainText('Add it to the Secret berite-env under this name.');
  await expect(side(page).locator('.copy pre')).toHaveText(['openssl rand -hex 32', 'BERITE_CONNECTION_KEY=']);
  await expect(side(page).locator('input')).toHaveCount(0);
});

test('GS-11 what became of the lines in .env, and a server somebody changed outside Berite', async ({ page }) => {
  const fake = new Fake();
  await fake.start(page);
  const gitea = (more: Partial<Conn> = {}) => [...SEEDED(), conn(4, 'gitea', 'https://git.example.org', { repos: 2, ...more })];
  const lines = ['BERITE_GITEA_TOKEN', 'BERITE_GITEA_URL'];
  const show = async () => { await open(page, 'integrations?open=gitea'); return side(page); };

  Object.assign(fake, { connections: gitea(), env: [{ kind: 'gitea', state: 'taken', reason: null, settings: lines }] });
  await expect(await show()).toContainText('Berite has saved the login from .env and doesn’t need it there any more. You can delete from .env:');
  await expect(side(page).locator('.env-lines li')).toHaveText(lines);
  await expect(card(page, 'Gitea').locator('.int-state')).toHaveText('Connected, token accepted');
  fake.env[0].settings = []; // the last line is for another kind too, which still needs it
  await expect((await show()).locator('.env-lines')).toBeEmpty();

  fake.env[0] = { kind: 'gitea', state: 'changed', reason: null, settings: lines };
  await expect(await show()).toContainText('A line in .env has changed, but Berite doesn’t use it any more. If it is a new token, change the login here. Then delete from .env:');
  await expect(side(page).locator('.env-lines li')).toHaveText(lines);
  await expect(card(page, 'Gitea').locator('.int-state'), 'or somebody believes a leaked token is replaced').toHaveText('Needs attention, changed in .env, not used');

  Object.assign(fake, { connections: SEEDED(), fromEnv: [PROVIDER('gitea', '127.0.0.2:3000')], env: [{ kind: 'gitea', state: 'refused', reason: 'address leads to the machine Berite runs on', settings: lines }] });
  await expect(await show()).toContainText('This login comes from .env and goes on working. Berite can’t save it here: address leads to the machine Berite runs on.');
  await expect(state(page)).toHaveText('Connected, token accepted');
  await expect(side(page).getByRole('button', { name: /Test|Change|Delete|Rename|webhook/ }), 'nothing here can change it').toHaveCount(0);
  await expect(side(page).getByRole('button', { name: 'Add another server' })).toBeVisible();

  Object.assign(fake, { fromEnv: [], env: [] });
  for (const [answer, fact, why] of [['changed', 'changed outside Berite', 'Somebody changed this server in the database and not on this page, so Berite doesn’t use it. Check the address, then save it again with its token.'],
    ['lost', 'its login is gone', 'The key for this login was lost, so nobody can open it any more. Save it again with its token.'],
    ['untrusted', 'certificate not trusted', 'The certificate of this Gitea isn’t trusted.']]) {
    fake.connections = gitea({ state: answer, ...(answer === 'lost' && { login_set: false, saved_at: null }) });
    await expect(await show()).toContainText(why);
    await expect(state(page)).toHaveText(`Needs attention, ${fact}`);
    await expect(primary(page)).toHaveText(['Change the login']);
    await press(page, 'Change the login');
    await expect(field(page, 'The CA’s certificate'), 'its field is open when it is what’s missing').toBeVisible({ visible: answer === 'untrusted' });
  }
  fake.old_key = 2;
  await open(page, 'integrations');
  await expect(page.getByRole('main')).toContainText('2 saved logins still on the old key. Keep both keys in BERITE_CONNECTION_KEY until this line is gone.');
});

test('GS-12 a failed call for the saved servers reads as not known, and no step or button is offered', async ({ page }) => {
  const fake = new Fake();
  two(fake);
  await fake.start(page);
  await page.route('**/v1/connections', (r) => r.fulfill({ status: 500, json: { error: 'internal error' } }));
  await open(page, 'integrations?open=gitea');
  await expect(page.getByRole('main').getByRole('alert').first()).toContainText('Couldn’t load the saved Git servers: internal error.');
  await expect(state(page)).toHaveText('Not known');
  await expect(side(page).locator('input, ol')).toHaveCount(0);
});

test('GS-13 Repositories: two logins for one server, which one a new repository uses, and a server that was deleted', async ({ page }) => {
  const fake = new Fake();
  fake.connections = [conn(1, 'github', 'https://github.com'), conn(6, 'github', 'https://github.com', { name: 'acme' }), conn(4, 'gitea', 'https://git.example.org', { state: 'refused' })];
  fake.repos = [repo(3, 'gitea', 'gone.example.org', 9), repo(2, 'github', 'github.com', 6), repo(1, 'github', 'github.com', 1)];
  await fake.start(page);
  await open(page, 'repos');
  await expect(page.locator('section.providers h3')).toHaveText(['GitHub, github.com', 'GitHub, acme', 'Gitea']);
  await expect(page.locator('section.providers .int-state')).toHaveText(['Connected, token accepted', 'Connected, token accepted', 'Needs attention, login not accepted']);
  await expect(page.locator('table.repos td.c-wide:nth-child(2)')).toHaveText(['Gitea', 'GitHub, acme', 'GitHub, github.com']);
  expect(await page.locator('table.repos tbody tr').first().evaluate((tr) => new Set([...(tr as HTMLTableRowElement).cells].map((td) => Math.round(td.getBoundingClientRect().bottom))).size), 'the line under a row is one line, also under its buttons').toBe(1);
  await expect(page.locator('section.providers').getByRole('link')).toHaveText(['Fix it for Gitea, git.example.org']);
  await expect(page.locator('section.providers').getByRole('link')).toHaveAttribute('href', '#/integrations?open=gitea&server=4');
  const url = page.getByLabel('Repository URL'), login = page.getByLabel('Login', { exact: true });
  await url.fill('https://git.example.org/acme/new');
  await expect(login, 'one login: nothing to choose').toHaveCount(0);
  await url.fill('https://github.com/acme/new');
  await expect(login.locator('option')).toHaveText(['github.com', 'acme']);
  await login.selectOption('acme');
  await page.getByRole('button', { name: 'Add repository' }).click();
  await expect(page.locator('.live')).toContainText('Added acme/new.');
  expect(fake.sent.at(-1)).toEqual(['POST', '/v1/repos', { url: 'https://github.com/acme/new', connection: 6 }]);
  await url.fill('https://github.com/acme/app-2.git');
  await expect(login, 'in the list already: its own login, not the first one').toHaveValue('6');
  await url.fill('https://github.com/acme/app-1');
  await expect(login).toHaveValue('1');
  await login.selectOption('acme');
  await page.getByRole('button', { name: 'Add repository' }).click();
  await expect(page.locator('.live')).toContainText('acme/app-1 uses the login acme now.');
  await expect(page.locator('table.repos td.c-wide:nth-child(2)').last()).toHaveText('GitHub, acme');
  await page.getByRole('button', { name: 'Scan acme/app-3' }).click();
  await expect(page.locator('#ref-hint-3')).toContainText('Its Git server was deleted in Berite. An Admin saves it again under Integrations.');
  await axe0(page, 'repositories with two logins');
  for (const width of [1000, 920, 840, 800, 780, 720]) {
    await page.setViewportSize({ width, height: 800 });
    await page.reload();
    await ready(page);
    const menu = page.getByRole('button', { name: 'Open menu' });
    if (await menu.count()) await menu.click();
    await expect(page.locator('table.repos td.actions .btn')).toHaveCount(2 * fake.repos.length);
    expect(await page.locator('.list:has(table.repos)').evaluate((l) => l.scrollWidth - l.clientWidth), `${width}px beside the open menu: Remove isn't cut off`).toBeLessThanOrEqual(1);
  }
});

test('GS-14 a clone that failed with the login before this one no longer counts', async ({ page }) => {
  const fake = new Fake();
  fake.connections.push(conn(4, 'gitea', 'https://git.example.org', { repos: 1 }));
  fake.repos = [repo(1, 'gitea', 'git.example.org', 4)];
  const failed = (at: string) => ({ id: 7, repo_id: 1, status: 'failed', error: 'clone_failed', commit: null, created_at: at, started_at: at, finished_at: at });
  fake.scans = [failed('2026-12-20T08:12:30Z')];
  await fake.start(page);
  await open(page, 'integrations?open=gitea');
  await expect(state(page)).toHaveText('Needs attention, the last clone failed');
  await expect(side(page).locator('.why')).toHaveText('The repository could not be cloned. Check the branch or commit; a private repository also needs a login that may read it. An Admin sets it under Integrations.');
  fake.scans = [failed('2026-12-20T08:11:30Z')];
  await open(page, 'integrations?open=gitea');
  await expect(state(page)).toHaveText('Connected, token accepted');
});

test('GS-15 the other roles ask for no connection, see every server’s state, and are told who can change it', async ({ page }) => {
  const fake = new Fake();
  two(fake, { state: 'refused' });
  fake.repos = [repo(1, 'gitea', 'git.example.org', 4)];
  await fake.start(page);
  for (const role of ['lead', 'member', 'viewer']) {
    fake.me = { ...ADMIN, admin: false, role };
    await open(page, 'repos');
    await expect(page.locator('section.providers li')).toHaveCount(4);
    await expect(page.locator('section.providers')).toContainText('GitHub has no login. An Admin adds one under Integrations.');
    await expect(page.locator('section.providers')).not.toContainText('BERITE_');
    await expect(page.locator('section.providers a')).toHaveCount(0);
    await expect(page.getByLabel('Repository URL')).toHaveCount(0);
    await page.goto('/app/#/integrations?open=gitea');
    await expect(page.getByText('Only Admins can open this page.')).toBeVisible();
    await expect(side(page)).toHaveCount(0);
  }
  expect(fake.asked.filter((a) => a.includes('connections'))).toEqual([]);
  expect(fake.sent).toEqual([]);
});

test('GS-16 by keyboard only: save a server, test it, and close', async ({ page }) => {
  const fake = new Fake();
  await fake.start(page);
  await open(page, 'integrations');
  const tabTo = async (what: ReturnType<Page['locator']>, key = 'Tab') => {
    for (let n = 0; n < 60; n++) {
      if (await what.evaluate((e) => e === document.activeElement)) {
        expect(await what.evaluate((e) => getComputedStyle(e).outlineStyle), 'a focus ring').not.toBe('none');
        return;
      }
      await page.keyboard.press(key);
    }
    throw new Error(`${key} never reached ${what}`);
  };
  const open_ = card(page, 'Gitea').getByRole('link');
  await open_.focus();
  await page.keyboard.press('Enter');
  await expect(side(page).getByRole('heading', { level: 2 })).toBeFocused();
  for (const [name, text] of [['Address', 'https://git.example.org'], ['Access token', 'made-up'], ['Your own password', PASSWORD]]) {
    await tabTo(field(page, name));
    await page.keyboard.type(text);
  }
  await page.keyboard.press('Enter');
  await expect(side(page).getByRole('heading', { level: 3, name: 'git.example.org' })).toBeFocused();
  await expect(said(page)).toHaveText(/^Tested git\.example\.org: Connected/, { timeout: 10_000 });
  await tabTo(side(page).getByRole('button', { name: 'Test', exact: true }));
  await page.keyboard.press('Space');
  await expect(said(page)).toHaveText('Testing git.example.org…');
  await expect(said(page)).toHaveText(/^Tested git\.example\.org: Connected/, { timeout: 10_000 });
  await tabTo(side(page).getByRole('button', { name: 'Delete git.example.org' }));
  await page.keyboard.press('Enter');
  await page.keyboard.press('Enter'); // on Cancel
  await expect(side(page).getByRole('heading', { level: 3, name: 'git.example.org' })).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(side(page)).toHaveCount(0);
  await expect(open_).toBeFocused();
});

/** The panel in each of its faces: what to open and what to press. */
const FACES: [string, string, (string | RegExp)[]][] = [
  ['new', 'gitlab', []], ['list', 'gitea', []], ['server', 'gitea&server=5', []], ['change', 'gitea&server=5', ['Change the login']], ['rename', 'gitea&server=4', [/^Rename/]],
  ['webhook', 'gitea&server=4', [/webhook/]], ['delete', 'gitea&server=4', [/^Delete/]], ['env', 'github', []],
];
function full() {
  const fake = new Fake();
  two(fake, { state: 'untrusted', name: 'A build server with the longest name that a person can type: 64' });
  fake.env = [{ kind: 'gitea', state: 'taken', reason: null, settings: ['BERITE_GITEA_TOKEN', 'BERITE_GITEA_URL', 'BERITE_GIT_CA_FILE'] }, { kind: 'github', state: 'refused', reason: 'address must be https://github.com for the kind github', settings: ['BERITE_GITHUB_TOKEN'] }];
  fake.fromEnv = [PROVIDER('github', 'github.com')];
  return fake;
}
test('GS-17 axe 0 in both themes for every face of the panel, and no style in the page', async ({ page }) => {
  test.setTimeout(180_000);
  await full().start(page);
  for (const [width, height] of [[1280, 800], [390, 844]]) {
    await page.setViewportSize({ width, height });
    for (const [what, hash, clicks] of FACES) {
      await open(page, `integrations?open=${hash}`);
      for (const c of clicks) await press(page, c);
      await axe0(page, `${width} ${what}`);
      expect(await page.locator('style, [style]').count(), `${what}: no style`).toBe(0);
      if (width === 390) for (const b of await side(page).locator('button, a.btn, input:not(.sr-only), summary').all()) expect((await b.boundingBox())!.height, `${what}: a thumb-sized target, ${await b.textContent()}`).toBeGreaterThanOrEqual(44);
    }
  }
});

test('GS-18 320 px, and wide text spacing: nothing cut, nothing over another, no sideways scrolling', async ({ page }) => {
  test.setTimeout(120_000);
  await full().start(page);
  for (const [width, spacing] of [[320, false], [320, true], [1280, true], [768, true]] as const) {
    await page.setViewportSize({ width, height: 800 });
    for (const [what, hash, clicks] of FACES) {
      await open(page, `integrations?open=${hash}`);
      for (const c of clicks) await press(page, c);
      // WCAG 1.4.12, as a reader's own style sheet would set it
      if (spacing) await page.evaluate(() => { const s = new CSSStyleSheet(); s.replaceSync('* { line-height: 1.5 !important; letter-spacing: 0.12em !important; word-spacing: 0.16em !important } p { margin-bottom: 2em !important }'); document.adoptedStyleSheets = [...document.adoptedStyleSheets, s]; });
      await noHScroll(page);
      const bad = await side(page).evaluate((aside) => {
        const box = aside.getBoundingClientRect(), all = [...aside.querySelectorAll('h2, h3, p, dt, dd > *, label, button, a, input:not(.sr-only), textarea, summary, pre, li')].filter((e) => e.checkVisibility() && (e.textContent !== '' || e.matches('input, textarea')));
        const r = (e: Element) => e.getBoundingClientRect(), leaf = all.filter((e) => !all.some((x) => x !== e && e.contains(x)));
        const cut = all.filter((e) => !e.matches('input, textarea') && (e.scrollWidth > e.clientWidth + 1 && getComputedStyle(e).overflow !== 'visible' || r(e).right > box.right + 1 || r(e).left < box.left - 1));
        const over = leaf.filter((a, i) => leaf.slice(i + 1).some((b) => Math.min(r(a).right, r(b).right) - Math.max(r(a).left, r(b).left) > 1 && Math.min(r(a).bottom, r(b).bottom) - Math.max(r(a).top, r(b).top) > 1));
        return { cut: cut.map((e) => e.outerHTML.slice(0, 80)), over: over.map((e) => e.outerHTML.slice(0, 80)) };
      });
      expect.soft(bad, `${width}${spacing ? ' wide' : ''} ${what}`).toEqual({ cut: [], over: [] });
    }
  }
});

test('the pictures of the panel, when BERITE_E2E_OUT is set', async ({ page }) => {
  test.skip(!OUT, 'BERITE_E2E_OUT not set');
  test.setTimeout(300_000);
  const env = new Fake();
  Object.assign(env, { key_set: false, fromEnv: [PROVIDER('github', 'github.com'), PROVIDER('gitlab', 'gitlab.com', { token_set: false, checked_at: null })], env: [{ kind: 'github', state: 'env', reason: null, settings: ['BERITE_GITHUB_TOKEN'] }] });
  const work = new Fake();
  work.connections = [conn(1, 'github', 'https://github.com', { repos: 2 }), SEEDED()[1], conn(4, 'gitea', 'https://git.example.org', { repos: 3, webhook: true }), conn(5, 'gitea', 'https://code.example.org:3000', { name: 'Build server', state: 'refused', repos: 1 }), conn(6, 'gitlab', 'https://gitlab.example.org')];
  work.repos = [repo(6, 'gitea', 'code.example.org:3000', 5), ...[3, 4, 5].map((id) => repo(id, 'gitea', 'git.example.org', 4)), repo(2, 'github', 'github.com', 1), repo(1, 'github', 'github.com', 1)];
  work.env = [{ kind: 'gitea', state: 'taken', reason: null, settings: ['BERITE_GITEA_TOKEN', 'BERITE_GITEA_URL'] }];
  const shots: [string, Fake, string, (string | RegExp)[]][] = [
    ['1-new', new Fake(), 'integrations?open=gitlab', []], ['2-works', work, 'integrations?open=gitlab&server=6', []], ['3-several', work, 'integrations?open=gitea&server=5', []], ['4-change', work, 'integrations?open=gitea&server=5', ['Change the login']],
    ['5-webhook', work, 'integrations?open=gitea&server=4', [/webhook/]], ['6-delete', work, 'integrations?open=gitea&server=4', [/^Delete/]], ['7-no-key', env, 'integrations?open=gitlab', []], ['8-from-env', env, 'integrations?open=github', []],
    ['9-page', work, 'integrations', []], ['10-repositories', work, 'repos', []]];
  for (const [width, height] of [[1280, 800], [390, 844]]) for (const colorScheme of ['dark', 'light'] as const) {
    await page.setViewportSize({ width, height });
    await page.emulateMedia({ colorScheme });
    for (const [name, fake, hash, clicks] of shots) {
      await page.unrouteAll();
      await fake.start(page);
      await open(page, hash);
      for (const c of clicks) await press(page, c);
      await page.waitForTimeout(150);
      await page.screenshot({ path: `${OUT}/${name}-${width}-${colorScheme}.png` });
    }
  }
});
