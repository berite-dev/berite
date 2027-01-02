import { randomBytes } from 'node:crypto';
import { expect, test, type APIRequestContext, type Browser, type Page } from '@playwright/test';
import { TOKEN, account, axe0, noHScroll, ready, signIn, submitSignIn, type Role } from './app-helpers';

// Accounts in the app: signing in, one-time links, My account, Users, the log, and what each role sees. Against a real
// server, whose accounts global-setup.ts makes; what a test changes, it does to accounts of its own.
// Run alone: BERITE_BASE_URL=http://127.0.0.1:8090 npx playwright test ui/app-accounts --project chromium --project firefox --no-deps
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');
test.use({ viewport: { width: 1280, height: 900 } });

type Person = { name: string; password: string };
const secretWord = () => randomBytes(12).toString('hex');
let api: APIRequestContext; // signed in as the Admin
test.beforeAll(async ({ playwright, baseURL }) => {
  api = await playwright.request.newContext({ baseURL });
  expect((await api.post('/v1/session', { data: account('admin') })).status()).toBe(200);
});
test.afterAll(async () => { await api?.dispose(); });

/** A name that global-setup.ts switches off at the end. */
const newName = () => `e2e-${randomBytes(3).toString('hex')}-${account('admin').name.split('-').at(-1)}`;
/** An account of its own for one test. */
async function person(role: Role = 'member'): Promise<Person & { id: number }> {
  const p = { name: newName(), password: secretWord() };
  const made = await (await api.post('/v1/accounts', { data: { name: p.name, role, confirm: account('admin').password } })).json();
  expect((await api.post('/v1/link', { data: { secret: made.link.split('/').at(-1), password: p.password } })).status()).toBe(204);
  return { ...p, id: made.account.id };
}
const other = async (browser: Browser) => (await browser.newContext()).newPage();
const heading = (page: Page, name: string) => page.getByRole('heading', { level: 1, name, exact: true });
const alert = (page: Page) => page.getByRole('alert').filter({ hasText: /./ });
const side = (page: Page) => page.locator('aside.side');
const once = (page: Page) => page.locator('.once pre');
const form = (page: Page) => heading(page, 'Sign in to Berite');

// ---------- signing in
for (const host of ['berite.localhost', '127.0.0.1']) {
  test(`AC-01 http://${host}: sign in, reload, sign out; scripts see no cookie and the storage stays empty`, async ({ page, baseURL }) => {
    const base = `http://${host}:${new URL(baseURL!).port}`;
    const sent: string[] = [];
    page.on('request', (r) => { if (r.headers().authorization) sent.push(r.url()); });
    await page.goto(`${base}/app/#/scans?status=done`);
    await expect(page.getByLabel('Name')).toBeFocused();
    await submitSignIn(page, account('viewer'));
    await expect(heading(page, 'Scans')).toBeVisible();
    expect(page.url(), 'the address is kept').toBe(`${base}/app/#/scans?status=done`);
    await page.reload();
    await expect(heading(page, 'Scans')).toBeVisible();
    expect(await page.evaluate(() => [document.cookie, JSON.stringify(Object.entries({ ...localStorage, ...sessionStorage }).filter(([k]) => k !== 'vue-router:scroll'))])).toEqual(['', '[]']);
    await page.getByRole('button', { name: 'Sign out' }).click();
    await expect(form(page)).toBeVisible();
    await expect(alert(page), 'signing out needs no reason').toHaveCount(0);
    await page.reload();
    await expect(form(page)).toBeVisible();
    expect(sent, 'no Authorization header: it would count instead of the cookie').toEqual([]);
  });
}

test('AC-02 the fields are what a password manager looks for; a wrong password and too many tries say what to do', async ({ page }) => {
  await page.goto('/app/');
  await expect(page.getByLabel('Name')).toHaveAttribute('autocomplete', 'username');
  await expect(page.getByLabel('Password')).toHaveAttribute('autocomplete', 'current-password');
  await submitSignIn(page, { name: newName(), password: 'not a password' });
  await expect(alert(page)).toHaveText('The name or the password is wrong.');
  await page.route('**/v1/session', (r) => r.fulfill({ status: 429, headers: { 'Retry-After': '829' }, json: { error: 'too many tries: try again later' } }));
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(alert(page)).toHaveText('Too many tries. Try again in 14 minutes.');
  await page.route('**/v1/session', (r) => r.fulfill({ status: 429, headers: { 'Retry-After': '6' }, json: { error: 'too many tries: try again later' } })); // more than ten people at once
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(alert(page)).toHaveText('Too many tries. Try again in 6 seconds.');
});

test('AC-03 the session ends while the dashboard updates itself: the form comes once, the address stays, and nothing is asked any more', async ({ page }) => {
  await page.clock.install();
  await signIn(page, '#/dashboard', 'viewer');
  await expect(heading(page, 'Dashboard')).toBeVisible();
  await ready(page);
  await page.context().clearCookies();
  await page.clock.runFor(61_000);
  await expect(form(page)).toHaveCount(1);
  await expect(alert(page)).toHaveText('Your session has ended. Sign in again.');
  expect(page.url()).toMatch(/#\/dashboard$/);
  const asked: string[] = [];
  page.on('request', (r) => asked.push(r.url()));
  await page.clock.runFor(200_000);
  expect(asked).toEqual([]);
  await submitSignIn(page, account('viewer'));
  await expect(heading(page, 'Dashboard')).toBeVisible();
});

test('AC-04 another app’s cookie of the same name: the page says so, with the way out', async ({ page, baseURL }) => {
  const at = (path: string) => ({ name: 'berite_session', value: 'planted', domain: '127.0.0.1', path });
  await page.context().addCookies([at('/'), at('/v1')]);
  const { port } = new URL(baseURL!);
  await page.goto(`http://127.0.0.1:${port}/app/`);
  await expect(alert(page)).toHaveText(`Another app on this address uses the same cookie as Berite, so Berite can’t tell who you are. Open Berite at http://berite.localhost:${port} instead, or delete the cookies of 127.0.0.1 in your browser.`);
  await axe0(page, 'two cookies');
  await page.getByRole('link', { name: `http://berite.localhost:${port}` }).click();
  await submitSignIn(page, account('viewer'));
  await expect(heading(page, 'Dashboard')).toBeVisible();
});

test('AC-05 nobody has an account: the command for the server instead of the form', async ({ page }) => {
  await page.route('**/v1/meta', (r) => r.fulfill({ json: { accounts: false } }));
  await page.goto('/app/');
  await expect(heading(page, 'Nobody has an account yet')).toBeVisible();
  await expect(page.getByLabel('Password')).toHaveCount(0);
  await expect(page.locator('.copy pre')).toHaveText(['docker compose exec api /berite admin yourname', 'kubectl -n berite exec deploy/berite-api -- /berite admin yourname']);
  await page.evaluate(() => { Object.defineProperty(navigator, 'clipboard', { value: { writeText: async (t: string) => { document.title = t; } } }); });
  await page.getByRole('button', { name: 'Copy the command', exact: true }).click();
  await expect(page).toHaveTitle('docker compose exec api /berite admin yourname');
  await expect(page.getByText('Copied.')).toBeVisible();
  for (const width of [1280, 390, 320]) { await page.setViewportSize({ width, height: 844 }); await noHScroll(page); }
  await axe0(page, 'no account');
  await page.getByRole('button', { name: 'I have a password' }).click();
  await expect(page.getByLabel('Name')).toBeFocused();
});

test('AC-06 plain HTTP at an address that isn’t this computer: no password field, and why', async ({ page, baseURL }) => {
  await elsewhere(page, 'http://berite.example.test', baseURL!);
  await page.goto('http://berite.example.test/app/');
  await expect(page.locator('main')).toContainText('Signing in needs HTTPS at this address. Without it, everybody on the way to the server can read your password, and your browser doesn’t keep you signed in.');
  await expect(page.locator('main input')).toHaveCount(0);
  await expect(page.getByRole('link', { name: 'reverse proxy with HTTPS' })).toHaveAttribute('href', '/docs/run/security/#reverse-proxy');
  await axe0(page, 'plain HTTP');
});

test('AC-20 an address that Berite doesn’t know, and a server that can’t say who is signed in: the page is never empty', async ({ page, baseURL }) => {
  await elsewhere(page, 'https://berite.example.test', baseURL!);
  await page.goto('https://berite.example.test/app/');
  await expect(alert(page)).toHaveText('Berite doesn’t know this address. Add berite.example.test to BERITE_ALLOWED_HOSTS in .env, or to api.allowedHosts with Helm, and restart Berite.');
  await expect(page.locator('main input')).toHaveCount(0);
  await page.route('**/v1/me', (r) => r.fulfill({ status: 500, json: { error: 'internal error' } }));
  await page.goto('/app/');
  await expect(alert(page)).toHaveText('Couldn’t find out who is signed in: internal error. Check again');
  await expect(form(page), 'an error signs nobody out').toHaveCount(0);
  await page.unroute('**/v1/me');
  await page.getByRole('button', { name: 'Check again' }).click();
  await expect(form(page)).toBeVisible();
});
/** Serves the stack at another address, whose name the server then sees. */
const elsewhere = (page: Page, origin: string, base: string) => page.route(`${origin}/**`, async (r) =>
  r.fulfill({ response: await r.fetch({ url: r.request().url().replace(origin, base), headers: { ...r.request().headers(), host: new URL(origin).host } }) }));

// ---------- the one-time link
test('AC-07 a new user: from the Admin’s form over the link to the first page; the secret is in one POST and nowhere else', async ({ page, browser }) => {
  const name = newName(), password = secretWord();
  await signIn(page, '#/users');
  await page.getByRole('link', { name: 'New account' }).click();
  await page.getByLabel('Name', { exact: true }).fill(name);
  await page.getByLabel('Role').selectOption({ label: 'Viewer' });
  // a wrong own password makes nothing, and the field forgets it
  await page.getByLabel('Your own password').fill('not my password');
  await page.getByRole('button', { name: `Make the account ${name}` }).click();
  await expect(alert(page)).toHaveText('Your password is wrong.');
  await expect(page.getByLabel('Your own password')).toHaveValue('');
  await expect(page.getByLabel('Your own password')).toBeFocused();
  await page.getByLabel('Your own password').fill(account('admin').password);
  await page.getByRole('button', { name: `Make the account ${name}` }).click();
  await expect(side(page).locator('.once')).toContainText(`Send this link to ${name}. Berite shows it only this once. It works once, until `);
  const link = new URL(await once(page).innerText()), secret = link.hash.split('/').at(-1)!;
  expect(secret.length).toBeGreaterThan(20);
  await page.reload();
  await expect(side(page)).toBeVisible();
  await expect(once(page), 'once means once').toHaveCount(0);

  const hers = await other(browser);
  const asked: string[] = [], withSecret: string[] = [];
  hers.on('request', async (r) => {
    asked.push(`${r.method()} ${new URL(r.url()).pathname}`);
    if (`${r.url()} ${JSON.stringify(r.headers())} ${r.postData() ?? ''}`.includes(secret)) withSecret.push(`${r.method()} ${new URL(r.url()).pathname}`);
  });
  await hers.goto(`/app/${link.hash}`);
  await expect(heading(hers, 'Choose a password')).toBeVisible();
  expect(hers.url()).toMatch(/\/app\/#\/link$/);
  expect(await hers.evaluate(() => JSON.stringify(history.state))).not.toContain(secret);
  expect(asked.filter((a) => /\/(v1|readyz)/.test(a)), 'opening it sends nothing').toEqual([]);
  await axe0(hers, 'link');

  const set = hers.getByRole('button', { name: 'Set password' });
  await hers.getByLabel('New password', { exact: true }).fill('too short');
  await hers.getByLabel('New password again').fill('too short');
  await set.click();
  await expect(alert(hers)).toHaveText('The new password has 9 characters. It needs at least 15.');
  await hers.getByLabel('New password', { exact: true }).fill(password);
  await set.click();
  await expect(alert(hers)).toHaveText('The two new passwords are not the same.');
  await hers.getByLabel('New password again').fill(password);
  await set.click();
  await expect(alert(hers)).toHaveText('Your password is set. Now sign in with it.');
  await submitSignIn(hers, { name, password });
  await expect(heading(hers, 'Dashboard')).toBeVisible();
  await expect(hers.locator('.rail-foot')).toContainText('My account');
  expect(withSecret).toEqual(['POST /v1/link']);
  for (const url of [hers.url(), ...await back(hers)]) expect(url).not.toContain(secret);

  // the same link again, now in a tab that has the app open
  await hers.goto('/app/#/scans');
  await hers.evaluate((h) => { location.hash = h; }, link.hash);
  await expect(heading(hers, 'Choose a password')).toBeVisible();
  expect(hers.url()).toMatch(/\/app\/#\/link$/);
  await hers.getByLabel('New password', { exact: true }).fill(password);
  await hers.getByLabel('New password again').fill(password);
  await set.click();
  await expect(alert(hers)).toHaveText('This link was used before, or it is older than 24 hours. Ask an Admin for a new one.');
  for (const url of await back(hers)) expect(url).not.toContain(secret);
  await hers.goto('/app/#/link');
  await expect(hers.locator('main')).toContainText('Open the link you got once more. After a reload this page doesn’t have it any more.');
  await hers.context().close();
});
test('AC-23 a link that somebody opened and left is gone for the next person in the tab', async ({ page }) => {
  await page.goto(`/app/#/link/${secretWord()}`);
  await expect(page.getByLabel('New password', { exact: true })).toBeVisible();
  await page.goto('/app/#/dashboard');
  await expect(form(page)).toBeVisible();
  await page.goBack();
  await expect(page.locator('main')).toContainText('Open the link you got once more.');
});
/** Every address the Back button leads to. */
async function back(page: Page) {
  const urls: string[] = [];
  for (let i = 0; i < 8 && page.url() !== 'about:blank'; i++) { await page.goBack({ waitUntil: 'commit' }).catch(() => null); if (urls.at(-1) === page.url()) break; urls.push(page.url()); }
  return urls;
}

// ---------- My account
test('AC-08 My account: a new password ends the other browsers, not this one', async ({ page, browser }) => {
  const me = await person(), fresh = secretWord();
  const there = await other(browser);
  for (const p of [page, there]) { await p.goto('/app/#/account'); await submitSignIn(p, me); await expect(heading(p, 'My account')).toBeVisible(); }
  await expect(page.locator('main .sub').first()).toHaveText(`You are signed in as ${me.name}. Your role is Member: scan again what Berite has scanned before, ignore findings, send them as tickets and ask the AI.`);
  const change = async (old: string, next: string) => {
    await page.getByLabel('Password now').fill(old);
    await page.getByLabel('New password', { exact: true }).fill(next);
    await page.getByLabel('New password again').fill(next);
    await page.getByRole('button', { name: 'Change password' }).click();
  };
  await change('not the old one', fresh);
  await expect(alert(page)).toHaveText('Your password is wrong.');
  await expect(heading(page, 'My account'), 'a wrong password signs nobody out').toBeVisible();
  await change(me.password, fresh);
  await expect(page.getByRole('status').filter({ hasText: 'changed' })).toHaveText('Your password is changed. Your other browsers are signed out.');
  for (const label of ['Password now', 'New password', 'New password again']) await expect(page.getByLabel(label, { exact: true })).toHaveValue('');
  await page.reload();
  await expect(heading(page, 'My account')).toBeVisible();
  await there.getByRole('link', { name: 'Dashboard' }).click();
  await expect(alert(there)).toHaveText('Your session has ended. Sign in again.');
  await submitSignIn(there, { ...me, password: fresh });
  await expect(heading(there, 'Dashboard')).toBeVisible();

  await page.getByRole('button', { name: 'Sign out everywhere' }).click();
  await expect(form(page)).toBeVisible();
  await there.reload();
  await expect(form(there)).toBeVisible();
  await there.context().close();
});

test('AC-09 My account: a token is shown once, works, may only read if asked, and stops with Delete', async ({ page, playwright, baseURL }) => {
  const me = await person();
  await page.goto('/app/#/account');
  await submitSignIn(page, me);
  await expect(page.getByText('No tokens.')).toBeVisible();
  await page.getByRole('button', { name: 'New token' }).click();
  await expect(page.getByLabel('Name', { exact: true })).toBeFocused();
  await expect(page.getByLabel('Days until it ends')).toHaveValue('90');
  await page.getByLabel('Name', { exact: true }).fill('laptop');
  await page.getByLabel('Days until it ends').fill('7');
  await page.getByLabel('It may only read').check();
  await page.getByLabel('Your own password').fill('not the password');
  await page.getByRole('button', { name: 'Make token' }).click();
  await expect(alert(page).filter({ hasText: 'Your password is wrong.' })).toBeVisible();
  await page.getByLabel('Your own password').fill(me.password);
  await page.getByRole('button', { name: 'Make token' }).click();
  await expect(page.locator('.once')).toContainText('Copy the token laptop now. Berite shows it only this once.');
  await axe0(page, 'a new token');
  const token = await once(page).innerText();
  expect(await page.evaluate((t) => JSON.stringify([{ ...localStorage }, { ...sessionStorage }, location.href]).includes(t), token)).toBe(false);
  const script = await playwright.request.newContext({ baseURL, extraHTTPHeaders: { Authorization: `Bearer ${token}` } });
  expect(await (await script.get('/v1/me')).json()).toMatchObject({ name: me.name, via: 'token', read_only: true });
  await page.reload();
  const row = page.locator('.token-list li');
  await expect(row).toContainText(/laptop\s*Only reads\. Ends \d{4}-\d\d-\d\d \d\d:\d\d\. Last used /);
  const ends = Date.parse(/Ends (\d{4}-\d\d-\d\d)/.exec(await row.innerText())![1]);
  expect(Math.round((ends - Date.now()) / 86_400_000), 'days').toBeGreaterThanOrEqual(6);
  expect(Math.round((ends - Date.now()) / 86_400_000), 'days').toBeLessThanOrEqual(7);
  await expect(once(page)).toHaveCount(0);
  await page.getByRole('button', { name: 'Delete laptop' }).click();
  await expect(row).toContainText('What uses it stops working at once.');
  await page.getByRole('button', { name: 'Delete token' }).click();
  await expect(page.getByText('No tokens.')).toBeVisible();
  expect((await script.get('/v1/me')).status()).toBe(401);
  await script.dispose();
});

// ---------- what each role sees
const MENU = ['Dashboard', 'Findings', 'Scans', 'Repositories', 'Network', 'Dependencies', 'Code', 'Secrets', 'IaC', 'Cloud', 'DAST', 'Licenses', 'Crypto', 'Integrations', 'Users', 'Log', 'Docs', 'Theme: System', 'My account', 'Sign out', 'Fold menu'];
const ADMINS = ['Network', 'Integrations', 'Users', 'Log'];
const RANK = { viewer: 1, member: 2, lead: 3, admin: 4 };
for (const role of ['viewer', 'member', 'lead', 'admin'] as const) {
  test(`AC-10 ${role}: only the menu entries and buttons of the role, and no page asks for what it can’t have`, async ({ page }) => {
    test.setTimeout(120_000);
    const from = (r: Role) => (RANK[role] >= RANK[r] ? 1 : 0);
    const refused: string[] = [], asked: string[] = [], broken: string[] = [];
    page.on('response', (r) => { if (r.status() === 403) refused.push(r.url()); });
    page.on('request', (r) => asked.push(new URL(r.url()).pathname));
    page.on('pageerror', (e) => broken.push(e.message));
    await page.addInitScript(() => localStorage.setItem('berite.rail', 'open'));
    const button = (name: string | RegExp) => page.locator('main').getByRole('button', { name });
    const go = async (hash: string) => { await page.goto(`/app/${hash}`); await expect(page.locator('main :is(h1, h2)').first()).toBeVisible(); await ready(page); };

    await signIn(page, '#/dashboard', role);
    await ready(page);
    await expect(page.locator('.nav > span')).toHaveText(MENU.filter((m) => from('admin') || !ADMINS.includes(m)));
    await expect(page.locator('.five li')).toHaveCount(from('admin') ? 5 : 4);
    await expect(page.locator('.five')).toContainText('Failed scans');

    const { findings } = await (await api.get('/v1/findings?status=open&limit=1')).json();
    const { scans } = await (await api.get('/v1/scans?limit=100')).json();
    const scan = scans.find((s: { status: string; path: string | null; target: string | null; cloud: string | null }) => s.status === 'done' && s.path && !s.target && !s.cloud);
    test.skip(!findings.length || !scan, 'needs a scan with an open finding');
    await go(`#/findings?view=all&f=${findings[0].id}`);
    await expect(page.locator('#detail-title')).toBeVisible();
    await expect(button('Ignore…')).toHaveCount(from('member'));
    await expect(button('Suggest a fix')).toHaveCount(from('member'));
    await expect(page.getByRole('region', { name: 'AI assist' })).toHaveCount(from('member')); // no empty box either
    await expect(button('Send to OpenProject')).toHaveCount(from('member'));
    await go('#/findings');
    await page.locator('tbody .rowbtn').first().click();
    await expect(page.locator('.places .g, .places .place').first()).toBeVisible();
    expect(await page.locator('.places').getByRole('checkbox').count() > 0).toBe(!!from('member'));
    await expect(button('Ignore…')).toHaveCount(from('member'));

    await go('#/scans');
    await expect(page.getByRole('group', { name: 'What to scan' })).toHaveCount(from('member'));
    await expect(button('Start scan')).toHaveCount(from('member'));
    await expect(page.locator('main').getByText('You can use what Berite has scanned or imported before. Ask an Admin for anything new.')).toHaveCount(from('member') - from('admin'));
    await go(`#/scans/${scan.id}`);
    await expect(button('Upload VEX')).toHaveCount(from('member'));
    await expect(button('Download JSON')).toHaveCount(1); // reading is for everybody
    await page.route('**/v1/scans/999999', (r) => r.fulfill({ json: { ...scan, id: 999999, status: 'queued', started_at: null, finished_at: null, findings: null, findings_by_kind: null, new_findings: null, fixed_findings: null, raw_findings: null, dup_ratio: null, progress: null } }));
    await go('#/scans/999999');
    await expect(page.locator('main progress')).toBeVisible();
    await expect(button('Cancel scan')).toHaveCount(from('member'));

    await go('#/repos');
    await expect(button('Add repository')).toHaveCount(from('admin'));
    const { repos } = await (await api.get('/v1/repos')).json();
    await expect(button(/^Scan /)).toHaveCount(repos.length * from('member'));
    await expect(button(/^Remove /)).toHaveCount(repos.length * from('lead'));

    asked.length = 0;
    for (const [hash, title] of [['#/network', 'Network'], ['#/integrations', 'Integrations'], ['#/users', 'Users'], ['#/log', 'Log']]) {
      await go(hash);
      await expect(heading(page, title)).toBeVisible();
      await expect(page.getByText('Only Admins can open this page.')).toHaveCount(1 - from('admin'));
    }
    if (!from('admin')) expect(asked.filter((p) => /^\/v1\/(accounts|audit|chat|connections|outbound|tokens)/.test(p))).toEqual([]);
    await go('#/account');
    await expect(heading(page, 'My account')).toBeVisible();
    expect(refused, 'no 403 anywhere').toEqual([]);
    expect(broken, 'no error in the page').toEqual([]);
  });
}

for (const role of ['viewer', 'member', 'lead'] as const) {
  test(`AC-21 ${role}: reads what others have sent, asked and uploaded; the buttons beside it by role`, async ({ page }) => {
    const from = (r: Role) => (RANK[role] >= RANK[r] ? 1 : 0), at = '2026-12-13T08:00:00Z', asked: string[] = [];
    const { scans } = await (await api.get('/v1/scans?limit=100')).json();
    const scan = scans.find((s: { status: string; path: string | null }) => s.status === 'done' && s.path === (process.env.BERITE_E2E_SCAN_PATH ?? 'shop')) ?? scans.find((s: { status: string }) => s.status === 'done');
    const { findings } = await (await api.get('/v1/findings?status=open&limit=1')).json();
    test.skip(!findings.length || !scan, 'needs a scan with an open finding');
    const none = { status: 'none', project_id: null, project_name: null, url: null, error: null, message: null, requested_at: null, sent_at: null, suggested_project_id: null };
    await page.route('**/v1/meta', (r) => r.fulfill({ json: { accounts: true, ai: { enabled: true, model: 'a-model' } } }));
    await page.route(/\/v1\/(openproject|taiga)$/, (r) => { asked.push(new URL(r.request().url()).pathname); return r.fulfill({ json: { enabled: true, host: 'tickets.example.org', token_set: true, projects: [], refreshed_at: at, error: null, message: null } }); });
    await page.route(/\/v1\/findings\/\d+\/taiga$/, (r) => r.fulfill({ json: none }));
    await page.route(/\/v1\/findings\/\d+\/openproject$/, (r) => r.fulfill({ json: { ...none, status: 'sent', project_id: 3, project_name: 'Website', work_package_id: 55, url: 'https://tickets.example.org/work_packages/55', sent_at: at } }));
    await page.route(/\/v1\/findings\/\d+\/ai$/, (r) => r.fulfill({ json: { results: [{ id: 1, finding_id: findings[0].id, action: 'explain', status: 'done', model: 'a-model', scan_id: scan.id, created_at: at, finished_at: at, duration_ms: 900, tokens: 10, output: 'It reaches a shell.', triage: null, error: null, message: null }] } }));
    await page.route(/\/v1\/vex\?/, (r) => r.fulfill({ json: { documents: [{ id: 5, doc_id: 'urn:example:5', author: 'vendor psirt', format: 'openvex', version: 1, statements: 2, matched: 1, source: 'upload', scan_id: null, uploaded_at: at }] } }));
    await signIn(page, `#/findings?view=all&f=${findings[0].id}`, role);
    const box = (name: string) => page.getByRole('region', { name, exact: true });
    await expect(box('OpenProject')).toContainText('Website');
    await expect(box('OpenProject')).toContainText('#55');
    await expect(box('AI assist')).toContainText('It reaches a shell.');
    await expect(box('AI assist').getByRole('button', { name: /^Ask again/ })).toHaveCount(from('member'));
    await expect(box('AI assist').getByRole('button', { name: 'Explain', exact: true })).toHaveCount(from('member'));
    await expect(box('Taiga')).toHaveCount(from('member')); // nothing was sent there
    if (from('member')) await expect(box('Taiga').locator('.hint').first()).toContainText(from('lead') ? ', then select Refresh.' : '. Then a Team lead must refresh the project list.');
    await expect(box('Taiga').getByRole('button', { name: 'Refresh' })).toHaveCount(from('lead'));
    if (!from('member')) expect(asked, 'the project lists are for Members').toEqual([]);
    await page.goto(`/app/#/scans/${scan.id}`);
    await expect(page.locator('.vex-doc')).toContainText('vendor psirt');
    await expect(page.getByRole('button', { name: /^Delete the document/ })).toHaveCount(from('member'));
  });
}

test('AC-22 nothing scanned yet: a Viewer reads that an Admin starts, and gets no button for it', async ({ page }) => {
  await page.route(/\/v1\/scans(\?|$)/, (r) => r.fulfill({ json: { scans: [] } }));
  await page.route(/\/v1\/repos(\?|$)/, (r) => r.fulfill({ json: { repos: [], providers: [] } }));
  await page.route(/\/v1\/dashboard(\?|$)/, async (r) => { const response = await r.fetch(); const d = await response.json(); await r.fulfill({ response, json: { ...d, scans: { any: false, running: 0, queued: 0, last_done_at: null, latest: [] } } }); });
  await signIn(page, '#/dashboard', 'viewer');
  const main = page.locator('main');
  await expect(main.locator('.steps li').last()).toHaveText(/Start the first scan\s*An Admin does this\.$/);
  await expect(main.getByRole('link', { name: /Add a repository|Scan a folder/ })).toHaveCount(0);
  await page.goto('/app/#/scans');
  await expect(main).toContainText('Nothing is scanned yet An Admin starts the first scan.');
  await page.goto('/app/#/repos');
  await expect(main).toContainText(/No repositories yet\s*An Admin adds the first one\./);
});

test('AC-11 a role that an Admin takes away: the next refused click brings the right buttons', async ({ page }) => {
  const me = await person('member');
  await page.goto('/app/#/scans');
  await submitSignIn(page, me);
  await expect(page.getByRole('button', { name: 'Start scan' })).toBeVisible();
  expect((await api.patch(`/v1/accounts/${me.id}`, { data: { role: 'viewer' } })).status()).toBe(200);
  await page.getByLabel('Directory').fill('anything');
  await page.getByRole('button', { name: 'Start scan' }).click();
  await expect(page.getByRole('group', { name: 'What to scan' })).toHaveCount(0); // the whole form; its button only changes its word for a moment
  await expect(heading(page, 'Scans')).toBeVisible();
});

// ---------- Users
test('AC-12 Users: roles, a new Admin with the password, a new link, switching off and on', async ({ page, browser }) => {
  const her = await person('viewer'), own = account('admin').password;
  const hers = await other(browser);
  await hers.goto('/app/#/scans');
  await submitSignIn(hers, her);
  await signIn(page, '#/users');
  const row = page.getByRole('row').filter({ has: page.getByRole('link', { name: her.name }) });
  await expect(row).toContainText('Viewer');
  await page.getByRole('link', { name: her.name }).click();
  await expect(page.locator('#side-h')).toBeFocused();
  await page.getByLabel('Role').selectOption({ label: 'Team lead' });
  await page.getByRole('button', { name: 'Change role' }).click();
  await expect(side(page).getByRole('status').first()).toHaveText('The role is changed.');
  await expect(row).toContainText('Team lead');

  await page.getByLabel('Role').selectOption({ label: 'Admin' });
  await page.getByRole('button', { name: 'Change role' }).click();
  const make = page.getByRole('button', { name: `Make ${her.name} an Admin` });
  await expect(make).toBeVisible();
  await page.getByRole('button', { name: 'Cancel' }).click();
  await expect(page.getByLabel('Role'), 'Cancel changes nothing').toHaveValue('lead');
  await page.getByLabel('Role').selectOption({ label: 'Admin' });
  await page.getByRole('button', { name: 'Change role' }).click();
  await page.getByLabel('Your own password').fill(own);
  await make.click();
  await expect(row).toContainText('Admin');

  await page.getByRole('button', { name: 'New link to choose a password' }).click();
  await page.getByLabel('Your own password').fill(own);
  await page.getByRole('button', { name: `Make a link for ${her.name}` }).click();
  await expect(once(page)).toContainText('/app/#/link/');

  await page.getByRole('button', { name: 'Switch off', exact: true }).click();
  await expect(side(page)).toContainText(`${her.name} is signed out at once, and all tokens of ${her.name} are deleted.`);
  await page.getByRole('button', { name: `Switch ${her.name} off` }).click();
  await expect(row).toContainText('Switched off');
  await hers.getByRole('link', { name: 'Dashboard' }).click();
  await expect(alert(hers)).toHaveText('Your session has ended. Sign in again.');
  await submitSignIn(hers, her);
  await expect(alert(hers).last()).toHaveText('The name or the password is wrong.');
  await hers.context().close();

  await page.getByRole('button', { name: 'Switch on' }).click(); // she is an Admin, so it asks
  await page.getByLabel('Your own password').fill(own);
  await page.getByRole('button', { name: `Switch ${her.name} on, as an Admin` }).click();
  await expect(row).toContainText('Active');
  await page.keyboard.press('Escape');
  await expect(side(page)).toHaveCount(0);
  await expect(page.getByRole('link', { name: her.name })).toBeFocused();
  await page.getByRole('link', { name: 'New account' }).click();
  await page.getByLabel('Name', { exact: true }).fill(her.name);
  await page.getByLabel('Your own password').fill(own);
  await page.getByRole('button', { name: /^Make the account/ }).click();
  await expect(alert(page)).toHaveText('This name is taken.');
});

test('AC-13 Users: an account for CI has no link and no password, and the Admin makes its tokens', async ({ page, playwright, baseURL }) => {
  const name = newName();
  await signIn(page, '#/users?open=new');
  await page.getByLabel('Name', { exact: true }).fill(name);
  await page.getByLabel('Role').selectOption({ label: 'Admin' });
  await page.getByLabel('For CI: no password, only tokens').check();
  await expect(page.getByLabel('Role').getByRole('option'), 'an account for CI is never an Admin').toHaveText(['Team lead', 'Member', 'Viewer']);
  await expect(page.getByLabel('Role')).toHaveValue('member');
  await page.getByLabel('Your own password').fill(account('admin').password);
  await page.getByRole('button', { name: `Make the account ${name}` }).click();
  await expect(page.locator('#side-h')).toHaveText(name);
  await expect(once(page)).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'New link to choose a password' })).toHaveCount(0);
  await page.getByRole('button', { name: 'New token' }).click();
  await page.getByLabel('Name', { exact: true }).fill('pipeline');
  await page.getByLabel('Your own password').fill(account('admin').password);
  await page.getByRole('button', { name: 'Make token' }).click();
  const script = await playwright.request.newContext({ baseURL, extraHTTPHeaders: { Authorization: `Bearer ${await once(page).innerText()}` } });
  expect(await (await script.get('/v1/me')).json()).toMatchObject({ name, role: 'member', via: 'token' });
  await script.dispose();
  await expect(page.getByRole('row').filter({ hasText: name })).toContainText(/For CI.*1$/);
});

test('AC-14 the shared token: a line for Admins on every page, and the switch in both directions', async ({ page }) => {
  let on = true;
  const sent: unknown[] = [];
  // the real one stays on: other specs ask the API with it
  await page.route(/\/v1\/(me|session)$/, async (r) => { const response = await r.fetch(); await r.fulfill({ response, json: { ...await response.json(), shared_token: { on, last_used: '2026-12-30T08:05:00Z' } } }); });
  await page.route('**/v1/shared-token', (r) => { const b = r.request().postDataJSON(); sent.push(b); on = b.on; return r.fulfill({ status: 204 }); });
  await signIn(page, '#/users');
  const line = page.getByRole('region', { name: 'Shared token' });
  await expect(line).toContainText(/^The shared token is on\. Last used: 2026-12-30 \d\d:05\. Whoever has it can do almost everything, and the log can’t say who it was\./);
  await page.getByRole('button', { name: 'Switch it off' }).click();
  await expect(line).toContainText('Scripts and agents that use the shared token stop working at once. Give them a token of their own first.');
  await page.getByRole('button', { name: 'Cancel' }).click();
  expect(sent).toEqual([]);
  await page.getByRole('button', { name: 'Switch it off' }).click();
  await page.getByRole('button', { name: 'Switch the shared token off' }).click();
  await expect(line).toContainText('It is off: BERITE_API_TOKEN opens nothing.');
  await page.getByRole('button', { name: 'Switch it on' }).click();
  await page.getByLabel('Your own password').fill('made up');
  await page.getByRole('button', { name: 'Switch the shared token on' }).click();
  await expect(line).toContainText('The shared token is on.');
  expect(sent).toEqual([{ on: false }, { on: true, confirm: 'made up' }]);
});

// ---------- the log
test('AC-15 Log: who, what and how in words, filtered by person and action', async ({ page }) => {
  const her = await person('viewer');
  await signIn(page, '#/log');
  const rows = page.locator('table.log tbody tr');
  await expect(rows.filter({ hasText: her.name }).filter({ hasText: 'Made the account' })).toContainText(`Made the account ${her.name}`);
  await expect(rows.filter({ hasText: her.name }).filter({ hasText: 'Made the account' }).locator('.sub').nth(1)).toHaveText('Viewer');
  await page.getByLabel('Person').selectOption({ label: her.name });
  await expect(page).toHaveURL(new RegExp(`#/log\\?who=${her.id}$`));
  await expect(rows).toHaveCount(1); // she has only used her link
  await expect(rows).toHaveText(/Set a password\s*One-time link$/, { useInnerText: true });
  await page.getByLabel('Action').selectOption({ label: 'Signed in' });
  await expect(page.getByText('No lines match.')).toBeVisible();
  await page.getByLabel('Person').selectOption({ label: account('admin').name });
  await expect(rows.first()).toHaveText(/Signed in\s*Browser$/, { useInnerText: true });
  await expect(rows.filter({ hasNotText: 'Signed in' })).toHaveCount(0);
});

test('AC-16 Log: Load more goes on below the last line, and an answer for an old filter doesn’t count', async ({ page }) => {
  const line = (id: number) => ({ id, at: '2026-12-30T08:00:00Z', who: 'ayse', via: 'MCP', action: 'finding.ignore', thing: `finding ${id}: CVE-2026-1 in shop`, detail: { findings: [id], reason: 'accepted_risk', token: 'laptop' } });
  const asked: string[] = [];
  let hold: (() => void) | undefined;
  await page.route('**/v1/audit?*', async (r) => {
    const q = new URL(r.request().url()).searchParams, before = Number(q.get('before') ?? 251);
    asked.push(String(q));
    if (q.get('action') === 'scan.start') { await new Promise<void>((go) => { hold = go; }); return r.fulfill({ json: { lines: [line(1)] } }); }
    await r.fulfill({ json: { lines: Array.from({ length: Math.min(100, before - 1) }, (_, i) => line(before - 1 - i)) } });
  });
  await signIn(page, '#/log');
  const rows = page.locator('table.log tbody tr'), more = page.getByRole('button', { name: 'Load more' });
  await expect(rows).toHaveCount(100);
  await expect(rows.first()).toHaveText(/ayse\s+Ignored finding 250: CVE-2026-1 in shop\s+accepted risk\s+MCP, token laptop$/, { useInnerText: true });
  await more.focus();
  await page.keyboard.press('Enter');
  await expect(rows).toHaveCount(200);
  await expect(more).toBeFocused();
  await more.click();
  await expect(rows).toHaveCount(250);
  await expect(more).toHaveCount(0);
  expect(asked).toEqual(['limit=100', 'limit=100&before=151', 'limit=100&before=51']);
  await page.getByLabel('Action').selectOption({ label: 'Started a scan' });
  await expect.poll(() => !!hold).toBe(true);
  await page.getByLabel('Action').selectOption({ label: 'Restored findings' });
  await expect(rows).toHaveCount(100);
  hold!();
  await page.waitForTimeout(300);
  await expect(rows, 'the late answer has one line').toHaveCount(100);
  await expect(page.getByLabel('Action')).toHaveValue('finding.restore');
  expect(asked.at(-1)).toBe('action=finding.restore&limit=100');
  await expect(more).toHaveAttribute('aria-disabled', 'false');
});

// ---------- every new page
for (const width of [1280, 390]) {
  test(`AC-17 ${width}px: axe finds nothing in dark and light on the new pages and panels, and nothing scrolls sideways`, async ({ page }) => {
    test.setTimeout(120_000);
    await page.setViewportSize({ width, height: 844 });
    const her = await person('member');
    await signIn(page, '#/users');
    await ready(page);
    const look = async (what: string) => { await ready(page); await axe0(page, `${what} ${width}px`); await noHScroll(page); };
    await look('Users');
    await page.getByRole('link', { name: her.name }).click();
    await look('an account');
    await page.getByLabel('Role').selectOption('admin');
    await page.getByRole('button', { name: 'Change role' }).click();
    await look('the password again');
    await page.getByRole('button', { name: 'Cancel' }).click();
    await page.getByRole('button', { name: 'Switch off', exact: true }).click();
    await look('switch off');
    for (const [what, hash] of [['New account', '#/users?open=new'], ['Log', '#/log'], ['My account', '#/account'], ['a link without its secret', '#/link']]) {
      await page.goto(`/app/${hash}`);
      await expect(page.locator('main :is(h1, h2):visible').first()).toBeVisible();
      await look(what);
    }
    await page.goto('/app/#/account');
    await page.getByRole('button', { name: 'New token' }).click();
    await look('New token');
    await page.setViewportSize({ width: 320, height: 640 }); // WCAG 1.4.10
    for (const hash of ['#/users', '#/users?open=new', '#/log', '#/account']) { await page.goto(`/app/${hash}`); await ready(page); await noHScroll(page); }
  });
}

test('AC-18 keyboard only: sign in → Users → a new account → its link → back in the list', async ({ page }) => {
  const name = newName();
  const type = async (label: string, text: string) => { await tabTo(page, page.getByLabel(label, { exact: true })); await page.keyboard.type(text); };
  await page.goto('/app/#/users');
  await expect(page.getByLabel('Name')).toBeFocused();
  await page.keyboard.type(account('admin').name);
  await type('Password', account('admin').password);
  await page.keyboard.press('Enter');
  await expect(heading(page, 'Users')).toBeVisible();
  await tabTo(page, page.getByRole('link', { name: 'New account' }));
  await page.keyboard.press('Enter');
  await expect(page.getByLabel('Name', { exact: true })).toBeFocused();
  await page.keyboard.type(name);
  await type('Your own password', account('admin').password);
  await page.keyboard.press('Enter');
  await expect(page.locator('#link-fresh')).toBeFocused();
  await tabTo(page, page.getByRole('button', { name: 'Copy the link' }));
  await page.keyboard.press('Escape');
  await expect(page.getByRole('link', { name })).toBeFocused();
});
async function tabTo(page: Page, target: ReturnType<Page['locator']>) {
  for (let i = 0; i < 60; i++) {
    await page.keyboard.press('Tab');
    if (await target.evaluate((el) => el === document.activeElement).catch(() => false)) {
      const s = await target.evaluate((el) => getComputedStyle(el));
      expect(s.outlineStyle !== 'none' && s.outlineWidth !== '0px', 'focus is visible').toBe(true);
      return;
    }
  }
  throw new Error(`not reachable with Tab: ${target}`);
}

test('AC-19 the new pages load when they are opened, and an update of Berite in between reads the page once more', async ({ page }) => {
  const files: string[] = [];
  page.on('request', (r) => { const m = /assets\/(\w+)-[\w-]+\.js$/.exec(r.url()); if (m) files.push(m[1]); });
  await signIn(page, '#/dashboard');
  await ready(page);
  expect(files).toEqual(['index']);
  let old = true; // the file of the version before the update
  await page.route(/assets\/Log-[\w-]+\.js$/, (r) => (old ? ((old = false), r.fulfill({ status: 404 })) : r.continue()));
  await page.getByRole('link', { name: 'Log' }).click();
  await expect(heading(page, 'Log')).toBeVisible();
  await expect(page.locator('table.log tbody tr').first()).toBeVisible();
  expect(files.filter((f) => f === 'index')).toHaveLength(2);
});
