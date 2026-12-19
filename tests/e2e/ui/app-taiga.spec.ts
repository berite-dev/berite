import { test, expect, type Page, type Route } from '@playwright/test';
import { TOKEN, signIn, axe0, noHScroll } from './app-helpers';

// Send to Taiga in the finding detail, against a stubbed /v1 (page.route), so no Taiga is ever called: off, no token,
// no worker yet, no projects (Refresh), a failed refresh, the picker (suggestion, only project, placeholder), sending
// with polling, sent (link, Send again), failed (Try again), no answer after 90 s, HTTP errors, and OpenProject on
// beside it. Project names and Taiga's messages are hostile text and must stay text. Any stack with a token works.
// Run alone: BERITE_BASE_URL=http://127.0.0.1:8093 npx playwright test ui/app-taiga --project chromium --project firefox --no-deps
// Optional BERITE_E2E_OUT: a directory for the box's screenshots in every state, light and dark.
test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');
const OUT = process.env.BERITE_E2E_OUT ?? '';

const T0 = '2026-12-13T08:00:00Z';
const finding = { id: 7, asset: 'pyapp', kind: 'sast', severity: 'high', status: 'open', scanner: 'bandit', rule_id: 'B602',
  title: 'subprocess call with shell=True', file: 'app/server.py', line: 11, first_seen: T0, last_seen: T0, last_seen_scan_id: 3,
  fingerprint: 'h1:0000000000000007', reopen_count: 0, references: [], description: '', cwe: ['CWE-78'], confidence: 'high',
  sources: [{ scanner: 'bandit', rule_id: 'B602' }], fixed_in: [], kev: null, epss: null, risk: null };
const EVIL = 'Zeta <img src=x onerror="window.pwned=1">';
const PROJECTS = [{ id: 4, slug: 'zeta', name: EVIL }, { id: 3, slug: 'berite-e2e', name: 'Berite e2e' }, { id: 5, slug: 'alpha', name: 'Alpha' }];
const ON = { enabled: true, host: 'taiga.example.org', token_set: true, projects: PROJECTS, refreshed_at: T0, error: null, message: null };
const NONE = { status: 'none', project_id: null, project_name: null, issue_id: null, issue_ref: null, url: null, error: null, message: null,
  requested_at: null, sent_at: null, suggested_project_id: null };
const pending = (id = 3, name = 'Berite e2e') => ({ ...NONE, status: 'pending', project_id: id, project_name: name, requested_at: new Date().toISOString() });
const SENT = { ...pending(), status: 'sent', issue_id: 1012, issue_ref: 4, url: 'https://taiga.example.org/project/berite-e2e/issue/4', sent_at: '2026-12-19T09:00:00Z' };
const FORBIDDEN = 'Berite’s Taiga user can’t add issues in this project. Add it to the project with the Berite role, then select Refresh.';
const OP_OFF = { enabled: false };

type Stub = { tg: object; rec: object; op: object; posts: { url: string; body: unknown }[]; refreshes: number; post?: (u: URL) => { status: number; json: object } };
/** Stubs /v1 for one finding; `s.tg` and `s.rec` are what the GETs answer, and a test changes them to move the worker on. */
async function stub(page: Page, tg: object, rec: object = NONE, op: object = OP_OFF) {
  const s: Stub = { tg, rec, op, posts: [], refreshes: 0 };
  await page.route(/\/v1\/meta$/, (r: Route) => r.fulfill({ json: { ai: { enabled: false }, license: 'AGPL-3.0', name: 'berite', source: 'https://github.com/berite-dev/berite', version: 'dev' } }));
  await page.route(/\/v1\/repos(\?|$)/, (r: Route) => r.fulfill({ json: { repos: [], providers: [] } }));
  await page.route(/\/v1\/scans(\?|$)/, (r: Route) => r.fulfill({ json: { scans: [{ id: 3, path: 'pyapp', status: 'done', created_at: T0, findings: 1 }] } }));
  await page.route(/\/v1\/findings(\?|$)/, (r: Route) => r.fulfill({ json: { findings: /status=(fixed|ignored)/.test(r.request().url()) ? [] : [finding] } }));
  await page.route(/\/v1\/openproject$/, (r: Route) => r.fulfill({ json: s.op }));
  await page.route(/\/v1\/findings\/7\/openproject$/, (r: Route) => r.fulfill({ json: { status: 'none', project_id: null, suggested_project_id: null } }));
  await page.route(/\/v1\/taiga(\/refresh)?$/, (r: Route) => {
    if (r.request().method() !== 'POST') return r.fulfill({ json: s.tg });
    s.refreshes++;
    return r.fulfill({ status: 202, json: { status: 'queued' } });
  });
  await page.route(/\/v1\/findings\/7\/taiga(\?|$)/, (r: Route) => {
    if (r.request().method() !== 'POST') return r.fulfill({ json: s.rec });
    const u = new URL(r.request().url());
    s.posts.push({ url: u.pathname + u.search, body: r.request().postDataJSON() });
    if (s.post) return r.fulfill(s.post(u));
    const id = r.request().postDataJSON().project_id;
    s.rec = pending(id, PROJECTS.find((p) => p.id === id)!.name);
    return r.fulfill({ status: 202, json: s.rec });
  });
  return s;
}
async function open(page: Page) {
  await signIn(page, '#/findings?f=7');
  await expect(page.locator('#detail-title')).toHaveText(finding.title);
  return page.getByRole('region', { name: 'Taiga' });
}
const region = (page: Page) => page.getByRole('region', { name: 'Taiga' });
const live = (page: Page) => region(page).locator('[aria-live="polite"]');
const sendBtn = (page: Page) => page.locator('#tg-send');
const order = (page: Page) => page.locator('.detail h3').allTextContents();
/** The box in light and dark, named `<state>-<width>-<scheme>-<browser>.png`. */
const shot = async (page: Page, name: string) => {
  if (!OUT) return;
  for (const colorScheme of ['light', 'dark'] as const) {
    await page.emulateMedia({ colorScheme });
    await region(page).screenshot({ path: `${OUT}/${name}-${page.viewportSize()!.width}-${colorScheme}-${test.info().project.name}.png` });
  }
  await page.emulateMedia({ colorScheme: 'light' });
};

test('off: how to turn it on with a docs link; Send announced unavailable, nothing sent', async ({ page }) => {
  const s = await stub(page, { enabled: false });
  const box = await open(page);
  expect((await order(page)).slice(-3)).toEqual(['OpenProject', 'Taiga', 'AI assist']);
  await expect(box.locator('#tg-what')).toHaveText('Off. Set BERITE_TAIGA_URL and BERITE_TAIGA_TOKEN to turn it on. Taiga settings');
  await expect(box.getByRole('link', { name: 'Taiga settings' })).toHaveAttribute('href', '/docs/run/configuration/#taiga');
  await expect(box.getByRole('button')).toHaveText(['Send to Taiga']);
  await expect(sendBtn(page)).toHaveAttribute('aria-disabled', 'true');
  await expect(sendBtn(page)).toHaveAccessibleDescription(/^Off\. Set BERITE_TAIGA_URL/);
  await sendBtn(page).focus();
  await page.keyboard.press('Enter');
  await sendBtn(page).dispatchEvent('click');
  await page.waitForTimeout(300);
  expect(s.posts).toEqual([]);
  await axe0(page, 'Taiga off');
});

test('no token in the worker, and no worker yet: what to do; Send unavailable', async ({ page }) => {
  const s = await stub(page, { ...ON, token_set: false, projects: [], error: 'taiga_off' });
  const box = await open(page);
  await expect(box.locator('#tg-what')).toHaveText('The worker has no BERITE_TAIGA_TOKEN. Set it, then run docker compose up -d.');
  await expect(box.getByRole('button')).toHaveText(['Send to Taiga']); // no Refresh: the worker refreshes when it starts
  await expect(sendBtn(page)).toHaveAttribute('aria-disabled', 'true');
  await expect(box).not.toContainText('wasn’t refreshed');
  await axe0(page, 'Taiga no token');
  s.tg = { ...ON, token_set: null, projects: [], refreshed_at: null };
  await page.reload();
  await expect(box.locator('#tg-what')).toHaveText('No worker has read the project list from taiga.example.org yet. It does when it starts; select Refresh to ask again.');
  await expect(box.getByRole('button')).toHaveText(['Send to Taiga', 'Refresh']);
  await axe0(page, 'Taiga no worker');
});

test('no projects, then Refresh by keyboard: Refreshing… while the job runs, then the picker; a failed refresh keeps the list', async ({ page }) => {
  const s = await stub(page, { ...ON, projects: [] });
  const box = await open(page);
  await expect(box.locator('#tg-what')).toHaveText('Berite’s Taiga user can’t add issues in any project. Add it with the Berite role, then select Refresh.');
  await expect(sendBtn(page)).toHaveAttribute('aria-disabled', 'true');
  await axe0(page, 'Taiga no projects');
  const refresh = box.getByRole('button', { name: 'Refresh' });
  await refresh.focus();
  await page.keyboard.press('Enter');
  await expect(box.getByRole('button', { name: 'Refreshing…' })).toHaveAttribute('aria-disabled', 'true');
  await expect(live(page)).toHaveText('Refreshing the project list.');
  await page.keyboard.press('Enter'); // a second press while it runs queues nothing
  expect(s.refreshes).toBe(1);
  s.tg = { ...ON, refreshed_at: '2026-12-19T10:00:00Z' };
  await expect(live(page)).toHaveText('Project list refreshed: 3 projects.', { timeout: 10_000 });
  await expect(box.getByRole('button', { name: 'Refresh' })).toBeFocused();
  await expect(box.getByLabel('Project')).toBeVisible();
  await expect(sendBtn(page)).not.toHaveAttribute('aria-disabled', 'true');

  // the same failure again still ends the wait; the last list stays usable
  s.tg = { ...ON, error: 'taiga_auth', message: 'Invalid token' };
  const auth = 'The project list wasn’t refreshed. Taiga didn’t accept the token: the application token is wrong or was deleted.';
  await page.keyboard.press('Enter');
  await expect(live(page)).toHaveText(auth, { timeout: 10_000 });
  await expect(box).toContainText(`${auth} Invalid token`);
  await expect(box.getByLabel('Project').locator('option')).toHaveCount(4);
  await page.keyboard.press('Enter');
  await expect(live(page)).toHaveText('Refreshing the project list.');
  await expect(live(page)).toHaveText(/^The project list wasn’t refreshed\./, { timeout: 10_000 });
  expect(s.refreshes).toBe(3);
  await axe0(page, 'Taiga refresh failed');
});

test('picker: names sorted and inert, the suggestion preselected, the only project preselected, else a placeholder', async ({ page }) => {
  const s = await stub(page, ON, { ...NONE, suggested_project_id: 4 });
  const box = await open(page);
  const select = box.getByLabel('Project');
  await expect(select.locator('option')).toHaveText(['Choose a project', 'Alpha', 'Berite e2e', EVIL]);
  await expect(select).toHaveValue('4');
  expect(await page.evaluate(() => (window as unknown as { pwned?: number }).pwned)).toBeUndefined();
  await expect(box.locator('img')).toHaveCount(0);
  await expect(box.locator('#tg-what')).toHaveText('Creates one issue on taiga.example.org with the severity, title, rule, location and a link back. Never code or evidence.');

  s.tg = { ...ON, projects: [PROJECTS[1]] };
  s.rec = NONE;
  await page.reload();
  await expect(select).toHaveValue('3');

  // no suggestion and several projects: Send asks for one and puts focus on the picker
  s.tg = ON;
  await page.reload();
  await expect(select).toHaveValue('');
  await sendBtn(page).click();
  await expect(box.getByRole('alert')).toHaveText('Choose a project first.');
  await expect(select).toBeFocused();
  expect(s.posts).toEqual([]);
  await axe0(page, 'Taiga picker');
});

for (const width of [1280, 390]) {
  test(`${width}px, keyboard only: pick, send, Sending… polled to Sent with the link, then Send again`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const s = await stub(page, ON);
    const box = await open(page);
    const select = box.getByLabel('Project');
    await select.focus();
    await page.keyboard.press('ArrowDown'); // Alpha
    await page.keyboard.press('ArrowDown'); // Berite e2e
    await expect(select).toHaveValue('3');
    await page.keyboard.press('Tab');
    await expect(sendBtn(page)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(sendBtn(page)).toHaveText('Sending…');
    await expect(sendBtn(page)).toHaveAttribute('aria-disabled', 'true');
    await expect(sendBtn(page)).toBeFocused();
    await expect(select).toBeDisabled();
    await expect(live(page)).toHaveText('Sending to Berite e2e. The link is announced when it’s there.');
    await page.keyboard.press('Enter'); // a second press while it is pending sends nothing
    expect(s.posts).toEqual([{ url: '/v1/findings/7/taiga', body: { project_id: 3 } }]);
    await axe0(page, `Taiga sending ${width}px`);

    s.rec = SENT;
    await expect(live(page)).toHaveText('Sent to Berite e2e as issue #4.', { timeout: 10_000 });
    const link = box.getByRole('link', { name: 'issue #4 (opens in a new tab)' });
    await expect(link).toBeFocused(); // the Send button is gone, so focus moves to what replaced it
    await expect(link).toHaveAttribute('href', SENT.url);
    await expect(link).toHaveAttribute('target', '_blank');
    await expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    await expect(box.locator('.op-sent')).toHaveText('Sent to Berite e2e as issue #4 (opens in a new tab) on 19 Dec 2026.');
    await expect(box.getByLabel('Project')).toHaveCount(0);
    const again = box.getByRole('button', { name: 'Send again' });
    await expect(again).toHaveAccessibleDescription('Only if the issue was deleted: Berite checks first and keeps the link if it’s still there.');
    await axe0(page, `Taiga sent ${width}px`);
    if (width < 700) await noHScroll(page);

    await page.keyboard.press('Tab');
    await expect(again).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(sendBtn(page)).toHaveText('Sending…');
    await expect(sendBtn(page)).toBeFocused();
    expect(s.posts[1]).toEqual({ url: '/v1/findings/7/taiga?again=1', body: { project_id: 3 } });
    s.rec = SENT;
    await expect(live(page)).toHaveText('Sent to Berite e2e as issue #4.', { timeout: 10_000 });
    await expect(link).toBeFocused();
  });

  test(`${width}px: failed with the class and Taiga's message, Try again on the same project`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const s = await stub(page, ON, { ...NONE, suggested_project_id: 5 });
    const box = await open(page);
    await box.getByLabel('Project').selectOption('Berite e2e');
    await sendBtn(page).click();
    await expect(sendBtn(page)).toHaveText('Sending…');
    const msg = 'Berite’s Taiga user may not add issues in this project: give it the Berite role';
    s.rec = { ...pending(), status: 'failed', error: 'taiga_forbidden', message: msg, issue_id: 1011, issue_ref: 3, url: 'https://taiga.example.org/project/berite-e2e/issue/3' };
    await expect(live(page)).toHaveText(`Not sent. ${FORBIDDEN}`, { timeout: 10_000 });
    await expect(box.locator('.op-failed')).toHaveText(`Not sent to Berite e2e. ${FORBIDDEN} ${msg}`);
    await expect(box.getByRole('link')).toHaveCount(0); // a failed row's old link is not shown
    await expect(sendBtn(page)).toHaveText('Try again');
    await expect(sendBtn(page)).toBeFocused();
    await expect(box.getByLabel('Project')).toHaveValue('3'); // the row's project beats the suggestion
    await axe0(page, `Taiga failed ${width}px`);
    if (width < 700) await noHScroll(page);
    await page.keyboard.press('Enter');
    expect(s.posts.map((p) => p.body)).toEqual([{ project_id: 3 }, { project_id: 3 }]);
    await expect(sendBtn(page)).toHaveText('Sending…');
  });

  // every state once more at this width: axe in dark and light, no horizontal scroll, and the screenshots
  test(`${width}px: every state passes axe in dark and light without horizontal scroll`, async ({ page }) => {
    test.setTimeout(120_000);
    await page.setViewportSize({ width, height: 900 });
    const long = `${'Very long Taiga project name '.repeat(3)}x`.slice(0, 100);
    const s = await stub(page, { enabled: false });
    const box = await open(page);
    const states: [string, object, object][] = [
      ['off', { enabled: false }, NONE],
      ['notoken', { ...ON, token_set: false, projects: [], error: 'taiga_off' }, NONE],
      ['noworker', { ...ON, token_set: null, projects: [], refreshed_at: null }, NONE],
      ['noprojects', { ...ON, projects: [] }, NONE],
      ['refreshfailed', { ...ON, error: 'taiga_unreachable', message: 'GET /users/me: Forbidden' }, NONE],
      ['ready', { ...ON, projects: [...PROJECTS, { id: 6, slug: 'long', name: long }] }, { ...NONE, suggested_project_id: 6 }],
      ['sending', ON, pending()],
      ['sent', ON, SENT],
      ['failed', ON, { ...pending(), status: 'failed', error: 'taiga_invalid', message: `subject: ${EVIL} ${'x'.repeat(240)}` }],
    ];
    for (const [name, tg, rec] of states) {
      s.tg = tg;
      s.rec = rec;
      await page.reload();
      await expect(box.locator('#tg-what')).toBeVisible();
      if (name === 'sending') await expect(sendBtn(page)).toHaveText('Sending…');
      if (name === 'sent') await expect(box.getByRole('link', { name: /^issue #4/ })).toBeVisible();
      if (name === 'failed') await expect(box.locator('.op-failed')).toContainText('Taiga refused the issue.');
      await expect(box.locator('img')).toHaveCount(0);
      await axe0(page, `Taiga ${name} ${width}px`);
      await noHScroll(page);
      await shot(page, name);
    }
  });
}

test('every error class reads in plain words; a worker that stopped mid-send reads as interrupted', async ({ page }) => {
  const s = await stub(page, ON, { ...pending(), status: 'failed', error: 'interrupted' });
  const box = await open(page);
  const failed = box.locator('.op-failed');
  await expect(failed).toHaveText('Not sent to Berite e2e. The worker stopped during the send.');
  for (const [error, text, message] of [
    ['taiga_auth', 'Taiga didn’t accept the token: the application token is wrong or was deleted.', 'Invalid token'],
    ['taiga_forbidden', FORBIDDEN, 'the Taiga project has its Issues module turned off'],
    ['taiga_invalid', 'Taiga refused the issue.', 'subject: This field is required.'],
    ['taiga_cert', 'Taiga’s certificate isn’t trusted.', 'the Taiga server\'s certificate isn\'t trusted: set BERITE_TAIGA_CA_FILE'],
    ['taiga_unreachable', 'Berite can’t reach Taiga: check the URL, and that taiga is in COMPOSE_PROFILES.', 'GET /users/me: Forbidden'],
    ['taiga_error', 'Taiga answered with an error. Try again later.', '500 Internal Server Error'],
    ['taiga_off', 'The worker has no BERITE_TAIGA_TOKEN. Set it, then run docker compose up -d.', null],
    ['something_new', 'Taiga answered with an error. Try again later.', null],
  ]) {
    s.rec = { ...pending(), status: 'failed', error, message };
    await page.reload();
    await expect(failed).toHaveText(`Not sent to Berite e2e. ${text}${message ? ` ${message}` : ''}`);
  }
});

test('a send already pending on load is polled; after 90 s without an answer, Check again', async ({ page }) => {
  await page.clock.install();
  const s = await stub(page, ON, pending());
  const box = await open(page);
  await expect(sendBtn(page)).toHaveText('Sending…');
  await expect(box.getByLabel('Project')).toHaveValue('3');
  await page.clock.fastForward(92_000);
  const late = box.getByText('No answer after 90 seconds.');
  await expect(late).toHaveText('No answer after 90 seconds. The worker may be busy or stopped; Berite marks a stopped send as failed. Check again');
  await axe0(page, 'Taiga no answer');
  await shot(page, 'late');
  s.rec = SENT;
  await box.getByRole('button', { name: 'Check again' }).click();
  await expect(box.locator('.op-sent')).toContainText('Sent to Berite e2e as issue #4');
  await expect(late).toHaveCount(0);
  expect(s.posts).toEqual([]);
});

test('a refresh the worker never runs ends after 90 s with a question in the alert line', async ({ page }) => {
  await page.clock.install();
  await stub(page, { ...ON, projects: [] });
  const box = await open(page);
  await box.getByRole('button', { name: 'Refresh' }).click();
  await expect(box.getByRole('button', { name: 'Refreshing…' })).toBeVisible();
  await page.clock.fastForward(92_000);
  await expect(box.getByRole('alert')).toHaveText('The worker hasn’t refreshed the project list in 90 seconds. Is it running?');
  await expect(box.getByRole('button', { name: 'Refresh' })).not.toHaveAttribute('aria-disabled', 'true');
});

test('a stored url that is javascript: or on another host is shown as text, never as a link', async ({ page }) => {
  const s = await stub(page, ON, { ...SENT, url: 'javascript:alert(1)' });
  const box = await open(page);
  const sent = box.locator('.op-sent');
  for (const url of ['javascript:alert(1)', 'https://evil.example/project/berite-e2e/issue/4', 'https://taiga.example.org.evil.example/project/berite-e2e/issue/4',
    'http://taiga.example.org/project/berite-e2e/issue/4', 'https://taiga.example.org/admin/']) {
    s.rec = { ...SENT, url };
    await page.reload();
    await expect(sent, url).toHaveText('Sent to Berite e2e as issue #4 on 19 Dec 2026.');
    await expect(box.getByRole('link'), url).toHaveCount(0);
  }
  s.rec = SENT; // the control: the configured host's issue is a link
  await page.reload();
  await expect(box.getByRole('link', { name: 'issue #4 (opens in a new tab)' })).toHaveAttribute('href', SENT.url);
});

test('HTTP errors land in the alert line: off since the page loaded (409), a project gone from the list (400)', async ({ page }) => {
  const s = await stub(page, ON, { ...NONE, suggested_project_id: 3 });
  const box = await open(page);
  s.post = () => ({ status: 409, json: { error: 'Taiga is off: set BERITE_TAIGA_URL and BERITE_TAIGA_TOKEN' } });
  await sendBtn(page).click();
  await expect(box.getByRole('alert')).toHaveText('Taiga is off: set BERITE_TAIGA_URL and BERITE_TAIGA_TOKEN.');
  s.post = () => ({ status: 400, json: { error: 'project_id must be a project from GET /v1/taiga' } });
  await sendBtn(page).click();
  await expect(box.getByRole('alert')).toHaveText('Couldn’t send the finding: project_id must be a project from GET /v1/taiga.');
  await expect(sendBtn(page)).toHaveText('Send to Taiga');
  await axe0(page, 'Taiga send error');
});

test('OpenProject and Taiga both on: two independent boxes, unique ids, a send to Taiga touches only Taiga', async ({ page }) => {
  const op = { enabled: true, host: 'op.example.org', token_set: true, projects: [{ id: 3, identifier: 'berite-test', name: 'Berite test' }], refreshed_at: T0, error: null, message: null };
  const s = await stub(page, ON, { ...NONE, suggested_project_id: 3 }, op);
  const opPosts: string[] = [];
  page.on('request', (r) => { if (r.method() === 'POST' && r.url().includes('/openproject')) opPosts.push(r.url()); });
  const box = await open(page);
  const opBox = page.getByRole('region', { name: 'OpenProject' });
  expect((await order(page)).slice(-3)).toEqual(['OpenProject', 'Taiga', 'AI assist']);
  await expect(opBox.getByRole('button', { name: 'Send to OpenProject' })).toBeVisible();
  await expect(opBox.getByLabel('Project')).toHaveValue('3');
  await expect(box.getByLabel('Project')).toHaveValue('3');
  // every id on the page is unique, so each label and description points into its own box
  expect(await page.evaluate(() => { const ids = [...document.querySelectorAll('[id]')].map((e) => e.id); return ids.filter((id, i) => ids.indexOf(id) !== i); })).toEqual([]);
  await expect(sendBtn(page)).toHaveAccessibleDescription(/^Creates one issue on taiga\.example\.org/);
  await axe0(page, 'OpenProject and Taiga on');
  await sendBtn(page).click();
  await expect(sendBtn(page)).toHaveText('Sending…');
  s.rec = SENT;
  await expect(box.locator('.op-sent')).toContainText('Sent to Berite e2e as issue #4', { timeout: 10_000 });
  await expect(opBox.getByRole('button', { name: 'Send to OpenProject' })).not.toHaveAttribute('aria-disabled', 'true');
  expect(opPosts).toEqual([]);
  await axe0(page, 'OpenProject on, Taiga sent');
  await shot(page, 'both-on');
});
