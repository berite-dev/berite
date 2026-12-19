import { test, expect, type Page, type Route } from '@playwright/test';
import { TOKEN, signIn, axe0, noHScroll } from './app-helpers';

// Send to OpenProject in the finding detail, against a stubbed /v1 (page.route), so no OpenProject is ever called:
// off, no token, no worker yet, no projects (Refresh), a failed refresh, the picker (suggestion, only project,
// placeholder), sending with polling, sent (link, Send again), failed (Try again), no answer after 90 s, and HTTP
// errors. Project names are hostile text and must stay text. Any stack with a token works; its data is never read.
// Run alone: BERITE_BASE_URL=http://127.0.0.1:8093 npx playwright test ui/app-openproject --project chromium --no-deps
test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

const T0 = '2026-12-13T08:00:00Z';
const finding = { id: 7, asset: 'pyapp', kind: 'sast', severity: 'high', status: 'open', scanner: 'bandit', rule_id: 'B602',
  title: 'subprocess call with shell=True', file: 'app/server.py', line: 11, first_seen: T0, last_seen: T0, last_seen_scan_id: 3,
  fingerprint: 'h1:0000000000000007', reopen_count: 0, references: [], description: '', cwe: ['CWE-78'], confidence: 'high',
  sources: [{ scanner: 'bandit', rule_id: 'B602' }], fixed_in: [], kev: null, epss: null, risk: null };
const EVIL = 'Zeta <img src=x onerror="window.pwned=1">';
const PROJECTS = [{ id: 4, identifier: 'zeta', name: EVIL }, { id: 3, identifier: 'berite-test', name: 'Berite test' }, { id: 5, identifier: 'alpha', name: 'Alpha' }];
const ON = { enabled: true, host: 'op.example.org', token_set: true, projects: PROJECTS, refreshed_at: T0, error: null, message: null };
const NONE = { status: 'none', project_id: null, project_name: null, work_package_id: null, url: null, error: null, message: null,
  requested_at: null, sent_at: null, suggested_project_id: null };
const pending = (id = 3, name = 'Berite test') => ({ ...NONE, status: 'pending', project_id: id, project_name: name, requested_at: new Date().toISOString() });
const SENT = { ...pending(), status: 'sent', work_package_id: 55, url: 'https://op.example.org/work_packages/55', sent_at: '2026-12-18T09:00:00Z' };

type Stub = { op: object; rec: object; posts: { url: string; body: unknown }[]; refreshes: number; post?: (u: URL) => { status: number; json: object } };
/** Stubs /v1 for one finding; `s.op` and `s.rec` are what the GETs answer, and a test changes them to move the worker on. */
async function stub(page: Page, op: object, rec: object = NONE) {
  const s: Stub = { op, rec, posts: [], refreshes: 0 };
  await page.route(/\/v1\/meta$/, (r: Route) => r.fulfill({ json: { ai: { enabled: false }, license: 'AGPL-3.0', name: 'berite', source: 'https://github.com/berite-dev/berite', version: 'dev' } }));
  await page.route(/\/v1\/repos(\?|$)/, (r: Route) => r.fulfill({ json: { repos: [], providers: [] } }));
  await page.route(/\/v1\/scans(\?|$)/, (r: Route) => r.fulfill({ json: { scans: [{ id: 3, path: 'pyapp', status: 'done', created_at: T0, findings: 1 }] } }));
  await page.route(/\/v1\/findings(\?|$)/, (r: Route) => r.fulfill({ json: { findings: /status=(fixed|ignored)/.test(r.request().url()) ? [] : [finding] } }));
  await page.route(/\/v1\/openproject(\/refresh)?$/, (r: Route) => {
    if (r.request().method() !== 'POST') return r.fulfill({ json: s.op });
    s.refreshes++;
    return r.fulfill({ status: 202, json: { status: 'queued' } });
  });
  await page.route(/\/v1\/findings\/7\/openproject(\?|$)/, (r: Route) => {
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
  return page.getByRole('region', { name: 'OpenProject' });
}
const live = (page: Page) => page.getByRole('region', { name: 'OpenProject' }).locator('[aria-live="polite"]');
const sendBtn = (page: Page) => page.locator('#op-send');
// the box sits after Source, then Taiga, then AI assist
const order = (page: Page) => page.locator('.detail h3').allTextContents();

test('off: how to turn it on with a docs link; Send announced unavailable, nothing sent', async ({ page }) => {
  const s = await stub(page, { enabled: false });
  const box = await open(page);
  expect((await order(page)).slice(-3)).toEqual(['OpenProject', 'Taiga', 'AI assist']);
  await expect(box.locator('#op-what')).toHaveText('Off. Set BERITE_OPENPROJECT_URL and BERITE_OPENPROJECT_TOKEN to turn it on. OpenProject settings');
  await expect(box.getByRole('link', { name: 'OpenProject settings' })).toHaveAttribute('href', '/docs/run/configuration/#openproject');
  await expect(box.getByRole('button')).toHaveText(['Send to OpenProject']);
  await expect(sendBtn(page)).toHaveAttribute('aria-disabled', 'true');
  await expect(sendBtn(page)).toHaveAccessibleDescription(/^Off\. Set BERITE_OPENPROJECT_URL/);
  await sendBtn(page).focus();
  await page.keyboard.press('Enter');
  await sendBtn(page).dispatchEvent('click');
  await page.waitForTimeout(300);
  expect(s.posts).toEqual([]);
  await axe0(page, 'OpenProject off');
});

test('no token in the worker, and no worker yet: what to do; Send unavailable', async ({ page }) => {
  const s = await stub(page, { ...ON, token_set: false, projects: [], error: 'openproject_off' });
  const box = await open(page);
  await expect(box.locator('#op-what')).toHaveText('The worker has no BERITE_OPENPROJECT_TOKEN. Set it, then run docker compose up -d.');
  await expect(box.getByRole('button')).toHaveText(['Send to OpenProject']); // no Refresh: the worker refreshes when it starts
  await expect(sendBtn(page)).toHaveAttribute('aria-disabled', 'true');
  await expect(box).not.toContainText('wasn’t refreshed');
  await axe0(page, 'OpenProject no token');
  s.op = { ...ON, token_set: null, projects: [], refreshed_at: null };
  await page.reload();
  await expect(box.locator('#op-what')).toHaveText('No worker has read the project list from op.example.org yet. It does when it starts; select Refresh to ask again.');
  await expect(box.getByRole('button')).toHaveText(['Send to OpenProject', 'Refresh']);
});

test('no projects, then Refresh by keyboard: Refreshing… while the job runs, then the picker; a failed refresh keeps the list', async ({ page }) => {
  const s = await stub(page, { ...ON, projects: [] });
  const box = await open(page);
  await expect(box.locator('#op-what')).toHaveText('Berite’s OpenProject user can’t add work packages in any active project. Give it the Member role in a project, then select Refresh.');
  await expect(sendBtn(page)).toHaveAttribute('aria-disabled', 'true');
  await axe0(page, 'OpenProject no projects');
  const refresh = box.getByRole('button', { name: 'Refresh' });
  await refresh.focus();
  await page.keyboard.press('Enter');
  await expect(box.getByRole('button', { name: 'Refreshing…' })).toHaveAttribute('aria-disabled', 'true');
  await expect(live(page)).toHaveText('Refreshing the project list.');
  await page.keyboard.press('Enter'); // a second press while it runs queues nothing
  expect(s.refreshes).toBe(1);
  s.op = { ...ON, refreshed_at: '2026-12-18T10:00:00Z' };
  await expect(live(page)).toHaveText('Project list refreshed: 3 projects.', { timeout: 10_000 });
  await expect(box.getByRole('button', { name: 'Refresh' })).toBeFocused();
  await expect(box.getByLabel('Project')).toBeVisible();
  await expect(sendBtn(page)).not.toHaveAttribute('aria-disabled', 'true');

  // the same failure again still ends the wait; the last list stays usable
  s.op = { ...ON, error: 'openproject_auth', message: 'You did not provide the correct credentials.' };
  await page.keyboard.press('Enter');
  await expect(live(page)).toHaveText('The project list wasn’t refreshed. OpenProject didn’t accept the token: it is wrong or expired, or its user is locked.', { timeout: 10_000 });
  await expect(box).toContainText('The project list wasn’t refreshed. OpenProject didn’t accept the token: it is wrong or expired, or its user is locked. You did not provide the correct credentials.');
  await expect(box.getByLabel('Project').locator('option')).toHaveCount(4);
  await page.keyboard.press('Enter');
  await expect(live(page)).toHaveText('Refreshing the project list.');
  await expect(live(page)).toHaveText(/^The project list wasn’t refreshed\./, { timeout: 10_000 });
  expect(s.refreshes).toBe(3);
  await axe0(page, 'OpenProject refresh failed');
});

test('picker: names sorted and inert, the suggestion preselected, the only project preselected, else a placeholder', async ({ page }) => {
  const s = await stub(page, ON, { ...NONE, suggested_project_id: 4 });
  const box = await open(page);
  const select = box.getByLabel('Project');
  await expect(select.locator('option')).toHaveText(['Choose a project', 'Alpha', 'Berite test', EVIL]);
  await expect(select).toHaveValue('4'); // a project id, as the option's value
  expect(await page.evaluate(() => (window as unknown as { pwned?: number }).pwned)).toBeUndefined();
  await expect(box.locator('img')).toHaveCount(0);
  await expect(box.locator('#op-what')).toHaveText('Creates one work package on op.example.org with the severity, title, rule, location and a link back. Never code or evidence.');

  s.op = { ...ON, projects: [PROJECTS[1]] };
  s.rec = NONE;
  await page.reload();
  await expect(select).toHaveValue('3');

  // no suggestion and several projects: Send asks for one and puts focus on the picker
  s.op = ON;
  await page.reload();
  await expect(select).toHaveValue('');
  await sendBtn(page).click();
  await expect(box.getByRole('alert')).toHaveText('Choose a project first.');
  await expect(select).toBeFocused();
  expect(s.posts).toEqual([]);
  await axe0(page, 'OpenProject picker');
});

for (const width of [1280, 390]) {
  test(`${width}px, keyboard only: pick, send, Sending… polled to Sent with the link, then Send again`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const s = await stub(page, ON);
    const box = await open(page);
    const select = box.getByLabel('Project');
    await select.focus();
    await page.keyboard.press('ArrowDown'); // Alpha
    await page.keyboard.press('ArrowDown'); // Berite test
    await expect(select).toHaveValue('3');
    await page.keyboard.press('Tab');
    await expect(sendBtn(page)).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(sendBtn(page)).toHaveText('Sending…');
    await expect(sendBtn(page)).toHaveAttribute('aria-disabled', 'true');
    await expect(sendBtn(page)).toBeFocused();
    await expect(select).toBeDisabled();
    await expect(live(page)).toHaveText('Sending to Berite test. The link is announced when it’s there.');
    await page.keyboard.press('Enter'); // a second press while it is pending sends nothing
    expect(s.posts).toEqual([{ url: '/v1/findings/7/openproject', body: { project_id: 3 } }]);
    await axe0(page, `OpenProject sending ${width}px`);

    s.rec = SENT;
    await expect(live(page)).toHaveText('Sent to Berite test as work package #55.', { timeout: 10_000 });
    const link = box.getByRole('link', { name: 'work package #55 (opens in a new tab)' });
    await expect(link).toBeFocused(); // the Send button is gone, so focus moves to what replaced it
    await expect(link).toHaveAttribute('href', SENT.url);
    await expect(link).toHaveAttribute('target', '_blank');
    await expect(link).toHaveAttribute('rel', 'noopener noreferrer');
    await expect(box.locator('.op-sent')).toHaveText('Sent to Berite test as work package #55 (opens in a new tab) on 18 Dec 2026.');
    await expect(box.getByLabel('Project')).toHaveCount(0);
    const again = box.getByRole('button', { name: 'Send again' });
    await expect(again).toHaveAccessibleDescription('Only if the work package was deleted: Berite checks first and keeps the link if it’s still there.');
    await axe0(page, `OpenProject sent ${width}px`);
    if (width < 700) await noHScroll(page);

    await page.keyboard.press('Tab');
    await expect(again).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(sendBtn(page)).toHaveText('Sending…');
    await expect(sendBtn(page)).toBeFocused();
    expect(s.posts[1]).toEqual({ url: '/v1/findings/7/openproject?again=1', body: { project_id: 3 } });
    s.rec = SENT;
    await expect(live(page)).toHaveText('Sent to Berite test as work package #55.', { timeout: 10_000 });
    await expect(link).toBeFocused();
  });

  test(`${width}px: failed with the class and OpenProject's message, Try again on the same project`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const s = await stub(page, ON, { ...NONE, suggested_project_id: 5 });
    const box = await open(page);
    await box.getByLabel('Project').selectOption('Berite test');
    await sendBtn(page).click();
    await expect(sendBtn(page)).toHaveText('Sending…');
    const msg = 'Project filter has invalid values.';
    s.rec = { ...pending(), status: 'failed', error: 'openproject_forbidden', message: msg, work_package_id: 54, url: 'https://op.example.org/work_packages/54' };
    const why = 'Berite’s OpenProject user can’t add work packages in this project. Give it the Member role there, then select Refresh.';
    await expect(live(page)).toHaveText(`Not sent. ${why}`, { timeout: 10_000 });
    await expect(box.locator('.op-failed')).toHaveText(`Not sent to Berite test. ${why} ${msg}`);
    await expect(box.getByRole('link')).toHaveCount(0); // a failed row's old link is not shown
    await expect(sendBtn(page)).toHaveText('Try again');
    await expect(sendBtn(page)).toBeFocused();
    await expect(box.getByLabel('Project')).toHaveValue('3'); // the row's project beats the suggestion
    await axe0(page, `OpenProject failed ${width}px`);
    if (width < 700) await noHScroll(page);
    await page.keyboard.press('Enter');
    expect(s.posts.map((p) => p.body)).toEqual([{ project_id: 3 }, { project_id: 3 }]);
    await expect(sendBtn(page)).toHaveText('Sending…');
  });
}

test('every error class reads in plain words; a worker that stopped mid-send reads as interrupted', async ({ page }) => {
  const s = await stub(page, ON, { ...pending(), status: 'failed', error: 'interrupted' });
  const box = await open(page);
  const failed = box.locator('.op-failed');
  await expect(failed).toHaveText('Not sent to Berite test. The worker stopped during the send.');
  for (const [error, text, message] of [
    ['openproject_auth', 'OpenProject didn’t accept the token: it is wrong or expired, or its user is locked.', 'You did not provide the correct credentials.'],
    ['openproject_invalid', 'OpenProject refused the work package, for example for a required custom field.', 'Severity can’t be blank.'],
    ['openproject_cert', 'OpenProject’s certificate isn’t trusted.', 'the OpenProject server’s certificate isn’t trusted: set BERITE_OPENPROJECT_CA_FILE'],
    ['openproject_unreachable', 'Berite can’t reach OpenProject: check the URL, and that openproject is in COMPOSE_PROFILES.', 'GET /projects: Forbidden'],
    ['openproject_error', 'OpenProject answered with an error. Try again later.', '500 Internal Server Error'],
    ['openproject_off', 'The worker has no BERITE_OPENPROJECT_TOKEN. Set it, then run docker compose up -d.', null],
  ]) {
    s.rec = { ...pending(), status: 'failed', error, message };
    await page.reload();
    await expect(failed).toHaveText(`Not sent to Berite test. ${text}${message ? ` ${message}` : ''}`);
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
  await axe0(page, 'OpenProject no answer');
  s.rec = SENT;
  await box.getByRole('button', { name: 'Check again' }).click();
  await expect(box.locator('.op-sent')).toContainText('Sent to Berite test as work package #55');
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
  for (const url of ['javascript:alert(1)', 'https://evil.example/work_packages/55', 'https://op.example.org.evil.example/work_packages/55', 'http://op.example.org/work_packages/55']) {
    s.rec = { ...SENT, url };
    await page.reload();
    await expect(sent, url).toHaveText('Sent to Berite test as work package #55 on 18 Dec 2026.');
    await expect(box.getByRole('link'), url).toHaveCount(0);
  }
  s.rec = SENT; // the control: the configured host's work package is a link
  await page.reload();
  await expect(box.getByRole('link', { name: 'work package #55 (opens in a new tab)' })).toHaveAttribute('href', SENT.url);
});

test('HTTP errors land in the alert line: off since the page loaded (409), a project gone from the list (400)', async ({ page }) => {
  const s = await stub(page, ON, { ...NONE, suggested_project_id: 3 });
  const box = await open(page);
  s.post = () => ({ status: 409, json: { error: 'OpenProject is off: set BERITE_OPENPROJECT_URL and BERITE_OPENPROJECT_TOKEN' } });
  await sendBtn(page).click();
  await expect(box.getByRole('alert')).toHaveText('OpenProject is off: set BERITE_OPENPROJECT_URL and BERITE_OPENPROJECT_TOKEN.');
  s.post = () => ({ status: 400, json: { error: 'project_id must be a project from GET /v1/openproject' } });
  await sendBtn(page).click();
  await expect(box.getByRole('alert')).toHaveText('Couldn’t send the finding: project_id must be a project from GET /v1/openproject.');
  await expect(sendBtn(page)).toHaveText('Send to OpenProject');
  await axe0(page, 'OpenProject send error');
});
