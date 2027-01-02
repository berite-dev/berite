import { test, expect, type Page, type Route } from '@playwright/test';
import { ADMIN, TOKEN, axe0, noHScroll, ready } from './app-helpers';

// The Integrations page: what is connected, what is broken first, and the steps for the chosen one. Every state comes
// from a stubbed /v1 (page.route), so no server and no real account is needed. The menu has its own tests in app-shell.
// Env: BERITE_API_TOKEN (any value), optional BERITE_E2E_OUT (screenshots).
// Run alone: BERITE_BASE_URL=http://127.0.0.1:4173 BERITE_API_TOKEN=x npx playwright test ui/app-integrations --project chromium --project firefox --no-deps
const OUT = process.env.BERITE_E2E_OUT ?? '';
test.use({ viewport: { width: 1440, height: 900 } });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

const day = (d: number) => `2026-12-${String(d).padStart(2, '0')}T08:12:00Z`;
const FEATURE = { aws: 'AWS cloud scans (Prowler)', azure: 'Azure cloud scans (Prowler)', gcp: 'GCP cloud scans (Prowler)', oci: 'OCI cloud scans (Prowler)', kubernetes: 'Kubernetes cluster scans (Kubescape)' };
const dest = (...clouds: (keyof typeof FEATURE)[]) => ({ destinations: clouds.map((c) => ({ host: `${c}.example.org`, feature: FEATURE[c], internal: false })) });
// since: the worker's last start, the only time it reads the settings of git, chat and the clouds. Here that is before anything worked
const git = (name: string, host: string, token_set: boolean | null, webhook = false, since = token_set == null ? null : day(10)) => ({ name, host, token_set, webhook, since, checked_at: null, check_error: null });
const checked = (check_error: string | null = null, name: keyof typeof HOSTS = 'github') => ({ ...git(name, HOSTS[name], true, true), checked_at: day(28), check_error });
const restarted = (token_set = false) => ({ '/v1/repos': { repos: [repo(1)], providers: [git('github', 'github.com', token_set, false, day(28))] } }); // after everything below
const HOSTS = { github: 'github.com', gitlab: 'gitlab.com', gitea: 'git.example.org' };
const repo = (id: number, provider: keyof typeof HOSTS = 'github') => ({ id, provider, url: `https://${HOSTS[provider]}/acme/app-${id}`, full_name: `acme/app-${id}` });
const scan = (id: number, extra: object) => ({ id, status: 'done', error: null, created_at: day(20), finished_at: day(20), ...extra });
const chat = (server: string, alerts: object = {}, commands: object = {}, extra: object = {}) => ({ server, host: 'chat.example.org',
  alerts: { on: true, token_set: true, last: null, ...alerts }, commands: { on: false, channels: 0, users: 0, ...commands }, ...extra });
const tool = (name: string, extra: object = {}) => ({ enabled: true, host: `${name}.example.org`, token_set: true, refreshed_at: day(27), error: null, message: null, last_send: null,
  projects: [1, 2, 3].map((id) => ({ id, name: `Project ${id}` })), ...extra });
/** The registry's lines and the last scan of each: null = never scanned, a day = done then, [day, error, message] = failed then. */
const registry = (lines: (null | number | [number, string, string])[], login_set: boolean | null = true) => ({ host: 'registry.example.org', login_set, lines: lines.map((l, i) => {
  const [at, error, message] = Array.isArray(l) ? l : [l, null, null];
  return { image: `registry.example.org/tools/app-${i}:stable`, scan_id: at && 100 + i, status: at && (error ? 'failed' : 'done'), error, message, finished_at: at && day(at) };
}) });

type Answers = Record<string, any>;
/** Nothing set up. A number as an answer is an error status. */
const NOTHING: Answers = {
  '/v1/me': ADMIN,
  '/v1/meta': { name: 'berite', version: '0.0.0', ai: { enabled: false }, mcp: { enabled: false } },
  '/v1/repos': { repos: [], providers: [git('github', 'github.com', false), git('gitlab', 'gitlab.com', false)] },
  '/v1/connections': { connections: [], key_set: false, old_key: 0, env: [] }, // no key: Git logins can't be saved in the browser. app-git-servers.spec.ts has the rest
  '/v1/openproject': { enabled: false }, '/v1/taiga': { enabled: false }, '/v1/chat': { server: null }, '/v1/registry': { host: null, lines: [], login_set: null },
  '/v1/outbound': { destinations: [] }, '/v1/scans': { scans: [] }, '/v1/findings/counts': { open: 0, kinds: {} },
};
/** Some work, two are broken, and some nobody could check yet. */
const MIXED: Answers = {
  ...NOTHING,
  '/v1/meta': { ...NOTHING['/v1/meta'], ai: { enabled: true, model: 'local-8b' }, mcp: { enabled: true } },
  '/v1/repos': { repos: [repo(1), repo(2), repo(3), repo(4)], providers: [git('github', 'github.com', true, true), git('gitlab', 'gitlab.com', true)] },
  '/v1/openproject': tool('openproject'),
  '/v1/taiga': tool('taiga', { error: 'taiga_auth', message: 'Invalid token', refreshed_at: day(20) }),
  '/v1/chat': chat('zulip', { last: { status: 'sent', scan_id: 14, at: day(27) } }, { on: true, channels: 2, users: 1 }),
  '/v1/outbound': { destinations: [...dest('aws', 'azure', 'gcp').destinations, { host: 'models.example.org', feature: 'AI assist (BERITE_AI_BASE_URL)', internal: false }] },
  '/v1/scans': { scans: [scan(9, { cloud: 'azure', status: 'failed', error: 'cloud_auth', finished_at: day(26) }), scan(8, { cloud: 'aws', cloud_accounts: ['111122223333'], finished_at: day(27) }),
    scan(7, { cloud: 'azure', cloud_accounts: ['made-up'], finished_at: day(19) }), scan(6, { repo_id: 2, commit: 'a'.repeat(40) })] },
  '/v1/findings/counts': { open: 47, kinds: { dependency: 30, secret: 5, sast: 6, iac: 4, cloud: 2 } },
};

/** Answers /v1 with `answers`, which a test may change while it runs; `on` may answer a request itself. Returns every request made. */
async function stub(page: Page, answers: Answers = MIXED, on: (r: Route, path: string) => Promise<unknown> | undefined = () => undefined) {
  const asked: string[] = [];
  await page.route(/\/(v1|readyz)\b/, async (r) => {
    const { pathname } = new URL(r.request().url());
    asked.push(`${r.request().method()} ${pathname}`);
    if (await on(r, pathname)) return;
    const a = answers[pathname];
    return typeof a === 'number' ? r.fulfill({ status: a, json: { error: 'internal error' } }) : r.fulfill({ json: pathname === '/v1/repos' ? { worker: 'running', ...a } : a ?? {} });
  });
  return asked;
}
async function open(page: Page, hash = '#/integrations') {
  await page.goto(`/app/${hash}`);
  await ready(page);
  await expect(page.locator('main :is(h1, h2):visible').first()).toBeVisible(); // on a phone an open panel hides the h1
}
const card = (page: Page, name: string) => page.locator('.ints-group li').filter({ has: page.getByRole('heading', { level: 3, name, exact: true }) });
const names = (page: Page, group: string) => page.getByRole('region', { name: group }).getByRole('heading', { level: 3 });
const side = (page: Page) => page.getByRole('complementary');
const query = (page: Page) => new URLSearchParams(new URL(page.url()).hash.split('?')[1]);
const filter = (page: Page, name: string) => page.getByRole('group', { name: 'State' }).getByRole('button', { name });
const shot = async (page: Page, name: string) => { if (OUT) await page.screenshot({ path: `${OUT}/${name}.png` }); };

test('IN-01 in use on top with the broken ones first, then the rest by section, and nothing that is not on the list', async ({ page }) => {
  await stub(page);
  await open(page);
  await expect(names(page, 'In use')).toHaveText(['Taiga', 'Azure', 'GitHub', 'GitLab', 'OpenProject', 'Zulip', 'AWS', 'Google Cloud', 'Your model server', 'Coding agents (MCP)']);
  await expect(page.locator('.ints-group h2')).toHaveText(['In use', 'Repositories', 'Chat', 'Cloud', 'Container registries']);
  await expect(names(page, 'Repositories')).toHaveText(['Gitea', 'Forgejo']);
  await expect(names(page, 'Chat')).toHaveText(['Mattermost', 'Matrix']);
  await expect(names(page, 'Cloud')).toHaveText(['Oracle Cloud', 'Kubernetes']);
  await expect(names(page, 'Container registries')).toHaveText(['Container registry']);
  await expect(card(page, 'Container registry').locator('.int-state')).toHaveText('Not set up');
  await expect(card(page, 'Container registry').locator('.muted').first()).toHaveText('Scans the images you list. Works with Harbor, Gitea, Forgejo, AWS ECR, Azure and Oracle registries.');
  await expect(card(page, 'Container registry').getByRole('link')).toHaveAccessibleName('Set up: Container registry');
  await expect(page.locator('.ints-group li')).toHaveCount(17);
  await expect(page.getByRole('group', { name: 'State' }).getByRole('button')).toHaveText(['All 17', 'Connected 3', 'Needs attention 2', 'Not checked 5', 'Not set up 7']);
  await expect(page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Integrations 2 need attention' })).toHaveAttribute('aria-current', 'page');
  await expect(page).toHaveTitle('Integrations · Berite');
});

// [what, the answers that differ from "nothing set up", the card, its state line, what the panel says]
const STATES: [string, Answers, string, string, string | RegExp][] = [
  ['no token', {}, 'GitHub', 'Not set up', 'Scans repositories. Comments on pull requests.'],
  ['no token, public repositories only', { '/v1/repos': { ...NOTHING['/v1/repos'], repos: [repo(1)] } }, 'GitHub', 'Not set up, public repositories only', 'Scans repositories.'],
  ['no worker has reported', { '/v1/repos': { repos: [], providers: [git('github', 'github.com', null)] } }, 'GitHub', 'Not checked, no worker has reported yet', 'GitHub: no worker has reported yet, so it is not known whether BERITE_GITHUB_TOKEN is set.'],
  ['a token nobody used', { '/v1/repos': { repos: [repo(1)], providers: [git('github', 'github.com', true)] } }, 'GitHub', 'Not checked, token set', 'Berite hasn’t checked the token yet. It asks GitHub when it starts and after each repository scan.'],
  ['the token is accepted', { '/v1/repos': { repos: [], providers: [checked()] } }, 'GitHub', 'Connected, token accepted', /GitHub accepts the token, checked on 28 Dec \d\d:12\./],
  ['the token is refused', { '/v1/repos': { repos: [], providers: [git('github', 'github.com', false), checked('refused', 'gitlab')] } }, 'GitLab', 'Needs attention, login not accepted', 'GitLab doesn’t accept the token: it is wrong, deleted or expired, or its user is blocked. Make a new one and set it as BERITE_GITLAB_TOKEN.'],
  ['the git server didn’t answer', { '/v1/repos': { repos: [], providers: [checked('unreachable', 'gitea')] } }, 'Gitea', 'Not checked, no answer to the token check', /Berite couldn’t check the token on 28 Dec \d\d:12: Gitea didn’t answer as expected\./],
  ['a failed clone comes before an accepted token', { '/v1/repos': { repos: [repo(1), repo(2)], providers: [checked()] }, '/v1/scans': { scans: [scan(6, { repo_id: 2, commit: 'b'.repeat(40) }), scan(5, { repo_id: 1, status: 'failed', error: 'clone_failed' })] } }, 'GitHub', 'Needs attention, the last clone failed', 'acme/app-1, 2026-12-20'],
  ['the worker can’t start with the new settings', { '/v1/repos': { worker: 'stopped', repos: [], providers: [checked()] }, '/v1/chat': chat('zulip', { last: { status: 'sent', scan_id: 3, at: day(20) } }) }, 'Zulip', 'Not checked, the worker isn’t running', 'Its log says why: with Compose, docker compose logs worker.'],
  ['the api has just started', { '/v1/repos': { worker: 'starting', repos: [], providers: [checked()] } }, 'GitHub', 'Not checked, Berite has just started', 'its worker hasn’t reported yet'],
  ['a scan that failed before it cloned says nothing', { '/v1/repos': { repos: [repo(1)], providers: [git('github', 'github.com', true)] }, '/v1/scans': { scans: [scan(5, { repo_id: 1, status: 'failed', error: 'vulndb_stale', commit: null })] } }, 'GitHub', 'Not checked, token set', 'Berite hasn’t checked the token yet.'],
  ['clones worked, which a public repository does without the token', { '/v1/repos': { repos: [repo(1), repo(2), repo(3)], providers: [git('github', 'github.com', true, true)] }, '/v1/scans': { scans: [scan(6, { repo_id: 1, commit: 'c'.repeat(40) }), scan(5, { repo_id: 1, commit: 'b'.repeat(40) }), scan(4, { repo_id: 2, commit: 'a'.repeat(40) })] } },
    'GitHub', 'Not checked, token set', 'Berite hasn’t checked the token yet.'],
  ['a clone failed before the restart', { ...restarted(true), '/v1/scans': { scans: [scan(6, { repo_id: 1, status: 'failed', error: 'clone_failed' })] } }, 'GitHub', 'Needs attention, the last clone failed', 'Berite has restarted since then. The next scan shows whether it works.'],
  ['the last clone failed', { '/v1/repos': { repos: [repo(1)], providers: [git('github', 'github.com', true)] }, '/v1/scans': { scans: [scan(6, { repo_id: 1, status: 'failed', error: 'clone_failed' }), scan(5, { repo_id: 1, commit: 'b'.repeat(40) })] } }, 'GitHub', 'Needs attention, the last clone failed', 'The repository could not be cloned.'],
  ['Forgejo behind Gitea’s settings', { '/v1/repos': { repos: [], providers: [git('github', 'github.com', false), git('gitea', 'git.example.org', true)] } }, 'Forgejo', 'Not known, Berite can’t tell it from Gitea', 'git.example.org is set. It may be a Gitea or a Forgejo server'],
  ['the project list was read', { '/v1/openproject': tool('openproject') }, 'OpenProject', 'Connected, 3 projects', 'Sends a finding as a work package.'],
  ['the list was read before the restart', { ...restarted(), '/v1/openproject': tool('openproject') }, 'OpenProject', 'Not checked, worked on 27 Dec', 'Worked on 27 Dec. Berite has restarted since, so today’s settings aren’t checked yet.'],
  ['a ticket was refused after the list was read', { '/v1/openproject': tool('openproject', { last_send: { status: 'failed', error: 'openproject_auth', at: day(28) } }) }, 'OpenProject', 'Needs attention, login not accepted', 'OpenProject didn’t accept the token: it is wrong or expired, or its user is locked.'],
  ['a ticket never arrived', { '/v1/taiga': tool('taiga', { last_send: { status: 'failed', error: 'taiga_unreachable', at: day(28) } }) }, 'Taiga', 'Needs attention, not reachable', 'Berite can’t reach Taiga: check the URL, and that git-api-proxy runs.'],
  ['a ticket Berite may not add', { '/v1/taiga': tool('taiga', { last_send: { status: 'failed', error: 'taiga_forbidden', at: day(28) } }) }, 'Taiga', 'Needs attention, the last send failed', 'Add it to the project with the Berite role, then select Test.'],
  ['the list was read after a failed ticket', { '/v1/taiga': tool('taiga', { last_send: { status: 'failed', error: 'taiga_auth', at: day(26) } }) }, 'Taiga', 'Connected, 3 projects', 'Sends a finding as an issue.'],
  ['a ticket arrived', { '/v1/taiga': tool('taiga', { last_send: { status: 'sent', error: null, at: day(28) } }) }, 'Taiga', 'Connected, 3 projects', 'Sends a finding as an issue.'],
  ['the list was never read', { '/v1/openproject': tool('openproject', { token_set: null, refreshed_at: null, projects: [] }) }, 'OpenProject', 'Not checked, no worker has reported yet', 'No worker has read the project list from openproject.example.org yet.'],
  ['an address without a token', { '/v1/openproject': tool('openproject', { token_set: false, projects: [] }) }, 'OpenProject', 'Needs attention, no token', 'The worker has no BERITE_OPENPROJECT_TOKEN. Set it, then run docker compose up -d.'],
  ['a refused token', { '/v1/taiga': tool('taiga', { error: 'taiga_auth', message: '<b>Invalid token</b>' }) }, 'Taiga', 'Needs attention, login not accepted', 'Taiga didn’t accept the token: the application token is wrong or was deleted. <b>Invalid token</b>'],
  ['no project to send to', { '/v1/taiga': tool('taiga', { projects: [] }) }, 'Taiga', 'Needs attention, no project to send to', 'Berite’s Taiga user can’t add issues in any project. Add it with the Berite role.'],
  ['alerts nobody sent yet', { '/v1/chat': chat('zulip') }, 'Zulip', 'Not checked, alerts on', 'Alerts are on. Berite can’t check them before the first alert. Only a new critical or high problem causes one.'],
  ['an alert arrived', { '/v1/chat': chat('zulip', { last: { status: 'sent', scan_id: 3, at: day(20) } }) }, 'Zulip', 'Connected, alerts work', 'The last alert arrived.'],
  ['an alert arrived before the restart, maybe at another server', { ...restarted(), '/v1/chat': chat('zulip', { last: { status: 'sent', scan_id: 3, at: day(20) } }) }, 'Zulip', 'Not checked, worked on 20 Dec', 'Worked on 20 Dec. Berite has restarted since, so today’s settings aren’t checked yet.'],
  ['an alert failed before the restart', { ...restarted(), '/v1/chat': chat('zulip', { last: { status: 'failed', scan_id: 3, at: day(20), error: 'chat_auth', message: 'Invalid API key' } }) }, 'Zulip', 'Needs attention, login not accepted', 'Invalid API key Berite has restarted since then. The next alert shows whether it works.'],
  ['the last alert failed', { '/v1/chat': chat('mattermost', { last: { status: 'failed', scan_id: 3, at: day(20), error: 'chat_auth', message: null } }) }, 'Mattermost', 'Needs attention, login not accepted', 'The chat server didn’t accept the alert: the key or the bot is wrong'],
  ['commands only', { '/v1/chat': chat('mattermost', { on: false, token_set: false }, { on: true, channels: 1, users: 1 }) }, 'Mattermost', 'Not checked, commands on', 'Commands are on, but Berite can’t tell whether one has ever arrived.'],
  ['another chat server is in use', { '/v1/chat': chat('zulip') }, 'Matrix', 'Not set up', 'Berite uses one chat server at a time, now Zulip. Matrix would replace it.'],
  ['Matrix reads an unencrypted room only', { '/v1/chat': chat('matrix', {}, { on: true, channels: 1, users: 1 }, { sync: { at: day(20), error: 'chat_encrypted', message: null } }) }, 'Matrix', 'Needs attention, room is encrypted', 'A listed room is encrypted: Berite can’t read it.'],
  ['a login nobody used', { '/v1/outbound': dest('aws') }, 'AWS', 'Not checked, login set', 'Login set. Berite can’t check it before the first scan.'],
  ['a scan worked', { '/v1/outbound': dest('kubernetes'), '/v1/scans': { scans: [scan(4, { cloud: 'kubernetes', cloud_accounts: ['staging'] })] } }, 'Kubernetes', 'Connected, last scan 2026-12-20', 'Checks how one cluster is set up.'],
  ['a scan worked with the key before this one', { ...restarted(), '/v1/outbound': dest('aws'), '/v1/scans': { scans: [scan(4, { cloud: 'aws', cloud_accounts: ['111122223333'] })] } }, 'AWS', 'Not checked, worked on 20 Dec', 'Worked on 20 Dec. Berite has restarted since, so today’s settings aren’t checked yet.'],
  ['a login refused before the restart', { ...restarted(), '/v1/outbound': dest('aws'), '/v1/scans': { scans: [scan(4, { cloud: 'aws', status: 'failed', error: 'cloud_auth' })] } }, 'AWS', 'Needs attention, login not accepted', 'Berite has restarted since then. The next scan shows whether it works. Berite starts the next scan at the earliest an hour after the last one'],
  ['a refused login', { '/v1/outbound': dest('azure'), '/v1/scans': { scans: [scan(4, { cloud: 'azure', status: 'failed', error: 'cloud_auth' })] } }, 'Azure', 'Needs attention, login not accepted', 'The cloud provider or the cluster rejected the worker’s credentials, or they have expired.'],
  ['a failure from before the login was set', { '/v1/outbound': dest('gcp'), '/v1/scans': { scans: [scan(4, { cloud: 'gcp', status: 'failed', error: 'cloud_not_configured' })] } }, 'Google Cloud', 'Not checked, login set', 'Login set.'],
  ['no worker, so no cloud is known', { '/v1/repos': { repos: [], providers: [git('github', 'github.com', null)] } }, 'Oracle Cloud', 'Not known, no worker has reported yet', 'No worker has reported yet, so it isn’t known whether the login is set.'],
  ['images nobody scanned yet', { '/v1/registry': registry([null]) }, 'Container registry', 'Not checked, login set', 'Login set. Berite can’t check it before the first scan.'],
  ['an image was scanned', { '/v1/registry': registry([null, 27]) }, 'Container registry', 'Connected, 2 images', 'The registry let the last scan in.'],
  ['an image was scanned before the restart', { ...restarted(), '/v1/registry': registry([20]) }, 'Container registry', 'Not checked, worked on 20 Dec', 'Worked on 20 Dec. Berite has restarted since, so today’s settings aren’t checked yet. The next scan checks them.'],
  ['a login that expired', { '/v1/registry': registry([20, [27, 'registry_auth', '<b>expired</b>']]) }, 'Container registry', 'Needs attention, login not accepted', 'run docker compose up -d, then scan again. <b>expired</b>'],
  ['a login of the registry refused before the restart', { ...restarted(), '/v1/registry': registry([[27, 'registry_auth', 'x']]) }, 'Container registry', 'Needs attention, login not accepted', 'Berite has restarted since then. The next scan shows whether it works.'],
  ['the registry is down', { '/v1/registry': registry([[27, 'registry_unreachable', 'x']]) }, 'Container registry', 'Needs attention, not reachable', 'The registry could not be reached'],
  ['images without a login', { '/v1/registry': registry([null], false) }, 'Container registry', 'Needs attention, no login', 'The worker has no login for the registry.'],
  ['a model nobody asked', { '/v1/meta': { ai: { enabled: true, model: 'local-8b' }, mcp: { enabled: false } } }, 'Your model server', 'Not checked, model local-8b', 'Berite doesn’t say whether the model server answers. To test it, select Explain in a finding.'],
  ['MCP on', { '/v1/meta': { ai: { enabled: false }, mcp: { enabled: true } } }, 'Coding agents (MCP)', 'Not checked, turned on', 'Berite doesn’t say whether an agent has ever connected.'],
  ['a server that does not send mcp', { '/v1/meta': { ai: { enabled: false } } }, 'Coding agents (MCP)', 'Not known, its state didn’t load', 'Couldn’t load the server’s settings: the answer has no such field.'],
];
test('IN-02 each state says only what the API knows; "Connected" needs something that worked', async ({ page }) => {
  test.setTimeout(120_000);
  await page.clock.setFixedTime(new Date('2026-12-30T12:00:00Z')); // a date of this year is shown without the year
  const answers: Answers = {};
  await stub(page, answers);
  for (const [what, over, name, line, says] of STATES) {
    for (const k of Object.keys(answers)) delete answers[k];
    Object.assign(answers, NOTHING, over);
    await page.goto('about:blank');
    await open(page);
    await expect.soft(card(page, name).locator('.int-state'), what).toHaveText(line);
    await card(page, name).getByRole('link').click();
    await expect.soft(side(page).getByRole('heading', { level: 2 }), what).toHaveText(name);
    await expect.soft(side(page), what).toContainText(says);
    if (!line.startsWith('Connected')) await expect.soft(side(page), what).not.toContainText('Connected');
  }
});

test('IN-15 a worker that isn’t running is said once on top, and Repositories has the state and the words of Integrations', async ({ page }) => {
  const providers = [checked(), checked('refused', 'gitlab'), checked('unreachable', 'gitea')];
  const answers: Answers = { ...NOTHING, '/v1/repos': { repos: [repo(1)], providers } };
  await stub(page, answers);
  await open(page);
  await expect(page.getByRole('main').getByRole('alert')).toHaveCount(0);
  const says: string[] = [];
  for (const name of ['GitHub', 'GitLab', 'Gitea']) {
    await card(page, name).getByRole('link').click();
    await expect(side(page).getByRole('heading', { level: 2 })).toHaveText(name);
    says.push(`${await card(page, name).locator('.int-state').innerText()} ${await side(page).locator('.int-state + p').innerText()}`);
  }
  await page.goto('/app/#/repos');
  const rows = page.locator('section.providers li');
  await expect(rows).toHaveCount(3);
  for (const [i, text] of says.entries()) await expect(rows.nth(i)).toContainText(text, { useInnerText: true });
  for (const width of [1440, 1024, 768]) { // the open menu leaves 472 px at 768: no text over another
    await page.setViewportSize({ width, height: 900 });
    for (const box of await rows.evaluateAll((l) => l.map((li) => [...li.children].map((c) => c.getBoundingClientRect()).map((r) => ({ l: r.left, r: r.right, t: r.top, b: r.bottom, w: r.width }))))) {
      expect(box[0].w, `${width}px`).toBeGreaterThan(300);
      for (const [a, b] of [[0, 1], [1, 2], [0, 2]]) expect(box[a].r <= box[b].l + 1 || box[a].b <= box[b].t + 1, `${width}px: ${a} and ${b} apart`).toBe(true);
    }
  }
  answers['/v1/repos'] = { repos: [repo(1)], providers, worker: 'stopped' };
  await page.goto('about:blank');
  await open(page);
  await expect(page.getByRole('main').getByRole('alert')).toHaveText('Berite’s worker isn’t running with these settings, so no scan runs and nothing is checked. Its log says why: with Compose, docker compose logs worker.');
});

test('IN-03 one failing call: the others still show, the page says which one, and Retry reads again', async ({ page }) => {
  const answers = { ...MIXED, '/v1/openproject': 500 };
  await stub(page, answers);
  await open(page);
  await expect(page.getByRole('main').getByRole('alert')).toContainText('Couldn’t load the OpenProject state: internal error.');
  await expect(card(page, 'OpenProject')).toContainText('Not known, its state didn’t load');
  await expect(card(page, 'Taiga')).toContainText('Needs attention');
  await expect(card(page, 'AWS')).toContainText('Connected');
  await filter(page, 'Not checked').click();
  await expect(card(page, 'OpenProject'), 'what is not known is not hidden by the filter for it').toBeVisible();
  Object.assign(answers, { '/v1/openproject': MIXED['/v1/openproject'] });
  await page.getByRole('button', { name: 'Retry' }).click();
  await filter(page, 'All').click();
  await expect(card(page, 'OpenProject')).toContainText('Connected, 3 projects');
  await expect(page.getByRole('main').getByRole('alert')).toHaveCount(0);

  // without the scans, a login that is set must not read as checked
  await page.unrouteAll();
  await stub(page, { ...MIXED, '/v1/scans': 500 });
  await page.goto('about:blank');
  await open(page);
  for (const name of ['GitHub', 'AWS']) await expect(card(page, name)).toContainText('Not known, its state didn’t load');
  await expect(card(page, 'OpenProject')).toContainText('Connected');

  // without the time of the last start, nobody knows whether what worked used today's settings
  await page.unrouteAll();
  await stub(page, { ...MIXED, '/v1/repos': 500 });
  await page.goto('about:blank');
  await open(page);
  for (const name of ['GitHub', 'AWS', 'Zulip', 'OpenProject']) await expect(card(page, name)).toContainText('Not known, its state didn’t load');
  await expect(card(page, 'Taiga')).toContainText('Needs attention, login not accepted');
});

test('IN-04 the chosen integration and the filter are in the address; Back closes the panel; an unknown one opens nothing', async ({ page }) => {
  await stub(page);
  await open(page, '#/integrations?open=kubernetes');
  await expect(side(page).getByRole('heading', { level: 2 })).toHaveText('Kubernetes');
  await expect(card(page, 'Kubernetes'), 'a linked one far down is scrolled to').toBeInViewport();
  await side(page).getByRole('button', { name: 'Close' }).click();
  await expect(side(page)).toHaveCount(0);
  expect(query(page).get('open')).toBeNull();
  await filter(page, 'Needs attention').click();
  await expect(page.locator('.ints-group h3')).toHaveText(['Taiga', 'Azure']);
  await card(page, 'Azure').click({ position: { x: 20, y: 90 } }); // the whole card is the target
  expect(Object.fromEntries(query(page))).toEqual({ state: 'attention', open: 'azure' });
  await page.reload();
  await expect(side(page).getByRole('heading', { level: 2 })).toHaveText('Azure');
  await expect(filter(page, 'Needs attention')).toHaveAttribute('aria-pressed', 'true');
  await expect(side(page)).toContainText('Last worked');
  await page.goBack();
  await expect(side(page)).toHaveCount(0);
  for (const id of ['nothing', '__proto__']) {
    await page.goto(`/app/#/integrations?open=${id}`);
    await expect(page.locator('.ints-group h3').first()).toBeVisible();
    await expect(side(page), id).toHaveCount(0);
  }
});

test('IN-05 by keyboard only: open, switch to Helm, copy, close with Esc; the focus is always somewhere visible', async ({ page, browserName }) => {
  if (browserName === 'chromium') await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
  await stub(page);
  await open(page);
  const tabTo = async (what: ReturnType<Page['locator']>) => {
    for (let n = 0; n < 60; n++) {
      if (await what.evaluate((e) => e === document.activeElement)) {
        expect(await what.evaluate((e) => getComputedStyle(e).outlineStyle), 'a focus ring').not.toBe('none');
        return;
      }
      await page.keyboard.press('Tab');
    }
    throw new Error(`Tab never reached ${what}`);
  };
  await page.getByRole('searchbox', { name: 'Find an integration' }).focus();
  const details = card(page, 'Taiga').getByRole('link', { name: 'Fix: Taiga' });
  await tabTo(details);
  await page.keyboard.press('Enter');
  await expect(side(page).getByRole('heading', { level: 2, name: 'Taiga' })).toBeFocused();
  await expect(details).toHaveAttribute('aria-current', 'true');
  const helm = side(page).getByRole('button', { name: 'Helm' });
  await tabTo(helm);
  await page.keyboard.press('Space');
  await expect(helm).toHaveAttribute('aria-pressed', 'true');
  await expect(side(page).locator('.copy pre')).toHaveText(['BERITE_TAIGA_TOKEN=']);
  await expect(side(page).locator('ol > li > p')).toHaveText(['Make a new application token for Berite’s user in Taiga.', 'Put it in the Secret berite-env.', 'Run helm upgrade, then restart the api and the worker. How to change Helm settings']);
  await tabTo(side(page).getByRole('button', { name: 'Copy BERITE_TAIGA_TOKEN' }));
  await page.keyboard.press('Enter');
  await expect(side(page).locator('.side-steps [role=status]')).toHaveText('Copied.');
  if (browserName === 'chromium') expect(await page.evaluate(() => navigator.clipboard.readText())).toBe('BERITE_TAIGA_TOKEN=');
  await page.keyboard.press('Escape');
  await expect(side(page)).toHaveCount(0);
  await expect(details).toBeFocused();
  // the choice of Compose or Helm holds for the next one
  await card(page, 'AWS').getByRole('link').press('Enter');
  await expect(side(page).getByRole('button', { name: 'Helm' })).toHaveAttribute('aria-pressed', 'true');
});

test('IN-06 the steps name settings to copy and never a value, for Compose and Helm, with a link to the docs', async ({ page }) => {
  await stub(page, NOTHING);
  await open(page);
  const links = page.locator('.ints-group li a');
  await expect(links).toHaveCount(17);
  for (const id of await links.evaluateAll((l) => l.map((a) => a.id.replace('open-', '')))) {
    await page.goto(`/app/#/integrations?open=${id}`);
    await expect(side(page).getByRole('heading', { level: 3 }), id).toHaveText('Set it up');
    await expect(side(page).getByRole('link', { name: 'Open the docs' })).toHaveAttribute('href', /^\/docs\/use\/[a-z/-]+\/$/);
    await side(page).getByRole('button', { name: 'Compose', exact: true }).click();
    if (['github', 'gitlab', 'gitea', 'forgejo'].includes(id)) { // their logins are saved in the browser, once there is a key
      await expect(side(page).locator('.copy pre'), id).toHaveText(['openssl rand -hex 32', 'BERITE_CONNECTION_KEY=', 'docker compose up -d']);
      await side(page).getByRole('button', { name: 'Helm' }).click();
      await expect(side(page).locator('.copy pre'), id).toHaveText(['openssl rand -hex 32', 'BERITE_CONNECTION_KEY=']);
      await expect(side(page).locator('ol')).toContainText('helm upgrade');
      continue;
    }
    const [env, run, ...rest] = await side(page).locator('.copy pre').allTextContents();
    expect(env, id).toMatch(/^(BERITE_[A-Z0-9_]+=\n?)+$/);
    expect([run, rest], id).toEqual(['docker compose up -d', []]);
    await side(page).getByRole('button', { name: 'Helm' }).click();
    if (id === 'registry') { // the chart can't do it yet
      await expect(side(page).locator('ol')).toHaveText('Not possible yet: Berite on Kubernetes can’t scan images from a registry.');
      await expect(side(page).locator('.copy')).toHaveCount(0);
      continue;
    }
    for (const block of await side(page).locator('.copy pre').allTextContents()) expect(block, id).toMatch(/^((BERITE_[A-Z0-9_]+=|[a-z0-9-]+\.(pem|json)|k8s-token|[a-z]+\.[A-Za-z0-9]+)(\n|$))+$/);
    await expect(side(page).locator('ol')).toContainText('helm upgrade');
  }
  await page.goto('/app/#/integrations?open=zulip');
  await expect(side(page).locator('ol')).toContainText('Set chat.server to zulip.');
  await expect(side(page).locator('ol')).toContainText('For alerts only, chat.channels, chat.users and worker.publicURL may stay empty.');
  await side(page).getByRole('button', { name: 'Compose', exact: true }).click();
  await expect(side(page).locator('ol')).toContainText('Set BERITE_CHAT to zulip.');
  await expect(side(page).locator('ol')).toContainText('For alerts only, BERITE_CHAT_COMMAND_TOKEN, BERITE_CHAT_CHANNELS, BERITE_CHAT_USERS and BERITE_PUBLIC_URL may stay empty.');
  await expect(side(page).locator('ol')).not.toContainText('COMPOSE_PROFILES'); // git-api-proxy always runs
  for (const [id, line] of [['aws', 'Fill in these lines in .env. Add the ones that aren’t there yet. BERITE_AWS_ROLE_ARN may stay empty.'], ['model', 'BERITE_AI_API_KEY may stay empty.']]) {
    await page.goto(`/app/#/integrations?open=${id}`);
    await expect(side(page).locator('ol')).toContainText(line);
  }
  await page.goto('/app/#/integrations?open=azure');
  await expect(side(page).locator('ol'), 'all of its lines are needed').not.toContainText('may stay empty');
  await side(page).getByRole('button', { name: 'Helm' }).click();
  await page.goto('/app/#/integrations?open=aws');
  await expect(side(page).locator('ol')).toContainText('helm upgrade');
  await expect(side(page).locator('ol'), 'a cloud needs its keys only, no switch').not.toContainText(/cloud\.(enabled|providers)/);
  await side(page).getByRole('button', { name: 'Compose', exact: true }).click();
  await page.goto('/app/#/integrations?open=registry');
  await expect(side(page).locator('ol > li > p')).toHaveText([
    /^Harbor: make a robot account in the project and note its expiry date\. .*\nGitea or Forgejo: make a token with only read:package, .* It doesn’t expire\.\nAWS ECR: make an IAM user that may only pull, and an access key for it\.\nAzure or Oracle: make a login that may only pull\.$/, 'Fill in these lines in .env. Add the ones that aren’t there yet.',
    'In BERITE_SCAN_REGISTRY_IMAGES, list each image by its full name in lower case and its tag, without the registry’s address, for example tools/app:stable,tools/api:v2.*. Name the tag you deploy. A pattern like v2.* works only on Harbor, Gitea and Forgejo.',
    'Harbor: in BERITE_SCAN_REGISTRY_USER, put the robot’s name in single quotes, for example \'robot$tools+berite\'. Without them, Compose cuts it to robot+berite. Gitea or Forgejo: the token goes into BERITE_SCAN_REGISTRY_PASSWORD. AWS ECR: the key’s id goes into BERITE_SCAN_REGISTRY_USER, its secret into BERITE_SCAN_REGISTRY_PASSWORD.',
    'Add registry to the COMPOSE_PROFILES line in .env. If there is none, or only one that starts with #, add COMPOSE_PROFILES=registry.', 'Restart Berite.',
  ]);
  await expect(side(page).locator('.copy pre').first()).toHaveText('BERITE_SCAN_REGISTRY_URL=\nBERITE_SCAN_REGISTRY_IMAGES=\nBERITE_SCAN_REGISTRY_USER=\nBERITE_SCAN_REGISTRY_PASSWORD=');
});

test('IN-07 a test for OpenProject and Taiga only: it asks the worker, waits for the answer and says what came of it', async ({ page }) => {
  const answers = { ...MIXED };
  const asked = await stub(page, answers, (r, path) => (r.request().method() === 'POST' ? r.fulfill({ status: 202, json: { status: 'queued' } }).then(() => {
    answers[path.replace('/refresh', '')] = path.includes('taiga') ? tool('taiga') : tool('openproject', { error: 'openproject_unreachable', message: 'no such host' });
    return true;
  }) : undefined));
  await open(page, '#/integrations?open=taiga');
  await expect(side(page).getByRole('heading', { level: 3 })).toHaveText('Fix it');
  const run = side(page).getByRole('button', { name: /^Test/ });
  await run.click();
  await expect(run).toHaveText('Testing…');
  await expect(side(page).getByRole('status').first()).toHaveText('Project list refreshed: 3 projects.');
  await expect(run).toHaveText('Test');
  await expect(side(page).locator('.int-state')).toHaveText('Connected');
  await expect(card(page, 'Taiga')).toContainText('Connected, 3 projects');
  await expect(page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Integrations 1 needs attention' }), 'the menu counts along').toBeVisible();
  expect(asked.filter((a) => a.startsWith('POST'))).toEqual(['POST /v1/taiga/refresh']);

  await page.goto('/app/#/integrations?open=openproject');
  await run.click();
  await expect(side(page).getByRole('status').first()).toHaveText('The project list wasn’t refreshed. Berite can’t reach OpenProject: check the URL, and that git-api-proxy runs.');
  await expect(side(page).locator('.int-state')).toHaveText('Needs attention');
  await expect(side(page).locator('.copy pre').first()).toHaveText('BERITE_OPENPROJECT_URL=');

  for (const id of ['github', 'gitlab', 'zulip', 'aws', 'azure', 'gcp', 'model', 'mcp', 'gitea']) {
    await page.goto(`/app/#/integrations?open=${id}`);
    await expect(side(page).getByRole('link', { name: 'Open the docs' })).toBeVisible();
    await expect(run, id).toHaveCount(0);
  }
});

test('IN-08 the search finds a name, a section or what the card says, with the filter; nothing found says so', async ({ page }) => {
  await stub(page);
  await open(page);
  const find = page.getByRole('searchbox', { name: 'Find an integration' });
  await find.fill('git');
  await expect(page.locator('.ints-group h3')).toHaveText(['GitHub', 'GitLab', 'Gitea', 'Forgejo', 'Container registry']);
  await find.fill('harbor'); // the servers it works with have no card of their own
  await expect(page.locator('.ints-group h3')).toHaveText(['Container registry']);
  await find.fill(' CLOUD ');
  await expect(page.locator('.ints-group h3')).toHaveText(['Azure', 'AWS', 'Google Cloud', 'Oracle Cloud', 'Kubernetes']);
  await filter(page, 'Connected').click();
  await expect(page.locator('.ints-group h3')).toHaveText(['AWS']);
  await find.fill('nothing like this');
  await expect(page.locator('.empty')).toHaveText('Nothing matches. Berite works with the integrations on this page only.');
});

test('IN-09 390 to 2200 px, with and without the panel: even rows, nothing cut, no sideways scrolling', async ({ page }) => {
  test.setTimeout(180_000);
  await stub(page);
  for (const nav of ['open', 'closed']) {
    await page.goto('about:blank');
    await page.addInitScript((n) => localStorage.setItem('berite.rail', n), nav);
    for (const hash of ['#/integrations', '#/integrations?open=mattermost']) {
      await page.goto('about:blank');
      await open(page, hash);
      const bad: string[] = [];
      for (let width = 390; width <= 2200; width += 30) {
        await page.setViewportSize({ width, height: 900 });
        await page.waitForTimeout(20);
        const m = await page.evaluate(() => {
          const r = (e: Element) => e.getBoundingClientRect(), all = (s: string) => [...document.querySelectorAll(s)].filter((e) => e.checkVisibility());
          const uneven = all('.ints-group ul').filter((ul) => { // cards beside each other start and end together
            const rows = Map.groupBy([...ul.children], (li) => Math.round(r(li).top));
            return [...rows.values()].some((l) => new Set(l.map((li) => Math.round(r(li).height))).size > 1) || new Set([...ul.children].map((li) => Math.round(r(li).width))).size > 1;
          }).length;
          const cells = Map.groupBy(all('.tools .seg button'), (b) => Math.round(r(b).top));
          const cut = all('.tools .seg button, .card-top h3, .int-state, .copy pre, .side-head').filter((e) => e.scrollWidth > e.clientWidth + 1).map((e) => e.textContent);
          return { uneven, cells: [...cells.values()].map((l) => l.length).join('+'), cut, sideways: Math.max(0, document.documentElement.scrollWidth - innerWidth) };
        });
        if (m.uneven || m.cut.length || m.sideways || !['', '5', '1+2+2'].includes(m.cells)) bad.push(`${nav} ${hash} ${width}: ${JSON.stringify(m)}`);
      }
      expect(bad).toEqual([]);
    }
  }
});

test('IN-10 on a phone the panel takes the list’s place, and closing it goes back to the card', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await stub(page);
  await open(page);
  const link = card(page, 'Azure').getByRole('link');
  await link.click();
  await expect(side(page)).toBeVisible();
  await expect(page.locator('.tools')).toBeHidden();
  for (const group of await page.locator('.ints-group').all()) await expect(group).toBeHidden();
  await expect(page.getByRole('heading', { level: 1, name: 'Integrations' }), 'the page keeps its title for screen readers').toHaveCount(1);
  await expect(side(page).getByRole('heading', { level: 2 })).toBeInViewport();
  await noHScroll(page);
  for (const b of await side(page).locator('button, a.btn').all()) expect((await b.boundingBox())!.height, 'a thumb-sized target').toBeGreaterThanOrEqual(44);
  await side(page).getByRole('button', { name: 'Close' }).click();
  await expect(link).toBeFocused();
  await expect(link).toBeInViewport();
});

test('IN-11 names only: no logos or letters in frames, and nothing comes from another site', async ({ page, baseURL }) => {
  const foreign: string[] = [];
  page.on('request', (r) => { if (new URL(r.url()).origin !== new URL(baseURL!).origin) foreign.push(r.url()); });
  await stub(page);
  await open(page);
  await expect(page.locator('.ints-group li').first()).toBeVisible();
  await expect(page.locator('main img')).toHaveCount(0);
  for (const top of await page.locator('.card-top').all()) expect(await top.locator(':scope > :not(h3, a)').count(), 'a name and its button').toBe(0);
  expect(foreign).toEqual([]);
});

for (const nav of ['open', 'closed']) {
  test(`IN-12 axe 0 in both themes and no style in the page, the menu ${nav}`, async ({ page }) => {
    test.setTimeout(120_000);
    await page.addInitScript((n) => localStorage.setItem('berite.rail', n), nav);
    await stub(page, { ...MIXED, '/v1/openproject': 500 });
    const clean = async (what: string) => {
      await axe0(page, what);
      expect(await page.locator('style, [style]').count(), `${what}: no style`).toBe(0);
    };
    for (const [width, height] of [[1440, 900], [390, 844]]) {
      await page.setViewportSize({ width, height });
      for (const id of ['', 'taiga', 'openproject', 'oci', 'mattermost', 'registry']) {
        await page.goto('about:blank');
        await open(page, `#/integrations${id && `?open=${id}`}`);
        await clean(`${width} ${id}`);
        if (id === 'oci') { await side(page).getByRole('button', { name: 'Helm' }).click(); await clean(`${width} Helm`); }
      }
    }
  });
}

// what each server takes: .env, and for Helm the Secret and the values. internal/scan's TestChatPage checks the page's lists against the code
const TAKES = {
  mattermost: ['Mattermost', ['URL', 'ALERT_TOKEN', 'COMMAND_TOKEN', 'SIGNING_KEY', 'CHANNELS', 'USERS'], ['ALERT_TOKEN', 'COMMAND_TOKEN'], ['url', 'signingKey', 'channels', 'users']],
  zulip: ['Zulip', ['URL', 'ALERT_TOKEN', 'ALERT_BOT', 'ALERT_CHANNEL', 'COMMAND_TOKEN', 'CHANNELS', 'USERS'], ['ALERT_TOKEN', 'COMMAND_TOKEN'], ['url', 'alertBot', 'alertChannel', 'channels', 'users']],
  matrix: ['Matrix', ['URL', 'ALERT_TOKEN', 'ALERT_CHANNEL', 'CHANNELS', 'USERS'], ['ALERT_TOKEN'], ['url', 'alertChannel', 'channels', 'users']],
} as const;
test('IN-13 while another chat server is in use, the first step empties its lines, for Compose and Helm, in every direction', async ({ page }) => {
  const answers: Answers = { ...NOTHING };
  await stub(page, answers);
  const lines = (names: readonly string[]) => names.map((n) => `BERITE_CHAT_${n}=`).join('\n');
  for (const [now, [name, env, secret, values]] of Object.entries(TAKES)) {
    answers['/v1/chat'] = chat(now);
    for (const [next, [other]] of Object.entries(TAKES)) {
      await page.goto('about:blank');
      await open(page, `#/integrations?open=${next}`);
      const steps = side(page).locator('ol > li'), pre = side(page).locator('.copy pre');
      if (next === now) { await expect(side(page).locator('ol')).not.toContainText('Empty'); continue; }
      await expect(steps.first().locator('p')).toHaveText(`Empty these lines of ${name} in .env. Berite doesn’t start with an old value that ${other} can’t use.`);
      await expect(pre.first()).toHaveText(lines(env));
      await expect(steps.nth(1)).toContainText('Make ');
      await expect(steps.nth(2)).toContainText('Fill in these lines in .env.');
      await side(page).getByRole('button', { name: 'Helm' }).click();
      await expect(steps.first().locator('p')).toHaveText(`Remove these lines of ${name} from the Secret berite-env. Berite doesn’t start with an old value that ${other} can’t use.`);
      await expect(pre.first()).toHaveText(lines(secret));
      await expect(steps.nth(1).locator('p')).toHaveText(`Empty these Helm values of ${name}.`);
      await expect(pre.nth(1)).toHaveText(values.map((v) => `chat.${v}`).join('\n'));
      await expect(steps.nth(2)).toContainText('Make ');
    }
  }
});

test('IN-14 "Fix it" names the setting that is wrong, and is not there when no setting is', async ({ page }) => {
  const answers: Answers = {};
  await stub(page, answers);
  const alert = (server: string, error: string) => ({ '/v1/chat': chat(server, { last: { status: 'failed', scan_id: 3, at: day(20), error, message: null } }) });
  const cloud = (c: keyof typeof FEATURE, error: string) => ({ '/v1/outbound': dest(c), '/v1/scans': { scans: [scan(4, { cloud: c, status: 'failed', error })] } });
  const clone = (error: string) => ({ '/v1/repos': { repos: [repo(1)], providers: [git('github', 'github.com', true)] }, '/v1/scans': { scans: [scan(6, { repo_id: 1, status: 'failed', error })] } });
  for (const [what, over, name, lines, says] of [
    ['no project to send to', { '/v1/openproject': tool('openproject', { projects: [] }) }, 'OpenProject', '', 'Give it the Member role in a project.'],
    ['OpenProject itself fails', { '/v1/openproject': tool('openproject', { error: 'openproject_error' }) }, 'OpenProject', '', 'OpenProject answered with an error. Try again later.'],
    ['a field OpenProject wants', { '/v1/openproject': tool('openproject', { last_send: { status: 'failed', error: 'openproject_invalid', at: day(28) } }) }, 'OpenProject', '', 'for example for a required custom field'],
    ['a slow clone', clone('clone_timeout'), 'GitHub', '', 'The clone took over 5 minutes'],
    ['a cloud without an address to set', cloud('aws', 'cloud_unreachable'), 'AWS', '', 'that cloud-proxy runs'],
    ['a cluster’s address or CA', cloud('kubernetes', 'cloud_unreachable'), 'Kubernetes', 'BERITE_K8S_URL=\nBERITE_K8S_CA_FILE=', 'Check these lines in .env.'],
    ['a stream that is gone', alert('zulip', 'chat_rejected'), 'Zulip', 'BERITE_CHAT_ALERT_CHANNEL=', 'Check this line in .env.'],
    ['a webhook that is gone', alert('mattermost', 'chat_rejected'), 'Mattermost', 'BERITE_CHAT_ALERT_TOKEN=', 'Make a new incoming webhook in Mattermost.'],
    ['a room to invite the bot to', alert('matrix', 'chat_not_joined'), 'Matrix', '', 'invite the bot'],
    ['no alert token: Zulip needs all three', { '/v1/chat': chat('zulip', { on: false, token_set: false }) }, 'Zulip', 'BERITE_CHAT_ALERT_TOKEN=\nBERITE_CHAT_ALERT_BOT=\nBERITE_CHAT_ALERT_CHANNEL=', 'Make two bots in Zulip'],
    ['a token and no alert room', { '/v1/chat': chat('matrix', { on: false }) }, 'Matrix', 'BERITE_CHAT_ALERT_CHANNEL=', 'The worker has no BERITE_CHAT_ALERT_CHANNEL'],
    ['a refused login of the registry', { '/v1/registry': registry([[27, 'registry_auth', 'x']]) }, 'Container registry', 'BERITE_SCAN_REGISTRY_USER=\nBERITE_SCAN_REGISTRY_PASSWORD=', 'put the robot’s name in single quotes'],
    ['the registry or its storage is away', { '/v1/registry': registry([[27, 'registry_unreachable', 'x']]) }, 'Container registry', 'BERITE_SCAN_REGISTRY_URL=\nBERITE_SCAN_REGISTRY_STORAGE_URL=', 'Check these lines in .env.'],
    ['the registry’s certificate', { '/v1/registry': registry([[27, 'registry_cert', 'x']]) }, 'Container registry', 'BERITE_SCAN_REGISTRY_CA_FILE=', 'Check this line in .env.'],
    ['a registry without an image', { '/v1/registry': registry([]) }, 'Container registry', 'BERITE_SCAN_REGISTRY_IMAGES=', 'list each image by its full name in lower case and its tag'],
    ['one of three settings, and the registry’s message says which', { '/v1/registry': registry([[27, 'registry_not_configured', 'add registry to COMPOSE_PROFILES']]) }, 'Container registry', '', 'add registry to COMPOSE_PROFILES'],
    ['a pattern on a registry without a list', { '/v1/registry': registry([[27, 'registry_not_configured', 'Berite can\'t list the tags of this kind of registry: name one tag instead of the pattern v2.*']]) }, 'Container registry', '',
      '(a pattern like v2.* works only on Harbor, Gitea and Forgejo), that the login is set and that COMPOSE_PROFILES has registry. Then run docker compose up -d and scan again. Berite can\'t list the tags of this kind of registry: name one tag'],
  ] as [string, Answers, string, string, string][]) {
    for (const k of Object.keys(answers)) delete answers[k];
    Object.assign(answers, NOTHING, over);
    await page.goto('about:blank');
    await open(page);
    await expect.soft(card(page, name).locator('.int-state'), what).toContainText('Needs attention');
    const link = card(page, name).getByRole('link');
    await expect.soft(link, what).toHaveAccessibleName(`${lines ? 'Fix' : 'Details'}: ${name}`);
    await link.click();
    await expect.soft(side(page), what).toContainText(says);
    await expect.soft(side(page).getByRole('heading', { level: 3 }), what).toHaveText(lines ? ['Fix it'] : []);
    await expect.soft(side(page).locator('.copy pre'), what).toHaveText(lines ? [lines, 'docker compose up -d'] : []);
  }
});

test('the pictures of the page, when BERITE_E2E_OUT is set', async ({ page }) => {
  test.skip(!OUT, 'BERITE_E2E_OUT not set');
  for (const [size, width, height] of [['', 1440, 900], ['-phone', 390, 844]] as const) {
    for (const colorScheme of ['light', 'dark'] as const) {
      await page.setViewportSize({ width, height });
      await page.emulateMedia({ colorScheme });
      for (const [name, answers, hash] of [['broken', MIXED, '?open=taiga'], ['mixed', MIXED, ''], ['nothing', NOTHING, ''], ['git-not-checked', MIXED, '?open=github'], ['chat-change', MIXED, '?open=mattermost'],
        ['ticket-failed', { ...MIXED, '/v1/openproject': tool('openproject', { last_send: { status: 'failed', error: 'openproject_auth', at: day(28) } }) }, '?open=openproject'],
        ['registry-new', MIXED, '?open=registry'], ['registry-connected', { ...MIXED, '/v1/registry': registry([27, 26, 27]) }, '?open=registry'],
        ['registry-refused', { ...MIXED, '/v1/registry': registry([20, [27, 'registry_auth', 'the registry refused the login (HTTP 401): it has expired, is disabled or deleted, its password is wrong, or it may not list and pull this image']]) }, '?open=registry']] as const) {
        await page.unrouteAll();
        await stub(page, answers);
        await page.goto('about:blank');
        await open(page, `#/integrations${hash}`);
        await page.waitForTimeout(250);
        await shot(page, `integrations-${name}${size}-${colorScheme}`);
      }
    }
  }
});
