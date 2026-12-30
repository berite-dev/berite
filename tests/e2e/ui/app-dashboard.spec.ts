import { test, expect, type Page, type Route } from '@playwright/test';
import { TOKEN, axe0, noHScroll, ready } from './app-helpers';

// The dashboard, the app's first screen: five short answers, each with its proof beside it, in every state it can be in.
// Every answer is a stubbed /v1 (page.route) with made-up data, and the clock stands still, so no server is needed.
// Env: BERITE_API_TOKEN (any value), optional BERITE_E2E_OUT (screenshots).
// Run alone: BERITE_BASE_URL=http://127.0.0.1:4173 BERITE_API_TOKEN=x npx playwright test ui/app-dashboard --project chromium --no-deps
const OUT = process.env.BERITE_E2E_OUT ?? '';
const NOW = '2026-12-29T04:42:00Z'; // 07:42 on a Tuesday in Istanbul
test.use({ extraHTTPHeaders: {}, viewport: { width: 1440, height: 900 }, timezoneId: 'Europe/Istanbul' });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

// ---------- made-up data
const GH = 'https://github.com/example-org/';
const today = (time: string) => new Date(`2026-12-29T${time}:00+03:00`).toISOString();
const yesterday = (time: string) => new Date(`2026-12-28T${time}:00+03:00`).toISOString();
const scan = (id: number, repo: string, extra: object = {}) => ({ id, type: 'scan', scanner: 'grype', path: null, target: null, image: null, cloud: null, sbom: null, repo: GH + repo, repo_id: 1, ref: 'main', pr: null, commit: 'a'.repeat(40),
  status: 'done', error: null, findings: 3, new_findings: 0, reopened_findings: 0, fixed_findings: 0, dup_ratio: 0.5, coverage_gaps: [], unchecked_dependencies: 0, progress: null, created_at: today('05:00'), started_at: today('05:00'), finished_at: today('06:12'), ...extra });
const aws = (id: number, extra: object = {}) => scan(id, '', { repo: null, repo_id: null, ref: null, commit: null, cloud: 'aws', cloud_accounts: ['111122223333'], ...extra });
const running = (id: number, repo: string, done: number, updated_at = NOW) => scan(id, repo, { status: 'running', findings: null, new_findings: null, reopened_findings: null, fixed_findings: null, dup_ratio: null, coverage_gaps: null, finished_at: null,
  progress: { done, total: 11, running: ['Grype'], updated_at } });
const failed = (id: number, repo: string, error: string, finished_at: string) => scan(id, repo, { status: 'failed', error, findings: null, new_findings: null, reopened_findings: null, fixed_findings: null, dup_ratio: null, commit: null, finished_at });
const SHOP = scan(1290, 'shop-api', { new_findings: 2, fixed_findings: 5, finished_at: today('06:52') });
const AWS = aws(1289, { fixed_findings: 1, finished_at: today('06:31') });
const PAY = failed(1287, 'payments', 'clone_failed', today('06:12')), SEARCH = failed(1286, 'search', 'timeout', today('05:58'));

// [new, came back, first scan, fixed, scans]; null = no scan that day. new holds the other two, as the API counts
const DAYS: ([number, number, number, number, number] | null)[] = [[5, 0, 0, 3, 11], [2, 0, 0, 8, 12], [7, 1, 0, 4, 14], [1, 0, 0, 2, 12], [4, 0, 0, 12, 13], [0, 0, 0, 0, 9], [1, 0, 0, 0, 9], [3, 0, 0, 9, 12], [6, 0, 0, 5, 15], [40, 0, 38, 7, 14],
  [4, 1, 0, 16, 13], [3, 0, 0, 11, 12], null, null, [9, 0, 0, 4, 16], [2, 0, 0, 13, 12], [5, 1, 0, 6, 13], [1, 0, 0, 10, 11], [3, 0, 0, 21, 15], [0, 0, 0, 1, 9],
  [0, 0, 0, 0, 9], [6, 0, 0, 8, 13], [11, 2, 0, 5, 14], [2, 0, 0, 14, 12], [1, 0, 0, 6, 10], [0, 0, 0, 0, 9], [0, 0, 0, 0, 9], [1, 0, 0, 0, 9], [4, 0, 0, 13, 14], [3, 0, 0, 9, 4]];
const dates = DAYS.map((_, i) => new Date(Date.UTC(2026, 10, 30 + i)).toISOString().slice(0, 10));
const days = (list = DAYS) => list.map((d, i) => ({ day: dates[i], scans: d?.[4] ?? 0, new: d?.[0] ?? 0, reopened: d?.[1] ?? 0, first: d?.[2] ?? 0, fixed: d?.[3] ?? 0 }));
const asset = (name: string, type = 'repo') => ({ asset: type === 'repo' ? GH + name : name, account: null, type });

type Answer = Record<string, any>;
const NORMAL: Answer = {
  worker: { state: 'running', seen_at: '2026-12-29T04:41:40Z' }, vulndb: { updated_at: '2026-12-29T01:40:00Z', max_age_seconds: 172800 },
  open: { total: 214, severity: { critical: 7, high: 46, medium: 106, low: 53, info: 2 }, kinds: { dependency: 94, sast: 45, secret: 5, iac: 29, cloud: 21, dast: 10, license: 8, crypto: 2 } },
  kev: { total: 2, top: [{ id: 41, title: 'webcrate' }, { id: 87, title: 'imagelite' }] },
  failed: { total: 2, stale: 0, scans: [PAY, SEARCH] },
  scans: { any: true, running: 1, queued: 3, last_done_at: today('06:52'), latest: [running(1291, 'checkout-web', 4), SHOP, AWS, PAY] },
  trend: { days: days(), first: [{ ...asset('billing'), new: 38 }] },
  worst: [{ ...asset('shop-api'), critical: 3, high: 14 }, { ...asset('shop-api:2.14.0', 'image'), critical: 2, high: 11 }, { ...asset('checkout-web'), critical: 1, high: 9 },
    { asset: 'aws', account: '111122223333', type: 'cloud', critical: 1, high: 5 }, { ...asset('billing'), critical: 0, high: 4 }],
};
const FINE: Answer = {
  ...NORMAL, kev: { total: 0, top: [] }, failed: { total: 0, stale: 0, scans: [] }, worst: [],
  open: { total: 9, severity: { critical: 0, high: 0, medium: 4, low: 5, info: 0 }, kinds: { dependency: 6, sast: 1, secret: 0, iac: 1, cloud: 0, dast: 0, license: 1, crypto: 0 } },
  scans: { any: true, running: 0, queued: 0, last_done_at: today('06:52'), latest: [{ ...SHOP, new_findings: 0, fixed_findings: 2 }, AWS, scan(1287, 'payments')] },
  trend: { days: days(DAYS.map((d, i) => d && [i > 22 ? 0 : Math.round(Math.min(d[0], 11) / 3), 0, 0, Math.round(d[3] / 2), d[4]])), first: [] },
};
const FRESH: Answer = {
  ...FINE, vulndb: { updated_at: null, max_age_seconds: 172800 }, open: { total: 0, severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, kinds: Object.fromEntries(Object.keys(NORMAL.open.kinds).map((k) => [k, 0])) },
  scans: { any: false, running: 0, queued: 0, last_done_at: null, latest: [] }, trend: { days: days(DAYS.map(() => null)), first: [] },
};
const noToday = DAYS.map((d, i) => (i === 29 ? null : d));
const WORKER: Answer = {
  ...NORMAL, worker: { state: 'stopped', seen_at: yesterday('22:14') }, vulndb: { updated_at: '2026-12-26T01:40:00Z', max_age_seconds: 172800 },
  scans: { any: true, running: 1, queued: 6, last_done_at: yesterday('22:08'), latest: [running(1291, 'checkout-web', 4, yesterday('22:14')), { ...SHOP, finished_at: yesterday('22:08') }, { ...AWS, finished_at: yesterday('21:47') }, { ...PAY, finished_at: yesterday('21:30') }] },
  trend: { ...NORMAL.trend, days: days(noToday) },
};
const stale = (s: { finished_at: string }) => ({ ...s, status: 'failed', error: 'vulndb_stale', new_findings: null, fixed_findings: null });
const OLD: Answer = {
  ...NORMAL, vulndb: { updated_at: '2026-12-26T01:40:00Z', max_age_seconds: 172800 }, failed: { total: 9, stale: 9, scans: [SHOP, PAY, SEARCH].map(stale) },
  scans: { any: true, running: 0, queued: 0, last_done_at: yesterday('19:05'), latest: [SHOP, scan(1288, 'billing', { finished_at: today('06:31') }), PAY, SEARCH].map(stale) }, trend: { ...NORMAL.trend, days: days(noToday) },
};
const LONG = 'customer-notification-service-legacy';
const LARGE: Answer = {
  ...NORMAL,
  open: { total: 12480, severity: { critical: 318, high: 2940, medium: 6105, low: 2871, info: 246 }, kinds: { dependency: 7746, sast: 2280, secret: 99, iac: 1141, cloud: 671, dast: 403, license: 85, crypto: 55 } },
  kev: { total: 47, top: [...NORMAL.kev.top, { id: 91, title: 'org.example.enterprise.messaging:message-broker-client-all' }] },
  failed: { total: 14, stale: 0, scans: [failed(48211, LONG, 'clone_failed', today('07:31')), failed(48207, 'search', 'timeout', today('07:28')), { ...failed(48198, '', 'image_missing', today('07:25')), repo: null, ref: null, image: 'registry-mirror:2026.12.4' }] },
  scans: { any: true, running: 1, queued: 127, last_done_at: today('07:41'), latest: [running(48219, 'platform-monorepo', 7), scan(48217, 'warehouse-sync', { new_findings: 14, fixed_findings: 3, finished_at: today('07:41') }),
    aws(48216, { fixed_findings: 22, finished_at: today('07:40') }), scan(48215, 'checkout-web-frontend-monorepo', { new_findings: 6, fixed_findings: 118, finished_at: today('07:40') })] },
  trend: { days: days(DAYS.map((d) => d && [d[0] * 108, d[1] * 9, d[2] * 108, d[3] * 21, d[4] * 25])), first: [{ ...asset('platform-monorepo'), new: 4104 }] },
  worst: [{ ...asset('platform-monorepo'), critical: 84, high: 611 }, { ...asset(LONG), critical: 41, high: 302 }, { asset: 'aws', account: '111122223333', type: 'cloud', critical: 21, high: 187 }, { ...asset('shop-api:2.14.0', 'image'), critical: 19, high: 144 }, { ...asset('checkout-web-frontend-monorepo'), critical: 17, high: 120 }],
};

// what the menu reads for the integrations: three that can break, and three that work
const git = (name: string, host: string, check_error: string | null = null) => ({ name, host, token_set: true, webhook: true, since: yesterday('08:00'), checked_at: today('06:00'), check_error });
const tool = (name: string, error: string | null = null) => ({ enabled: true, host: `${name}.example.org`, token_set: true, refreshed_at: today('06:00'), error, message: null, last_send: null, projects: [{ id: 1, name: 'Shop' }] });
function integrations(broken: string[], worker = 'running'): Answer {
  const off = worker !== 'running';
  return {
    '/v1/repos': { worker, repos: Array.from({ length: 9 }, (_, i) => ({ id: i + 1, provider: 'github', url: `${GH}app-${i}`, full_name: `example-org/app-${i}` })),
      providers: off ? [{ ...git('github', 'github.com'), token_set: false }] : [git('github', 'github.com'), git('gitlab', 'git.example.org', broken.includes('gitlab') ? 'refused' : null)] },
    '/v1/openproject': off ? { enabled: false } : tool('openproject', broken.includes('openproject') ? 'openproject_cert' : null), '/v1/taiga': off ? { enabled: false } : tool('taiga'),
    '/v1/chat': off ? { server: null } : { server: 'zulip', host: 'chat.example.org', alerts: { on: true, token_set: true, last: { status: 'sent', scan_id: 1, at: today('06:00'), error: null } }, commands: { on: false, channels: 0, users: 0 } },
    '/v1/outbound': { destinations: off ? [] : [{ host: 'sts.example.org', feature: 'AWS cloud scans (Prowler)', internal: false }] },
    '/v1/registry': { host: null, lines: [], login_set: null }, '/v1/meta': { name: 'berite', version: '0.0.0', ai: { enabled: !off, model: 'local-8b' }, mcp: { enabled: false } },
  };
}
const NONE = { ...integrations([], 'stopped'), '/v1/repos': { worker: 'running', repos: [], providers: [{ ...git('github', 'github.com'), token_set: false }] } };
const STATES: Record<string, [Answer, Answer]> = {
  normal: [NORMAL, integrations(['gitlab'])], new: [FRESH, NONE], fine: [FINE, integrations([])], worker: [WORKER, integrations([], 'stopped')], data: [OLD, integrations(['gitlab'])], large: [LARGE, integrations(['gitlab', 'openproject'])],
};

/** Answers /v1 with `d` as the dashboard. A number is an error status, a function may wait. Returns every request made. */
async function stub(page: Page, d: any, more: Answer = integrations(['gitlab'])) {
  const asked: string[] = [];
  const own = () => (typeof d === 'object' ? d : NORMAL);
  const kinds = () => Object.fromEntries(Object.entries(own().open?.kinds ?? {}).filter(([, n]) => n)); // the counts leave out a kind that has none
  const answers: Answer = {
    '/v1/dashboard': d, '/v1/scans': () => ({ scans: own().scans?.latest ?? [] }), '/v1/findings/counts': () => ({ open: own().open?.total ?? null, kinds: kinds() }),
    '/v1/findings/groups': { total: { groups: 0, places: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 }, pr_copies: 0, assets: [], groups: [] }, ...more,
  };
  await page.clock.setFixedTime(new Date(NOW));
  await page.route(/\/(v1|readyz)\b/, async (r: Route) => {
    const url = new URL(r.request().url()), a = answers[url.pathname];
    asked.push(url.pathname + url.search);
    const body = typeof a === 'function' ? await a(url.searchParams) : a;
    await (typeof body === 'number' ? r.fulfill({ status: body, json: { error: 'internal error' } }) : r.fulfill({ json: body ?? {} })).catch(() => {}); // the page may be gone by then
  });
  return asked;
}
async function open(page: Page, hash = '#/dashboard') {
  await page.addInitScript((t) => { sessionStorage.setItem('berite.token', t); if (!localStorage.getItem('berite.rail')) localStorage.setItem('berite.rail', 'open'); }, TOKEN);
  await page.goto('about:blank');
  await page.goto(`/app/${hash}`);
}
async function show(page: Page, state: string) {
  const [d, more] = STATES[state];
  await stub(page, d, more);
  await open(page);
  await ready(page);
}
const part = (page: Page, name: string) => page.getByRole('main').getByRole('region', { name, exact: true });
const say = (page: Page, name: string) => part(page, name).locator('.say > p').first();
const calls = (asked: string[]) => asked.filter((p) => p.startsWith('/v1/dashboard')).length;

// ---------- where it is
test('it is the first screen: / and an unknown address lead there, and it is first in the menu', async ({ page }) => {
  await stub(page, NORMAL);
  for (const hash of ['', '#/', '#/no-such-page', '#/dashboard']) {
    await open(page, hash);
    await expect(page, hash).toHaveURL(/#\/dashboard$/);
    await expect(page.getByRole('heading', { level: 1 }), hash).toHaveText('Dashboard');
  }
  await expect(page).toHaveTitle('Dashboard · Berite');
  const menu = page.getByRole('navigation', { name: 'Main' });
  await expect(menu.locator('.rail-list a').first()).toHaveAccessibleName('Dashboard');
  await expect(menu.locator('[aria-current]')).toHaveText('Dashboard');
  await menu.getByRole('link', { name: 'Network' }).click();
  await menu.getByRole('link', { name: 'Berite' }).click();
  await expect(page).toHaveURL(/#\/dashboard$/);
});

test('it asks once, for the days of the browser’s time zone', async ({ page }) => {
  const asked = await stub(page, NORMAL);
  await open(page);
  await ready(page);
  await page.waitForTimeout(500);
  expect(asked.filter((p) => p.startsWith('/v1/dashboard'))).toEqual(['/v1/dashboard?tz=Europe%2FIstanbul']);
});

// ---------- the states: the five sentences, and the five checks
const CHECKS: Record<string, string[]> = {
  normal: ['Fine: Worker Running', 'Fine: Vulnerability data 3 hours old', 'Needs you: Known exploited webcrate, imagelite', 'Needs you: Failed scans example-org/payments@main could not be cloned example-org/search@main ran past its time limit', 'Needs you: Integrations GitLab login not accepted'],
  fine: ['Fine: Worker Running', 'Fine: Vulnerability data 3 hours old', 'Fine: Known exploited None open', 'Fine: Failed scans None in 30 days', 'Fine: Integrations 6 connected, 1 not checked'],
  worker: ['Needs you: Worker No sign of life since 28 Dec, 22:14. Its log says why: docker compose logs worker', 'Not known: Vulnerability data Age not known: the worker reports it', 'Needs you: Known exploited webcrate, imagelite',
    'Needs you: Failed scans example-org/payments@main could not be cloned example-org/search@main ran past its time limit', 'Not known: Integrations Not known: the worker checks them'],
  data: ['Fine: Worker Running', 'Needs you: Vulnerability data 3 days old, the limit is 48 hours. Update it: docker compose run --rm dbupdate', 'Needs you: Known exploited webcrate, imagelite', 'Needs you: Failed scans 9, all because of the old data', 'Needs you: Integrations GitLab login not accepted'],
  large: ['Fine: Worker Running', 'Fine: Vulnerability data 3 hours old', 'Needs you: Known exploited webcrate, imagelite, org.example.enterprise.messaging:message-broker-client-all, 44 more',
    `Needs you: Failed scans example-org/${LONG}@main could not be cloned example-org/search@main ran past its time limit registry-mirror:2026.12.4 image not found 11 more`, 'Needs you: Integrations GitLab login not accepted OpenProject certificate not trusted'],
};
const SAYS: Record<string, [string, string, string, string, string, string]> = { // the title's line, then the five sentences
  normal: ['Tuesday 29 December, 07:42. The last successful scan finished at 06:52.', '2 known exploited problems, 2 failed scans and GitLab need you.', '214 problems are open, 7 of them critical.', 'More was fixed than came in. 187 findings fixed, 124 new.', '1 scan is running, 3 are waiting.', 'example-org/shop-api has the most serious problems.'],
  fine: ['Tuesday 29 December, 07:42. The last successful scan finished at 06:52.', 'Nothing needs you.', '9 problems are open, none of them critical.', 'More was fixed than came in. 99 findings fixed, 28 new.', 'No scan is running or waiting.', 'No critical or high problem anywhere.'],
  worker: ['Tuesday 29 December, 07:42. The last successful scan finished on 28 Dec, 22:08.', 'The worker isn’t running, so nothing is scanned.', '214 problems are open, 7 of them critical.', 'More was fixed than came in. 178 findings fixed, 121 new.', 'Nothing runs. 6 scans wait for the worker.', 'example-org/shop-api has the most serious problems.'],
  data: ['Tuesday 29 December, 07:42. The last successful scan finished on 28 Dec, 19:05.', 'The vulnerability data is too old, so scans fail.', '214 problems are open, 7 of them critical.', 'More was fixed than came in. 178 findings fixed, 121 new.', 'No scan is running or waiting.', 'example-org/shop-api has the most serious problems.'],
  large: ['Tuesday 29 December, 07:42. The last successful scan finished at 07:41.', '47 known exploited problems, 14 failed scans and 2 integrations need you.', '12,480 problems are open, 318 of them critical.', 'More came in than was fixed. 3,927 findings fixed, 13,392 new.', '1 scan is running, 127 are waiting.', 'example-org/platform-monorepo has the most serious problems.'],
};
const NAMES = ['Needs you', 'Open', '30 days', 'Scans', 'Worst'];
const flat = (s: string) => s.replace(/\s+/g, ' ').trim();
for (const state of Object.keys(SAYS)) {
  test(`${state}: the five sentences and the five checks`, async ({ page }) => {
    await show(page, state);
    await expect(page.getByRole('main').getByRole('heading', { level: 2 })).toHaveText(NAMES);
    const [sub, ...says] = SAYS[state];
    await expect(page.locator('.title-row .sub')).toHaveText(sub);
    for (const [i, name] of NAMES.entries()) await expect.soft(say(page, name), name).toHaveText(says[i]);
    const rows = await part(page, 'Needs you').locator('.five > li').evaluateAll((l) => l.map((e) => [...e.querySelectorAll(':scope > .muted, .line')].map((x) => x.textContent).join(' ')));
    expect(rows.map(flat)).toEqual(CHECKS[state]);
  });
}

test('normal: the numbers behind each sentence', async ({ page }) => {
  await show(page, 'normal');
  await expect(part(page, 'Open').locator('.sevline li')).toHaveText(['critical 7', 'high 46', 'medium 106', 'low 53', 'info 2']);
  await expect(part(page, 'Open').locator('.kindline li')).toHaveText(['Dependencies 94', 'Code 45', 'Secrets 5', 'IaC 29', 'Cloud 21', 'DAST 10', 'Licenses 8', 'Crypto 2']);
  await expect(part(page, '30 days').locator('.under')).toHaveText('38 of the new ones come from the first scan of example-org/billing. 5 had been fixed before and came back.');
  const cells = (l: Element[]) => l.map((e) => [...e.children].map((c) => c.textContent!.trim()));
  expect(await part(page, 'Scans').locator('.runs li').evaluateAll(cells)).toEqual([['running', 'example-org/checkout-web@main', '4 of 11 checks', 'now'], ['done', 'example-org/shop-api@main', '2 new, 5 fixed', '06:52'],
    ['done', 'AWS · 111122223333', '0 new, 1 fixed', '06:31'], ['failed', 'example-org/payments@main', 'could not be cloned', '06:12']]);
  expect(await part(page, 'Worst').locator('tbody tr').evaluateAll(cells)).toEqual([['example-org/shop-api', '3', '14'], ['shop-api:2.14.0 image', '2', '11'], ['example-org/checkout-web', '1', '9'], ['AWS · 111122223333 account', '1', '5'], ['example-org/billing', '0', '4']]);
});

test('a new install: three steps, and none of the five answers, which would all be 0', async ({ page }) => {
  await show(page, 'new');
  await expect(page.locator('.title-row .sub')).toHaveText('Tuesday 29 December, 07:42');
  await expect(page.getByRole('main').getByRole('heading', { level: 2 })).toHaveText(['First steps']);
  await expect(page.getByRole('heading', { level: 3 })).toHaveText(['Done: The worker runs', 'To do: Get the vulnerability data', 'To do: Start the first scan']);
  await expect(page.locator('.steps code')).toHaveText('docker compose run --rm dbupdate');
  expect(await page.getByRole('main').innerText()).not.toMatch(/\b0\b/);
});

test('worker stopped and old data: the numbers say from when they are', async ({ page }) => {
  for (const [state, from] of [['worker', '28 Dec, 22:08'], ['data', '28 Dec, 19:05']]) {
    await page.unrouteAll();
    await show(page, state);
    await expect(part(page, 'Open').locator('.under')).toHaveText(`As of ${from}. Nothing newer is known.`);
  }
  await page.unrouteAll();
  await show(page, 'worker');
  expect(await page.locator('.five li').first().evaluate((e) => parseFloat(getComputedStyle(e).lineHeight)), 'links on two lines are 24 px apart: WCAG 2.5.8').toBeGreaterThanOrEqual(24);
  await expect(part(page, 'Scans').locator('.runs li').first(), 'a scan the stopped worker left behind').toHaveText(/^no update.*4 of 11 checks28 Dec, 22:14$/);
});

// ---------- loading, and no answer
test('while it loads there are the five headings and no number; then the answer', async ({ page }) => {
  let answer = (_: unknown) => {};
  await stub(page, () => new Promise((ok) => { answer = ok; }));
  await open(page);
  await expect(page.getByRole('main').getByRole('heading', { level: 2 })).toHaveText(NAMES);
  await expect(page.locator('main .skel').first()).toBeVisible();
  expect((await page.getByRole('main').innerText()).replace('30 days', '')).not.toMatch(/\d/);
  answer(NORMAL);
  await ready(page);
  await expect(say(page, 'Open')).toHaveText('214 problems are open, 7 of them critical.');
});

test('the integrations arrive later: until then nothing is said about what needs you', async ({ page }) => {
  let answer = (_: unknown) => {};
  await stub(page, FINE, { ...integrations([]), '/v1/taiga': () => new Promise((ok) => { answer = ok; }) });
  await open(page);
  await expect(say(page, 'Open')).toHaveText('9 problems are open, none of them critical.');
  await expect(part(page, 'Needs you').locator('.skel')).toHaveCount(2);
  await expect(part(page, 'Needs you')).not.toContainText('Nothing needs you');
  answer(tool('taiga', 'taiga_auth'));
  await expect(say(page, 'Needs you')).toHaveText('Taiga needs you.');
});

test('the api doesn’t answer: the page says so, shows no number, and Retry gets them', async ({ page }) => {
  let status: any = 500;
  const asked = await stub(page, () => status);
  await open(page);
  const alert = page.getByRole('main').getByRole('alert');
  await expect(alert, 'without the button, whose word changes with each try').toHaveText("Couldn't load the dashboard: internal error.");
  await expect(page.getByRole('main').getByRole('region')).toHaveCount(0);
  await expect(page.locator('main .skel')).toHaveCount(0);
  expect(await page.getByRole('main').innerText()).not.toMatch(/\d/);
  status = NORMAL;
  await page.getByRole('main').getByRole('button', { name: 'Retry' }).click();
  await expect(say(page, 'Open')).toHaveText('214 problems are open, 7 of them critical.');
  await expect(alert).toHaveCount(0);
  await expect(page.locator('#main'), 'the button is gone').toBeFocused();
  // a later failure keeps the numbers and says that they are old
  status = 503;
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Dashboard' }).click();
  await expect(alert).toHaveText("Couldn't load the dashboard: internal error. The numbers below are from the last answer.");
  await expect(say(page, 'Open')).toHaveText('214 problems are open, 7 of them critical.');
  expect(calls(asked)).toBe(3);
});

test('what the answer doesn’t know reads as not known, never as 0 and never as fine', async ({ page }) => {
  for (const [what, d] of [['null', { worker: null, vulndb: null, open: null, kev: null, failed: null, scans: null, trend: null, worst: null }], ['left out', {}]] as const) {
    await page.unrouteAll();
    await stub(page, d, NONE);
    await open(page);
    await ready(page);
    for (const [name, words] of [['Needs you', 'Nothing needs you, as far as Berite knows.'], ['Open', 'How many problems are open isn’t known.'], ['30 days', 'How many were new and fixed isn’t known.'], ['Scans', 'Whether a scan runs isn’t known.'], ['Worst', 'Where it is worst isn’t known.']])
      await expect.soft(say(page, name), `${what}: ${name}`).toHaveText(words);
    await expect(page.locator('.five > .is-unknown')).toHaveCount(4);
    expect((await page.locator('.dash .ans').allInnerTexts()).join(' ').replace('30 days', ''), what).not.toMatch(/\d/);
  }
});

// ---------- the links
/** Every link of the page: the part it stands in, its name, and where it goes. */
const links = (page: Page) => page.locator('main .ans').evaluateAll((l) => l.flatMap((s) => [...s.querySelectorAll('a')].map((a) => `${s.querySelector('h2')!.textContent}: ${a.getAttribute('aria-label') ?? a.textContent!.replace(/\s+/g, ' ').trim()} → ${decodeURIComponent(a.getAttribute('href')!)}`)));
const repoLinks = (name: string, repo: string, critical: number, high: number) => [`Worst: ${name} → #/findings?repo=${repo}`, ...(critical ? [`Worst: ${critical} critical in ${name} → #/findings?repo=${repo}&sev=critical`] : []), `Worst: ${high} high in ${name} → #/findings?repo=${repo}&sev=high`];
test('each number leads to the page with exactly those rows, and a day leads nowhere', async ({ page }) => {
  await show(page, 'normal');
  expect(await links(page)).toEqual([
    'Needs you: 2 known exploited problems → #/findings?kev=true', 'Needs you: 2 failed scans → #/scans?status=failed&newest=true', 'Needs you: GitLab → #/integrations?open=gitlab',
    'Needs you: webcrate → #/findings?kev=true&p=41', 'Needs you: imagelite → #/findings?kev=true&p=87', 'Needs you: example-org/payments@main → #/scans/1287', 'Needs you: example-org/search@main → #/scans/1286', 'Needs you: GitLab → #/integrations?open=gitlab',
    'Open: 214 problems → #/findings', 'Open: 7 → #/findings?sev=critical', ...Object.entries(NORMAL.open.severity).map(([s, n]) => `Open: ${s} ${n} → #/findings?sev=${s}`),
    ...[['Dependencies', 'dependency'], ['Code', 'sast'], ['Secrets', 'secret'], ['IaC', 'iac'], ['Cloud', 'cloud'], ['DAST', 'dast'], ['Licenses', 'license'], ['Crypto', 'crypto']].map(([name, k]) => `Open: ${name} ${NORMAL.open.kinds[k]} → #/findings?kind=${k}`),
    'Scans: 1 scan → #/scans?status=running', 'Scans: 3 → #/scans?status=queued', 'Scans: example-org/checkout-web@main → #/scans/1291', 'Scans: example-org/shop-api@main → #/scans/1290', 'Scans: AWS · 111122223333 → #/scans/1289', 'Scans: example-org/payments@main → #/scans/1287',
    `Worst: example-org/shop-api → #/findings?repo=${GH}shop-api`, ...repoLinks('example-org/shop-api', `${GH}shop-api`, 3, 14), ...repoLinks('shop-api:2.14.0', 'shop-api:2.14.0', 2, 11), ...repoLinks('example-org/checkout-web', `${GH}checkout-web`, 1, 9),
    ...repoLinks('AWS · 111122223333', 'AWS+·+111122223333', 1, 5), ...repoLinks('example-org/billing', `${GH}billing`, 0, 4),
  ]);
  await page.unrouteAll();
  await show(page, 'large');
  const more = (await links(page)).filter((l) => /more|integrations/.test(l));
  expect(more).toEqual(['Needs you: 2 integrations → #/integrations?state=attention', 'Needs you: 44 more → #/findings?kev=true', 'Needs you: 11 more → #/scans?status=failed&newest=true', 'Needs you: GitLab → #/integrations?open=gitlab', 'Needs you: OpenProject → #/integrations?open=openproject'].sort((a, b) => more.indexOf(a) - more.indexOf(b)));
  await page.unrouteAll();
  await show(page, 'fine');
  expect((await links(page)).filter((l) => l.includes('integrations'))).toEqual(['Needs you: 6 connected → #/integrations?state=connected', 'Needs you: 1 not checked → #/integrations?state=unchecked']);
  expect((await links(page)).filter((l) => / 0 /.test(l)), 'no link on a 0').toEqual([]);
  for (const [state, to] of [['worker', '/docs/run/troubleshooting/#the-worker-or-api-doesnt-start'], ['data', '/docs/run/vulnerability-data/']]) {
    await page.unrouteAll();
    await show(page, state);
    await expect(say(page, 'Needs you').getByRole('link')).toHaveAttribute('href', to);
  }
  await page.unrouteAll();
  await show(page, 'new');
  expect(await links(page)).toEqual(['First steps: Add a repository → #/repos', 'First steps: Scan a folder, image or account → #/scans']);
});

test('the pages behind the links ask the api for exactly those rows', async ({ page }) => {
  const total = { groups: 1, places: 1, critical: 1, high: 0, medium: 0, low: 0, info: 0 };
  const assets = [{ asset: `${GH}shop-api`, account: null, places: 9, mcp_ignored: 0 }, { asset: 'aws', account: '111122223333', places: 5, mcp_ignored: 0 }];
  const asked = await stub(page, NORMAL, { ...integrations(['gitlab']), '/v1/findings/groups': { total, pr_copies: 0, assets, groups: [] } });
  const follow = async (name: string, link: string | RegExp, h1: string, asks: string) => {
    await open(page);
    await ready(page);
    asked.length = 0;
    await part(page, name).getByRole('link', { name: link, exact: typeof link === 'string' }).first().click();
    await expect(page.getByRole('heading', { level: 1 }), h1).toHaveText(h1);
    await expect.poll(() => asked.map(decodeURIComponent), `${name}: ${link}`).toContain(asks);
  };
  await follow('Needs you', '2 known exploited problems', 'Findings', '/v1/findings/groups?status=open&kev=true&limit=100');
  await follow('Needs you', '2 failed scans', 'Scans', '/v1/scans?status=failed&newest=true&limit=100');
  await follow('Open', '214 problems', 'Findings', '/v1/findings/groups?status=open&limit=100');
  await follow('Open', 'critical 7', 'Findings', '/v1/findings/groups?status=open&severity=critical&limit=100');
  await follow('Open', 'Code 45', 'Findings', '/v1/findings/groups?status=open&kind=sast&limit=100');
  await follow('Scans', '1 scan', 'Scans', '/v1/scans?status=running&limit=100');
  await follow('Scans', '3', 'Scans', '/v1/scans?status=queued&limit=100');
  await follow('Worst', '3 critical in example-org/shop-api', 'Findings', `/v1/findings/groups?status=open&asset=${GH}shop-api&severity=critical&limit=100`);
  // the filter shows the name people know, not the stored one
  await expect(page.locator('#menus select').first().locator('option:checked')).toHaveText('example-org/shop-api (9)');
  await follow('Worst', '5 high in AWS · 111122223333', 'Findings', '/v1/findings/groups?status=open&asset=aws&account=111122223333&severity=high&limit=100');
  await open(page);
  await ready(page);
  await say(page, 'Needs you').getByRole('link', { name: 'GitLab' }).click();
  await expect(page.getByRole('complementary').getByRole('heading', { level: 2 })).toHaveText('GitLab');
});

// ---------- the chart
test('the chart: one Tab stop, the arrow keys go from day to day, and the day is said below and to a screen reader', async ({ page }) => {
  await show(page, 'normal');
  const box = part(page, '30 days'), day = box.locator('.day'), said = box.locator('.readout');
  await expect(day).toHaveCount(30);
  await expect(box.locator('.chart a')).toHaveCount(0);
  await expect(said).toHaveText('30 Nov to 29 Dec');
  await box.locator('summary').focus();
  await page.keyboard.press('Tab');
  await expect(day.last()).toBeFocused();
  await expect(day.last()).toHaveAccessibleName('29 Dec: 3 new, 9 fixed, 4 scans');
  await expect(said).toHaveText('29 Dec: 3 new, 9 fixed, 4 scans');
  expect(await day.last().locator('.hit').evaluate((e) => getComputedStyle(e).stroke), 'the focus is seen').not.toBe('none');
  await page.keyboard.press('ArrowRight'); // the end
  await expect(day.last()).toBeFocused();
  await page.keyboard.press('ArrowLeft');
  await expect(day.nth(28)).toBeFocused();
  await expect(said).toHaveText('28 Dec: 4 new, 13 fixed, 14 scans');
  await page.keyboard.press('Home');
  await expect(day.first()).toBeFocused();
  await page.keyboard.press('End');
  await expect(day.last()).toBeFocused();
  await expect(box.locator('.day[tabindex="0"]')).toHaveCount(1);
  expect(await day.last().evaluate((e) => e.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', altKey: true, bubbles: true, cancelable: true }))), 'Alt+Left stays the browser’s Back').toBe(true);
  await page.keyboard.press('Tab'); // on, out of the chart
  await expect(part(page, 'Scans').getByRole('link').first()).toBeFocused();
  await expect(said).toHaveText('30 Nov to 29 Dec');
  await day.nth(12).hover();
  await expect(said).toHaveText('12 Dec: no result');
  await expect(day.nth(9).locator('.t-over'), 'a day far above the others is cut and says its number').toHaveText('40');
  await expect(box.locator('.legend > span')).toHaveText(['New (up)', 'New, first scan', 'Fixed (down)', 'No result']);
});

test('“Show the numbers” opens the same days as a table, the newest first, by keyboard', async ({ page }) => {
  await stub(page, { ...NORMAL, trend: { ...NORMAL.trend, days: days().map((d, i) => (i === 0 ? { ...d, new: null, first: null, reopened: null, fixed: null } : d)) } });
  await open(page);
  await ready(page);
  const box = part(page, '30 days'), rows = box.locator('tbody tr');
  await expect(rows.first()).toBeHidden();
  await box.locator('summary').press('Enter');
  await expect(rows).toHaveCount(30);
  expect(await rows.first().locator('th, td').allInnerTexts()).toEqual(['29 Dec', '3', '9', '4']);
  await expect(rows.nth(16)).toHaveText(/^13 Dec\s*no result$/);
  expect(await rows.last().locator('th, td').allInnerTexts(), 'a day from before the counters').toEqual(['30 Nov', 'not known', 'not known', '11']);
  await expect(box.locator('.day').first()).toHaveAccessibleName('30 Nov: new not known, fixed not known, 11 scans');
  await expect(box.locator('.under')).toContainText('1 day of the 30 isn’t counted: the scans are from before Berite counted this.');
  await page.keyboard.press('Tab');
  await expect(box.getByRole('region', { name: 'New and fixed findings by day' }), 'it scrolls, so the keyboard reaches it').toBeFocused();
  await expect(box.locator('.daytable'), 'Safari gives a scrolling box no Tab stop by itself').toHaveAttribute('tabindex', '0');
});

test('odd months still make a chart: one day alone, one huge day, nothing at all, unknown days', async ({ page }) => {
  const only = (at: number, d: [number, number, number, number, number]) => days(DAYS.map((_, i) => (i === at ? d : null)));
  for (const [what, list, says] of [['one day alone', only(29, [38, 0, 38, 0, 1]), 'More came in than was fixed. No finding fixed, 38 new.'], ['the first day', only(0, [1234567, 0, 0, 3, 1]), 'More came in than was fixed. 3 findings fixed, 1,234,567 new.'],
    ['a huge fix', days(DAYS.map((d, i) => (i === 29 ? [1, 0, 0, 98765, 2] : d))), 'More was fixed than came in. 98,943 findings fixed, 122 new.'], ['scans that found nothing new', days(DAYS.map(() => [0, 0, 0, 0, 3])), 'Nothing new came in, and nothing was fixed.'],
    ['no scan', days(DAYS.map(() => null)), 'No scan has brought a result in the last 30 days.'], ['all from before the counters', days().map((d) => ({ ...d, scans: 1, new: null, first: null, reopened: null, fixed: null })), 'How many were new and fixed isn’t known: these scans are from before Berite counted it.']] as const) {
    for (const width of [1440, 390]) {
      await page.setViewportSize({ width, height: 900 });
      await page.unrouteAll();
      await stub(page, { ...NORMAL, trend: { days: list, first: [] } });
      await open(page);
      await ready(page);
      await expect(say(page, '30 days'), what).toHaveText(says);
      await expect(page.locator('.day')).toHaveCount(30);
      const bad = await page.locator('.chart svg').evaluate((svg) => { const b = svg.getBoundingClientRect(); return [...svg.querySelectorAll('rect:not(pattern rect), text, circle, path')].filter((e) => { const r = e.getBoundingClientRect(); return /NaN|Infinity|undefined/.test(e.outerHTML) || r.right > b.right + 8 || r.left < b.left - 8 || r.top < b.top - 4 || r.bottom > b.bottom + 4; }).map((e) => e.outerHTML); });
      expect(bad, `${what}, ${width}px: all of it inside the chart`).toEqual([]);
      await noHScroll(page);
    }
  }
});

// ---------- it follows a scan
test('while a scan runs, the row follows the menu’s reading; when it ends, one new answer comes, and then no more calls', async ({ page }) => {
  let done = 4, ended = false;
  const now = () => (ended ? [scan(1291, 'checkout-web', { new_findings: 1, fixed_findings: 8, finished_at: today('07:42') }), SHOP] : [running(1291, 'checkout-web', done), SHOP]);
  const asked = await stub(page, () => ({ ...NORMAL, open: { ...NORMAL.open, total: ended ? 207 : 214 }, scans: { ...NORMAL.scans, running: ended ? 0 : 1, queued: 0, latest: now() } }), { ...integrations([]), '/v1/scans': () => ({ scans: now() }) });
  await open(page);
  await ready(page);
  const row = part(page, 'Scans').locator('.runs li').first();
  await expect(row).toContainText('4 of 11 checks');
  done = 9;
  await expect(row).toContainText('9 of 11 checks', { timeout: 10_000 });
  expect(calls(asked), 'the menu’s reading moves the row').toBe(1);
  ended = true;
  await expect(say(page, 'Open')).toHaveText('207 problems are open, 7 of them critical.', { timeout: 10_000 });
  await expect(say(page, 'Scans')).toHaveText('No scan is running or waiting.');
  await expect(row).toHaveText(/^done.*1 new, 8 fixed07:42$/);
  await page.waitForTimeout(6_000);
  expect(calls(asked)).toBe(2);
});

test('a scan that starts elsewhere: a click on Dashboard finds it, and the page follows it to its end', async ({ page }) => {
  let list: Answer[] = [SHOP], live = 0;
  await stub(page, () => ({ ...NORMAL, scans: { ...NORMAL.scans, running: live, queued: 0, latest: list } }), { ...integrations([]), '/v1/scans': () => ({ scans: list }) });
  await open(page);
  await expect(say(page, 'Scans')).toHaveText('No scan is running or waiting.');
  [list, live] = [[running(1291, 'checkout-web', 4), SHOP], 1];
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Dashboard' }).click();
  await expect(say(page, 'Scans')).toHaveText('1 scan is running.');
  [list, live] = [[scan(1291, 'checkout-web', { finished_at: today('07:42') }), SHOP], 0];
  await expect(say(page, 'Scans')).toHaveText('No scan is running or waiting.', { timeout: 10_000 });
});

test('an open page says within a minute that the worker stopped', async ({ page }) => {
  let d = FINE;
  await page.clock.install({ time: new Date(NOW) });
  await stub(page, () => d, integrations([]));
  await open(page);
  await ready(page);
  d = { ...FINE, worker: { ...FINE.worker, state: 'stopped' } };
  await page.clock.runFor(61_000);
  await expect(say(page, 'Needs you')).toContainText('The worker isn’t running');
});

test('“Stop updating”: nothing changes by itself any more, a click on Dashboard still reads, and the button starts it again', async ({ page }) => {
  let list: Answer[] = [running(1291, 'checkout-web', 4), SHOP], total = 214;
  await page.clock.install({ time: new Date(NOW) });
  const asked = await stub(page, () => ({ ...NORMAL, open: { ...NORMAL.open, total }, scans: { ...NORMAL.scans, latest: list } }), { ...integrations([]), '/v1/scans': () => ({ scans: list }) });
  await open(page);
  await ready(page);
  const row = part(page, 'Scans').locator('.runs li').first();
  await expect(row).toContainText('4 of 11 checks');
  await page.getByRole('button', { name: 'Stop updating' }).click();
  [list, total] = [[failed(1291, 'checkout-web', 'clone_failed', today('07:42')), SHOP], 207]; // the menu reads it, and its GitHub needs you
  const text = await page.getByRole('main').innerText(), before = calls(asked);
  expect(text).not.toContain('GitHub');
  await page.clock.runFor(180_000);
  expect(await page.getByRole('main').innerText()).toBe(text);
  expect(calls(asked)).toBe(before);
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Dashboard' }).click();
  await expect(say(page, 'Open')).toHaveText('207 problems are open, 7 of them critical.');
  await expect(row, 'the row is the answer’s, not the one from before the stop').toHaveText(/^failed/);
  await expect(say(page, 'Needs you')).toContainText('GitHub');
  total = 206;
  await page.getByRole('button', { name: 'Update every minute' }).click();
  await expect(say(page, 'Open')).toHaveText('206 problems are open, 7 of them critical.');
  total = 205;
  await page.clock.runFor(61_000);
  await expect(say(page, 'Open')).toHaveText('205 problems are open, 7 of them critical.');
});

test('a late answer doesn’t take the focus from a field on the next page', async ({ page }) => {
  let answer = (_: unknown) => {}, late = false;
  await page.clock.install({ time: new Date(NOW) });
  await stub(page, () => (late ? new Promise((ok) => { answer = ok; }) : NORMAL), integrations([]));
  await open(page);
  await ready(page);
  late = true;
  const link = say(page, 'Needs you').getByRole('link').last(), asked = page.waitForRequest(/\/v1\/dashboard/);
  await link.focus(); // it goes with the page
  await page.clock.runFor(61_000);
  await asked;
  await link.press('Enter');
  const field = page.locator('main input:visible').first();
  await field.focus();
  answer(NORMAL);
  await page.waitForTimeout(300);
  await expect(field).toBeFocused();
});

test('one call at a time: what asks meanwhile gets one more after it', async ({ page }) => {
  const waiting: ((v: unknown) => void)[] = [];
  const asked = await stub(page, () => new Promise((ok) => { waiting.push(ok); }));
  await open(page);
  const entry = page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Dashboard' });
  await expect.poll(() => calls(asked)).toBe(1);
  await entry.click();
  await entry.click();
  await entry.click();
  await page.waitForTimeout(300);
  expect(calls(asked)).toBe(1);
  waiting[0](FINE);
  await expect.poll(() => calls(asked)).toBe(2);
  waiting[1](NORMAL);
  await expect(say(page, 'Open')).toHaveText('214 problems are open, 7 of them critical.');
  await page.waitForTimeout(300);
  expect(calls(asked)).toBe(2);
});

// ---------- the Scans page's filter from the address
/** /v1/scans as the contract has it: status and newest, the newest finished scan of a target. */
const scansApi = (list: () => { id: number, status: string, repo: string | null }[]) => (q: URLSearchParams) => ({ scans: list().filter((s) => (!q.get('status') || s.status === q.get('status'))
  && (q.get('newest') !== 'true' || s === list().find((x) => x.repo === s.repo && !['queued', 'running'].includes(x.status)))) });
test('Scans takes status and newest from the address, says that a filter is on, and clears it', async ({ page }) => {
  const old = failed(1200, 'shop-api', 'timeout', yesterday('10:00')); // it worked later
  await stub(page, NORMAL, { ...integrations([]), '/v1/scans': scansApi(() => [SHOP, AWS, PAY, SEARCH, old]) });
  await open(page, '#/scans?status=failed&newest=true');
  await ready(page);
  const ids = page.locator('.scans tbody .rowlink'), filter = page.locator('.filtered');
  await expect(ids).toHaveText(['Scan 1287', 'Scan 1286']);
  await expect(filter).toHaveText('Only scans that failed in the last 30 days and haven’t worked since. Show all scans');
  await expect(page.locator('.title-row .sub')).toHaveText('2 scans match the filter.');
  await filter.getByRole('button', { name: 'Show all scans' }).press('Enter');
  await expect(ids).toHaveText(['Scan 1290', 'Scan 1289', 'Scan 1287', 'Scan 1286', 'Scan 1200']);
  await expect(filter).toHaveCount(0);
  await expect(page).toHaveURL(/#\/scans$/);
  await expect(page.locator('#main'), 'the button is gone').toBeFocused();
  for (const [query, words, rows] of [['status=failed', 'Only failed scans.', 3], ['newest=true', 'Only the newest scan of each repository, image or account.', 4], ['status=queued', 'Only queued scans.', 0]] as const) {
    await page.goto(`/app/#/scans?${query}`);
    await expect(filter).toHaveText(`${words} Show all scans`);
    await expect(ids).toHaveCount(rows);
  }
  await expect(page.getByRole('main')).toContainText('No scan matches the filter');
  await expect(page.getByRole('main')).not.toContainText('Start your first scan');
  await page.goto('/app/#/scans?status=nonsense');
  await expect(ids).toHaveCount(5);
  await expect(filter).toHaveCount(0);
});

test('a filtered list follows the scans: one that ends leaves “running”, the next one comes', async ({ page }) => {
  let list = [{ ...running(12, 'search', 0), status: 'queued', progress: null }, running(11, 'shop-api', 3)];
  await stub(page, NORMAL, { ...integrations([]), '/v1/scans': scansApi(() => list) });
  await open(page, '#/scans?status=running');
  await ready(page);
  const ids = page.locator('.scans tbody .rowlink');
  await expect(ids).toHaveText(['Scan 11']);
  await ids.first().focus();
  list = [list[0], scan(11, 'shop-api')];
  await expect(page.getByRole('main')).toContainText('No scan matches the filter', { timeout: 10_000 });
  await expect(page.locator('#main'), 'the focused row has left').toBeFocused();
  list = [running(12, 'search', 1), list[1]];
  await expect(ids).toHaveText(['Scan 12'], { timeout: 10_000 });
});

test('a filtered list gets the scan that ends, also when the menu reads the scans late', async ({ page }) => {
  let list = [running(11, 'shop-api', 3)], asked = 0, ends = false;
  await stub(page, NORMAL, { ...integrations([]), '/v1/scans': async (q: URLSearchParams) => {
    if (!q.get('status')) { // the menu's reading: the first one comes late, when the list has already stopped looking
      if (!asked++) await new Promise((ok) => setTimeout(ok, 2500));
      if (ends) list = [failed(11, 'shop-api', 'timeout', today('07:42'))];
    }
    return scansApi(() => list)(q);
  } });
  await open(page, '#/scans?status=failed');
  await expect(page.getByRole('main')).toContainText('No scan matches the filter');
  await expect(page.getByRole('navigation', { name: 'Main' })).toContainText('1 active');
  ends = true;
  await expect(page.locator('.scans tbody .rowlink')).toHaveText(['Scan 11'], { timeout: 10_000 });
});

test('a filtered list whose answer was on its way when the scan ended asks again', async ({ page }) => {
  let list = [running(11, 'shop-api', 3)], all = 0, filtered = 0, ends = false, letGo = () => {};
  await stub(page, NORMAL, { ...integrations([]), '/v1/scans': async (q: URLSearchParams) => {
    if (!q.get('status')) { all++; if (ends) list = [failed(11, 'shop-api', 'timeout', today('07:42'))]; }
    const answer = scansApi(() => list)(q); // as it is when asked
    if (q.get('status') && ++filtered === 2) await new Promise<void>((ok) => { letGo = ok; });
    return answer;
  } });
  await open(page, '#/scans?status=failed');
  const menu = page.getByRole('navigation', { name: 'Main' });
  await expect(menu).toContainText('1 active');
  await expect.poll(() => [filtered, all > 1], { timeout: 10_000 }).toEqual([2, true]); // the list's own reading now waits for its answer
  ends = true;
  await expect(menu, 'the menu sees the end').not.toContainText('1 active', { timeout: 10_000 });
  letGo();
  await expect(page.locator('.scans tbody .rowlink')).toHaveText(['Scan 11'], { timeout: 10_000 });
});

// ---------- how it looks
const LOOKS: Record<string, any> = { ...STATES, loading: [() => new Promise(() => {}), integrations([])], error: [500, integrations([])] };
for (const state of Object.keys(LOOKS)) {
  test(`${state}, light and dark, at 1440, 1024 and 390 px: axe 0, no sideways scrolling, 24 px targets, no style in the page`, async ({ page }) => {
    test.setTimeout(120_000);
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await stub(page, LOOKS[state][0], LOOKS[state][1]);
    for (const width of [1440, 1024, 390]) {
      await page.setViewportSize({ width, height: 900 });
      await open(page);
      if (state === 'loading') await expect(page.locator('main .skel').first()).toBeVisible();
      else await ready(page);
      await expect(page.getByRole('main').locator(state === 'error' ? '.banner' : '.ans').first()).toBeVisible();
      if (await page.locator('.numbers').count()) await page.locator('.numbers summary').click();
      await axe0(page, `${state} ${width}`);
      if (await page.locator('.numbers').count()) await page.locator('.numbers summary').click();
      await noHScroll(page);
      const m = await page.evaluate(() => ({
        small: [...document.querySelectorAll('main .go, main .btn, main summary, main .banner .link')].filter((e) => { const r = e.getBoundingClientRect(); return r.width < 24 || (r.height < 24 && !e.closest('.worst, .banner')); }).map((e) => e.textContent),
        out: [...document.querySelectorAll('main .ans *')].filter((e) => { const r = e.getBoundingClientRect(); return r.width > 1 && r.right > innerWidth + 0.5; }).map((e) => e.className),
        style: document.querySelectorAll('style, [style]').length,
      }));
      expect(m, `${state} ${width}`).toEqual({ small: [], out: [], style: 0 });
      if (OUT) {
        await page.setViewportSize({ width, height: Math.max(900, await page.evaluate(() => document.documentElement.scrollHeight)) }); // the menu as high as the page
        for (const colorScheme of ['light', 'dark'] as const) {
          await page.emulateMedia({ colorScheme });
          await page.screenshot({ path: `${OUT}/${state}-${width}-${colorScheme}.png` });
        }
      }
    }
  });
}

test('Tab reaches every link of the page in the order it is read, each with a visible focus', async ({ page }) => {
  await show(page, 'normal');
  const all = page.locator('main :is(.title-row .btn, .ans a, .ans summary, .ans .day[tabindex="0"])');
  const n = await all.count();
  await page.locator('#main').focus();
  for (let i = 0; i < n; i++) {
    await page.keyboard.press('Tab');
    await expect(all.nth(i)).toBeFocused();
    expect(await all.nth(i).evaluate((e) => { const s = getComputedStyle(e.querySelector('.hit') ?? e); return e.querySelector('.hit') ? s.stroke !== 'none' : s.outlineStyle !== 'none' && s.outlineWidth !== '0px'; }), `focus ${i} is seen`).toBe(true);
  }
});
