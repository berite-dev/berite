import { test, expect, type Page, type Locator, type Route } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { TOKEN, signIn } from './app-helpers';

// Git repositories + the AI assist buttons while AI is off, in the app UI. Isolated stack only: it adds and removes one throwaway
// repo (https://github.com/qa-e2e/repos-<time>) and, only with BERITE_E2E_REPO_START=<repo_id>, starts one real repo
// scan of it at its default branch. Works with provider tokens set (fakes) or unset: texts are checked against the API.
// Env: BERITE_API_TOKEN, optional BERITE_E2E_REPO_START, BERITE_E2E_OUT (screenshots).
// Run: npx playwright test ui/app-repos --project chromium --no-deps --workers 1
const START = process.env.BERITE_E2E_REPO_START ?? '';
const OUT = process.env.BERITE_E2E_OUT ?? '';
const auth = { Authorization: `Bearer ${TOKEN}` };

type Provider = { name: string; host: string; token_set: boolean | null; webhook: boolean };
type Repo = { id: number; provider: string; url: string; full_name: string };
type Scan = { id: number; path: string | null; repo: string | null; repo_id: number | null; ref: string | null; commit: string | null; status: string; type?: string };

test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

const repos = async (page: Page) => (await (await page.request.get('/v1/repos', { headers: auth })).json()) as { repos: Repo[]; providers: Provider[] };
const scans = async (page: Page) => ((await (await page.request.get('/v1/scans?limit=1000', { headers: auth })).json()) as { scans: Scan[] }).scans;
async function axe0(page: Page, what: string) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
}
async function tabTo(page: Page, sel: Locator) {
  for (let i = 0; i < 150; i++) {
    await page.keyboard.press('Tab');
    if (await sel.evaluate((el) => el === document.activeElement).catch(() => false)) {
      const s = await sel.evaluate((el) => getComputedStyle(el));
      expect(s.outlineStyle !== 'none' && s.outlineWidth !== '0px', `focus is visible on ${sel}`).toBe(true);
      return;
    }
  }
  throw new Error(`not reachable with Tab: ${sel}`);
}
const ready = (page: Page) => expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
const noHScroll = async (page: Page) =>
  expect(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), 'no horizontal scroll').toBeLessThanOrEqual(0);
const lum = (rgb: string) => {
  const [r, g, b] = rgb.match(/\d+(\.\d+)?/g)!.slice(0, 3).map(Number).map((v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const contrast = (a: string, b: string) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
// the first non-transparent background up the tree
const bgOf = (l: Locator) => l.evaluate((el) => {
  for (let e: Element | null = el; e; e = e.parentElement) { const c = getComputedStyle(e).backgroundColor; if (!/rgba\(.*, 0\)$/.test(c) && c !== 'transparent') return c; }
  return 'rgb(255, 255, 255)';
});

test('Repositories view: nav, provider status = API (connected / not connected), rows = API, axe dark + light, 1280 + 375', async ({ page }) => {
  const api = await repos(page);
  await signIn(page, '#/findings');
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Repositories' }).click();
  await expect(page).toHaveURL(/#\/repos/);
  await ready(page);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Repositories');
  const prov = page.locator('section.providers li');
  for (const p of api.providers) {
    const li = prov.filter({ hasText: p.host });
    const name = ({ github: 'GitHub', gitlab: 'GitLab', gitea: 'Gitea' } as Record<string, string>)[p.name];
    await expect(li).toContainText(p.token_set ? `${name} connected` : p.token_set === false ? `${name} not connected` : 'no worker has reported');
    await expect(li).toContainText(p.webhook ? 'Webhooks on.' : 'Webhooks off');
  }
  if (api.repos.length) {
    const rows = page.locator('table.repos tbody tr:not(.rowform-row)');
    await expect(rows).toHaveCount(api.repos.length);
    for (const [i, r] of api.repos.entries()) {
      await expect(rows.nth(i).locator('.name')).toHaveText(r.full_name);
      await expect(rows.nth(i).locator('.path')).toHaveText(r.url);
    }
  } else await expect(page.getByText('Add your first repository')).toBeVisible();
  await axe0(page, 'repos 1280');
  if (OUT) await page.screenshot({ path: `${OUT}/repos-1280.png`, fullPage: true });
  await page.setViewportSize({ width: 375, height: 800 });
  await page.reload();
  await ready(page);
  await noHScroll(page);
  await axe0(page, 'repos 375');
});

test('add by URL: the API 400 text at the field (aria-invalid, described-by), nothing created; add + remove by keyboard', async ({ page }) => {
  const n0 = (await repos(page)).repos.length;
  await signIn(page, '#/repos');
  await ready(page);
  const input = page.getByLabel('Repository URL');
  const err = page.locator('#repo-add-error');
  for (const [u, msg] of [['http://github.com/a/b', 'url must be https://github.com/<owner>/<repo>'], ['https://evil.example/a/b', 'host must be github.com or'],
    ['https://tok@github.com/a/b', 'without credentials'], ['https://github.com/a', 'url must be'], ['https://github.com/a/b?<b>x</b>', 'without credentials, query or fragment']]) {
    await input.fill(u);
    await page.keyboard.press('Enter');
    await expect(err).toContainText(msg);
    await expect(input).toHaveAttribute('aria-invalid', 'true');
    await expect(input).toHaveAttribute('aria-describedby', /repo-add-error/);
    await expect(err.locator('b')).toHaveCount(0);
  }
  await axe0(page, 'add error');
  if (OUT) await page.screenshot({ path: `${OUT}/repos-add-error-1280.png` });
  expect((await repos(page)).repos.length, 'refused URLs create no repo').toBe(n0);
  const name = `repos-${Date.now()}`;
  await input.fill(`https://github.com/qa-e2e/${name}`);
  await page.keyboard.press('Enter');
  const row = page.locator('table.repos tbody tr', { hasText: `qa-e2e/${name}` });
  await expect(row).toHaveCount(1);
  await expect(err).toHaveText('');
  await expect(input).not.toHaveAttribute('aria-invalid', 'true');
  const added = (await repos(page)).repos.find((r) => r.full_name === `qa-e2e/${name}`)!;
  expect(added.url).toBe(`https://github.com/qa-e2e/${name}`);
  // remove: keyboard only, inline confirm with focus on Cancel, Esc closes, then Remove
  const rm = page.locator(`#remove-${added.id}`);
  await tabTo(page, rm);
  await page.keyboard.press('Enter');
  await expect(page.locator(`#rm-cancel-${added.id}`)).toBeFocused();
  await page.keyboard.press('Escape');
  await expect(page.locator(`#rm-cancel-${added.id}`)).toHaveCount(0);
  await rm.focus();
  await page.keyboard.press('Enter');
  await page.keyboard.press('Shift+Tab');
  await page.keyboard.press('Enter');
  await expect(row).toHaveCount(0);
  await expect(page.locator('.live')).toContainText(`Removed qa-e2e/${name}`);
  expect((await repos(page)).repos.find((r) => r.id === added.id)).toBeUndefined();
});

test('scan a repo from its row: bad ref → error at the field, nothing queued; token note matches the API', async ({ page }) => {
  const api = await repos(page);
  test.skip(!api.repos.length, 'no repo registered');
  const r = api.repos.find((x) => String(x.id) === START) ?? api.repos[0];
  const p = api.providers.find((x) => x.name === r.provider)!;
  const n0 = (await scans(page)).length;
  await signIn(page, '#/repos');
  await ready(page);
  const btn = page.locator(`#scan-${r.id}`);
  await tabTo(page, btn);
  await page.keyboard.press('Enter');
  await expect(btn).toHaveAttribute('aria-expanded', 'true');
  const ref = page.locator(`#ref-${r.id}`);
  await expect(ref).toBeFocused();
  if (p.token_set === false) await expect(page.locator(`#ref-hint-${r.id}`)).toContainText('not connected');
  else await expect(page.locator(`#ref-hint-${r.id} .warn`)).toHaveCount(0);
  for (const bad of ['a..b', '--upload-pack=x', 'main:refs/x']) {
    await ref.fill(bad);
    await page.keyboard.press('Enter');
    await expect(page.locator(`#row-error-${r.id}`)).toContainText('ref must be a branch name, a commit sha or HEAD');
    await expect(ref).toHaveAttribute('aria-invalid', 'true');
  }
  expect((await scans(page)).length, 'bad refs queue nothing').toBe(n0);
  await axe0(page, 'row scan form with an error');
  if (START) {
    await ref.fill('');
    await page.keyboard.press('Enter');
    await expect(page.locator('.live')).toContainText(/Scan \d+/);
    const s = (await scans(page))[0];
    expect(s.repo_id).toBe(r.id);
    expect(s.ref).toBe('HEAD');
  }
  await page.keyboard.press('Escape');
});

test('scans list + detail name a repo scan as owner/repo@ref with the commit; Start scan has a Repository mode', async ({ page }) => {
  const s = (await scans(page)).find((x) => x.repo && x.status === 'done' && x.type !== 'import' /* an import has no commit */);
  test.skip(!s, 'no done repo scan');
  const full = s!.repo!.replace(/^https:\/\/[^/]+\//, '');
  const ref = /^[0-9a-f]{40}$/.test(s!.ref!) ? s!.ref!.slice(0, 7) : s!.ref!;
  await signIn(page, '#/scans');
  await ready(page);
  await expect(page.locator('main')).toContainText(`${full}@${ref}`);
  await page.getByRole('button', { name: 'Repository' }).click();
  await expect(page.getByRole('button', { name: 'Repository' })).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByLabel('Repository', { exact: true })).toBeVisible();
  await axe0(page, 'scans, repository mode');
  await page.goto(`/app/#/scans/${s!.id}`);
  await ready(page);
  await expect(page.locator('main')).toContainText(`${full}@${ref}`);
  await expect(page.locator('main')).toContainText(s!.commit!.slice(0, 7));
  await axe0(page, 'repo scan detail');
  if (OUT) await page.screenshot({ path: `${OUT}/repos-scan-detail-1280.png`, fullPage: true });
});

test('AI assist off: 3 actions announced unavailable, readable, look inactive, click/Enter/Space do nothing and send no request', async ({ page }) => {
  await page.route(/\/v1\/meta$/, (r: Route) => r.fulfill({ json: { ai: { enabled: false, model: null } } })); // off, whatever this stack runs
  await signIn(page, '#/findings?status=all');
  await ready(page);
  const first = page.locator('tbody .rowbtn').first();
  test.skip(!(await first.count()), 'no findings');
  await first.click();
  const ai = page.getByRole('region', { name: 'AI assist' });
  await expect(ai.getByRole('heading', { level: 3 })).toHaveText('AI assist');
  await expect(ai).toContainText('Off. Set BERITE_AI_BASE_URL and BERITE_AI_MODEL to turn it on.');
  const btns = ai.getByRole('button');
  await expect(btns).toHaveText(['Explain', 'Suggest a fix', 'Triage hint']);
  const ignore = page.locator('#ignore-btn');
  for (const b of await btns.all()) {
    await expect(b).toHaveAttribute('aria-disabled', 'true'); // announced as unavailable ("dimmed") by screen readers
    await expect(b).toHaveAccessibleDescription(/^Off\./);
  }
  const html0 = await page.locator('aside.detail').innerHTML();
  const reqs: string[] = [];
  page.on('request', (r) => reqs.push(`${r.method()} ${r.url()}`));
  await tabTo(page, btns.first());
  for (const key of ['Enter', ' ']) await page.keyboard.press(key);
  for (const b of await btns.all()) await b.dispatchEvent('click');
  await page.waitForTimeout(1000);
  expect(reqs, 'AI buttons send no request').toEqual([]);
  expect(await page.locator('aside.detail').innerHTML(), 'AI buttons change nothing').toBe(html0);
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    for (const b of await btns.all()) {
      const c = await b.evaluate((el) => getComputedStyle(el).color);
      expect(contrast(c, await bgOf(b)), `AI button text >= 4.5:1 (${colorScheme})`).toBeGreaterThanOrEqual(4.5);
    }
    // a sighted user must be able to tell them from an enabled button
    if (await ignore.count()) {
      const st = (l: Locator) => l.evaluate((el) => { const s = getComputedStyle(el); return { color: s.color, border: s.borderColor, cursor: s.cursor, opacity: s.opacity, bg: s.backgroundColor }; });
      const [a, e] = [await st(btns.first()), await st(ignore)];
      expect(a.cursor, 'not-allowed cursor').toBe('not-allowed');
      expect(a.color !== e.color || a.border !== e.border || a.bg !== e.bg || a.opacity !== e.opacity, `AI button looks different from Ignore… (${colorScheme}: ${JSON.stringify(a)} vs ${JSON.stringify(e)})`).toBe(true);
    }
  }
  await axe0(page, 'finding detail with AI assist');
  if (OUT) await page.screenshot({ path: `${OUT}/ai-1280.png` });
});

// A self-hosted host can be GitLab or Gitea, so the app takes each host's provider from GET /v1/repos, never the URL.
// Stubbed /v1 (page.route): acme/app on GitHub, GitLab and a Gitea on a port, one PR/MR scan each.
test('Gitea: provider row, column, URL hint, twin names and #n pull requests come from the API, not the URL', async ({ page }) => {
  const GT = 'gitea.test:3000', T0 = '2026-12-09T08:00:00Z', sha = 'a'.repeat(40);
  const providers = [{ name: 'github', host: 'github.com', token_set: true, webhook: true }, { name: 'gitlab', host: 'gitlab.com', token_set: true, webhook: true },
    { name: 'gitea', host: GT, token_set: false, webhook: false }];
  const repo = (id: number, provider: string, host: string) => ({ id, provider, url: `https://${host}/acme/app`, full_name: 'acme/app', created_at: T0 });
  const repos = [repo(3, 'gitea', GT), repo(2, 'gitlab', 'gitlab.com'), repo(1, 'github', 'github.com')];
  const scan = (id: number, r: { id: number; url: string }, extra: object = {}) => ({ id, path: null, repo: r.url, repo_id: r.id, ref: sha, commit: sha, pr: id,
    status: 'done', type: 'scan', scanner: 'gitleaks', created_at: T0, started_at: T0, finished_at: T0, findings: 0, new_findings: 0, fixed_findings: 0,
    coverage_gaps: [], progress: null, ...extra });
  const scans = [scan(14, repos[0], { status: 'failed', error: 'clone_failed', pr: null, ref: 'main', commit: null }), scan(12, repos[0]), scan(7, repos[1]), scan(3, repos[2])];
  let list = { repos, providers };
  await page.route(/\/v1\/repos(\?|$)/, (r: Route) => r.fulfill({ json: list }));
  await page.route(/\/v1\/scans(\?|$)/, (r: Route) => r.fulfill({ json: { scans } }));
  await page.route(/\/v1\/scans\/\d+$/, (r: Route) => r.fulfill({ json: scans.find((s) => r.request().url().endsWith(`/${s.id}`)) }));
  const finding = { id: 1, asset: `https://${GT}/acme/app#pr/12`, kind: 'secret', severity: 'high', status: 'open', scanner: 'gitleaks', rule_id: 'demo',
    title: 'Demo secret', file: 'a.txt', line: 1, first_seen: T0, last_seen: T0, last_seen_scan_id: 12, fingerprint: 'h1:0000000000000001', reopen_count: 0,
    references: [], description: '', cwe: [], sources: [{ scanner: 'gitleaks', rule_id: 'demo' }], fixed_in: [], kev: null, epss: null, risk: null };
  await page.route(/\/v1\/findings(\?|$)/, (r: Route) => r.fulfill({ json: { findings: /scan=|status=(fixed|ignored)/.test(r.request().url()) ? [] : [finding] } }));

  await signIn(page, '#/repos');
  await ready(page);
  const gitea = page.locator('section.providers li', { hasText: GT });
  await expect(gitea).toContainText('Gitea not connected: set BERITE_GITEA_TOKEN.');
  await expect(gitea).toContainText('Webhooks off: set BERITE_GITEA_WEBHOOK_SECRET.');
  await expect(page.locator('#repo-url-hint')).toContainText(`An https URL on github.com, gitlab.com or ${GT},`);
  const row = page.locator('table.repos tbody tr', { hasText: `https://${GT}/acme/app` });
  await expect(row.locator('td.c-wide').first()).toHaveText('Gitea');
  await expect(page.locator('#scan-3')).toHaveAccessibleName(/^Scan acme\/app\s·\sGitea$/);
  await expect(page.locator('#scan-2')).toHaveAccessibleName(/^Scan acme\/app\s·\sGitLab$/);
  await expect(page.locator('table.repos tbody tr', { hasText: `https://gitlab.com/acme/app` }).locator('.c-dir')).toContainText('!7');
  await expect(page.locator('table.repos tbody tr', { hasText: `https://github.com/acme/app` }).locator('.c-dir')).toContainText('#3');
  await axe0(page, 'repos with Gitea');

  await page.goto('/app/#/scans');
  const scanRow = (id: number) => page.locator('tbody tr', { has: page.locator(`#scan-link-${id}`) }).locator('td.c-dir .path');
  await expect(scanRow(12)).toHaveText(/^acme\/app@aaaaaaa #12\s·\sGitea$/);
  await expect(scanRow(7)).toHaveText(/^acme\/app@aaaaaaa !7\s·\sGitLab$/);

  await page.goto('/app/#/scans/12');
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(/^Scan 12 of acme\/app@aaaaaaa #12\s·\sGitea$/);
  await expect(page.locator('dt', { hasText: 'Pull request' }).locator('+ dd')).toHaveText('#12');
  await axe0(page, 'Gitea PR scan');
  await page.goto('/app/#/scans/14');
  await expect(page.locator('main')).toContainText('BERITE_GITEA_TOKEN');

  await page.goto('/app/#/findings');
  await expect(page.locator('tr[data-id="1"]')).toContainText(/acme\/app #12\s·\sGitea/);

  list = { repos: [], providers };
  await page.goto('/app/#/repos');
  await expect(page.getByText('Paste a GitHub, GitLab or Gitea URL above.')).toBeVisible();
});
