import { test, expect, type Page, type Locator } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { TOKEN, signIn } from './app-helpers';

// D39 Git repositories + D40 AI assist placeholder in the app UI (t_f1bc8775, docs/qa/d39.md). Runs against an
// isolated QA stack only (never efe's): it adds and removes one throwaway repo (https://github.com/qa-e2e/d39-<time>)
// and, only with BERITE_E2E_D39_START=<repo_id>, starts one real repo scan of that repo at its default branch.
// Works with tokens set (fakes) or dormant (every D39 variable empty): the provider texts are checked against the API.
// Env: BERITE_API_TOKEN, optional BERITE_E2E_D39_START, BERITE_E2E_OUT (screenshots).
// Run: npx playwright test ui/app-d39 --project chromium --no-deps --workers 1
const START = process.env.BERITE_E2E_D39_START ?? '';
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
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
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

test('D39-01 Repositories view: nav, provider status = API (connected / not connected), rows = API, axe dark + light, 1280 + 375', async ({ page }) => {
  const api = await repos(page);
  await signIn(page, '#/findings');
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Repositories' }).click();
  await expect(page).toHaveURL(/#\/repos/);
  await ready(page);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Repositories');
  const prov = page.locator('section.providers li');
  for (const p of api.providers) {
    const li = prov.filter({ hasText: p.host });
    const name = p.name === 'github' ? 'GitHub' : 'GitLab';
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
  if (OUT) await page.screenshot({ path: `${OUT}/d39-repos-1280.png`, fullPage: true });
  await page.setViewportSize({ width: 375, height: 800 });
  await page.reload();
  await ready(page);
  await noHScroll(page);
  await axe0(page, 'repos 375');
});

test('D39-02 add by URL: the API 400 text at the field (aria-invalid, described-by), nothing created; add + remove by keyboard', async ({ page }) => {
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
  if (OUT) await page.screenshot({ path: `${OUT}/d39-add-error-1280.png` });
  expect((await repos(page)).repos.length, 'refused URLs create no repo').toBe(n0);
  const name = `d39-${Date.now()}`;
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

test('D39-03 scan a repo from its row: bad ref → error at the field, nothing queued; token note matches the API', async ({ page }) => {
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

test('D39-04 scans list + detail name a repo scan as owner/repo@ref with the commit; Start scan has a Repository mode', async ({ page }) => {
  const s = (await scans(page)).find((x) => x.repo && x.status === 'done' && x.type !== 'import' /* D41: no commit */);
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
  if (OUT) await page.screenshot({ path: `${OUT}/d39-scan-detail-1280.png`, fullPage: true });
});

test('D40-01 AI assist: Planned, 3 actions announced unavailable, readable, look inactive, click/Enter/Space do nothing and send no request', async ({ page }) => {
  await signIn(page, '#/findings?status=all');
  await ready(page);
  const first = page.locator('tbody .rowbtn').first();
  test.skip(!(await first.count()), 'no findings');
  await first.click();
  const ai = page.getByRole('region', { name: /AI assist/ });
  await expect(ai.getByRole('heading', { level: 3 })).toHaveText(/AI assist\s*Planned/);
  await expect(ai).toContainText('Off by default');
  await expect(ai).toContainText('OpenAI-compatible endpoint');
  const btns = ai.getByRole('button');
  await expect(btns).toHaveText(['Explain', 'Suggest a fix', 'Triage hint']);
  const ignore = page.locator('#ignore-btn');
  for (const b of await btns.all()) {
    await expect(b).toHaveAttribute('aria-disabled', 'true'); // announced as unavailable ("dimmed") by screen readers
    await expect(b).toHaveAccessibleDescription(/Off by default/);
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
    // a sighted user must be able to tell them from an enabled button (the default agent's note)
    if (await ignore.count()) {
      const st = (l: Locator) => l.evaluate((el) => { const s = getComputedStyle(el); return { color: s.color, border: s.borderColor, cursor: s.cursor, opacity: s.opacity, bg: s.backgroundColor }; });
      const [a, e] = [await st(btns.first()), await st(ignore)];
      expect(a.cursor, 'not-allowed cursor').toBe('not-allowed');
      expect(a.color !== e.color || a.border !== e.border || a.bg !== e.bg || a.opacity !== e.opacity, `AI button looks different from Ignore… (${colorScheme}: ${JSON.stringify(a)} vs ${JSON.stringify(e)})`).toBe(true);
    }
  }
  await axe0(page, 'finding detail with AI assist');
  if (OUT) await page.screenshot({ path: `${OUT}/d40-ai-1280.png` });
});
