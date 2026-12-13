import { test, expect, type Page, type Route } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { TOKEN, signIn } from './app-helpers';

// AI assist in the finding detail, against a stubbed /v1 (page.route), so no model is ever asked: off (a line on how
// to turn it on, buttons announced unavailable, nothing sent), and on (pending with the waiting time, plain-text
// answers where links and tags stay inert, the triage hint by the Ignore controls, a failure in plain words, Ask
// again). Any stack with a token works; its data is never read.
// Run alone: BERITE_BASE_URL=http://127.0.0.1:8093 npx playwright test ui/app-ai --project chromium --no-deps
test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

const T0 = '2026-12-13T08:00:00Z';
const finding = { id: 7, asset: 'pyapp', kind: 'sast', severity: 'high', status: 'open', scanner: 'bandit', rule_id: 'B602',
  title: 'subprocess call with shell=True', file: 'app/server.py', line: 11, first_seen: T0, last_seen: T0, last_seen_scan_id: 3,
  fingerprint: 'h1:0000000000000007', reopen_count: 0, references: [], description: '', cwe: ['CWE-78'], confidence: 'high',
  sources: [{ scanner: 'bandit', rule_id: 'B602' }], fixed_in: [], kev: null, epss: null, risk: null };
const EXPLAIN = 'The `host` value reaches a shell.\n\nSee https://example.test/x and <a href="https://example.test">this</a> <img src=x onerror="window.pwned=1">.\n\n```python\n    out = subprocess.check_output(["ping", "-c", "1", host])\n```';
const rec = (action: string, over: object) => ({ id: 1, finding_id: 7, action, status: 'pending', model: 'gemma4:e4b', scan_id: 3, created_at: new Date().toISOString(),
  finished_at: null, duration_ms: null, tokens: null, output: null, triage: null, error: null, message: null, ...over });

/** Stubs /v1 for one finding; `ai` = /v1/meta's ai. Returns the POSTs made and the answers the GET returns. */
async function stub(page: Page, ai: object) {
  const posts: string[] = [];
  const results: Record<string, object> = {};
  await page.route(/\/v1\/meta$/, (r: Route) => r.fulfill({ json: { ai, license: 'AGPL-3.0', name: 'berite', source: 'https://github.com/berite-dev/berite', version: 'dev' } }));
  await page.route(/\/v1\/repos(\?|$)/, (r: Route) => r.fulfill({ json: { repos: [], providers: [] } }));
  await page.route(/\/v1\/scans(\?|$)/, (r: Route) => r.fulfill({ json: { scans: [{ id: 3, path: 'pyapp', status: 'done', created_at: T0, findings: 1 }] } }));
  await page.route(/\/v1\/findings(\?|$)/, (r: Route) => r.fulfill({ json: { findings: /status=(fixed|ignored)/.test(r.request().url()) ? [] : [finding] } }));
  await page.route(/\/v1\/findings\/7\/ai(\/|$)/, (r: Route) => {
    const u = new URL(r.request().url());
    if (r.request().method() === 'POST') {
      posts.push(u.pathname.split('/').pop() + u.search);
      const action = u.pathname.split('/').pop()!;
      results[action] = rec(action, {});
      return r.fulfill({ status: 202, json: results[action] });
    }
    return r.fulfill({ json: { results: ['explain', 'fix', 'triage'].filter((a) => results[a]).map((a) => results[a]) } });
  });
  return { posts, results };
}
async function axe0(page: Page, what: string) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
}
async function open(page: Page) {
  await signIn(page, '#/findings?f=7');
  await expect(page.locator('#detail-title')).toHaveText(finding.title);
  return page.getByRole('region', { name: 'AI assist' });
}

test('AI assist off: how to turn it on, with a docs link; the 3 actions announced unavailable and nothing sent', async ({ page }) => {
  const { posts } = await stub(page, { enabled: false, model: null });
  const box = await open(page);
  await expect(box.locator('#ai-what')).toHaveText('Off. Set BERITE_AI_BASE_URL and BERITE_AI_MODEL to turn it on. AI assist settings');
  await expect(box.getByRole('link', { name: 'AI assist settings' })).toHaveAttribute('href', '/docs/run/configuration/#ai-assist');
  const btns = box.getByRole('button');
  await expect(btns).toHaveText(['Explain', 'Suggest a fix', 'Triage hint']);
  for (const b of await btns.all()) {
    await expect(b).toHaveAttribute('aria-disabled', 'true');
    await expect(b).toHaveAccessibleDescription(/^Off\. Set BERITE_AI_BASE_URL/);
    await b.dispatchEvent('click'); // click() waits for an enabled button
  }
  await btns.first().focus();
  await page.keyboard.press('Enter');
  await page.waitForTimeout(500);
  expect(posts).toEqual([]);
  await expect(page.locator('.ai-answer')).toHaveCount(0);
  await axe0(page, 'AI off');
});

for (const width of [1280, 375]) {
  test(`AI assist on, ${width}px: pending with the waiting time, plain-text answers, the triage hint by Ignore, a failure, Ask again`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    const { posts, results } = await stub(page, { enabled: true, model: 'gemma4:e4b' });
    const box = await open(page);
    await expect(box.locator('#ai-what')).toContainText('Asks gemma4:e4b.');
    const live = box.locator('[aria-live="polite"]');

    // keyboard only: Explain, then the answer is announced and focus stays on the button
    const explain = box.getByRole('button', { name: 'Explain' });
    await explain.focus();
    await page.keyboard.press('Enter');
    await expect(live).toHaveText(/^Asked gemma4:e4b\./);
    const answer = box.locator('.ai-answer');
    await expect(answer).toContainText('AI Explanation');
    await expect(answer).toContainText(/waiting \d+\u00a0s/);
    await expect(explain).toHaveAttribute('aria-disabled', 'true');
    await expect(explain).toBeFocused();
    results.explain = rec('explain', { status: 'done', output: EXPLAIN, finished_at: new Date().toISOString(), duration_ms: 4200, tokens: 900 });
    await expect(live).toHaveText('Explanation ready.', { timeout: 10_000 });
    await expect(explain).toBeFocused();
    await expect(answer.locator('pre code')).toHaveText('out = subprocess.check_output(["ping", "-c", "1", host])');
    await expect(answer.locator('p code').first()).toHaveText('host');
    await expect(answer).toContainText('<a href="https://example.test">this</a> <img src=x onerror="window.pwned=1">');
    await expect(answer.locator('a, img')).toHaveCount(0); // links aren't clickable, tags stay text
    expect(await page.evaluate(() => (window as unknown as { pwned?: number }).pwned)).toBeUndefined();
    await expect(answer).toContainText('gemma4:e4b');
    await expect(answer).toContainText(/4\u00a0s/);

    // the triage hint lands in the triage block, next to Ignore…, and changes nothing
    await box.getByRole('button', { name: 'Triage hint' }).click();
    await expect.poll(() => posts.length).toBe(2);
    results.triage = rec('triage', { status: 'done', finished_at: new Date().toISOString(), duration_ms: 3000,
      triage: { verdict: 'false_positive', reason: 'The command is a constant.' } });
    const hint = page.locator('.triage .ai-answer');
    await expect(hint).toContainText('Likely a false positive', { timeout: 10_000 });
    await expect(hint).not.toContainText('confidence');
    await expect(hint).toContainText('The command is a constant.');
    await expect(hint).toContainText('A suggestion only: Berite doesn’t change this finding.');
    await expect(live).toHaveText('Triage hint: Likely a false positive.');
    await expect(page.locator('#ignore-btn')).toBeVisible();

    // a failure in plain words, then Ask again asks anew
    await box.getByRole('button', { name: 'Suggest a fix' }).click();
    await expect.poll(() => posts.length).toBe(3);
    const msg = 'This month’s AI token cap is reached (BERITE_AI_MONTHLY_TOKENS). It resets on the 1st (UTC).';
    results.fix = rec('fix', { status: 'failed', error: 'cap_reached', message: msg, finished_at: new Date().toISOString(), duration_ms: 5 });
    await expect(box.locator('.ai-answer').filter({ hasText: 'Suggested fix' })).toContainText(`No answer. ${msg}`, { timeout: 10_000 });
    await expect(live).toHaveText(`Suggested fix: no answer. ${msg}`);
    await axe0(page, `AI answers ${width}px`);
    await box.getByRole('button', { name: 'Ask again for the suggested fix' }).click();
    await expect.poll(() => posts.length).toBe(4);
    expect(posts).toEqual(['explain', 'triage', 'fix', 'fix?again=1']);
    if (width < 700) {
      const { scroll, client } = await page.evaluate(() => ({ scroll: document.documentElement.scrollWidth, client: document.documentElement.clientWidth }));
      expect(scroll).toBeLessThanOrEqual(client);
    }
  });
}
