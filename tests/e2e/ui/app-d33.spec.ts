import { test, expect, type Page, type Locator } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';
import { TOKEN, signIn } from './app-helpers';

// D33 in the app UI (t_0a79ff5d, docs/qa/d33.md): triage keyboard-only + its accessibility tree, fix versions,
// coverage gaps; plus the cheap BUG-15 / O-2 regressions. Run against a stack whose DB has a done scan of a real repo
// with 2 secret findings and unpinned Python requirements (opensible; docs/qa/d33/side.sh), never efe's stack.
// Env: BERITE_API_TOKEN, BERITE_SCAN_ROOT, BERITE_E2E_D33_PATH (default opensible: 2 secrets, 13 + 1 unchecked
//   requirements), BERITE_E2E_D33_PINNED (optional: a scanned dir whose requirements are all == pins, 0 gaps).
// D33-01 ignores and restores the repo's secrets and rescans it: it leaves them open, as it found them.
// Run: npx playwright test ui/app-d33 --project chromium --no-deps --workers 1
const ROOT = process.env.BERITE_SCAN_ROOT ?? '';
const REPO = process.env.BERITE_E2E_D33_PATH ?? 'opensible';
const PINNED = process.env.BERITE_E2E_D33_PINNED ?? '';
const auth = { Authorization: `Bearer ${TOKEN}` };

type Finding = { id: number; asset: string; kind: string; status: string; title: string; fixed_in: string[];
  ignored_reason: string | null; ignored_note: string | null; ignored_at: string | null; last_seen_scan_id: number };
type Scan = { id: number; path: string; status: string; findings: number; new_findings: number;
  unchecked_dependencies: number | null; coverage_gaps: { file: string; ecosystem: string; count: number; examples: string[]; reason: string; check?: string; fix?: string }[] | null };

test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN || !ROOT, 'BERITE_API_TOKEN / BERITE_SCAN_ROOT not set');

async function apiFindings(page: Page, q = ''): Promise<Finding[]> {
  const all: Finding[] = []; // pages of 1000 via before=<last id> (D41 imports push a DB past 1000)
  for (let before = '';;) {
    const page1: Finding[] = (await (await page.request.get(`/v1/findings?limit=1000${q}${before}`, { headers: auth })).json()).findings;
    all.push(...page1);
    if (page1.length < 1000) return all;
    before = `&before=${page1[page1.length - 1].id}`;
  }
}
const mine = async (page: Page, q = '') => (await apiFindings(page, q)).filter((f) => f.asset === `${ROOT}/${REPO}`);
async function latestScan(page: Page, path: string): Promise<Scan | undefined> {
  return (await (await page.request.get('/v1/scans?limit=100', { headers: auth })).json()).scans
    .find((s: Scan) => s.path === path && s.status === 'done');
}

async function axe0(page: Page, what: string) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
}

/** Tab (or Shift+Tab) until the locator has focus; the focus must be visible. */
async function tabTo(page: Page, sel: Locator, key = 'Tab') {
  for (let i = 0; i < 150; i++) {
    await page.keyboard.press(key);
    if (await sel.evaluate((el) => el === document.activeElement).catch(() => false)) {
      const s = await sel.evaluate((el) => getComputedStyle(el));
      expect(s.outlineStyle !== 'none' && s.outlineWidth !== '0px', `focus is visible on ${sel}`).toBe(true);
      return;
    }
  }
  throw new Error(`not reachable with ${key}: ${sel}`);
}
const focusedId = (page: Page) => page.evaluate(() => document.activeElement?.id ?? '');

/** The unignored accessibility tree (CDP), as role/name/description triples. */
async function axTree(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  const { nodes } = await cdp.send('Accessibility.getFullAXTree');
  await cdp.detach();
  return nodes.filter((n: any) => !n.ignored).map((n: any) => ({
    role: n.role?.value as string, name: String(n.name?.value ?? ''), description: String(n.description?.value ?? ''),
    checked: n.properties?.find((p: any) => p.name === 'checked')?.value?.value,
  }));
}

/** Keyboard only: Scans link → Directory → Enter; waits for the live line. */
async function keyboardScan(page: Page, path: string) {
  await page.goto('/app/#/findings');
  await tabTo(page, page.getByRole('link', { name: 'Scans', exact: true }));
  await page.keyboard.press('Enter');
  await tabTo(page, page.getByLabel('Directory'));
  await page.keyboard.type(path);
  const [res] = await Promise.all([ // the id from the POST, not the live line (it may still show an older scan)
    page.waitForResponse((r) => r.url().endsWith('/v1/scans') && r.request().method() === 'POST'),
    page.keyboard.press('Enter'),
  ]);
  const id: number = (await res.json()).id;
  const live = page.locator('.live[aria-live="polite"]');
  await expect(live).toContainText(new RegExp(`Scan ${id} of ${path} (finished|failed)`), { timeout: 5 * 60_000 });
  return { id, line: await live.innerText() };
}

test('D33-01 triage, keyboard only: ignore both secrets as false positive → rescan keeps them ignored → restore', async ({ page }) => {
  test.setTimeout(8 * 60_000);
  const secrets = (await mine(page)).filter((f) => f.kind === 'secret');
  expect(secrets.map((f) => f.status), `the 2 secrets of ${REPO}, open`).toEqual(['open', 'open']);
  const note = 'QA: PEM marker string / CI dummy value';

  // sign in by keyboard
  await page.goto(`/app/#/findings?repo=${REPO}&kind=secret`);
  await tabTo(page, page.getByLabel('API token'));
  await page.keyboard.type(TOKEN);
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { level: 1, name: 'Findings' })).toBeVisible();
  await expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });

  for (const [n, s] of secrets.entries()) {
    await tabTo(page, page.locator(`tr[data-id="${s.id}"] .rowbtn`));
    await page.keyboard.press('Enter');
    await expect(page.locator('#detail-title')).toHaveText(s.title);
    await tabTo(page, page.locator('#ignore-btn'));
    await page.keyboard.press('Enter');
    expect(await focusedId(page), 'Ignore… moves focus to the first reason').toBe('reason-fp');
    if (n === 0) {
      // Escape closes the form and gives focus back to Ignore…
      await page.keyboard.press('Escape');
      await expect(page.getByRole('form', { name: 'Ignore this finding' })).toHaveCount(0);
      expect(await focusedId(page)).toBe('ignore-btn');
      await page.keyboard.press('Enter');
      // the form in the accessibility tree
      const ax = await axTree(page);
      const has = (role: string, name: string) => ax.find((x) => x.role === role && x.name === name);
      expect(has('form', 'Ignore this finding'), 'form named').toBeTruthy();
      expect(has('group', 'Why ignore it?'), 'radio group named by its legend').toBeTruthy();
      expect(has('radio', 'False positive') && has('radio', 'Accepted risk'), 'both reasons are radios').toBeTruthy();
      expect(has('textbox', 'Note (optional)')?.description).toContain('Up to 500 characters');
      expect(has('button', 'Ignore finding') && has('button', 'Cancel')).toBeTruthy();
      // submit with no reason: the error is announced and focus goes back to the reasons
      await page.keyboard.press('Tab'); // → note
      expect(await focusedId(page)).toBe('ignore-note');
      await tabTo(page, page.getByRole('button', { name: 'Ignore finding' }));
      await page.keyboard.press('Enter');
      await expect(page.getByRole('alert').filter({ hasText: 'Choose a reason' })).toHaveText('Choose a reason: false positive or accepted risk.');
      expect(await focusedId(page)).toBe('reason-fp');
      await expect(page.locator('.ignore fieldset')).toHaveAttribute('aria-invalid', 'true');
      await axe0(page, 'ignore form with its error');
      await page.keyboard.press('Space');
    } else {
      await page.keyboard.press('ArrowDown'); // arrow keys move within the group: accepted risk …
      await page.keyboard.press('ArrowUp'); // … and back to false positive
    }
    await expect(page.locator('#reason-fp')).toBeChecked();
    await page.keyboard.press('Tab');
    await page.keyboard.type(note);
    await tabTo(page, page.getByRole('button', { name: 'Ignore finding' }));
    const [res] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith(`/v1/findings/${s.id}`) && r.request().method() === 'PATCH'),
      page.keyboard.press('Enter'),
    ]);
    expect(res.status()).toBe(200);
    expect(await res.request().postDataJSON()).toEqual({ status: 'ignored', reason: 'false_positive', note });
    await expect(page.locator('#restore-btn')).toBeFocused();
    const detail = page.locator('aside.detail');
    await expect(detail.locator('[aria-live="polite"]').last()).toHaveText('Ignored as false positive. Later scans keep it ignored.');
    await expect(detail).toContainText('ignored, as false positive');
    await expect(detail.locator('dt:text-is("Note") + dd')).toHaveText(note);
    const restore = (await axTree(page)).find((x) => x.role === 'button' && x.name === 'Restore');
    expect(restore?.description, 'Restore says what it does').toBe('Makes it open again, so it counts in scans.');
    if (n === 0) await axe0(page, 'ignored finding detail (Restore)');
  }
  const ignored = (await mine(page, '&status=ignored'));
  expect(ignored.map((f) => f.id).sort()).toEqual(secrets.map((f) => f.id).sort());
  expect(ignored.every((f) => f.ignored_reason === 'false_positive' && f.ignored_note === note && f.ignored_at)).toBe(true);

  // the Ignored status filter, chosen by keyboard (type-ahead on the select)
  await page.goto(`/app/#/findings?repo=${REPO}`);
  await expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
  await tabTo(page, page.getByRole('combobox', { name: /^Status/ })); // getByLabel would also match rows named "…status…"
  await page.keyboard.press('i');
  await expect(page).toHaveURL(/status=ignored/);
  await expect(page.locator('tbody tr[data-id]')).toHaveCount(2);
  for (const s of secrets) await expect(page.locator(`tr[data-id="${s.id}"] .c-status`)).toHaveText(/ignored\s*false positive/);
  await axe0(page, 'Ignored filter');

  // rescan (keyboard): both stay ignored and are not counted
  const scan = await keyboardScan(page, REPO);
  const api: Scan = await (await page.request.get(`/v1/scans/${scan.id}`, { headers: auth })).json();
  // D41: an asset can also hold findings of SARIF imports, which the rescan does not report; count what it last saw
  const open = (await mine(page, '&status=open')).filter((f) => f.last_seen_scan_id === scan.id).length;
  expect(api.findings, 'open findings of the rescan = open findings of the repo').toBe(open);
  expect(api.new_findings).toBe(0);
  expect(scan.line).toContain(`: ${open} open findings, 0 new.`);
  const after = await mine(page, '&status=ignored');
  expect(after.map((f) => [f.id, f.ignored_at, f.last_seen_scan_id])).toEqual(ignored.map((f) => [f.id, f.ignored_at, scan.id]));

  // restore both (keyboard), from the Ignored list
  await page.goto(`/app/#/findings?repo=${REPO}&status=ignored`);
  await expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
  for (const s of secrets) {
    await page.locator('#main').focus().catch(() => {}); // start each Tab walk from the top
    await tabTo(page, page.locator(`tr[data-id="${s.id}"] .rowbtn`));
    await page.keyboard.press('Enter');
    await tabTo(page, page.locator('#restore-btn'));
    const [res] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith(`/v1/findings/${s.id}`) && r.request().method() === 'PATCH'),
      page.keyboard.press('Enter'),
    ]);
    expect(await res.request().postDataJSON()).toEqual({ status: 'open' });
    await expect(page.locator('#ignore-btn')).toBeFocused();
    await expect(page.locator('aside.detail [aria-live="polite"]').last()).toHaveText('Restored. It is open again.');
  }
  expect((await mine(page)).filter((f) => f.kind === 'secret').map((f) => [f.status, f.ignored_reason, f.ignored_note, f.ignored_at]))
    .toEqual([['open', null, null, null], ['open', null, null, null]]);
  await page.goto(`/app/#/findings?repo=${REPO}&status=ignored`);
  await expect(page.locator('.filters .count')).toHaveText('None');
});

test('D33-02 fix versions: every dependency row and detail shows fixed_in; an empty list says "No fix known yet"', async ({ page }) => {
  test.setTimeout(3 * 60_000);
  const deps = (await mine(page)).filter((f) => f.kind === 'dependency');
  expect(deps.length, `dependency findings in ${REPO}`).toBeGreaterThan(0);
  await signIn(page, `#/findings?repo=${REPO}&kind=dependency&status=all`);
  await expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
  for (const f of deps) {
    await expect(page.locator(`tr[data-id="${f.id}"] .sub`).first())
      .toContainText(f.fixed_in.length ? `Fixed in ${f.fixed_in[0]}` : 'No fix known yet');
    await page.goto(`/app/#/findings?repo=${REPO}&kind=dependency&status=all&f=${f.id}`);
    await expect(page.locator('aside.detail dt:text-is("Fixed in") + dd')).toHaveText(f.fixed_in.length ? f.fixed_in.join(', ') : 'No fix known yet');
  }
  await axe0(page, 'dependency detail with Fixed in');
  for (const s of (await mine(page)).filter((f) => f.kind === 'secret')) {
    await expect(page.locator(`tr[data-id="${s.id}"]`)).toHaveCount(0); // kind filter
  }
  // no fix known: the same view with fixed_in emptied in the response
  const id = deps[0].id;
  await page.route(/\/v1\/findings\?/, async (route) => {
    const res = await route.fetch(), body = await res.json();
    for (const x of body.findings) if (x.id === id) x.fixed_in = [];
    await route.fulfill({ response: res, json: body });
  });
  await page.goto(`/app/#/findings?repo=${REPO}&kind=dependency&status=all&f=${id}`);
  await page.reload();
  await expect(page.locator('aside.detail dt:text-is("Fixed in") + dd')).toHaveText('No fix known yet');
  await expect(page.locator(`tr[data-id="${id}"] .sub`).first()).toContainText('No fix known yet');
});

test('D33-03 coverage gaps: the scan detail lists the unchecked requirements; a pinned-only repo shows none', async ({ page }) => {
  const s = await latestScan(page, REPO);
  expect(s, `a done scan of ${REPO}`).toBeTruthy();
  // D35/D36: gaps carry `check`; this panel is the vulnerabilities group, its hint names only the fixes that apply
  const gaps = s!.coverage_gaps!.filter((g) => (g.check ?? 'vulnerabilities') === 'vulnerabilities').sort((a, b) => b.count - a.count);
  expect(s!.unchecked_dependencies).toBe(gaps.reduce((n, g) => n + g.count, 0));
  await signIn(page, `#/scans/${s!.id}`);
  const panel = page.getByRole('region', { name: `Vulnerabilities not checked: ${s!.unchecked_dependencies} dependencies` });
  await expect(panel).toBeVisible();
  const fixes = [['pin', 'pin exact versions'], ['lockfile', 'add a lockfile']].filter(([k]) => gaps.some((g) => (g.fix ?? 'pin') === k)).map(([, t]) => t);
  if (fixes.length) await expect(panel).toContainText(`${fixes.join(' or ').replace(/^./, (c) => c.toUpperCase())}, then scan again.`);
  const items = panel.locator('li');
  await expect(items).toHaveCount(gaps.length);
  for (const [i, g] of gaps.entries()) {
    const more = g.count > g.examples.length ? `, and ${g.count - g.examples.length} more` : '';
    await expect(items.nth(i)).toContainText(g.file);
    await expect(items.nth(i)).toContainText(`${g.count} ${g.ecosystem} ${g.count === 1 ? 'dependency' : 'dependencies'}`);
    await expect(items.nth(i)).toContainText(`${g.reason[0].toUpperCase()}${g.reason.slice(1)}.`);
    await expect(items.nth(i)).toContainText(`${g.examples.join(', ')}${more}`);
  }
  await axe0(page, 'scan detail with coverage gaps');
  // the Scans summary names the gap when that scan is the latest
  await page.goto('/app/#/scans');
  const latest: Scan = (await (await page.request.get('/v1/scans?limit=1', { headers: auth })).json()).scans[0];
  if (latest.id === s!.id) await expect(page.locator('main')).toContainText(`; ${s!.unchecked_dependencies} dependencies not checked.`);

  if (PINNED) {
    const p = await latestScan(page, PINNED);
    expect(p?.unchecked_dependencies, `${PINNED}: only == pins`).toBe(0);
    await page.goto(`/app/#/scans/${p!.id}`);
    await expect(page.getByRole('heading', { level: 1, name: `Scan ${p!.id} of ${PINNED}` })).toBeVisible();
    await expect(page.locator('#gaps-h')).toHaveCount(0);
  }
});

test('D33-04 (O-2) every finding row has a distinct screen-reader name, Any status', async ({ page }) => {
  await signIn(page, '#/findings?status=all');
  await expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
  while (await page.getByRole('button', { name: /^Show \d+ more$/ }).count()) await page.getByRole('button', { name: /^Show \d+ more$/ }).click();
  const rows = await page.locator('tbody .rowbtn').count();
  const names = (await axTree(page)).filter((x) => x.role === 'button').map((x) => x.name);
  const rowNames = await page.locator('tbody .rowbtn').evaluateAll((els) => els.map((e) => e.getAttribute('aria-label') ?? e.textContent));
  expect(rowNames.length).toBe(rows);
  expect(new Set(rowNames).size, 'distinct row names').toBe(rows);
  for (const n of rowNames) expect(names, 'the AX tree has the row name').toContain(n);
});

test('D33-05 (BUG-15) a deep link to a row past the first 100 selects it', async ({ page }) => {
  const all = await apiFindings(page);
  test.skip(all.length <= 100, `needs > 100 findings, the DB has ${all.length}`);
  await signIn(page, '#/findings?status=all');
  await expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
  const first = new Set(await page.locator('tbody tr[data-id]').evaluateAll((els) => els.map((e) => Number(e.getAttribute('data-id')))));
  expect(first.size).toBe(100);
  const far = all.find((f) => !first.has(f.id))!;
  await page.goto(`/app/#/findings?status=all&f=${far.id}`);
  const row = page.locator(`tr[data-id="${far.id}"]`);
  await expect(row).toHaveClass(/is-selected/);
  await expect(row.locator('.rowbtn')).toHaveAttribute('aria-current', 'true');
  await expect(row).toBeInViewport();
});
