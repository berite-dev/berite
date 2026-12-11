import { test, expect, type Page, type CDPSession } from '@playwright/test';
import { execFileSync } from 'node:child_process';
import { randomInt } from 'node:crypto';
import { copyFileSync, mkdirSync, statSync, unlinkSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { TOKEN, signIn } from './app-helpers';
import AxeBuilder from '@axe-core/playwright';

// Dogfood run of the app UI against the real stack: the daily flows, rescans (dedupe, fixed, reopened), real failure
// states, idle network use (CDP), token hygiene, screen-reader names.
// Env: BERITE_API_TOKEN, BERITE_SCAN_ROOT (host path of the server's root, e.g. ~/berite-scan),
//   BERITE_E2E_SCAN_PATH (a real repo under it, e.g. `berite`), BERITE_E2E_MERGED_PATH (a repo whose findings have
//   2 sources, e.g. `lodash`), BERITE_E2E_OUT (where downloads + AX names are written).
// Optional, they change host state: BERITE_E2E_VULNDB_DIR (the stale-DB test ages the DB stamp, then restores it),
// BERITE_E2E_DB_STOPPED=1 (the DB-down test; run while `docker compose stop db`).
// Run: npx playwright test ui/app-dogfood --project chromium --no-deps --workers 1
const ROOT = process.env.BERITE_SCAN_ROOT ?? '';
const REPO = process.env.BERITE_E2E_SCAN_PATH ?? '';
const MERGED = process.env.BERITE_E2E_MERGED_PATH ?? '';
const OUT = process.env.BERITE_E2E_OUT ?? '';
const VULNDB = process.env.BERITE_E2E_VULNDB_DIR ?? '';
const DB_STOPPED = process.env.BERITE_E2E_DB_STOPPED === '1';
const RESCAN = 'qa-ui-rescan';
const auth = { Authorization: `Bearer ${TOKEN}` };

type Finding = { id: number; asset: string; kind: string; severity: string; status: string; fingerprint?: string;
  last_seen_scan_id: number; fixed_at: string | null; sources: { scanner: string }[]; purl: string | null };

test.use({ extraHTTPHeaders: {} });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set'); // run with --workers 1: the scans share one worker and one DB

/** axe WCAG 2.2 AA on the current state, in dark and light (the view states app-a11y.spec.ts does not reach). */
async function axe0(page: Page, what: string) {
  for (const colorScheme of ['dark', 'light'] as const) {
    await page.emulateMedia({ colorScheme });
    const { violations } = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
    expect(violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(' | ')}`), `axe ${what} ${colorScheme}`).toEqual([]);
  }
}

async function apiFindings(page: Page): Promise<Finding[]> {
  const out: Finding[] = [];
  for (let before = ''; ;) {
    const rows = (await (await page.request.get(`/v1/findings?limit=1000${before}`, { headers: auth })).json()).findings;
    out.push(...rows);
    if (rows.length < 1000) return out;
    before = `&before=${rows.at(-1).id}`;
  }
}

/** Every request the page sends, seen through the DevTools protocol (Network domain). */
async function netLog(page: Page) {
  const cdp: CDPSession = await page.context().newCDPSession(page);
  await cdp.send('Network.enable');
  const urls: string[] = [];
  cdp.on('Network.requestWillBeSent', (e) => urls.push(e.request.url));
  return urls;
}

/** Starts a scan from the Scans form and waits for the live line to say it finished (or failed). */
async function uiScan(page: Page, path: string) {
  await page.goto('/app/#/scans');
  await expect(page.getByRole('heading', { level: 1, name: 'Scans' })).toBeVisible();
  await page.getByLabel('Directory').fill(path);
  // the id comes from the POST: the live line may still show the previous scan for a moment
  const [res] = await Promise.all([
    page.waitForResponse((r) => r.url().endsWith('/v1/scans') && r.request().method() === 'POST'),
    page.getByRole('button', { name: 'Start scan' }).click(),
  ]);
  const id: number = (await res.json()).id;
  const live = page.locator('.live[aria-live="polite"]');
  await expect(live).toContainText(new RegExp(`Scan ${id} of ${path} (finished|failed)`), { timeout: 5 * 60_000 });
  return { id, line: await live.innerText() };
}

// --- 1. flows -------------------------------------------------------------------------------------------------------

test('DF-01 flow 1 on a real repo: token → start scan → live status → scan detail → SBOM + SARIF → its findings', async ({ page }) => {
  test.skip(!REPO || !OUT, 'BERITE_E2E_SCAN_PATH / BERITE_E2E_OUT not set');
  test.setTimeout(6 * 60_000);
  await signIn(page, '#/scans');
  const { id, line } = await uiScan(page, REPO);
  // a scan with coverage gaps adds " N dependencies not checked." (app-triage.spec.ts checks the number)
  expect(line).toMatch(new RegExp(`^Scan ${id} of ${REPO} finished in .+: [\\d,]+ open findings?, [\\d,]+ new\\.( [\\d,]+ dependenc(y|ies) not checked\\.)?$`));
  const api = await (await page.request.get(`/v1/scans/${id}`, { headers: auth })).json();
  expect(line).toContain(`${api.findings} open finding`);
  await expect(page.locator(`tr:has(a:text-is("Scan ${id}")) .state`)).toHaveText('done');

  await page.getByRole('link', { name: `Scan ${id}`, exact: true }).click();
  await expect(page.getByRole('heading', { level: 1, name: `Scan ${id} of ${REPO}` })).toBeVisible();
  const kpis = page.locator('.kpis dd.mono');
  await expect(kpis.nth(0)).toHaveText(String(api.findings));
  await expect(kpis.nth(1)).toHaveText(String(api.new_findings));
  await expect(kpis.nth(2)).toHaveText(String(api.fixed_findings));
  mkdirSync(OUT, { recursive: true });
  for (const name of ['Download SBOM', 'Download SARIF']) {
    const [dl] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name }).click()]);
    await dl.saveAs(join(OUT, dl.suggestedFilename()));
  }
  // the findings of this repo: no Go stdlib false positives
  await page.goto(`/app/#/findings?repo=${REPO}&status=all`);
  await expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
  await expect(page.locator('tbody')).not.toContainText('stdlib');
  const mine = (await apiFindings(page)).filter((f) => f.asset === `${ROOT}/${REPO}`);
  expect(mine.filter((f) => f.purl?.includes('stdlib'))).toEqual([]);
});

test('DF-02 filters: kind × status × severity counts in the UI equal the API’s', async ({ page }) => {
  test.setTimeout(3 * 60_000);
  await signIn(page);
  await expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
  const all = await apiFindings(page);
  const kind = page.getByRole('combobox', { name: /^Kind/ }), status = page.getByRole('combobox', { name: /^Status/ }); // getByLabel also hit rows named "…status…"
  for (const k of ['', 'secret', 'dependency', 'iac', 'license', 'dast']) {
    for (const s of ['open', 'fixed', 'ignored', 'all']) {
      await kind.selectOption(k);
      await status.selectOption(s);
      const scoped = all.filter((f) => (!k || f.kind === k) && (s === 'all' || f.status === s));
      for (const sev of ['critical', 'high', 'medium', 'low']) {
        const n = scoped.filter((f) => f.severity === sev).length;
        await expect(page.locator('.ledger button', { hasText: new RegExp(sev, 'i') }).locator('.value'), `${k}/${s}/${sev}`)
          .toHaveText(n.toLocaleString('en'));
      }
      const count = page.locator('.filters .count');
      if (scoped.length) await expect(count).toHaveText(new RegExp(` of ${scoped.length.toLocaleString('en')}$`));
      else await expect(count).toHaveText('None');
      // one severity filter on: only that severity is listed, and the URL holds the filter (shareable)
      const sev = ['critical', 'high', 'medium', 'low'].find((v) => scoped.some((f) => f.severity === v));
      if (sev) {
        const btn = page.locator('.ledger button', { hasText: new RegExp(sev, 'i') });
        await btn.click();
        await expect(btn).toHaveAttribute('aria-pressed', 'true');
        await expect(count).toHaveText(new RegExp(` of ${scoped.filter((f) => f.severity === sev).length.toLocaleString('en')}$`));
        expect(new Set(await page.locator('tbody td:first-child .sev').allInnerTexts())).toEqual(new Set([sev]));
        expect(page.url()).toContain(`sev=${sev}`);
        await btn.click();
        await expect(btn).toHaveAttribute('aria-pressed', 'false');
      }
    }
  }
});

test('DF-03 a merged finding: 2 sources, fingerprint from /v1/findings (not SARIF), copy gives the full value', async ({ page, context }) => {
  test.skip(!MERGED, 'BERITE_E2E_MERGED_PATH not set');
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  const f = (await apiFindings(page)).find((x) => x.asset === `${ROOT}/${MERGED}` && x.sources.length === 2)!;
  expect(f, `a 2-source finding in ${MERGED}`).toBeTruthy();
  const urls = await netLog(page);
  await signIn(page, `#/findings?repo=${MERGED}&status=all&f=${f.id}`);
  const detail = page.locator('aside.detail');
  await expect(detail.locator('h3').first()).toHaveText('Merged from 2 sources'); // the 2nd h3 is AI assist
  await expect(detail.locator('.sources li')).toHaveCount(2);
  await expect(detail.locator('.sources')).toContainText('grype');
  await expect(detail.locator('.sources')).toContainText('osv-scanner');
  await expect(page.locator(`tr[data-id="${f.id}"] .tag`)).toHaveText('2 sources');
  const fp = f.fingerprint!.replace(/^h1:/, '');
  await expect(detail.locator('dd.fp .mono')).toHaveText(`${fp.slice(0, 8)}…`);
  await detail.getByRole('button', { name: 'Copy fingerprint' }).click();
  await expect(detail.locator('dd.fp [aria-live]')).toHaveText('Fingerprint copied.');
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(fp);
  // the API has the field, so the panel must not fetch the SARIF for it
  expect(urls.filter((u) => u.endsWith('/sarif')), 'SARIF fetched for the fingerprint').toEqual([]);
});

test('DF-04 sign out → the next call is 401 → the prompt comes back; a revoked token does the same', async ({ page }) => {
  const urls = await netLog(page);
  await signIn(page, '#/scans');
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByLabel('API token')).toBeVisible();
  // the router keeps its scroll map in sessionStorage; with no scrollBehavior it stays empty, so it holds nothing
  expect(await page.evaluate(() => Object.entries({ ...sessionStorage, ...localStorage }))).toEqual([['vue-router:scroll', '{}']]);
  const res = await page.request.get('/v1/scans?limit=1'); // no header: what the app would get now
  expect(res.status()).toBe(401);
  const n = urls.length;
  await page.waitForTimeout(3000);
  expect(urls.slice(n).filter((u) => u.includes('/v1/')), 'no /v1 calls after sign-out').toEqual([]);

  // a token that stops working mid-session (e.g. rotated in .env): the next call answers 401 → prompt + reason
  await signIn(page, '#/scans');
  await page.evaluate(() => sessionStorage.setItem('berite.token', 'rotated-away'));
  await page.reload();
  await expect(page.getByRole('alert')).toContainText('The token was not accepted');
  await expect(page.getByLabel('API token')).toBeVisible();
});

// --- 2. rescans -----------------------------------------------------------------------------------------------------

test('DF-05 rescan of the same repo: no duplicate findings, 0 new', async ({ page }) => {
  test.skip(!MERGED, 'BERITE_E2E_MERGED_PATH not set');
  test.setTimeout(6 * 60_000);
  const asset = `${ROOT}/${MERGED}`;
  const before = (await apiFindings(page)).filter((f) => f.asset === asset);
  await signIn(page, '#/scans');
  const { id, line } = await uiScan(page, MERGED);
  expect(line).toContain(', 0 new.');
  const after = (await apiFindings(page)).filter((f) => f.asset === asset);
  expect(after.length).toBe(before.length);
  expect(new Set(after.map((f) => f.fingerprint)).size, 'one finding per fingerprint').toBe(after.length);
  expect(after.filter((f) => f.status === 'open').every((f) => f.last_seen_scan_id === id)).toBe(true);
});

test('DF-06 fix a planted secret → "fixed"; put it back → "reopened"', async ({ page }) => {
  test.skip(!ROOT, 'BERITE_SCAN_ROOT not set');
  test.setTimeout(8 * 60_000);
  const dir = join(ROOT, RESCAN), cfg = join(dir, 'config.go');
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  const secret = `const token = "ghp_${Array.from({ length: 36 }, () => abc[randomInt(abc.length)]).join('')}"\n`; // fake, per run
  const write = (body: string) => {
    writeFileSync(cfg, `package config\n\n${body}`);
    execFileSync('git', ['add', 'config.go'], { cwd: dir }); // tracked = in the index (no commit needed)
  };
  mkdirSync(dir, { recursive: true });
  execFileSync('git', ['init', '-q'], { cwd: dir });
  write(secret);
  const mine = async () => (await apiFindings(page)).filter((f) => f.asset === dir && f.kind === 'secret');
  const known = new Set((await mine()).map((f) => f.id));

  await signIn(page, '#/scans');
  const s1 = await uiScan(page, RESCAN);
  const planted = (await mine()).find((f) => f.last_seen_scan_id === s1.id && f.status === 'open')!;
  expect(planted, 'the planted PAT is found').toBeTruthy();

  write('const token = "" // from the environment now\n');
  const s2 = await uiScan(page, RESCAN);
  expect(s2.line).toMatch(/: 0 open findings, 0 new\.$/);
  await expect(page.locator(`tr:has(a:text-is("Scan ${s2.id}")) td`).nth(5)).toHaveText('1'); // Fixed column
  await page.goto(`/app/#/findings?repo=${RESCAN}&status=fixed&f=${planted.id}`);
  await expect(page.locator('aside.detail')).toContainText('fixed');
  await expect(page.locator(`tr[data-id="${planted.id}"] .c-status`)).toContainText('fixed');
  await axe0(page, 'findings, status fixed (Status column)');

  write(secret);
  const s3 = await uiScan(page, RESCAN);
  const back = (await mine()).filter((f) => !known.has(f.id) && f.status === 'open');
  expect(back.map((f) => f.id), 'the same finding comes back, not a new one').toEqual([planted.id]);
  await page.goto(`/app/#/findings?repo=${RESCAN}&status=all&f=${planted.id}`);
  const detail = page.locator('aside.detail');
  await expect(detail).toBeVisible();
  test.info().annotations.push({ type: 'reopen', description: `scan ${s3.id}: "${s3.line}"; detail: ${(await detail.innerText()).replace(/\s+/g, ' ')}` });
  await expect(detail, 'the UI says the finding was reopened').toContainText(/reopen/i);
  // leave no fake secret behind: file, index entry and its now-unreachable git object
  unlinkSync(cfg);
  execFileSync('git', ['rm', '-q', '--cached', 'config.go'], { cwd: dir });
  execFileSync('git', ['prune', '--expire=now'], { cwd: dir });
});

// --- 3. failure states ----------------------------------------------------------------------------------------------

test('DF-07 a path outside the scan root, or not there: 400 shown in plain words at the field', async ({ page }) => {
  await signIn(page, '#/scans');
  for (const p of ['/etc', '../', 'no-such-dir-qa']) {
    const [res] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith('/v1/scans') && r.request().method() === 'POST'),
      page.getByLabel('Directory').fill(p).then(() => page.getByRole('button', { name: 'Start scan' }).click()),
    ]);
    expect(res.status(), p).toBe(400);
    const err = page.locator('#scan-start-error');
    await expect(err).toHaveText(/^Couldn't start the scan: .+\.$/);
    await expect(page.getByLabel('Directory')).toHaveAttribute('aria-invalid', 'true');
    test.info().annotations.push({ type: 'path-400', description: `${p} → ${await err.innerText()}` });
  }
  await axe0(page, 'scans with a field error');
});

test('DF-08 stale vuln DB: the scan fails with a clear reason, never "0 findings", and nothing turns fixed', async ({ page }) => {
  test.skip(!VULNDB || !MERGED, 'BERITE_E2E_VULNDB_DIR / BERITE_E2E_MERGED_PATH not set');
  test.setTimeout(4 * 60_000);
  const stamp = join(VULNDB, 'updated'), bak = `${stamp}.qa-appui-bak`;
  const open = async () => (await apiFindings(page)).filter((f) => f.asset === `${ROOT}/${MERGED}` && f.status === 'open').length;
  const before = await open();
  copyFileSync(stamp, bak);
  const { atime, mtime } = statSync(stamp);
  let result: { id: number; line: string };
  try {
    writeFileSync(stamp, `${new Date(Date.now() - 7 * 86_400_000).toISOString().slice(0, 19)}Z\n`);
    await signIn(page, '#/scans');
    result = await uiScan(page, MERGED);
  } finally {
    copyFileSync(bak, stamp);
    utimesSync(stamp, atime, mtime);
    unlinkSync(bak);
  }
  expect(result.line).toBe(`Scan ${result.id} of ${MERGED} failed. The vulnerability database is out of date. Run berite dbupdate, then scan again.`);
  const row = page.locator(`tr:has(a:text-is("Scan ${result.id}")) td`);
  await expect(row.nth(2)).toHaveText('failed');
  await expect(row.nth(3), 'open findings: a dash, not 0').toHaveText('—');
  await page.getByRole('link', { name: `Scan ${result.id}`, exact: true }).click();
  await expect(page.locator('.failure')).toContainText('The vulnerability database is out of date.');
  await expect(page.getByRole('button', { name: 'Download SBOM' })).toBeDisabled();
  await axe0(page, 'failed scan detail');
  await page.waitForTimeout(35_000); // a retry must not flip failed → done after 30 s
  expect((await (await page.request.get(`/v1/scans/${result.id}`, { headers: auth })).json()).status).toBe('failed');
  expect(await open(), 'no finding marked fixed by a failed scan').toBe(before);
});

test('DF-09 DB stopped: the banner says so, lists fail with Retry, starting a scan fails plainly', async ({ page }) => {
  test.skip(!DB_STOPPED, 'run with BERITE_E2E_DB_STOPPED=1 while the db container is stopped');
  await signIn(page, '#/findings');
  await expect(page.getByRole('alert').filter({ hasText: '/readyz' })).toBeVisible({ timeout: 30_000 });
  await expect(page.getByRole('alert').filter({ hasText: "Couldn't load findings" })).toBeVisible({ timeout: 30_000 });
  await page.goto('/app/#/scans');
  await expect(page.getByRole('alert').filter({ hasText: "Couldn't load scans" })).toBeVisible({ timeout: 30_000 });
  await page.getByLabel('Directory').fill('berite');
  await page.getByRole('button', { name: 'Start scan' }).click();
  await expect(page.locator('#scan-start-error')).toHaveText(/^Couldn't start the scan: .+\.$/, { timeout: 30_000 });
  for (const t of await page.getByRole('alert').allInnerTexts()) test.info().annotations.push({ type: 'db-down', description: t });
  expect(await page.getByLabel('API token').count(), 'a DB outage must not sign the user out').toBe(0);
});

// --- 5. green -------------------------------------------------------------------------------------------------------

test('DF-10 idle: 0 requests for 20 s on every view (CDP Network)', async ({ page }) => {
  test.setTimeout(3 * 60_000);
  const urls = await netLog(page);
  const doneId = (await (await page.request.get('/v1/scans?limit=100', { headers: auth })).json())
    .scans.find((s: { status: string; path: string | null }) => s.status === 'done' && !!s.path && !s.path.startsWith('/') /* a DAST scan has path null */).id;
  await signIn(page);
  for (const route of ['#/findings', '#/findings?status=all&f=', '#/scans', `#/scans/${doneId}`]) {
    await page.goto(`/app/${route}`);
    await expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
    await page.waitForTimeout(1500);
    const n = urls.length;
    await page.waitForTimeout(20_000);
    expect(urls.slice(n), `idle on ${route}`).toEqual([]);
  }
});

test('DF-11 while a scan runs, a hidden tab sends 0 requests; it resumes when shown', async ({ page }) => {
  test.skip(!MERGED, 'BERITE_E2E_MERGED_PATH not set');
  test.setTimeout(4 * 60_000);
  const urls = await netLog(page);
  await signIn(page, '#/scans');
  await page.getByLabel('Directory').fill(MERGED);
  await page.getByRole('button', { name: 'Start scan' }).click();
  const live = page.locator('.live[aria-live="polite"]');
  await expect(live).toContainText(/is (queued|running)/);
  // shortcut: headless Chromium never sets document.hidden (a background tab and a minimized window stay
  // "visible", checked with Playwright 1.64), so hiding is simulated the way the browser reports it
  const setHidden = (h: boolean) => page.evaluate((hidden) => {
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => hidden });
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => (hidden ? 'hidden' : 'visible') });
    document.dispatchEvent(new Event('visibilitychange'));
  }, h);
  await setHidden(true);
  await page.waitForTimeout(2500); // one in-flight poll may land
  const n = urls.length;
  await page.waitForTimeout(10_000);
  expect(urls.slice(n), 'requests while hidden').toEqual([]);
  await setHidden(false);
  await expect.poll(() => urls.length - n, 'polling resumes when shown').toBeGreaterThan(0);
  await expect(live).toContainText('finished in', { timeout: 3 * 60_000 });
});

test('DF-12 JS + CSS ≤ 120 KB gzip (as served)', async ({ page }) => {
  const html = await (await page.request.get('/app/')).text();
  const assets = [...html.matchAll(/(?:src|href)="(\/app\/assets\/[^"]+\.(?:js|css))"/g)].map((m) => m[1]);
  expect(assets.length).toBeGreaterThanOrEqual(2);
  let total = 0;
  for (const a of assets) total += gzipSync(await (await page.request.get(a)).body(), { level: 9 }).length;
  test.info().annotations.push({ type: 'gzip-bytes', description: `${total} B for ${assets.join(', ')}` });
  expect(total).toBeLessThanOrEqual(120 * 1024);
});

// --- 6. security ----------------------------------------------------------------------------------------------------

test('DF-13 CSP on every view, 0 violations; no inline script/style; the token is not in storage, URLs or console', async ({ page }) => {
  const seen: string[] = [];
  const urls = await netLog(page);
  page.on('console', (m) => seen.push(m.text()));
  await page.addInitScript(() => document.addEventListener('securitypolicyviolation',
    (e) => console.error(`CSP-VIOLATION ${e.violatedDirective} ${e.blockedURI}`)));
  const res = await page.goto('/app/');
  expect(res!.headers()['content-security-policy']).toMatch(/default-src 'self'/);
  const html = await res!.text();
  expect(html, 'no inline <script> body').not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/);
  expect(html, 'no inline <style> / style=').not.toMatch(/<style|\sstyle=/);
  await signIn(page);
  const doneId = (await (await page.request.get('/v1/scans?limit=100', { headers: auth })).json())
    .scans.find((s: { status: string; path: string | null }) => s.status === 'done' && !!s.path && !s.path.startsWith('/') /* a DAST scan has path null */).id;
  for (const route of ['#/findings?status=all', '#/scans', `#/scans/${doneId}`]) {
    await page.goto(`/app/${route}`);
    await expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
    expect(await page.locator('style, [style]').count(), `inline style on ${route}`).toBe(0);
  }
  await page.getByRole('button', { name: 'Download SARIF' }).click();
  await page.waitForTimeout(1000);
  expect(seen.filter((t) => t.startsWith('CSP-VIOLATION'))).toEqual([]);
  expect(await page.evaluate(() => localStorage.length)).toBe(0);
  expect(urls.filter((u) => u.includes(TOKEN)), 'token in a URL').toEqual([]);
  expect(page.url()).not.toContain(TOKEN);
  expect(seen.filter((t) => t.includes(TOKEN)), 'token in the console').toEqual([]);
});

// --- 4. screen-reader names ---------------------------------------------------------------------------------------

test('DF-14 every control has a screen-reader name (CDP accessibility tree), 1280 + 375 px', async ({ page }) => {
  test.skip(!OUT, 'BERITE_E2E_OUT not set');
  const doneId = (await (await page.request.get('/v1/scans?limit=100', { headers: auth })).json())
    .scans.find((s: { status: string; path: string | null }) => s.status === 'done' && !!s.path && !s.path.startsWith('/') /* a DAST scan has path null */).id;
  const ROLES = new Set(['button', 'link', 'textbox', 'combobox', 'checkbox', 'radio', 'menuitem', 'tab', 'switch', 'searchbox', 'listbox']);
  const report: Record<string, string[]> = {};
  const unnamed: string[] = [];
  for (const width of [1280, 375]) {
    await page.setViewportSize({ width, height: 860 });
    await page.goto('/app/');
    const views: [string, () => Promise<void>][] = [
      ['sign-in', async () => { await expect(page.getByLabel('API token')).toBeVisible(); }],
      ['findings', async () => { await signIn(page, '#/findings'); }],
      ['finding detail', async () => { await page.goto('/app/#/findings?status=all'); await expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 }); await page.locator('tbody .rowbtn').first().click(); }],
      ['scans', async () => { await page.goto('/app/#/scans'); }],
      ['scan detail', async () => { await page.goto(`/app/#/scans/${doneId}`); }],
    ];
    for (const [name, open] of views) {
      await open();
      await expect(page.locator('.skel')).toHaveCount(0, { timeout: 30_000 });
      const cdp = await page.context().newCDPSession(page);
      const { nodes } = await cdp.send('Accessibility.getFullAXTree');
      await cdp.detach();
      const controls = nodes.filter((n: any) => !n.ignored && ROLES.has(n.role?.value));
      report[`${name} @${width}`] = [...new Set(controls.map((n: any) => `${n.role.value}: ${n.name?.value ?? ''}`))];
      for (const n of controls) if (!String(n.name?.value ?? '').trim()) unnamed.push(`${name} @${width}: ${n.role.value}`);
    }
    await page.evaluate(() => sessionStorage.clear());
  }
  writeFileSync(join(OUT, 'ax-names.json'), JSON.stringify(report, null, 1));
  expect(unnamed).toEqual([]);
});

test('DF-15 keyboard only, flow 1: token → Scans → start a scan → its detail → SARIF → Findings → a finding', async ({ page }) => {
  test.skip(!MERGED, 'BERITE_E2E_MERGED_PATH not set');
  test.setTimeout(4 * 60_000);
  await page.goto('/app/');
  const tabTo = async (sel: ReturnType<Page['locator']>, key = 'Tab') => {
    for (let i = 0; i < 120; i++) {
      await page.keyboard.press(key);
      if (await sel.evaluate((el) => el === document.activeElement).catch(() => false)) {
        const s = await sel.evaluate((el) => getComputedStyle(el));
        expect(s.outlineStyle !== 'none' && s.outlineWidth !== '0px', 'focus is visible').toBe(true);
        return;
      }
    }
    throw new Error(`not reachable with ${key}: ${sel}`);
  };
  await tabTo(page.getByLabel('API token'));
  await page.keyboard.type(TOKEN);
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { level: 1, name: 'Findings' })).toBeVisible();
  await tabTo(page.getByRole('link', { name: 'Scans', exact: true }), 'Shift+Tab');
  await page.keyboard.press('Enter');
  await tabTo(page.getByLabel('Directory'));
  await page.keyboard.type(MERGED);
  await page.keyboard.press('Enter');
  const live = page.locator('.live[aria-live="polite"]');
  await expect(live).toContainText('finished in', { timeout: 3 * 60_000 });
  const id = Number(/Scan (\d+)/.exec(await live.innerText())![1]);
  await tabTo(page.getByRole('link', { name: `Scan ${id}`, exact: true }));
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { level: 1, name: `Scan ${id} of ${MERGED}` })).toBeVisible();
  await tabTo(page.getByRole('button', { name: 'Download SARIF' }));
  const [dl] = await Promise.all([page.waitForEvent('download'), page.keyboard.press('Enter')]);
  expect(dl.suggestedFilename()).toMatch(/\.sarif$/);
  if (OUT) await dl.saveAs(join(OUT, dl.suggestedFilename())); // kept for validation against the SARIF 2.1.0 schema
  await tabTo(page.getByRole('link', { name: 'View all in Findings' }));
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { level: 1, name: 'Findings' })).toBeVisible();
  const row = page.locator('tbody .rowbtn').nth(1);
  await tabTo(row);
  const title = await row.innerText();
  await page.keyboard.press('Enter');
  await expect(page.locator('#detail-title')).toHaveText(title);
  await tabTo(page.getByRole('button', { name: 'Copy fingerprint' }));
});
