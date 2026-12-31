import { test, expect, type Page, type Locator } from '@playwright/test';
import { ADMIN, TOKEN, signIn, axe0, ready, noHScroll } from './app-helpers';

// Images from a registry in the app: picking a configured line in the scan form, the image's facts on the scan page,
// "same image as scan N", and what each failure says. Stubbed /v1 (page.route), so any running Berite serves the app.
// Env: BERITE_API_TOKEN, optional BERITE_E2E_OUT (screenshots).
// Run: npx playwright test ui/app-registry --project chromium --no-deps --workers 1
const OUT = process.env.BERITE_E2E_OUT ?? '';
const HOST = 'registry.example.com';
const DIGEST = `sha256:1d4c5e6f7a8b${'9'.repeat(52)}`;

test.use({ viewport: { width: 1440, height: 900 } });
test.skip(!TOKEN, 'BERITE_API_TOKEN not set');

type Registry = { host: string | null; login_set: boolean | null; lines: object[] };
type Scan = Record<string, unknown> & { id: number };
const OFF: Registry = { host: null, lines: [], login_set: null };
const on = (names: string[], login_set: boolean | null = true): Registry => ({ host: HOST, login_set,
  lines: names.map((n) => ({ image: `${HOST}/${n}`, scan_id: null, status: null, error: null, message: null, finished_at: null })) });
const scan = (id: number, registry: object | null, extra: object = {}): Scan => ({
  id, type: 'registry', image: `${HOST}/tools/api:v2.*`, image_digest: null, path: null, target: null, repo: null, cloud: null, status: 'done', error: null, registry,
  scanner: 'gitleaks,betterleaks,syft,grype,osv-scanner,trivy,trivy-crypto', created_at: '2026-12-20T09:00:00Z', started_at: '2026-12-20T09:00:04Z', finished_at: '2026-12-20T09:02:11Z',
  findings: 14, findings_by_kind: { dependency: 12, secret: 1, iac: 1 }, new_findings: 3, fixed_findings: 2, reopened_findings: 0, raw_findings: 21, dup_ratio: 1.5,
  coverage_gaps: [], progress: null, next_rescan_at: null, ...extra,
});
const NO_COUNTS = { findings: null, findings_by_kind: null, new_findings: null, fixed_findings: null, raw_findings: null, dup_ratio: null };
const failed = (id: number, error: string, registry: object = {}) => scan(id, registry, { status: 'failed', error, ...NO_COUNTS });

/** The stubbed API; returns the bodies of POST /v1/scans. `refuse`: its 400 text. A number for `registry` is a status code. */
async function stub(page: Page, registry: Registry | number, scans: Scan[] = [], refuse = '') {
  const posted: unknown[] = [];
  const state = { registry, posted };
  await page.route(/\/v1\//, (r) => {
    const path = new URL(r.request().url()).pathname;
    const one = /^\/v1\/scans\/(\d+)$/.exec(path);
    if (path === '/v1/registry') return typeof state.registry === 'number' ? r.fulfill({ status: state.registry, json: { error: 'internal error' } }) : r.fulfill({ json: state.registry });
    if (path === '/v1/scans' && r.request().method() === 'POST') {
      posted.push(r.request().postDataJSON());
      return refuse ? r.fulfill({ status: 400, json: { error: refuse } }) : r.fulfill({ status: 202, json: { id: 77, status: 'queued' } });
    }
    if (path === '/v1/scans') return r.fulfill({ json: { scans } });
    if (one) { const s = scans.find((x) => x.id === Number(one[1])); return s ? r.fulfill({ json: s }) : r.fulfill({ status: 404, json: { error: 'not found' } }); }
    if (path === '/v1/me') return r.fulfill({ json: ADMIN });
    if (path === '/v1/repos') return r.fulfill({ json: { repos: [], providers: [] } });
    if (path === '/v1/vex') return r.fulfill({ json: { documents: [] } });
    if (path.startsWith('/v1/findings')) return r.fulfill({ json: { findings: [] } });
    return r.fulfill({ json: {} });
  });
  return state;
}
async function imageForm(page: Page) {
  await signIn(page, '#/scans');
  await ready(page);
  await page.getByRole('button', { name: 'Container image' }).click();
}
const list = (page: Page) => page.getByRole('combobox', { name: 'Image', exact: true }).and(page.locator('select'));
const hint = (page: Page) => page.locator('#scan-path-hint');
const start = (page: Page) => page.getByRole('button', { name: 'Start scan' });
const panel = (page: Page) => page.locator('.failure');
const facts = async (page: Page) => Object.fromEntries(await page.locator('.facts dt').evaluateAll((dts) => dts.map((d) => [d.textContent, d.nextElementSibling!.textContent])));
const shot = async (page: Page, name: string) => { if (OUT) await page.screenshot({ path: `${OUT}/${name}.png`, fullPage: true }); };
async function tabTo(page: Page, to: Locator) {
  for (let i = 0; i < 60; i++) {
    await page.keyboard.press('Tab');
    if (await to.evaluate((el) => el === document.activeElement).catch(() => false)) {
      expect(await to.evaluate((el) => getComputedStyle(el).outlineStyle), 'the focus is visible').not.toBe('none');
      return;
    }
  }
  throw new Error(`not reachable with Tab: ${to}`);
}

test('RG-01 no registry: the form as before, a link to the setup, and a typed image goes to the API as typed', async ({ page }) => {
  const { posted } = await stub(page, OFF);
  await imageForm(page);
  const field = page.getByLabel('Image', { exact: true });
  await expect(field).toHaveJSProperty('tagName', 'INPUT');
  await expect(page.locator('form.start select')).toHaveCount(0);
  await expect(hint(page)).toHaveText(/^An image already in this host’s Docker, such as alpine:3\.20\.3; Berite never pulls one\.\s+For other images, set up a container registry\.\s*$/);
  await expect(hint(page).getByRole('link', { name: 'set up a container registry' })).toHaveAttribute('href', '/docs/use/registries/');
  await axe0(page, 'image form without a registry');
  await field.fill('alpine:3.20.3');
  await start(page).click();
  await expect(page.locator('.live')).toHaveText('Scan 77 of alpine:3.20.3 is queued.');
  expect(posted).toEqual([{ image: 'alpine:3.20.3' }]);
  // the other modes never mention it
  await page.getByRole('button', { name: 'Directory' }).click();
  await expect(hint(page)).toHaveText('A folder under the scan root, such as berite.');
});

test('RG-02 the lines are offered beside a local image, also one without a project, and the API gets the full name', async ({ page }) => {
  const { posted } = await stub(page, on(['tools/api:v2.*', 'web:v1']), [scan(5, null, { image: `${HOST}/tools/old:1` }), scan(4, null, { type: 'scan', image: 'alpine:3.20.3' })]);
  await imageForm(page);
  await expect(list(page).locator('option')).toHaveText(['In this host’s Docker…', 'tools/api:v2.*', 'web:v1']);
  await expect(list(page).locator('optgroup')).toHaveAttribute('label', HOST);
  // first a local one: the same field as without a registry, and what the hint says is still true
  await expect(hint(page)).toContainText('Berite never pulls one.');
  await expect(hint(page)).toContainText(`It downloads only the images listed under ${HOST}.`);
  await expect(hint(page).getByRole('link')).toHaveCount(0);
  const known = page.locator('#scan-paths option');
  expect(await known.evaluateAll((os) => os.map((o) => (o as HTMLOptionElement).value)), 'suggestions: local images only').toEqual(['alpine:3.20.3']);
  await page.getByLabel('Name', { exact: true }).fill('alpine:3.20.3');
  await start(page).click();
  await expect(page.locator('.live')).toHaveText('Scan 77 of alpine:3.20.3 is queued.');
  // then the line
  await list(page).selectOption('tools/api:v2.*');
  await expect(page.locator('#scan-path')).toHaveCount(0);
  await expect(hint(page)).toHaveText(`Berite downloads this image from ${HOST} as a file and never starts it. It takes the newest tag that matches v2.*.`);
  await start(page).click();
  await expect(page.locator('.live')).toHaveText(`Scan 77 of ${HOST}/tools/api:v2.* is queued.`);
  await list(page).selectOption('web:v1');
  await expect(hint(page)).toHaveText(`Berite downloads this image from ${HOST} as a file and never starts it.`);
  await start(page).click();
  await expect(page.locator('.live')).toHaveText(`Scan 77 of ${HOST}/web:v1 is queued.`);
  expect(posted).toEqual([{ image: 'alpine:3.20.3' }, { image: `${HOST}/tools/api:v2.*` }, { image: `${HOST}/web:v1` }]);
  // another mode leaves nothing of it behind
  await page.getByRole('button', { name: 'Directory' }).click();
  await expect(page.getByLabel('Directory', { exact: true }).and(page.locator('input'))).toBeVisible();
  await expect(page.locator('form.start select')).toHaveCount(0);
});

test('RG-03 a missing login is said before the scan; an unknown one is not called missing; the API’s refusal is at the list', async ({ page }) => {
  const state = await stub(page, on(['tools/app:stable'], false), [], 'images from a registry can\'t be scanned with BERITE_SANDBOX=kubernetes yet');
  await imageForm(page);
  await expect(hint(page)).not.toContainText('login');
  await list(page).selectOption('tools/app:stable');
  await expect(hint(page)).toHaveText(`Berite downloads this image from ${HOST} as a file and never starts it. The worker has no login for ${HOST}: set BERITE_SCAN_REGISTRY_USER and BERITE_SCAN_REGISTRY_PASSWORD.`);
  await start(page).click();
  await expect(page.locator('#scan-start-error')).toHaveText('Couldn\'t start the scan: images from a registry can\'t be scanned with BERITE_SANDBOX=kubernetes yet.');
  await expect(list(page)).toHaveAttribute('aria-invalid', 'true');
  await expect(list(page)).toHaveAttribute('aria-describedby', /scan-start-error/);
  await axe0(page, 'a refused line');
  // choosing again clears it
  await list(page).selectOption('');
  await expect(page.locator('#scan-start-error')).toHaveText('');
  state.registry = on(['tools/app:stable'], null); // no worker has reported yet
  await page.reload();
  await page.getByRole('button', { name: 'Container image' }).click();
  await list(page).selectOption('tools/app:stable');
  await expect(hint(page)).toHaveText(`Berite downloads this image from ${HOST} as a file and never starts it.`);
});

for (const nav of ['closed', 'open']) test(`RG-04 100 lines in the settings’ order; a very long one never widens the page; one row of controls; the menu ${nav}`, async ({ page }) => {
  const long = `tools/${'long-name-'.repeat(23)}x:stable`;
  const names = [...Array.from({ length: 99 }, (_, i) => `tools/service-${99 - i}:stable`), long];
  const { posted } = await stub(page, on(names));
  await page.addInitScript((n) => localStorage.setItem('berite.rail', n), nav);
  await imageForm(page);
  await expect(list(page).locator('option')).toHaveText(['In this host’s Docker…', ...names]);
  for (const line of ['', `${HOST}/${names[0]}`, `${HOST}/${long}`]) {
    await list(page).selectOption(line);
    for (const width of [1440, 1201, 1024, 768, 390, 320]) {
      await page.setViewportSize({ width, height: 844 });
      await expect(async () => { // again until the menu's width has glided to its end
        await noHScroll(page);
        const [form, main] = await Promise.all([page.locator('form.start').boundingBox(), page.locator('#main').boundingBox()]);
        const pad = width <= 700 ? 16 : 32;
        expect(form!.x + form!.width, `${width}px: the form inside the page`).toBeLessThanOrEqual(main!.x + main!.width - pad + 0.5);
        // the button is level with the control before it, and as high
        const [btn, ctl] = await Promise.all([start(page).boundingBox(), page.locator(line ? '#scan-line' : '#scan-path').boundingBox()]);
        expect([btn!.y, btn!.height], `${width}px: one row`).toEqual([ctl!.y, ctl!.height]);
        expect(btn!.x, `${width}px: side by side`).toBeGreaterThanOrEqual(ctl!.x + ctl!.width);
        if (!line) { // the two fields of a local image stand under each other: equally wide, or with the labels above as wide as the row
          const [sel, label] = await Promise.all([page.locator('#scan-line').boundingBox(), page.locator('label[for="scan-path"]').boundingBox()]);
          expect(sel!.x, `${width}px: one left edge`).toBe(ctl!.x);
          if (label!.x < ctl!.x) expect(sel!.width, `${width}px: one right edge`).toBe(ctl!.width);
          else expect(sel!.x + sel!.width, `${width}px: labels above, so it ends with the button`).toBeCloseTo(btn!.x + btn!.width, 0);
        }
      }).toPass({ timeout: 5000 });
    }
  }
  await start(page).click();
  await expect.poll(() => posted).toEqual([{ image: `${HOST}/${long}` }]);
  await noHScroll(page);
});

test('RG-05 the lines don’t load: a local image still works, and Retry brings them', async ({ page }) => {
  const state = await stub(page, 500);
  await imageForm(page);
  await expect(hint(page)).toContainText('Couldn’t load the registry’s images.');
  await expect(hint(page).getByRole('link'), 'not known, so no advice to set one up').toHaveCount(0);
  await expect(page.getByLabel('Image', { exact: true })).toHaveJSProperty('tagName', 'INPUT');
  await page.getByLabel('Image', { exact: true }).fill('alpine:3.20.3');
  state.registry = on(['tools/app:stable']);
  await hint(page).getByRole('button', { name: 'Retry' }).click();
  await expect(list(page).locator('option')).toHaveCount(2);
  await expect(page.getByLabel('Name', { exact: true }), 'what was typed stays').toHaveValue('alpine:3.20.3');
});

test('RG-06 keyboard only: to the line, start, and back to a local image', async ({ page }) => {
  const { posted } = await stub(page, on(['tools/app:stable', 'web/shop:v2.*']));
  await signIn(page, '#/scans');
  await ready(page);
  await tabTo(page, page.getByRole('button', { name: 'Container image' }));
  await page.keyboard.press('Enter');
  await tabTo(page, list(page));
  await page.keyboard.press('ArrowDown');
  await page.keyboard.press('ArrowDown');
  await expect(list(page)).toHaveValue(`${HOST}/web/shop:v2.*`);
  await expect(list(page)).toBeFocused();
  await tabTo(page, start(page));
  await page.keyboard.press('Enter');
  await expect(page.locator('.live')).toHaveText(`Scan 77 of ${HOST}/web/shop:v2.* is queued.`);
  await page.keyboard.press('Shift+Tab');
  await expect(list(page)).toBeFocused();
  await page.keyboard.press('Home');
  await expect(list(page)).toHaveValue('');
  await page.keyboard.press('Tab');
  await expect(page.getByLabel('Name', { exact: true })).toBeFocused();
  await page.keyboard.type('alpine:3.20.3');
  await page.keyboard.press('Enter');
  await expect.poll(() => posted).toEqual([{ image: `${HOST}/web/shop:v2.*` }, { image: 'alpine:3.20.3' }]);
});

test('RG-07 a finished scan: tag, short digest, platform, size, push time, and no Image ID', async ({ page }) => {
  const pushed = '2026-12-01T10:00:00Z';
  await stub(page, on(['tools/api:v2.*']), [scan(12, { tag: 'v2.7', digest: DIGEST, platform: 'linux/amd64', size: 143_500_000, pushed_at: pushed }, { next_rescan_at: '2026-12-21T09:02:11Z' })]);
  await signIn(page, '#/scans/12');
  await ready(page);
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(`Scan 12 of ${HOST}/tools/api:v2.*`);
  const local = await page.evaluate((iso) => { const d = new Date(iso), p = (n: number) => String(n).padStart(2, '0'); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`; }, pushed);
  const f = await facts(page);
  expect(f).toMatchObject({ Image: `${HOST}/tools/api:v2.*`, Tag: 'v2.7', Digest: '1d4c5e6f7a8b', Platform: 'linux/amd64', Size: '136.9\u00a0MiB compressed', Pushed: local });
  expect(Object.keys(f)).toEqual(['Scanners', 'Image', 'Tag', 'Digest', 'Platform', 'Size', 'Pushed', 'Queued', 'Started', 'Finished', 'Next rescan']);
  await expect(page.locator('.facts dd', { hasText: '1d4c5e6f7a8b' })).toHaveAttribute('title', DIGEST);
  await expect(page.getByText('Same image as')).toHaveCount(0);
});

test('RG-08 what isn’t known is left out, never 0 or a dash; a field this app doesn’t know changes nothing', async ({ page }) => {
  const rows = ['Scanners', 'Image', 'Queued', 'Started', 'Finished'];
  await stub(page, on(['tools/api:v2.*']), [
    scan(9, null), scan(10, {}), scan(11, { tag: 'v2.7', size: 0, signed_by: '<b>nobody</b>' }), scan(12, { digest: `sha512:${'ab'.repeat(64)}`, platform: 'linux/arm64/v8' }),
    scan(13, { tag: 'v2.7' }, { status: 'running', finished_at: null, ...NO_COUNTS, progress: { total: 8, done: 1, running: ['Syft'], updated_at: new Date().toISOString() } }),
  ]);
  await signIn(page, '#/scans/9');
  for (const [id, want] of [[9, rows], [10, rows], [11, ['Scanners', 'Image', 'Tag', ...rows.slice(2)]], [12, ['Scanners', 'Image', 'Digest', 'Platform', ...rows.slice(2)]], [13, ['Scanners', 'Image', 'Tag', ...rows.slice(2)]]] as const) {
    await page.goto(`/app/#/scans/${id}`);
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(`Scan ${id} of ${HOST}/tools/api:v2.*`);
    expect(Object.keys(await facts(page)), `scan ${id}`).toEqual(want);
    await expect(page.locator('main')).not.toContainText('nobody');
  }
  await page.goto('/app/#/scans/12');
  await expect(page.locator('.facts')).toContainText('abababababab');
});

test('RG-09 the same image again: a link to the full scan, only once the packages were checked', async ({ page }) => {
  const image = { tag: 'v2.7', digest: DIGEST, platform: 'linux/amd64', size: 143_500_000 };
  await stub(page, on(['tools/api:v2.*']), [scan(20, { ...image, same_as: 12 }), { ...failed(21, 'scanner_failed', { ...image, same_as: 12 }) }, scan(12, image)]);
  await signIn(page, '#/scans/20');
  await expect(page.getByText('Same image as scan 12, packages checked again.')).toBeVisible();
  await page.getByRole('link', { name: 'scan 12', exact: true }).click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(`Scan 12 of ${HOST}/tools/api:v2.*`);
  await expect(page.getByText('Same image as')).toHaveCount(0);
  await page.goto('/app/#/scans/21'); // it failed, so nothing was checked again
  await expect(panel(page)).toBeVisible();
  await expect(page.getByText('Same image as')).toHaveCount(0);
});

// [class, what happened, what to do]
const ERRORS: [string, RegExp, RegExp][] = [
  ['registry_auth', /^The registry refused the login, so nothing was downloaded\. Check there whether the login has expired or was deleted, then its password and permissions\./, /Set the new login in BERITE_SCAN_REGISTRY_USER and BERITE_SCAN_REGISTRY_PASSWORD, run docker compose up -d, then scan again\./],
  ['registry_unreachable', /^The registry could not be reached/, /Check that it is running and that BERITE_SCAN_REGISTRY_URL is right/],
  ['registry_cert', /^The registry’s certificate isn’t trusted/, /set BERITE_SCAN_REGISTRY_CA_FILE to its CA/],
  ['registry_not_configured', /^Berite isn’t set up to scan this image/, /BERITE_SCAN_REGISTRY_IMAGES has its line \(a pattern like v2\.\* works only on Harbor, Gitea and Forgejo\), .*login.*COMPOSE_PROFILES has registry/],
  ['image_missing', /^The registry has no such image or tag, or no tag matches the pattern\./, /Push the image, or correct its line in BERITE_SCAN_REGISTRY_IMAGES\. The next scan looks for it again\./],
  ['image_too_large', /^The image is over the size or file limit/, /Raise the limits or push a smaller image\. The next scan picks it up\./],
  ['image_unsupported', /^Berite can’t read this image/, /Push it again with gzip layers\. The next scan picks it up\./],
];
const EVIL = '<b>unauthorized</b> <a href="https://evil.example/x">log in here</a> https://evil.example/y \u202egnp';
test('RG-10 each failure: what happened, what to do, that the findings stay open, and the registry’s words as plain text', async ({ page }) => {
  await stub(page, on(['tools/api:v2.*']), ERRORS.map(([error], i) => failed(30 + i, error, { message: EVIL })));
  await signIn(page, '#/scans/30');
  for (const [i, [error, what, todo]] of ERRORS.entries()) {
    await page.goto(`/app/#/scans/${30 + i}`);
    const text = panel(page).locator('strong');
    await expect(text, error).toHaveText(what);
    await expect(text, error).toHaveText(todo);
    await expect(panel(page), error).toContainText('Nothing was marked fixed: this image’s open findings stay open.');
    await expect(panel(page), error).toContainText(`Reason: ${EVIL.replace('\u202e', '\\u{202E}')}`);
    await expect(panel(page).locator('b, a, img, script'), `${error}: no markup from the message`).toHaveCount(0);
    await expect(text, 'the schedule goes on by itself').not.toContainText(/by hand|Pull or build/);
    await expect(page.locator('main'), 'never the raw class').not.toContainText(error);
  }
});

test('RG-11 a failure without a message has no empty reason, and a local image keeps its own words', async ({ page }) => {
  await stub(page, OFF, [failed(40, 'registry_auth'), { ...failed(41, 'image_missing'), type: 'scan', image: 'alpine:3.20.3', registry: null }]);
  await signIn(page, '#/scans/40');
  await expect(panel(page)).toContainText('The registry refused the login');
  await expect(panel(page)).not.toContainText('Reason');
  await page.goto('/app/#/scans/41');
  await expect(panel(page)).toHaveText('The image was no longer in this host’s Docker when the scan started. Pull or build it again, then scan again.');
});

test('RG-13 the scans list: the image without its host, the tag and digest under it, never cut beside the open menu or on a phone', async ({ page }) => {
  await stub(page, on(['tools/api:v2.*']), [failed(3, 'registry_auth'), scan(2, { tag: 'v2.7', digest: DIGEST }), scan(1, { digest: DIGEST }), scan(0, null, { image: `${HOST}/web:v1` })]);
  await page.addInitScript(() => localStorage.setItem('berite.rail', 'open'));
  await signIn(page, '#/scans');
  await ready(page);
  await expect(page.locator('.title-row .sub').first()).toHaveText('The latest scan, 3 of tools/api:v2.*, failed.');
  const cell = (id: number) => page.getByRole('row').filter({ has: page.locator(`#scan-link-${id}`) }).locator('td.c-dir');
  await expect(cell(3).locator('.sub')).toHaveCount(0);
  await expect(cell(2).locator('.path')).toHaveText('tools/api:v2.*');
  await expect(cell(2).locator('.path')).toHaveAttribute('title', `${HOST}/tools/api:v2.*`);
  await expect(cell(2).locator('.sub')).toHaveText('v2.7 · 1d4c5e6f7a8b');
  await expect(cell(1).locator('.sub')).toHaveText('1d4c5e6f7a8b');
  await expect(cell(0).locator('.path')).toHaveText('web:v1'); // a registry can have names without a project
  for (const width of [1440, 1280]) {
    await page.setViewportSize({ width, height: 900 });
    expect(await cell(2).locator('.path').evaluate((e) => e.scrollWidth - e.clientWidth), `not cut at ${width}`).toBeLessThanOrEqual(0);
  }
  await page.setViewportSize({ width: 390, height: 844 });
  const phone = page.locator('.phone.path').first();
  await expect(phone).toHaveText('tools/api:v2.*');
  expect(await phone.evaluate((e) => e.scrollWidth - e.clientWidth), 'not cut').toBeLessThanOrEqual(0);
  await noHScroll(page);
});

for (const [width, height] of [[1440, 900], [390, 844]] as const) {
  test(`RG-12 ${width} px: the form, a finished scan and a refused login fit; axe 0 in both themes`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    const image = { tag: 'v2.7', digest: DIGEST, platform: 'linux/amd64', size: 143_500_000, pushed_at: '2026-12-19T16:20:00Z' };
    await stub(page, on(['tools/app:stable', 'tools/api:v2.*', 'web/shop:stable']), [
      failed(23, 'registry_auth', { message: 'W'.repeat(300) }), scan(22, { ...image, same_as: 12 }, { next_rescan_at: '2026-12-21T09:02:11Z' })]);
    await imageForm(page);
    for (const line of ['', `${HOST}/tools/api:v2.*`]) {
      await list(page).selectOption(line);
      await noHScroll(page);
      await axe0(page, `form ${line} ${width}`);
    }
    await shot(page, `registry-form-${width}`);
    for (const [id, what] of [[22, 'done'], [23, 'failed']] as const) {
      await page.goto(`/app/#/scans/${id}`);
      await expect(page.getByRole('heading', { level: 1 })).toContainText(`Scan ${id} of`);
      await ready(page);
      await noHScroll(page);
      await axe0(page, `${what} ${width}`);
      await shot(page, `registry-${what}-${width}`);
    }
  });
}
