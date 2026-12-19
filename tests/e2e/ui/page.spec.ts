import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { RENDERED_PAGES } from '../helpers';

for (const path of RENDERED_PAGES) {
  test(`TC-26 no third-party requests: ${path}`, async ({ page, baseURL }) => {
    const origin = new URL(baseURL!).origin;
    const foreign: string[] = [];
    page.on('request', (r) => {
      const u = r.url();
      if (!u.startsWith('data:') && !u.startsWith('blob:') && new URL(u).origin !== origin) foreign.push(u);
    });
    await page.goto(path, { waitUntil: 'networkidle' });
    expect(foreign).toEqual([]);
  });
}

// Budget: 150 KB uncompressed.
test('TC-27 landing page weight ≤ 150 KB (all response bodies as transferred)', async ({ page }) => {
  const sizes: Promise<number>[] = [];
  page.on('requestfinished', (r) => sizes.push(r.sizes().then((s) => s.responseBodySize)));
  await page.goto('/', { waitUntil: 'networkidle' });
  const total = (await Promise.all(sizes)).reduce((a, b) => a + b, 0);
  expect(total).toBeLessThanOrEqual(150 * 1024);
});

// Pages describe capabilities, not third-party tools (names live in /lawyers.txt). Shell commands are exempt,
// so docker/curl/jq are not in the list.
const TOOL_NAMES = [
  'Gitleaks', 'Betterleaks', 'Syft', 'Grype', 'OSV-Scanner', 'Trivy', 'Opengrep', 'Semgrep', 'ZAP', 'Nuclei', 'Artemis', 'Prowler', 'GuardDog',
  'Postgres', 'PostgreSQL', 'Debian', 'Alpine', 'JetBrains', 'Playwright', 'Penpot', 'Hadolint', 'GitHub', 'GitLab', 'Gitea', 'Forgejo',
  'Jira', 'Aikido', 'Strix', 'SonarQube', 'OpenVAS', 'Anchore',
];
// The landing may name scanners, but each one must be backed by a /lawyers.txt notice. Case-sensitive on purpose:
// the names are proper nouns, and "grant" is a word. Hosts and IaC formats are not scanners (trademark line).
const SCANNERS = [
  'Gitleaks', 'Betterleaks', 'Syft', 'Grype', 'OSV-Scanner', 'govulncheck', 'Trivy', 'Grant', 'Bandit', 'gosec', 'Opengrep',
  'Semgrep', 'ZAP', 'Nuclei', 'Artemis', 'Prowler', 'GuardDog', 'Kubescape', 'Hadolint', 'CodeQL',
];
// The copy describes what is checked; the names live only in one collapsed
// "Which scanners?" disclosure. App fragments (`data-ui`) keep the app's own "Reported by" data.
test('TC-47 scanner names only in the "Which scanners?" disclosure, each in /lawyers.txt: /', async ({ page, request }) => {
  const lawyers = await (await request.get('/lawyers.txt')).text();
  await page.goto('/');
  const word = (n: string) => new RegExp(`(^|[^\\w-])${n}(?![\\w-])`);
  const which = page.locator('details', { has: page.locator('summary', { hasText: /^Which scanners\?$/ }) });
  await expect(which, 'exactly one disclosure').toHaveCount(1);
  expect(await which.evaluate((d: HTMLDetailsElement) => d.open), 'collapsed by default').toBe(false);
  await expect(page.locator('details')).toHaveCount(1);

  await which.locator('summary').click();
  const inside = await which.innerText();
  const listed = SCANNERS.filter((n) => word(n).test(inside));
  expect(listed.length, 'disclosure names the scanners').toBeGreaterThanOrEqual(10);
  expect(listed.filter((n) => !word(n).test(lawyers)), 'listed but not in /lawyers.txt').toEqual([]);
  await expect(which.locator('a[href="/lawyers.txt"]')).toHaveCount(1);
  expect(lawyers).toContain('trademarks of their owners');

  const copy = await page.evaluate(() => {
    document.querySelectorAll('details, [data-ui]').forEach((e) => e.remove());
    return document.body.innerText;
  });
  expect(SCANNERS.filter((n) => word(n).test(copy)), 'tool names in the copy outside the disclosure').toEqual([]);
});
for (const path of RENDERED_PAGES.filter((p) => p !== '/')) {
  test(`TC-47 no third-party tool names in the visible text: ${path}`, async ({ page }) => {
    await page.goto(path);
    const text = await page.locator('body').innerText();
    expect(TOOL_NAMES.filter((n) => new RegExp(`\\b${n}\\b`, 'i').test(text))).toEqual([]);
  });
}

// The hero demo has a finding at every severity: each ledger button works, shows only its own rows, and the count on
// the button matches them. It opens on Critical, most severe first. At 1440 px the text column's box overlaps the
// Critical button, so this also checks that a real click reaches it.
test('hero ledger: all four severities have rows, one severity shown at a time', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.emulateMedia({ reducedMotion: 'reduce' }); // no settle animation, so the click lands where the layout puts it
  await page.goto('/');
  const hero = page.locator('.frag-findings');
  await expect(hero.locator('.ledger button[aria-pressed="true"]')).toHaveText(/Critical/);
  for (const sev of ['Critical', 'High', 'Medium', 'Low']) {
    const btn = hero.locator('.ledger button', { hasText: sev });
    await expect(btn, sev).toBeEnabled();
    await btn.click();
    await expect(btn, sev).toHaveAttribute('aria-pressed', 'true');
    const n = Number(await btn.locator('.value').textContent());
    expect(n, sev).toBeGreaterThan(0);
    await expect(hero.locator('tbody tr:visible'), sev).toHaveCount(n);
    await expect(hero.locator(`tbody tr:visible .sev-${sev.toLowerCase()}`), sev).toHaveCount(n);
  }
});

// The landing terminal must stay copy-pasteable: every "$ command" is in README "Quick start" (a trailing
// "| jq …" display filter is allowed).
test('TC-48 landing terminal commands match README "Quick start"', async ({ page }) => {
  const readme = readFileSync(join(__dirname, '..', '..', '..', 'README.md'), 'utf8');
  const quick = (readme.split(/^## Quick start$/m)[1] ?? '').split(/^## /m)[0].replace(/\s+/g, ' ');
  expect(quick.length, 'README has a Quick start section').toBeGreaterThan(100);
  await page.goto('/');
  const term = (await page.locator('.term code').textContent()) ?? '';
  const commands = term.replace(/\\\n\s*/g, ' ').split('\n').filter((l) => l.startsWith('$ '))
    .map((l) => l.slice(2).replace(/\s+\|\s*jq\b.*$/, '').replace(/\s+/g, ' ').trim());
  expect(commands.length, 'terminal has commands').toBeGreaterThan(3);
  expect(commands.filter((c) => !quick.includes(c)), 'commands missing from README').toEqual([]);
  // The scan request must carry what the real API requires (bearer token, JSON Content-Type).
  const post = commands.find((c) => c.includes('/v1/scans') && c.includes(' -d '));
  expect(post).toContain('-H "$auth"');
  expect(post).toContain("Content-Type: application/json");
});
