import { test, expect, type APIRequestContext } from '@playwright/test';
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, posix } from 'node:path';
import { fakeSecrets, rand } from '../helpers';

// BERITE_SCAN_ROOT: host path of the server's scan root (bind-mounted when the app runs in Docker).
// BERITE_SCAN_ROOT_IN_APP: the same directory as the server sees it (default: same path).
// Assumption (contract leaves it open): POST /v1/scans takes the absolute path as the server sees it.
const root = process.env.BERITE_SCAN_ROOT;
const rootInApp = process.env.BERITE_SCAN_ROOT_IN_APP ?? root ?? '/nonexistent-scan-root';
const TERMINAL = ['done', 'completed', 'complete', 'succeeded', 'success', 'finished', 'failed', 'error'];

test.describe.configure({ timeout: 180_000 });

/** Starts a scan, waits for a terminal status, returns every response body seen plus the findings.
 *  allowReject: a 4xx on creation is acceptable (returns null). */
async function runScan(request: APIRequestContext, dirName: string, allowReject = false) {
  const bodies: string[] = [];
  const created = await request.post('/v1/scans', { data: { path: posix.join(rootInApp, dirName) } });
  bodies.push(await created.text());
  if (allowReject && created.status() >= 400 && created.status() < 500) return null;
  expect([200, 201, 202], bodies[0]).toContain(created.status());
  const { id } = JSON.parse(bodies[0]);
  expect(id, 'scan id').toBeTruthy();

  let status = '';
  await expect
    .poll(async () => {
      const res = await request.get(`/v1/scans/${encodeURIComponent(id)}`);
      bodies.push(await res.text());
      status = String((await res.json()).status ?? '').toLowerCase();
      return TERMINAL.includes(status);
    }, { timeout: 150_000, intervals: [500, 1000, 2000] })
    .toBe(true);
  expect(['failed', 'error'], `scan ended with ${status}`).not.toContain(status);

  // Unknown query params are ignored by most servers; the filename check below scopes to this scan anyway.
  const findings = await request.get(`/v1/findings?scan_id=${encodeURIComponent(id)}`);
  expect(findings.status()).toBe(200);
  const findingsText = await findings.text();
  bodies.push(findingsText);
  return { bodies, findingsText };
}

/** A dir under the scan root containing one config file with runtime-generated fake secrets.
 *  lineSuffix is appended to every secret line (e.g. an inline scanner suppression). */
async function seedSecretDir(lineSuffix = '') {
  const secrets = fakeSecrets();
  const dirName = `qa-scan-${rand()}`;
  const fileName = `app-${rand()}.conf`;
  await mkdir(join(root!, dirName));
  await writeFile(
    join(root!, dirName, fileName),
    [`aws_access_key_id = ${secrets.awsKeyId}`, `aws_secret_access_key = ${secrets.awsSecret}`, `github_token = ${secrets.githubPat}`]
      .map((l) => l + lineSuffix + '\n').join(''),
  );
  return { secrets, dirName, fileName, cleanup: () => rm(join(root!, dirName), { recursive: true, force: true }) };
}

// SEC-03: ways a scanned repo could switch its own secret scan off. Each one hides every finding under plain
// `gitleaks dir` flags (checked by hand against the scanner image, docs/qa/retest.md).
const HOSTILE: Record<string, { suffix?: string; files?: (file: string) => Record<string, string> }> = {
  'repo .gitleaks.toml allowlists every path': {
    files: () => ({ '.gitleaks.toml': "[extend]\nuseDefault = true\n\n[allowlist]\npaths = ['''.*''']\n" }),
  },
  'repo .gitleaksignore lists the findings': {
    files: (file) => ({
      '.gitleaksignore': ['', './', '/src/'].flatMap((p) =>
        ['aws-access-token', 'generic-api-key', 'github-pat'].flatMap((r) => [1, 2, 3].map((l) => `${p}${file}:${r}:${l}`)),
      ).join('\n') + '\n',
    }),
  },
  'inline gitleaks:allow comments': { suffix: ' # gitleaks:allow' },
};

test('TC-16 scan path traversal / paths outside BERITE_SCAN_ROOT are rejected (4xx)', async ({ request }) => {
  for (const path of [
    '../', '../../../../etc', posix.join(rootInApp, '..'), `${rootInApp}/../../etc`, '/etc', '/proc/self/root', '/', '',
  ]) {
    const res = await request.post('/v1/scans', { data: { path } });
    expect(res.status(), JSON.stringify(path)).toBeGreaterThanOrEqual(400);
    expect(res.status(), JSON.stringify(path)).toBeLessThan(500);
  }
  for (const data of [{}, { path: 42 }, { path: ['/'] }]) {
    const res = await request.post('/v1/scans', { data });
    expect(res.status(), JSON.stringify(data)).toBe(400);
  }
  // BUG-02 regression on the scans endpoint: exactly one JSON value.
  const trailing = await request.post('/v1/scans', {
    headers: { 'Content-Type': 'application/json' },
    data: Buffer.from(`{"path":"${rootInApp}"} {"path":"/"}`),
  });
  expect(trailing.status(), 'trailing data').toBe(400);
});

// SEC-07 regression: outside the root, an existing and a missing path get the identical answer.
test('TC-46 paths outside BERITE_SCAN_ROOT do not reveal whether they exist', async ({ request }) => {
  const answer = async (path: string) => {
    const res = await request.post('/v1/scans', { data: { path } });
    return `${res.status()} ${await res.text()}`;
  };
  const existing = await answer('/etc/passwd');
  expect(existing).toMatch(/^400 /);
  for (const path of [`/etc/nonexistent-${rand()}`, '/etc', `/nonexistent-${rand()}/x`]) {
    expect(await answer(path), path).toBe(existing);
  }
});

// Exploratory find (BUG-03): contract says limit 1–1000; out-of-range or junk values are silently replaced.
test('TC-35 /v1/findings rejects invalid limit/before with 400', async ({ request }) => {
  for (const q of ['limit=0', 'limit=-5', 'limit=abc', 'limit=1001', 'before=abc', 'before=-1']) {
    expect((await request.get(`/v1/findings?${q}`)).status(), q).toBe(400);
  }
  expect((await request.get('/v1/findings?limit=1')).status()).toBe(200);
});

test.describe('needs BERITE_SCAN_ROOT', () => {
  test.skip(!root, 'set BERITE_SCAN_ROOT (and BERITE_SCAN_ROOT_IN_APP if the app runs in Docker)');

  test('TC-17 symlink under the root pointing outside it is rejected', async ({ request }) => {
    const outside = await mkdtemp(join(tmpdir(), 'berite-outside-'));
    const link = `qa-link-${rand()}`;
    await symlink(outside, join(root!, link));
    try {
      const res = await request.post('/v1/scans', { data: { path: posix.join(rootInApp, link) } });
      expect(res.status()).toBeGreaterThanOrEqual(400);
      expect(res.status()).toBeLessThan(500);
    } finally {
      await rm(join(root!, link), { force: true });
      await rm(outside, { recursive: true, force: true });
    }
  });

  test('TC-18 symlinks inside a scanned dir are not followed outside the root', async ({ request }) => {
    const outside = await mkdtemp(join(tmpdir(), 'berite-outside-'));
    const secrets = fakeSecrets();
    const outsideFile = `outside-${rand()}.conf`;
    await writeFile(join(outside, outsideFile), `github_token = ${secrets.githubPat}\n`);
    const dirName = `qa-nested-${rand()}`;
    await mkdir(join(root!, dirName));
    await symlink(outside, join(root!, dirName, 'escape'));
    await symlink(join(outside, outsideFile), join(root!, dirName, 'escape.conf'));
    try {
      // Rejecting the whole dir (4xx) is fine too; following the link is not.
      const scan = await runScan(request, dirName, true);
      expect(scan?.findingsText ?? '').not.toContain(outsideFile);
      expect(scan?.findingsText ?? '').not.toContain(dirName + '/escape');
    } finally {
      await rm(join(root!, dirName), { recursive: true, force: true });
      await rm(outside, { recursive: true, force: true });
    }
  });

  test('TC-19 dir with a fake secret → secret finding for that file', async ({ request }) => {
    const seed = await seedSecretDir();
    try {
      const { findingsText } = (await runScan(request, seed.dirName))!;
      expect(findingsText, 'finding references the seeded file').toContain(seed.fileName);
    } finally {
      await seed.cleanup();
    }
  });

  test('TC-20 raw secret never appears in any API response', async ({ request }) => {
    const seed = await seedSecretDir();
    try {
      const { bodies } = (await runScan(request, seed.dirName))!;
      bodies.push(await (await request.get('/v1/findings')).text());
      const all = bodies.join('\n');
      for (const s of Object.values(seed.secrets)) {
        expect(all).not.toContain(s);
        expect(all).not.toContain(s.slice(4)); // random part without the well-known prefix
      }
      // SEC-02 regression: the fingerprint key is not part of the API output; since D34 `fingerprint` is the keyed
      // h1: form by design (never the raw, unkeyed value).
      const rows = (await (await request.get('/v1/findings?limit=1000')).json()).findings as Record<string, unknown>[];
      expect(rows.length).toBeGreaterThan(0);
      expect(rows.filter((r) => 'key' in r || !/^h1:[0-9a-f]{64}$/.test(String(r.fingerprint)))).toEqual([]);
    } finally {
      await seed.cleanup();
    }
  });

  for (const [name, hostile] of Object.entries(HOSTILE)) {
    test(`TC-44 a scanned repo cannot hide its secrets (SEC-03): ${name}`, async ({ request }) => {
      const seed = await seedSecretDir(hostile.suffix);
      for (const [f, body] of Object.entries(hostile.files?.(seed.fileName) ?? {})) {
        await writeFile(join(root!, seed.dirName, f), body);
      }
      try {
        const { findingsText } = (await runScan(request, seed.dirName))!;
        expect(findingsText, 'finding for the seeded file despite the suppression').toContain(seed.fileName);
      } finally {
        await seed.cleanup();
      }
    });
  }

  // SEC-09 regression: a failed scan exposes only a short error class, never daemon/scanner detail or host paths.
  // A mode-000 dir passes the api's path check (stat only) but the worker can't open it.
  test('TC-45 a failed scan reports an error class, not internals', async ({ request }) => {
    const dirName = `qa-locked-${rand()}`;
    await mkdir(join(root!, dirName), { mode: 0o000 });
    try {
      const created = await request.post('/v1/scans', { data: { path: posix.join(rootInApp, dirName) } });
      expect(created.status()).toBe(202);
      const { id } = await created.json();
      let scan: { status?: string; error?: string | null } = {};
      await expect.poll(async () => {
        scan = await (await request.get(`/v1/scans/${id}`)).json();
        return scan.status;
      }, { timeout: 30_000 }).toBe('failed');
      expect(scan.error).toMatch(/^[a-z_]+$/);
      expect(['path_rejected', 'sandbox_error', 'scanner_failed', 'timeout', 'internal_error', 'interrupted']).toContain(scan.error);
    } finally {
      await rm(join(root!, dirName), { recursive: true, force: true });
    }
  });

  // BUG-04 / SEC-01 regression: text/plain is a CORS "simple" request, so any web page the operator visits could
  // POST it without a preflight.
  test('TC-37 POST /v1/scans refuses a non-JSON Content-Type (415)', async ({ request }) => {
    const dirName = `qa-ct-${rand()}`;
    await mkdir(join(root!, dirName));
    try {
      const res = await request.post('/v1/scans', {
        headers: { 'Content-Type': 'text/plain' },
        data: JSON.stringify({ path: posix.join(rootInApp, dirName) }),
      });
      expect(res.status()).toBe(415);
    } finally {
      await rm(join(root!, dirName), { recursive: true, force: true });
    }
  });
});
