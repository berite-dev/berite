import { test, expect, request as pw, type APIRequestContext } from '@playwright/test';
import { mkdir, rm, writeFile } from 'node:fs/promises';
import { join, posix } from 'node:path';
import { rand } from '../helpers';

// Scanner round 1 (D23, D28): SBOM + SARIF export routes and the cross-scanner dedupe, black-box.
// Schema validation (CycloneDX strict, SARIF 2.1.0) and the raw-report dedupe oracle run outside this suite:
// docs/qa/scanners-r1.md "How it was tested". These tests pin the contract and the invariants.
const root = process.env.BERITE_SCAN_ROOT;
const rootInApp = process.env.BERITE_SCAN_ROOT_IN_APP ?? root ?? '/nonexistent-scan-root';
const ROUTES = ['sbom', 'sarif'] as const;
const CTYPE = { sbom: 'application/vnd.cyclonedx+json', sarif: 'application/sarif+json' };

type Source = { scanner: string; rule_id: string };
type Finding = { kind: string; asset: string; purl: string | null; rule_id: string; severity: string; fingerprint?: string; sources: Source[] };
type SarifResult = {
  ruleId: string;
  level: string;
  partialFingerprints?: Record<string, string>;
  properties: { sources: { scanner: string; version: string; ruleId: string }[] };
};
const LEVEL: Record<string, string> = { critical: 'error', high: 'error', medium: 'warning' };

test('TC-53 SBOM/SARIF routes: 401 without a valid token, 404 for unknown or malformed ids', async ({ baseURL, request }) => {
  for (const r of ROUTES) {
    for (const auth of [undefined, 'Bearer wrong', 'Basic cWE6cWE=']) {
      const anon = await pw.newContext({ baseURL, extraHTTPHeaders: auth ? { Authorization: auth } : {} });
      const res = await anon.get(`/v1/scans/1/${r}`);
      expect(res.status(), `${r} auth=${auth}`).toBe(401);
      await anon.dispose();
    }
    for (const id of ['999999999', '0', '-1', 'abc', '1e3', '9223372036854775808']) {
      const res = await request.get(`/v1/scans/${id}/${r}`);
      expect(res.status(), `${r} id=${id}`).toBe(404);
    }
  }
});

test.describe('scanner round 1 on a seeded multi-ecosystem repo', () => {
  test.skip(!root, 'set BERITE_SCAN_ROOT (and BERITE_SCAN_ROOT_IN_APP if the app runs in Docker)');
  test.describe.configure({ mode: 'serial', timeout: 300_000 });

  const dirName = `qa-r1-${rand()}`;
  let scan: Record<string, unknown>;
  let findings: Finding[];

  test.beforeAll(async ({ request }) => {
    // Known-vulnerable pins in 3 ecosystems, written at test time (npm lockfile v3, pip requirements, go.mod).
    const dir = join(root!, dirName);
    await mkdir(dir);
    const npm: Record<string, string> = { lodash: '4.17.15', minimist: '1.2.5' };
    const packages: Record<string, unknown> = { '': { name: 'qa', version: '1.0.0', dependencies: npm } };
    for (const [n, v] of Object.entries(npm)) packages[`node_modules/${n}`] = { version: v };
    await writeFile(join(dir, 'package-lock.json'), JSON.stringify({ name: 'qa', version: '1.0.0', lockfileVersion: 3, packages }));
    await writeFile(join(dir, 'requirements.txt'), 'pyyaml==5.3\njinja2==2.10\n');
    await writeFile(join(dir, 'go.mod'), 'module example.com/qa\n\ngo 1.20\n\nrequire golang.org/x/text v0.3.5\n');
    scan = await runScan(request, dirName);
    const res = await request.get('/v1/findings?limit=1000');
    expect(res.status()).toBe(200);
    findings = ((await res.json()).findings as Finding[]).filter((f) => f.asset === posix.join(rootInApp, dirName));
  });
  test.afterAll(() => rm(join(root!, dirName), { recursive: true, force: true }));

  test('TC-54 one finding per vuln: both matchers on one row, no in-tool or missed merges', async () => {
    expect(scan.status).toBe('done');
    const deps = findings.filter((f) => f.kind === 'dependency');
    for (const eco of ['pkg:npm/', 'pkg:pypi/', 'pkg:golang/']) {
      expect(deps.filter((f) => f.purl?.startsWith(eco) && f.sources.length === 2).length, `${eco} with 2 sources`).toBeGreaterThan(0);
    }
    for (const f of deps) {
      const scanners = f.sources.map((s) => s.scanner);
      expect(new Set(scanners).size, `${f.rule_id}: one source row per scanner`).toBe(scanners.length);
      expect(scanners.every((s) => s === 'grype' || s === 'osv-scanner')).toBe(true);
    }
    // A missed merge shows up as the same scanner id on two rows of the same package.
    const seen = new Map<string, string>();
    for (const f of deps) for (const s of f.sources) {
      const k = `${f.purl?.split('@')[0]}|${s.scanner}|${s.rule_id}`;
      expect(seen.get(k), `${k} on two findings`).toBeUndefined();
      seen.set(k, f.rule_id);
    }
    const sources = deps.reduce((n, f) => n + f.sources.length, 0);
    expect(Number(scan.findings)).toBe(findings.length);
    expect(Number(scan.raw_findings)).toBeGreaterThanOrEqual(sources);
    expect(Number(scan.dup_ratio)).toBeCloseTo(Number(scan.raw_findings) / Number(scan.findings), 1);
  });

  test('TC-55 GET /v1/scans/{id}/sbom: CycloneDX >= 1.5 from Syft with the seeded packages', async ({ request }) => {
    const res = await request.get(`/v1/scans/${scan.id}/sbom`);
    expect(res.status()).toBe(200);
    expect(res.headers()['content-type']).toBe(CTYPE.sbom);
    const text = await res.text();
    expect(text).not.toContain(root!); // no host paths
    const bom = JSON.parse(text);
    expect(bom.bomFormat).toBe('CycloneDX');
    const [maj, min] = String(bom.specVersion).split('.').map(Number);
    expect(maj > 1 || (maj === 1 && min >= 5), `specVersion ${bom.specVersion}`).toBe(true);
    expect(bom.serialNumber).toMatch(/^urn:uuid:[0-9a-f-]{36}$/);
    expect(JSON.stringify(bom.metadata.tools)).toContain('syft');
    const purls = (bom.components as { purl?: string }[]).map((c) => c.purl);
    for (const p of ['pkg:npm/lodash@4.17.15', 'pkg:pypi/pyyaml@5.3', 'pkg:golang/golang.org/x/text@v0.3.5']) {
      expect(purls, p).toContain(p);
    }
  });

  test('TC-56 GET /v1/scans/{id}/sarif: SARIF 2.1.0, one Berite run, one result per deduped finding with its sources (D32)', async ({ request }) => {
    const res = await request.get(`/v1/scans/${scan.id}/sarif`);
    expect(res.status()).toBe(200);
    expect(res.headers()['content-type']).toBe(CTYPE.sarif);
    const sarif = await res.json();
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs).toHaveLength(1); // BUG-07: per-scanner runs made DefectDojo import every finding twice
    const meta = await (await request.get('/v1/meta')).json();
    const run = sarif.runs[0] as { tool: { driver: Record<string, string> }; results: SarifResult[] };
    expect(run.tool.driver).toEqual({ name: 'Berite', version: meta.version, informationUri: meta.source });
    expect(run.results).toHaveLength(Number(scan.findings));
    const byFp = new Map(findings.map((f) => [f.fingerprint, f]));
    const order = ['gitleaks', 'grype', 'osv-scanner'];
    const seen = new Set<string>();
    for (const r of run.results) {
      // The fixture has no secrets, so every result is keyed (unkeyed secrets omit it, SEC-02).
      const fp = r.partialFingerprints?.['beriteFingerprint/v1'];
      expect(fp, `${r.ruleId} fingerprint`).toBeTruthy();
      expect(seen.has(fp!), `${fp} repeated`).toBe(false);
      seen.add(fp!);
      const f = byFp.get(fp)!;
      expect(f, `${r.ruleId}: fingerprint matches a finding`).toBeDefined();
      expect(r.ruleId).toBe(f.rule_id); // canonical id, not a scanner's
      expect(r.level, `${r.ruleId} ${f.severity}`).toBe(LEVEL[f.severity] ?? 'note');
      const src = r.properties.sources;
      expect(src.map((s) => s.scanner), `${r.ruleId} sources order`).toEqual(order.filter((n) => src.some((s) => s.scanner === n)));
      expect(src.every((s) => s.version), `${r.ruleId} source versions`).toBe(true);
      const native = (fs: { scanner: string; id: string }[]) => fs.map((s) => `${s.scanner}|${s.id}`).sort();
      expect(native(src.map((s) => ({ scanner: s.scanner, id: s.ruleId }))), `${r.ruleId} native ids`)
        .toEqual(native(f.sources.map((s) => ({ scanner: s.scanner, id: s.rule_id }))));
    }
    // Seeded deps: every match comes from both dependency scanners (qa-r1-multi: 92/92).
    expect(run.results.every((r) => r.properties.sources.map((s) => s.scanner).join() === 'grype,osv-scanner')).toBe(true);
  });
});

async function runScan(request: APIRequestContext, dirName: string) {
  const created = await request.post('/v1/scans', { data: { path: posix.join(rootInApp, dirName) } });
  expect([200, 201, 202]).toContain(created.status());
  const { id } = await created.json();
  let body: Record<string, unknown> = {};
  await expect
    .poll(async () => {
      body = await (await request.get(`/v1/scans/${id}`)).json();
      return body.status;
    }, { timeout: 240_000, intervals: [1000, 2000] })
    .toMatch(/^(done|failed)$/);
  return body;
}
