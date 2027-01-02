// Unit tests of format.js. Run: npm test (node's own runner, no extra dependency).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { pkg, assetOf, vmFindings, vmText, sbomText, sbomType } from '../src/format.js'

test('pkg decodes a purl, and shows a malformed or non-UTF-8 escape as stored instead of throwing', () => {
  assert.equal(pkg('pkg:npm/%40scope/name@1.2.3?x=y'), '@scope/name@1.2.3')
  assert.equal(pkg('pkg:npm/lodash@4.17.15%E0%A4%A'), 'lodash@4.17.15%E0%A4%A')
  assert.equal(pkg('pkg:npm/lodash%ZZ@4.17.15'), 'lodash%ZZ@4.17.15')
  assert.equal(pkg('pkg:npm/x@1%E0'), 'x@1%E0')
  assert.equal(pkg(null), '')
})

const repo = (i) => `https://github.com/acme/app${i}`
const scansOf = (n) => Array.from({ length: n }, (_, i) => (i % 2 ? { repo: repo(i % 50) } : { path: `svc${i % 50}` }))
const findingsOf = (n) => Array.from({ length: n }, (_, i) => ({ kind: 'sast',
  asset: [repo(i % 50), `${repo(i % 50)}#pr/${i % 7}`, `${repo(i % 50)}@main`, `/scans/svc${i % 50}`, '/elsewhere'][i % 5] }))

test('assetOf with a shared memo labels each asset once, with the same labels as without it', () => {
  const scans = [...scansOf(200), { repo: 'https://gitlab.com/acme/app1' }]
  const findings = findingsOf(1000)
  const memo = new Map()
  assert.deepEqual(findings.map((f) => assetOf(f, scans, memo)), findings.map((f) => assetOf(f, scans)))
  assert.equal(memo.size, new Set(findings.map((f) => f.asset)).size)
  assert.equal(memo.get(`${repo(1)}#pr/3`), 'acme/app1 #3 ·\u00a0GitHub')
  assert.equal(memo.get('/scans/svc8'), 'svc8')
  // a cloud or SBOM finding's label doesn't come from the scans, so it never takes a memo slot
  assert.equal(assetOf({ kind: 'cloud', asset: 'aws', account: '0' }, scans, memo), 'AWS · 0')
  assert.equal(assetOf({ kind: 'dependency', asset: 'sbom://shop' }, scans, memo), 'shop (SBOM)')
  assert.equal(assetOf({ kind: 'dependency', asset: 'vm://web-1' }, scans, memo), 'web-1 (VM)')
  assert.deepEqual([{}, { low: 3 }, { critical: 1, high: 2000, medium: 4 }].map(vmFindings), ['None', '3 in all', '1 critical, 2,000 high, 2,005 in all'])
  assert.equal(vmText({ os: 'debian 12', kernel: '6.1.0', packages: 1 }), 'debian 12, kernel 6.1.0, 1 package')
  assert.equal(vmText({ os: 'Microsoft Windows Server 2022', kernel: '10.0.20348.587', packages: 3, windows: {} }), 'Microsoft Windows Server 2022, version 10.0.20348.587, 3 updates')
  assert.equal(memo.size, new Set(findings.map((f) => f.asset)).size)
})

test('sbomType: the file name decides, else the first row; what is no table goes as JSON', () => {
  const CDX = 'application/vnd.cyclonedx+json', SPDX = 'application/spdx+json', CSV = 'text/csv'
  assert.equal(sbomType('{"bomFormat":"CycloneDX"}', 'a.csv'), CSV)
  assert.equal(sbomType('name,version\n', 'A.Csv'), CSV)
  assert.equal(sbomType('name,version\n', 'a.json'), CDX)
  for (const head of ['name', 'name\nlodash', '\uFEFFname;version\r\n', 'version,"Name" ,x\n', '\nname,purl\n']) assert.equal(sbomType(head, 'list.txt'), CSV, head)
  for (const head of ['', '{"required":["a","name","b"]}', ' {\n"name",\n', 'product,version\nname,1\n', 'filename,version\n', '<bom><component name="a"/></bom>', 'SPDXVersion: SPDX-2.3\nDocumentName: name\n']) assert.equal(sbomType(head, 'sbom'), CDX, head)
  assert.equal(sbomType('{"spdxVersion":"SPDX-2.3","comment":"bomFormat"}', 'sbom.spdx.json'), SPDX)
  assert.equal(sbomType('{"spdxVersion":"SPDX-2.3"}'), SPDX)
})

test('sbomText: a CSV has no version to show', () => {
  const sbom = { product: 'shop-api', version: '', components: 6, without_purl: 1 }
  assert.equal(sbomText({ ...sbom, format: 'CSV' }), 'shop-api · CSV · 6 components (1 without a package URL, not checked)')
  assert.equal(sbomText({ ...sbom, version: '2.4', format: 'CycloneDX', spec_version: '1.6', without_purl: 0 }), 'shop-api 2.4 · CycloneDX 1.6 · 6 components')
})

test('timing: 5,000 scans x 10,000 findings through one memo (printed, not asserted)', () => {
  const scans = scansOf(5000), findings = findingsOf(10000), memo = new Map()
  const t = performance.now()
  for (const f of findings) assetOf(f, scans, memo)
  console.log(`assetOf, 5,000 scans x 10,000 findings, one memo: ${(performance.now() - t).toFixed(0)} ms`)
})
