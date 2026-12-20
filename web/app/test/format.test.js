// Unit tests of format.js. Run: npm test (node's own runner, no extra dependency).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { pkg, assetOf } from '../src/format.js'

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
  assert.equal(memo.size, new Set(findings.map((f) => f.asset)).size)
})

test('timing: 5,000 scans x 10,000 findings through one memo (printed, not asserted)', () => {
  const scans = scansOf(5000), findings = findingsOf(10000), memo = new Map()
  const t = performance.now()
  for (const f of findings) assetOf(f, scans, memo)
  console.log(`assetOf, 5,000 scans x 10,000 findings, one memo: ${(performance.now() - t).toFixed(0)} ms`)
})
