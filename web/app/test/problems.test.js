// Unit tests of the problems list's own rules. Run: npm test
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { packageUrl, problemFacts, tally } from '../src/format.js'
import { labelled, placeFilters } from '../src/problems.js'

const q = { status: 'open', kind: '', reachable: '', kev: '', via: '' }

test('placeFilters: "unknown" reachability means packages only, and never reaches the API with another kind', () => {
  assert.equal(placeFilters(q), 'status=open')
  assert.equal(placeFilters({ ...q, reachable: 'unknown' }), 'status=open&kind=dependency&reachable=unknown')
  assert.equal(placeFilters({ ...q, reachable: 'unknown', kind: 'dependency' }), 'status=open&kind=dependency&reachable=unknown')
  assert.equal(placeFilters({ ...q, reachable: 'unknown', kind: 'secret' }), 'status=open&kind=secret&reachable=true') // a secret has no verdict: no rows
})

test('placeFilters: a pull request\'s # is escaped, and a cloud account goes with its asset', () => {
  assert.equal(placeFilters(q, { asset: 'https://github.com/acme/shop#pr/7', account: null }), 'status=open&asset=https%3A%2F%2Fgithub.com%2Facme%2Fshop%23pr%2F7')
  assert.equal(placeFilters({ ...q, kev: 'true', via: 'mcp', scan: '4' }, { asset: 'aws', account: '0' }), 'status=open&scan=4&kev=true&via=mcp&asset=aws&account=0')
})

test('labelled: two assets with one label show their paths and keep the label, so a saved link still finds one', () => {
  const list = labelled([{ asset: '/a/shop' }, { asset: '/b/shop' }, { asset: 'kubernetes', account: 'demo' }], [{ path: '/a/shop' }, { path: '/b/shop' }])
  assert.equal(new Set(list.map((a) => a.label)).size, 3)
  assert.equal(list[2].label, 'Kubernetes · demo')
})

const row = { kind: 'dependency', title: 'openssl', places: 22, rules: 11, fixable: 9, open: 22, ignored: 0, fixed: 0, kev: true, epss: 0.91, reachable: 0, not_reachable: 0,
  fixed_in: [], place: { rule_id: 'CVE-2026-10001', purl: 'pkg:deb/debian/openssl@3.0.15?arch=amd64' } }
const facts = (g, ...rest) => problemFacts({ ...row, ...g }, ...rest).map(([t]) => t.replaceAll('\u00a0', ' '))

test('problemFacts: a package\'s facts in the order of the row', () => {
  assert.deepEqual(facts({}), ['dependency', 'Known exploited', 'EPSS 91%', '11 vulnerabilities', 'fix for 9'])
  assert.deepEqual(facts({}, 'open', true)[1], 'pkg:deb/debian/openssl')
  assert.ok(facts({ fixable: 11 }).includes('fix for all'))
  assert.ok(facts({ fixable: 0 }).includes('No fix known yet'))
  assert.ok(facts({ reachable: 1, places: 3 }).includes('Reachable in 1 of 3'))
  assert.ok(facts({ not_reachable: 22 }).includes('Not reachable'))
  assert.ok(!facts({ not_reachable: 21 }).includes('Not reachable')) // one place without a verdict: not said
})

test('problemFacts: ignored places always show; another status shows them all', () => {
  assert.equal(facts({ open: 3, places: 3, ignored: 17 }).at(-1), '17 ignored')
  assert.equal(facts({ open: 3, places: 20, ignored: 17 }, 'all').at(-1), '3 open, 17 ignored')
  assert.equal(tally({ open: 0, ignored: 1200, fixed: 5 }), '1,200 ignored, 5 fixed')
})

test('packageUrl drops the version and the qualifiers, keeps a scope, and shows a hidden character', () => {
  assert.equal(packageUrl('pkg:npm/%40acme/pad@1.0.2'), 'pkg:npm/%40acme/pad')
  assert.equal(packageUrl('pkg:npm/@acme/pad'), 'pkg:npm/@acme/pad')
  assert.equal(packageUrl('pkg:npm/a\u202eb@1'), 'pkg:npm/a\\u{202E}b')
  assert.equal(packageUrl(null), '')
})
