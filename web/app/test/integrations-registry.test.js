// The container registry on the Integrations page: its state from GET /v1/registry, and the settings its steps name.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { INTEGRATIONS, readStates } from '../src/integrations.js'

const START = '2026-12-20T08:00:00.000001Z', BEFORE = '2026-12-20T07:59:59Z', AFTER = '2026-12-20T08:00:01Z', LATER = '2026-12-20T09:00:00Z'
// a line and its last scan: [time, error class, message]; no time: never scanned, no class: done
const line = ([at = null, error = null, message = null] = [], n) => ({ image: `registry.example.com/tools/app-${n}:stable`, scan_id: at && n + 1, status: at && (error ? 'failed' : 'done'), error, message, finished_at: at })
const registry = (scans, { login_set = true, worker = 'running', ...answers } = {}) => readStates({ errors: {},
  repos: { repos: [], worker, providers: [{ name: 'github', host: 'github.com', token_set: false, since: START }] },
  registry: { host: 'registry.example.com', login_set, lines: scans.map(line) }, ...answers }).find((i) => i.id === 'registry')
const says = (i) => [i.state, i.fact]
const fact = (i, name) => i.facts.find(([k]) => k === name)?.[1]

test('not set up, no image, no login, no worker', () => {
  assert.equal(registry([], { registry: { host: null, lines: [], login_set: null } }).state, 'off')
  const none = registry([])
  assert.deepEqual([...says(none), none.fix], ['attention', 'no image listed', { env: ['BERITE_SCAN_REGISTRY_IMAGES'] }])
  const login = registry([[]], { login_set: false })
  assert.deepEqual([...says(login), login.fix.env], ['attention', 'no login', ['BERITE_SCAN_REGISTRY_USER', 'BERITE_SCAN_REGISTRY_PASSWORD']])
  assert.deepEqual(says(registry([[]], { login_set: null })), ['unchecked', 'no worker has reported yet'])
})

test('never checked: a login that is set proves nothing', () => {
  const i = registry([[], []])
  assert.deepEqual([...says(i), i.why, fact(i, 'Login')], ['unchecked', 'login set', 'Login set. Berite can’t check it before the first scan.', 'Set'])
  // these scans failed for a reason of Berite's own, so nobody asked the registry or nobody knows what it said
  for (const error of ['vulndb_stale', 'sandbox_error', 'timeout', 'interrupted']) assert.deepEqual(says(registry([[AFTER, error]])), ['unchecked', 'login set'], error)
})

test('worked: a scan got in since the last start', () => {
  const i = registry([[AFTER], []])
  assert.deepEqual([...says(i), i.why], ['connected', '2 images', 'The registry let the last scan in.'])
  assert.match(fact(i, 'Last scan'), /^tools\/app-0:stable, 2026-12-20 /)
  // an image it may see but Berite can't use: the registry let it in all the same
  for (const error of ['image_missing', 'image_too_large', 'image_unsupported']) {
    const refused = registry([[AFTER, error], [AFTER]])
    assert.equal(refused.state, 'connected', error)
    assert.equal(fact(refused, 'Images'), '2, the last scan of 1 failed')
  }
  for (const worker of ['starting', 'stopped']) assert.equal(registry([[AFTER]], { worker }).state, 'unchecked', worker)
  assert.equal(registry([[AFTER]], { repos: undefined }).state, 'unknown', 'no time of the start')
})

test('login refused: the login to change, what the registry said, and no other image hides it', () => {
  const i = registry([[AFTER, 'registry_auth', 'HTTP 401']])
  assert.deepEqual([...says(i), i.message, i.next, fact(i, 'Login')], ['attention', 'login not accepted', 'HTTP 401', undefined, 'Set, not accepted'])
  assert.deepEqual(i.fix.env, ['BERITE_SCAN_REGISTRY_USER', 'BERITE_SCAN_REGISTRY_PASSWORD'])
  // a login can lack one project, or the permission that only a pattern needs
  const hidden = registry([[LATER], [AFTER, 'registry_auth']])
  assert.deepEqual(says(hidden), ['attention', 'login not accepted'])
  assert.match(fact(hidden, 'Last scan failed'), /^tools\/app-1:stable, /)
  assert.deepEqual(says(registry([[LATER], [AFTER, 'registry_not_configured']])), ['attention', 'the last scan failed'])
})

test('not reachable: the newest scan counts, as the address is the same for every image', () => {
  const i = registry([[AFTER], [LATER, 'registry_unreachable']])
  assert.deepEqual([...says(i), i.fix], ['attention', 'not reachable', { env: ['BERITE_SCAN_REGISTRY_URL', 'BERITE_SCAN_REGISTRY_STORAGE_URL'] }])
  assert.equal(registry([[LATER], [AFTER, 'registry_unreachable']]).state, 'connected')
  const cert = registry([[AFTER, 'registry_cert']])
  assert.deepEqual([...says(cert), cert.fix], ['attention', 'certificate not trusted', { env: ['BERITE_SCAN_REGISTRY_CA_FILE'] }])
})

test('settings changed since: what worked before the last start is not checked, what failed stays and says what comes next', () => {
  const i = registry([[BEFORE]])
  assert.equal(i.state, 'unchecked')
  assert.match(i.why, /^Worked on 20 Dec.*\. Berite has restarted since, so today’s settings aren’t checked yet\.$/)
  assert.equal(i.next, 'The next scan checks them.')
  const failed = registry([[BEFORE, 'registry_auth']])
  assert.deepEqual([failed.state, failed.next], ['attention', 'Berite has restarted since then. The next scan shows whether it works.'])
  assert.equal(registry([[BEFORE, 'registry_auth'], [AFTER]]).state, 'connected', 'the new login works; the other image is scanned again later')
})

test('the settings and examples in the registry’s notes are those of its docs page', () => {
  const page = readFileSync(new URL('../../../docs/use/registries.md', import.meta.url), 'utf8'), { env, notes } = INTEGRATIONS.find((i) => i.id === 'registry')
  const named = [...env, ...Object.values(notes).flatMap((n) => n.split('`').filter((_, m) => m % 2))]
  assert.deepEqual(named.filter((n) => !page.includes(n)), [])
})
