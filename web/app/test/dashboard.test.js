// Unit tests of the dashboard's sentences and numbers: one and many, none, and not known against 0. Run: npm test
import { mock, test } from 'node:test'
import assert from 'node:assert/strict'
import { ageText, at, chart, checks, dayWords, needs, openNote, openSay, places, runs, scansSay, shares, steps, sumUp, titleText, totals, trendNote, trendSay, worstSay } from '../src/dashboard.js'
import { ERRORS, failText } from '../src/format.js'
import { byName } from '../src/problems.js'

process.env.TZ = 'Europe/Istanbul'
const NOW = Date.parse('2026-12-29T04:42:00Z') // 07:42
mock.timers.enable({ apis: ['Date'], now: NOW }) // a date of another year is shown with it
const ago = (hours) => new Date(NOW - hours * 3_600_000).toISOString()
const text = (parts) => parts.map((p) => p.text ?? p).join('')
const RUNS = { state: 'running', seen_at: ago(0) }, STOPPED = { state: 'stopped', seen_at: ago(9.5) }
const DATA = (hours) => ({ updated_at: ago(hours), max_age_seconds: 172800 })
const FINE = { worker: RUNS, vulndb: DATA(3), kev: { total: 0, top: [] }, failed: { total: 0, stale: 0, scans: [] } }
const INTS = (...bad) => ({ bad: bad.map((name) => ({ id: name.toLowerCase(), name, fact: 'login not accepted' })), connected: 6, unchecked: 1, lost: false })
const kev = (total) => ({ total, top: Array.from({ length: Math.min(3, total) }, (_, i) => ({ id: i + 1, title: `lib-${i + 1}` })) })
const failed = (total, stale = 0) => ({ total, stale, scans: Array.from({ length: Math.min(3, total) }, (_, i) => ({ id: i + 1, path: `shop-${i + 1}`, status: 'failed', error: stale > i ? 'vulndb_stale' : 'timeout' })) })
const row = (d, id, ints = INTS()) => { const c = checks(d, ints, NOW).find((x) => x.id === id); return [c.state, ...c.lines.map(text)] }

test('time: today only the hour, else the day; an age in hours up to three days, so 50 hours don’t read as the limit of 48', () => {
  assert.equal(at('2026-12-29T03:52:00Z', NOW), '06:52')
  assert.equal(at('2026-12-28T20:59:00Z', NOW), '28 Dec, 23:59')
  assert.equal(at('2026-12-28T21:00:00Z', NOW), '00:00') // midnight in Istanbul
  assert.deepEqual([-60, 0, 3599, 3600, 7200, 172800, 180000, 259199, 259200, 864000].map(ageText), ['less than an hour', 'less than an hour', 'less than an hour', '1 hour', '2 hours', '48 hours', '50 hours', '71 hours', '3 days', '10 days'])
  assert.match(titleText({ scans: { any: true, last_done_at: ago(1) } }, NOW), /^Tuesday,? 29 December, 07:42\. The last successful scan finished at 06:42\.$/)
  assert.match(titleText({ scans: { any: true, last_done_at: ago(24) } }, NOW), / finished on 28 Dec, 07:42\.$/)
  assert.match(titleText({ scans: { any: true, last_done_at: null } }, NOW), /\. No scan has worked yet\.$/)
  for (const d of [{}, { scans: null }, { scans: { any: false, last_done_at: null } }, { scans: { any: true } }]) assert.match(titleText(d, NOW), /07:42$/)
})

test('needs: each thing by its name, with "needs" for one and "need" for more; what stops every scan comes alone', () => {
  const say = (d, ints = INTS()) => text(needs({ ...FINE, ...d }, ints, NOW))
  assert.equal(say({}), 'Nothing needs you.')
  assert.equal(say({ kev: kev(1) }), '1 known exploited problem needs you.')
  assert.equal(say({ kev: kev(2) }), '2 known exploited problems need you.')
  assert.equal(say({ failed: failed(1) }), '1 failed scan needs you.')
  assert.equal(say({}, INTS('GitLab')), 'GitLab needs you.')
  assert.equal(say({}, INTS('GitLab', 'AWS')), '2 integrations need you.')
  assert.equal(say({ kev: kev(1), failed: failed(1) }), '1 known exploited problem and 1 failed scan need you.')
  assert.equal(say({ kev: kev(1200), failed: failed(14) }, INTS('GitLab')), '1,200 known exploited problems, 14 failed scans and GitLab need you.')
  assert.equal(say({ worker: STOPPED, kev: kev(2) }, INTS('GitLab')), 'The worker isn’t running, so nothing is scanned.')
  assert.equal(say({ vulndb: DATA(49), failed: failed(9, 9) }), 'The vulnerability data is too old, so scans fail.')
  assert.equal(say({ vulndb: DATA(48) }), 'Nothing needs you.')
})

test('needs: what isn’t known is never "nothing"', () => {
  for (const d of [{ worker: null }, { worker: { state: 'starting' } }, { vulndb: null }, { vulndb: { updated_at: null, max_age_seconds: null } }, { kev: null }, { failed: null }]) {
    assert.equal(text(needs({ ...FINE, ...d }, INTS(), NOW)), 'Nothing needs you, as far as Berite knows.', JSON.stringify(d))
  }
  for (const ints of [null, { ...INTS(), lost: true }]) assert.equal(text(needs(FINE, ints, NOW)), 'Nothing needs you, as far as Berite knows.')
  assert.equal(text(needs({ ...FINE, kev: null, failed: failed(1) }, INTS(), NOW)), '1 failed scan needs you.')
  // the worker reports a limit but no date: it looked, and there is no data a scan could use
  const missing = { ...FINE, vulndb: { updated_at: null, max_age_seconds: 172800 } }
  assert.equal(text(needs(missing, INTS(), NOW)), 'The vulnerability data is missing, so scans fail.')
  assert.deepEqual(row(missing, 'data'), ['attention', 'Missing, so scans fail. Get it: docker compose run --rm dbupdate'])
  assert.deepEqual(row({ ...FINE, kev: { total: 0, top: [] }, scans: { any: true, running: 1, queued: 0, last_done_at: null, latest: [] } }, 'kev'), ['unknown', 'Not known: no scan has worked yet'])
})

test('commands: kubectl with the Helm chart, docker compose without it or when the answer doesn’t say', () => {
  const said = (d) => [row({ ...d, worker: STOPPED }, 'worker')[1], row({ ...FINE, ...d, vulndb: DATA(75) }, 'data')[1], ...steps({ ...d, worker: STOPPED }, NOW).map((s) => s.code ?? '')].join('\n')
  assert.equal(said({ sandbox: 'kubernetes' }).match(/kubectl -n berite /g).length, 4)
  assert.doesNotMatch(said({ sandbox: 'kubernetes' }), /docker/)
  for (const d of [{}, { sandbox: 'docker' }]) assert.doesNotMatch(said(d), /kubectl/)
  for (const [sandbox, path] of [['kubernetes', '/docs/run/helm/'], ['docker', '/docs/run/']]) {
    for (const d of [{ worker: STOPPED }, { vulndb: DATA(75) }]) assert.match(needs({ ...FINE, ...d, sandbox }, INTS(), NOW)[0].href, new RegExp(`^${path}(troubleshooting|vulnerability-data)/`))
  }
})

test('checks: always five in one order; fine, needs you and not known, each in its own words', () => {
  for (const d of [FINE, {}, { ...FINE, worker: STOPPED }]) assert.deepEqual(checks(d, INTS(), NOW).map((c) => c.id), ['worker', 'data', 'kev', 'failed', 'ints'])
  assert.deepEqual(row(FINE, 'worker'), ['connected', 'Running'])
  assert.deepEqual(row({ worker: STOPPED }, 'worker'), ['attention', 'No sign of life since 28 Dec, 22:12. Its log says why: docker compose logs worker'])
  assert.deepEqual(row({ worker: { state: 'stopped', seen_at: null } }, 'worker'), ['attention', 'No sign of life yet. Its log says why: docker compose logs worker'])
  assert.deepEqual(row({ worker: { state: 'starting', seen_at: null } }, 'worker')[0], 'unknown')
  assert.deepEqual(row({}, 'worker'), ['unknown', 'Not known'])
  assert.deepEqual(row(FINE, 'data'), ['connected', '3 hours old'])
  assert.deepEqual(row({ ...FINE, vulndb: DATA(0.5) }, 'data'), ['connected', 'Less than an hour old'])
  assert.deepEqual(row({ ...FINE, vulndb: DATA(75) }, 'data'), ['attention', '3 days old, the limit is 48 hours. Update it: docker compose run --rm dbupdate'])
  assert.deepEqual(row({}, 'data'), ['unknown', 'Age not known: the worker reports it'])
  // a stopped worker can't say whether old data was updated since; fresh data stays fresh
  assert.equal(row({ ...FINE, worker: STOPPED, vulndb: DATA(75) }, 'data')[0], 'unknown')
  assert.deepEqual(row({ ...FINE, worker: STOPPED }, 'data'), ['connected', '3 hours old'])
  assert.deepEqual(row({ kev: kev(0) }, 'kev'), ['connected', 'None open'])
  assert.deepEqual(row({ kev: { total: null } }, 'kev'), ['unknown', 'Not known'])
  assert.deepEqual(row({ kev: kev(2) }, 'kev'), ['attention', 'lib-1, lib-2'])
  assert.deepEqual(row({ kev: kev(1003) }, 'kev'), ['attention', 'lib-1, lib-2, lib-3, 1,000 more'])
  assert.deepEqual(row({ failed: failed(0) }, 'failed'), ['connected', 'None in 30 days'])
  assert.deepEqual(row({}, 'failed'), ['unknown', 'Not known'])
  assert.deepEqual(row({ failed: failed(4) }, 'failed'), ['attention', 'shop-1 ran past its time limit', 'shop-2 ran past its time limit', 'shop-3 ran past its time limit', '1 more'])
})

test('checks: "all because of the old data" only when every failed scan says so and the data is still old', () => {
  const old = { ...FINE, vulndb: DATA(75) }
  assert.deepEqual(row({ ...old, failed: failed(9, 9) }, 'failed'), ['attention', '9, all because of the old data'])
  assert.deepEqual(row({ ...old, failed: failed(1, 1) }, 'failed'), ['attention', '1, because of the old data'])
  assert.deepEqual(row({ ...old, failed: failed(2, 1) }, 'failed'), ['attention', 'shop-1 vulnerability data too old', 'shop-2 ran past its time limit'])
  assert.deepEqual(row({ ...FINE, failed: failed(1, 1) }, 'failed'), ['attention', 'shop-1 vulnerability data too old'])
})

test('checks: the integrations by what the menu has read', () => {
  const is = (ints, d = FINE) => row(d, 'ints', ints)
  assert.deepEqual(is(null), ['reading'])
  assert.deepEqual(is(INTS()), ['connected', '6 connected, 1 not checked'])
  assert.deepEqual(is({ ...INTS(), unchecked: 0 }), ['connected', '6 connected'])
  assert.deepEqual(is({ ...INTS(), connected: 0 }), ['connected', '1 not checked'])
  assert.deepEqual(is({ ...INTS(), connected: 0, unchecked: 0 }), ['off', 'None set up'])
  assert.deepEqual(is(INTS('A', 'B', 'C', 'D', 'E')), ['attention', ...['A', 'B', 'C'].map((n) => `${n} login not accepted`), '2 more'])
  assert.deepEqual(is({ ...INTS(), lost: true }), ['unknown', 'Not known: some of them didn’t load'])
  assert.deepEqual(is(INTS(), { ...FINE, worker: STOPPED }), ['unknown', 'Not known: the worker checks them'])
  assert.equal(is(INTS('GitLab'), { ...FINE, worker: STOPPED })[0], 'attention') // the menu shows it too
  const states = ['attention', 'connected', 'connected', 'unchecked', 'unknown', 'off'].map((state) => ({ state }))
  assert.deepEqual(sumUp(states, false), { bad: [{ state: 'attention' }], connected: 2, unchecked: 2, lost: false })
  assert.equal(sumUp(null, false), null)
})

test('open: one, many, all, none and not known; no scan that worked is not "no problem"', () => {
  const say = (total, critical, scans = { any: true, last_done_at: ago(1) }) => text(openSay({ open: { total, severity: critical === undefined ? null : { critical } }, scans }))
  assert.equal(say(214, 7), '214 problems are open, 7 of them critical.')
  assert.equal(say(12480, 1), '12,480 problems are open, 1 of them critical.')
  assert.equal(say(9, 0), '9 problems are open, none of them critical.')
  assert.equal(say(2, 2), '2 problems are open, all of them critical.')
  assert.equal(say(1, 1), '1 problem is open, and it is critical.')
  assert.equal(say(1, 0), '1 problem is open, and it isn’t critical.')
  assert.equal(say(3), '3 problems are open.')
  assert.equal(say(1), '1 problem is open.')
  assert.equal(say(0, 0), 'No problem is open.')
  assert.equal(say(0, 0, { any: true, last_done_at: null }), 'Not known: no scan has worked yet.')
  for (const d of [{}, { open: null }, { open: { total: null } }]) assert.equal(text(openSay(d)), 'How many problems are open isn’t known.')
})

test('open: the numbers say how old they are while nothing new can come in', () => {
  const scans = { any: true, last_done_at: ago(12) }
  assert.equal(openNote({ ...FINE, scans }, NOW), '')
  assert.equal(openNote({ ...FINE, scans, worker: STOPPED }, NOW), 'As of 28 Dec, 19:42. Nothing newer is known.')
  assert.equal(openNote({ ...FINE, scans, vulndb: DATA(75) }, NOW), 'As of 28 Dec, 19:42. Nothing newer is known.')
  assert.equal(openNote({ ...FINE, scans: null, worker: STOPPED }, NOW), '')
})

const day = (n, fixed, extra = {}) => ({ day: '2026-12-01', scans: 1, new: n, first: 0, reopened: 0, fixed, ...extra })
const none = { ...day(0, 0), scans: 0 }, gone = { day: '2026-12-01', scans: 2, new: null, first: null, reopened: null, fixed: null }
const trend = (...days) => ({ trend: { days: [...days, none], first: [] }, scans: { any: true, last_done_at: ago(1) } })
test('30 days: better, worse and the same; none and not known', () => {
  const say = (...days) => text(trendSay(trend(...days)))
  assert.equal(say(day(2, 5), day(1, 1)), 'More was fixed than came in. 6 findings fixed, 3 new.')
  assert.equal(say(day(5, 1)), 'More came in than was fixed. 1 finding fixed, 5 new.')
  assert.equal(say(day(1200, 1200)), 'As many were fixed as came in. 1,200 findings fixed, 1,200 new.')
  assert.equal(say(day(3, 0)), 'More came in than was fixed. No finding fixed, 3 new.')
  assert.equal(say(day(0, 3)), 'More was fixed than came in. 3 findings fixed, none new.')
  assert.equal(say(day(0, 0)), 'Nothing new came in, and nothing was fixed.')
  assert.equal(say(), 'No scan has brought a result in the last 30 days.')
  assert.equal(say(gone), 'How many were new and fixed isn’t known: these scans are from before Berite counted it.')
  assert.equal(say(gone, day(1, 2)), 'More was fixed than came in. 2 findings fixed, 1 new.')
  assert.equal(text(trendSay({ ...trend(), scans: { any: true, last_done_at: null } })), 'Not known: no scan has worked yet.')
  for (const d of [{}, { trend: null }]) assert.equal(text(trendSay(d)), 'How many were new and fixed isn’t known.')
  assert.deepEqual(totals([day(4, 1, { first: 3, reopened: 1 }), gone, none]), { new: 4, first: 3, reopened: 1, fixed: 1, ran: 2, missing: 1 })
})

test('30 days: where the new ones come from, and the days that don’t count', () => {
  const note = (days, ...first) => text(trendNote({ trend: { days, first: first.map(([name, n]) => ({ asset: `https://github.com/example-org/${name}`, account: null, type: 'repo', new: n })) } }))
  assert.equal(note([day(40, 0, { first: 38 })], ['billing', 38]), '38 of the new ones come from the first scan of example-org/billing.')
  assert.equal(note([day(40, 0, { first: 1 })], ['billing', 1]), '1 of the new ones comes from the first scan of example-org/billing.')
  assert.equal(note([day(38, 0, { first: 38 })], ['billing', 38]), 'All of the new ones come from the first scan of example-org/billing.')
  assert.equal(note([day(1, 0, { first: 1 })], ['billing', 1]), 'It comes from the first scan of example-org/billing.')
  assert.equal(note([day(40, 0, { first: 30 })], ['a', 20], ['b', 10]), '30 of the new ones come from the first scans of example-org/a and example-org/b.')
  assert.equal(note([day(40, 0, { first: 30 })], ['a', 12], ['b', 9], ['c', 8]), '30 of the new ones come from first scans, the most from example-org/a.')
  assert.equal(note([day(40, 0, { first: 30 })]), '30 of the new ones come from first scans.')
  assert.equal(note([day(8, 0, { reopened: 5 })]), '5 had been fixed before and came back.')
  assert.equal(note([day(1, 0, { reopened: 1 })]), 'It had been fixed before and came back.')
  assert.equal(note([day(8, 0), gone]), '1 day of the 30 isn’t counted: the scans are from before Berite counted this.')
  assert.equal(note([day(8, 0), gone, gone]), '2 days of the 30 aren’t counted: the scans are from before Berite counted this.')
  assert.equal(note([gone]), '') // the sentence says it already
  assert.equal(note([day(8, 0)]), '')
  assert.deepEqual(trendNote({}), [])
})

test('one day in words: no result, not known, and 0', () => {
  assert.equal(dayWords(none), 'no result')
  assert.equal(dayWords(gone), 'new not known, fixed not known, 2 scans')
  assert.equal(dayWords(day(0, 0)), '0 new, 0 fixed, 1 scan')
  assert.equal(dayWords(day(1200, null)), '1,200 new, fixed not known, 1 scan')
})

test('the chart: a day far above the others is cut and says its number, a small one is still seen, and no number is impossible', () => {
  const at = (days) => chart(days, 580, 116)
  const c = at([day(40, 7, { first: 38 }), day(5, 21), none, gone, day(0, 0)])
  assert.deepEqual(c.days.map((d) => [d.over, d.under, d.none, d.missing, d.bars.map(([k]) => k).join()]), [['40', '', false, false, 't-new,t-first,t-fix'], ['', '', false, false, 't-new,t-fix'], ['', '', true, false, ''], ['', '', false, true, ''], ['', '', false, false, '']])
  assert.deepEqual(at([day(1, 1000), day(1, 1)]).days.map((d) => d.under), ['1,000', ''])
  assert.ok(at([day(1, 900), day(800, 0)]).days[0].bars.every(([, , h]) => h >= 1))
  assert.deepEqual(at([day(38, 0), none]).days.map((d) => [d.over, d.bars.length]), [['', 1], ['', 0]]) // one day alone has nothing to be cut against
  for (const days of [[none], [day(0, 0)], [gone], [day(38, 0), none], [day(0, 1), none], [day(1234567, 0), day(1, 0)]]) {
    const { ticks, days: d, zero, L, ...rest } = at(days)
    const all = [zero, L, ...ticks.map((t) => t.y), ...d.flatMap((x) => [x.x, x.cx, ...x.bars.flatMap(([, y, h]) => [y, h, 116 - y - h])]), rest.slot, rest.bw]
    assert.ok(all.every((x) => Number.isFinite(x) && x >= -0.001), JSON.stringify([days, all]))
    assert.ok(ticks.some((t) => t.zero && t.text === '0') && ticks.length < 8)
  }
})

test('the severity bar fills its width, without a part for a 0', () => {
  const bar = shares({ critical: 1, high: 0, medium: 9999 })
  assert.deepEqual(bar.map((p) => p.key), ['critical', 'medium'])
  assert.ok(bar[0].w >= 7 && Math.abs(bar[1].x + bar[1].w - 1000) < 0.2)
  assert.deepEqual(shares({ critical: 0 }), [])
  assert.deepEqual(shares({ critical: 1, high: 1, info: 1, low: 1, medium: 1 }).map((p) => p.key), ['critical', 'high', 'medium', 'low', 'info']) // as the api sends them
})

test('scans: running and waiting, one and many, none and not known', () => {
  const say = (running, queued, worker = RUNS) => text(scansSay({ worker, scans: { running, queued } }))
  assert.equal(say(1, 3), '1 scan is running, 3 are waiting.')
  assert.equal(say(2, 1), '2 scans are running, 1 is waiting.')
  assert.equal(say(1, 0), '1 scan is running.')
  assert.equal(say(0, 0), 'No scan is running or waiting.')
  assert.equal(say(0, 1), 'No scan is running, 1 scan waits.')
  assert.equal(say(0, 1270), 'No scan is running, 1,270 scans wait.')
  assert.equal(say(0, null), 'No scan is running.')
  assert.equal(say(1, 6, STOPPED), 'Nothing runs. 6 scans wait for the worker.')
  assert.equal(say(0, 1, STOPPED), 'Nothing runs. 1 scan waits for the worker.')
  assert.equal(say(0, 0, STOPPED), 'Nothing runs.')
  for (const d of [{}, { scans: null }, { scans: { running: null, queued: 0 } }]) assert.equal(text(scansSay(d)), 'Whether a scan runs isn’t known.')
})

test('scans: a row says what came of it; a number that isn’t known is left out, never 0', () => {
  const base = { id: 1, path: 'shop', status: 'done', finished_at: ago(1), new_findings: 0, reopened_findings: 0, fixed_findings: 0 }
  const say = (s, newer = []) => { const [r] = runs({ scans: { latest: [{ ...base, ...s }] } }, newer, NOW); return [r.word, r.say, r.at].join('|') }
  assert.equal(say({}), 'done|nothing new or fixed|06:42')
  assert.equal(say({ new_findings: 2, reopened_findings: 1, fixed_findings: 0 }), 'done|2 new, 1 came back, 0 fixed|06:42')
  assert.equal(say({ new_findings: null, reopened_findings: null, fixed_findings: null }), 'done||06:42')
  assert.equal(say({ status: 'failed', error: 'clone_failed' }), 'failed|could not be cloned|06:42')
  assert.equal(say({ status: 'canceled' }), 'canceled||06:42')
  const progress = { done: 4, total: 11, updated_at: ago(0.01) }, live = { status: 'running', finished_at: null, started_at: ago(0.1) }
  assert.equal(say({ ...live, progress }), 'running|4 of 11 checks|now')
  assert.equal(say({ ...live, progress: null }), 'running||now')
  assert.equal(say({ ...live, progress: { ...progress, updated_at: ago(9.5) } }), 'no update|4 of 11 checks|28 Dec, 22:12')
  assert.equal(say({ ...live, progress }, [{ ...base, ...live, progress: { ...progress, done: 9 } }]), 'running|9 of 11 checks|now') // what the menu has read since
  assert.deepEqual(runs({}, [], NOW), [])
})

test('every error class has its few words', () => {
  assert.deepEqual(Object.keys(ERRORS).filter((e) => failText(e) === 'failed'), [])
  assert.equal(failText('a_new_class'), 'failed')
})

const GH = 'https://github.com/example-org/', repo = (name, critical = 1) => ({ asset: GH + name, account: null, type: 'repo', critical, high: 1 })
test('worst: a name people know, the word for what it is, and what the Findings filter takes', () => {
  const list = [repo('shop-api'), { asset: 'shop-api:2.14.0', account: null, type: 'image' }, { asset: 'aws', account: '111122223333', type: 'cloud' }, { asset: 'kubernetes', account: 'staging', type: 'cloud' }, { asset: 'sbom://gateway', account: null, type: 'sbom' }, { asset: 'https://shop.example.org/', account: null, type: 'target' }]
  assert.deepEqual(places(list, []).map((p) => [p.name, p.what, p.repo]), [['example-org/shop-api', '', `${GH}shop-api`], ['shop-api:2.14.0', 'image', 'shop-api:2.14.0'], ['AWS · 111122223333', 'account', 'AWS · 111122223333'],
    ['Kubernetes · staging', 'cluster', 'Kubernetes · staging'], ['gateway (SBOM)', '', 'sbom://gateway'], ['https://shop.example.org/', 'web app', 'https://shop.example.org/']])
  // one path on two servers must not read as one repository
  assert.equal(new Set(places([repo('shop-api'), { ...repo('shop-api'), asset: 'https://git.example.org/example-org/shop-api' }], []).map((p) => p.name)).size, 2)
  assert.equal(text(worstSay({ worst: [repo('shop-api'), repo('billing')] })), 'example-org/shop-api has the most serious problems.')
  assert.equal(text(worstSay({ worst: [repo('shop-api')] })), 'example-org/shop-api is the only one with critical or high problems.')
  assert.equal(text(worstSay({ worst: [] })), 'No critical or high problem anywhere.')
  assert.equal(text(worstSay({ worst: [], scans: { any: true, last_done_at: null } })), 'Not known: no scan has worked yet.')
  assert.equal(text(worstSay({})), 'Where it is worst isn’t known.')
})

test('the Findings filter finds an asset by its label and by its stored name; a cloud account only by its label', () => {
  const list = [{ asset: `${GH}shop-api`, account: null, label: 'example-org/shop-api' }, { asset: 'aws', account: '1', label: 'AWS · 1' }, { asset: '/a/shop', label: '/a/shop', shared: 'shop' }]
  assert.equal(byName(list, 'example-org/shop-api'), list[0])
  assert.equal(byName(list, `${GH}shop-api`), list[0])
  assert.equal(byName(list, 'AWS · 1'), list[1])
  assert.equal(byName(list, 'aws'), undefined) // which account?
  assert.equal(byName(list, 'shop'), list[2])
})

test('a new install: each step says what is done', () => {
  const is = (d) => steps(d, NOW).map((s) => `${s.state}: ${s.title}`)
  assert.deepEqual(is({ worker: RUNS, vulndb: null }), ['connected: The worker runs', 'off: Get the vulnerability data', 'off: Start the first scan'])
  assert.deepEqual(is({ worker: STOPPED, vulndb: DATA(3) }), ['attention: Start the worker', 'connected: The vulnerability data is there', 'off: Start the first scan'])
  assert.deepEqual(is({ worker: RUNS, vulndb: DATA(75) })[1], 'off: Update the vulnerability data')
  assert.deepEqual(is({ worker: { state: 'starting' } })[0], 'unknown: The worker')
})
