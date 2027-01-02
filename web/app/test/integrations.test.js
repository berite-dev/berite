// The Integrations page's own rules. Its names must stay the real ones: a renamed setting or docs page fails here.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { FILES, INTEGRATIONS, KEY, OPTIONAL, SETTINGS, readStates } from '../src/integrations.js'
import { MARKS } from '../src/icons.js'
import { when, webhookText } from '../src/format.js'

const repo = (path) => new URL(`../../../${path}`, import.meta.url)
const read = (path) => readFileSync(repo(path), 'utf8')

test('every setting the steps name is a line of .env.example, and every setting is used', () => {
  const lines = new Set(read('.env.example').match(/^#? ?BERITE_\w+(?==)/gm).map((l) => l.replace(/^# ?/, '')))
  assert.deepEqual(Object.keys(SETTINGS).filter((name) => !lines.has(name)), [])
  const used = new Set(INTEGRATIONS.flatMap((i) => [...(i.env ?? []), ...(i.login ?? []), i.ca, i.storage, i.pick?.[0], KEY]).filter(Boolean))
  assert.deepEqual([...used].filter((name) => !(name in SETTINGS)), [])
  assert.deepEqual(Object.keys(SETTINGS).filter((name) => !used.has(name)), [])
  assert.deepEqual(OPTIONAL.filter((name) => !used.has(name)), [])
})

test('every Helm value is a key of values.yaml, every secret one the chart reads from berite-env, every file one it mounts', () => {
  const keys = new Set(), path = []
  for (const [, space, key] of read('deploy/helm/berite/values.yaml').matchAll(/^( *)([A-Za-z0-9]+):/gm)) {
    path.length = space.length / 2
    path.push(key)
    keys.add(path.join('.'))
  }
  const values = [...Object.values(SETTINGS).filter(Boolean), ...INTEGRATIONS.flatMap((i) => i.on ?? [])]
  assert.deepEqual(values.filter((v) => !keys.has(v)), [])
  const chart = read('deploy/helm/berite/templates/api.yaml') + read('deploy/helm/berite/templates/worker.yaml')
  assert.deepEqual(Object.keys(SETTINGS).filter((name) => SETTINGS[name] === '' && !chart.includes(`"${name}"`)), [])
  assert.deepEqual(Object.keys(SETTINGS).filter((name) => SETTINGS[name] === null && chart.includes(name)), [], 'the chart has it now: name its value, so that the page shows the steps for Helm')
  assert.deepEqual(values.filter((v) => v.startsWith('files.') && !chart.includes(`"${v.slice(6)}" (list "${Object.keys(SETTINGS).find((k) => SETTINGS[k] === v)}" "${FILES[v]}"`)), [])
})

test('every Compose profile and docs page exists', () => {
  const profiles = new Set([...read('compose.yaml').matchAll(/profiles: \[([^\]]+)\]/g)].flatMap((m) => m[1].split(/, ?/)))
  assert.deepEqual(INTEGRATIONS.filter((i) => i.profile && !profiles.has(i.profile)).map((i) => i.id), [])
  assert.deepEqual(INTEGRATIONS.filter((i) => i.docs && !existsSync(repo(`docs/${i.docs}.md`))).map((i) => i.id), [])
})

test('answers without the fields the page needs read as not known, never as connected or as a crash', () => {
  for (const d of [{ errors: {} }, { errors: {}, repos: {}, openproject: {}, taiga: {}, chat: {}, outbound: {}, registry: {}, scans: [], meta: {} }]) {
    const states = Object.fromEntries(readStates(d).map((i) => [i.id, i.state]))
    assert.ok(Object.values(states).every((s) => s in MARKS), 'each state has its mark')
    assert.ok(!Object.values(states).includes('connected'))
    for (const id of ['github', 'zulip', 'aws', 'registry', 'model', 'mcp']) assert.equal(states[id], 'unknown', id)
  }
})

const thisYear = new Date().getFullYear() === 2026 // a date of another year is shown with it
// the worker reads its settings only when it starts (since): what worked before that says nothing about today's
test('connected needs something that worked since the last start; an older failure stays, and says what comes next', () => {
  const since = '2026-12-20T08:00:00.000001Z', before = '2026-12-20T07:59:59Z', after = '2026-12-20T08:00:01Z'
  const at = (time, start = since) => {
    const last = (status) => ({ status, error: status === 'sent' ? null : 'chat_auth', message: null, scan_id: 1, at: time })
    const read = (status, server = 'zulip') => Object.fromEntries(readStates({ errors: {},
      repos: { repos: [], providers: [{ name: 'github', host: 'github.com', token_set: true, since: start }], worker: 'running' },
      openproject: { enabled: true, host: 'x', token_set: true, refreshed_at: time, projects: [{ id: 1 }], error: null },
      chat: { server, host: 'x', alerts: { on: true, token_set: true, last: last(status) }, commands: { on: false, channels: 0, users: 0 } },
      outbound: { destinations: [{ host: 'x', feature: 'AWS cloud scans (Prowler)' }] },
      // it ended after the start, but what it used is from its own start
      scans: [{ id: 1, cloud: 'aws', status: status === 'sent' ? 'done' : 'failed', error: status === 'sent' ? null : 'cloud_auth', created_at: before, started_at: time, finished_at: after }],
    }).map((i) => [i.id, i]))
    return { sent: read('sent'), failed: read('failed') }
  }
  for (const id of ['openproject', 'zulip', 'aws']) {
    assert.equal(at(after).sent[id].state, 'connected', id)
    assert.equal(at(before).sent[id].state, 'unchecked', id)
    assert.equal(at(before).sent[id].why, `Worked on 20 Dec${thisYear ? '' : ' 2026'}. Berite has restarted since, so today’s settings aren’t checked yet.`, id)
    for (const start of [null, '']) assert.notEqual(at(after, start).sent[id].state, 'connected', `${id}, no time of the start`)
  }
  for (const [id, what] of [['zulip', 'alert'], ['aws', 'scan']]) {
    const since = `Berite has restarted since then. The next ${what} shows whether it works.`
    assert.equal(at(after).failed[id].state, 'attention', id)
    assert.ok(!at(after).failed[id].next?.includes('restarted'), id)
    assert.equal(at(before).failed[id].state, 'attention', id)
    assert.ok(at(before).failed[id].next.startsWith(since), id)
  }
})

test('a webhook secret is set, which is not a webhook that works', () => {
  const p = { name: 'github', host: 'github.com', token_set: true, webhook: true, since: null }
  assert.equal(webhookText(p), 'Webhook secret set.')
  const github = readStates({ errors: {}, repos: { repos: [], providers: [p] }, scans: [] }).find((i) => i.id === 'github')
  assert.deepEqual(github.facts.find(([k]) => /webhook/i.test(k)), ['Webhook secret', 'Set'])
  assert.doesNotMatch(JSON.stringify([github.fact, github.why]), /webhook/i)
})

// GET /v1/repos with one GitHub token, and what the worker's last check of it found
const github = (p = {}, more = {}) => readStates({ errors: {}, scans: [], ...more, repos: { repos: [], worker: 'running', ...more.repos,
  providers: [{ name: 'github', host: 'github.com', token_set: true, webhook: false, since: '2026-12-28T20:00:00Z', checked_at: '2026-12-28T20:10:00Z', check_error: null, ...p }] } }).find((i) => i.id === 'github')
const moment = `28 Dec${thisYear ? '' : ' 2026'} ${when('2026-12-28T20:10:00Z').slice(11)}`

test('git: the worker’s check of the token makes it connected, broken or not checked, each with its reason', () => {
  const ok = github(), refused = github({ check_error: 'refused' }), away = github({ check_error: 'unreachable' }), early = github({ checked_at: null })
  assert.deepEqual([ok.state, ok.fact, ok.why], ['connected', 'token accepted', `GitHub accepts the token, checked on ${moment}.`])
  assert.deepEqual([refused.state, refused.fact], ['attention', 'login not accepted'])
  assert.match(refused.why, /^GitHub doesn’t accept the token: it is wrong, deleted or expired, or its user is blocked\. .*BERITE_GITHUB_TOKEN/)
  assert.deepEqual(refused.fix.env, ['BERITE_GITHUB_TOKEN'])
  assert.match(refused.fix.text, /^Make a new fine-grained token/)
  assert.deepEqual(refused.facts.find(([k]) => k === 'Token'), ['Token', 'Set, not accepted'])
  assert.equal(away.state, 'unchecked')
  assert.ok(away.why.startsWith(`Berite couldn’t check the token on ${moment}: GitHub didn’t answer as expected.`), away.why)
  assert.equal(early.state, 'unchecked')
  assert.match(early.why, /^Berite hasn’t checked the token yet\./)
})

test('GitLab without an address and without a gitlab.com repository: the page says why the token isn’t checked', () => {
  const gitlab = (host, ...urls) => readStates({ errors: {}, scans: [], repos: { worker: 'running',
    repos: urls.map((url, i) => ({ id: i + 1, provider: 'gitlab', url, full_name: 'a/b' })),
    providers: [{ name: 'gitlab', host, token_set: true, since: '2026-12-20T08:00:00Z', checked_at: null, check_error: null }] } }).find((i) => i.id === 'gitlab')
  for (const i of [gitlab('gitlab.com'), gitlab('gitlab.com', 'https://gitlab.example.com/a/b')]) assert.match(i.why, /BERITE_GITLAB_URL is empty.*set BERITE_GITLAB_URL\.$/)
  for (const i of [gitlab('gitlab.com', 'https://gitlab.com/a/b'), gitlab('gitlab.example.com')]) assert.match(i.why, /^Berite hasn’t checked the token yet/)
  assert.equal(gitlab('gitlab.com').state, 'unchecked')
})

test('git: a failed clone comes before an accepted token, and no scan of another repository hides it', () => {
  const repos = [1, 2].map((id) => ({ id, provider: 'github', full_name: `acme/app-${id}` })), at = '2026-12-28T20:20:00Z'
  const failed = { id: 5, repo_id: 1, status: 'failed', error: 'clone_failed', commit: null, created_at: at }, good = (id, repo_id) => ({ id, repo_id, status: 'done', error: null, commit: 'a'.repeat(40), created_at: at })
  const hidden = github({}, { repos: { repos }, scans: [good(6, 2), failed] })
  assert.deepEqual([hidden.state, hidden.fact], ['attention', 'the last clone failed'])
  assert.match(hidden.facts.find(([k]) => k === 'Last clone failed')[1], /^acme\/app-1, /)
  assert.equal(github({}, { repos: { repos }, scans: [good(7, 1), good(6, 2), failed] }).state, 'connected', 'its own newer scan worked')
  const shut = github({ token_set: false }, { repos: { repos }, scans: [{ ...failed, error: 'proxy_not_ready' }] })
  assert.deepEqual([shut.state, shut.fact, shut.fix], ['attention', 'the last clone failed', undefined])
  assert.match(shut.why, /Restart the proxy/)
  assert.equal(github({}, { repos: { repos: repos.slice(1) }, scans: [good(6, 2), failed] }).state, 'connected', 'the repository was removed')
})

test('nothing is connected while no worker runs with these settings, and an api without the field is not known', () => {
  const at = '2026-12-28T20:10:00Z'
  const read = (worker) => readStates({ errors: {}, scans: [{ id: 1, cloud: 'aws', status: 'done', created_at: at, started_at: at, finished_at: at }],
    repos: { repos: [], worker, providers: [{ name: 'github', host: 'github.com', token_set: true, since: '2026-12-28T20:00:00Z', checked_at: at, check_error: null }] },
    openproject: { enabled: true, host: 'x', token_set: true, refreshed_at: at, projects: [{ id: 1 }], error: null }, outbound: { destinations: [{ host: 'x', feature: 'AWS cloud scans (Prowler)' }] },
    chat: { server: 'mattermost', host: 'x', alerts: { on: true, token_set: true, last: { status: 'sent', scan_id: 1, at } }, commands: { on: false, channels: 0, users: 0 } } }).filter((i) => ['github', 'openproject', 'mattermost', 'aws'].includes(i.id))
  assert.deepEqual(read('running').map((i) => i.state), Array(4).fill('connected'))
  for (const [worker, fact, why] of [['stopped', 'the worker isn’t running', /its log says why/i], ['starting', 'Berite has just started', /hasn’t reported yet/]]) {
    for (const i of read(worker)) { assert.deepEqual([i.state, i.fact], ['unchecked', fact], `${i.id} ${worker}`); assert.match(i.why, why) }
  }
  assert.deepEqual(read(undefined).map((i) => i.state), Array(4).fill('unknown'))
})

test('chat: "connected" names only what was proven, and says what causes an alert', () => {
  const since = '2026-12-28T20:00:00Z', after = new Date().toISOString()
  const chat = (server, last, commands, more = {}) => readStates({ errors: {}, repos: { repos: [], worker: 'running', providers: [{ name: 'github', host: 'github.com', token_set: false, since }] },
    chat: { server, host: 'x', alerts: { on: true, token_set: true, last: last && { status: 'sent', scan_id: 1, at: last } }, commands: { on: commands, channels: 1, users: 1 }, ...more } }).find((i) => i.id === server)
  const both = chat('mattermost', after, true)
  assert.deepEqual([both.state, both.fact, both.why], ['connected', 'alerts work', 'The last alert arrived. Commands are on, but Berite can’t tell whether one has ever arrived.'])
  assert.equal(chat('mattermost', after, false).why, 'The last alert arrived.')
  const rooms = chat('matrix', null, true, { sync: { at: after, error: null, message: null } })
  assert.deepEqual([rooms.state, rooms.fact], ['connected', 'commands work'])
  assert.match(rooms.why, /only a new critical or high problem causes one/i)
  assert.equal(chat('matrix', after, true, { sync: { at: after, error: null, message: null } }).fact, 'alerts and commands work')
  assert.match(chat('zulip', null, true).why, /only a new critical or high problem causes one/i)
})

test('a failed cloud scan says when the next one may start; a cluster has no such pause', () => {
  const at = '2026-12-28T20:10:00Z', read = (id, feature) => readStates({ errors: {}, outbound: { destinations: [{ host: 'x', feature }] },
    scans: [{ id: 1, cloud: id, status: 'failed', error: 'cloud_auth', created_at: at, started_at: at, finished_at: at }] }).find((i) => i.id === id).next
  assert.match(read('aws', 'AWS cloud scans (Prowler)'), /an hour after the last one, also after a failed one/)
  assert.equal(read('kubernetes', 'Kubernetes cluster scans (Kubescape)'), undefined)
})

test('Matrix: a sync since the last start proves the login, one from before it does not', () => {
  const ago = (s) => new Date(Date.now() - s * 1000).toISOString()
  const state = (since) => readStates({ errors: {}, repos: { repos: [], worker: 'running', providers: [{ name: 'github', host: 'github.com', token_set: false, since }] },
    chat: { server: 'matrix', host: 'x', alerts: { on: true, token_set: true, last: null }, commands: { on: true, channels: 1, users: 1 }, sync: { at: ago(20), error: null, message: null } } }).find((i) => i.id === 'matrix').state
  assert.equal(state(ago(60)), 'connected')
  assert.equal(state(ago(10)), 'unchecked')
})

test('a login that no longer works names that setting only, a certificate its CA file, an address its URL', () => {
  const fix = (id, error) => readStates({ errors: {}, [id]: { enabled: true, host: 'x.example.org', token_set: true, refreshed_at: null, projects: [], error } }).find((i) => i.id === id).fix
  assert.deepEqual(fix('taiga', 'taiga_auth').env, ['BERITE_TAIGA_TOKEN'])
  assert.deepEqual(fix('taiga', 'taiga_cert').env, ['BERITE_TAIGA_CA_FILE'])
  assert.deepEqual(fix('openproject', 'openproject_unreachable').env, ['BERITE_OPENPROJECT_URL'])
  assert.equal(fix('openproject', 'openproject_error'), undefined)
})
