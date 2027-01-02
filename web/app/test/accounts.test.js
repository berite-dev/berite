// Unit tests of what a role may do and of the log's words. The lines are as internal/auth/log.go and its callers write them. Run: npm test
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { ACTIONS, actionText, detailText, thingText, viaText, whoText } from '../src/log.js'
import { asRole, roleList, roleName, stateText } from '../src/accounts.js'
import { checks, needs } from '../src/dashboard.js'

const line = (action, thing, detail = {}, who = 'ayse', via = 'session') => {
  const l = { action, thing, detail, who, via }
  return [whoText(l), `${actionText(l)} ${thingText(l)}`.trim(), detailText(l), viaText(l)]
}

test('the log: each action as a short sentence, and what the name of the thing leaves out', () => {
  for (const [got, want] of [
    [line('session.start', 'ayse'), ['ayse', 'Signed in', '', 'Browser']],
    [line('session.end', 'ayse', { all: true }), ['ayse', 'Signed out', 'In every browser', 'Browser']],
    [line('session.end', 'everybody', { link: 0, session: 4, known_browser: 2, token: 1, shared_token: true }, 'server', 'server'), ['server', 'Signed out everybody', 'All sessions, tokens and links ended', 'Command on the server']],
    [line('session.fail', 'unknown names', { tries: 1, since: '2026-12-30T15:11:17' }, ''), ['Not known', 'Wrong password for unknown names', '1 try since 2026-12-30 15:11', 'Browser']],
    [line('password.set', 'ayse', {}, 'ayse', 'link'), ['ayse', 'Set a password', '', 'One-time link']],
    [line('account.new', 'ayse', { admin: true, active: true, link: true }, 'server', 'server'), ['server', 'Made the account ayse', 'Admin', 'Command on the server']],
    [line('account.new', 'build', { role: 'member', admin: false, ci: true }), ['ayse', 'Made the account build', 'For CI, Member', 'Browser']],
    [line('account.change', 'mia', { admin: true, active: true, link: true }, 'server', 'server')[2], 'Now an Admin, New link'],
    [line('account.change', 'mia', { admin: false, role: 'lead' })[2], 'No longer an Admin, Role: Team lead'],
    [line('account.change', 'mia', { active: false })[2], 'Switched off'],
    [line('token.new', 'laptop', { account: 'ayse', days: 1, read_only: true }), ['ayse', 'Made the token laptop', 'For ayse, 1 day, only reads', 'Browser']],
    [line('shared_token.off', 'shared token'), ['ayse', 'Switched the shared token off', '', 'Browser']],
    [line('scan.start', 'shop', { scan: 1 }, 'shared token', 'shared token'), ['shared token', 'Started a scan of shop', '', 'Shared token']],
    [line('scan.start', 'shop', { scan: 1 }, 'ayse', 'token laptop')[3], 'Token laptop'],
    [line('hook.scan', 'https://git.example.org/acme/till', { ref: 'dev', scan: 2, canceled: 1 }, 'webhook Gitea', 'webhook'), ['webhook Gitea', 'Started a scan of https://git.example.org/acme/till', 'dev', 'Webhook']],
    [line('hook.close', 'https://git.example.org/acme/till#pr/3', { fixed: 2, canceled: 0 })[2], '2 findings marked fixed'],
    [line('finding.ignore', '3 findings', { findings: [1, 3, 5], reason: 'false_positive' }), ['ayse', 'Ignored 3 findings', 'false positive', 'Browser']],
    [line('finding.ignore', 'finding 7: CVE-2026-1 in shop', { findings: [7], reason: 'accepted_risk', token: 'laptop' }, 'ayse', 'MCP'), ['ayse', 'Ignored finding 7: CVE-2026-1 in shop', 'accepted risk', 'MCP, token laptop']],
    [line('import.add', 'till (SBOM)', { scan: 3, format: 'CycloneDX', components: 1 })[2], 'CycloneDX, 1 component'],
    [line('import.add', 'demo', { scan: 3, format: 'SARIF', results: 4 })[2], 'SARIF, 4 results'],
    [line('vex.add', 'shop', { document: 2, statements: 1, ignored: 0 })[2], '1 statement, 0 findings ignored'],
    [line('ticket.send', 'finding 7: x in shop', { findings: [7], to: 'Taiga', project: 'Website' }), ['ayse', 'Sent a ticket for finding 7: x in shop', 'To Taiga, Website', 'Browser']],
    [line('ai.ask', 'finding 7: x in shop', { findings: [7], question: 'fix' })[2], 'Suggest a fix'],
    [line('connection.add', 'Build server', { address: 'https://git.example.org', login: true }), ['ayse', 'Added the connection Build server', 'https://git.example.org, with a login', 'Browser']],
    [line('connection.change', 'Build server', { address: 'https://git.example.org', login: false })[2], 'https://git.example.org, without a login'],
    [line('connection.rename', 'Build server', { name: 'CI' })[2], 'Now CI'],
    [line('connection.blocked', 'Build server', {}, 'worker', 'server'), ['worker', 'Changed outside Berite, so not used any more: Build server', '', 'Berite itself']],
    [line('address.new', 'git.example.org:443', {}, 'worker', 'server')[1], 'Will connect to git.example.org:443'],
    [line('made.up', 'something'), ['ayse', 'made.up something', '', 'Browser']], // a newer server
  ]) assert.deepEqual(got, want)
})

test('the log’s menu has every action the server writes, and no other', () => {
  const go = ['auth', 'scan', 'mcp', 'connect'].flatMap((d) => { const dir = new URL(`../../../internal/${d}/`, import.meta.url); return readdirSync(dir).filter((f) => f.endsWith('.go') && !f.endsWith('_test.go')).map((f) => readFileSync(new URL(f, dir), 'utf8')) }).join('\n')
  const written = new Set([...go.matchAll(/"((?:address|connection|session|password|account|link|token|shared_token|scan|hook|import|finding|vex|repo|ticket|ai)\.[a-z]+)"/g)].map((m) => m[1])).difference(new Set(['ai.run', 'scan.run'])) // those two are kinds of jobs
  assert.deepEqual(Object.keys(ACTIONS).sort(), [...written].sort())
})

test('an account in words, and its role as the api wants it', () => {
  const a = { admin: false, role: 'lead', active: true, ci: false, has_password: true }
  assert.deepEqual([a, { ...a, admin: true }].map(roleName), ['Team lead', 'Admin'])
  assert.deepEqual([a, { ...a, has_password: false }, { ...a, ci: true, has_password: false }, { ...a, active: false, ci: true }].map(stateText), ['Active', 'No password yet', 'For CI', 'Switched off'])
  assert.deepEqual([asRole('admin'), asRole('viewer')], [{ admin: true }, { admin: false, role: 'viewer' }])
  assert.deepEqual(roleList(false).map(([k]) => k), ['lead', 'member', 'viewer'])
})

test('the dashboard without the integrations: four checks, and nothing about them in the first sentence', () => {
  const now = Date.parse('2026-12-30T08:00:00Z'), d = { worker: { state: 'running' }, vulndb: { updated_at: '2026-12-30T05:00:00Z', max_age_seconds: 172800 }, kev: { total: 0, top: [] }, failed: { total: 0, scans: [] } }
  assert.deepEqual(checks(d, false, now).map((c) => c.id), ['worker', 'data', 'kev', 'failed'])
  assert.deepEqual(needs(d, false, now), ['Nothing needs you.'])
})
