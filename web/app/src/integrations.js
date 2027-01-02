// Every integration: what it is, its settings, and its state, worked out only from what the API answers.
import { shallowRef, computed } from 'vue'
import { getJson, getRepos, latest, loadLatest } from './api.js'
import { SERVERS, readChat } from './chat.js'
import { CLOUDS, cloudName, dayText, errorText, noTokenText, onServer, plural, tokenText, when } from './format.js'
import { TOOLS, noProjects, ticketWhy } from './tickets.js'

/**
 * The settings: each name in .env, and the chart's value for it. '' is a secret, which a Helm install keeps in Secret
 * berite-env; null: the chart doesn't have it yet. The only place for these names: test/integrations.test.js looks each one
 * up in .env.example and values.yaml.
 */
export const SETTINGS = {
  BERITE_CONNECTION_KEY: '',
  BERITE_GITHUB_TOKEN: '', BERITE_GITHUB_WEBHOOK_SECRET: '',
  BERITE_GITLAB_URL: 'git.gitlabURL', BERITE_GITLAB_TOKEN: '', BERITE_GITLAB_WEBHOOK_SECRET: '',
  BERITE_GITEA_URL: 'git.giteaURL', BERITE_GITEA_TOKEN: '', BERITE_GITEA_WEBHOOK_SECRET: '',
  BERITE_GIT_CA_FILE: 'files.gitCA',
  BERITE_OPENPROJECT_URL: 'openproject.url', BERITE_OPENPROJECT_TOKEN: '', BERITE_OPENPROJECT_CA_FILE: 'files.openprojectCA',
  BERITE_TAIGA_URL: 'taiga.url', BERITE_TAIGA_TOKEN: '', BERITE_TAIGA_CA_FILE: 'files.taigaCA',
  BERITE_CHAT: 'chat.server', BERITE_CHAT_URL: 'chat.url', BERITE_CHAT_ALERT_TOKEN: '', BERITE_CHAT_ALERT_BOT: 'chat.alertBot',
  BERITE_CHAT_ALERT_CHANNEL: 'chat.alertChannel', BERITE_CHAT_COMMAND_TOKEN: '', BERITE_CHAT_SIGNING_KEY: 'chat.signingKey',
  BERITE_CHAT_CHANNELS: 'chat.channels', BERITE_CHAT_USERS: 'chat.users', BERITE_CHAT_CA_FILE: 'files.chatCA', BERITE_PUBLIC_URL: 'worker.publicURL',
  BERITE_AWS_ACCESS_KEY_ID: '', BERITE_AWS_SECRET_ACCESS_KEY: '', BERITE_AWS_ROLE_ARN: '',
  BERITE_AZURE_TENANT_ID: '', BERITE_AZURE_CLIENT_ID: '', BERITE_AZURE_CLIENT_SECRET: '',
  BERITE_GCP_CREDENTIALS_FILE: 'files.gcpCredentials',
  BERITE_OCI_TENANCY_ID: '', BERITE_OCI_USER_ID: '', BERITE_OCI_KEY_FILE: 'files.ociKey', BERITE_OCI_REGION: 'cloud.ociRegion',
  BERITE_K8S_URL: 'cloud.k8sURL', BERITE_K8S_CLUSTER: 'cloud.k8sCluster', BERITE_K8S_TOKEN_FILE: 'files.k8sToken', BERITE_K8S_CA_FILE: 'files.k8sCA',
  BERITE_SCAN_REGISTRY_URL: null, BERITE_SCAN_REGISTRY_IMAGES: null, BERITE_SCAN_REGISTRY_USER: null, BERITE_SCAN_REGISTRY_PASSWORD: null,
  BERITE_SCAN_REGISTRY_CA_FILE: null, BERITE_SCAN_REGISTRY_STORAGE_URL: null,
  BERITE_AI_BASE_URL: 'ai.baseURL', BERITE_AI_MODEL: 'ai.model', BERITE_AI_API_KEY: '',
  BERITE_MCP: 'api.mcp',
}
/** Opens the logins saved in the browser. */
export const KEY = 'BERITE_CONNECTION_KEY'
/** The settings that may stay empty when an integration is set up; for chat, when only alerts are wanted. */
export const OPTIONAL = ['BERITE_GITHUB_WEBHOOK_SECRET', 'BERITE_GITLAB_URL', 'BERITE_GITLAB_WEBHOOK_SECRET', 'BERITE_GITEA_WEBHOOK_SECRET', 'BERITE_AWS_ROLE_ARN', 'BERITE_AI_API_KEY',
  'BERITE_CHAT_COMMAND_TOKEN', 'BERITE_CHAT_SIGNING_KEY', 'BERITE_CHAT_CHANNELS', 'BERITE_CHAT_USERS', 'BERITE_PUBLIC_URL']
/** The file each `files` value of the chart takes from Secret berite-files. */
export const FILES = {
  'files.gitCA': 'git-ca.pem', 'files.openprojectCA': 'openproject-ca.pem', 'files.taigaCA': 'taiga-ca.pem', 'files.chatCA': 'chat-ca.pem',
  'files.gcpCredentials': 'gcp-credentials.json', 'files.ociKey': 'oci-key.pem', 'files.k8sToken': 'k8s-token', 'files.k8sCA': 'k8s-ca.pem',
}

export const SECTIONS = [
  ['repos', 'Repositories', 'Where your code is. A public GitHub or GitLab repository needs no token.'],
  ['tickets', 'Tickets', 'Send a finding to your team’s board.'],
  ['chat', 'Chat', 'Alerts and commands. One chat server at a time.'],
  ['cloud', 'Cloud', 'Read-only checks of accounts and clusters.'],
  ['registry', 'Container registries', 'Where your images are stored.'],
  ['ai', 'AI', 'Off until you turn it on.'],
]
export const STATES = { connected: 'Connected', attention: 'Needs attention', unchecked: 'Not checked', unknown: 'Not known', off: 'Not set up' }

const GITEA_ENV = ['BERITE_GITEA_URL', 'BERITE_GITEA_TOKEN', 'BERITE_GITEA_WEBHOOK_SECRET']
const REPOS = { sec: 'repos', read: git, on: ['git.enabled'], ca: 'BERITE_GIT_CA_FILE' }
const CHAT = { sec: 'chat', read: chat, on: [], ca: 'BERITE_CHAT_CA_FILE' }
const CLOUD = { sec: 'cloud', read: cloud, profile: 'cloud', on: [], docs: 'use/cloud-accounts' }
/**
 * make: what to do on the other side first, renew: the same for a login that no longer works; pick: which of the fixed
 * words a setting takes; notes: how to write a setting's value. `code` in backticks.
 */
export const INTEGRATIONS = [
  { ...REPOS, id: 'github', name: 'GitHub', text: 'Scans repositories. Comments on pull requests.', docs: 'use/repositories/github',
    make: 'Make a fine-grained token in GitHub, only for the repositories you scan. Contents: read. For pull request checks, also Commit statuses and Pull requests: write.',
    renew: 'Make a new fine-grained token in GitHub, with access to every repository you scan.',
    env: ['BERITE_GITHUB_TOKEN', 'BERITE_GITHUB_WEBHOOK_SECRET'] },
  { ...REPOS, id: 'gitlab', name: 'GitLab', text: 'Scans projects. Comments on merge requests.', docs: 'use/repositories/gitlab',
    make: 'Make a project or group access token in GitLab. To scan only: role Reporter, scope `read_repository`. For merge request checks: role Developer, scope `api`.',
    renew: 'Make a new access token in GitLab, with access to every project you scan.',
    env: ['BERITE_GITLAB_URL', 'BERITE_GITLAB_TOKEN', 'BERITE_GITLAB_WEBHOOK_SECRET'] },
  { ...REPOS, id: 'gitea', name: 'Gitea', text: 'Scans repositories. Comments on pull requests.', docs: 'use/repositories/gitea',
    make: 'Make a user for Berite in Gitea with access to the repositories you scan, and a token for it.',
    renew: 'Make a new token for Berite’s user in Gitea, with access to every repository you scan.', env: GITEA_ENV },
  { ...REPOS, id: 'forgejo', name: 'Forgejo', text: 'Works like Gitea. Comments on pull requests.', docs: 'use/repositories/forgejo',
    make: 'Make a user for Berite in Forgejo with access to the repositories you scan, and a token for it.',
    renew: 'Make a new token for Berite’s user in Forgejo, with access to every repository you scan.', env: GITEA_ENV },
  { id: 'openproject', sec: 'tickets', name: 'OpenProject', text: 'Sends a finding as a work package.', docs: 'use/openproject', read: ticket,
    make: 'Make a user for Berite in OpenProject, not an admin, with the Member role in each project. Then make its API token.',
    renew: 'Make a new API token for Berite’s user in OpenProject.',
    env: ['BERITE_OPENPROJECT_URL', 'BERITE_OPENPROJECT_TOKEN'], on: ['openproject.enabled'], ca: 'BERITE_OPENPROJECT_CA_FILE' },
  { id: 'taiga', sec: 'tickets', name: 'Taiga', text: 'Sends a finding as an issue.', docs: 'use/taiga', read: ticket,
    make: 'Make a user for Berite in Taiga with the Berite role in each project. Then make its application token.',
    renew: 'Make a new application token for Berite’s user in Taiga.',
    env: ['BERITE_TAIGA_URL', 'BERITE_TAIGA_TOKEN'], on: ['taiga.enabled'], ca: 'BERITE_TAIGA_CA_FILE' },
  { ...CHAT, id: 'zulip', name: 'Zulip', text: 'Alerts in a channel, and commands from it.', docs: 'use/chatops/zulip',
    make: 'Make two bots in Zulip: an incoming webhook bot for alerts and an outgoing webhook bot for commands.', pick: ['BERITE_CHAT', 'zulip'],
    renew: 'Make a new API key for the incoming webhook bot in Zulip.',
    env: ['BERITE_CHAT', 'BERITE_CHAT_URL', 'BERITE_CHAT_ALERT_TOKEN', 'BERITE_CHAT_ALERT_BOT', 'BERITE_CHAT_ALERT_CHANNEL', 'BERITE_CHAT_COMMAND_TOKEN', 'BERITE_CHAT_CHANNELS', 'BERITE_CHAT_USERS', 'BERITE_PUBLIC_URL'] },
  { ...CHAT, id: 'mattermost', name: 'Mattermost', text: 'Alerts in a channel, and commands from it.', docs: 'use/chatops/mattermost',
    make: 'Make an incoming webhook for alerts and a slash command for commands in Mattermost. `BERITE_CHAT_ALERT_TOKEN` is only the webhook’s key, the last part of its address.', pick: ['BERITE_CHAT', 'mattermost'],
    renew: 'Make a new incoming webhook in Mattermost. Its key is the last part of its address.',
    env: ['BERITE_CHAT', 'BERITE_CHAT_URL', 'BERITE_CHAT_ALERT_TOKEN', 'BERITE_CHAT_COMMAND_TOKEN', 'BERITE_CHAT_SIGNING_KEY', 'BERITE_CHAT_CHANNELS', 'BERITE_CHAT_USERS', 'BERITE_PUBLIC_URL'] },
  { ...CHAT, id: 'matrix', name: 'Matrix', text: 'Alerts in a room, and commands from it.', docs: 'use/chatops/matrix',
    make: 'Make a bot account on your homeserver and invite it to a room without encryption.', pick: ['BERITE_CHAT', 'matrix'],
    renew: 'Log the bot in again on your homeserver to get a new access token.',
    env: ['BERITE_CHAT', 'BERITE_CHAT_URL', 'BERITE_CHAT_ALERT_TOKEN', 'BERITE_CHAT_ALERT_CHANNEL', 'BERITE_CHAT_CHANNELS', 'BERITE_CHAT_USERS', 'BERITE_PUBLIC_URL'] },
  { ...CLOUD, id: 'aws', name: 'AWS', text: 'Checks how your account is set up.',
    make: 'Make a read-only user for Berite in AWS, with the policies SecurityAudit and ViewOnlyAccess, and an access key for it.',
    renew: 'Make a new access key for Berite’s user in AWS.',
    env: ['BERITE_AWS_ACCESS_KEY_ID', 'BERITE_AWS_SECRET_ACCESS_KEY', 'BERITE_AWS_ROLE_ARN'], login: ['BERITE_AWS_ACCESS_KEY_ID', 'BERITE_AWS_SECRET_ACCESS_KEY'] },
  { ...CLOUD, id: 'azure', name: 'Azure', text: 'Checks how your subscriptions are set up.',
    make: 'Make a service principal for Berite in Azure, with the roles Reader and Security Reader on each subscription.',
    renew: 'Make a new client secret for Berite’s service principal in Azure.',
    env: ['BERITE_AZURE_TENANT_ID', 'BERITE_AZURE_CLIENT_ID', 'BERITE_AZURE_CLIENT_SECRET'], login: ['BERITE_AZURE_CLIENT_SECRET'] },
  { ...CLOUD, id: 'gcp', name: 'Google Cloud', text: 'Checks how your projects are set up.',
    make: 'Make a service account for Berite in Google Cloud, with the roles Viewer and Security Reviewer, and a JSON key for it.',
    renew: 'Make a new JSON key for Berite’s service account in Google Cloud.', env: ['BERITE_GCP_CREDENTIALS_FILE'], login: ['BERITE_GCP_CREDENTIALS_FILE'] },
  { ...CLOUD, id: 'oci', name: 'Oracle Cloud', text: 'Checks how your tenancy is set up.',
    make: 'Make a user for Berite in Oracle Cloud, with an API key, in a group with the read-only policy from the docs.',
    renew: 'Make a new API key for Berite’s user in Oracle Cloud.',
    env: ['BERITE_OCI_TENANCY_ID', 'BERITE_OCI_USER_ID', 'BERITE_OCI_KEY_FILE', 'BERITE_OCI_REGION'], login: ['BERITE_OCI_KEY_FILE'] },
  { ...CLOUD, id: 'kubernetes', name: 'Kubernetes', text: 'Checks how one cluster is set up.', docs: 'use/kubernetes',
    make: 'Make a read-only service account for Berite in the cluster. Save its token and the cluster’s CA as files.',
    renew: 'Make a new token for Berite’s service account in the cluster, and save it as a file.',
    env: ['BERITE_K8S_URL', 'BERITE_K8S_CLUSTER', 'BERITE_K8S_TOKEN_FILE', 'BERITE_K8S_CA_FILE'], login: ['BERITE_K8S_TOKEN_FILE'], ca: 'BERITE_K8S_CA_FILE' },
  { id: 'registry', sec: 'registry', name: 'Container registry', text: 'Scans the images you list. Works with Harbor, Gitea, Forgejo, AWS ECR, Azure and Oracle registries.', docs: 'use/registries', read: registry,
    make: 'Harbor: make a robot account in the project and note its expiry date. Tick two permissions and no others: Pull in the row Repository, and List in the row Artifact.\nGitea or Forgejo: make a token with only `read:package`, for a user who can read the images. It doesn’t expire.\nAWS ECR: make an IAM user that may only pull, and an access key for it.\nAzure or Oracle: make a login that may only pull.',
    renew: 'Harbor: check the robot account’s expiry date first, then its two permissions. After a change there, only scan again. If both are right, give it a new secret.\nGitea or Forgejo: the token doesn’t expire. Check that its user can read the images, then make a new one with only `read:package`.\nAWS ECR: the scan’s message says whether it is the key, a permission or the clock. Make a new access key only if it is the key.\nAzure or Oracle: make a new login that may only pull.',
    env: ['BERITE_SCAN_REGISTRY_URL', 'BERITE_SCAN_REGISTRY_IMAGES', 'BERITE_SCAN_REGISTRY_USER', 'BERITE_SCAN_REGISTRY_PASSWORD'], login: ['BERITE_SCAN_REGISTRY_USER', 'BERITE_SCAN_REGISTRY_PASSWORD'],
    notes: {
      BERITE_SCAN_REGISTRY_IMAGES: 'In `BERITE_SCAN_REGISTRY_IMAGES`, list each image by its full name in lower case and its tag, without the registry’s address, for example `tools/app:stable,tools/api:v2.*`. Name the tag you deploy. A pattern like `v2.*` works only on Harbor, Gitea and Forgejo.',
      BERITE_SCAN_REGISTRY_USER: 'Harbor: in `BERITE_SCAN_REGISTRY_USER`, put the robot’s name in single quotes, for example `\'robot$tools+berite\'`. Without them, Compose cuts it to `robot+berite`.\nGitea or Forgejo: the token goes into `BERITE_SCAN_REGISTRY_PASSWORD`.\nAWS ECR: the key’s id goes into `BERITE_SCAN_REGISTRY_USER`, its secret into `BERITE_SCAN_REGISTRY_PASSWORD`.',
    },
    profile: 'registry', on: [], ca: 'BERITE_SCAN_REGISTRY_CA_FILE', storage: 'BERITE_SCAN_REGISTRY_STORAGE_URL' },
  { id: 'model', sec: 'ai', name: 'Your model server', text: 'Explains a finding and suggests a fix.', docs: 'use/ai-assist', read: model,
    make: 'Start a model server that speaks the OpenAI API, for example Ollama. Note its address and the model’s name.',
    env: ['BERITE_AI_BASE_URL', 'BERITE_AI_MODEL', 'BERITE_AI_API_KEY'], profile: 'ai', on: ['ai.enabled'] },
  { id: 'mcp', sec: 'ai', name: 'Coding agents (MCP)', text: 'Lets an agent read findings and fix them.', docs: 'use/mcp', read: mcp,
    make: 'Choose what agents may do: `read` lets them read, `on` also lets them start scans and ignore findings.', env: ['BERITE_MCP'], on: [] },
]

// ---------- the state of each, from the API's answers `d`: {repos, openproject, …}, and d.errors for the calls that failed
const token = (set, error) => (set ? (error?.endsWith('_auth') ? 'Set, not accepted' : 'Set') : set === false ? 'Not set' : 'Not known yet')
const off = (facts, fact = '') => ({ state: 'off', fact, facts })
const sees = (state) => (fact, why, facts, fix, message, next) => ({ state, fact, why, facts, fix, message, next }) // message: the other side's own words; next: a sentence after them
const attention = sees('attention'), unchecked = sees('unchecked'), unknown = sees('unknown')
const NO_WORKER = 'no worker has reported yet'
const WHAT = { repos: 'the repositories', connections: 'the saved Git servers', openproject: 'the OpenProject state', taiga: 'the Taiga state', chat: 'the chat state', outbound: 'the destinations', scans: 'the scans', registry: 'the registry’s images', meta: 'the server’s settings' }
export const lostText = (key, message) => `Couldn’t load ${WHAT[key]}: ${message}.`
const lost = (d, key) => unknown('its state didn’t load', lostText(key, d.errors[key] ?? 'the answer has no such field'))

// The worker reads the settings of git, chat and the clouds only when it starts, and then writes the time to every provider.
const lastStart = (d) => Date.parse(d.repos?.providers?.[0]?.since)
/** `worker` in GET /v1/repos when none runs with today's settings: a few words for the card, and the whole sentence. */
const WORKER = {
  starting: ['Berite has just started', 'Berite has just started, and its worker hasn’t reported yet. Load this page again in two minutes.'],
  stopped: ['the worker isn’t running', 'Berite’s worker isn’t running with these settings, so no scan runs and nothing is checked. Its log says why: with Compose, docker compose logs worker.'],
}
/** Connected needs something that used the login since the last start: `at` is when it did; next: what checks it again. */
function connected(d, at, fact, facts, why, next) {
  const start = lastStart(d)
  if (Number.isNaN(start) || !d.repos.worker) return lost(d, 'repos')
  if (WORKER[d.repos.worker]) return unchecked(...WORKER[d.repos.worker], facts)
  if (Date.parse(at) >= start) return { state: 'connected', fact, why, facts }
  return unchecked(`worked on ${dayText(at)}`, `Worked on ${dayText(at)}. Berite has restarted since, so today’s settings aren’t checked yet.`, facts, undefined, undefined, next)
}
/** After a failure from before the last start: a restart alone repairs nothing. */
const restarted = (d, at, what) => (Date.parse(at) < lastStart(d) ? `Berite has restarted since then. The next ${what} shows whether it works.` : undefined)
const sentences = (...list) => list.filter(Boolean).join(' ') || undefined
const ranAt = (scan) => scan.started_at ?? scan.created_at // it used the settings of then

// an error class in a few words for the card; the panel has the whole sentence
const SHORT = { auth: 'login not accepted', cert: 'certificate not trusted', unreachable: 'not reachable', rejected: 'request refused', encrypted: 'room is encrypted', joined: 'not in the room' }
const short = (error, other) => SHORT[error?.split('_').at(-1)] ?? other
/**
 * The settings to change for an error class: a new login, the CA file, the address, or `rooms`, where a chat server refused.
 * undefined when no setting is wrong: then the panel has no "Fix it", and its sentence says what to do.
 */
function fix(i, error, login, rooms = []) {
  const cls = error?.split('_').at(-1), check = (names) => (names.length ? { env: names } : undefined)
  if (cls === 'cert' && i.ca) return check([i.ca])
  if (cls === 'unreachable') return check([...i.env, i.storage ?? ''].filter((e) => (e.endsWith('_URL') && e !== 'BERITE_PUBLIC_URL') || e === i.ca))
  const listed = ['rejected', 'encrypted'].includes(cls) && check(i.env.filter((e) => rooms.includes(e)))
  if (listed) return listed
  if (cls === 'auth' || cls === 'rejected') return { text: i.renew, env: login }
}

/** What the worker found out about a login saved here: a few words for the card, and the sentence. */
const TROUBLE = {
  refused: [SHORT.auth, (n) => `${n} doesn’t accept the token: it is wrong, deleted or expired, or its user is blocked. Make a new one and change the login.`],
  untrusted: [SHORT.cert, (n) => `The certificate of this ${n} isn’t trusted. If it comes from your own certificate authority, add that one’s certificate: change the login.`],
  unreachable: [SHORT.unreachable, (n) => `Berite got no answer from ${n}’s API. Check the address, and that the server runs.`],
  changed: ['changed outside Berite', () => 'Somebody changed this server in the database and not on this page, so Berite doesn’t use it. Check the address, then save it again with its token.'],
  lost: ['its login is gone', () => 'The key for this login was lost, so nobody can open it any more. Save it again with its token.'],
}
/** One Git server, an entry `p` of GET /v1/repos' providers: saved here (p.connection is its number), or from .env. */
function server(i, p, d) {
  const saved = p.connection != null, repos = d.repos.repos.filter((r) => onServer(r, p))
  // each repository's newest scan that says whether a clone worked: it has the commit it cloned, or failed on the way there.
  // One from before the login was saved says nothing about it
  const cloned = (id) => d.scans?.find((s) => s.repo_id === id && !(Date.parse(ranAt(s)) < Date.parse(p.saved_at)) && (s.commit || ['clone_failed', 'clone_timeout', 'git_cert', 'git_network', 'proxy_not_ready'].includes(s.error)))
  const clones = repos.map((r) => ({ ...cloned(r.id), name: r.full_name })).filter((s) => s.id).sort((a, b) => b.id - a.id)
  const last = clones.find((s) => !s.commit) ?? clones[0] // a public repository that works must not hide a private one that doesn't
  const facts = [['Address', p.host], ['Token', token(p.token_set, p.check_error === 'refused' ? 'git_auth' : null)], ['Webhook secret', p.webhook ? 'Set' : 'Not set'], ['Repositories', repos.length.toLocaleString('en')],
    last && [last.commit ? 'Last clone' : 'Last clone failed', `${last.name}, ${when(last.finished_at ?? last.created_at)}`]]
  const login = i.env.filter((e) => e.endsWith('_TOKEN')), [fact, why] = (saved && TROUBLE[p.check_error]) || []
  if (fact) return attention(fact, why(i.name), facts, {})
  if (last && !last.commit) return attention('the last clone failed', (last.error !== 'proxy_not_ready' && noTokenText(p)) || errorText(last.error), facts,
    saved ? {} : last.error === 'clone_failed' ? { text: i.renew, env: login } : fix(i, last.error), undefined, saved ? undefined : restarted(d, ranAt(last), 'scan'))
  if (p.token_set === false) return off(facts, repos.length || p.saved_at ? 'public repositories only' : p.name === 'gitea' ? 'no token yet' : '')
  if (p.token_set == null) return unchecked(NO_WORKER, tokenText(p), facts)
  // no clone proves the token: git sends it only when the server asks for one, and a public repository never does. The worker's
  // own check does, once per start and after each repository scan; it says nothing about which repositories the token may read
  if (p.check_error === 'refused') return attention(SHORT.auth, `${i.name} doesn’t accept the token: it is wrong, deleted or expired, or its user is blocked. Make a new one and set it as ${login[0]}.`, facts, { text: i.renew, env: login })
  if (!d.scans) return lost(d, 'scans')
  if (saved && !p.checked_at) return unchecked('not tested yet', 'Berite hasn’t tested this login yet.', facts)
  // without an address the host is gitlab.com, and the worker's start sends no token there before a repository of it is registered
  if (!p.checked_at && p.host === 'gitlab.com' && !repos.some((r) => r.url?.startsWith('https://gitlab.com/'))) {
    return unchecked('token set', 'BERITE_GITLAB_URL is empty, so the token is for gitlab.com. Berite checks it there once you add a repository from gitlab.com. If you run your own GitLab, set BERITE_GITLAB_URL.', facts)
  }
  if (!p.checked_at) return unchecked('token set', `Berite hasn’t checked the token yet. It asks ${i.name} when it starts and after each repository scan.`, facts)
  const at = `${dayText(p.checked_at)} ${when(p.checked_at).slice(11)}`
  if (p.check_error) return unchecked('no answer to the token check', `Berite couldn’t check the token on ${at}: ${i.name} didn’t answer as expected. Check that git-api-proxy runs. Berite asks again after the next repository scan.`, facts)
  // what was found out about a saved login outlives a restart
  return connected(d, saved ? d.repos.providers[0].since : p.checked_at, 'token accepted', facts, `${i.name} accepts the token, checked on ${at}.`)
}
/** Every Git server of `d`, {repos, scans}, with its state; `p` is its entry in GET /v1/repos. */
export const gitServers = (d) => d.repos.providers.map((p) => {
  const s = server(INTEGRATIONS.find((i) => i.id === p.name), p, d)
  return { ...s, p, facts: (s.facts ?? []).filter(Boolean) }
})

const WORST = ['attention', 'unknown', 'unchecked', 'connected']
/** A kind of Git server: the state of the worst one. key: whether logins can be saved here (undefined: the api doesn't say);
 *  lines: what the worker does with the kind's lines in .env. */
function git(i, d) {
  if (!d.repos?.providers) return lost(d, 'repos')
  if (d.errors?.connections) return lost(d, 'connections')
  const kind = i.id === 'forgejo' ? 'gitea' : i.id, servers = gitServers(d).filter((s) => s.p.name === kind)
  const more = { key: d.connections?.key_set, lines: d.connections?.env?.find((e) => e.kind === kind), servers }
  if (i.id === 'forgejo') return { ...(!servers.length ? off() : unknown('Berite can’t tell it from Gitea', servers.length > 1 || servers[0].p.connection != null ? 'Your Gitea and Forgejo servers are in one list, under Gitea: Berite can’t tell the two apart.'
    : `${servers[0].p.host} is set. It may be a Gitea or a Forgejo server: Berite can’t tell the two apart, so its state is under Gitea.`)), ...more }
  const used = servers.filter((s) => s.state !== 'off').sort((a, b) => WORST.indexOf(a.state) - WORST.indexOf(b.state)), [first] = used
  const state = { ...(first ?? servers[0] ?? off()), ...more }
  if (used.length > 1) state.fact = first.state === 'connected' ? plural(used.length, 'server') : `${first.p.title ?? first.p.host}: ${first.fact}`
  if (servers.length > 1 && first?.state === 'attention') state.server = first.p.connection ?? 'env' // the one its card opens
  return more.lines?.state === 'changed' && state.state !== 'attention' ? { ...state, state: 'attention', fact: 'changed in .env, not used', fix: {} } : state
}

function ticket(i, d) {
  const o = d[i.id], t = TOOLS[i.id]
  if (o?.enabled == null) return lost(d, i.id)
  if (!o.enabled) return off()
  const login = i.env.filter((e) => e.endsWith('_TOKEN')), send = o.last_send
  // a list read after it used the same login, and worked
  const refused = !o.error && send?.status === 'failed' && !(Date.parse(send.at) <= Date.parse(o.refreshed_at)) ? send.error : null
  const facts = [['Address', o.host], ['Token', token(o.token_set, o.error ?? refused)], ['Projects', o.projects.length.toLocaleString('en')], ['Last read', o.refreshed_at ? when(o.refreshed_at) : 'Never'],
    send && ['Last send', `${send.status === 'failed' ? 'Failed' : 'Sent'}, ${when(send.at)}`]]
  if (o.token_set === false) return attention('no token', ticketWhy(i.id, `${i.id}_off`), facts, { text: i.make, env: login })
  if (o.error) return attention(short(o.error, 'the last read failed'), ticketWhy(i.id, o.error), facts, fix(i, o.error, login), o.message)
  if (o.token_set == null || !o.refreshed_at) return unchecked(NO_WORKER, `No worker has read the project list from ${o.host} yet. It does when it starts.`, facts)
  if (refused) return attention(short(refused, 'the last send failed'), ticketWhy(i.id, refused, 'Test'), facts, fix(i, refused, login))
  if (!o.projects.length) return attention('no project to send to', `${noProjects(t)}.`, facts)
  return connected(d, o.refreshed_at, plural(o.projects.length, 'project'), facts)
}

const ALERT = 'Only a new critical or high problem causes one.'
function chat(i, d) {
  if (!d.chat || d.chat.server === undefined) return lost(d, 'chat')
  if (d.chat.server !== i.id) return { ...off(), why: d.chat.server && `Berite uses one chat server at a time, now ${SERVERS[d.chat.server] ?? d.chat.server}. ${i.name} would replace it.`,
    replaces: INTEGRATIONS.find((x) => x.id === d.chat.server) }
  const s = readChat(d.chat), { alerts, commands } = d.chat, login = ['BERITE_CHAT_ALERT_TOKEN']
  const facts = [['Address', d.chat.host], ['Alerts', s.alertsState], s.last && ['Last alert', `${s.failed ? 'Failed' : 'Sent'}, ${when(s.last.at)}`], ['Commands', s.cmdState],
    s.sync.at && ['Last sync', when(s.sync.at)]]
  const again = alerts.on && restarted(d, s.last?.at, 'alert')
  if (s.failed) return attention(short(s.last.error, 'the last alert failed'), s.failure, facts, fix(i, s.last.error, login, ['BERITE_CHAT_ALERT_CHANNEL']), s.last.message, sentences(again, again && ALERT))
  if (s.matrix && commands.on && (s.sync.error || !s.listening)) return attention(short(s.sync.error, 'not listening for commands'), s.syncText, facts, fix(i, s.sync.error, login, ['BERITE_CHAT_CHANNELS', s.sync.error === 'chat_rejected' && 'BERITE_CHAT_USERS']), s.sync.message)
  if (alerts.token_set == null) return unchecked(NO_WORKER, s.alertsText, facts)
  if (!alerts.on && !commands.on) return attention('alerts and commands are off', `${s.alertsText} ${s.cmdText}`, facts,
    { text: alerts.token_set ? undefined : i.make, env: i.env.filter((e) => (alerts.token_set ? e === 'BERITE_CHAT_ALERT_CHANNEL' : e.startsWith('BERITE_CHAT_ALERT_'))) }) // Zulip refuses to start with a token alone
  // an alert arrived, or the homeserver answered the worker's sync, which reads the commands: each proves only itself
  const proofs = [['alerts', s.last?.at], ['commands', s.matrix && commands.on && s.sync.at]].filter(([, at]) => at).sort(([, a], [, b]) => Date.parse(b) - Date.parse(a))
  const works = ['alerts', 'commands'].filter((w) => proofs.some(([p, at]) => p === w && Date.parse(at) >= lastStart(d)))
  const NO_COMMANDS = 'Commands are on, but Berite can’t tell whether one has ever arrived.'
  if (proofs.length) return connected(d, proofs[0][1], `${works.join(' and ')} work`, facts,
    sentences(works.includes('alerts') && 'The last alert arrived.', s.matrix ? works.includes('commands') && 'Berite reads the commands.' : commands.on && NO_COMMANDS,
      alerts.on && !works.includes('alerts') && `The alerts aren’t checked yet. ${ALERT}`), alerts.on ? `The next alert checks them. ${ALERT}` : undefined)
  return unchecked(`${[alerts.on && 'alerts', commands.on && 'commands'].filter(Boolean).join(' and ')} on`, alerts.on ? `Alerts are on. Berite can’t check them before the first alert. ${ALERT}` : NO_COMMANDS, facts)
}

const PAUSE = 'Berite starts the next scan at the earliest an hour after the last one, also after a failed one.'
function cloud(i, d) {
  if (!d.outbound?.destinations) return lost(d, 'outbound')
  // "AWS cloud scans (Prowler)", "Kubernetes cluster scans (Kubescape)": listed once the worker started with the login
  if (!d.outbound.destinations.some((x) => x.feature.startsWith(`${cloudName(i.id)} cl`))) {
    return d.repos?.providers?.some((p) => p.token_set == null) ? unknown(NO_WORKER, 'No worker has reported yet, so it isn’t known whether the login is set.') : off()
  }
  if (!d.scans) return lost(d, 'scans')
  const scans = d.scans.filter((s) => s.cloud === i.id && (s.status === 'done' || (s.status === 'failed' && s.error !== 'cloud_not_configured')))
  const [last] = scans, worked = scans.find((s) => s.status === 'done'), day = (s) => when(s.finished_at ?? s.created_at)
  const facts = [['Login', token(true, last?.error)], worked?.cloud_accounts?.length && [i.id === 'kubernetes' ? 'Cluster' : CLOUDS[i.id][1], worked.cloud_accounts.join(', ')],
    last && ['Last scan', `${last.status === 'done' ? 'Done' : 'Failed'}, ${day(last)}`], worked && worked !== last && ['Last worked', day(worked)]]
  if (!last) return unchecked('login set', 'Login set. Berite can’t check it before the first scan.', facts)
  if (last.status === 'failed') return attention(short(last.error, 'the last scan failed'), errorText(last.error), facts, fix(i, last.error, i.login), undefined, sentences(restarted(d, ranAt(last), 'scan'), i.id !== 'kubernetes' && PAUSE))
  return connected(d, ranAt(last), `last scan ${day(last).slice(0, 10)}`, facts, undefined, 'The next scan checks them.')
}

function registry(i, d) {
  const r = d.registry
  if (r?.host === undefined || !r.lines) return lost(d, 'registry')
  if (!r.host) return off()
  // done, or an image refused: the registry let the scan in. registry_*: it didn't. Any other failure says nothing about it
  const told = r.lines.filter((l) => l.status === 'done' || /^(registry|image)_/.test(l.error)).sort((a, b) => Date.parse(b.finished_at) - Date.parse(a.finished_at))
  // the address is the same for every line, so the newest scan counts; but a login can lack one project or permission,
  // so a line refused since the last start isn't hidden by another one that works
  const last = told.find((l) => /_(auth|configured)$/.test(l.error) && !(Date.parse(l.finished_at) < lastStart(d))) ?? told[0]
  const broken = last?.error?.startsWith('registry_') ? last.error : null, bad = r.lines.filter((l) => l.status === 'failed').length
  const facts = [['Address', r.host], ['Login', token(r.login_set, broken)], ['Images', `${r.lines.length}${bad ? `, the last scan of ${bad} failed` : ''}`],
    last && [last.status === 'failed' ? 'Last scan failed' : 'Last scan', `${last.image.replace(`${r.host}/`, '')}, ${when(last.finished_at)}`]]
  if (!r.lines.length) return attention('no image listed', 'Berite has the registry’s address, but no image to scan.', facts, { env: ['BERITE_SCAN_REGISTRY_IMAGES'] })
  if (r.login_set === false) return attention('no login', 'The worker has no login for the registry. Set BERITE_SCAN_REGISTRY_USER and BERITE_SCAN_REGISTRY_PASSWORD, then run docker compose up -d.', facts, { text: i.make, env: i.login })
  if (r.login_set == null) return unchecked(NO_WORKER, 'No worker has reported yet, so it isn’t known whether the login is set.', facts)
  if (!last) return unchecked('login set', 'Login set. Berite can’t check it before the first scan.', facts)
  // Compose stops the old worker before the new one starts, so a scan that ended since the start used today's settings
  if (broken) return attention(short(broken, 'the last scan failed'), errorText(broken, 'registry'), facts, fix(i, broken, i.login), last.message, restarted(d, last.finished_at, 'scan'))
  return connected(d, last.finished_at, plural(r.lines.length, 'image'), facts, 'The registry let the last scan in.', 'The next scan checks them.')
}

function model(i, d) {
  const ai = d.meta?.ai
  if (!ai) return lost(d, 'meta')
  if (!ai.enabled) return off()
  return unchecked(`model ${ai.model}`, 'Set. Berite doesn’t say whether the model server answers. To test it, select Explain in a finding.',
    [['Model', ai.model], ['Address', d.outbound?.destinations?.find((x) => x.feature.startsWith('AI assist'))?.host]])
}

function mcp(i, d) {
  const on = d.meta?.mcp?.enabled
  if (on == null) return lost(d, 'meta')
  return on ? unchecked('turned on', 'Turned on at /mcp. Berite doesn’t say whether an agent has ever connected.') : off()
}

/** Every integration with its state, from the answers `d`. A fact without a value is left out. */
export const readStates = (d) => INTEGRATIONS.map((i) => {
  const s = i.read(i, d)
  return { ...i, ...s, facts: (s.facts ?? []).filter((f) => f?.[1]) }
})

// ---------- the answers, read once for the menu's number and the page
const answers = shallowRef(null) // null = not read yet; {errors, repos, …}
const SOURCES = { repos: getRepos, scans: loadLatest, ...Object.fromEntries(['connections', 'openproject', 'taiga', 'chat', 'outbound', 'registry', 'meta'].map((k) => [k, () => getJson(`/v1/${k}`)])) }
export const readAt = shallowRef(0) // when they were read
/** every: with all the scans, for the page; the menu reads the newest 100. */
export async function loadStates(every = false) {
  const keys = Object.keys(SOURCES), got = await Promise.allSettled(keys.map((k) => SOURCES[k](every)))
  if (got.some((r) => r.reason?.status === 401)) return // signed out
  const d = { errors: {} }
  got.forEach((r, n) => { if (r.status === 'fulfilled') d[keys[n]] = r.value ?? true; else d.errors[keys[n]] = r.reason.message })
  answers.value = d
  readAt.value = Date.now()
}
/** One answer, and its change by the page's test. */
export const answerOf = (key) => answers.value?.[key] ?? null
export const setAnswer = (key, value) => { answers.value = { ...answers.value, [key]: value } }
/** Reads the Git servers again, after a change and while one is tested. */
export async function readGit() {
  const [connections, repos] = await Promise.all([getJson('/v1/connections'), getRepos()])
  answers.value = { ...answers.value, connections, repos }
}
/** The one sentence for a worker that doesn't run, '' otherwise. */
export const workerDown = computed(() => (answers.value?.repos?.worker === 'stopped' ? WORKER.stopped[1] : ''))
export const failures = computed(() => Object.entries(answers.value?.errors ?? {}).map(([k, message]) => lostText(k, message)))
export const integrations = computed(() => answers.value && readStates({ ...answers.value, scans: answers.value.errors.scans ? undefined : latest.value }))
