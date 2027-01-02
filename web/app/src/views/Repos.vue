<script setup>
import { ref, computed, watch, onMounted } from 'vue'
import { all, may, newScans, getRepos, repoCount, addRepo, removeRepo, startScan, isLive, stateWord, usePoll } from '../api.js'
import { gitServers } from '../integrations.js'
import IntegrationState from '../components/IntegrationState.vue'
import { when, plural, providerName, tokenText, repoNote, onServer, webhookText, refText, twin, focusId } from '../format.js'

// GET /v1/repos: {repos, providers}; scans give each repo its latest scan
const data = ref(null) // null = loading
const scans = ref([])
const error = ref('')
const live = ref('')
const liveScan = ref(0) // the scan the live line names, linked

async function load() {
  error.value = ''
  try {
    const [d, s] = await Promise.all([getRepos(), all('/v1/scans', 'scans')])
    data.value = d
    scans.value = s
    kick()
  } catch (e) {
    if (e.status !== 401) error.value = `Couldn't load repositories: ${e.message}.`
  }
}
// the first load reads every scan (each repo's last one can be old); the poll reads only the new and live ones
const kick = usePoll(() => newScans(scans), () => scans.value.some((s) => s.repo_id && isLive(s)))
onMounted(load)

const repos = computed(() => data.value?.repos ?? [])
watch(repos, (r) => { repoCount.value = r.length }) // added or removed here: the menu counts along
// a repo whose owner/repo is also on another provider gets it in the names read without the URL (buttons, forms, live lines)
const urls = computed(() => repos.value.map((x) => x.url))
const name = (r) => r.full_name + twin(r.url, urls.value)
const providers = computed(() => data.value?.providers ?? [])
// the same state and words as on Integrations: a clone that failed, or what the worker's check of the token found
const servers = computed(() => (data.value ? gitServers({ errors: {}, repos: data.value, scans: scans.value }) : []))
// "github.com, gitlab.com or git.example.org"
const hosts = computed(() => new Intl.ListFormat('en-GB', { type: 'disjunction' }).format(new Set(providers.value.length ? providers.value.map((p) => p.host) : ['github.com', 'your GitLab host'])))
/** "GitHub", and with its name where two logins are saved for one server: "GitHub, acme". */
const serverName = (p) => providerName(p.name) + (p.title && providers.value.some((x) => x !== p && x.host === p.host) ? `, ${p.title}` : '')
const serverOf = (r) => providers.value.find((p) => onServer(r, p)) ?? { name: r.provider }
const lastScan = (r) => scans.value.find((s) => s.repo_id === r.id) // newest first
// the soonest scheduled rescan of any of its refs (null on every scan while BERITE_RESCAN_INTERVAL is off)
const nextRescan = (r) => scans.value.filter((s) => s.repo_id === r.id && s.next_rescan_at).map((s) => s.next_rescan_at).sort()[0]
// said where a scan is started, so a missing token is known before the clone fails
const tokenNote = (r) => repoNote(r, providers.value)

// add by URL; the API's 400 names the allowed hosts and shows at the field
const url = ref('')
// with two logins for one server, the Admin says which one the repository uses
const logins = computed(() => {
  const host = /^https:\/\/([^/]+)\//i.exec(url.value.trim())?.[1].toLowerCase(), l = providers.value.filter((p) => p.connection != null && p.host === host)
  return l.length > 1 ? l : []
})
const picked = ref(0)
// a repository that is in the list already keeps its login unless the Admin picks another
const listed = computed(() => repos.value.find((r) => r.url === url.value.trim().replace(/(\.git)?\/*$/, ''))?.connection)
const login = computed(() => logins.value.find((p) => p.connection === picked.value) ?? logins.value.find((p) => p.connection === listed.value) ?? logins.value[0])
const adding = ref(false)
const addError = ref('')
async function add() {
  const u = url.value.trim()
  if (!u || adding.value) return
  adding.value = true
  addError.value = ''
  try {
    const use = login.value
    const r = await addRepo(u, use?.connection)
    const known = repos.value.find((x) => x.id === r.id)
    if (data.value) data.value.repos = known ? repos.value.map((x) => (x === known ? r : x)) : [r, ...repos.value] // no list (load failed): the live line still says it
    url.value = ''
    picked.value = 0
    live.value = !known ? `Added ${name(r)}.` : use && known.connection !== r.connection ? `${name(r)} uses the login ${use.title} now.` : `${name(r)} is already in the list.`
    liveScan.value = 0
  } catch (e) {
    if (e.status !== 401) addError.value = `Couldn't add the repository: ${e.message}.`
  } finally { adding.value = false }
}

// one row form at a time: { id, what: 'scan' | 'remove' }
const open = ref(null)
const refName = ref('')
const busy = ref(false)
const rowError = ref('')
function show(r, what) {
  open.value = { id: r.id, what }
  refName.value = ''
  rowError.value = ''
  focusId(what === 'scan' ? `ref-${r.id}` : `rm-cancel-${r.id}`) // the safe choice has focus in a confirm
}
function close() {
  const o = open.value
  open.value = null
  rowError.value = ''
  if (o) focusId(`${o.what}-${o.id}`)
}
async function scan(r) {
  if (busy.value) return
  const ref_ = refName.value.trim()
  busy.value = true
  rowError.value = ''
  try {
    const { id } = await startScan({ repo_id: r.id, ...(ref_ && { ref: ref_ }) })
    live.value = `Scan ${id} of ${r.full_name}@${ref_ || 'HEAD'}${twin(r.url, urls.value)} is queued.`
    liveScan.value = id
    await newScans(scans).catch(() => {}) // the scan has started: a failed list read must not say it hasn't
    kick()
    close()
  } catch (e) {
    if (e.status !== 401) rowError.value = `Couldn't start the scan: ${e.message}.`
  } finally { busy.value = false }
}
async function remove(r) {
  if (busy.value) return
  busy.value = true
  rowError.value = ''
  try {
    await removeRepo(r.id)
  } catch (e) {
    if (e.status !== 404) { // 404: already gone, so the row goes anyway
      if (e.status !== 401) rowError.value = `Couldn't remove ${name(r)}: ${e.message}.`
      busy.value = false
      return
    }
  }
  data.value.repos = repos.value.filter((x) => x.id !== r.id)
  open.value = null
  live.value = `Removed ${name(r)}. Its scans and findings stay.`
  liveScan.value = 0
  busy.value = false
  focusId(may('admin') ? 'repo-url' : 'main')
}

const summary = computed(() => (repos.value.length
  ? `${plural(repos.value.length, 'repository', 'repositories')}. A scan clones one branch or commit in a sandbox that reaches only that host.`
  : 'No repositories yet.'))
</script>

<template>
  <div>
    <div class="title-row">
      <div>
        <h1>Repositories</h1>
        <p class="sub">
          <template v-if="data">{{ summary }}</template>
          <span v-else-if="!error" class="skel" />
        </p>
      </div>
      <form v-if="may('admin')" class="start" @submit.prevent="add">
        <label for="repo-url">Repository URL</label>
        <input id="repo-url" v-model="url" name="url" class="input mono" inputmode="url" autocomplete="off" spellcheck="false" required
          aria-describedby="repo-url-hint repo-add-error" :aria-invalid="addError ? 'true' : null">
        <template v-if="login">
          <label for="repo-login">Login</label>
          <select id="repo-login" class="select" :value="login.connection" @change="picked = Number($event.target.value)"><option v-for="p in logins" :key="p.connection" :value="p.connection">{{ p.title }}</option></select>
        </template>
        <button class="btn primary" type="submit" :aria-disabled="adding">{{ adding ? 'Adding…' : 'Add repository' }}</button>
        <p id="repo-url-hint" class="hint">An https URL on {{ hosts }}, such as <code>https://github.com/owner/repo</code>.</p>
        <p id="repo-add-error" class="field-error" role="alert">{{ addError }}</p>
      </form>
    </div>

    <p class="live" aria-live="polite">{{ live }} <RouterLink v-if="liveScan" :to="`/scans/${liveScan}`">Open scan {{ liveScan }}</RouterLink></p>

    <p v-if="error" class="banner" role="alert">{{ error }} <button class="link" type="button" @click="load">Retry</button></p>

    <template v-else>
      <section class="panel providers" aria-labelledby="providers-h">
        <h2 id="providers-h" class="sr-only">Git providers</h2>
        <ul>
          <li v-for="{ p, ...s } in servers" :key="p.connection ?? p.name">
            <div>
              <h3>{{ serverName(p) }}</h3>
              <IntegrationState :of="s" fact />
              <p class="muted">{{ s.why || tokenText(p) }}<template v-if="may('admin') && p.connection != null && (s.fix || p.token_set === false)">{{ ' ' }}<RouterLink :to="{ path: '/integrations', query: { open: p.name, server: p.connection } }">{{ s.fix ? 'Fix it' : 'Add a login' }}<span class="sr-only"> for {{ serverName(p) }}, {{ p.host }}</span></RouterLink></template></p>
            </div>
            <span class="mono muted">{{ p.host }}</span>
            <span class="muted">{{ webhookText(p) }}</span>
          </li>
          <li v-if="!data"><span class="skel" /></li>
        </ul>
        <p v-if="providers.some((p) => p.token_set === false)" class="muted note">Without a token, public repositories still clone; private ones fail, and pull requests get no status or comment.</p>
      </section>

      <div v-if="data && !repos.length" class="panel empty">
        <strong>{{ may('admin') ? 'Add your first repository' : 'No repositories yet' }}</strong>
        <p v-if="!may('admin')">An Admin adds the first one.</p>
        <p v-else>Paste a {{ providers.some((p) => p.name === 'gitea') ? 'GitHub, GitLab or Gitea' : 'GitHub or GitLab' }} URL above. Then scan a branch or a commit; the findings show up like a directory’s.</p>
      </div>

      <div v-else class="list panel">
        <table class="repos">
          <caption class="sr-only">Repositories, newest first.</caption>
          <thead>
            <tr>
              <th scope="col">Repository</th>
              <th scope="col" class="c-wide">Provider</th>
              <th scope="col" class="c-dir">Last scan</th>
              <th scope="col" class="c-wide">Added</th>
              <th v-if="may('member')" scope="col"><span class="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody v-if="!data">
            <tr v-for="i in 3" :key="i"><td colspan="5"><span class="skel" /></td></tr>
          </tbody>
          <tbody v-else>
            <template v-for="r in repos" :key="r.id">
              <tr :class="{ 'is-selected': open?.id === r.id }">
                <td>
                  <span class="name mono">{{ r.full_name }}</span><!-- the URL under it names the host -->
                  <span class="sub mono path">{{ r.url }}</span>
                  <span v-if="lastScan(r)" class="sub phone">Scan {{ lastScan(r).id }}: {{ stateWord(lastScan(r)) }}, {{ refText(lastScan(r)) }}</span>
                </td>
                <td class="c-wide">{{ serverName(serverOf(r)) }}</td>
                <td class="c-dir">
                  <template v-if="lastScan(r)">
                    <RouterLink class="mono" :to="`/scans/${lastScan(r).id}`">Scan {{ lastScan(r).id }}</RouterLink>
                    <span class="sub"><span class="state" :class="`st-${lastScan(r).status}`">{{ stateWord(lastScan(r)) }}</span> · <span class="mono">{{ refText(lastScan(r)) }}{{ lastScan(r).commit && lastScan(r).commit !== lastScan(r).ref ? ` (${lastScan(r).commit.slice(0, 7)})` : '' }}</span></span>
                    <span v-if="nextRescan(r)" class="sub">Next rescan <span class="mono">{{ when(nextRescan(r)) }}</span></span>
                  </template>
                  <span v-else class="muted">Not scanned yet</span>
                </td>
                <td class="c-wide c-seen mono">{{ when(r.created_at).slice(0, 10) }}</td>
                <td v-if="may('member')" class="actions">
                  <button :id="`scan-${r.id}`" class="btn" type="button" :aria-expanded="open?.id === r.id && open.what === 'scan'"
                    @click="open?.id === r.id && open.what === 'scan' ? close() : show(r, 'scan')">Scan<span class="sr-only"> {{ name(r) }}</span></button>
                  <button v-if="may('lead')" :id="`remove-${r.id}`" class="btn" type="button" :aria-expanded="open?.id === r.id && open.what === 'remove'"
                    @click="open?.id === r.id && open.what === 'remove' ? close() : show(r, 'remove')">Remove<span class="sr-only"> {{ name(r) }}</span></button>
                </td>
              </tr>
              <tr v-if="open?.id === r.id" class="rowform-row">
                <td colspan="5">
                  <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions -- Esc on a field or button inside bubbles up here; the form takes no focus -->
                  <form v-if="open.what === 'scan'" class="rowform" :aria-label="`Scan ${name(r)}`" @submit.prevent="scan(r)" @keydown.esc="close">
                    <label :for="`ref-${r.id}`">Branch or commit</label>
                    <input :id="`ref-${r.id}`" v-model="refName" name="ref" class="input mono" autocomplete="off" spellcheck="false"
                      :aria-describedby="`ref-hint-${r.id} row-error-${r.id}`" :aria-invalid="rowError ? 'true' : null">
                    <button class="btn primary" type="submit" :aria-disabled="busy">{{ busy ? 'Starting…' : 'Start scan' }}</button>
                    <button class="btn" type="button" @click="close">Cancel</button>
                    <p :id="`ref-hint-${r.id}`" class="hint">A branch name or a commit sha; empty scans the default branch. <strong v-if="tokenNote(r)" class="warn">{{ tokenNote(r) }}</strong></p>
                    <p :id="`row-error-${r.id}`" class="field-error" role="alert">{{ rowError }}</p>
                  </form>
                  <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions -- Esc on a button inside bubbles up here; this element takes no focus -->
                  <div v-else class="rowform confirm" role="group" :aria-labelledby="`rm-q-${r.id}`" @keydown.esc="close">
                    <p :id="`rm-q-${r.id}`">Remove <span class="mono">{{ name(r) }}</span> from Berite? Its scans and findings stay.</p>
                    <button class="btn danger" type="button" :aria-disabled="busy" @click="remove(r)">{{ busy ? 'Removing…' : 'Remove' }}</button>
                    <button :id="`rm-cancel-${r.id}`" class="btn" type="button" @click="close">Cancel</button>
                    <p :id="`row-error-${r.id}`" class="field-error" role="alert">{{ rowError }}</p>
                  </div>
                </td>
              </tr>
            </template>
          </tbody>
        </table>
      </div>
    </template>
  </div>
</template>
