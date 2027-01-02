<script setup>
import { ref, computed, watch, onMounted, nextTick } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { page, newScans, latest, liveKey, may, api, getRepos, startScan, importFile, isLive, stateWord, usePoll } from '../api.js'
import { when, whenShort, duration, plural, errorText, unchecked, scanLabel, scanName, providerName, noTokenText, twin, importText, bytes, shortDigest, CLOUDS, cloudName, sbomType, dash } from '../format.js'
import ScanProgress from '../components/ScanProgress.vue'

const router = useRouter()
const scans = ref(null) // null = loading
const error = ref('')
const mode = ref('path') // 'path' = a directory, 'target' = a web app URL (DAST), 'image' = a local image ref or a registry's line, 'cloud' = a cloud account, 'kubernetes' = the worker's cluster ({cloud: 'kubernetes'}), 'repo_id' = a registered repo; else also the API's field name
const path = ref('') // the directory, the URL, the repo's branch/commit, or the SBOM's product
const cloud = ref('aws')
const repoId = ref('')
const repoData = ref(null) // GET /v1/repos, loaded on mount
// Container image: one in the host's Docker, or a line of the registry this install is set up for
const registry = ref(null) // GET /v1/registry, loaded on mount; false = it couldn't be loaded
const lines = computed(() => (mode.value === 'image' && registry.value?.lines) || [])
const listed = ref('') // the chosen line's name; '' = type a local image
const pattern = computed(() => /:([^:]*[*?][^:]*)$/.exec(listed.value)?.[1])
const startError = ref('')
const starting = ref(false)
const mine = ref(0) // the scan started from this screen; its progress goes to the live line
const live = ref('')
// file too: the next mode's file input starts empty, so its hint must not name the last file
watch([mode, cloud, listed], () => { startError.value = ''; path.value = ''; file.value = null })
const MODES = [['path', 'Directory'], ['target', 'Web app URL'], ['image', 'Container image'], ['repo_id', 'Repository'], ['cloud', 'Cloud account'], ['kubernetes', 'Kubernetes cluster'], ['import', 'Import SARIF'], ['sbom', 'Import SBOM']]
const provider = computed(() => ({ cloud: cloud.value, kubernetes: 'kubernetes' })[mode.value]) // the API's `cloud`; undefined in the other modes
const FIELD = { path: 'Directory', target: 'URL', image: 'Image' }
// Import SARIF: a file from any tool, into a directory ('' = type one) or a registered repo (its default branch)
// Import SBOM: a CycloneDX or SPDX JSON file, or a CSV, under a product ('' = the name inside the SBOM; a CSV has none)
const MAX = { import: 20 * 1048576, sbom: 50 * 1048576 } // the API's caps (413 above them)
const file = ref(null)
const into = ref('')
const pickFile = (e) => { // on cancel too: that is what choosing the same file again sends, and it may have changed
  file.value = e.target.files[0] ?? null
  startError.value = file.value?.size > MAX[mode.value] ? `This file is ${bytes(file.value.size)}; the limit is ${MAX[mode.value] / 1048576}\u00a0MiB.` : ''
}
// the API's product errors go to the Product field, the rest to the file
const productError = computed(() => /under Product|file: name must|existing product/.test(startError.value))
const repo = computed(() => repoData.value?.repos.find((r) => r.id === repoId.value))
// the token state, said before the scan, not after a failed clone
const repoNote = computed(() => noTokenText(repoData.value?.providers.find((x) => x.name === repo.value?.provider)))

// twin repos (one path on two providers) are told apart against the listed scans
const label = (s) => scanLabel(s, scans.value ?? [])
const rowName = (s) => scanName(s, scans.value ?? [])

function line(s) {
  const of = `${s.type === 'import' ? 'Import' : 'Scan'} ${s.id} of ${label(s)}`
  if (s.status === 'done') return `${of} finished in ${duration(s.started_at, s.finished_at)}: ${plural(s.findings ?? 0, 'open finding')}, ${(s.new_findings ?? 0).toLocaleString('en')} new${s.reopened_findings ? `, ${s.reopened_findings.toLocaleString('en')} reopened` : ''}.${unchecked(s) ? ` ${unchecked(s)}.` : ''}`
  if (s.status === 'failed') return `${of} failed. ${errorText(s.error, s.type)}`
  if (s.status === 'canceled') return `${of} was canceled${s.progress ? ` at ${s.progress.done} of ${s.progress.total} checks` : ''}.`
  // this is the polite live line, so it names `done` only; it changes when a check ends, never every poll
  if (s.status === 'running' && s.progress && isLive(s)) return `${of} is running: ${s.progress.done} of ${s.progress.total} checks done.`
  return `${of} is ${stateWord(s)}.`
}
// the 202's scan replaces its row; it becomes this screen's scan, so the live line follows it to `canceled`
function patch(n) {
  scans.value = scans.value.map((s) => (s.id === n.id ? n : s))
  mine.value = n.id
  live.value = line(n)
  kick()
}

// ?status= and ?newest=true, which the dashboard's numbers link to: as the API's query, '' = every scan
const route = useRoute()
const STATUSES = ['queued', 'running', 'done', 'failed', 'canceled']
const filter = computed(() => {
  const { status, newest } = route.query
  return String(new URLSearchParams({ ...(STATUSES.includes(status) && { status }), ...(newest === 'true' && { newest }) }))
})
const filterText = computed(() => {
  const { status, newest } = Object.fromEntries(new URLSearchParams(filter.value))
  if (status === 'failed' && newest) return 'Only scans that failed in the last 30 days and haven’t worked since.'
  return `Only ${status ? `${status} scans` : 'the newest scan of each repository, image or account'}${status && newest ? ' that are the newest of their repository, image or account' : ''}.`
})
const listPath = computed(() => `/v1/scans${filter.value && `?${filter.value}`}`)
/** The button goes with the filter, so the focus goes to the page. */
async function showAll() { await router.replace({ query: {} }); document.getElementById('main').focus() }

// the newest 100 first; older pages only when asked, as nothing ever deletes a scan
const older = ref(false) // a full last page: the API may have older scans
const loadingOlder = ref(false)
const olderError = ref('')
async function load() {
  const from = listPath.value
  error.value = ''
  try {
    const p = await page(from, 'scans', 100)
    if (from !== listPath.value) return // another filter meanwhile
    scans.value = p
    older.value = p.length === 100
    kick()
  } catch (e) {
    if (e.status !== 401 && from === listPath.value) error.value = `Couldn't load scans: ${e.message}.`
  }
}
watch(filter, () => {
  if (route.path !== '/scans') return // on the way to another page
  scans.value = null
  older.value = false
  olderError.value = ''
  load()
})
async function loadOlder() {
  if (loadingOlder.value) return
  const from = listPath.value
  loadingOlder.value = true
  olderError.value = ''
  try {
    const p = await page(from, 'scans', 100, scans.value.at(-1).id)
    if (from !== listPath.value) return
    scans.value = [...scans.value, ...p]
    older.value = p.length === 100
    if (!older.value) focusLast()
  } catch (e) {
    if (e.status !== 401) olderError.value = `Couldn't load older scans: ${e.message}.`
  } finally { loadingOlder.value = false }
}
// the button is gone with the last page: focus stays at the end of the list
const focusLast = () => nextTick(() => document.getElementById(`scan-link-${scans.value.at(-1)?.id}`)?.focus())
/** A filtered list is read again as a whole, as a scan can leave it. */
async function readAgain() {
  const from = listPath.value, was = liveKey.value, had = document.activeElement
  const p = await page(from, 'scans', Math.min(1000, Math.max(100, scans.value?.length ?? 0)))
  if (from !== listPath.value) return
  if (was !== liveKey.value) return readAgain() // a scan started or ended while the answer was on its way
  scans.value = p
  await nextTick()
  if (had !== document.body && document.activeElement === document.body) document.getElementById('main').focus() // it was on a row that has left
}
async function refresh() {
  await newScans(filter.value ? latest : scans)
  if (filter.value) await readAgain()
  const m = latest.value.find((s) => s.id === mine.value)
  if (m) live.value = line(m)
}
// a filtered list can wait for a scan that isn't in it yet
const kick = usePoll(refresh, () => scans.value?.some((s) => isLive(s)) || (filter.value && latest.value.some((s) => isLive(s))))
// a scan that starts or ends changes which ones match, also when the menu saw it first
watch(liveKey, () => { if (filter.value && scans.value) readAgain().then(kick, () => {}) })
async function loadRepos() {
  try {
    repoData.value = await getRepos()
    if (!repo.value) repoId.value = repoData.value.repos[0]?.id ?? ''
  } catch { repoData.value = false } // Repository mode then says it couldn't load them
}
async function loadRegistry() {
  try { registry.value = await (await api('/v1/registry')).json() } catch { registry.value = false }
}
onMounted(() => { load(); if (may('member')) { loadRepos(); loadRegistry() } }) // the form's; a Viewer has none

async function submit() {
  const p = (mode.value === 'image' && listed.value) || path.value.trim()
  if (mode.value === 'import') return submitImport(p)
  if (mode.value === 'sbom') return submitSbom(p)
  const body = mode.value === 'repo_id' ? repo.value && { repo_id: repoId.value, ...(p && { ref: p }) } : provider.value ? { cloud: provider.value } : p && { [mode.value]: p }
  if (!body || starting.value) return
  starting.value = true
  startError.value = ''
  try {
    const { id } = await startScan(body)
    mine.value = id
    live.value = `Scan ${id} of ${mode.value === 'repo_id' ? `${repo.value.full_name}@${p || 'HEAD'}${twin(repo.value.url, repoData.value.repos.map((x) => x.url))}` : provider.value ? cloudName(provider.value) : p} is queued.`
    path.value = ''
    await refresh().catch(() => {}) // the scan has started: a failed list read must not say it hasn't
    kick()
  } catch (e) {
    // the API's own 400 text at the field ("DAST disabled", "target origin … is not in BERITE_DAST_TARGETS",
    // "cloud scanning not configured: set BERITE_AWS_… for the worker"; the worker reports its credentials at start)
    if (e.status !== 401) startError.value = `Couldn't start the scan: ${e.message}.${e.message === 'DAST disabled' ? ' Set BERITE_DAST_TARGETS on the server to turn it on.' : e.message.startsWith('cloud scanning not configured') ? ' Then restart the worker.' : ''}`
  } finally {
    starting.value = false
  }
}

async function submitImport(p) {
  const r = repoData.value?.repos?.find((x) => x.id === into.value)
  if (!file.value || (!r && !p) || file.value.size > MAX.import || starting.value) return
  starting.value = true
  startError.value = ''
  try {
    const { id, results } = await importFile(r ? { repo_id: r.id } : { path: p }, file.value)
    mine.value = id
    path.value = ''
    await refresh().catch(() => {}) // as in submit(): the import is in
    // after refresh, which says only "is queued"; the next poll says how it went
    live.value = `Import ${id} of ${file.value.name} into ${r ? r.full_name + twin(r.url, repoData.value.repos.map((x) => x.url)) : p}: ${plural(results, 'result')}, queued.`
    kick()
  } catch (e) {
    // the API's own 400 text at the field ("invalid SARIF: version must be \"2.1.0\"", "path: …")
    if (e.status !== 401) startError.value = `Couldn't import the file: ${e.message}.`
  } finally {
    starting.value = false
  }
}

const unused = ref({}) // the last SBOM import's scan id and, as text, the columns of its CSV that Berite ignored
async function submitSbom(name) {
  if (!file.value || file.value.size > MAX.sbom || starting.value) return
  starting.value = true
  startError.value = ''
  try {
    // Chromium doesn't read a file that was edited after it was chosen, which is what an error naming a row asks for
    const head = await file.value.slice(0, 65536).text().catch(() => { throw new Error('it has changed since you chose it. Choose it again') })
    const type = sbomType(head, file.value.name)
    if (type === 'text/csv' && !name) {
      startError.value = 'A CSV file names no product. Type a name under Product.'
      document.getElementById('scan-product').focus()
      return
    }
    const { id, product, components, without_purl: bare, ignored_columns: cols = [] } = await importFile(name ? { name } : {}, file.value, type)
    mine.value = id
    path.value = ''
    await refresh().catch(() => {}) // as in submit(): the import is in
    live.value = `Import ${id} of ${file.value.name} as ${product}: ${plural(components, 'component')}${bare ? `, ${bare.toLocaleString('en')} without a package URL` : ''}, queued.`
    // ten at most: a file can have thousands
    unused.value = { id, text: cols.length ? `${plural(cols.length, 'column')} ignored: ${cols.slice(0, 10).join(', ')}${cols.length > 10 ? ` and ${(cols.length - 10).toLocaleString('en')} more` : ''}.` : '' }
    kick()
  } catch (e) {
    // the API's 400 at the field ("invalid SBOM: specVersion must be …"); an SBOM that names no product needs the field
    // an SBOM naming a product that has imports: Product gets that name, so a second Import adds it as a version on purpose
    path.value = e.message.match(/^this SBOM names an existing product, (.*); pass \?name=\1 to add a version of it$/)?.[1] ?? path.value
    if (e.status !== 401) startError.value = `Couldn't import the file: ${e.message.replace(/^give \?name=: (.*)/, '$1. Type a name under Product').replace(/; pass \?name=.* to add a version of it$/, '. Product now has its name: import again to add this file as a version of it')}.`.replace('?.', '?')
  } finally {
    starting.value = false
  }
}

// earlier values for the field's datalist: an SBOM import's products, else the paths or refs of the other scans
const known = computed(() => (mode.value === 'repo_id' ? [] : [...new Set((scans.value ?? []).map((s) => (mode.value === 'sbom' ? s.sbom?.product : !s.sbom && !s.vm && s.type !== 'registry' && s[mode.value === 'import' ? 'path' : mode.value])).filter((p) => p && !p.startsWith('/')))]))
const summary = computed(() => {
  const s = scans.value?.[0]
  if (filter.value) return older.value ? `The newest ${scans.value.length.toLocaleString('en')} scans that match the filter.` : `${plural(scans.value.length, 'scan')} ${scans.value.length === 1 ? 'matches' : 'match'} the filter.`
  if (!s) return 'No scans yet.'
  if (s.status === 'done') return `The latest ${s.type === 'import' ? 'import' : 'scan'}, ${s.id} of ${rowName(s)}, finished at ${whenShort(s.finished_at)} with ${plural(s.findings ?? 0, 'open finding')}${unchecked(s) ? `; ${unchecked(s)}` : ''}.`
  if (s.status === 'failed') return `The latest ${s.type === 'import' ? 'import' : 'scan'}, ${s.id} of ${rowName(s)}, failed.`
  if (s.status === 'canceled') return `The latest scan, ${s.id} of ${rowName(s)}, was canceled.`
  return `Scan ${s.id} of ${rowName(s)} is ${stateWord(s)}.`
})
</script>

<template>
  <div>
    <div class="title-row">
      <div>
        <h1>Scans</h1>
        <p class="sub">
          <template v-if="scans">{{ summary }}</template>
          <span v-else-if="!error" class="skel" />
        </p>
      </div>
      <form v-if="may('member')" class="start" @submit.prevent="submit">
        <div class="seg" role="group" aria-label="What to scan">
          <button v-for="[m, word] in MODES" :key="m" type="button" :aria-pressed="mode === m" @click="mode = m">{{ word }}</button>
        </div>
        <template v-if="mode === 'repo_id'">
          <template v-if="repoData?.repos.length">
            <label for="scan-repo">Repository</label>
            <select id="scan-repo" v-model="repoId" name="repo_id" class="select span" aria-describedby="scan-path-hint">
              <option v-for="r in repoData.repos" :key="r.id" :value="r.id">{{ r.full_name }} ({{ providerName(r.provider) }})</option>
            </select>
            <label for="scan-ref">Branch or commit</label>
            <input id="scan-ref" v-model="path" name="ref" class="input mono" autocomplete="off" spellcheck="false"
              aria-describedby="scan-path-hint scan-start-error" :aria-invalid="startError ? 'true' : null">
            <button class="btn primary" type="submit" :aria-disabled="starting">{{ starting ? 'Starting…' : 'Start scan' }}</button>
            <p id="scan-path-hint" class="hint">Empty scans the default branch. <strong v-if="repoNote" class="warn">{{ repoNote }}</strong></p>
          </template>
          <p v-else class="hint span-all">
            <template v-if="repoData === false">Couldn't load the repositories. <button class="link" type="button" @click="loadRepos">Retry</button></template>
            <template v-else-if="repoData">No repositories yet. <RouterLink v-if="may('admin')" to="/repos">Add one under Repositories</RouterLink><template v-else>An Admin adds them</template>.</template>
          </p>
        </template>
        <template v-else-if="mode === 'import'">
          <label for="scan-file">SARIF file</label>
          <input id="scan-file" type="file" name="sarif" class="file span" accept=".sarif,.json,application/sarif+json,application/json" required
            aria-describedby="scan-path-hint scan-start-error" :aria-invalid="startError ? 'true' : null" @change="pickFile">
          <label for="scan-into">Into</label>
          <select id="scan-into" v-model="into" name="into" class="select" :class="{ span: !into }">
            <option value="">A directory…</option>
            <optgroup v-if="repoData?.repos.length" label="Repositories (default branch)">
              <option v-for="r in repoData.repos" :key="r.id" :value="r.id">{{ r.full_name }} ({{ providerName(r.provider) }})</option>
            </optgroup>
          </select>
          <template v-if="!into">
            <label for="scan-path">Directory</label>
            <input id="scan-path" v-model="path" name="path" class="input mono" list="scan-paths" autocomplete="off" spellcheck="false"
              required aria-describedby="scan-path-hint scan-start-error" :aria-invalid="startError ? 'true' : null">
            <datalist id="scan-paths"><option v-for="p in known" :key="p" :value="p" /></datalist>
          </template>
          <button class="btn primary" type="submit" :aria-disabled="starting">{{ starting ? 'Importing…' : 'Import' }}</button>
          <p id="scan-path-hint" class="hint"><template v-if="file">{{ file.name }}: {{ bytes(file.size) }}. </template>SARIF 2.1.0 from any tool (CodeQL, Semgrep, …), .sarif or .json, up to 20&nbsp;MiB. Its results become Code findings.</p>
        </template>
        <template v-else-if="mode === 'sbom'">
          <label for="scan-file">SBOM file</label>
          <input id="scan-file" type="file" name="sbom" class="file span" accept=".json,.csv,application/vnd.cyclonedx+json,application/spdx+json,text/csv" required
            aria-describedby="scan-path-hint scan-csv-hint scan-start-error" :aria-invalid="startError && !productError ? 'true' : null" @change="pickFile" @cancel="pickFile">
          <label for="scan-product">Product</label>
          <input id="scan-product" v-model="path" name="name" class="input" list="scan-paths" autocomplete="off" spellcheck="false" maxlength="200"
            aria-describedby="scan-path-hint scan-start-error" :aria-invalid="productError ? 'true' : null">
          <datalist id="scan-paths"><option v-for="p in known" :key="p" :value="p" /></datalist>
          <button class="btn primary" type="submit" :aria-disabled="starting">{{ starting ? 'Importing…' : 'Import' }}</button>
          <p id="scan-path-hint" class="hint"><template v-if="file">{{ file.name }}: {{ bytes(file.size) }}. </template>CycloneDX or SPDX JSON, or a CSV table, up to 50&nbsp;MiB. An empty Product takes the name inside the SBOM, if no import has that name yet; a CSV has none, so type one.
            Give every version of a product the same name, without the version: the next SBOM then marks what it no longer lists as fixed.</p>
          <p id="scan-csv-hint" class="hint">The first row of a CSV names its columns. <code>name</code> is required; <code>version</code>, <code>purl</code>, <code>ecosystem</code>, <code>group</code>, <code>licenses</code>, <code>type</code> and <code>cpe</code> count too.
            A row without <code>purl</code> or <code>ecosystem</code> can’t be checked for vulnerabilities. <a href="/docs/use/sbom-import/#import-a-table-csv">What goes in each column</a>, <a href="/docs/assets/shop-api.csv" download>example file</a></p>
        </template>
        <template v-else-if="mode === 'cloud'">
          <label for="scan-cloud">Provider</label>
          <select id="scan-cloud" v-model="cloud" name="cloud" class="select" aria-describedby="scan-path-hint scan-start-error" :aria-invalid="startError ? 'true' : null">
            <option v-for="[k, c] in Object.entries(CLOUDS).filter(([k]) => k !== 'kubernetes')" :key="k" :value="k">{{ c[0] }}</option>
          </select>
          <button class="btn primary" type="submit" :aria-disabled="starting">{{ starting ? 'Starting…' : 'Start scan' }}</button>
          <p id="scan-path-hint" class="hint">Read-only checks of the {{ CLOUDS[cloud][1].toLowerCase() }} the worker’s credentials can see. The credentials stay on the worker, and the scanner reaches only the provider’s API.</p>
        </template>
        <template v-else-if="mode === 'kubernetes'">
          <p id="scan-path-hint" class="hint span-all">Read-only checks of the cluster the worker is set up for: its workloads, permissions and network rules. The token stays on the worker, and the scanner reaches only that cluster’s API. It never reads Secrets.</p>
          <button class="btn primary" type="submit" :aria-disabled="starting" aria-describedby="scan-path-hint scan-start-error">{{ starting ? 'Starting…' : 'Start scan' }}</button>
        </template>
        <template v-else>
          <template v-if="lines.length">
            <label for="scan-line">Image</label>
            <select id="scan-line" v-model="listed" name="line" class="select" :class="{ span: !listed }" aria-describedby="scan-path-hint scan-start-error" :aria-invalid="listed && startError ? 'true' : null">
              <option value="">In this host’s Docker…</option>
              <optgroup :label="registry.host">
                <option v-for="l in lines" :key="l.image" :value="l.image">{{ l.image.replace(`${registry.host}/`, '') }}</option>
              </optgroup>
            </select>
          </template>
          <template v-if="!lines.length || !listed">
            <label for="scan-path">{{ lines.length ? 'Name' : FIELD[mode] }}</label>
            <input id="scan-path" v-model="path" :name="mode" class="input mono" list="scan-paths" autocomplete="off" spellcheck="false"
              :inputmode="mode === 'target' ? 'url' : null" required aria-describedby="scan-path-hint scan-start-error" :aria-invalid="startError ? 'true' : null">
            <datalist id="scan-paths"><option v-for="p in known" :key="p" :value="p" /></datalist>
          </template>
          <button class="btn primary" type="submit" :aria-disabled="starting">{{ starting ? 'Starting…' : 'Start scan' }}</button>
          <p v-if="mode === 'path'" id="scan-path-hint" class="hint">A folder under the scan root, such as <code>berite</code>.</p>
          <p v-else-if="mode === 'image' && listed" id="scan-path-hint" class="hint">Berite downloads this image from {{ registry.host }} as a file and never starts it.<template v-if="pattern"> It takes the newest tag that matches <code>{{ pattern }}</code>.</template><strong v-if="registry.login_set === false" class="warn"> The worker has no login for {{ registry.host }}: set <code>BERITE_SCAN_REGISTRY_USER</code> and <code>BERITE_SCAN_REGISTRY_PASSWORD</code>.</strong></p>
          <p v-else-if="mode === 'image'" id="scan-path-hint" class="hint">An image already in this host’s Docker, such as <code>alpine:3.20.3</code>; Berite never pulls one.
            <template v-if="lines.length">It downloads only the images listed under {{ registry.host }}.</template>
            <template v-else-if="registry">For other images, <a href="/docs/use/registries/">set up a container registry</a>.</template>
            <template v-else-if="registry === false">Couldn’t load the registry’s images. <button class="link" type="button" @click="loadRegistry">Retry</button></template></p>
          <p v-else id="scan-path-hint" class="hint">Only URLs on the server’s allow-list (<code>BERITE_DAST_TARGETS</code>) can be scanned.</p>
        </template>
        <p v-if="!may('admin') && !(mode === 'sbom' && may('lead'))" class="hint">You can use what Berite has scanned or imported before. Ask an Admin for anything new.</p>
        <p id="scan-start-error" class="field-error" role="alert">{{ startError }}</p>
      </form>
    </div>

    <!-- the ignored columns stay while the text before them follows the import -->
    <p class="live" aria-live="polite">{{ live }}<span v-if="unused.text && unused.id === mine">{{ ` ${unused.text}` }}</span></p>

    <!-- no control sets it, so a link with a filter says what it hides -->
    <p v-if="filter" class="filtered">{{ filterText }} <button class="link" type="button" @click="showAll">Show all scans</button></p>

    <p v-if="error" class="banner" role="alert">{{ error }} <button class="link" type="button" @click="load">Retry</button></p>

    <p v-else-if="scans && !scans.length && filter" class="panel empty"><strong>No scan matches the filter</strong></p>
    <p v-else-if="scans && !scans.length && !may('admin')" class="panel empty"><strong>Nothing is scanned yet</strong> An Admin starts the first scan.</p>
    <div v-else-if="scans && !scans.length" class="panel empty">
      <strong>Start your first scan</strong>
      <p>Type a folder under the scan root in Directory above, for example a repository, and press Start scan.
        Berite runs its scanners on it offline and lists what they find.</p>
    </div>

    <div v-else class="list panel">
      <table class="scans">
        <caption class="sr-only">Scans, newest first.</caption>
        <thead>
          <tr>
            <th scope="col">Scan</th>
            <th scope="col" class="c-dir">What was scanned</th>
            <th scope="col">Status</th>
            <th scope="col" class="n">Open<span class="hide-phone"> findings</span></th>
            <th scope="col" class="n c-wide">New</th>
            <th scope="col" class="n c-wide">Fixed</th>
            <th scope="col" class="n c-wide">Dup ratio</th>
            <th scope="col" class="n c-wide">Finished</th>
            <th scope="col" class="n c-wide">Took</th>
          </tr>
        </thead>
        <tbody v-if="!scans">
          <tr v-for="i in 6" :key="i"><td colspan="9"><span class="skel" /></td></tr>
        </tbody>
        <tbody v-else>
          <tr v-for="s in scans" :key="s.id" :class="{ 'is-selected': s.id === mine }" @click="router.push(`/scans/${s.id}`)">
            <td>
              <RouterLink :id="`scan-link-${s.id}`" class="rowlink mono" :to="`/scans/${s.id}`" @click.stop>Scan {{ s.id }}</RouterLink>
              <span v-if="importText(s)" class="sub">{{ importText(s) }}</span>
              <span class="sub mono phone path">{{ rowName(s) }}<template v-if="s.image_digest"> · {{ shortDigest(s.image_digest) }}</template></span><span v-if="s.finished_at" class="sub mono phone">{{ when(s.finished_at) }}</span>
            </td>
            <td class="c-dir"><span class="mono path" :title="label(s)">{{ rowName(s) }}</span><span v-if="s.image_digest" class="sub mono" :title="s.image_digest">image {{ shortDigest(s.image_digest) }}</span><span v-else-if="s.registry?.digest" class="sub mono" :title="s.registry.digest">{{ [s.registry.tag, shortDigest(s.registry.digest)].filter(Boolean).join(' · ') }}</span></td>
            <td class="c-state"><span class="state" :class="`st-${s.status}`">{{ stateWord(s) }}</span><ScanProgress :scan="s" compact :return-focus="`scan-link-${s.id}`" @update="patch" @refresh="() => refresh().then(kick, () => {})" /></td>
            <td class="n mono">{{ dash(s.findings) }}</td>
            <td class="n mono c-wide">{{ dash(s.new_findings) }}</td>
            <td class="n mono c-wide">{{ dash(s.fixed_findings) }}</td>
            <td class="n mono c-wide">{{ s.dup_ratio == null ? '—' : s.dup_ratio.toFixed(2) }}</td>
            <td class="n mono c-wide">{{ when(s.finished_at) || '—' }}</td>
            <td class="n mono c-wide">{{ duration(s.started_at, s.finished_at) || '—' }}</td>
          </tr>
        </tbody>
      </table>
      <div v-if="older" class="more">
        <button class="btn" type="button" :aria-disabled="loadingOlder" aria-describedby="scans-older-error" @click="loadOlder">{{ loadingOlder ? 'Loading…' : 'Load older scans' }}</button>
        <p id="scans-older-error" class="field-error" role="alert">{{ olderError }}</p>
      </div>
    </div>
  </div>
</template>
