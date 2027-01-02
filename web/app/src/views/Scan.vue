<script setup>
import { ref, computed, watch } from 'vue'
import { useRoute } from 'vue-router'
import { api, all, page, getRepos, download, isLive, stateWord, usePoll } from '../api.js'
import { vmText, restartText, when, duration, plural, errorText, fileStem, sevClass, sevRank, where, rowNote, byKind, gapHint, gapSentences, scanLabel, assetOf, shortRef, importText, kindName, shortDigest, reachText, CLOUDS, cloudName, findingTitle, statusText, viaMcp, sbomText, cryptoText, reveal, repoProvider, prTag, dash, registryFacts } from '../format.js'
import ScanProgress from '../components/ScanProgress.vue'
import VexPanel from '../components/VexPanel.vue'

const route = useRoute()
const scan = ref(null) // null = loading
const error = ref('')
const saving = ref('')
const saveError = ref('')
const scans = ref([]) // every scan, so a repo with a twin on another provider is named apart

async function fetchScan() {
  const s = await (await api(`/v1/scans/${route.params.id}`)).json()
  if (String(s.id) === route.params.id) scan.value = s // a late answer for the previous scan is dropped
}
async function load() {
  error.value = ''
  scan.value = null
  // shortcut: twins are told apart among the newest 1,000 scans only; name them from GET /v1/repos if older ones matter
  page('/v1/scans', 'scans', 1000).then((s) => { scans.value = s }, () => {}) // without them the name lacks the provider only
  getRepos().catch(() => {}) // without it a self-hosted host reads as GitLab
  try { await fetchScan(); kick() } catch (e) {
    if (e.status === 404) error.value = `There is no scan ${route.params.id}.`
    else if (e.status !== 401) error.value = `Couldn't load scan ${route.params.id}: ${e.message}.`
  }
}
const kick = usePoll(fetchScan, () => scan.value && isLive(scan.value))

// what the scan found: the findings whose latest sighting is this scan, most severe first
const found = ref(null) // null = loading
// every ignored finding: the VEX panel counts what a document's delete reopens (a VEX ignore is always status ignored)
const ignored = ref(null)
const foundError = ref('')
async function loadFound(id) {
  found.value = null
  foundError.value = ''
  if (!id) return
  try {
    const [rows, ign] = await Promise.all([all(`/v1/findings?scan=${id}`, 'findings'), vexAsset.value ? all('/v1/findings?status=ignored', 'findings') : null])
    if (scan.value?.id === id) { found.value = rows.sort((a, b) => sevRank(a.severity) - sevRank(b.severity) || b.id - a.id); ignored.value = ign }
  } catch (e) { if (e.status !== 401) foundError.value = `Couldn't load the findings: ${e.message}.` }
}
watch(() => scan.value?.status === 'done' && scan.value.id, loadFound)
watch(() => route.params.id, (id) => { if (id) load() }, { immediate: true })

const done = computed(() => scan.value?.status === 'done')
const mcpIgnored = computed(() => found.value?.filter((f) => viaMcp(f) === 'ignored').length ?? 0)
const EXPORTS = [
  { id: 'exports-sbom-h', title: 'SBOM', files: [
    { key: 'sbom', label: 'Download CycloneDX', name: 'CycloneDX SBOM', what: 'CycloneDX JSON: every component the scan found.', upload: 'CycloneDX JSON: Berite’s copy, normalised from your upload; the components it matched.', image: 'CycloneDX JSON: every component the scan found, and the image’s certificates, keys and algorithms (CBOM).', ext: 'cdx.json' },
    // converted from the CycloneDX SBOM when the scan finishes; older scans have none (404)
    { key: 'spdx', label: 'Download SPDX', name: 'SPDX SBOM', what: 'SPDX 2.3 JSON: the same components, for tools that read SPDX.', image: 'SPDX 2.3 JSON: the same components without the CBOM, for tools that read SPDX.', ext: 'spdx.json', gone: 'This scan is from before SPDX exports. Scan again to get an SPDX file.' },
    { key: 'sbom.csv', label: 'Download CSV', name: 'SBOM CSV', what: 'CSV: the same components as a table, for Excel and other spreadsheets.', image: 'CSV: the same components without the CBOM as a table, for Excel and other spreadsheets.', ext: 'sbom.csv' },
  ] },
  { id: 'exports-findings-h', title: 'Findings', files: [
    { key: 'sarif', label: 'Download JSON', name: 'findings JSON', what: 'SARIF 2.1.0: this scan’s findings, one result per finding with the scanners that found it.', ext: 'sarif.json' },
    { key: 'findings', label: 'Download CSV', name: 'findings CSV', what: 'CSV: the findings last seen in this scan as a table, for Excel and other spreadsheets.', ext: 'findings.csv' },
  ] },
]
// a DAST scan, a SARIF import and a cloud scan have no SBOM (the API answers 404), so they export only their findings
const shownExports = computed(() => (scan.value?.target || scan.value?.cloud || scan.value?.type === 'import' ? EXPORTS.slice(1) : EXPORTS))
async function save(x) {
  if (saving.value) return
  saving.value = x.key
  saveError.value = ''
  const { id } = scan.value
  try { await download(x.key === 'findings' ? `/v1/findings.csv?scan=${id}` : `/v1/scans/${id}/${x.key}`, `${fileStem(scan.value)}.${x.ext}`) } catch (e) {
    if (e.status === 404 && x.gone) saveError.value = x.gone
    else if (e.status !== 401) saveError.value = `Couldn't download the ${x.name}: ${e.message}.`
  } finally { saving.value = '' }
}

const statusLine = computed(() => {
  const s = scan.value
  if (!s) return ''
  if (s.status === 'done') return `Finished ${when(s.finished_at)} after ${duration(s.started_at, s.finished_at)}.`
  if (s.status === 'failed') return `Failed ${when(s.finished_at)}.`
  // progress is the last value at the cancel, null when it never started
  if (s.status === 'canceled') return s.progress ? `Canceled at ${s.progress.done} of ${s.progress.total} checks, ${when(s.finished_at)}.` : `Canceled before it started, ${when(s.finished_at)}.`
  if (s.status === 'running') return isLive(s) ? `Running since ${when(s.started_at)}.` : `Marked running since ${when(s.started_at)}, with no update since.`
  return `Queued at ${when(s.created_at)}; it starts when the worker is free. If it doesn’t start, the dashboard says whether the worker runs.`
})
// coverage gaps grouped by what was not checked (`check`; older scans have none, and theirs were all vulnerability gaps)
const GAP_GROUPS = [
  { check: 'vulnerabilities', id: 'gaps-h', title: 'Vulnerabilities not checked', one: 'dependency', many: 'dependencies' },
  { check: 'licenses', id: 'gaps-lic-h', title: 'Licenses not checked', one: 'package', many: 'packages' },
  // a Python file or Go package dir Bandit/gosec could not fully check; count = the tool's errors
  { check: 'code', id: 'gaps-code-h', title: 'Code not checked', one: 'error', many: 'errors', head: ['place', 'places'] },
  // a Go module govulncheck could not load offline; its findings stay listed with reachability unknown
  { check: 'reachability', id: 'gaps-reach-h', title: 'Reachability not checked', one: 'module', many: 'modules' },
  // a file with inline Trivy ignore comments (its IaC findings stay open), or an IaC file Opengrep could not check
  // (it names the file type, and count = Opengrep's errors, as for code)
  { check: 'iac', id: 'gaps-iac-h', title: 'IaC not fully checked', one: 'ignore comment', many: 'ignore comments', eco: ['error', 'errors'], head: ['file', 'files'] },
  // a cloud service Prowler could not (fully) read, per service and reason; count = its failed calls. A cluster scan's
  // (Kubescape) are per category of checks: count = its checks, examples = their names (CLUSTER below)
  { check: 'cloud', id: 'gaps-cloud-h', title: 'Cloud checks not run', one: 'failed call', many: 'failed calls', head: ['service', 'services'] },
  // bad or over-broad lines, or a file too large/unreadable (count 1), so "problem" rather than "line"
  { check: 'ignore_file', id: 'gaps-ignore-h', title: '.beriteignore not fully applied', one: 'problem', many: 'problems' },
  // a VEX file that could not be read, or statements that would ignore malware (count = the malware findings)
  { check: 'vex', id: 'gaps-vex-h', title: 'VEX not fully applied', one: 'problem', many: 'problems' },
  // a crypto run that didn't finish or read (blind), or assets in a format it can't read; earlier crypto findings stay open
  { check: 'crypto', id: 'gaps-crypto-h', title: 'Crypto not fully checked', one: 'problem', many: 'problems', head: ['problem', 'problems'] },
  // one gap per secrets scanner (Gitleaks, Betterleaks) that didn't finish; the other may still have checked every file
  { check: 'secrets', id: 'gaps-secrets-h', title: 'Secrets not fully checked', one: 'problem', many: 'problems', head: ['problem', 'problems'] },
  // ZAP's crawl was cut short, or some Artemis checks crashed; that scanner's earlier findings stay open
  { check: 'dast', id: 'gaps-dast-h', title: 'Web app not fully checked', one: 'problem', many: 'problems', head: ['problem', 'problems'] },
  // catch-all, last: a check this app doesn't know yet still shows, so a new backend gap can't vanish
  { check: '*', id: 'gaps-other-h', title: 'Other checks not run', one: 'problem', many: 'problems', head: ['problem', 'problems'] },
]
const CLUSTER = { title: 'Cluster checks not run', one: 'check', many: 'checks', head: null }
const KNOWN_CHECKS = new Set(GAP_GROUPS.map((grp) => grp.check))
const gapCheck = (g) => (KNOWN_CHECKS.has(g.check ?? 'vulnerabilities') ? g.check ?? 'vulnerabilities' : '*')
const gapGroups = computed(() => GAP_GROUPS.map((g) => (g.check === 'cloud' && scan.value?.cloud === 'kubernetes' ? { ...g, ...CLUSTER } : g)).map((grp) => {
  // a gap stored before the API cleaned its text can still hold hidden runes
  const gaps = (scan.value?.coverage_gaps ?? []).map((g) => ({ ...g, file: reveal(g.file), reason: reveal(g.reason), examples: g.examples.map(reveal) })).filter((g) => gapCheck(g) === grp.check).sort((a, b) => (b.file === '.') - (a.file === '.') || b.count - a.count) // a whole-scan gap (a tool that didn't run) first
  // a file Trivy and Opengrep both could not fully check is one file
  const total = grp.check === 'cloud' && grp.head ? new Set(gaps.map((g) => g.service)).size : grp.check === 'iac' ? new Set(gaps.map((g) => g.file)).size : grp.head ? gaps.length : gaps.reduce((n, g) => n + g.count, 0)
  return { ...grp, gaps, total }
}).filter((grp) => grp.gaps.length))
// "· 2 Python errors"; a group's `eco` words, if any, are for its gaps that name an ecosystem
const gapCount = (g, grp) => {
  const [one, many] = (g.ecosystem && grp.eco) || [grp.one, grp.many]
  return plural(g.count, `${g.ecosystem ?? ''} ${one}`.trim(), `${g.ecosystem ?? ''} ${many}`.trim())
}
// cloud gaps under their reason, the reason with the fewest services first (access denied before "not emulated")
const byReason = (gaps) => {
  const m = new Map()
  for (const g of gaps) m.set(g.reason, [...(m.get(g.reason) ?? []), g])
  return [...m].sort((a, b) => a[1].length - b[1].length)
}
const cap = (s) => s[0].toUpperCase() + s.slice(1)
// licenses/code gaps list ≤ 5 distinct names/messages while count counts versions/errors, so their "more" is only
// said when the 5 are full, without a number
const more = (g, grp) => (!g.examples.length || g.count <= g.examples.length ? '' : grp.check === 'vulnerabilities' ? `, and ${g.count - g.examples.length} more` : g.examples.length >= 5 ? ', and more' : '')
// the Findings repository filter = the label of this scan's findings' asset (a directory, a DAST target, owner/repo,
// or a PR/branch's owner/repo #12 / owner/repo@ref), so "View all" lists exactly these rows
// shortcut: a cloud scan of several accounts links to its first finding's account only; fine while a scan sees one
const repo = computed(() => found.value?.[0] && assetOf(found.value[0], scans.value))
// a PR scan's number, as its provider calls it (GitLab: merge request !n)
const prText = (s) => [repoProvider(s.repo) === 'gitlab' ? 'Merge request' : 'Pull request', prTag(s.repo, s.pr)]
// "main at 3f9c2a7e5b1d"; a sha ref is its own commit; before the clone there is no commit yet
const commitText = (s) => {
  const ref = s.ref === 'HEAD' ? 'default branch' : s.ref
  if (!s.commit) return `${shortRef(ref)}, not cloned`
  return s.commit === s.ref ? s.commit.slice(0, 12) : `${ref} at ${s.commit.slice(0, 12)}`
}
// "380 low code findings not reported (bandit 370, gosec 10) · set BERITE_SAST_MIN_SEVERITY=low to include them."
const SAST_SEVS = ['info', 'low', 'medium', 'high']
function notReported(n) {
  const below = SAST_SEVS.slice(1, Math.max(1, SAST_SEVS.indexOf(n.min_severity))).join(' or ') // info is left out of the words
  const name = (t) => ({ bandit: 'Bandit', opengrep: 'Opengrep' })[t] ?? t // as the coverage gaps write them
  const tools = Object.entries(n.by_tool ?? {}).filter(([, c]) => c).map(([t, c]) => `${name(t)} ${c.toLocaleString('en')}`).join(', ')
  const missing = Object.entries(n.by_tool ?? {}).filter(([, c]) => c === null).map(([t]) => name(t)).join(', ') // over a cap, so not counted
  return [
    n.count ? `${plural(n.count, `${below} code finding`.trim())} not reported${tools ? ` (${tools})` : ''}${below ? ' · set BERITE_SAST_MIN_SEVERITY=low to include them' : ''}.` : '',
    missing ? `Not counted: ${missing}, whose results are missing from this scan (see coverage gaps).` : '',
  ].filter(Boolean).join(' ')
}
const hasNotReported = (n) => !!n && (n.count > 0 || Object.values(n.by_tool ?? {}).includes(null))

// "When this scan ran, 2 findings were ignored by VEX (1 file, 1 document, 3 statements, 1 matched nothing)." + what stays
// open and how broad it is; an upload or delete since then changes the findings, not this scan's counts
function vexLine(v) {
  const from = [v.files && plural(v.files, 'file'), v.documents && plural(v.documents, 'document'), plural(v.statements, 'statement'),
    v.unmatched && `${v.unmatched.toLocaleString('en')} matched nothing`].filter(Boolean).join(', ')
  const open = [v.affected && `${v.affected.toLocaleString('en')} affected`, v.under_investigation && `${v.under_investigation.toLocaleString('en')} under investigation`].filter(Boolean)
  return [`When this scan ran, ${plural(v.ignored, 'finding')} ${v.ignored === 1 ? 'was' : 'were'} ignored by VEX (${from}).`,
    open.length ? `${open.join(' and ')} stayed open.` : '',
    // a versionless statement still applies after an upgrade into a vulnerable version, so it is said out loud
    v.versionless ? `${plural(v.versionless, 'statement')} ${v.versionless === 1 ? 'covers' : 'cover'} every version of a package.` : ''].filter(Boolean).join(' ')
}
// the asset the VEX panel lists documents for; a web app and a cloud account have no dependency findings
const vexAsset = computed(() => (scan.value && !scan.value.target && !scan.value.cloud ? scan.value.path ?? scan.value.repo ?? scan.value.image : null))
</script>

<template>
  <div>
    <p class="crumb"><RouterLink to="/scans">Scans</RouterLink></p>
    <div class="title-row">
      <div>
        <h1>Scan {{ route.params.id }}<template v-if="scan"> of {{ scanLabel(scan, scans) }}</template></h1>
        <!-- tabindex -1: a cancel moves focus here, to the state that says what happened -->
        <p id="scan-state" class="sub" tabindex="-1">
          <template v-if="scan"><span class="state" :class="`st-${scan.status}`">{{ stateWord(scan) }}</span> · <template v-if="importText(scan)">{{ importText(scan) }} · </template><span aria-live="polite">{{ statusLine }}</span></template>
          <span v-else-if="!error" class="skel" />
        </p>
        <ScanProgress v-if="scan" :scan="scan" return-focus="scan-state" @update="(s) => { scan = s; kick() }" @refresh="() => fetchScan().then(kick, () => {})" />
        <p v-if="scan?.sbom" class="sub">{{ sbomText(scan.sbom) }}</p>
        <p v-if="scan?.vm" class="sub">{{ vmText(scan.vm) }}</p>
        <p v-if="done && scan.registry?.same_as" class="sub">Same image as <RouterLink :to="`/scans/${scan.registry.same_as}`">scan {{ scan.registry.same_as }}</RouterLink>, packages checked again.</p>
      </div>
    </div>

    <p v-if="error" class="banner" role="alert">{{ error }} <button class="link" type="button" @click="load">Retry</button></p>

    <template v-else>
      <div v-if="scan?.status === 'failed'" class="failure panel" role="alert">
        <strong>{{ errorText(scan.error, scan.type) }}</strong>
        <template v-if="scan.type === 'registry'">
          <!-- partly the registry's own words: text only, never a link -->
          <span v-if="scan.registry?.message">Reason: {{ reveal(scan.registry.message) }}</span>
          <span>Nothing was marked fixed: this image’s open findings stay open.</span>
        </template>
      </div>
      <div v-if="scan?.vm?.reboot" class="failure caution panel">
        <strong>{{ restartText(scan.vm) }}</strong>
      </div>
      <!-- an SBOM with under half the components of the product's last one: what it fixed may be a broken export -->
      <div v-if="scan?.sbom?.warning" class="failure caution panel">
        <strong>{{ scan.sbom.warning }}</strong>
        <span>If this SBOM is incomplete, import a complete one under the same product: those findings then come back, reopened.</span>
      </div>

      <dl class="kpis panel" aria-label="Counts">
        <div><dt>Open findings</dt><dd class="mono" :class="{ none: scan?.findings == null }"><span v-if="!scan" class="skel short" /><template v-else>{{ dash(scan.findings) }}</template></dd><dd v-if="scan && byKind(scan)" class="kpi-sub">{{ byKind(scan) }}</dd></div>
        <div><dt>New in this scan</dt><dd class="mono" :class="{ none: scan?.new_findings == null }"><template v-if="scan">{{ dash(scan.new_findings) }}</template></dd><dd v-if="scan?.reopened_findings" class="kpi-sub">{{ scan.reopened_findings.toLocaleString('en') }} reopened</dd></div>
        <div><dt>Fixed by this scan</dt><dd class="mono" :class="{ none: scan?.fixed_findings == null }"><template v-if="scan">{{ dash(scan.fixed_findings) }}</template></dd></div>
        <div><dt>Scanner reports</dt><dd class="mono" :class="{ none: scan?.raw_findings == null }"><template v-if="scan">{{ dash(scan.raw_findings) }}</template></dd></div>
        <div>
          <dt>Dup ratio</dt>
          <dd class="mono" :class="{ none: scan?.dup_ratio == null }"><template v-if="scan">{{ scan.dup_ratio == null ? '—' : scan.dup_ratio.toFixed(2) }}</template></dd>
          <!-- `findings` counts open ones only, hence "open findings", not "N reports into M findings" -->
          <dd v-if="scan?.dup_ratio != null" class="kpi-sub">{{ plural(scan.raw_findings, 'report') }}, {{ plural(scan.findings, 'open finding') }}</dd>
        </div>
      </dl>

      <section v-for="grp in gapGroups" :key="grp.check" class="panel pad gaps" :aria-labelledby="grp.id">
        <h2 :id="grp.id">{{ grp.title }}: {{ plural(grp.total, ...(grp.head ?? [grp.one, grp.many])) }}</h2>
        <p v-if="grp.check === 'vulnerabilities' && gapHint(grp.gaps)">{{ gapHint(grp.gaps) }}</p>
        <p v-for="parts in gapSentences(grp.gaps)" :key="parts.join('`')"><template v-for="(t, i) in parts" :key="i"><code v-if="i % 2">{{ t }}</code><template v-else>{{ t }}</template></template></p>
        <!-- per reason, then per service; a service whose checks reported nothing keeps its findings open -->
        <template v-if="grp.check === 'cloud'">
          <p v-if="grp.head">These services could not be (fully) read, so their checks may have missed problems. Their open findings stay open until a scan reads them.</p>
          <p v-else>These checks did not run, or only in part, so they may have missed problems. Their open findings stay open until a scan runs them in full.</p>
          <div v-for="[reason, gs] in byReason(grp.gaps)" :key="reason" class="gap-reason">
            <h3>{{ cap(reason) }}.</h3>
            <p class="mono">{{ gs.map((g) => g.service).join(', ') }}</p>
            <!-- the failed calls per service; open when there are few, so 30+ "not emulated" services don't bury the page -->
            <details :open="gs.length <= 3">
              <summary>{{ grp.head ? 'Failed calls per service' : 'Checks per category' }}</summary>
              <ul>
                <li v-for="g in gs" :key="g.service">
                  <span><span class="mono">{{ g.service }}</span> <span class="muted">· {{ plural(g.count, grp.one, grp.many) }}</span></span>
                  <span class="muted">{{ g.examples.join(', ') }}{{ more(g, grp) }}</span>
                </li>
              </ul>
            </details>
          </div>
        </template>
        <ul v-else>
          <li v-for="g in grp.gaps" :key="g.file + g.ecosystem + g.reason">
            <span v-if="g.file === '.'">Whole scan<span v-if="g.ecosystem" class="muted"> · {{ g.ecosystem }}</span></span>
            <span v-else><span class="mono">{{ g.file }}</span> <span class="muted">· {{ gapCount(g, grp) }}</span></span>
            <span>{{ g.reason[0].toUpperCase() + g.reason.slice(1) }}.</span>
            <!-- a blind crypto run's one example is the cause its reason already names -->
            <span class="muted">{{ g.examples.filter((e) => grp.check !== 'crypto' || !g.reason.includes(e)).join(', ') }}{{ more(g, grp) }}</span>
          </li>
        </ul>
      </section>

      <!-- null = no .beriteignore; a PR scan whose default branch has none gets {patterns: 0} -->
      <p v-if="scan?.ignore_file && (scan.ignore_file.patterns || scan.ignore_file.gaps)" class="panel unreported">{{ plural(scan.ignore_file.ignored, 'finding') }} ignored by .beriteignore ({{ plural(scan.ignore_file.patterns, 'pattern') }}).</p>
      <!-- null = the asset has no VEX at all; the counts are this scan's, an upload since then shows in the findings -->
      <p v-if="scan?.vex" class="panel unreported">{{ vexLine(scan.vex) }}{{ scan.vex.ignored && repo ? ' ' : '' }}<RouterLink v-if="scan.vex.ignored && repo" :to="{ path: '/findings', query: { repo, via: 'vex', status: 'ignored' } }">Show {{ scan.vex.ignored === 1 ? 'it' : 'them' }}</RouterLink></p>
      <!-- null = not an image scan, or a crypto run that didn't finish (its gap says why); trust stores are counted, not checked -->
      <p v-if="scan?.crypto" class="panel unreported">{{ cryptoText(scan.crypto) }}</p>
      <!-- of the findings last seen in this scan, the ones an agent ignored over MCP -->
      <p v-if="mcpIgnored" class="panel unreported">{{ plural(mcpIgnored, 'finding') }} last seen in this scan {{ mcpIgnored === 1 ? 'was' : 'were' }} ignored over MCP by an agent. <RouterLink :to="{ path: '/findings', query: { repo, via: 'mcp', status: 'ignored' } }">Show {{ mcpIgnored === 1 ? 'it' : 'them' }}</RouterLink></p>
      <!-- Bandit/gosec results under BERITE_SAST_MIN_SEVERITY are not stored; say how many, never hide it -->
      <p v-if="hasNotReported(scan?.sast_not_reported)" class="panel unreported">{{ notReported(scan.sast_not_reported) }}</p>

      <div class="pair">
        <section class="panel pad" aria-labelledby="exports-h">
          <h2 id="exports-h">Exports</h2>
          <template v-for="part in shownExports" :key="part.id">
            <h3 :id="part.id">{{ part.title }}</h3>
            <!-- eslint-disable-next-line vuejs-accessibility/no-redundant-roles -- Safari drops a list without markers, and its name tells the two "Download CSV" apart -->
            <ul class="exports" role="list" :aria-labelledby="part.id">
              <li v-for="x in part.files" :key="x.key">
                <button class="btn" :class="{ primary: x === shownExports[0].files[0] }" type="button" :disabled="!done" :aria-disabled="!!saving"
                  :aria-describedby="`${x.key}-what`" @click="save(x)">{{ saving === x.key ? 'Downloading…' : x.label }}</button>
                <span :id="`${x.key}-what`" class="muted">{{ (scan?.sbom && x.upload) || (scan?.crypto && x.image) || x.what }}</span>
              </li>
            </ul>
          </template>
          <p v-if="scan && !done" class="muted note">{{ ['failed', 'canceled'].includes(scan.status) ? `A ${scan.status} scan has nothing to export.` : 'The exports are ready when the scan is done.' }}</p>
          <p v-else-if="scan?.target" class="muted note">No SBOM: a web app scan tests the running app, not the components it is built from.</p>
          <p v-else-if="scan?.cloud" class="muted note">No SBOM: this scan checks the {{ scan.cloud === 'kubernetes' ? 'cluster' : 'account' }}’s settings, not the components of any software.</p>
          <p v-else-if="scan?.type === 'import'" class="muted note">No SBOM: an import brings in another tool’s findings, not the components of the code.</p>
          <p v-else-if="scan?.image" class="muted note">An image scan checks its packages for known vulnerabilities, its layers for secrets, its config for misconfigurations, and its certificates and keys. Licenses and code are not checked in images yet.</p>
          <p v-else-if="scan?.repo" class="muted note">Berite deleted the clone when the scan finished; the findings and these exports stay.</p>
          <p class="field-error" role="alert">{{ saveError }}</p>
        </section>

        <section class="panel pad" aria-labelledby="details-h">
          <h2 id="details-h">Details</h2>
          <dl class="facts">
            <template v-if="scan?.repo">
              <dt>Repository</dt><dd><a class="mono" :href="scan.repo" rel="noopener noreferrer">{{ scan.repo }}</a></dd>
              <dt>Commit</dt><dd class="mono" :title="scan.commit ?? ''">{{ commitText(scan) }}</dd>
              <template v-if="scan.pr"><dt>{{ prText(scan)[0] }}</dt><dd class="mono">{{ prText(scan)[1] }}</dd></template>
            </template>
            <template v-if="scan?.cloud">
              <dt>Provider</dt><dd>{{ cloudName(scan.cloud) }}</dd>
              <dt>{{ CLOUDS[scan.cloud]?.[1] ?? 'Account' }}</dt><dd class="mono" :class="{ muted: !scan.cloud_accounts?.length }">{{ scan.cloud_accounts?.join(', ') || (scan.finished_at ? '—' : 'not known yet') }}</dd>
              <!-- Prowler's or Kubescape's own tally; MANUAL checks need a person to decide, so they never become findings -->
              <template v-if="scan.cloud_results"><dt>Check results</dt><dd>{{ scan.cloud_results.fail.toLocaleString('en') }} failed, {{ scan.cloud_results.pass.toLocaleString('en') }} passed, {{ scan.cloud_results.manual.toLocaleString('en') }} to check by hand<template v-if="scan.cloud_results.muted">, {{ scan.cloud_results.muted.toLocaleString('en') }} muted</template></dd></template>
            </template>
            <dt>{{ scan?.type === 'import' ? 'Imported from' : 'Scanners' }}</dt><dd class="mono">{{ scan?.scanner.split(',').join(', ') ?? '' }}</dd>
            <template v-if="scan?.image">
              <dt>Image</dt><dd class="mono">{{ scan.image }}</dd>
              <template v-for="[k, text, title] in registryFacts(scan.registry)" :key="k"><dt>{{ k }}</dt><dd class="mono" :title="title">{{ text }}</dd></template>
              <template v-if="scan.type !== 'registry'"><dt>Image ID</dt><dd class="mono" :title="scan.image_digest ?? ''" :class="{ muted: !scan.image_digest }">{{ scan.image_digest ? shortDigest(scan.image_digest) : scan.finished_at ? '—' : 'not exported yet' }}</dd></template>
            </template>
            <dt>Queued</dt><dd class="mono">{{ scan ? when(scan.created_at) : '' }}</dd>
            <dt>Started</dt><dd class="mono">{{ scan ? when(scan.started_at) || '—' : '' }}</dd>
            <dt>Finished</dt><dd class="mono">{{ scan ? when(scan.finished_at) || '—' : '' }}</dd>
            <!-- set only while BERITE_RESCAN_INTERVAL is on and this is the asset's latest scan -->
            <template v-if="scan?.next_rescan_at"><dt>Next rescan</dt><dd class="mono">{{ when(scan.next_rescan_at) }}</dd></template>
          </dl>
        </section>
      </div>

      <section v-if="done" class="panel found" aria-labelledby="found-h">
        <div class="panel-head">
          <h2 id="found-h">Findings last seen in this scan{{ found ? " " : "" }}<span v-if="found" class="muted mono count">{{ found.length > 8 ? `8 of ${found.length.toLocaleString("en")}` : found.length.toLocaleString("en") }}</span></h2>
          <RouterLink v-if="repo && found?.length" :to="{ path: '/findings', query: { repo, status: 'all' } }">View all in Findings</RouterLink>
        </div>
        <p v-if="foundError" class="pad-x field-error" role="alert">{{ foundError }} <button class="link" type="button" @click="loadFound(scan.id)">Retry</button></p>
        <p v-else-if="found && !found.length" class="pad-x muted">None. A later scan of this {{ scan.target ? 'URL' : scan.repo ? 'repository' : scan.image ? 'image' : scan.cloud === 'kubernetes' ? 'cluster' : scan.cloud ? 'account' : scan.sbom ? 'product' : scan.vm ? 'VM' : 'directory' }} has seen them since, or this scan found nothing.</p>
        <table v-else>
          <caption class="sr-only">Up to 8 of the findings this scan was the last to report, most severe first.</caption>
          <thead><tr><th scope="col">Severity</th><th scope="col">Finding</th><th scope="col" class="c-loc">Location</th><th scope="col" class="c-src">Reported by</th></tr></thead>
          <tbody v-if="!found"><tr v-for="i in 4" :key="i"><td colspan="4"><span class="skel" /></td></tr></tbody>
          <tbody v-else>
            <tr v-for="f in found.slice(0, 8)" :key="f.id">
              <td><span class="sev" :class="sevClass(f.severity)">{{ f.severity }}</span></td>
              <td>
                <RouterLink class="rowlink" :to="{ path: '/findings', query: { repo, status: 'all', f: String(f.id) } }">{{ findingTitle(f) }}</RouterLink>
                <span class="sub mono">{{ kindName(f.kind) }}<template v-if="rowNote(f)"> · <span :class="{ nobr: f.kind !== 'cloud' }">{{ rowNote(f) }}</span></template><template v-if="reachText(f)"> · <span v-if="f.reachable" class="tag">Reachable</span><span v-else class="nobr">Not reachable</span></template><template v-if="f.status !== 'open'"> · {{ statusText(f) }}</template></span>
              </td>
              <td class="c-loc" :class="{ cloud: f.kind === 'cloud' }"><span class="mono" :class="{ tail: !f.purl }" :title="where(f)"><bdi>{{ where(f) || '—' }}</bdi></span></td>
              <td class="c-src"><span v-if="f.sources.length > 1" class="tag">{{ f.sources.length }} sources</span><span v-else class="mono muted">{{ f.sources[0]?.scanner ?? f.scanner }}</span></td>
            </tr>
          </tbody>
        </table>
      </section>

      <VexPanel v-if="vexAsset" :asset="vexAsset" :tree="!!(scan.repo || (scan.path && !scan.sbom && !scan.vm))" :findings="ignored" @change="loadFound(scan.id)" />
    </template>
  </div>
</template>
