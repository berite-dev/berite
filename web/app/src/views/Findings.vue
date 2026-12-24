<script setup>
import { ref, computed, watch, watchEffect, onMounted, onUnmounted, nextTick } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, all, triage, getRepos, usePoll } from '../api.js'
import { SEVERITIES, sevRank, sevClass, when, where, assetOf, plural, REASONS, rowNote, licenseText, licenseWhy, cryptoRows, blocks, cweUrl, dedent, kindName, reachText, CLOUDS, plainMd, findingTitle, statusText, kevText, epssText, riskText, riskWhy, viaMcp, vexStatus, vexBase, reveal, VERDICTS, focusId } from '../format.js'
import AiAnswer from '../components/AiAnswer.vue'
import OpenProject from '../components/OpenProject.vue'
import Taiga from '../components/Taiga.vue'

// the severity cards: DAST's info findings get one too, so the cards add up to the list
const LEDGER = [...SEVERITIES, 'info']

const route = useRoute()
const router = useRouter()
const store = ref([]) // every finding loaded so far
const got = ref([]) // the statuses loaded so far
const scans = ref([])
const error = ref('')
const limit = ref(100)

// open and ignored first (the default view; the count of MCP ignores reads ignored), fixed only once the view asks for it
async function load() {
  const want = ['open', 'ignored', ...(['fixed', 'all'].includes(q.value.status) ? ['fixed'] : [])].filter((s) => !got.value.includes(s))
  error.value = '' // first: after a failed fixed load the open view has nothing left to load
  if (!want.length) return
  if (!got.value.length) getRepos().catch(() => {}) // without it a self-hosted host reads as GitLab
  try {
    const [s, ...f] = await Promise.all([got.value.length ? scans.value : all('/v1/scans', 'scans'), ...want.map((st) => all(`/v1/findings?status=${st}`, 'findings'))])
    scans.value = s
    // by id: a finding restored to fixed here is already in the list when the fixed ones arrive
    store.value = [...new Map([...store.value, ...f.flat()].map((x) => [x.id, x])).values()]
    got.value = [...got.value, ...want]
  } catch (e) {
    if (e.status !== 401) error.value = `Couldn't load findings: ${e.message}.`
  }
}
const findings = computed(() => (got.value.includes(['fixed', 'all'].includes(q.value.status) ? 'fixed' : 'open') ? store.value : null)) // null = loading

// one wide layout keeps a finding open beside the list; on a phone the detail replaces the list
const mq = matchMedia('(min-width: 701px)')
const wide = ref(mq.matches)
const onMq = () => { wide.value = mq.matches; if (!mq.matches) expanded.value = false } // a phone's detail is already alone; one Back then shows the list
onMounted(() => { mq.addEventListener('change', onMq); load() })
onUnmounted(() => mq.removeEventListener('change', onMq))

// beside the list, the detail is as wide as the reader drags its divider (or moves it with the arrow keys), kept in
// this browser; Expand shows it alone at full width, the phone's layout, which is also the no-drag way (WCAG 2.5.7)
const DETAIL_MIN = 320
const work = ref(null)
const expanded = ref(false)
const stored = Number(localStorage.getItem('berite.detailWidth'))
const detailW = ref(Number.isFinite(stored) && stored > 0 ? stored : 360) // the reader's width; a wider window gets it back
// the width reaches the CSS through a constructed stylesheet: the app keeps style attributes out of the DOM (APP-CSP)
const widthSheet = new CSSStyleSheet()
document.adoptedStyleSheets = [...document.adoptedStyleSheets, widthSheet]
onUnmounted(() => { document.adoptedStyleSheets = document.adoptedStyleSheets.filter((s) => s !== widthSheet) })
const workW = ref(0)
const ro = new ResizeObserver(([e]) => { workW.value = e.contentRect.width })
watch(work, (el, old) => { if (old) ro.unobserve(old); if (el) ro.observe(el) })
onUnmounted(() => ro.disconnect())
const detailMax = computed(() => Math.max(DETAIL_MIN, Math.floor(workW.value) - 436)) // the list keeps 420px + the divider
// the width on screen: the CSS clamps a stored width to the room left, and the splitter must announce that one
const detailNow = computed(() => Math.min(detailMax.value, Math.max(DETAIL_MIN, detailW.value)))
function setDetailW(w) {
  detailW.value = Math.round(Math.min(detailMax.value, Math.max(DETAIL_MIN, w)))
  localStorage.setItem('berite.detailWidth', detailW.value)
}
function drag(e, move) {
  if (!e.isPrimary || e.button) return // a second finger or the right button doesn't drag
  const sep = e.currentTarget
  sep.setPointerCapture(e.pointerId)
  sep.addEventListener('pointermove', move)
  sep.addEventListener('lostpointercapture', () => sep.removeEventListener('pointermove', move), { once: true })
}
function dragDetail(e) {
  const right = work.value.getBoundingClientRect().right
  drag(e, (ev) => setDetailW(right - ev.clientX - 8))
}
function keyDetail(e) {
  const step = { ArrowLeft: 40, ArrowRight: -40, Home: -Infinity, End: Infinity }[e.key]
  if (step) { e.preventDefault(); setDetailW(detailNow.value + step) }
}
async function expand() {
  expanded.value = true
  await nextTick()
  document.getElementById('detail-title')?.focus()
}

// The list's columns: dragging the edge between two (or the arrow keys on it) moves width from one to the other, so the
// table always fits; Finding takes what the others leave. Kept in this browser; without it, or with only Severity and
// Finding on screen, the browser sizes them. Text wraps in a column dragged narrow. No-drag way to a cut text (WCAG 2.5.7): the row's detail has it whole.
const COLS = { severity: ['Severity', 88, ''], finding: ['Finding', 200, ''], location: ['Location', 110, 'c-loc'], source: ['Reported by', 94, 'c-src'],
  seen: ['Last seen', 110, 'c-seen n'], status: ['Status', 80, 'c-status'] } // name, narrowest px, class
const colMin = (k) => COLS[k][1]
const cols = computed(() => Object.entries(COLS).filter(([k]) => k !== 'status' || q.value.status !== 'open'))
const colStore = ref(null) // px by column, as the reader left them
try { colStore.value = JSON.parse(localStorage.getItem('berite.columns')) } catch { /* not ours: automatic */ }
const head = ref(null)
const listW = ref(0)
const colNow = ref({}) // px on screen, only the columns shown at this width, in order
const colRo = new ResizeObserver(() => {
  if (!head.value) return
  listW.value = head.value.closest('.list').clientWidth
  colNow.value = Object.fromEntries([...head.value.children].filter((th) => th.offsetWidth).map((th) => [th.dataset.col, th.offsetWidth]))
})
const vCol = { mounted: (el) => colRo.observe(el), unmounted: (el) => colRo.unobserve(el) }
onUnmounted(() => colRo.disconnect())
// a narrower list takes the stored widths' surplus back in proportion; null = automatic
const colFit = computed(() => {
  const ks = Object.keys(colNow.value).filter((k) => k !== 'finding')
  const room = ks.reduce((n, k) => n - colMin(k), listW.value - colMin('finding'))
  if (!colStore.value || ks.length < 2 || room < 0) return null
  const extra = ks.map((k) => Math.max(0, (Number(colStore.value[k]) || 160) - colMin(k)))
  const scale = Math.min(1, room / (extra.reduce((a, b) => a + b, 0) || 1))
  return ks.map((k, i) => [k, Math.floor(colMin(k) + extra[i] * scale)])
})
watchEffect(() => widthSheet.replaceSync(`.work { --detail-w: ${detailW.value}px; }`
  + (colFit.value ?? []).map(([k, w]) => `.list.sized th[data-col="${k}"] { width: ${w}px; }`).join('')))
// column → the one after it on screen; the last has no edge, nor have the two columns of a narrow list
const colNext = computed(() => { const ks = Object.keys(colNow.value); return ks.length < 3 ? {} : Object.fromEntries(ks.slice(0, -1).map((k, i) => [k, ks[i + 1]])) })
const colMax = (k) => Math.max(colNow.value[k], colNow.value[k] + colNow.value[colNext.value[k]] - colMin(colNext.value[k]))
function moveEdge(k, dx, from = colNow.value, next = colNext.value[k]) {
  const d = Math.round(Math.max(Math.min(0, colMin(k) - from[k]), Math.min(Math.max(0, from[next] - colMin(next)), dx)))
  colStore.value = { ...colStore.value, ...from, [k]: from[k] + d, [next]: from[next] - d }
  localStorage.setItem('berite.columns', JSON.stringify(colStore.value))
}
function dragEdge(e, k) {
  const from = colNow.value, next = colNext.value[k], x = e.clientX
  drag(e, (ev) => moveEdge(k, ev.clientX - x, from, next))
}
function keyEdge(e, k) {
  const step = { ArrowLeft: -20, ArrowRight: 20, Home: -Infinity, End: Infinity }[e.key]
  if (step) { e.preventDefault(); moveEdge(k, step) } else if (e.key === 'Enter') autoCols()
}
function autoCols() {
  colStore.value = null
  localStorage.removeItem('berite.columns')
}

// filters live in the URL, so a scan can link to its repository's findings
const q = computed(() => {
  const v = { repo: '', kind: '', sev: '', status: 'open', reachable: '', kev: '', via: '', sort: '', ...route.query }
  if (v.kind === 'all') v.kind = '' // the API's word for every kind
  return v
})
watch(() => q.value.status, load)
function setQ(patch) {
  const next = { ...route.query, ...patch }
  for (const k of Object.keys(next)) if (next[k] === '' || next[k] == null) delete next[k]
  if (Object.keys(patch).some((k) => k !== 'f')) limit.value = 100 // a new filter or order starts at the first page
  return router.replace({ query: next })
}

// a fresh memo each run, so the labels still follow gitHosts once GET /v1/repos answers
const rows = computed(() => { const memo = new Map(); return store.value.map((f) => ({ ...f, repo: assetOf(f, scans.value, memo), loc: where(f) })) })
const repos = computed(() => {
  const n = new Map()
  for (const r of rows.value) n.set(r.repo, (n.get(r.repo) ?? 0) + 1)
  return [...n].sort((a, b) => b[1] - a[1])
})
// ?reachable= as the API spells it; unknown here = dependency findings without a verdict (a secret has none either,
// but "reachability unknown" means nothing for it). No value = every finding: unreachable ones are never hidden.
const reachKey = (r) => (r.kind !== 'dependency' ? '' : r.reachable == null ? 'unknown' : String(r.reachable))
const scoped = computed(() => rows.value.filter((r) =>
  (!q.value.repo || r.repo === q.value.repo) && (!q.value.kind || r.kind === q.value.kind) &&
  (!q.value.reachable || reachKey(r) === q.value.reachable) && (q.value.kev !== 'true' || r.kev === true) &&
  (q.value.via === 'vex' ? r.ignored_reason === 'vex' : q.value.via !== 'mcp' || viaMcp(r)) && (q.value.status === 'all' || r.status === q.value.status)))
// security: a mass ignore by an agent must not just vanish from the open view; counted over every finding
const mcpIgnored = computed(() => rows.value.filter((r) => viaMcp(r) === 'ignored').length)
const counts = computed(() => Object.fromEntries(LEDGER.map((s) => [s, scoped.value.filter((r) => r.severity === s).length])))
// sort=risk: Grype's risk first, not rated (null) last, then the default order
const byRisk = (a, b) => (q.value.sort === 'risk' ? (b.risk ?? -1) - (a.risk ?? -1) : 0)
const shown = computed(() => scoped.value.filter((r) => !q.value.sev || r.severity === q.value.sev)
  .sort((a, b) => byRisk(a, b) || sevRank(a.severity) - sevRank(b.severity) || b.last_seen.localeCompare(a.last_seen) || b.id - a.id))
const visible = computed(() => shown.value.slice(0, limit.value))
const selected = computed(() => (q.value.f ? rows.value.find((r) => String(r.id) === q.value.f) : wide.value ? shown.value[0] : null) ?? null)
// a filter or another finding is about the list, so Expand gives way to it (a triage keeps both and stays expanded)
watch([() => Object.entries(route.query).filter(([k]) => k !== 'f').join(), () => selected.value?.id], () => { expanded.value = false })

// a deep link (?f=) to a row past the first page: show enough pages to include it, so it is selected and Back can focus it
watch(() => shown.value.findIndex((r) => String(r.id) === q.value.f), (i) => {
  if (i < limit.value) return
  limit.value = Math.ceil((i + 1) / 100) * 100
  if (wide.value) nextTick(() => document.querySelector(`[data-id="${q.value.f}"]`)?.scrollIntoView({ block: 'nearest' }))
})

// a DAST finding's asset is a target (a URL), not a repository; a cloud finding's is a cloud account; an image scan's
// is the image ref (a scan's `image`); an SBOM import's is sbom://<product>
const SCOPES = [['repository', 'repositories'], ['target', 'targets'], ['cloud account', 'cloud accounts'], ['image', 'images'], ['SBOM product', 'SBOM products']]
const images = computed(() => new Set(scans.value.map((s) => s.image).filter(Boolean)))
const scopeOf = (r) => (r.kind === 'dast' ? 1 : r.kind === 'cloud' ? 2 : r.kind === 'crypto' || images.value.has(r.asset) ? 3 : r.asset.startsWith('sbom://') ? 4 : 0)
const scopeWord = (k) => SCOPES[k][0].replace(/^./, (c) => c.toUpperCase())
const assets = (rs, k) => new Set(rs.filter((r) => scopeOf(r) === k).map((r) => r.repo)).size
const present = computed(() => { const k = SCOPES.map((_, i) => i).filter((i) => assets(rows.value, i)); return k.length ? k : [0] })
const words = (xs, and) => (xs.length > 1 ? `${xs.slice(0, -1).join(', ')} ${and} ${xs.at(-1)}` : xs[0])
// one kind names it; mixed kinds get the neutral word, as five kinds would not fit the filter's label
const scopeLabel = computed(() => (present.value.length > 1 ? 'Asset' : scopeWord(present.value[0])))
const scopeAll = computed(() => `All ${present.value.length > 1 ? 'assets' : SCOPES[present.value[0]][1]}`)

const statusWord = { open: 'open', fixed: 'fixed', ignored: 'ignored', all: '' }
const summary = computed(() => {
  const n = scoped.value.length
  const across = words(SCOPES.map(([one, many], k) => { const c = assets(scoped.value, k); return c && plural(c, one, many) }).filter(Boolean), 'and') || plural(0, 'repository', 'repositories')
  const scope = q.value.repo ? `in ${q.value.repo}` : `across ${across}`
  const top = LEDGER.find((s) => counts.value[s])
  return `${[n.toLocaleString('en'), statusWord[q.value.status], n === 1 ? 'finding' : 'findings'].filter(Boolean).join(' ')} ${scope}` +
    (top ? `; the most severe is ${top}.` : '.')
})

const sourcesText = (f) => (f.sources.length > 1 ? `${f.sources.length} sources` : f.sources[0]?.scanner ?? f.scanner)
// rows of one rule read alike in a screen reader's list of buttons; rule + location (+ repo, source, status) tells them apart
// (a scanner finding and its SARIF-import twin differ only by source; imported results with no location
// differ only by text, so they get the detail's short fingerprint)
const rowName = (f) => [findingTitle(f), f.title !== f.rule_id && f.kind !== 'license' && f.rule_id,
  (f.loc || `no location, fingerprint ${f.fingerprint?.replace(/^h1:/, '').slice(0, 8)}`) + (q.value.repo ? '' : ` in ${f.repo}`),
  f.kind === 'cloud' ? f.region : f.resource, f.parameter, reachText(f), kevText(f), epssText(f), viaMcp(f) && `${viaMcp(f)} via MCP`, sourcesText(f), f.status !== 'open' ? statusText(f) : f.reopen_count && 'reopened'].filter(Boolean).join(', ')
  .replace(/\s+/g, ' ').trim() // as the AX tree reads it (an imported tool name may hold newlines)
// two findings can still read alike (2 keys on one line of one file); those get the short fingerprint
const rowNames = computed(() => {
  const named = shown.value.map((f) => [f, rowName(f)])
  const n = new Map()
  for (const [, s] of named) n.set(s, (n.get(s) ?? 0) + 1)
  return new Map(named.map(([f, s]) => [f.id, n.get(s) > 1 ? `${s}, fingerprint ${f.fingerprint?.replace(/^h1:/, '').slice(0, 8)}` : s]))
})
const vulnIds = (f) => [...new Set([f.rule_id, ...f.sources.map((s) => s.rule_id)])]
// what the provider calls the account, resource id and region (Azure: subscription, resource ID, location)
const cloud = computed(() => CLOUDS[selected.value?.asset] ?? ['', 'Account', 'Resource', 'Region'])
const compliance = computed(() => Object.entries(selected.value?.compliance ?? {}))
// code findings and IaC findings Opengrep reported carry code, CWE and confidence; Trivy's IaC findings have none
const codeRows = computed(() => selected.value?.kind === 'sast' || selected.value?.sources.some((s) => s.scanner === 'opengrep'))

// the VEX row's author and version come from the asset's document list, fetched once per asset
const vexDocs = ref({})
watch(() => selected.value?.vex?.document_id != null && vexBase(selected.value.asset), async (a) => {
  if (!a || vexDocs.value[a]) return
  try {
    const { documents } = await (await api(`/v1/vex?${new URLSearchParams({ asset: a })}`)).json()
    vexDocs.value = { ...vexDocs.value, [a]: documents }
  } catch { /* the row then names the source without its author */ }
}, { immediate: true })
const vexDoc = computed(() => { const v = selected.value?.vex; return v && vexDocs.value[vexBase(selected.value.asset)]?.find((d) => d.id === v.document_id) })
// a not_affected or fixed statement on an open finding was refused: VEX never ignores malware (a MAL- id or alias)
const vexRefused = computed(() => {
  const f = selected.value
  if (f?.status !== 'open' || !['not_affected', 'fixed'].includes(f.vex?.status)) return ''
  return [f.rule_id, ...(f.aliases ?? [])].some((a) => a.startsWith('MAL-')) ? 'Not applied: VEX never ignores malware.' : 'Not applied, so it stays open.'
})

// short fingerprint (8 characters) of the open finding, with a copy of the full value
const fp = computed(() => selected.value?.fingerprint?.replace(/^h1:/, '') ?? '')
const copied = ref('')
watch(() => selected.value?.id, () => { copied.value = ''; form.value = null; triageError.value = ''; triageDone.value = '' })
async function copyFp() {
  try { await navigator.clipboard.writeText(fp.value); copied.value = 'Fingerprint copied.' } catch { copied.value = 'Copy failed; select the text instead.' }
}

// triage: ignore with a reason and a note, or restore. A real form, no confirm: either one is undone in one click.
const form = ref(null) // null = closed, else { reason, note }
const busy = ref(false)
const triageError = ref('')
const triageDone = ref('') // the outcome, for the live region
function openForm() { form.value = { reason: '', note: '' }; triageError.value = ''; triageDone.value = ''; focusId('reason-fp') }
function closeForm() { form.value = null; triageError.value = ''; focusId('ignore-btn') }
async function setStatus(body) {
  if (busy.value) return // its buttons are aria-disabled while busy, not disabled, so focus stays on them
  const id = selected.value.id
  busy.value = true
  triageError.value = ''
  try {
    const next = await triage(id, body)
    await setQ({ f: String(id) }) // first: the status filter may hide it now, and the detail must stay on it
    store.value = store.value.map((x) => (x.id === id ? next : x))
    form.value = null
    triageDone.value = next.status === 'ignored' ? `Ignored as ${REASONS[next.ignored_reason]}. Later scans keep it ignored.` : `Restored. It is ${next.status} again.`
    focusId(next.status === 'ignored' ? 'restore-btn' : 'ignore-btn')
  } catch (e) {
    if (e.status !== 401) triageError.value = `Couldn't ${body.status === 'open' ? 'restore' : 'ignore'} the finding: ${e.message}.`
  } finally { busy.value = false }
}
function submitIgnore() {
  if (!form.value.reason) { triageError.value = 'Choose a reason: false positive or accepted risk.'; focusId('reason-fp'); return }
  setStatus({ status: 'ignored', reason: form.value.reason, note: form.value.note.trim() })
}

// AI assist: on when /v1/meta says so. Each action keeps its latest answer; one request runs at a time, so a
// pending answer is polled until it lands. An answer never changes the finding.
const ai = ref(null) // /v1/meta's {enabled, model}; null = not known
fetch('/v1/meta').then((r) => r.json()).then((m) => { ai.value = m.ai ?? { enabled: false } }).catch(() => {})
const AI_LABELS = { explain: 'Explanation', fix: 'Suggested fix', triage: 'Triage hint' }
const aiRes = ref({}) // action → record
const aiError = ref('')
const aiSaid = ref('') // the polite live region
const aiNow = ref(Date.now())
let aiSeq = 0 // asks so far: a list read before the latest ask is stale
const aiPending = computed(() => Object.values(aiRes.value).some((r) => r.status === 'pending'))
const aiText = (r) => (r.status === 'failed' ? `${AI_LABELS[r.action]}: no answer. ${r.message ?? ''}`
  : r.triage ? `Triage hint: ${VERDICTS[r.triage.verdict] ?? r.triage.verdict}.`
    : `${AI_LABELS[r.action]} ready.`)
async function aiLoad() {
  const id = selected.value?.id, seq = aiSeq
  if (!ai.value?.enabled || id == null) return
  const { results } = await (await api(`/v1/findings/${id}/ai`)).json()
  if (selected.value?.id !== id || seq !== aiSeq) return // another finding is open now, or this read predates a new ask
  for (const r of results) if (aiRes.value[r.action]?.status === 'pending' && r.status !== 'pending') aiSaid.value = aiText(r)
  aiRes.value = Object.fromEntries(results.map((r) => [r.action, r]))
}
const aiKick = usePoll(aiLoad, () => aiPending.value, 2000)
watch([() => selected.value?.id, () => ai.value?.enabled], () => {
  aiRes.value = {}; aiError.value = ''; aiSaid.value = ''
  aiLoad().then(aiKick, (e) => { if (e.status !== 401) aiError.value = `Couldn’t load the AI answers: ${e.message}.` })
}, { immediate: true })
async function aiAsk(action, again = false) {
  const id = selected.value.id
  if (aiRes.value[action]?.status === 'pending') return // its button is aria-disabled, not disabled, so focus stays
  aiError.value = ''
  try {
    const r = await (await api(`/v1/findings/${id}/ai/${action}${again ? '?again=1' : ''}`, { method: 'POST' })).json()
    if (selected.value?.id !== id) return
    aiSeq++
    aiRes.value = { ...aiRes.value, [action]: r }
    aiSaid.value = r.status === 'pending' ? `Asked ${r.model}. The answer is announced when it arrives.` : aiText(r)
    aiKick()
  } catch (e) {
    if (e.status !== 401) aiError.value = e.status === 409 ? `${e.message}.` : `Couldn’t ask the model: ${e.message}.`
  }
}
// the waiting time ticks once a second, outside the live region
let aiTimer = 0
watch(aiPending, (on) => { clearInterval(aiTimer); aiNow.value = Date.now(); if (on) aiTimer = setInterval(() => { aiNow.value = Date.now() }, 1000) })
onUnmounted(() => clearInterval(aiTimer))

// WCAG 2.4.3: focus moves into the detail at every width; on wide screens the detail sits after the whole table
async function pick(f) {
  await setQ({ f: String(f.id) })
  await nextTick()
  if (!wide.value) window.scrollTo(0, 0)
  document.getElementById('detail-title')?.focus()
}
// Back to findings, or Esc in the detail: focus returns to the picked row; a wide screen keeps the finding open
async function back() {
  const id = String(selected.value?.id)
  if (expanded.value) {
    expanded.value = false // the list is back in the DOM only once it has rendered
    await nextTick()
  } else if (!wide.value) {
    await setQ({ f: '' }) // the list is back in the DOM only once the route has changed
    await nextTick()
  }
  ;(document.querySelector(`[data-id="${id}"] .rowbtn`) ?? document.getElementById('main'))?.focus() // an ignored row may be filtered out now
}
</script>

<template>
  <div :class="{ 'has-detail': selected && !wide }">
    <div class="title-row">
      <div>
        <h1>Findings</h1>
        <p class="sub">
          <template v-if="findings">{{ summary }}</template>
          <span v-else-if="!error" class="skel" />
        </p>
        <p v-if="mcpIgnored" class="sub">{{ plural(mcpIgnored, 'finding') }} ignored over MCP by an agent.
          <button class="link" type="button" @click="setQ({ repo: '', kind: '', sev: '', reachable: '', kev: '', via: 'mcp', status: 'ignored', f: '' })">Show {{ mcpIgnored === 1 ? 'it' : 'them' }}</button>
        </p>
      </div>
    </div>

    <p v-if="error" class="banner" role="alert">{{ error }} <button class="link" type="button" @click="load">Retry</button></p>

    <!-- no scans: fixed findings aren't loaded in the open view, so an empty list alone doesn't mean none yet -->
    <template v-else-if="findings && !findings.length && !scans.length">
      <div class="panel empty">
        <strong>No findings yet</strong>
        <p>Scan a repository, a web app, a cloud account or a Kubernetes cluster, and its secrets, vulnerable dependencies, IaC misconfigurations, license issues, web vulnerabilities, code issues and cloud misconfigurations show up here.</p>
        <p><a class="btn primary" href="#/scans">Start your first scan</a></p>
      </div>
    </template>

    <template v-else>
      <div class="ledger" role="group" aria-label="Filter by severity">
        <button type="button" :aria-pressed="!q.sev" @click="setQ({ sev: '' })">
          <span class="label">All</span>
          <span v-if="findings" class="value">{{ scoped.length.toLocaleString('en') }}</span>
          <span v-else class="skel short" />
        </button>
        <button v-for="s in LEDGER" :key="s" type="button" :aria-pressed="q.sev === s"
          @click="setQ({ sev: q.sev === s ? '' : s })">
          <span class="label">{{ s[0].toUpperCase() + s.slice(1) }}</span>
          <span v-if="findings" class="value" :class="counts[s] ? sevClass(s) : 'zero'">{{ counts[s].toLocaleString('en') }}</span>
          <span v-else class="skel short" />
        </button>
      </div>

      <div class="filters">
        <label class="filter">{{ scopeLabel }}
          <select class="select" :value="q.repo" @change="setQ({ repo: $event.target.value, f: '' })">
            <option value="">{{ scopeAll }}</option>
            <option v-for="[r, n] in repos" :key="r" :value="r">{{ r }} ({{ n }})</option>
          </select>
        </label>
        <label class="filter">Kind
          <select class="select" :value="q.kind" @change="setQ({ kind: $event.target.value, f: '' })">
            <option value="">All kinds</option>
            <option value="secret">Secrets</option>
            <option value="dependency">Dependencies</option>
            <option value="iac">IaC</option>
            <option value="license">Licenses</option>
            <option value="dast">DAST</option>
            <option value="sast">Code</option>
            <option value="cloud">Cloud</option>
            <option value="crypto">Crypto</option>
          </select>
        </label>
        <!-- govulncheck's verdict on Go dependency findings; the default lists every finding -->
        <label class="filter">Reachability
          <select class="select" :value="q.reachable" @change="setQ({ reachable: $event.target.value, f: '' })">
            <option value="">Any</option>
            <option value="true">Reachable</option>
            <option value="false">Not reachable</option>
            <option value="unknown">Unknown</option>
          </select>
        </label>
        <!-- CISA KEV entries only; the API's ?kev=true -->
        <label class="filter">Exploits
          <select class="select" :value="q.kev" @change="setQ({ kev: $event.target.value, f: '' })">
            <option value="">Any</option>
            <option value="true">Known exploited</option>
          </select>
        </label>
        <label class="filter">Status
          <select class="select" :value="q.status" @change="setQ({ status: $event.target.value, f: '' })">
            <option value="open">Open</option>
            <option value="fixed">Fixed</option>
            <option value="ignored">Ignored</option>
            <option value="all">Any status</option>
          </select>
        </label>
        <!-- findings an agent ignored or restored over MCP (the note's "[via MCP] " mark), or that a VEX statement ignores -->
        <label class="filter">Triage
          <select class="select" :value="q.via" @change="setQ({ via: $event.target.value, f: '' })">
            <option value="">Any</option>
            <option value="mcp">Via MCP</option>
            <option value="vex">Ignored by VEX</option>
          </select>
        </label>
        <!-- the default stays most severe first; ?sort=risk as the API spells it -->
        <label class="filter">Order
          <select class="select" :value="q.sort" @change="setQ({ sort: $event.target.value })">
            <option value="">Most severe first</option>
            <option value="risk">Most urgent first</option>
          </select>
        </label>
        <p class="count" aria-live="polite">
          <template v-if="findings">{{ shown.length ? `1–${visible.length} of ${shown.length.toLocaleString('en')}` : 'None' }}</template>
        </p>
      </div>

      <div ref="work" class="work" :class="{ full: expanded && selected }">
        <div class="list panel" :class="{ sized: colFit }">
          <table>
            <caption class="sr-only">Findings, {{ q.sort === 'risk' ? 'most urgent' : 'most severe' }} first. Choose one to see its details.</caption>
            <thead>
              <tr ref="head">
                <th v-for="[k, [name, , cls]] in cols" :key="k" v-col scope="col" :class="cls" :data-col="k" :aria-labelledby="`col-${k}`">
                  <span :id="`col-${k}`">{{ name }}</span>
                  <!-- the same ARIA splitter as the detail's: drag, arrow keys, Home and End; a double-click or Enter = automatic widths -->
                  <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions -- a focusable separator with a value is the ARIA splitter widget; the plugin counts every separator as static -->
                  <div v-if="colNext[k]" class="col-edge" role="separator" tabindex="0" aria-orientation="vertical" :aria-label="`Width of the ${name} column`"
                    :aria-valuenow="colNow[k]" :aria-valuetext="`${colNow[k]} pixels`" :aria-valuemin="Math.min(colMin(k), colNow[k])" :aria-valuemax="colMax(k)"
                    @pointerdown="dragEdge($event, k)" @keydown="keyEdge($event, k)" @dblclick="autoCols" />
                </th>
              </tr>
            </thead>
            <tbody v-if="!findings">
              <tr v-for="i in 8" :key="i"><td colspan="6"><span class="skel" /><span class="skel short" /></td></tr>
            </tbody>
            <tbody v-else>
              <tr v-for="f in visible" :key="f.id" :data-id="f.id" :class="{ 'is-selected': selected?.id === f.id }" @click="pick(f)">
                <td><span class="sev" :class="sevClass(f.severity)">{{ f.severity }}</span></td>
                <td>
                  <button class="rowbtn" type="button" :aria-label="rowNames.get(f.id)" :aria-current="selected?.id === f.id ? 'true' : null" @click.stop="pick(f)">{{ findingTitle(f) }}</button>
                  <span class="sub mono">{{ kindName(f.kind) }}<template v-if="f.kev"> · <span class="tag kev">Known exploited</span><template v-if="f.kev_ransomware"> · <span class="nobr">ransomware</span></template></template><template v-if="epssText(f)"> · <span class="nobr">{{ epssText(f) }}</span></template><template v-if="f.title !== f.rule_id && f.kind !== 'license' && f.asset !== 'kubernetes'"> · <span v-if="f.kind === 'cloud'"><!-- check ids run to 60 characters; break after _ --><template v-for="(p, i) in f.rule_id.split(/(?<=_)/)" :key="i"><wbr v-if="i">{{ p }}</template></span><span v-else :class="{ nobr: f.kind !== 'dast' }">{{ f.rule_id }}</span></template><template v-if="rowNote(f)"> · <span :class="{ nobr: !['iac', 'cloud'].includes(f.kind) }"><!-- an IaC resource breaks after . or _ before mid-word --><template v-for="(p, i) in ['iac', 'cloud'].includes(f.kind) ? rowNote(f).split(/(?<=[._])/) : [rowNote(f)]" :key="i"><wbr v-if="i">{{ p }}</template></span></template><template v-if="reachText(f)"> · <span v-if="f.reachable" class="tag">Reachable</span><span v-else class="nobr">Not reachable</span></template><template v-if="f.status === 'open' && f.reopen_count"> · <span class="tag">Reopened</span></template><template v-if="f.ignored_reason === 'vex'"> · <span class="tag">VEX</span></template><template v-if="viaMcp(f)"> · <span class="tag">{{ viaMcp(f) === 'ignored' ? 'Ignored' : 'Restored' }} via MCP</span></template></span>
                  <span class="sub mono phone">{{ f.loc || '—' }} · <template v-if="f.kind === 'cloud'">{{ f.repo }} · {{ f.region }}</template><template v-else>{{ sourcesText(f) }}</template><template v-if="f.status !== 'open'"> · {{ statusText(f) }}</template></span>
                </td>
                <td class="c-loc" :class="{ cloud: f.kind === 'cloud' }">
                  <span class="mono" :class="{ tail: !f.purl }" :title="f.kind === 'cloud' ? f.resource : f.loc"><bdi>{{ f.loc || '—' }}</bdi></span>
                  <span class="sub mono" :title="f.repo">{{ f.repo }}</span>
                  <span v-if="f.kind === 'cloud' && f.region" class="sub mono">{{ f.region }}</span>
                </td>
                <td class="c-src">
                  <span v-if="f.sources.length > 1" class="tag">{{ f.sources.length }} sources</span>
                  <span v-else class="mono muted">{{ sourcesText(f) }}</span>
                </td>
                <td class="c-seen n">
                  <span class="mono">{{ when(f.last_seen) }}&nbsp;</span>
                  <span class="sub mono">first {{ when(f.first_seen).slice(0, 10) }}</span>
                </td>
                <td v-if="q.status !== 'open'" class="c-status">
                  <span v-if="f.status === 'fixed'" class="fixed">fixed</span>
                  <span v-else :class="{ muted: f.status !== 'open' }">{{ f.status }}</span>
                  <span v-if="f.ignored_reason" class="sub nobr">{{ REASONS[f.ignored_reason] }}</span>
                  <span v-else-if="f.fixed_at" class="sub mono">{{ when(f.fixed_at).slice(0, 10) }}</span>
                </td>
              </tr>
              <tr v-if="!shown.length">
                <td colspan="6" class="empty">No findings match these filters.
                  <button class="link" type="button" @click="setQ({ repo: '', kind: '', sev: '', reachable: '', kev: '', via: '', status: 'all' })">Show all</button>
                </td>
              </tr>
            </tbody>
          </table>
          <div v-if="shown.length > limit" class="more">
            <button class="btn" type="button" @click="limit += 100">Show {{ Math.min(100, shown.length - limit) }} more</button>
          </div>
        </div>

        <!-- the WAI-ARIA window splitter: drag it, or focus it and use the arrow keys (Home and End: narrowest, widest) -->
        <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions -- a focusable separator with a value is the ARIA splitter widget; the plugin counts every separator as static -->
        <div v-if="selected && wide && !expanded" class="resizer" role="separator" tabindex="0" aria-orientation="vertical"
          aria-label="Width of the finding details" aria-controls="detail" :aria-valuenow="detailNow" :aria-valuetext="`${detailNow} pixels`"
          :aria-valuemin="DETAIL_MIN" :aria-valuemax="detailMax" @pointerdown="dragDetail" @keydown="keyDetail"><span class="grip" /></div>

        <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions -- Esc anywhere in the detail (heading, links, buttons) bubbles up here to close it -->
        <aside v-if="selected" id="detail" class="detail" aria-labelledby="detail-title" @keydown.esc="back">
          <button v-if="!wide || expanded" class="link back" type="button" @click="back">Back to findings</button>
          <div class="detail-top">
            <span class="sev" :class="sevClass(selected.severity)">{{ selected.severity }}</span>
            <button v-if="wide && !expanded" class="btn expand" type="button" @click="expand">
              <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M9.5 2.5h4v4M13.5 2.5l-5 5M6.5 13.5h-4v-4M2.5 13.5l5-5"/></svg>Expand
            </button>
          </div>
          <h2 id="detail-title" tabindex="-1">{{ findingTitle(selected) }}</h2>
          <dl>
            <dt>{{ ['iac', 'cloud'].includes(selected.kind) ? 'Check' : 'Rule' }}</dt><dd><span class="mono">{{ selected.rule_id }}</span><template v-if="selected.kind === 'cloud'"><br>{{ selected.title }}</template></dd>
            <template v-if="selected.kind === 'license'">
              <dt>Package</dt><dd class="mono">{{ selected.loc }}</dd>
              <dt>License</dt><dd :class="{ mono: selected.license !== 'unknown' }">{{ licenseText(selected) }}</dd>
              <dt>Why</dt><dd>{{ licenseWhy(selected) }}</dd>
              <dt>Found in</dt><dd class="mono">{{ reveal(selected.file) || '—' }}</dd>
              <dt>Package URL</dt><dd class="mono">{{ selected.purl }}</dd>
            </template>
            <template v-else-if="selected.purl">
              <dt>Package</dt><dd class="mono">{{ selected.loc }}</dd>
              <dt>Fixed in</dt>
              <dd v-if="selected.fixed_in?.length" class="mono">{{ selected.fixed_in.join(', ') }}</dd>
              <dd v-else>No fix known yet</dd>
              <dt>Vulnerability</dt><dd class="mono">{{ vulnIds(selected).join(', ') }}</dd>
              <template v-if="selected.kind === 'dependency'">
                <dt>Risk</dt><dd class="risk">{{ riskText(selected) }}<span v-if="riskWhy(selected)" class="why">{{ riskWhy(selected) }}</span></dd>
              </template>
              <template v-if="reachText(selected)">
                <dt>Reachability</dt>
                <dd>{{ reachText(selected) }}: {{ selected.reachable ? 'govulncheck found a call path from this module to the vulnerable code.' : 'govulncheck found no call from this module to the vulnerable code. It stays listed, since a later change can call it.' }}</dd>
              </template>
              <dt>Package URL</dt><dd class="mono">{{ selected.purl }}</dd>
              <!-- the statement that applies now, whatever its status; its words come from the VEX author, so text only -->
              <template v-if="selected.vex">
                <dt>VEX</dt>
                <dd class="vex">
                  {{ vexStatus(selected.vex) }}<template v-if="selected.vex.justification"> · <span class="mono"><template v-for="(p, i) in selected.vex.justification.split(/(?<=_)/)" :key="i"><wbr v-if="i">{{ p }}</template></span></template>
                  <span v-if="vexRefused" class="why warn">{{ vexRefused }}</span>
                  <span v-if="selected.vex.statement" class="why">“{{ selected.vex.statement }}”</span>
                  <span v-if="selected.vex.action" class="why">Action: {{ selected.vex.action }}</span>
                  <span class="why muted">From <template v-if="vexDoc">{{ vexDoc.author || 'an unnamed author' }}, document v{{ vexDoc.version }}<template v-if="vexDoc.source === 'sbom'"> in the imported SBOM</template></template><template v-else-if="selected.vex.source === 'upload'">an uploaded document</template><template v-else-if="selected.vex.source === 'sbom'">the imported SBOM</template><span v-else class="mono">{{ selected.vex.source }}</span> · <span class="mono">{{ when(selected.vex.timestamp).slice(0, 10) }}</span></span>
                </dd>
              </template>
            </template>
            <template v-else>
              <template v-if="selected.kind === 'dast'">
                <dt>URL</dt><dd class="mono">{{ selected.url || '—' }}</dd>
                <dt>Method</dt><dd class="mono">{{ selected.method || '—' }}</dd>
                <template v-if="selected.parameter"><dt>Parameter</dt><dd class="mono">{{ selected.parameter }}</dd></template>
                <!-- evidence is the target's own response (may hold HTML): text interpolation only, never v-html -->
                <template v-if="selected.evidence"><dt>Evidence</dt><dd><pre class="evidence"><code>{{ selected.evidence }}</code></pre></dd></template>
              </template>
              <!-- the resource in full here; the row shows it without account and region -->
              <template v-else-if="selected.kind === 'cloud'">
                <dt>{{ selected.asset === 'kubernetes' ? 'Category' : 'Service' }}</dt><dd class="mono">{{ selected.service || '—' }}</dd>
                <dt>{{ cloud[2] }}</dt><dd class="mono">{{ selected.resource || '—' }}</dd>
                <dt>{{ cloud[1] }}</dt><dd class="mono">{{ selected.repo }}</dd>
                <dt>{{ cloud[3] }}</dt><dd class="mono">{{ selected.region || (selected.asset === 'kubernetes' ? 'none (cluster-wide)' : '—') }}</dd>
              </template>
              <!-- an image's certificate, key or algorithm: the description's lines as rows, the layer as the Layer row -->
              <template v-else-if="selected.kind === 'crypto'">
                <template v-for="([k, v], i) in cryptoRows(selected)" :key="i"><dt>{{ k }}</dt><dd :class="{ mono: !['Asset', 'Details'].includes(k) }">{{ v }}</dd></template>
                <template v-if="selected.confidence"><dt>Confidence</dt><dd>{{ selected.confidence[0].toUpperCase() + selected.confidence.slice(1) }}: found only in a dependency’s test folder, so it is likely test data.</dd></template>
              </template>
              <template v-else><dt>Location</dt><dd class="mono">{{ selected.loc || '—' }}</dd></template>
              <template v-if="codeRows">
                <template v-if="selected.cwe?.length">
                  <dt>CWE</dt>
                  <dd><template v-for="(c, i) in selected.cwe" :key="c">{{ i ? ', ' : '' }}<a v-if="cweUrl(c)" class="mono" :href="cweUrl(c)" rel="noopener noreferrer">{{ c }}</a><span v-else class="mono">{{ c }}</span></template></dd>
                </template>
                <dt>Confidence</dt><dd :class="{ muted: !selected.confidence }">{{ selected.confidence ?? 'Not given' }}</dd>
                <!-- the flagged code (redacted, ≤ 500 chars): text interpolation only, never v-html -->
                <template v-if="selected.snippet"><dt>Code</dt><dd><pre class="evidence"><code>{{ dedent(selected.snippet) }}</code></pre></dd></template>
              </template>
              <template v-if="selected.resource && !['cloud', 'crypto'].includes(selected.kind)"><dt>Resource</dt><dd class="mono">{{ selected.resource }}</dd></template>
              <!-- scanner text: "* " lines as a list, by text interpolation only, never v-html -->
              <template v-for="[label, text] in [['What’s wrong', !['cloud', 'crypto'].includes(selected.kind) && selected.description], [selected.kind === 'cloud' ? 'Remediation' : 'Resolution', selected.resolution]]" :key="label">
                <template v-if="text">
                  <dt>{{ label }}</dt>
                  <dd class="lines"><template v-for="(b, i) in blocks(selected.kind === 'cloud' ? plainMd(text) : text)" :key="i"><ul v-if="b.items" class="bullets"><li v-for="(t, j) in b.items" :key="j">{{ t }}</li></ul><p v-else>{{ b.text }}</p></template></dd>
                </template>
              </template>
              <template v-if="selected.references?.length">
                <dt>References</dt>
                <dd><ul class="refs"><li v-for="u in selected.references" :key="u"><a v-if="/^https?:\/\//i.test(u)" :href="u" rel="noopener noreferrer">{{ u }}</a><span v-else class="mono">{{ u }}</span></li></ul></dd>
              </template>
              <!-- the frameworks the check maps to; their requirement ids behind a disclosure (PCI alone lists 20+) -->
              <template v-if="compliance.length">
                <dt>Compliance</dt>
                <dd>
                  <details class="compliance">
                    <summary>{{ plural(compliance.length, 'framework') }}: <span class="mono">{{ compliance.slice(0, 4).map(([k]) => k).join(', ') }}{{ compliance.length > 4 ? ', …' : '' }}</span></summary>
                    <ul class="refs"><li v-for="[k, ids] in compliance" :key="k"><span class="mono">{{ k }}</span><span v-if="ids?.length" class="mono muted">{{ ids.join(', ') }}</span></li></ul>
                  </details>
                </dd>
              </template>
            </template>
            <template v-if="codeRows"><dt>Reported by</dt><dd class="mono">{{ selected.sources.map((s) => s.scanner).join(', ') || selected.scanner }}</dd></template>
            <template v-if="selected.kind !== 'cloud'"><dt>{{ scopeWord(scopeOf(selected)) }}</dt><dd class="mono">{{ scopeOf(selected) === 4 ? selected.asset.slice(7) : selected.repo }}</dd></template>
            <dt>Kind</dt><dd>{{ kindName(selected.kind) }}</dd>
            <dt>Status</dt>
            <dd>
              <span v-if="selected.status === 'fixed'" class="fixed">fixed <span class="mono">{{ when(selected.fixed_at) }}</span></span>
              <span v-else>{{ statusText(selected) }}<template v-if="selected.ignored_reason && !['ignore_file', 'vex'].includes(selected.ignored_reason)">, as {{ REASONS[selected.ignored_reason] }}</template></span>
            </dd>
            <template v-if="selected.status === 'ignored'">
              <dt>Ignored</dt><dd class="mono">{{ when(selected.ignored_at) }}</dd>
              <!-- an ignore_file finding's note is "<pattern> (line N)" -->
              <template v-if="selected.ignored_note && selected.ignored_reason === 'ignore_file'"><dt>Pattern</dt><dd class="mono">{{ selected.ignored_note }}</dd></template>
              <!-- a vex finding's note repeats the VEX row's justification and statement -->
              <template v-else-if="selected.ignored_note && selected.ignored_reason !== 'vex'"><dt>Note</dt><dd>{{ selected.ignored_note }}</dd></template>
            </template>
            <!-- the trace an MCP restore keeps on the open or fixed finding, with the decision it undid -->
            <template v-else-if="viaMcp(selected) === 'restored'"><dt>Restored over MCP</dt><dd>{{ selected.ignored_note }}</dd></template>
            <template v-if="selected.reopen_count">
              <dt>Reopened</dt><dd>{{ plural(selected.reopen_count, 'time') }}, last <span class="mono">{{ when(selected.reopened_at) }}</span></dd>
            </template>
            <dt>First seen</dt><dd class="mono">{{ when(selected.first_seen) }}</dd>
            <dt>Last seen</dt><dd class="mono">{{ when(selected.last_seen) }} <RouterLink class="mono" :to="`/scans/${selected.last_seen_scan_id}`">scan {{ selected.last_seen_scan_id }}</RouterLink></dd>
            <dt>Fingerprint</dt>
            <dd v-if="fp" class="fp">
              <span class="mono" :title="fp">{{ fp.slice(0, 8) }}…</span>
              <button class="btn icon" type="button" aria-label="Copy fingerprint" title="Copy fingerprint" @click="copyFp">
                <svg viewBox="0 0 16 16" aria-hidden="true"><rect x="5.5" y="5.5" width="8" height="8" rx="1.5"/><path d="M10.5 3.5v-1h-8v8h1"/></svg>
              </button>
              <span class="muted" aria-live="polite">{{ copied }}</span>
            </dd>
            <dd v-else class="mono muted">—</dd>
          </dl>
          <div class="triage">
            <!-- the next scan ignores it again while the pattern is there, so no Restore button -->
            <p v-if="selected.ignored_reason === 'ignore_file'" class="hint">Edit .beriteignore to restore it: remove or change that line, and the next scan reopens it.</p>
            <!-- every scan applies VEX again, so a Restore would not last; the hint names where the statement lives -->
            <p v-else-if="selected.ignored_reason === 'vex'" class="hint">Change or delete the VEX statement to restore it:
              <template v-if="!['upload', 'sbom'].includes(selected.vex?.source)">edit <span class="mono">{{ selected.vex?.source ?? 'the VEX file' }}</span>, and the next scan reopens it.</template>
              <template v-else>delete its document on the page of <RouterLink :to="`/scans/${selected.last_seen_scan_id}`">scan {{ selected.last_seen_scan_id }}</RouterLink>, or {{ selected.vex.source === 'sbom' ? 'import the product’s next SBOM without it' : 'upload a newer version without it' }}, and it reopens at once.</template>
            </p>
            <template v-else-if="selected.status === 'ignored'">
              <button id="restore-btn" class="btn" type="button" :aria-disabled="busy" aria-describedby="restore-what" @click="setStatus({ status: 'open' })">{{ busy ? 'Restoring…' : 'Restore' }}</button>
              <p id="restore-what" class="hint">Makes it open again, so it counts in scans.</p>
            </template>
            <button v-else-if="!form" id="ignore-btn" class="btn" type="button" @click="openForm">Ignore…</button>
            <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions -- Esc on a field or button inside bubbles up here; the form takes no focus -->
            <form v-else class="ignore" novalidate aria-label="Ignore this finding" @submit.prevent="submitIgnore" @keydown.esc.stop="closeForm">
              <fieldset :aria-invalid="triageError && !form.reason ? 'true' : null" aria-describedby="triage-error">
                <legend>Why ignore it?</legend>
                <label class="radio"><input id="reason-fp" v-model="form.reason" type="radio" name="reason" value="false_positive"> False positive</label>
                <label class="radio"><input v-model="form.reason" type="radio" name="reason" value="accepted_risk"> Accepted risk</label>
              </fieldset>
              <label for="ignore-note">Note <span class="muted">(optional)</span></label>
              <textarea id="ignore-note" v-model="form.note" name="note" class="input" rows="3" maxlength="500" autocomplete="off" aria-describedby="ignore-note-hint" />
              <p id="ignore-note-hint" class="hint">Up to 500 characters. Later scans keep it ignored.</p>
              <div class="actions">
                <button class="btn primary" type="submit" :aria-disabled="busy">{{ busy ? 'Ignoring…' : 'Ignore finding' }}</button>
                <button class="btn" type="button" @click="closeForm">Cancel</button>
              </div>
            </form>
            <p id="triage-error" class="field-error" role="alert">{{ triageError }}</p>
            <p class="hint" aria-live="polite">{{ triageDone }}</p>
            <!-- the model's triage hint sits by the controls it may inform; it never sets them -->
            <AiAnswer v-if="aiRes.triage" :r="aiRes.triage" :label="AI_LABELS.triage" :now="aiNow" :last-scan="selected.last_seen_scan_id" @again="aiAsk('triage', true)" />
          </div>
          <h3>{{ selected.sources.length > 1 ? `Merged from ${selected.sources.length} sources` : 'Source' }}</h3>
          <ul class="sources">
            <li v-for="s in selected.sources" :key="s.scanner + s.rule_id">
              <span class="mono">{{ s.scanner }}</span><span class="mono muted">{{ s.rule_id }}</span>
            </li>
          </ul>
          <OpenProject :id="selected.id" :key="selected.id" />
          <Taiga :id="selected.id" :key="selected.id" />
          <!-- off: the buttons stay, aria-disabled, so they are still read and announced; nothing is sent -->
          <section class="ai" aria-labelledby="ai-h">
            <h3 id="ai-h">AI assist</h3>
            <p v-if="ai?.enabled" id="ai-what" class="hint">Asks <span class="mono">{{ ai.model }}</span>. Each request sends this finding and up to 20 lines of code around it, with secrets masked.</p>
            <p v-else-if="ai" id="ai-what" class="hint">Off. Set <code>BERITE_AI_BASE_URL</code> and <code>BERITE_AI_MODEL</code> to turn it on. <a href="/docs/run/configuration/#ai-assist">AI assist settings</a></p>
            <div class="actions">
              <button v-for="[a, name] in [['explain', 'Explain'], ['fix', 'Suggest a fix'], ['triage', 'Triage hint']]" :key="a" class="btn" type="button"
                :aria-disabled="!ai?.enabled || aiRes[a]?.status === 'pending'" :aria-describedby="ai ? 'ai-what' : null" @click="ai?.enabled && aiAsk(a)">{{ name }}</button>
            </div>
            <p class="field-error" role="alert">{{ aiError }}</p>
            <p class="sr-only" aria-live="polite">{{ aiSaid }}</p>
            <template v-for="a in ['explain', 'fix']" :key="a">
              <AiAnswer v-if="aiRes[a]" :r="aiRes[a]" :label="AI_LABELS[a]" :now="aiNow" :last-scan="selected.last_seen_scan_id" @again="aiAsk(a, true)" />
            </template>
          </section>
        </aside>
      </div>
    </template>
  </div>
</template>
