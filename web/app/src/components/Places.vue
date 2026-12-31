<script setup>
import { ref, reactive, computed, nextTick, onUnmounted } from 'vue'
import { page, all, may, triageMany } from '../api.js'
import { isCloud } from '../problems.js'
import { sevRank, sevClass, when, where, pkg, plural, reveal, kindName, reachText, REASONS, statusText, viaMcp, packageUrl, findingTitle, blocks, plainMd, focusId } from '../format.js'

// The places of one problem: tick some or all, then ignore them with one reason or restore them. The parent gives this
// a key of the problem and the filters, so ticks never carry over to another list.
// Names, paths and titles come from scanned repositories: text interpolation only, never v-html.
const props = defineProps({
  problem: { type: Object, required: true }, // {pid, filters, row, none, error} of problems.js
  labelOf: { type: Function, required: true }, // a finding → its asset's label
  inWords: { type: Function, required: true }, // a row → "2 images"
  changed: { type: Function, required: true }, // after an ignore or restore; a prop, so it also runs once this is gone
})
const emit = defineEmits(['open', 'pin', 'all'])

const FIRST = 200, STEP = 1000 // STEP is also the most ids one PATCH takes
const row = computed(() => props.problem.row)
const status = computed(() => new URLSearchParams(props.problem.filters).get('status'))
const path = `/v1/findings?like=${encodeURIComponent(props.problem.pid)}&${props.problem.filters}`

const places = ref(null) // null = loading; newest first, as far as they are loaded
const whole = ref(false) // every place is loaded
const loading = ref(false)
const loadError = ref('')
const said = ref('') // the polite live region
let seq = 0
/** The first places, or with `more` the next ones; `again` reads those on screen anew. */
async function load({ more, again } = {}) {
  if (more && loading.value) return // its button is aria-disabled, not disabled, so focus stays on it
  const n = ++seq, had = places.value ?? []
  loading.value = true
  loadError.value = ''
  try {
    const size = had.length ? STEP : FIRST
    const rows = again ? await all(path, 'findings', STEP, whole.value ? 0 : had.at(-1)?.id ?? 0) : await page(path, 'findings', size, had.at(-1)?.id)
    if (n !== seq) return
    whole.value = again ? whole.value || rows.length % STEP > 0 || !rows.length : rows.length < size
    places.value = again ? rows : [...had, ...rows]
    if (more) {
      said.value = `${places.value.length.toLocaleString('en')} places loaded.`
      if (whole.value) focusId('places-all') // the button is gone
    }
  } catch (e) {
    if (n === seq && e.status !== 401) loadError.value = `Couldn't load the places: ${e.message}.`
  } finally { if (n === seq) loading.value = false }
}
const first = load()
/** Focus for a reader who arrives here: on the heading, then on the place `id`, its group open, unless it isn't loaded or the reader has moved on. */
async function show(id) {
  const title = document.getElementById('places-title')
  title.focus()
  await first
  const g = groups.value.find((x) => x.items.some((f) => String(f.id) === id))
  if (!g || document.activeElement !== title) return
  flipped.set(g.key, true)
  await nextTick()
  document.querySelector(`[data-place="${CSS.escape(id)}"]`)?.focus()
}
defineExpose({ reload: () => load({ again: true }), show })
const left = computed(() => Math.max(1, (row.value?.places ?? 0) - (places.value?.length ?? 0)))

// a package's places go under their vulnerability, all others under their asset
const dep = computed(() => row.value?.kind === 'dependency')
const by = (list, key) => { const m = new Map(); for (const x of list) { const k = key(x), l = m.get(k); if (l) l.push(x); else m.set(k, [x]) } return m }
const alike = new Intl.Collator('en', { numeric: true }).compare // worker-2 before worker-10
const groups = computed(() => {
  const newest = [...(places.value ?? [])].sort((a, b) => b.first_seen.localeCompare(a.first_seen) || alike(names.value.get(a.id), names.value.get(b.id)))
  const list = [...by(newest, dep.value ? (f) => f.rule_id : props.labelOf)].map(([key, items]) => {
    if (!dep.value) return { key, items }
    const fixes = new Set(items.map((f) => f.fixed_in?.[0]))
    const fix = !items.some((f) => f.fixed_in?.length) ? 'No fix known yet' : fixes.size === 1 ? `Fixed in ${reveal([...fixes][0])}` : 'fix available'
    const kev = items.some((f) => f.kev)
    return { key, items, kev, severity: items.reduce((s, f) => (sevRank(f.severity) < sevRank(s) ? f.severity : s), 'info'), note: [kev && 'Known exploited', fix].filter(Boolean).join(' · ') }
  })
  return list.sort((a, b) => (dep.value ? sevRank(a.severity) - sevRank(b.severity) || (b.kev === true) - (a.kev === true) : b.items.length - a.items.length) || alike(a.key, b.key))
})
const flipped = reactive(new Map()) // group → open, once the reader has opened or closed it; until then only the first is open
const isOpen = (g, i) => flipped.get(g.key) ?? i === 0

const asset = (f) => reveal(props.labelOf(f))
const head = (f) => (dep.value ? asset(f) : where(f) || '—')
const facts = (f) => [
  dep.value && pkg(f.purl),
  isCloud(f) ? f.region && (f.asset === 'kubernetes' ? `namespace ${f.region}` : f.region) : f.kind === 'iac' ? f.resource : f.kind === 'dast' ? f.parameter && `parameter ${f.parameter}` : f.kind === 'license' && f.file,
  twins.value.has(`${f.rule_id} ${f.asset} ${f.purl}`) && f.file, // one package in two lockfiles of one repository
  reachText(f),
  f.status !== 'open' && `${statusText(f)}${['false_positive', 'accepted_risk'].includes(f.ignored_reason) ? `, ${REASONS[f.ignored_reason]}` : ''}`,
  viaMcp(f) && `${viaMcp(f)} via MCP`,
].filter(Boolean).map(reveal)
const twins = computed(() => new Set(dep.value ? [...by(places.value ?? [], (f) => `${f.rule_id} ${f.asset} ${f.purl}`)].filter(([, l]) => l.length > 1).map(([k]) => k) : []))
// each place's name for a screen reader; two that still read alike (2 keys on one line) get the short fingerprint
const names = computed(() => {
  const named = (places.value ?? []).map((f) => [f, [head(f), dep.value ? reveal(f.rule_id) : asset(f), ...facts(f)].join(', ')])
  const n = by(named, ([, s]) => s)
  return new Map(named.map(([f, s]) => [f.id, n.get(s).length > 1 ? `${s}, fingerprint ${f.fingerprint?.replace(/^h1:/, '').slice(0, 8)}` : s]))
})

// what the server would change: it leaves fixed places alone, and those .beriteignore or VEX ignores come back with the next scan
const ignorable = (f) => may('member') && f.status === 'open'
const restorable = (f) => may('member') && f.status === 'ignored' && ['false_positive', 'accepted_risk'].includes(f.ignored_reason)
const canTick = (f) => ignorable(f) || restorable(f)
const ticked = reactive(new Set())
function tick(list, on) {
  for (const f of list) if (canTick(f)) ticked[on ? 'add' : 'delete'](f.id)
  error.value = said.value = ''
  emit('pin')
}
const state = (list) => { const c = list.filter(canTick), n = c.filter((f) => ticked.has(f.id)).length; return { of: c.length, all: n > 0 && n === c.length, some: n > 0 && n < c.length } }
const total = computed(() => state(places.value ?? []))
const toIgnore = computed(() => (places.value ?? []).filter((f) => ignorable(f) && ticked.has(f.id)))
const toRestore = computed(() => (places.value ?? []).filter((f) => restorable(f) && ticked.has(f.id)))
const can = computed(() => ({ ignore: (places.value ?? []).some(ignorable), restore: (places.value ?? []).some(restorable) }))

const form = ref(null) // null = closed, else { reason, note }
const busy = ref('') // 'ignore' or 'restore' while it runs
let gone = false // the reader picked another problem while it ran: leave the focus there
onUnmounted(() => { gone = true })
const error = ref('')
function openForm() {
  said.value = ''
  error.value = toIgnore.value.length ? '' : 'Tick at least one open place first.'
  if (error.value) return
  form.value = { reason: '', note: '' }
  focusId('places-reason')
}
function closeForm() { if (!busy.value) { form.value = null; error.value = ''; focusId('places-ignore') } }
function submit() {
  if (busy.value) return
  if (!form.value.reason) { error.value = 'Choose a reason: false positive or accepted risk.'; focusId('places-reason'); return }
  if (!toIgnore.value.length) { error.value = 'Tick at least one open place first.'; return }
  send('ignore', toIgnore.value, { status: 'ignored', reason: form.value.reason, note: form.value.note.trim() })
}
function restore() {
  if (busy.value) return
  if (!toRestore.value.length) { said.value = ''; error.value = 'Tick at least one ignored place first.'; return }
  send('restore', toRestore.value, { status: 'open' })
}
/** Sends the ids ticked now, 1,000 per request, one after the other; a failure stops it and what wasn't sent stays ticked. */
async function send(what, list, body) {
  const ids = list.map((f) => f.id), word = what === 'ignore' ? 'Ignored' : 'Restored'
  let sent = 0, changed = 0, failed
  busy.value = what
  error.value = said.value = ''
  emit('pin') // the list may drop this problem now; the panel stays on it
  try {
    while (sent < ids.length) {
      const part = ids.slice(sent, sent + STEP)
      changed += await triageMany(part, body)
      sent += part.length
      for (const id of part) ticked.delete(id)
    }
  } catch (e) { failed = e }
  if (sent) {
    props.changed()
    await load({ again: true })
  }
  busy.value = ''
  if (failed?.status === 401) return
  const rest = ids.length - sent, kept = sent - changed
  const alone = kept ? ` ${kept.toLocaleString('en')} had already changed, so ${kept === 1 ? 'it stays as it is' : 'they stay as they are'}.` : ''
  if (failed) {
    const why = failed.status === 409 ? 'A scan is saving some of these places. Try again; after a big scan it can take a minute.'
      : !failed.status ? 'Berite didn’t answer, so the last request may or may not have worked. Trying again is safe.' : `${failed.message[0].toUpperCase()}${failed.message.slice(1)}.`
    const outcome = sent ? `${word} ${changed.toLocaleString('en')} of ${plural(ids.length, 'place')}, then it stopped.${alone} The other ${rest.toLocaleString('en')} are still ticked.`
      : failed.status === 409 ? 'Nothing was changed.' : `Couldn’t ${what} the places.`
    error.value = `${outcome} ${why}`
    return
  }
  const reason = body.reason ? ` as ${REASONS[body.reason]}` : ''
  said.value = `${word} ${kept ? `${changed.toLocaleString('en')} of ` : ''}${plural(ids.length, 'place')}${reason}.${alone}`
    + (!changed ? '' : what === 'ignore' ? ` Later scans keep ${changed === 1 ? 'it' : 'them'} ignored.` : ` ${changed === 1 ? 'It counts' : 'They count'} in scans again.`)
  form.value = null
  await nextTick()
  if (gone) return
  ;(document.getElementById(`places-${what}`) ?? document.getElementById('places-title'))?.focus()
}

// the lines above the places. The row's numbers follow the filters; without a match they are the whole problem's
const lines = computed(() => {
  const g = row.value
  if (!g) return []
  const what = `${dep.value ? `: ${plural(g.rules, 'vulnerability', 'vulnerabilities')}` : ''} in ${props.inWords(g, whole.value && places.value.length ? places.value : null)}`
  const shown = props.problem.none ? '' : status.value
  return [
    shown && [{ open: 'Open', ignored: 'Ignored', fixed: 'Fixed' }[shown] ?? 'Places', `${plural(g.places, 'place')}${what}`],
    ...['open', 'ignored', 'fixed'].filter((s) => s !== shown && g[s]).map((s) => [`${s[0].toUpperCase()}${s.slice(1)}`, plural(g[s], 'place')]),
    dep.value && ['Fix', g.fixable ? `${g.fixable.toLocaleString('en')} of ${plural(g.rules, 'vulnerability', 'vulnerabilities')} ${g.fixable === 1 ? 'has' : 'have'} one` : 'No fix known yet'],
  ].filter(Boolean)
})
// what closes a check, once for all its places; it isn't shown when they differ
const remedy = computed(() => {
  const texts = new Set((places.value ?? []).map((f) => f.resolution))
  const [text] = texts
  return texts.size === 1 && text ? blocks(row.value?.kind === 'cloud' ? plainMd(text) : text) : null
})
</script>

<template>
  <h2 id="places-title" tabindex="-1">{{ row ? reveal(findingTitle(row)) : 'No such problem' }}</h2>
  <p v-if="problem.error" class="field-error" role="alert">{{ problem.error }}</p>
  <p v-else-if="!row" class="hint">No finding belongs to this link.</p>
  <template v-else>
    <dl>
      <template v-if="!dep"><dt>{{ ['iac', 'cloud'].includes(row.kind) ? 'Check' : 'Rule' }}</dt><dd class="mono">{{ reveal(row.place.rule_id) }}</dd></template>
      <dt>Kind</dt><dd>{{ kindName(row.kind) }}</dd>
      <template v-if="dep || row.kind === 'license'"><dt>Package</dt><dd class="mono">{{ packageUrl(row.place.purl) }}</dd></template>
      <template v-for="[k, v] in lines" :key="k"><dt>{{ k }}</dt><dd>{{ v }}</dd></template>
      <dt>Newest place</dt><dd class="mono">{{ when(row.newest) }}</dd>
      <template v-if="remedy">
        <dt>{{ row.kind === 'cloud' ? 'Remediation' : 'Resolution' }}</dt>
        <dd class="lines"><template v-for="(b, i) in remedy" :key="i"><ul v-if="b.items" class="bullets"><li v-for="(t, j) in b.items" :key="j">{{ t }}</li></ul><p v-else>{{ b.text }}</p></template></dd>
      </template>
    </dl>
    <section class="places" aria-labelledby="places-h">
      <h3 id="places-h">Places</h3>
      <template v-if="!places"><span v-if="!loadError" class="skel" /><span v-if="!loadError" class="skel short" /></template>
      <p v-else-if="!places.length" class="hint">{{ status === 'all' ? 'It has no places any more.' : 'No place matches these filters now.' }}
        <button v-if="status !== 'all'" class="link" type="button" @click="emit('all')">Show all its places</button>
      </p>
      <template v-else>
        <label v-if="total.of" class="all"><input id="places-all" type="checkbox" :checked="total.all" :indeterminate="total.some" @change="tick(places, $event.target.checked)">
          {{ whole ? `Select all ${total.of.toLocaleString('en')}` : `Select the ${total.of.toLocaleString('en')} loaded places` }}</label>
        <ul>
          <li v-for="(g, i) in groups" :key="g.key">
            <div class="g">
              <label v-if="state(g.items).of" class="tick"><input type="checkbox" :aria-label="`Select ${plural(state(g.items).of, whole ? 'place' : 'loaded place')} of ${reveal(g.key)}`" :checked="state(g.items).all" :indeterminate="state(g.items).some" @change="tick(g.items, $event.target.checked)"></label>
              <button class="fold" type="button" :aria-expanded="isOpen(g, i)" @click="flipped.set(g.key, !isOpen(g, i))">
                <span class="mono">{{ reveal(g.key) }}</span>{{ ' ' }}<span v-if="g.severity" class="sev" :class="sevClass(g.severity)">{{ g.severity }}</span>{{ ' ' }}<span class="sub">{{ g.note ?? (whole ? plural(g.items.length, 'place') : `${g.items.length.toLocaleString('en')} loaded`) }}</span>
              </button>
            </div>
            <ul v-if="isOpen(g, i)">
              <li v-for="f in g.items" :key="f.id" class="place">
                <label v-if="canTick(f)" class="tick"><input type="checkbox" :aria-label="`Select ${names.get(f.id)}`" :checked="ticked.has(f.id)" @change="tick([f], $event.target.checked)"></label>
                <span>
                  <button class="rowbtn mono" type="button" :data-place="f.id" :aria-label="names.get(f.id)" @click="emit('open', f)">{{ head(f) }}</button>
                  <span class="sub mono">{{ [...facts(f), `first ${when(f.first_seen).slice(0, 10)}`].join(' · ') }}</span>
                </span>
              </li>
            </ul>
          </li>
        </ul>
        <p v-if="!whole" class="hint">{{ places.length.toLocaleString('en') }} of {{ plural(row.places, 'place') }} loaded.
          <button class="btn" type="button" :aria-disabled="loading" @click="load({ more: true })">{{ loading ? 'Loading…' : `Load ${Math.min(STEP, left).toLocaleString('en')} more` }}</button>
        </p>
      </template>
      <p class="field-error" role="alert">{{ loadError }}<template v-if="loadError"> <button class="link" type="button" @click="load({ again: !!places })">Retry</button></template></p>

      <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions -- Esc on a field or button inside bubbles up here; the form takes no focus -->
      <form v-if="form" id="places-form" class="ignore" novalidate aria-label="Ignore the ticked places" @submit.prevent="submit" @keydown.esc.stop="closeForm">
        <fieldset :aria-invalid="error && !form.reason ? 'true' : null" aria-describedby="places-error">
          <legend>Why ignore {{ toIgnore.length === 1 ? 'it' : 'them' }}?</legend>
          <label class="radio"><input id="places-reason" v-model="form.reason" type="radio" name="places-reason" value="false_positive"> False positive</label>
          <label class="radio"><input v-model="form.reason" type="radio" name="places-reason" value="accepted_risk"> Accepted risk</label>
        </fieldset>
        <label for="places-note">Note <span class="muted">(optional)</span></label>
        <textarea id="places-note" v-model="form.note" name="note" class="input" rows="3" maxlength="500" autocomplete="off" aria-describedby="places-note-hint" />
        <p id="places-note-hint" class="hint">Up to 500 characters, the same for every place. Later scans keep them ignored; a new place starts open.</p>
      </form>
    </section>
  </template>
  <!-- the buttons stick to the panel's edge with what came of them above, so both are always in sight. The live regions
       never leave the page: one that is added together with its text isn't read out -->
  <div class="bar">
    <p id="places-error" class="field-error" role="alert">{{ error }}</p>
    <p class="hint" aria-live="polite">{{ said }}</p>
    <template v-if="row && !problem.error">
      <div v-if="form" class="actions">
        <button class="btn primary" type="submit" form="places-form" :aria-disabled="!!busy" @keydown.esc.stop="closeForm">{{ busy ? 'Ignoring…' : `Ignore ${plural(toIgnore.length, 'place')}` }}</button>
        <button class="btn" type="button" :aria-disabled="!!busy" @click="closeForm" @keydown.esc.stop="closeForm">Cancel</button>
      </div>
      <div v-else-if="can.ignore || can.restore" class="actions">
        <button v-if="can.ignore" id="places-ignore" class="btn" type="button" aria-describedby="places-hint" :aria-disabled="!!busy || !toIgnore.length" @click="busy || openForm()">{{ toIgnore.length ? `Ignore ${plural(toIgnore.length, 'place')}…` : 'Ignore…' }}</button>
        <button v-if="can.restore" id="places-restore" class="btn" type="button" aria-describedby="places-hint" :aria-disabled="!!busy || !toRestore.length" @click="restore">{{ busy ? 'Restoring…' : toRestore.length ? `Restore ${plural(toRestore.length, 'place')}` : 'Restore' }}</button>
        <span id="places-hint" class="hint">{{ !busy && !toIgnore.length && !toRestore.length ? 'Tick a place first.' : can.ignore ? 'A new place always starts open.' : 'Makes them open again, so they count in scans.' }}</span>
      </div>
    </template>
  </div>
</template>
