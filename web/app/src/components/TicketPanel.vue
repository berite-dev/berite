<script setup>
// Send to OpenProject or Taiga in the finding detail: one ticket per finding, made by the worker. Project names and the
// tool's messages are data: text interpolation only, never v-html.
import { ref, computed, watch, nextTick } from 'vue'
import { api, usePoll } from '../api.js'
import { focusId, plural } from '../format.js'

// tool: a key of TOOLS, also its name in the API; id: the finding; the parent keys this on it
const props = defineProps({ tool: { type: String, required: true }, id: { type: Number, required: true } })

// p: the prefix of the element ids; path: where the tool's own links to a ticket start; num: the ticket's number as the tool shows it
const TOOLS = {
  openproject: {
    name: 'OpenProject', p: 'op', ticket: 'work package', path: '/work_packages/', num: (r) => r.work_package_id,
    auth: 'it is wrong or expired, or its user is locked', invalid: ', for example for a required custom field',
    join: 'Give it the Member role there', projects: 'any active project', joinOne: 'Give it the Member role in a project',
  },
  taiga: {
    name: 'Taiga', p: 'tg', ticket: 'issue', path: '/project/', num: (r) => r.issue_ref,
    auth: 'the application token is wrong or was deleted', invalid: '',
    join: 'Add it to the project with the Berite role', projects: 'any project', joinOne: 'Add it with the Berite role',
  },
}
const { tool } = props
const t = TOOLS[tool]
const env = `BERITE_${tool.toUpperCase()}`
const ERRORS = {
  [`${tool}_off`]: `The worker has no ${env}_TOKEN. Set it, then run docker compose up -d.`,
  [`${tool}_auth`]: `${t.name} didn’t accept the token: ${t.auth}.`,
  [`${tool}_forbidden`]: `Berite’s ${t.name} user can’t add ${t.ticket}s in this project. ${t.join}, then select Refresh.`,
  [`${tool}_invalid`]: `${t.name} refused the ${t.ticket}${t.invalid}.`,
  [`${tool}_cert`]: `${t.name}’s certificate isn’t trusted.`,
  [`${tool}_unreachable`]: `Berite can’t reach ${t.name}: check the URL, and that ${tool} is in COMPOSE_PROFILES.`,
  [`${tool}_error`]: `${t.name} answered with an error. Try again later.`,
  interrupted: 'The worker stopped during the send.',
}
const why = (error) => ERRORS[error] ?? ERRORS[`${tool}_error`]
const WAIT = 90_000 // polls stop after this; the send itself gives up after 60 s

const info = ref(null) // GET /v1/<tool>; null = not known
const rec = ref(null) // GET /v1/findings/{id}/<tool>
const pick = ref('')
const busy = ref(false)
const err = ref('')
const said = ref('') // the polite live region
const late = ref(false) // still pending after WAIT
const refreshing = ref(false)
const box = ref(null)
let since = 0, refreshSince = 0, before = null, polls = 0

const projects = computed(() => [...(info.value?.projects ?? [])].sort((a, b) => a.name.localeCompare(b.name)))
const state = computed(() => (!info.value ? 'loading' : !info.value.enabled ? 'off' : info.value.token_set === false ? 'notoken'
  : info.value.token_set == null ? 'noworker' : !projects.value.length ? 'noprojects' : 'ready'))
const pending = computed(() => rec.value?.status === 'pending')
const sendLabel = computed(() => (pending.value ? 'Sending…' : rec.value?.status === 'failed' ? 'Try again' : `Send to ${t.name}`))
// a failed refresh keeps the last list; the no-token hint already says what <tool>_off would
const refreshError = computed(() => (info.value?.error && state.value !== 'notoken' ? `The project list wasn’t refreshed. ${why(info.value.error)} ${info.value.message ?? ''}`.trim() : ''))
const sentOn = (iso) => new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })
const say = (r) => (r.status === 'sent' ? `Sent to ${r.project_name} as ${t.ticket} #${t.num(r)}.` : r.status === 'failed' ? `Not sent. ${why(r.error)}` : '')

// the suggestion (the last project this repository or target went to), the row's own project, or the only one
watch([projects, rec], () => {
  const ids = projects.value.map((p) => p.id)
  if (ids.includes(pick.value)) return
  pick.value = [rec.value?.project_id, rec.value?.suggested_project_id].find((p) => ids.includes(p)) ?? (ids.length === 1 ? ids[0] : '')
})

async function load() {
  const r = await (await api(`/v1/findings/${props.id}/${tool}`)).json()
  if (pending.value && r.status !== 'pending') said.value = say(r)
  rec.value = r
  late.value = r.status === 'pending' && Date.now() - since >= WAIT
}
const kick = usePoll(load, () => pending.value && !late.value, 2000)

async function loadInfo() {
  const o = await (await api(`/v1/${tool}`)).json()
  if (refreshing.value) {
    polls++
    // shortcut: the API has no refresh counter, so the same failure twice reads as done after one poll; add updated_at to GET /v1/<tool> if that misleads
    const done = o.refreshed_at !== before.refreshed_at || o.error !== before.error || o.message !== before.message || (o.error && polls > 1)
    if (done) {
      refreshing.value = false
      said.value = o.error ? `The project list wasn’t refreshed. ${why(o.error)}` : `Project list refreshed: ${plural(o.projects.length, 'project')}.`
    } else if (Date.now() - refreshSince >= WAIT) {
      refreshing.value = false
      err.value = 'The worker hasn’t refreshed the project list in 90 seconds. Is it running?'
    }
  }
  info.value = o
}
const kickInfo = usePoll(loadInfo, () => refreshing.value, 2000)

loadInfo().then(() => { since = Date.now(); return info.value.enabled && load().then(kick) })
  .catch((e) => { if (e.status !== 401) err.value = `Couldn’t load the ${t.name} state: ${e.message}.` })

async function send(again = false) {
  if (busy.value || pending.value || state.value !== 'ready') return // aria-disabled, not disabled, so focus stays
  if (!again && !projects.value.some((p) => p.id === pick.value)) { err.value = 'Choose a project first.'; focusId(`${t.p}-project`); return }
  busy.value = true
  err.value = ''
  try {
    const r = await (await api(`/v1/findings/${props.id}/${tool}${again ? '?again=1' : ''}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ project_id: again ? rec.value.project_id : pick.value }),
    })).json()
    rec.value = r
    since = Date.now()
    late.value = false
    said.value = r.status === 'pending' ? `Sending to ${r.project_name}. The link is announced when it’s there.` : say(r)
    kick()
  } catch (e) {
    if (e.status !== 401) err.value = e.status === 409 ? `${e.message}.` : `Couldn’t send the finding: ${e.message}.`
  } finally { busy.value = false }
}
function checkAgain() { since = Date.now(); late.value = false; load().then(kick, () => {}) }
async function refresh() {
  if (refreshing.value) return
  err.value = ''
  try {
    await api(`/v1/${tool}/refresh`, { method: 'POST' })
    before = info.value
    refreshSince = Date.now()
    polls = 0
    refreshing.value = true
    said.value = 'Refreshing the project list.'
    kickInfo()
  } catch (e) {
    if (e.status !== 401) err.value = e.status === 409 ? `${e.message}.` : `Couldn’t refresh the project list: ${e.message}.`
  }
}

// a state change removes the focused control (Send → the link, Send again → Sending…): focus its successor
watch(() => rec.value?.status, async (s) => {
  if (!box.value?.contains(document.activeElement)) return
  await nextTick()
  if (!box.value?.contains(document.activeElement)) (s === 'sent' ? document.getElementById(`${t.p}-link`) ?? document.getElementById(`${t.p}-again`) : document.getElementById(`${t.p}-send`))?.focus()
})
</script>

<template>
  <section ref="box" class="op" :aria-labelledby="`${t.p}-h`">
    <h3 :id="`${t.p}-h`">{{ t.name }}</h3>
    <template v-if="info">
      <p v-if="state === 'off'" :id="`${t.p}-what`" class="hint">Off. Set <code>{{ env }}_URL</code> and <code>{{ env }}_TOKEN</code> to turn it on. <a :href="`/docs/run/configuration/#${tool}`">{{ t.name }} settings</a></p>
      <p v-else-if="state === 'notoken'" :id="`${t.p}-what`" class="hint">The worker has no <code>{{ env }}_TOKEN</code>. Set it, then run <code>docker compose up -d</code>.</p>
      <p v-else-if="state === 'noworker'" :id="`${t.p}-what`" class="hint">No worker has read the project list from <span class="mono">{{ info.host }}</span> yet. It does when it starts; select Refresh to ask again.</p>
      <p v-else-if="state === 'noprojects'" :id="`${t.p}-what`" class="hint">Berite’s {{ t.name }} user can’t add {{ t.ticket }}s in {{ t.projects }}. {{ t.joinOne }}, then select Refresh.</p>
      <p v-else :id="`${t.p}-what`" class="hint">Creates one {{ t.ticket }} on <span class="mono">{{ info.host }}</span> with the severity, title, rule, location and a link back. Never code or evidence.</p>
      <p v-if="refreshError" class="hint warn">{{ refreshError }}</p>

      <template v-if="rec?.status === 'sent'">
        <!-- a link only to the configured tool's tickets: a stored url never becomes javascript: or another host -->
        <p class="op-sent">Sent to <strong>{{ rec.project_name }}</strong> as <a v-if="rec.url?.startsWith(`https://${info.host}${t.path}`)" :id="`${t.p}-link`" :href="rec.url" target="_blank" rel="noopener noreferrer">{{ t.ticket }} #{{ t.num(rec) }}<span class="sr-only"> (opens in a new tab)</span></a><template v-else>{{ t.ticket }} #{{ t.num(rec) }}</template> on {{ sentOn(rec.sent_at) }}.</p>
        <p><button :id="`${t.p}-again`" class="link" type="button" :aria-disabled="busy || state !== 'ready'" :aria-describedby="`${t.p}-again-what`" @click="send(true)">Send again</button></p>
        <p :id="`${t.p}-again-what`" class="hint">Only if the {{ t.ticket }} was deleted: Berite checks first and keeps the link if it’s still there.</p>
      </template>
      <template v-else-if="info.enabled">
        <p v-if="rec?.status === 'failed'" class="op-failed"><strong class="no">Not sent to {{ rec.project_name }}.</strong> {{ why(rec.error) }} <span v-if="rec.message" class="op-msg">{{ rec.message }}</span></p>
        <div v-if="state === 'ready'" class="op-pick">
          <label :for="`${t.p}-project`">Project</label>
          <select :id="`${t.p}-project`" v-model="pick" class="select" :disabled="pending">
            <option value="" disabled>Choose a project</option>
            <option v-for="p in projects" :key="p.id" :value="p.id">{{ p.name }}</option>
          </select>
        </div>
      </template>
      <div v-if="rec?.status !== 'sent'" class="actions">
        <button :id="`${t.p}-send`" class="btn" type="button" :aria-disabled="state !== 'ready' || pending || busy" :aria-describedby="`${t.p}-what`" @click="send()">{{ sendLabel }}</button>
        <button v-if="['noworker', 'noprojects', 'ready'].includes(state) || refreshError" class="link op-refresh" type="button" :aria-disabled="refreshing" @click="refresh">{{ refreshing ? 'Refreshing…' : 'Refresh' }}</button>
      </div>
      <p v-if="late" class="hint">No answer after 90 seconds. The worker may be busy or stopped; Berite marks a stopped send as failed. <button class="link" type="button" @click="checkAgain">Check again</button></p>
    </template>
    <p class="field-error" role="alert">{{ err }}</p>
    <p class="sr-only" aria-live="polite">{{ said }}</p>
  </section>
</template>
