<script setup>
// Send to OpenProject in the finding detail: one work package per finding, made by the worker. Project names and
// OpenProject's messages are data: text interpolation only, never v-html.
import { ref, computed, watch, nextTick } from 'vue'
import { api, usePoll } from '../api.js'
import { focusId, plural } from '../format.js'

const props = defineProps({ id: { type: Number, required: true } }) // the finding; the parent keys this on it

const ERRORS = {
  openproject_off: 'The worker has no BERITE_OPENPROJECT_TOKEN. Set it, then run docker compose up -d.',
  openproject_auth: 'OpenProject didn’t accept the token: it is wrong or expired, or its user is locked.',
  openproject_forbidden: 'Berite’s OpenProject user can’t add work packages in this project. Give it the Member role there, then select Refresh.',
  openproject_invalid: 'OpenProject refused the work package, for example for a required custom field.',
  openproject_cert: 'OpenProject’s certificate isn’t trusted.',
  openproject_unreachable: 'Berite can’t reach OpenProject: check the URL, and that openproject is in COMPOSE_PROFILES.',
  openproject_error: 'OpenProject answered with an error. Try again later.',
  interrupted: 'The worker stopped during the send.',
}
const why = (error) => ERRORS[error] ?? ERRORS.openproject_error
const WAIT = 90_000 // polls stop after this; the send itself gives up after 60 s

const op = ref(null) // GET /v1/openproject; null = not known
const rec = ref(null) // GET /v1/findings/{id}/openproject
const pick = ref('')
const busy = ref(false)
const err = ref('')
const said = ref('') // the polite live region
const late = ref(false) // still pending after WAIT
const refreshing = ref(false)
const box = ref(null)
let since = 0, refreshSince = 0, before = null, polls = 0

const projects = computed(() => [...(op.value?.projects ?? [])].sort((a, b) => a.name.localeCompare(b.name)))
const state = computed(() => (!op.value ? 'loading' : !op.value.enabled ? 'off' : op.value.token_set === false ? 'notoken'
  : op.value.token_set == null ? 'noworker' : !projects.value.length ? 'noprojects' : 'ready'))
const pending = computed(() => rec.value?.status === 'pending')
const sendLabel = computed(() => (pending.value ? 'Sending…' : rec.value?.status === 'failed' ? 'Try again' : 'Send to OpenProject'))
// a failed refresh keeps the last list; the no-token hint already says what openproject_off would
const refreshError = computed(() => (op.value?.error && state.value !== 'notoken' ? `The project list wasn’t refreshed. ${why(op.value.error)} ${op.value.message ?? ''}`.trim() : ''))
const sentOn = (iso) => new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })
const say = (r) => (r.status === 'sent' ? `Sent to ${r.project_name} as work package #${r.work_package_id}.` : r.status === 'failed' ? `Not sent. ${why(r.error)}` : '')

// the suggestion (the last project this repository or target went to), the row's own project, or the only one
watch([projects, rec], () => {
  const ids = projects.value.map((p) => p.id)
  if (ids.includes(pick.value)) return
  pick.value = [rec.value?.project_id, rec.value?.suggested_project_id].find((p) => ids.includes(p)) ?? (ids.length === 1 ? ids[0] : '')
})

async function load() {
  const r = await (await api(`/v1/findings/${props.id}/openproject`)).json()
  if (pending.value && r.status !== 'pending') said.value = say(r)
  rec.value = r
  late.value = r.status === 'pending' && Date.now() - since >= WAIT
}
const kick = usePoll(load, () => pending.value && !late.value, 2000)

async function loadOp() {
  const o = await (await api('/v1/openproject')).json()
  if (refreshing.value) {
    polls++
    // shortcut: the API has no refresh counter, so the same failure twice reads as done after one poll; add updated_at to GET /v1/openproject if that misleads
    const done = o.refreshed_at !== before.refreshed_at || o.error !== before.error || o.message !== before.message || (o.error && polls > 1)
    if (done) {
      refreshing.value = false
      said.value = o.error ? `The project list wasn’t refreshed. ${why(o.error)}` : `Project list refreshed: ${plural(o.projects.length, 'project')}.`
    } else if (Date.now() - refreshSince >= WAIT) {
      refreshing.value = false
      err.value = 'The worker hasn’t refreshed the project list in 90 seconds. Is it running?'
    }
  }
  op.value = o
}
const kickOp = usePoll(loadOp, () => refreshing.value, 2000)

loadOp().then(() => { since = Date.now(); return op.value.enabled && load().then(kick) })
  .catch((e) => { if (e.status !== 401) err.value = `Couldn’t load the OpenProject state: ${e.message}.` })

async function send(again = false) {
  if (busy.value || pending.value || state.value !== 'ready') return // aria-disabled, not disabled, so focus stays
  if (!again && !projects.value.some((p) => p.id === pick.value)) { err.value = 'Choose a project first.'; focusId('op-project'); return }
  busy.value = true
  err.value = ''
  try {
    const r = await (await api(`/v1/findings/${props.id}/openproject${again ? '?again=1' : ''}`, {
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
    await api('/v1/openproject/refresh', { method: 'POST' })
    before = op.value
    refreshSince = Date.now()
    polls = 0
    refreshing.value = true
    said.value = 'Refreshing the project list.'
    kickOp()
  } catch (e) {
    if (e.status !== 401) err.value = e.status === 409 ? `${e.message}.` : `Couldn’t refresh the project list: ${e.message}.`
  }
}

// a state change removes the focused control (Send → the link, Send again → Sending…): focus its successor
watch(() => rec.value?.status, async (s) => {
  if (!box.value?.contains(document.activeElement)) return
  await nextTick()
  if (!box.value?.contains(document.activeElement)) (s === 'sent' ? document.getElementById('op-link') ?? document.getElementById('op-again') : document.getElementById('op-send'))?.focus()
})
</script>

<template>
  <section ref="box" class="op" aria-labelledby="op-h">
    <h3 id="op-h">OpenProject</h3>
    <template v-if="op">
      <p v-if="state === 'off'" id="op-what" class="hint">Off. Set <code>BERITE_OPENPROJECT_URL</code> and <code>BERITE_OPENPROJECT_TOKEN</code> to turn it on. <a href="/docs/run/configuration/#openproject">OpenProject settings</a></p>
      <p v-else-if="state === 'notoken'" id="op-what" class="hint">The worker has no <code>BERITE_OPENPROJECT_TOKEN</code>. Set it, then run <code>docker compose up -d</code>.</p>
      <p v-else-if="state === 'noworker'" id="op-what" class="hint">No worker has read the project list from <span class="mono">{{ op.host }}</span> yet. It does when it starts; select Refresh to ask again.</p>
      <p v-else-if="state === 'noprojects'" id="op-what" class="hint">Berite’s OpenProject user can’t add work packages in any active project. Give it the Member role in a project, then select Refresh.</p>
      <p v-else id="op-what" class="hint">Creates one work package on <span class="mono">{{ op.host }}</span> with the severity, title, rule, location and a link back. Never code or evidence.</p>
      <p v-if="refreshError" class="hint warn">{{ refreshError }}</p>

      <template v-if="rec?.status === 'sent'">
        <!-- a link only to the configured OpenProject's work packages: a stored url never becomes javascript: or another host -->
        <p class="op-sent">Sent to <strong>{{ rec.project_name }}</strong> as <a v-if="rec.url?.startsWith(`https://${op.host}/work_packages/`)" id="op-link" :href="rec.url" target="_blank" rel="noopener noreferrer">work package #{{ rec.work_package_id }}<span class="sr-only"> (opens in a new tab)</span></a><template v-else>work package #{{ rec.work_package_id }}</template> on {{ sentOn(rec.sent_at) }}.</p>
        <p><button id="op-again" class="link" type="button" :aria-disabled="busy || state !== 'ready'" aria-describedby="op-again-what" @click="send(true)">Send again</button></p>
        <p id="op-again-what" class="hint">Only if the work package was deleted: Berite checks first and keeps the link if it’s still there.</p>
      </template>
      <template v-else-if="op.enabled">
        <p v-if="rec?.status === 'failed'" class="op-failed"><strong class="no">Not sent to {{ rec.project_name }}.</strong> {{ why(rec.error) }} <span v-if="rec.message" class="op-msg">{{ rec.message }}</span></p>
        <div v-if="state === 'ready'" class="op-pick">
          <label for="op-project">Project</label>
          <select id="op-project" v-model="pick" class="select" :disabled="pending">
            <option value="" disabled>Choose a project</option>
            <option v-for="p in projects" :key="p.id" :value="p.id">{{ p.name }}</option>
          </select>
        </div>
      </template>
      <div v-if="rec?.status !== 'sent'" class="actions">
        <button id="op-send" class="btn" type="button" :aria-disabled="state !== 'ready' || pending || busy" aria-describedby="op-what" @click="send()">{{ sendLabel }}</button>
        <button v-if="['noworker', 'noprojects', 'ready'].includes(state) || refreshError" class="link op-refresh" type="button" :aria-disabled="refreshing" @click="refresh">{{ refreshing ? 'Refreshing…' : 'Refresh' }}</button>
      </div>
      <p v-if="late" class="hint">No answer after 90 seconds. The worker may be busy or stopped; Berite marks a stopped send as failed. <button class="link" type="button" @click="checkAgain">Check again</button></p>
    </template>
    <p class="field-error" role="alert">{{ err }}</p>
    <p class="sr-only" aria-live="polite">{{ said }}</p>
  </section>
</template>
