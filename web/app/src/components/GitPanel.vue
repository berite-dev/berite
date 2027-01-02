<script setup>
// The Git servers of one kind beside the list: each with its state, its login and its webhook, and the form for a new one.
// Nobody can read a saved token back, not even Berite's api: whoever changes the address types the token again.
import { ref, reactive, computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, send, usePoll } from '../api.js'
import { ICONS } from '../icons.js'
import { focusId, plural, providerName, when } from '../format.js'
import { STATES, answerOf, readGit, workerDown } from '../integrations.js'
import ConfirmPassword from './ConfirmPassword.vue'
import CopyLine from './CopyLine.vue'
import IntegrationState from './IntegrationState.vue'

const props = defineProps({ of: { type: Object, required: true } }) // an entry of `integrations`; the parent keys this on its id
const emit = defineEmits(['close'])
const route = useRoute()
const router = useRouter()

const forgejo = props.of.id === 'forgejo' // its servers are saved as Gitea's, and listed there
const kind = forgejo ? 'gitea' : props.of.id
const saved = computed(() => answerOf('connections').connections)
// id: the connection's number, or 'env'; c: its entry of GET /v1/connections
const list = computed(() => (forgejo ? [] : props.of.servers).map((s) => {
  const id = s.p.connection ?? 'env', c = saved.value.find((x) => x.id === id)
  return { ...s, id, c, name: c?.name ?? s.p.host }
}))
// no server of this kind is in use: github.com and gitlab.com are there from the start, without a login
const first = computed(() => list.value.every((s) => s.c && !s.c.saved_at && s.state === 'off'))
const shown = (s) => list.value.length === 1 || String(s.id) === route.query.server
const toggle = (s) => router.replace({ query: { ...route.query, server: shown(s) ? undefined : s.id } })

// ---- one question at a time, in the list's place: new, change, rename, hook or delete, about the server `at`
const asking = ref('')
const at = ref(null)
const form = reactive({ address: '', token: '', ca: '', name: '' })
const bad = ref('') // the field the api refused
const secret = ref('') // the webhook's, until its question closes
const error = ref('')
const said = ref('')
function open(what, s = null) {
  asking.value = what
  at.value = s
  bad.value = secret.value = error.value = ''
  Object.assign(form, { address: s?.c.settings.address ?? (kind === 'gitlab' && first.value ? 'https://gitlab.com' : ''), ca: s?.c.settings.ca ?? '', token: '', name: what === 'rename' ? s.name : '' })
}
if (first.value) open('new')
function ask(what, s, field) {
  open(what, s)
  said.value = ''
  focusId({ new: kind === 'github' ? 'git-token' : 'git-address', change: field ?? 'git-token', rename: 'git-name', delete: 'git-keep' }[what] ?? 'ask-h')
}
/** Ends the question; the focus goes to its server, or to the panel's title. */
function done(text = '', id = at.value?.id) {
  open(first.value ? 'new' : '')
  said.value = text
  focusId(!first.value && list.value.some((s) => s.id === id) ? `git-${id}` : 'side-h')
}
const cancel = () => (first.value ? emit('close') : done())
const title = computed(() => {
  const name = at.value?.name
  return { new: first.value && !forgejo ? 'Set it up' : `Add a ${props.of.name} server`, change: `Change ${name}`, rename: `Rename ${name}`, hook: `Webhook of ${name}`, delete: `Delete ${name}?` }[asking.value]
})

// ---- save: the test follows by itself
const tokenNeeded = computed(() => kind === 'github' || (asking.value === 'change' && at.value.c.login_set))
const clean = (a) => a.trim().toLowerCase().replace(/^(?![a-z]+:\/\/)/, 'https://').replace(/\/+$/, '').replace(/:443$/, '') // as the api saves it
function freeName(host) { // a name exists once among all connections, and has 64 characters at most
  const taken = new Set(saved.value.map((c) => c.name.toLowerCase())), base = host.slice(0, 50)
  let name = base
  for (let n = 2; taken.has(name.toLowerCase()); n++) name = `${base} ${n}`
  return name
}
async function save(confirm) {
  bad.value = ''
  const address = kind === 'github' ? 'https://github.com' : clean(form.address), name = form.name.trim()
  const body = { settings: { address, ...(kind !== 'github' && { ca: form.ca.trim() }) }, login: { token: form.token.trim() }, confirm }
  // a server that is there without a login gets this one: a second entry for it would wait behind the first
  const into = at.value?.c ?? saved.value.find((c) => c.kind === kind && !c.login_set && c.settings.address === address)
  let c
  try {
    if (into && name && name !== into.name) await send('PATCH', `/v1/connections/${into.id}`, { name })
    c = await (await (into ? send('PUT', `/v1/connections/${into.id}`, body) : send('POST', '/v1/connections', { kind, name: name || freeName(address.slice(8)), ...body }))).json()
  } catch (e) {
    const field = /^(address|token|ca)\b/.exec(e.message)?.[1] ?? (/\bname\b/.test(e.message) ? 'name' : '')
    if (field) { bad.value = e.at = `git-${field}`; e.message = e.message.replace(/^ca\b/, 'the certificate') }
    throw e
  }
  const text = c.login_set ? await test(c) : 'Saved without a login: public repositories only.'
  await readGit().catch(() => {}) // it is saved: a failed read must not say it isn't
  await router.replace({ query: { ...route.query, open: kind, server: c.id } })
  done(text, c.id)
}

// ---- the test: the worker asks the server, and this page asks for the answer every second
/** Asks for one, and returns what to say meanwhile. */
const test = (c) => api(`/v1/connections/${c.id}/test`, { method: 'POST' }).then(() => {
  before.set(c.id, list.value.find((s) => s.id === c.id)?.p.checked_at)
  asked.value = [...asked.value, c.id]
  return `Testing ${c.name}…`
}, (e) => `The test didn’t start: ${e.message}.`)
async function testAgain(s) {
  if (s.c.testing) return // aria-disabled, not disabled
  said.value = await test(s.c)
  await readGit().catch(() => {})
}
const asked = ref([]) // a fast answer is there before the page reads for the first time, and `testing` never shows
const testing = computed(() => list.value.filter((s) => s.c?.testing || asked.value.includes(s.id)).map((s) => s.id))
const kick = usePoll(async () => {
  const read = asked.value
  await readGit()
  asked.value = asked.value.filter((id) => !read.includes(id))
}, () => testing.value.length, 1000)
const before = new Map() // the connection's number → the time of the answer before this test
watch(testing, (now, was = []) => {
  for (const id of now) if (!before.has(id)) before.set(id, list.value.find((s) => s.id === id).p.checked_at)
  if (now.length) kick()
  for (const id of was.filter((x) => !now.includes(x))) {
    const s = list.value.find((x) => x.id === id), old = before.get(id)
    before.delete(id)
    if (s) said.value = s.p.checked_at && s.p.checked_at !== old ? `Tested ${s.name}: ${STATES[s.state]}${s.fact ? `, ${s.fact}` : ''}.` : `No answer within a minute. ${workerDown.value || 'Test it again.'}`
  }
}, { immediate: true })

// ---- what needs no password
const busy = ref(false)
async function plain(run, text) {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    await run()
    await readGit().catch(() => {})
    done(text)
  } catch (e) { error.value = `${e.message[0].toUpperCase()}${e.message.slice(1)}.` }
  busy.value = false
}
const rename = () => plain(() => send('PATCH', `/v1/connections/${at.value.id}`, { name: form.name }), 'Renamed.')
const remove = () => plain(() => api(`/v1/connections/${at.value.id}`, { method: 'DELETE' }).catch((e) => { if (e.status !== 404) throw e }), `Deleted ${at.value.name}.`) // 404: gone already

const origin = location.origin
async function makeSecret(confirm) {
  secret.value = (await (await send('POST', `/v1/connections/${at.value.id}/hook`, { confirm })).json()).secret
  readGit().catch(() => {})
  focusId('git-secret')
}

/** The one thing to do next: a login that works, then a repository, then a look whether the login still works. */
const next = (s) => (s.fix || !s.c.login_set ? 'change' : s.state === 'connected' && !s.c.repos ? 'repo' : 'test')
</script>

<template>
  <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions -- Esc is a second way to do what the Close button does -->
  <aside class="side" aria-labelledby="side-h" @keydown.esc="emit('close')">
    <header>
      <h2 id="side-h" tabindex="-1">{{ of.name }}</h2>
      <button class="btn icon" type="button" aria-label="Close" @click="emit('close')"><svg viewBox="0 0 24 24" aria-hidden="true"><path :d="ICONS.close"/></svg></button>
    </header>
    <template v-if="first">
      <IntegrationState :of="of" />
      <p :class="of.why ? 'why' : 'muted'">{{ of.why || of.text }}<template v-if="of.servers.length && forgejo">{{ ' ' }}<RouterLink :to="{ query: { ...route.query, open: 'gitea' } }">Open Gitea</RouterLink></template></p>
    </template>
    <p class="side-said" role="status">{{ said }}</p>

    <div v-if="!asking || first" class="env-lines">
      <template v-if="of.lines?.settings.length && ['taken', 'changed'].includes(of.lines.state)">
        <p>{{ of.lines.state === 'changed' ? 'A line in .env has changed, but Berite doesn’t use it any more. If it is a new token, change the login here. Then delete from .env:' : first ? 'Berite saved the login from .env once. It was deleted here since, so nothing uses it any more. You can delete from .env:' : 'Berite has saved the login from .env and doesn’t need it there any more. You can delete from .env:' }}</p>
        <ul><li v-for="e in of.lines.settings" :key="e"><code>{{ e }}</code></li></ul>
      </template>
    </div>

    <template v-if="!asking">
      <section v-for="s in list" :key="s.id" class="side-steps git" :aria-labelledby="`git-${s.id}`">
        <div class="side-head">
          <h3 :id="`git-${s.id}`" tabindex="-1"><button v-if="list.length > 1" class="link" type="button" :aria-expanded="shown(s)" @click="toggle(s)">{{ s.name }}</button><template v-else>{{ s.name }}</template></h3>
          <button v-if="s.c && shown(s)" class="link" type="button" :aria-label="`Rename ${s.name}`" @click="ask('rename', s)">Rename</button>
        </div>
        <IntegrationState :of="s.c?.testing ? { state: 'unchecked', fact: 'testing now' } : s" fact />
        <template v-if="shown(s)">
          <p v-if="s.why && !s.c?.testing" class="why">{{ s.why }}</p>
          <p v-if="!s.c" class="why">This login comes from <code>.env</code> and goes on working. {{ of.lines?.reason && `Berite can’t save it here: ${of.lines.reason}.` }}</p>
          <dl class="facts">
            <dt>Address</dt>
            <dd><span>{{ s.p.host }}</span><button v-if="s.c && kind !== 'github'" class="link" type="button" :aria-label="`Change the address of ${s.name}`" @click="ask('change', s, 'git-address')">Change</button></dd>
            <dt>Token</dt>
            <dd><span>{{ !s.c ? 'In .env' : s.c.login_set ? `Saved ${when(s.c.saved_at)}` : 'None' }}</span><button v-if="s.c?.login_set" class="link" type="button" :aria-label="`Change the token of ${s.name}`" @click="ask('change', s)">Change</button></dd>
            <dt>Webhook</dt>
            <dd><span>{{ s.p.webhook ? 'Secret set' : 'None' }}</span><button v-if="s.c" class="link" type="button" :aria-label="`${s.p.webhook ? 'Show' : 'Set up'} the webhook of ${s.name}`" @click="ask('hook', s)">{{ s.p.webhook ? 'Show' : 'Set up' }}</button></dd>
            <template v-for="[k, v] in s.facts.filter(([x]) => /^(Repos|Last)/.test(x))" :key="k"><dt>{{ k }}</dt><dd><span>{{ v }}</span></dd></template>
          </dl>
          <div v-if="s.c" class="side-acts">
            <button v-if="next(s) === 'change'" class="btn primary" type="button" @click="ask('change', s)">{{ s.c.login_set || s.p.check_error ? 'Change the login' : 'Add a login' }}</button>
            <RouterLink v-else-if="next(s) === 'repo'" class="btn primary" to="/repos">Add a repository</RouterLink>
            <button v-if="s.c.login_set" class="btn" :class="{ primary: next(s) === 'test' }" type="button" :aria-disabled="s.c.testing" @click="testAgain(s)">{{ s.c.testing ? 'Testing…' : 'Test' }}</button>
            <button class="btn" type="button" :aria-label="`Delete ${s.name}`" @click="ask('delete', s)">Delete</button>
          </div>
        </template>
      </section>
      <div class="side-steps side-acts">
        <button class="btn" type="button" @click="ask('new')">Add another server</button>
        <a class="btn" :href="`/docs/${of.docs}/`">Open the docs</a>
      </div>
    </template>

    <section v-else class="side-steps" aria-labelledby="ask-h">
      <h3 id="ask-h" tabindex="-1">{{ title }}</h3>

      <ConfirmPassword v-if="asking === 'new' || asking === 'change'" :key="asking" what="Save and test" :run="save" @cancel="cancel">
        <p v-if="asking === 'new'">{{ of.make.replaceAll('`', '') }} <a :href="`/docs/${of.docs}/`">Open the docs</a></p>
        <p v-else-if="at.fix">{{ at.p.check_error === 'refused' ? of.renew : at.why }}</p>
        <template v-if="kind !== 'github'">
          <label for="git-address">Address</label>
          <input id="git-address" v-model="form.address" class="input" inputmode="url" autocomplete="off" autocapitalize="none" spellcheck="false" required
            :aria-invalid="bad === 'git-address' || null" :aria-describedby="`git-address-hint${bad === 'git-address' ? ' confirm-error' : ''}`">
          <p id="git-address-hint" class="hint">{{ kind === 'gitlab' ? 'Or your own server’s, such as' : 'Such as' }} https://git.example.org.{{ at?.p.webhook ? ' With another address, its webhook stops until you make a new secret.' : '' }}</p>
        </template>
        <label for="git-token">Access token</label>
        <input id="git-token" v-model="form.token" class="input" type="password" autocomplete="off" :required="tokenNeeded"
          :aria-invalid="bad === 'git-token' || null" :aria-describedby="`git-token-hint${bad === 'git-token' ? ' confirm-error' : ''}`">
        <p id="git-token-hint" class="hint">{{ at?.c.login_set ? `The token saved on ${when(at.c.saved_at)} can’t be shown or used again. Type one also if only the address changes.`
          : `Nobody can read it back later.${tokenNeeded ? '' : ' Leave it empty for public repositories only.'}` }}</p>
        <details v-if="kind !== 'github'" :open="!!form.ca || at?.p.check_error === 'untrusted' || bad === 'git-ca'">
          <summary>Certificate from your own authority (CA)</summary>
          <label for="git-ca">The CA’s certificate</label>
          <textarea id="git-ca" v-model="form.ca" class="input" rows="4" autocomplete="off" spellcheck="false" :aria-invalid="bad === 'git-ca' || null" :aria-describedby="`git-ca-hint${bad === 'git-ca' ? ' confirm-error' : ''}`" />
          <p id="git-ca-hint" class="hint">Only if browsers need it too: the text of its PEM file, from BEGIN CERTIFICATE to END CERTIFICATE. It counts for this server only.</p>
        </details>
        <template v-if="asking === 'new' && !first">
          <label for="git-name">Name</label>
          <input id="git-name" v-model="form.name" class="input" maxlength="64" autocomplete="off" spellcheck="false" :aria-invalid="bad === 'git-name' || null" :aria-describedby="`git-name-hint${bad === 'git-name' ? ' confirm-error' : ''}`">
          <p id="git-name-hint" class="hint">Tells it from your other servers. Empty: its address.</p>
        </template>
      </ConfirmPassword>

      <form v-else-if="asking === 'rename'" class="fields" aria-labelledby="ask-h" @submit.prevent="rename">
        <label for="git-name">Name</label>
        <input id="git-name" v-model="form.name" class="input" maxlength="64" autocomplete="off" spellcheck="false" :aria-invalid="error ? 'true' : null" aria-describedby="git-error" required>
        <p id="git-error" class="field-error" role="alert">{{ error }}</p>
        <div class="actions">
          <button class="btn primary" type="submit" :aria-disabled="busy">Save the name</button>
          <button class="btn" type="button" @click="cancel">Cancel</button>
        </div>
      </form>

      <template v-else-if="asking === 'hook'">
        <p>With a webhook, Berite scans every push and every {{ kind === 'gitlab' ? 'merge' : 'pull' }} request. Add one in {{ providerName(kind) }}, with this address and a secret from here. <a :href="`/docs/${of.docs}/#4-the-webhook`">How to add it</a></p>
        <CopyLine :text="`${origin}/v1/hooks/c/${at.id}`" name="the address" />
        <p class="muted">{{ providerName(kind) }} must be able to reach this address.<template v-if="at.c.old_hook"> The old one, <code>/v1/hooks/{{ kind }}</code>, goes on working with the secret from <code>.env</code>.</template></p>
        <template v-if="secret">
          <div id="git-secret" class="once" tabindex="-1">
            <p>Copy the secret now. Berite shows it only this once.</p>
            <CopyLine :text="secret" name="the secret" />
          </div>
          <button class="btn" type="button" @click="done()">Done</button>
        </template>
        <ConfirmPassword v-else :what="at.c.webhook ? 'Make a new secret' : 'Make the secret'" :run="makeSecret" @cancel="cancel">
          <p v-if="at.c.webhook">There is a secret already, and Berite can’t show it again. A new one replaces it at once, so put it into {{ providerName(kind) }} too.</p>
        </ConfirmPassword>
      </template>

      <template v-else>
        <p>{{ at.c.repos ? `${plural(at.c.repos, 'repository', 'repositories')} can’t be scanned any more, until you save a server with this address again. Findings and scans stay.` : 'No repository uses it.' }}{{ at.c.login_set ? ' Its token is deleted for good.' : '' }}{{ at.p.webhook ? ' Its webhook stops working.' : '' }}</p>
        <p class="field-error" role="alert">{{ error }}</p>
        <div class="actions">
          <button class="btn danger" type="button" :aria-disabled="busy" @click="remove">Delete {{ at.name }}</button>
          <button id="git-keep" class="btn" type="button" @click="cancel">Cancel</button>
        </div>
      </template>
    </section>
  </aside>
</template>
