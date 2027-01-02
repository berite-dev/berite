<script setup>
// One integration beside the list: its state, what the API knows about it, and the steps to set it up, fix it or change it.
// A Git server's login can be saved here instead (GitPanel.vue) once Berite has a key: then these are the steps to that key.
// Hosts and server messages are data: text interpolation only, never v-html.
import { ref, computed, nextTick } from 'vue'
import { ICONS } from '../icons.js'
import { FILES, KEY, OPTIONAL, SETTINGS, setAnswer } from '../integrations.js'
import { useProjectList } from '../tickets.js'
import IntegrationState from './IntegrationState.vue'

// of: an entry of `integrations`, the parent keys this on its id; answer: what GET /v1/<id> said, for the test
const props = defineProps({ of: { type: Object, required: true }, answer: { type: Object, default: null } })
const how = defineModel('how', { type: String, required: true }) // env (Compose) or helm
const emit = defineEmits(['close'])

// the test: OpenProject and Taiga have one, the refresh of their project list
const list = props.of.sec === 'tickets' ? useProjectList(props.of.id, computed({ get: () => props.answer, set: (v) => setAnswer(props.of.id, v) })) : null
const canTest = computed(() => list && props.answer?.enabled && props.answer.token_set !== false)

// the steps: `code` in backticks; copy: names only, never a value
const SAY = { // set it up | a new login | a setting to check | change it
  env: ['Fill in these lines in `.env`. Add the ones that aren’t there yet.', 'Put it in `.env`.', 'Check this line in `.env`.', 'Its lines in `.env`:'],
  secret: ['Add these to the Secret `berite-env`.', 'Put it in the Secret `berite-env`.', '', 'Its lines in the Secret `berite-env`:'],
  file: ['Add these files to the Secret `berite-files`, under these names.', 'Put it in the Secret `berite-files`, under this name.', 'Check this file in the Secret `berite-files`.', 'Its files in the Secret `berite-files`:'],
  helm: ['Set these Helm values.', 'Set this Helm value.', 'Check this Helm value.', 'Its Helm values:'],
}
const AND = new Intl.ListFormat('en-GB')
const steps = computed(() => {
  const { sec, name, state, fix, make, pick, notes, profile, on, env, replaces } = props.of
  const isNew = state === 'off', w = isNew ? 0 : fix ? (fix.text ? 1 : 2) : 3
  const names = fix?.env ?? env, values = names.map((e) => SETTINGS[e]).filter(Boolean)
  if (how.value === 'helm' && names.some((e) => SETTINGS[e] === null)) return [{ text: 'Not possible yet: Berite on Kubernetes can’t scan images from a registry.' }]
  const lines = (list) => list.map((e) => `${e}=`)
  const block = (kind, copy) => {
    const say = copy.length > 1 ? SAY[kind][w].replace(/this (line|file|Helm value)/, 'these $1s') : SAY[kind][w]
    const may = isNew ? OPTIONAL.flatMap((e) => [`${e}=`, SETTINGS[e]]).filter((x) => copy.includes(x)).map((x) => `\`${x.replace('=', '')}\``) : []
    return copy.length && { copy, text: may.length ? `${say} ${sec === 'chat' ? 'For alerts only, ' : ''}${AND.format(may)} may stay empty.` : say }
  }
  // another chat server is in use: a value of its own that this one can't use stops Berite at its start
  const old = replaces?.env.filter((e) => e.startsWith('BERITE_CHAT_')) ?? [], why = `Berite doesn’t start with an old value that ${name} can’t use.`
  return (how.value === 'env' ? [
    replaces && { text: `Empty these lines of ${replaces.name} in \`.env\`. ${why}`, copy: lines(old) },
    { text: isNew ? make : fix?.text },
    block('env', lines(names)),
    ...names.map((e) => ({ text: notes?.[e] })),
    isNew && pick && { text: `Set \`${pick[0]}\` to \`${pick[1]}\`.` },
    isNew && profile && { text: `Add \`${profile}\` to the \`COMPOSE_PROFILES\` line in \`.env\`. If there is none, or only one that starts with \`#\`, add \`COMPOSE_PROFILES=${profile}\`.` },
    { text: 'Restart Berite.', copy: ['docker compose up -d'] },
  ] : [
    replaces && { text: `Remove these lines of ${replaces.name} from the Secret \`berite-env\`. ${why}`, copy: lines(old.filter((e) => !SETTINGS[e])) },
    replaces && { text: `Empty these Helm values of ${replaces.name}.`, copy: old.map((e) => SETTINGS[e]).filter(Boolean) },
    { text: isNew ? make : fix?.text },
    block('secret', lines(names.filter((e) => !SETTINGS[e]))),
    block('file', values.map((v) => FILES[v]).filter(Boolean)),
    block('helm', [...(fix ? [] : on), ...values]),
    isNew && pick && { text: `Set \`${SETTINGS[pick[0]]}\` to \`${pick[1]}\`.` },
    { text: 'Run `helm upgrade`, then restart the api and the worker.', link: ['/docs/run/helm/settings/', 'How to change Helm settings'] },
  ]).filter((s) => s?.text)
})

const noKey = computed(() => props.of.key === false)
const keySteps = computed(() => [
  { text: 'Make a key. It protects the logins you save here.', copy: ['openssl rand -hex 32'] },
  { text: how.value === 'env' ? 'Put it in this line of `.env`. Add the line if it isn’t there yet.' : 'Add it to the Secret `berite-env` under this name.', copy: [`${KEY}=`] },
  steps.value.at(-1),
  { text: 'Keep a copy of the key, but not beside a backup of the database. Without it, every saved login must be typed in again.' },
])
// [title, what it is for, its steps]
const blocks = computed(() => {
  const { state, fix, lines } = props.of, known = state !== 'unknown' && (state !== 'attention' || fix)
  return [
    known && !(noKey.value && state === 'off') && [{ off: 'Set it up', attention: 'Fix it' }[state] ?? 'Change it', noKey.value && lines ? 'This login comes from `.env`.' : '', steps.value],
    noKey.value && (known || lines) && [state === 'off' ? 'Set it up' : 'Save it here instead', `Berite needs a key once. Then you ${state === 'off' ? 'type in the address and the login' : 'change the address and the login'} on this page, without a restart.`, keySteps.value],
  ].filter(Boolean)
})

const said = ref('')
const from = ref(0) // the block whose lines were copied
async function copy(b, n) {
  const pre = document.getElementById(`copy-${b}-${n}`)
  from.value = b
  said.value = ''
  await nextTick() // the same words again are announced again
  try { await navigator.clipboard.writeText(pre.textContent); said.value = 'Copied.' } catch { getSelection().selectAllChildren(pre); said.value = 'Copy failed. The lines are marked: press Ctrl C.' }
}
</script>

<template>
  <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions -- Esc is a second way to do what the Close button does -->
  <aside class="side" aria-labelledby="side-h" @keydown.esc="emit('close')">
    <header>
      <h2 id="side-h" tabindex="-1">{{ of.name }}</h2>
      <button class="btn icon" type="button" aria-label="Close" @click="emit('close')"><svg viewBox="0 0 24 24" aria-hidden="true"><path :d="ICONS.close"/></svg></button>
    </header>

    <IntegrationState :of="of" />
    <p :class="of.why ? 'why' : 'muted'">{{ of.why || of.text }}<template v-if="of.message">{{ ' ' }}<span class="op-msg">{{ of.message }}</span></template><template v-if="of.next">{{ ' ' }}{{ of.next }}</template></p>
    <dl v-if="of.facts.length" class="facts"><template v-for="[k, v] in of.facts" :key="k"><dt>{{ k }}</dt><dd>{{ v }}</dd></template></dl>
    <div class="side-acts">
      <button v-if="canTest" class="btn" type="button" :aria-disabled="list.refreshing.value" @click="list.refresh">{{ list.refreshing.value ? 'Testing…' : 'Test' }}</button>
      <a class="btn" :href="`/docs/${of.docs}/`">Open the docs</a>
      <RouterLink v-if="['repos', 'cloud', 'registry'].includes(of.sec) && of.state === 'unchecked'" to="/scans">Go to Scans</RouterLink>
    </div>
    <template v-if="list">
      <p class="field-error" role="alert">{{ list.err.value }}</p>
      <p class="side-said" role="status">{{ list.said.value }}</p>
    </template>

    <section v-for="([title, what, list], b) in blocks" :key="title" class="side-steps" :aria-labelledby="`steps-${b}`">
      <div class="side-head">
        <h3 :id="`steps-${b}`">{{ title }}</h3>
        <div v-if="!b" class="seg" role="group" aria-label="How you run Berite">
          <button type="button" :aria-pressed="how === 'env'" @click="how = 'env'">Compose</button>
          <button type="button" :aria-pressed="how === 'helm'" @click="how = 'helm'">Helm</button>
        </div>
      </div>
      <p v-if="what"><template v-for="(t, m) in what.split('`')" :key="m"><code v-if="m % 2">{{ t }}</code><template v-else>{{ t }}</template></template></p>
      <ol>
        <li v-for="(s, n) in list" :key="how + n">
          <p><template v-for="(t, m) in s.text.split('`')" :key="m"><code v-if="m % 2">{{ t }}</code><template v-else>{{ t }}</template></template><template v-if="s.link">{{ ' ' }}<a :href="s.link[0]">{{ s.link[1] }}</a></template></p>
          <div v-if="s.copy" class="copy"><pre :id="`copy-${b}-${n}`">{{ s.copy.join('\n') }}</pre><button class="btn" type="button" :aria-label="`Copy ${s.copy.length > 1 ? `${s.copy.length} lines` : s.copy[0].replace('=', '')}`" @click="copy(b, n)">Copy</button></div>
        </li>
      </ol>
      <p class="side-said" role="status">{{ from === b ? said : '' }}</p>
    </section>
  </aside>
</template>
