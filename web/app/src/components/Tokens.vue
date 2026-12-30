<script setup>
// The tokens of the signed-in person, or for Admins those of `account`. A new one is shown once
import { ref, computed } from 'vue'
import { api, getJson, send } from '../api.js'
import { focusId, when } from '../format.js'
import ConfirmPassword from './ConfirmPassword.vue'
import CopyLine from './CopyLine.vue'

const props = defineProps({ account: { type: Object, default: null } })
const emit = defineEmits(['changed'])
const canMake = computed(() => !props.account || (props.account.ci && props.account.active)) // nobody makes a token in another person's name
const list = ref(null) // null = loading
const error = ref('')
async function load() {
  error.value = ''
  try { list.value = (await getJson(`/v1/tokens${props.account ? `?account=${props.account.id}` : ''}`)).tokens } catch (e) { error.value = `Couldn’t load the tokens: ${e.message}.` }
}
load()

const form = ref(null) // {name, days, read_only} while it is open
const fresh = ref(null) // the new token, until the page is left
function open() { form.value = { name: '', days: 90, read_only: false }; fresh.value = null; focusId('token-name') }
function close() { form.value = null; focusId('token-new') }
async function make(confirm) {
  fresh.value = await (await send('POST', '/v1/tokens', { ...form.value, account_id: props.account?.id, confirm })).json()
  form.value = null
  emit('changed')
  await load()
  focusId('token-fresh')
}

const asking = ref(0) // the id whose row asks "Delete?"
const ask = (id) => { asking.value = id; error.value = ''; focusId(id ? `token-sure-${id}` : 'tokens-h') }
async function remove(t) {
  try {
    await api(`/v1/tokens/${t.id}`, { method: 'DELETE' }).catch((e) => { if (e.status !== 404) throw e }) // gone already: what he wanted
    if (fresh.value?.id === t.id) fresh.value = null
    ask(0)
    emit('changed')
    await load()
  } catch (e) { error.value = `Couldn’t delete the token: ${e.message}.` }
}
const ended = (t) => Date.parse(t.expires_at) < Date.now()
</script>

<template>
  <section class="tokens" aria-labelledby="tokens-h">
    <h2 id="tokens-h" tabindex="-1">Tokens</h2>
    <p class="muted">{{ account ? (account.ci ? 'A build server or script uses one of these instead of a password.' : `Only ${account.name} can make one. You can delete them.`) : 'For scripts and coding agents. A token can do what your role can, but it can’t change accounts, passwords or tokens.' }}</p>
    <p v-if="error" class="field-error" role="alert">{{ error }}</p>

    <div v-if="fresh" id="token-fresh" class="once" tabindex="-1">
      <p>Copy the token <strong>{{ fresh.name }}</strong> now. Berite shows it only this once.</p>
      <CopyLine :text="fresh.token" name="the token" />
    </div>

    <ul v-if="list?.length" class="token-list">
      <li v-for="t in list" :key="t.id">
        <div>
          <strong>{{ t.name }}</strong>
          <span class="sub">{{ t.read_only ? 'Only reads. ' : '' }}{{ ended(t) ? 'Ended' : 'Ends' }} {{ when(t.expires_at) }}. {{ t.last_used ? `Last used ${when(t.last_used)}.` : 'Never used.' }}</span>
        </div>
        <button v-if="asking !== t.id" class="btn" type="button" :aria-label="`Delete ${t.name}`" @click="ask(t.id)">Delete</button>
        <div v-else class="actions" role="group" :aria-label="`Delete ${t.name}?`">
          <span>What uses it stops working at once.</span>
          <button :id="`token-sure-${t.id}`" class="btn danger" type="button" @click="remove(t)">Delete token</button>
          <button class="btn" type="button" @click="ask(0)">Cancel</button>
        </div>
      </li>
    </ul>
    <p v-else-if="list" class="none">No tokens.</p>
    <span v-else-if="!error" class="skel" />

    <ConfirmPassword v-if="form" what="Make token" :run="make" @cancel="close">
      <label for="token-name">Name</label>
      <input id="token-name" v-model="form.name" class="input" maxlength="64" autocomplete="off" spellcheck="false" aria-describedby="token-name-hint" required>
      <p id="token-name-hint" class="hint">Where you will use it, for example laptop.</p>
      <label for="token-days">Days until it ends</label>
      <input id="token-days" v-model.number="form.days" class="input" type="number" min="1" max="365" required>
      <label class="radio"><input v-model="form.read_only" type="checkbox"> It may only read</label>
    </ConfirmPassword>
    <button v-else-if="canMake" id="token-new" class="btn" type="button" @click="open">New token</button>
  </section>
</template>
