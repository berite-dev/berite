<script setup>
// One account beside the list: its role, a link for a new password, its tokens, and the switch
import { ref, computed } from 'vue'
import { loadMe, me, send } from '../api.js'
import { ICONS } from '../icons.js'
import { ROLE_SAY, asRole, roleKey, roleList, stateText } from '../accounts.js'
import { focusId, when } from '../format.js'
import ConfirmPassword from './ConfirmPassword.vue'
import CopyLine from './CopyLine.vue'
import Tokens from './Tokens.vue'

const props = defineProps({ of: { type: Object, required: true }, link: { type: Object, default: null } }) // link: {link, expires_at} just made
const emit = defineEmits(['close', 'changed', 'link'])

const role = ref(roleKey(props.of))
const now = computed(() => roleKey(props.of))
const asking = ref('') // which question is open: admin, link, off, on
const error = ref('')
const said = ref('')
const busy = ref(false)
function ask(what) { asking.value = what; error.value = said.value = ''; if (what) focusId(what === 'off' ? 'off-sure' : 'own-password') }
function cancel() { asking.value = ''; role.value = now.value; focusId('side-h') }

async function change(body, done) {
  await send('PATCH', `/v1/accounts/${props.of.id}`, body)
  if (props.of.id === me.value?.id) await loadMe() // his own rights: this page may be gone now
  emit('changed')
  asking.value = ''
  said.value = done
  focusId('side-h')
}
const name = computed(() => props.of.name)
async function plain(body, done) { // what needs no password
  if (busy.value) return // aria-disabled, not disabled
  busy.value = true
  error.value = ''
  try { await change(body, done) } catch (e) { error.value = `${e.message[0].toUpperCase()}${e.message.slice(1)}.` }
  busy.value = false
}
const setRole = () => (role.value === 'admin' ? ask('admin') : plain(asRole(role.value), 'The role is changed.'))
const makeAdmin = (confirm) => change({ admin: true, confirm }, 'The role is changed.')
const switchOn = () => (props.of.admin ? ask('on') : plain({ active: true }, 'Switched on.'))
const onAgain = (confirm) => change({ active: true, confirm }, 'Switched on.')
async function makeLink(confirm) {
  emit('link', await (await send('POST', `/v1/accounts/${props.of.id}/link`, { confirm })).json())
  asking.value = ''
  focusId('link-fresh')
}
</script>

<template>
  <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions -- Esc is a second way to do what the Close button does -->
  <aside class="side" aria-labelledby="side-h" @keydown.esc="emit('close')">
    <header>
      <h2 id="side-h" tabindex="-1">{{ name }}</h2>
      <button class="btn icon" type="button" aria-label="Close" @click="emit('close')"><svg viewBox="0 0 24 24" aria-hidden="true"><path :d="ICONS.close"/></svg></button>
    </header>
    <p class="muted">{{ stateText(of) }}. {{ of.ci ? '' : of.last_sign_in ? `Last sign-in ${when(of.last_sign_in)}. ` : 'Never signed in. ' }}Made {{ when(of.created_at) }}.</p>
    <p class="side-said" role="status">{{ said }}</p>
    <p class="field-error" role="alert">{{ error }}</p>

    <div v-if="link" id="link-fresh" class="once" tabindex="-1">
      <p>Send this link to <strong>{{ name }}</strong>. Berite shows it only this once. It works once, until {{ when(link.expires_at) }}.</p>
      <CopyLine :text="link.link" name="the link" />
    </div>

    <template v-if="of.active">
      <section class="side-steps">
        <form class="fields" @submit.prevent="setRole">
          <label for="acc-role">Role</label>
          <select id="acc-role" v-model="role" class="select" aria-describedby="acc-role-say" :disabled="asking === 'admin'">
            <option v-for="[k, n] in roleList(!of.ci)" :key="k" :value="k">{{ n }}</option>
          </select>
          <p id="acc-role-say" class="hint">Can {{ ROLE_SAY[role] }}</p>
          <button v-if="role !== now && asking !== 'admin'" class="btn primary" type="submit" :aria-disabled="busy">Change role</button>
        </form>
        <ConfirmPassword v-if="asking === 'admin'" :what="`Make ${name} an Admin`" :run="makeAdmin" @cancel="cancel" />
      </section>

      <section v-if="!of.ci" class="side-steps">
        <h3>Password</h3>
        <ConfirmPassword v-if="asking === 'link'" :what="`Make a link for ${name}`" :run="makeLink" @cancel="cancel">
          <p>With the link, {{ name }} chooses a new password. A link you made before stops working.</p>
        </ConfirmPassword>
        <button v-else class="btn" type="button" @click="ask('link')">New link to choose a password</button>
      </section>

      <Tokens v-if="of.ci || of.tokens" class="side-steps" :account="of" @changed="emit('changed')" />
    </template>

    <section class="side-steps">
      <template v-if="!of.active">
        <p class="muted">{{ name }} can’t sign in. What {{ name }} did stays in the log.</p>
        <ConfirmPassword v-if="asking === 'on'" :what="`Switch ${name} on, as an Admin`" :run="onAgain" @cancel="cancel" />
        <button v-else class="btn" type="button" :aria-disabled="busy" @click="switchOn">Switch on</button>
      </template>
      <template v-else-if="asking === 'off'">
        <p>{{ of.ci ? 'Its tokens are deleted.' : `${name} is signed out at once, and all tokens of ${name} are deleted.` }}</p>
        <div class="actions">
          <button id="off-sure" class="btn danger" type="button" :aria-disabled="busy" @click="plain({ active: false }, 'Switched off.')">Switch {{ name }} off</button>
          <button class="btn" type="button" @click="cancel">Cancel</button>
        </div>
      </template>
      <button v-else class="btn" type="button" @click="ask('off')">Switch off</button>
    </section>
  </aside>
</template>
