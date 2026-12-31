<script setup>
// The red line for Admins while the one token from before there were accounts still works
import { ref } from 'vue'
import { me, loadMe, send } from '../api.js'
import { focusId, when } from '../format.js'

const sure = ref(false)
const error = ref('')
const toggle = (v) => { sure.value = v; focusId(v ? 'shared-off' : 'shared-ask') }
async function off() {
  error.value = ''
  try { await send('PUT', '/v1/shared-token', { on: false }); await loadMe(); focusId('main') } catch (e) { error.value = `Couldn’t switch it off: ${e.message}.` }
}
</script>

<template>
  <section class="banner" aria-label="Shared token">
    <p v-if="!sure" class="banner-text">The shared token is on. {{ me.shared_token.last_used ? `Last used: ${when(me.shared_token.last_used)}.` : 'Nobody has used it yet.' }} Whoever has it can do almost everything, and the log can’t say who it was.</p>
    <p v-else class="banner-text">Scripts and agents that use the shared token stop working at once. Give them a token of their own first.</p>
    <button v-if="!sure" id="shared-ask" class="btn" type="button" @click="toggle(true)">Switch it off</button>
    <template v-else>
      <button id="shared-off" class="btn danger" type="button" @click="off">Switch the shared token off</button>
      <button class="btn" type="button" @click="toggle(false)">Cancel</button>
    </template>
    <p class="field-error" role="alert">{{ error }}</p>
  </section>
</template>
