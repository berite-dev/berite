<script setup>
// Asks for the Admin's own password again. The button says what will happen, and the password is forgotten as soon as it is
// sent, unless another field was wrong.
import { ref } from 'vue'
import { me } from '../api.js'
import { focusId } from '../format.js'

const props = defineProps({ what: { type: String, required: true }, run: { type: Function, required: true } }) // run(password) does it, or throws why not; e.at: the id of the field that is wrong
const emit = defineEmits(['cancel'])
const password = ref('')
const error = ref('')
const busy = ref(false)
async function submit() {
  if (busy.value) return // aria-disabled, not disabled
  busy.value = true
  error.value = ''
  const p = password.value
  password.value = ''
  try { await props.run(p) } catch (e) {
    error.value = `${e.message[0].toUpperCase()}${e.message.slice(1)}.`
    if (e.at) password.value = p
    focusId(e.at ?? 'own-password')
  }
  busy.value = false
}
</script>

<template>
  <form class="fields" :aria-label="what" @submit.prevent="submit">
    <input class="sr-only" autocomplete="username" :value="me?.name" readonly tabindex="-1" aria-hidden="true">
    <slot />
    <label for="own-password">Your own password</label>
    <input id="own-password" v-model="password" class="input" type="password" autocomplete="current-password" required>
    <p id="confirm-error" class="field-error" role="alert">{{ error }}</p>
    <div class="actions">
      <button class="btn primary" type="submit" :aria-disabled="busy">{{ what }}</button>
      <button class="btn" type="button" @click="emit('cancel')">Cancel</button>
    </div>
  </form>
</template>
