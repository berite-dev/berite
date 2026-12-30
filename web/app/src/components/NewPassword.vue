<script setup>
// A new password, twice. The parent sends it, and gets it only once it is good
import { ref } from 'vue'

const props = defineProps({ label: { type: String, required: true }, save: { type: Function, required: true } }) // save(password) throws what went wrong
const password = ref('')
const again = ref('')
const error = ref('')
const busy = ref(false)
async function submit() {
  if (busy.value) return // aria-disabled, not disabled
  const n = [...password.value].length
  error.value = n < 15 ? `The new password has ${n} characters. It needs at least 15.` : n > 200 ? 'The new password is too long. 200 characters are the most.'
    : password.value !== again.value ? 'The two new passwords are not the same.' : ''
  if (error.value) return
  busy.value = true
  try { await props.save(password.value); password.value = again.value = '' } catch (e) { error.value = `${e.message[0].toUpperCase()}${e.message.slice(1)}.` }
  busy.value = false
}
</script>

<template>
  <form class="fields" @submit.prevent="submit">
    <slot />
    <label for="new-password">New password</label>
    <input id="new-password" v-model="password" class="input" type="password" autocomplete="new-password" aria-describedby="new-password-hint" required>
    <p id="new-password-hint" class="hint">At least 15 characters. A few words in a row are fine.</p>
    <label for="new-again">New password again</label>
    <input id="new-again" v-model="again" class="input" type="password" autocomplete="new-password" required>
    <p class="field-error" role="alert">{{ error }}</p>
    <button class="btn primary" type="submit" :aria-disabled="busy">{{ label }}</button>
  </form>
</template>
