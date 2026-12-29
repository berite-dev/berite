<script setup>
import { ref, onMounted, nextTick } from 'vue'
import { token, authNote, apiDown, signIn, checkReady } from './api.js'
import MainMenu from './components/MainMenu.vue'

const draft = ref('')
function submit() {
  const t = draft.value.trim()
  if (t) { signIn(t); draft.value = ''; nextTick(() => document.getElementById('main')?.focus()) }
}
onMounted(checkReady)
const sheet = ref(false) // the phone's whole menu covers the page
</script>

<template>
  <div class="shell">
    <MainMenu v-model:sheet="sheet" />

    <main class="canvas" id="main" tabindex="-1" :inert="sheet">
      <p v-if="apiDown" class="banner" role="alert">
        Berite's API is down or can't reach its database (<code>/readyz</code> failed).
        <button class="link" type="button" @click="checkReady">Check again</button>
      </p>

      <form v-if="!token" class="signin" @submit.prevent="submit">
        <h1>Sign in to Berite</h1>
        <p v-if="authNote" class="note" role="alert">{{ authNote }}</p>
        <label for="token">API token</label>
        <input id="token" v-model="draft" name="token" class="input mono" type="password" autocomplete="off" spellcheck="false"
          aria-describedby="token-hint" required>
        <p id="token-hint" class="hint">The <code>BERITE_API_TOKEN</code> of this server. It stays in this tab only.</p>
        <button class="btn primary" type="submit">Sign in</button>
      </form>
      <RouterView v-else />
    </main>
  </div>
</template>
