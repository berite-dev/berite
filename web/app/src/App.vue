<script setup>
import { ref, onMounted, nextTick } from 'vue'
import { token, authNote, apiDown, signIn, signOut, checkReady } from './api.js'

const draft = ref('')
function submit() {
  const t = draft.value.trim()
  if (t) { signIn(t); draft.value = ''; nextTick(() => document.getElementById('main')?.focus()) }
}
onMounted(checkReady)
</script>

<template>
  <div class="shell">
    <nav class="rail" aria-label="Main">
      <a class="mark" href="#/findings" aria-label="Berite" title="Berite">
        <!-- D62 symbol; the on-dark master has 0.2-module wider slots (kit GUIDE.md) -->
        <svg viewBox="0 0 256 256" aria-hidden="true" fill="currentColor"><path class="on-dark" d="M48 16H80V80H128C172.18 80 208 115.82 208 160C208 204.18 172.18 240 128 240H48V193.6H128V174.4H48V145.6H128V126.4H48Z"/><path class="on-light" d="M48 16H80V80H128C172.18 80 208 115.82 208 160C208 204.18 172.18 240 128 240H48V192H128V176H48V144H128V128H48Z"/></svg>
      </a>
      <template v-if="token">
        <RouterLink class="nav" to="/findings" title="Findings">
          <svg viewBox="0 0 20 20" aria-hidden="true"><path d="M3 5h14M3 10h14M3 15h9"/></svg>
          <span>Findings</span>
        </RouterLink>
        <RouterLink class="nav" to="/scans" title="Scans"
          :aria-current="$route.path.startsWith('/scans') ? 'page' : null">
          <svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="9" cy="9" r="5.5"/><path d="M13 13l4 4"/></svg>
          <span>Scans</span>
        </RouterLink>
        <RouterLink class="nav" to="/repos" title="Repositories">
          <svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="6" cy="4.5" r="2"/><circle cx="6" cy="15.5" r="2"/><circle cx="14" cy="6.5" r="2"/><path d="M6 6.5v7M14 8.5c0 3.5-8 2.5-8 5"/></svg>
          <span>Repositories</span>
        </RouterLink>
        <RouterLink class="nav" to="/network" title="Network">
          <svg viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="7"/><path d="M3 10h14M10 3c2.6 2.6 2.6 11.4 0 14M10 3c-2.6 2.6-2.6 11.4 0 14"/></svg>
          <span>Network</span>
        </RouterLink>
        <button class="nav bottom" type="button" title="Sign out" @click="signOut()">
          <svg viewBox="0 0 20 20" aria-hidden="true"><path d="M8 4H4v12h4M12 6l4 4-4 4M16 10H8"/></svg>
          <span>Sign out</span>
        </button>
      </template>
    </nav>

    <main class="canvas" id="main" tabindex="-1">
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
