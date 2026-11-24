<script setup>
import { ref, computed, watch, onMounted, nextTick } from 'vue'
import { token, authNote, apiDown, signIn, signOut, checkReady } from './api.js'
import { THEMES, savedTheme, applyTheme } from './theme.js'

const draft = ref('')
function submit() {
  const t = draft.value.trim()
  if (t) { signIn(t); draft.value = ''; nextTick(() => document.getElementById('main')?.focus()) }
}
onMounted(checkReady)
// the rail's labels on or off; kept in this browser, closed by default
const open = ref(localStorage.getItem('berite.rail') === 'open')
watch(open, (v) => localStorage.setItem('berite.rail', v ? 'open' : 'closed'))
// main.js applied the saved theme before mount; a click cycles it and keeps it in this browser
const LABEL = { system: 'System', light: 'Light', dark: 'Dark' }
const theme = ref(savedTheme)
const next = computed(() => THEMES[(THEMES.indexOf(theme.value) + 1) % THEMES.length])
const themeName = computed(() => `Theme: ${LABEL[theme.value]}. Switch to ${next.value} theme`)
watch(theme, (t) => { localStorage.setItem('berite.theme', t); applyTheme(t) })
</script>

<template>
  <div class="shell" :class="{ open: open && token }">
    <nav id="rail" class="rail" aria-label="Main">
      <a class="mark" href="#/findings" aria-label="Berite" title="Berite">
        <!-- the symbol; the on-dark master has 0.2-module wider slots -->
        <svg viewBox="0 0 256 256" aria-hidden="true" fill="currentColor"><path class="on-dark" d="M48 16H80V80H128C172.18 80 208 115.82 208 160C208 204.18 172.18 240 128 240H48V193.6H128V174.4H48V145.6H128V126.4H48Z"/><path class="on-light" d="M48 16H80V80H128C172.18 80 208 115.82 208 160C208 204.18 172.18 240 128 240H48V192H128V176H48V144H128V128H48Z"/></svg>
      </a>
      <template v-if="token">
        <RouterLink class="nav" to="/findings" title="Findings">
          <!-- a shield, not three lines: three lines would read as the menu button -->
          <svg viewBox="0 0 20 20" aria-hidden="true"><path d="M10 2.5l6 2.25v4.5c0 3.75-2.5 6.5-6 8.25-3.5-1.75-6-4.5-6-8.25v-4.5zM10 6.75v4M10 13.5v.25"/></svg>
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
        <!-- system → light → dark, like the docs' switch; the icon shows the current choice -->
        <button class="nav theme bottom" type="button" :aria-label="themeName" :title="themeName" @click="theme = next">
          <svg viewBox="0 0 20 20" aria-hidden="true">
            <template v-if="theme === 'light'"><circle cx="10" cy="10" r="3.5"/><path d="M10 2v2M10 16v2M2 10h2M16 10h2M4.3 4.3l1.4 1.4M14.3 14.3l1.4 1.4M4.3 15.7l1.4-1.4M14.3 5.7l1.4-1.4"/></template>
            <path v-else-if="theme === 'dark'" d="M16.5 12.5A7 7 0 0 1 7.5 3.5a7 7 0 1 0 9 9z"/>
            <template v-else><rect x="3" y="4" width="14" height="10" rx="1.5"/><path d="M7.5 17h5M10 14v3"/></template>
          </svg>
          <span>Theme: {{ LABEL[theme] }}</span>
        </button>
        <button class="nav" type="button" title="Sign out" @click="signOut()">
          <svg viewBox="0 0 20 20" aria-hidden="true"><path d="M8 4H4v12h4M12 6l4 4-4 4M16 10H8"/></svg>
          <span>Sign out</span>
        </button>
        <button class="nav toggle" type="button" aria-controls="rail" :aria-expanded="open" :title="open ? 'Close menu' : 'Open menu'" @click="open = !open">
          <!-- a panel with an arrow: which way the rail will go -->
          <svg viewBox="0 0 20 20" aria-hidden="true"><rect x="3" y="3.5" width="14" height="13" rx="2"/><path d="M7.5 3.5v13"/><path :d="open ? 'M13 8l-2 2 2 2' : 'M11 8l2 2-2 2'"/></svg>
          <span>{{ open ? 'Close menu' : 'Open menu' }}</span>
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
