<script setup>
// Name and password, or what is in the way: no account yet, plain HTTP, another app's cookie
import { ref } from 'vue'
import { STRANGE, TWICE, authNote, getJson, signIn } from '../api.js'
import { focusId, plural } from '../format.js'
import CopyLine from '../components/CopyLine.vue'

// The rule the api names its cookie by. Anywhere else a browser keeps the cookie over HTTPS only
const host = location.hostname
const here = /^(localhost|.+\.localhost|127\.0\.0\.1|\[::1\])$/.test(host)
const insecure = location.protocol === 'http:' && !here
const own = `http://berite.localhost:${location.port || 8080}`
const elsewhere = here && location.protocol === 'http:' && location.origin !== own

const first = ref(null) // nobody has an account yet; null = being read
const showForm = () => { first.value = false; focusId('name') }
getJson('/v1/meta').then((m) => { if (m.accounts === false) first.value = true; else showForm() }, showForm)

const name = ref('')
const password = ref('')
const error = ref('')
const busy = ref(false)
async function submit() {
  if (busy.value) return // aria-disabled, not disabled
  busy.value = true
  error.value = ''
  try { await signIn(name.value.trim(), password.value); focusId('main') } catch (e) {
    error.value = e.status === 401 ? 'The name or the password is wrong.'
      : e.status === 429 ? `Too many tries. Try again in ${e.after && e.after < 60 ? plural(e.after, 'second') : plural(Math.ceil((e.after || 60) / 60), 'minute')}.` : `Couldn’t sign in: ${e.message}.`
  }
  busy.value = false
}
</script>

<template>
  <div v-if="insecure" class="signin">
    <h1>Sign in to Berite</h1>
    <p>Signing in needs HTTPS at this address. Without it, everybody on the way to the server can read your password, and your browser doesn’t keep you signed in.</p>
    <p>Put Berite behind a <a href="/docs/run/security/#reverse-proxy">reverse proxy with HTTPS</a>. Or open it on the server itself, at <code>{{ own }}</code>.</p>
  </div>

  <div v-else-if="authNote === STRANGE" class="signin">
    <h1>Sign in to Berite</h1>
    <p role="alert">Berite doesn’t know this address. Add <code>{{ host }}</code> to <code>BERITE_ALLOWED_HOSTS</code> in <code>.env</code>, or to <code>api.allowedHosts</code> with Helm, and restart Berite.</p>
  </div>

  <div v-else-if="first" class="signin">
    <h1>Nobody has an account yet</h1>
    <p>Run this on the server, in Berite’s folder, with your own name instead of <code>yourname</code>:</p>
    <CopyLine text="docker compose exec api /berite admin yourname" name="the command" />
    <p>On Kubernetes:</p>
    <CopyLine text="kubectl -n berite exec deploy/berite-api -- /berite admin yourname" name="the command for Kubernetes" />
    <p>It makes you an Admin and prints a link. Open the link and choose your password.</p>
    <button class="btn" type="button" @click="showForm">I have a password</button>
  </div>

  <form v-else-if="first === false" class="signin" @submit.prevent="submit">
    <h1>Sign in to Berite</h1>
    <p v-if="authNote === TWICE" class="note" role="alert">
      Another app on this address uses the same cookie as Berite, so Berite can’t tell who you are.
      <template v-if="elsewhere">Open Berite at <a :href="`${own}/app/`">{{ own }}</a> instead, or delete the cookies of <code>{{ host }}</code> in your browser.</template>
      <template v-else>Delete the cookies of <code>{{ host }}</code> in your browser, then sign in again.</template>
    </p>
    <p v-else-if="authNote" class="note" role="alert">{{ authNote }}</p>
    <label for="name">Name</label>
    <input id="name" v-model="name" name="username" class="input" autocomplete="username" autocapitalize="none" spellcheck="false" required>
    <label for="password">Password</label>
    <input id="password" v-model="password" name="password" class="input" type="password" autocomplete="current-password" required>
    <p class="field-error" role="alert">{{ error }}</p>
    <button class="btn primary" type="submit" :aria-disabled="busy">Sign in</button>
    <p class="hint">Forgot your password? An Admin can make a link for a new one.</p>
  </form>
</template>
