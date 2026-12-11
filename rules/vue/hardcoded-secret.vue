<!-- Test cases for berite.vue.hardcoded-secret (opengrep --test). AGPL-3.0, see LICENSE. -->
<script setup lang="ts">
// ruleid: berite.vue.hardcoded-secret
const CLIENT_SECRET = 'q7Rk2pWm9xLv4Tn8'
// ruleid: berite.vue.hardcoded-secret
const adminPassword: string = "Winter2026!"
const config = {
  // ruleid: berite.vue.hardcoded-secret
  apiSecret: 'b3c8d1e9f2a7c4d6',
  // ruleid: berite.vue.hardcoded-secret
  'access_token': 'fixture.token.not.real.0001',
}

// ok: berite.vue.hardcoded-secret
const clientSecret = import.meta.env.VITE_CLIENT_SECRET
// ok: berite.vue.hardcoded-secret
const passwordLabel = 'Your password here'
// ok: berite.vue.hardcoded-secret
const form = { password: '', secret: '' }
// ok: berite.vue.hardcoded-secret
const passwordField = 'new-password'
// ok: berite.vue.hardcoded-secret
const tokenPlaceholder = 'xxxxxxxxxxxxxxxx'
// ok: berite.vue.hardcoded-secret
const passwordRule = 'required|min:8'
// ok: berite.vue.hardcoded-secret
const apiKey = 'public-browser-key-1234'
// ok: berite.vue.hardcoded-secret
const INPUT_TYPES = { password: 'password', number: 'number' }
// ok: berite.vue.hardcoded-secret
const field = useKey ? 'API_KEY_SECRET' : 'AUTH_TOKEN'
// ok: berite.vue.hardcoded-secret
const shown = visible ? hook.secret : '••••••••••••'
</script>

<template>
  <!-- ok: berite.vue.hardcoded-secret -->
  <input type="password" autocomplete="current-password" v-model="form.password">
  <!-- ok: berite.vue.hardcoded-secret -->
  <MfaSetup :secret="mfaSecret" />
</template>
