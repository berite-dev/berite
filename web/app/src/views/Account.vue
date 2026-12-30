<script setup>
// The signed-in person's own password, tokens and sign-ins
import { ref } from 'vue'
import { me, send, signOut } from '../api.js'
import { ROLE_SAY, roleName } from '../accounts.js'
import { focusId } from '../format.js'
import NewPassword from '../components/NewPassword.vue'
import Tokens from '../components/Tokens.vue'

const old = ref('')
const said = ref('')
async function save(password) {
  said.value = ''
  await send('PUT', '/v1/me/password', { old: old.value, password })
  old.value = ''
  said.value = 'Your password is changed. Your other browsers are signed out.'
  focusId('password-h')
}
const error = ref('')
const everywhere = () => { error.value = ''; signOut(true).catch((e) => { error.value = `Couldn’t sign out: ${e.message}.` }) }
</script>

<template>
  <div class="account">
    <div class="title-row">
      <div>
        <h1>My account</h1>
        <p class="sub">You are signed in as <strong>{{ me.name }}</strong>. Your role is {{ roleName(me) }}: {{ ROLE_SAY[me.admin ? 'admin' : me.role] }}</p>
      </div>
    </div>
    <section class="panel pad" aria-labelledby="password-h">
      <h2 id="password-h" tabindex="-1">Password</h2>
      <p class="done" role="status">{{ said }}</p>
      <NewPassword label="Change password" :save="save">
        <input class="sr-only" autocomplete="username" :value="me.name" readonly tabindex="-1" aria-hidden="true">
        <label for="old-password">Password now</label>
        <input id="old-password" v-model="old" class="input" type="password" autocomplete="current-password" required>
      </NewPassword>
    </section>
    <Tokens class="panel pad" />
    <section class="panel pad" aria-labelledby="out-h">
      <h2 id="out-h">Sign out everywhere</h2>
      <p class="muted">This signs you out here and in every other browser. Your tokens keep working.</p>
      <p v-if="error" class="field-error" role="alert">{{ error }}</p>
      <button class="btn" type="button" @click="everywhere">Sign out everywhere</button>
    </section>
  </div>
</template>
