<script setup>
// The form for a new account, beside the list
import { reactive } from 'vue'
import { send } from '../api.js'
import { ICONS } from '../icons.js'
import { ROLE_SAY, asRole, roleList } from '../accounts.js'
import ConfirmPassword from './ConfirmPassword.vue'

const emit = defineEmits(['close', 'made'])
const form = reactive({ name: '', role: 'member', ci: false })
const run = async (confirm) => emit('made', await (await send('POST', '/v1/accounts', { name: form.name, ci: form.ci, ...asRole(form.role), confirm })).json())
</script>

<template>
  <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions -- Esc is a second way to do what the Close button does -->
  <aside class="side" aria-labelledby="side-h" @keydown.esc="emit('close')">
    <header>
      <h2 id="side-h" tabindex="-1">New account</h2>
      <button class="btn icon" type="button" aria-label="Close" @click="emit('close')"><svg viewBox="0 0 24 24" aria-hidden="true"><path :d="ICONS.close"/></svg></button>
    </header>
    <ConfirmPassword :what="form.name.trim() ? `Make the account ${form.name.trim()}` : 'Make the account'" :run="run" @cancel="emit('close')">
      <label for="acc-name">Name</label>
      <input id="acc-name" v-model="form.name" class="input" maxlength="64" autocomplete="off" autocapitalize="none" spellcheck="false" aria-describedby="acc-name-hint" required>
      <p id="acc-name-hint" class="hint">For signing in. It can’t be changed later.</p>
      <label class="radio"><input v-model="form.ci" type="checkbox" @change="form.role === 'admin' && (form.role = 'member')"> For CI: no password, only tokens</label>
      <label for="acc-role">Role</label>
      <select id="acc-role" v-model="form.role" class="select" aria-describedby="acc-role-say">
        <option v-for="[k, n] in roleList(!form.ci)" :key="k" :value="k">{{ n }}</option>
      </select>
      <p id="acc-role-say" class="hint">Can {{ ROLE_SAY[form.role] }}</p>
    </ConfirmPassword>
  </aside>
</template>
