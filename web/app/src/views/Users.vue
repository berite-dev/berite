<script setup>
// The accounts, and beside the list the chosen one. ?open= is its id, or "new" for the form
import { ref, computed, watch, nextTick } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { getJson, loadMe, me, reread, send } from '../api.js'
import { focusId, when } from '../format.js'
import { roleName, stateText } from '../accounts.js'
import AccountPanel from '../components/AccountPanel.vue'
import ConfirmPassword from '../components/ConfirmPassword.vue'
import NewAccount from '../components/NewAccount.vue'

const route = useRoute()
const router = useRouter()
const list = ref(null) // null = loading
const error = ref('')
async function load() {
  error.value = ''
  try { list.value = (await getJson('/v1/accounts')).accounts } catch (e) { error.value = `Couldn’t load the accounts: ${e.message}.` }
}
load()
watch(reread, load)

const chosen = computed(() => list.value?.find((a) => String(a.id) === route.query.open))
const isNew = computed(() => route.query.open === 'new')
const to = (id) => ({ query: { ...route.query, open: id } })
const close = () => router.replace(to(undefined))
const fresh = ref(null) // {id, link, expires_at}: the link just made, until its panel closes
watch(() => route.query.open, async (id, was) => {
  if (String(fresh.value?.id) !== id) fresh.value = null
  if (id) return focusId(fresh.value ? 'link-fresh' : isNew.value ? 'acc-name' : 'side-h')
  await nextTick()
  ;(document.getElementById(`open-${was}`) ?? document.getElementById('main'))?.focus()
})
async function made({ account, link, expires_at }) {
  if (link) fresh.value = { id: account.id, link, expires_at }
  await load()
  router.replace(to(account.id))
}

const sharedOn = ref(false) // the question is open
const askShared = (v) => { sharedOn.value = v; focusId(v ? 'own-password' : 'shared-on') }
async function sharedAgain(confirm) { await send('PUT', '/v1/shared-token', { on: true, confirm }); await loadMe(); sharedOn.value = false; focusId('main') }
</script>

<template>
  <div class="ints" :class="{ 'with-side': chosen || isNew }">
    <div class="ints-list">
      <div class="title-row">
        <div>
          <h1>Users</h1>
          <p class="sub">Everybody who can sign in, and the accounts for CI.</p>
        </div>
        <RouterLink id="open-new" class="btn primary" :to="to('new')">New account</RouterLink>
      </div>
      <p v-if="error" class="banner" role="alert">{{ error }} <button class="link" type="button" @click="load">Retry</button></p>
      <div v-if="list || !error" class="list panel">
        <table class="plain users">
          <caption class="sr-only">Accounts by name</caption>
          <thead><tr><th scope="col">Name</th><th scope="col">Role</th><th scope="col">State</th><th scope="col" class="c-last">Last sign-in</th><th scope="col" class="n">Tokens</th></tr></thead>
          <tbody v-if="!list"><tr v-for="n in 3" :key="n"><td colspan="5"><span class="skel" /></td></tr></tbody>
          <tbody v-else>
            <tr v-for="a in list" :key="a.id" :class="{ 'is-selected': a === chosen }">
              <td><RouterLink :id="`open-${a.id}`" class="rowlink" :to="to(a.id)" :aria-current="a === chosen ? 'true' : null">{{ a.name }}</RouterLink></td>
              <td>{{ roleName(a) }}</td>
              <td>{{ stateText(a) }}</td>
              <td class="c-last mono">{{ a.last_sign_in ? when(a.last_sign_in) : '—' }}</td>
              <td class="n mono">{{ a.tokens }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <section v-if="list && !me.shared_token.on" class="shared" aria-labelledby="shared-h">
        <h2 id="shared-h">Shared token</h2>
        <p class="muted">It is off: <code>BERITE_API_TOKEN</code> opens nothing.</p>
        <ConfirmPassword v-if="sharedOn" what="Switch the shared token on" :run="sharedAgain" @cancel="askShared(false)">
          <p>Whoever has it can then do almost everything again, without a name in the log.</p>
        </ConfirmPassword>
        <button v-else id="shared-on" class="btn" type="button" @click="askShared(true)">Switch it on</button>
      </section>
    </div>
    <NewAccount v-if="isNew" @close="close" @made="made" />
    <AccountPanel v-else-if="chosen" :key="chosen.id" :of="chosen" :link="fresh" @close="close" @changed="load" @link="fresh = { id: chosen.id, ...$event }" />
  </div>
</template>
