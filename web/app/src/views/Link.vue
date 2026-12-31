<script setup>
// A one-time link, from an Admin or from the command on the server. Opening it sends nothing: only the button uses it up
import { onUnmounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { ApiError, linkSecret, send, signOut, signedOut } from '../api.js'
import NewPassword from '../components/NewPassword.vue'

const router = useRouter()
const dead = ref(false)
watch(linkSecret, (s) => { if (s) dead.value = false }) // another link, opened in the same tab
onUnmounted(() => { linkSecret.value = '' }) // left without using it: not for the next person in this tab
async function save(password) {
  try { await send('POST', '/v1/link', { secret: linkSecret.value, password }) } catch (e) {
    if (e.status !== 410) throw e
    dead.value = true
    linkSecret.value = ''
    return
  }
  linkSecret.value = ''
  // whoever was signed in here before may be somebody else
  await signOut().catch((e) => { if (!(e instanceof ApiError)) throw e })
  signedOut('Your password is set. Now sign in with it.')
  router.replace('/dashboard')
}
</script>

<template>
  <div class="signin">
    <h1>Choose a password</h1>
    <p v-if="dead" role="alert">This link was used before, or it is older than 24 hours. Ask an Admin for a new one.</p>
    <p v-else-if="!linkSecret">Open the link you got once more. After a reload this page doesn’t have it any more.</p>
    <NewPassword v-else label="Set password" :save="save" />
  </div>
</template>
