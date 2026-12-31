<script setup>
import { ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { me, may, meError, apiDown, checkReady, loadMe } from './api.js'
import MainMenu from './components/MainMenu.vue'
import SharedToken from './components/SharedToken.vue'
import SignIn from './views/SignIn.vue'

const route = useRoute()
const ask = () => { checkReady(); if (me.value === undefined) loadMe() }
// a one-time link sends nothing before its button does
watch(() => route.matched.length && !route.meta.open && me.value === undefined, (go) => { if (go) ask() }, { immediate: true })
const sheet = ref(false) // the phone's whole menu covers the page
</script>

<template>
  <div class="shell">
    <MainMenu v-model:sheet="sheet" />

    <main class="canvas" id="main" tabindex="-1" :inert="sheet">
      <p v-if="apiDown" class="banner" role="alert">
        Berite's API is down or can't reach its database (<code>/readyz</code> failed).
        <button class="link" type="button" @click="ask">Check again</button>
      </p>
      <p v-else-if="me === undefined && meError" class="banner" role="alert">Couldn’t find out who is signed in: {{ meError }}. <button class="link" type="button" @click="ask">Check again</button></p>
      <SharedToken v-if="me?.shared_token?.on && !route.meta.open" />

      <RouterView v-if="route.meta.open || (me && (!route.meta.role || may(route.meta.role)))" />
      <template v-else-if="me">
        <h1>{{ route.meta.title }}</h1>
        <p class="note">Only Admins can open this page.</p>
      </template>
      <SignIn v-else-if="me === null" />
    </main>
  </div>
</template>
