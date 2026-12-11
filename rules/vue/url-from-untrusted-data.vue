<!-- Test cases for berite.vue.url-from-untrusted-data (opengrep --test). AGPL-3.0, see LICENSE. -->
<template>
  <nav>
    <!-- ruleid: berite.vue.url-from-untrusted-data -->
    <a :href="$route.query.next">Continue</a>
    <!-- ruleid: berite.vue.url-from-untrusted-data -->
    <a v-bind:href="route.query.return_to || '/'">Back</a>
    <!-- ruleid: berite.vue.url-from-untrusted-data -->
    <iframe class="preview" :src="route.query.embed"></iframe>
    <!-- ruleid: berite.vue.url-from-untrusted-data -->
    <form :action="redirectTarget"></form>

    <!-- ok: berite.vue.url-from-untrusted-data -->
    <a :href="'/search?q=' + encodeURIComponent($route.query.q)">Search</a>
    <!-- ok: berite.vue.url-from-untrusted-data -->
    <a :href="`/users/${route.params.id}`">Profile</a>
    <!-- ok: berite.vue.url-from-untrusted-data -->
    <img :src="$route.query.avatar">
    <!-- ok: berite.vue.url-from-untrusted-data -->
    <router-link :to="{ name: 'home' }">Home</router-link>
    <!-- ok: berite.vue.url-from-untrusted-data -->
    <a :href="docsUrl">Docs</a>
  </nav>
</template>

<script setup>
import { useRoute, useRouter } from 'vue-router'

const route = useRoute()
const router = useRouter()
const docsUrl = '/docs'
const redirectTarget = route.query.target

function done() {
  // ruleid: berite.vue.url-from-untrusted-data
  window.location.href = route.query.redirect
  // ruleid: berite.vue.url-from-untrusted-data
  location.assign(location.hash.slice(1))
  // ruleid: berite.vue.url-from-untrusted-data
  window.open(route.query.url, '_blank')
  // ok: berite.vue.url-from-untrusted-data
  router.push(route.query.redirect || '/')
  // ok: berite.vue.url-from-untrusted-data
  window.location.href = '/login?next=' + encodeURIComponent(route.fullPath)
  // ok: berite.vue.url-from-untrusted-data
  window.location.href = docsUrl
}

function finish() {
  const next = route.query.next
  // ruleid: berite.vue.url-from-untrusted-data
  window.location.href = next
}

async function download() {
  const file = await api.exports.get(route.params.id)
  // ok: berite.vue.url-from-untrusted-data
  window.location.assign(file.url)
}

const back = computed(() => {
  const url = route.query.back
  return isSameOriginUrl(url) ? url : '/'
})
function goBack(useBack) {
  const url = useBack ? back.value : '/'
  // ok: berite.vue.url-from-untrusted-data
  window.location.href = url
}

async function leave() {
  // ruleid: berite.vue.url-from-untrusted-data
  await navigateTo(route.query.to, { external: true })
  // ok: berite.vue.url-from-untrusted-data
  await navigateTo(route.query.to)
}
</script>
