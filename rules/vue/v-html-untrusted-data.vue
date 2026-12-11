<!-- Test cases for berite.vue.v-html-untrusted-data (opengrep --test). AGPL-3.0, see LICENSE. -->
<template>
  <div>
    <!-- ruleid: berite.vue.v-html-untrusted-data -->
    <p v-html="$route.query.message"></p>
    <!-- ruleid: berite.vue.v-html-untrusted-data -->
    <p v-html='"<b>" + route.params.name + "</b>"'></p>
    <!-- ruleid: berite.vue.v-html-untrusted-data -->
    <div :innerHTML="decodeURIComponent(location.hash.slice(1))"></div>
    <!-- ruleid: berite.vue.v-html-untrusted-data -->
    <iframe :srcdoc="window.name"></iframe>
    <!-- ruleid: berite.vue.v-html-untrusted-data -->
    <section v-html="greeting"></section>
    <!-- ruleid: berite.vue.v-html-untrusted-data -->
    <aside v-html="banner"></aside>

    <!-- ok: berite.vue.v-html-untrusted-data -->
    <p v-html="DOMPurify.sanitize($route.query.message)"></p>
    <!-- ok: berite.vue.v-html-untrusted-data -->
    <p>{{ $route.query.message }}</p>
    <!-- ok: berite.vue.v-html-untrusted-data -->
    <p v-text="route.params.name"></p>
    <!-- ok: berite.vue.v-html-untrusted-data -->
    <p v-html="footer"></p>
    <!-- ok: berite.vue.v-html-untrusted-data -->
    <p v-html="cleaned"></p>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useRoute } from 'vue-router'
import DOMPurify from 'dompurify'

const route = useRoute()
const greeting = computed(() => `Hello ${route.query.name}`)
const footer = '<small>Made with care</small>'
const cleaned = computed(() => DOMPurify.sanitize(String(route.query.bio)))
</script>

<script lang="ts">
export default {
  data() {
    return { banner: this.$route.query.banner }
  },
}
</script>
