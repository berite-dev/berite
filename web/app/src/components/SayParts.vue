<script setup>
// One sentence of dashboard.js: its text, with a link, a command or a number where a part is one.
defineProps({ parts: { type: Array, required: true } })
</script>

<template>
  <template v-for="(p, i) in parts" :key="p.to ? JSON.stringify(p.to) : i">
    <template v-if="typeof p === 'string'">{{ p }}</template>
    <RouterLink v-else-if="p.to" class="num" :to="p.to">{{ p.text }}</RouterLink>
    <a v-else-if="p.href" class="num" :href="p.href">{{ p.text }}</a>
    <code v-else-if="p.code">{{ p.text }}</code>
    <span v-else-if="p.whole" class="whole">{{ p.text }}</span>
    <b v-else>{{ p.text }}</b>
  </template>
</template>
