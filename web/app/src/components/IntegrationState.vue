<script setup>
// An integration's state: a shape and a word, the colour only helps; `fact` adds the few words the card has room for.
import { STATES } from '../integrations.js'
import StateMark from './StateMark.vue'
defineProps({ of: { type: Object, required: true }, fact: { type: Boolean } })
</script>

<template>
  <p class="int-state" :class="of.state">
    <StateMark :state="of.state" />
    <span><b>{{ STATES[of.state] }}</b><template v-if="fact && of.fact">, {{ of.fact }}</template></span>
  </p>
</template>
