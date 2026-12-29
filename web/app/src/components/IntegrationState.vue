<script setup>
// An integration's state: a shape and a word, the colour only helps; `fact` adds the few words the card has room for.
import { MARKS } from '../icons.js'
import { STATES } from '../integrations.js'
defineProps({ of: { type: Object, required: true }, fact: { type: Boolean } })
</script>

<template>
  <p class="int-state" :class="of.state">
    <svg class="glyph" viewBox="0 0 24 24" aria-hidden="true"><path v-if="MARKS[of.state].fill" :d="MARKS[of.state].fill"/><path :class="MARKS[of.state].fill ? 'cut' : 'line'" :d="MARKS[of.state].cut ?? MARKS[of.state].line"/></svg>
    <span><b>{{ STATES[of.state] }}</b><template v-if="fact && of.fact">, {{ of.fact }}</template></span>
  </p>
</template>
