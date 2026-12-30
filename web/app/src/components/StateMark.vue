<script setup>
// A state's mark: a shape, so the colour only helps. The words beside it say the state.
import { MARKS } from '../icons.js'
defineProps({ state: { type: String, required: true } })
</script>

<template>
  <svg class="glyph" viewBox="0 0 24 24" aria-hidden="true"><path v-if="MARKS[state].fill" :d="MARKS[state].fill"/><path :class="MARKS[state].fill ? 'cut' : 'line'" :d="MARKS[state].cut ?? MARKS[state].line"/></svg>
</template>
