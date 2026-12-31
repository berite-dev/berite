<script setup>
// One line to copy: a command, a link or a token
import { ref, nextTick, useId } from 'vue'

defineProps({ text: { type: String, required: true }, name: { type: String, required: true } }) // name: what the button copies, for screen readers
const id = useId()
const said = ref('')
async function copy() {
  const pre = document.getElementById(id)
  said.value = ''
  await nextTick() // the same words again are announced again
  try { await navigator.clipboard.writeText(pre.textContent); said.value = 'Copied.' } catch { getSelection().selectAllChildren(pre); said.value = 'Copy failed. The line is marked: press Ctrl C.' }
}
</script>

<template>
  <div>
    <div class="copy"><pre :id="id">{{ text }}</pre><button class="btn" type="button" :aria-label="`Copy ${name}`" @click="copy">Copy</button></div>
    <p class="side-said" role="status">{{ said }}</p>
  </div>
</template>
