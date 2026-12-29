<script setup>
// Integrations: what Berite is connected to, what is broken first, and beside the list the steps for the chosen one.
// ?open= is the chosen one and ?state= the filter, so both can be linked. The states come from integrations.js.
import { ref, computed, watch, nextTick } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ICONS } from '../icons.js'
import { SECTIONS, answerOf, failures, integrations, loadStates, workerDown } from '../integrations.js'
import { focusId } from '../format.js'
import IntegrationPanel from '../components/IntegrationPanel.vue'
import IntegrationState from '../components/IntegrationState.vue'

const route = useRoute()
const router = useRouter()
const reading = ref(false)
async function load() {
  if (reading.value) return // aria-disabled, not disabled
  reading.value = true
  await loadStates(true)
  reading.value = false
}
load()

// "Not checked" also holds what isn't known: both are the ones Berite can say nothing about. "Not set up" also holds what is
// coming soon, so each card is in one filter and the numbers add up to All
const FILTERS = [['', 'All'], ['connected', 'Connected'], ['attention', 'Needs attention'], ['unchecked', 'Not checked'], ['off', 'Not set up']]
const matches = (i, f) => !f || i.state === f || (f === 'unchecked' && i.state === 'unknown') || (f === 'off' && i.state === 'soon')
const filter = computed(() => (FILTERS.some(([f]) => f === route.query.state) ? route.query.state : ''))
const setFilter = (state) => router.replace({ query: { ...route.query, state: state || undefined } })
const count = (f) => integrations.value.filter((i) => matches(i, f)).length

const term = ref('')
const found = computed(() => {
  const t = term.value.trim().toLowerCase()
  return (integrations.value ?? []).filter((i) => matches(i, filter.value) && `${i.name} ${SECTIONS.find(([id]) => id === i.sec)[1]}`.toLowerCase().includes(t))
})
const inUse = (i) => ['attention', 'connected', 'unchecked'].includes(i.state)
const groups = computed(() => [
  ['use', 'In use', '', found.value.filter(inUse).sort((a, b) => (b.state === 'attention') - (a.state === 'attention'))],
  ...SECTIONS.map(([id, name, line]) => [id, name, line, found.value.filter((i) => i.sec === id && !inUse(i))]),
].filter(([, , , list]) => list.length))
const word = (i) => (i.state === 'off' ? 'Set up' : i.state === 'attention' && i.fix ? 'Fix' : 'Details')

const chosen = computed(() => integrations.value?.find((i) => i.id === route.query.open && i.docs))
const how = ref('env')
const link = (id) => ({ query: { ...route.query, open: id } })
const close = () => router.replace(link(undefined))
// the focus goes into the panel that opens, and back to its card when it closes: by Close, Esc or the browser's Back
watch(() => route.query.open, async (id, was) => {
  if (chosen.value) return focusId('side-h')
  await nextTick()
  ;(document.getElementById(`open-${was}`) ?? document.getElementById('main'))?.focus()
})
// a linked one may be far down the list
watch(() => !!integrations.value, (ok) => { if (ok && chosen.value) nextTick(() => document.getElementById(`open-${chosen.value.id}`)?.closest('li').scrollIntoView({ block: 'nearest' })) }, { immediate: true })
</script>

<template>
  <div class="ints" :class="{ 'with-side': chosen }">
    <div class="ints-list">
      <div class="title-row">
        <div>
          <h1>Integrations</h1>
          <p class="sub">Set in <code>.env</code> or the Helm values. Berite reads them when it starts.</p>
        </div>
      </div>
      <p v-if="failures.length" class="banner" role="alert">{{ failures.join(' ') }} <button class="link" type="button" :aria-disabled="reading" @click="load">{{ reading ? 'Loading…' : 'Retry' }}</button></p>
      <p v-if="workerDown" class="banner" role="alert">{{ workerDown }}</p>

      <template v-if="!integrations"><span v-for="n in 6" :key="n" class="skel" /></template>
      <template v-else>
        <div class="tools">
          <label class="search"><svg viewBox="0 0 24 24" aria-hidden="true"><path :d="ICONS.scans"/></svg><span class="sr-only">Find an integration</span><input v-model="term" class="input" type="search" placeholder="Find an integration" autocomplete="off" spellcheck="false"></label>
          <div class="seg" role="group" aria-label="State">
            <button v-for="[f, name] in FILTERS" :key="f" type="button" :aria-pressed="filter === f" @click="setFilter(f)">{{ name }} <span>{{ count(f) }}</span></button>
          </div>
        </div>
        <section v-for="[id, name, line, list] in groups" :key="id" class="ints-group" :aria-labelledby="`int-${id}`">
          <h2 :id="`int-${id}`">{{ name }}</h2>
          <p v-if="line" class="muted">{{ line }}</p>
          <ul>
            <li v-for="i in list" :key="i.id" :class="{ chosen: i === chosen, soon: i.state === 'soon' }">
              <div class="card-top">
                <h3>{{ i.name }}</h3>
                <RouterLink v-if="i.docs" :id="`open-${i.id}`" class="btn" :to="link(i.id)" :aria-label="`${word(i)}: ${i.name}`" :aria-current="i === chosen ? 'true' : null">{{ word(i) }}</RouterLink>
              </div>
              <p class="muted">{{ i.text }}</p>
              <IntegrationState :of="i" fact />
            </li>
          </ul>
        </section>
        <p v-if="!groups.length" class="empty" role="status">Nothing matches. Berite works with the integrations on this page only.</p>
      </template>
    </div>
    <IntegrationPanel v-if="chosen" :key="chosen.id" v-model:how="how" :of="chosen" :answer="answerOf(chosen.id)" @close="close" />
  </div>
</template>
