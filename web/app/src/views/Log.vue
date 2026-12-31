<script setup>
// Who changed what, newest first. ?who= and ?action= are the filters, so a filtered list can be linked
import { ref, computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { getJson, page, reread } from '../api.js'
import { when } from '../format.js'
import { ACTIONS, actionText, detailText, thingText, viaText, whoText } from '../log.js'

const SIZE = 100
const route = useRoute()
const router = useRouter()
const who = computed(() => (/^[1-9]\d*$/.test(route.query.who) ? route.query.who : ''))
const action = computed(() => (Object.hasOwn(ACTIONS, route.query.action ?? '') ? route.query.action : ''))
const set = (key, value) => router.replace({ query: { ...route.query, [key]: value || undefined } })

const people = ref([])
getJson('/v1/accounts').then((d) => { people.value = d.accounts }, () => {}) // without it the menu has Everybody only

const lines = ref(null) // null = loading
const more = ref(false)
const error = ref('')
const busy = ref(false)
let asked = 0 // only the last answer counts: a filter may change while one is under way
async function load(next = false) {
  if (next && busy.value) return // aria-disabled, not disabled
  const mine = ++asked
  busy.value = true
  error.value = ''
  if (!next) lines.value = null
  const query = new URLSearchParams({ ...(who.value && { account: who.value }), ...(action.value && { action: action.value }) })
  try {
    const got = await page(`/v1/audit?${query}`, 'lines', SIZE, next ? lines.value.at(-1).id : 0)
    if (mine !== asked) return
    lines.value = [...(next ? lines.value : []), ...got]
    more.value = got.length === SIZE
  } catch (e) { if (mine === asked) error.value = `Couldn’t load the log: ${e.message}.` }
  if (mine === asked) busy.value = false
}
watch([who, action, reread], () => load(), { immediate: true })
</script>

<template>
  <div>
    <div class="title-row">
      <div>
        <h1>Log</h1>
        <p class="sub">Who changed what, and every sign-in. Berite keeps each line for a year.</p>
      </div>
    </div>
    <div class="log-filters">
      <label class="filter">Person
        <select class="select" :value="who" @change="set('who', $event.target.value)">
          <option value="">Everybody</option>
          <option v-for="a in people" :key="a.id" :value="String(a.id)">{{ a.name }}</option>
        </select>
      </label>
      <label class="filter">Action
        <select class="select" :value="action" @change="set('action', $event.target.value)">
          <option value="">Every action</option>
          <option v-for="([name], key) in ACTIONS" :key="key" :value="key">{{ name }}</option>
        </select>
      </label>
    </div>
    <p v-if="error" class="banner" role="alert">{{ error }} <button class="link" type="button" @click="load(!!lines)">Retry</button></p>
    <div v-if="lines || !error" class="list panel">
      <table class="plain log">
        <caption class="sr-only">Log, newest first</caption>
        <thead><tr><th scope="col" class="c-when">When</th><th scope="col" class="c-who">Who</th><th scope="col" class="c-what">What</th><th scope="col" class="c-how">How</th></tr></thead>
        <tbody v-if="!lines"><tr v-for="n in 8" :key="n"><td colspan="4"><span class="skel" /></td></tr></tbody>
        <tbody v-else>
          <tr v-for="l in lines" :key="l.id">
            <td class="c-when mono">{{ when(l.at) }}</td>
            <td class="c-who">{{ whoText(l) }}<span class="sub phone mono">{{ when(l.at) }}</span></td>
            <td class="c-what">
              {{ actionText(l) }} <RouterLink v-if="l.detail.scan" :to="`/scans/${l.detail.scan}`">{{ l.thing }}</RouterLink><strong v-else>{{ thingText(l) }}</strong>
              <span v-if="detailText(l)" class="sub">{{ detailText(l) }}</span>
              <span class="sub phone">{{ viaText(l) }}</span>
            </td>
            <td class="c-how">{{ viaText(l) }}</td>
          </tr>
        </tbody>
      </table>
      <p v-if="lines && !lines.length" class="empty" role="status">No lines match.</p>
      <div v-if="lines && more" class="more"><button class="btn" type="button" :aria-disabled="busy" @click="load(true)">{{ busy ? 'Loading…' : 'Load more' }}</button></div>
    </div>
    <p class="sr-only" role="status">{{ lines ? `${lines.length} lines shown` : '' }}</p>
  </div>
</template>
