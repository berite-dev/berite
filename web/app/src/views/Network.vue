<script setup>
import { ref, computed, onMounted } from 'vue'
import { api } from '../api.js'
import ChatPanel from '../components/ChatPanel.vue'

// GET /v1/outbound: every host this install can reach with its current config, built from the same values the
// code uses (Git and cloud as the worker reported them at its start); shown one row per feature
const dest = ref(null) // null = loading
const error = ref('')
async function load() {
  error.value = ''
  try { dest.value = (await (await api('/v1/outbound')).json()).destinations } catch (e) {
    if (e.status !== 401) error.value = `Couldn't load the destinations: ${e.message}.`
  }
}
onMounted(load)
const features = computed(() => {
  const m = new Map()
  for (const d of dest.value ?? []) m.set(d.feature, [...(m.get(d.feature) ?? []), d])
  return [...m]
})
</script>

<template>
  <div>
    <div class="title-row">
      <div>
        <h1>Network</h1>
        <p class="sub">The hosts this install connects to with its current settings, and the feature that needs them. They are on the internet unless marked “your network”.</p>
      </div>
    </div>

    <p v-if="error" class="banner" role="alert">{{ error }} <button class="link" type="button" @click="load">Retry</button></p>

    <div v-else class="list panel">
      <table class="network">
        <caption class="sr-only">Outbound destinations by feature</caption>
        <thead>
          <tr><th scope="col">Needed for</th><th scope="col">Hosts</th></tr>
        </thead>
        <tbody v-if="!dest">
          <tr v-for="i in 3" :key="i"><td colspan="2"><span class="skel" /></td></tr>
        </tbody>
        <tbody v-else>
          <tr v-for="[feature, ds] in features" :key="feature">
            <th scope="row">{{ feature[0].toUpperCase() + feature.slice(1) }}</th>
            <td><ul><li v-for="d in ds" :key="d.host"><span class="mono"><template v-for="(p, i) in d.host.split(/(?<=\.)/)" :key="i"><wbr v-if="i">{{ p }}</template></span><span v-if="d.internal" class="muted"> · your network</span></li></ul></td>
          </tr>
        </tbody>
      </table>
    </div>
    <p class="muted note">Git hosts and cloud APIs are listed once their token or credentials are set on the worker; restart the worker after a change. Docker also pulls a scanner image from its registry when that image is missing.</p>
    <ChatPanel />
  </div>
</template>
