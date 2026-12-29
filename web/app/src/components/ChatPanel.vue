<script setup>
// The Network page's Chat panel (GET /v1/chat): the server, alerts and the last one, commands. The host and the chat
// server's message are data: text interpolation only, never v-html; the only links are Berite's docs and scan pages.
import { ref, computed } from 'vue'
import { getJson } from '../api.js'
import { SERVERS, readChat } from '../chat.js'
import { when } from '../format.js'

const DOCS = '/docs/use/chatops/' // docs/use/chatops/index.md; Matrix's own reasons are on matrix.md
const chat = ref(null) // null = loading
const error = ref('')
async function load() {
  error.value = ''
  try { chat.value = await getJson('/v1/chat') } catch (e) {
    if (e.status !== 401) error.value = `Couldn’t load the chat state: ${e.message}.`
  }
}
load()

const s = computed(() => readChat(chat.value))
const trouble = computed(() => `${DOCS}${s.value.matrix ? 'matrix/' : ''}#troubleshooting`)
const conn = (on) => (on ? 'on' : on === false ? 'off' : '')
</script>

<template>
  <section class="panel pad chat" aria-labelledby="chat-h">
    <h2 id="chat-h">Chat</h2>
    <p v-if="error" class="field-error" role="alert">{{ error }} <button class="link" type="button" @click="load">Retry</button></p>
    <template v-else-if="!chat"><span class="skel" /><span class="skel short" /></template>
    <p v-else-if="chat.server == null" class="hint">Off. Set <code>BERITE_CHAT</code> and <code>BERITE_CHAT_URL</code> to post alerts to Mattermost, Zulip or Matrix and take commands from there. <a :href="`${DOCS}#set-it-up`">Set up chat</a></p>
    <!-- one line per dd: Vue drops the whitespace between tags across a line break -->
    <dl v-else class="facts">
      <dt>Server</dt>
      <dd>{{ SERVERS[chat.server] ?? chat.server }} at <span class="mono">{{ chat.host }}</span><template v-if="s.matrix">{{ ' ' }}<a :href="`${DOCS}matrix/`">Set up Matrix</a></template></dd>
      <dt>Alerts</dt>
      <dd><span class="conn" :class="conn(s.alertsOn)">{{ s.alertsState }}</span> <span class="hint">{{ s.alertsText }}</span> <a :href="`${DOCS}#alerts`">How alerts work</a></dd>
      <template v-if="s.last || chat.alerts.on">
        <dt>Last alert</dt>
        <dd><p role="status"><template v-if="!s.last">None yet.</template><template v-else><strong v-if="s.failed" class="no">Failed for</strong><template v-else>Sent for</template> <RouterLink v-if="Number.isInteger(s.last.scan_id)" :to="`/scans/${s.last.scan_id}`">scan {{ s.last.scan_id }}</RouterLink><template v-else>a scan</template> at <span class="mono">{{ when(s.last.at) }}</span>.<template v-if="s.failed">{{ ' ' }}{{ s.failure }} <span v-if="s.last.message" class="op-msg">{{ s.last.message }}</span> <a :href="trouble">Troubleshooting</a></template></template></p></dd>
      </template>
      <dt>Commands</dt>
      <dd v-if="s.matrix && chat.commands.on"><p role="status"><span class="conn" :class="conn(s.cmdOk)">{{ s.cmdState }}</span> <span class="hint">{{ s.who }} {{ s.syncText }}</span> <span v-if="s.sync.error && s.sync.message" class="op-msg">{{ s.sync.message }}</span> <a v-if="s.sync.error || !s.listening" :href="trouble">Troubleshooting</a> <a :href="`${DOCS}#commands`">How commands work</a></p></dd>
      <dd v-else><span class="conn" :class="conn(s.cmdOk)">{{ s.cmdState }}</span> <span class="hint">{{ s.cmdText }}</span> <a :href="`${DOCS}#commands`">How commands work</a></dd>
    </dl>
  </section>
</template>
