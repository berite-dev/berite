<script setup>
// The Network page's Chat panel (GET /v1/chat): the server, alerts and the last one, commands. The host and the chat
// server's message are data: text interpolation only, never v-html; the only links are Berite's docs and scan pages.
import { ref, computed } from 'vue'
import { api } from '../api.js'
import { when, plural } from '../format.js'

const ERRORS = {
  chat_auth: 'The chat server didn’t accept the alert: the key or the bot is wrong, or the webhook is locked to another channel.',
  chat_rejected: 'The chat server refused the alert: the webhook was deleted, or the stream doesn’t exist.',
  chat_cert: 'The chat server’s certificate isn’t trusted.',
  chat_unreachable: 'Berite can’t reach the chat server: check BERITE_CHAT_URL, and that chat is in COMPOSE_PROFILES.',
  chat_error: 'The chat server answered with an error. The next alert tries again.',
}
const SERVERS = { mattermost: 'Mattermost', zulip: 'Zulip' }
const DOCS = '/docs/use/chatops/' // the docs card's page, docs/use/chatops.md

const chat = ref(null) // null = loading
const error = ref('')
async function load() {
  error.value = ''
  try { chat.value = await (await api('/v1/chat')).json() } catch (e) {
    if (e.status !== 401) error.value = `Couldn’t load the chat state: ${e.message}.`
  }
}
load()

const alerts = computed(() => chat.value.alerts)
const last = computed(() => alerts.value.last)
const failed = computed(() => last.value?.status === 'failed')
const cmd = computed(() => chat.value.commands)
// token_set: true = on, false = the worker has no alert token, null = no worker has reported yet
const conn = (on) => (on ? 'on' : on === false ? 'off' : '')
const alertsState = computed(() => (alerts.value.token_set ? 'On' : alerts.value.token_set === false ? 'Off' : 'Not known yet'))
const alertsText = computed(() => (alerts.value.token_set ? 'A finished scan with new or reopened critical or high findings posts one alert; pull request scans never do.'
  : alerts.value.token_set === false ? 'The worker has no BERITE_CHAT_ALERT_TOKEN. Set it, then run docker compose up -d.'
    : 'No worker has reported yet, so it isn’t known whether BERITE_CHAT_ALERT_TOKEN is set.'))
const cmdText = computed(() => (!cmd.value.on ? 'The api has no BERITE_CHAT_COMMAND_TOKEN.'
  : `From ${plural(cmd.value.channels, 'channel')}. ${cmd.value.users ? `${plural(cmd.value.users, 'user')} may start scans; anyone there may ask for a status.`
    : 'Nobody may start scans: BERITE_CHAT_USERS is empty. Anyone there may ask for a status.'}`))
</script>

<template>
  <section class="panel pad chat" aria-labelledby="chat-h">
    <h2 id="chat-h">Chat</h2>
    <p v-if="error" class="field-error" role="alert">{{ error }} <button class="link" type="button" @click="load">Retry</button></p>
    <template v-else-if="!chat"><span class="skel" /><span class="skel short" /></template>
    <p v-else-if="chat.server == null" class="hint">Off. Set <code>BERITE_CHAT</code> and <code>BERITE_CHAT_URL</code> to post alerts to Mattermost or Zulip and take commands from there. <a :href="`${DOCS}#set-it-up`">Set up chat</a></p>
    <!-- one line per dd: Vue drops the whitespace between tags across a line break -->
    <dl v-else class="facts">
      <dt>Server</dt>
      <dd>{{ SERVERS[chat.server] ?? chat.server }} at <span class="mono">{{ chat.host }}</span></dd>
      <dt>Alerts</dt>
      <dd><span class="conn" :class="conn(alerts.token_set)">{{ alertsState }}</span> <span class="hint">{{ alertsText }}</span> <a :href="`${DOCS}#alerts`">How alerts work</a></dd>
      <template v-if="last || alerts.token_set">
        <dt>Last alert</dt>
        <dd><p role="status"><template v-if="!last">None yet.</template><template v-else><strong v-if="failed" class="no">Failed for</strong><template v-else>Sent for</template> <RouterLink v-if="Number.isInteger(last.scan_id)" :to="`/scans/${last.scan_id}`">scan {{ last.scan_id }}</RouterLink><template v-else>a scan</template> at <span class="mono">{{ when(last.at) }}</span>.<template v-if="failed">{{ ' ' }}{{ ERRORS[last.error] ?? ERRORS.chat_error }} <span v-if="last.message" class="op-msg">{{ last.message }}</span> <a :href="`${DOCS}#troubleshooting`">Troubleshooting</a></template></template></p></dd>
      </template>
      <dt>Commands</dt>
      <dd><span class="conn" :class="conn(cmd.on && cmd.users > 0)">{{ cmd.on ? 'On' : 'Off' }}</span> <span class="hint">{{ cmdText }}</span> <a :href="`${DOCS}#commands`">How commands work</a></dd>
    </dl>
  </section>
</template>
