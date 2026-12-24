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
  chat_encrypted: 'The alert room is encrypted: Berite sends nothing there. Use an unencrypted room.',
  chat_not_joined: 'Berite isn’t in the alert room and can’t join it: invite the bot.',
}
// Matrix has no webhook: the bot's access token does everything
const MATRIX = {
  ...ERRORS,
  chat_auth: 'The homeserver didn’t accept the bot’s access token: it is wrong or was logged out.',
  chat_rejected: 'The homeserver refused the request: check the room ids, and that every listed user is on the bot’s server.',
}
// why the worker's sync loop isn't reading commands (sync.error)
const SYNC = {
  ...MATRIX,
  chat_error: 'The homeserver answered with an error; Berite keeps trying.',
  chat_encrypted: 'A listed room is encrypted: Berite can’t read it. Use an unencrypted room.',
  chat_not_joined: 'Berite isn’t in a listed room: invite the bot.',
}
const SERVERS = { mattermost: 'Mattermost', zulip: 'Zulip', matrix: 'Matrix' }
const DOCS = '/docs/use/chatops/' // docs/use/chatops/index.md; Matrix's own reasons are on matrix.md
const TROUBLE = computed(() => `${DOCS}${matrix.value ? 'matrix/' : ''}#troubleshooting`)

const chat = ref(null) // null = loading
const error = ref('')
async function load() {
  error.value = ''
  try { chat.value = await (await api('/v1/chat')).json() } catch (e) {
    if (e.status !== 401) error.value = `Couldn’t load the chat state: ${e.message}.`
  }
}
load()

const matrix = computed(() => chat.value.server === 'matrix')
const alerts = computed(() => chat.value.alerts)
const last = computed(() => alerts.value.last)
const failed = computed(() => last.value?.status === 'failed')
const errText = (cls) => (matrix.value ? MATRIX : ERRORS)[cls] ?? ERRORS.chat_error
const cmd = computed(() => chat.value.commands)
// token_set: true = on, false = the worker has no alert token, null = no worker has reported yet
const conn = (on) => (on ? 'on' : on === false ? 'off' : '')
const alertsOn = computed(() => (alerts.value.token_set == null ? null : alerts.value.on))
const alertsState = computed(() => (alertsOn.value ? 'On' : alertsOn.value === false ? 'Off' : 'Not known yet'))
const alertsText = computed(() => (alertsOn.value ? 'A finished scan with new or reopened critical or high findings posts one alert; pull request scans never do.'
  : alerts.value.token_set === false ? 'The worker has no BERITE_CHAT_ALERT_TOKEN. Set it, then run docker compose up -d.'
    : alertsOn.value === false ? 'The worker has no BERITE_CHAT_ALERT_CHANNEL, the alert room’s id. Set it, then run docker compose up -d.'
      : 'No worker has reported yet, so it isn’t known whether BERITE_CHAT_ALERT_TOKEN is set.'))
const who = computed(() => `From ${plural(cmd.value.channels, matrix.value ? 'room' : 'channel')}. ${cmd.value.users ? `${plural(cmd.value.users, 'user')} may start scans; anyone there may ask for a status.`
  : 'Nobody may start scans: BERITE_CHAT_USERS is empty. Anyone there may ask for a status.'}`)
const cmdText = computed(() => (cmd.value.on ? who.value : !matrix.value ? 'The api has no BERITE_CHAT_COMMAND_TOKEN.'
  : !cmd.value.channels ? 'BERITE_CHAT_CHANNELS lists no room.'
    : alerts.value.token_set === false ? 'The worker has no BERITE_CHAT_ALERT_TOKEN, which also reads commands on Matrix.'
      : 'No worker has reported yet.'))

// Matrix commands come through the worker's sync loop: it answers at least every 30 s while healthy
const sync = computed(() => chat.value.sync ?? {})
// shortcut: compares the server's time with this browser's clock, read once; a clock off by minutes misreads it
const fresh = computed(() => sync.value.at != null && Date.now() - Date.parse(sync.value.at) < 120_000)
// an encrypted or unjoined room doesn't stop the loop, it only can't read that room
const listening = computed(() => fresh.value && (!sync.value.error || ['chat_encrypted', 'chat_not_joined'].includes(sync.value.error)))
const syncText = computed(() => (sync.value.error ? SYNC[sync.value.error] ?? SYNC.chat_error
  : fresh.value ? `Last sync at ${when(sync.value.at)}.`
    : sync.value.at ? `No sync since ${when(sync.value.at)}: is the worker running?` : 'No sync has answered yet: is the worker running?'))
const cmdState = computed(() => (matrix.value && cmd.value.on ? (listening.value ? 'Listening' : 'Not listening')
  : cmd.value.on ? 'On' : matrix.value && cmd.value.channels && alerts.value.token_set == null ? 'Not known yet' : 'Off'))
const cmdConn = computed(() => (cmdState.value === 'Not known yet' ? ''
  : conn(cmd.value.on && cmd.value.users > 0 && (!matrix.value || (listening.value && !sync.value.error)))))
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
      <dd>{{ SERVERS[chat.server] ?? chat.server }} at <span class="mono">{{ chat.host }}</span><template v-if="matrix">{{ ' ' }}<a :href="`${DOCS}matrix/`">Set up Matrix</a></template></dd>
      <dt>Alerts</dt>
      <dd><span class="conn" :class="conn(alertsOn)">{{ alertsState }}</span> <span class="hint">{{ alertsText }}</span> <a :href="`${DOCS}#alerts`">How alerts work</a></dd>
      <template v-if="last || alerts.on">
        <dt>Last alert</dt>
        <dd><p role="status"><template v-if="!last">None yet.</template><template v-else><strong v-if="failed" class="no">Failed for</strong><template v-else>Sent for</template> <RouterLink v-if="Number.isInteger(last.scan_id)" :to="`/scans/${last.scan_id}`">scan {{ last.scan_id }}</RouterLink><template v-else>a scan</template> at <span class="mono">{{ when(last.at) }}</span>.<template v-if="failed">{{ ' ' }}{{ errText(last.error) }} <span v-if="last.message" class="op-msg">{{ last.message }}</span> <a :href="TROUBLE">Troubleshooting</a></template></template></p></dd>
      </template>
      <dt>Commands</dt>
      <dd v-if="matrix && cmd.on"><p role="status"><span class="conn" :class="cmdConn">{{ cmdState }}</span> <span class="hint">{{ who }} {{ syncText }}</span> <span v-if="sync.error && sync.message" class="op-msg">{{ sync.message }}</span> <a v-if="sync.error || !listening" :href="TROUBLE">Troubleshooting</a> <a :href="`${DOCS}#commands`">How commands work</a></p></dd>
      <dd v-else><span class="conn" :class="cmdConn">{{ cmdState }}</span> <span class="hint">{{ cmdText }}</span> <a :href="`${DOCS}#commands`">How commands work</a></dd>
    </dl>
  </section>
</template>
