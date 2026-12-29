// What GET /v1/chat's answer means, in words: for the Network page's Chat panel and the Integrations page.
import { when, plural } from './format.js'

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
export const SERVERS = { mattermost: 'Mattermost', zulip: 'Zulip', matrix: 'Matrix' }

/** The states and texts of a chat server that is set (`chat.server` isn't null). */
export function readChat(chat) {
  const { alerts, commands: cmd } = chat, { last } = alerts, matrix = chat.server === 'matrix'
  // token_set: true = on, false = the worker has no alert token, null = no worker has reported yet
  const alertsOn = alerts.token_set == null ? null : alerts.on
  const who = `From ${plural(cmd.channels, matrix ? 'room' : 'channel')}. ${cmd.users ? `${plural(cmd.users, 'user')} may start scans; anyone there may ask for a status.`
    : 'Nobody may start scans: BERITE_CHAT_USERS is empty. Anyone there may ask for a status.'}`

  // Matrix commands come through the worker's sync loop: it answers at least every 30 s while healthy
  const sync = chat.sync ?? {}
  // shortcut: compares the server's time with this browser's clock, read once; a clock off by minutes misreads it
  const fresh = sync.at != null && Date.now() - Date.parse(sync.at) < 120_000
  // an encrypted or unjoined room doesn't stop the loop, it only can't read that room
  const listening = fresh && (!sync.error || ['chat_encrypted', 'chat_not_joined'].includes(sync.error))
  const cmdState = matrix && cmd.on ? (listening ? 'Listening' : 'Not listening')
    : cmd.on ? 'On' : matrix && cmd.channels && alerts.token_set == null ? 'Not known yet' : 'Off'
  return {
    matrix, alertsOn, last, failed: last?.status === 'failed', who, sync, listening, cmdState,
    failure: last?.status === 'failed' ? (matrix ? MATRIX : ERRORS)[last.error] ?? ERRORS.chat_error : '',
    alertsState: alertsOn ? 'On' : alertsOn === false ? 'Off' : 'Not known yet',
    alertsText: alertsOn ? 'A finished scan with new or reopened critical or high findings posts one alert; pull request scans never do.'
      : alerts.token_set === false ? 'The worker has no BERITE_CHAT_ALERT_TOKEN. Set it, then run docker compose up -d.'
        : alertsOn === false ? 'The worker has no BERITE_CHAT_ALERT_CHANNEL, the alert room’s id. Set it, then run docker compose up -d.'
          : 'No worker has reported yet, so it isn’t known whether BERITE_CHAT_ALERT_TOKEN is set.',
    cmdText: cmd.on ? who : !matrix ? 'The api has no BERITE_CHAT_COMMAND_TOKEN.'
      : !cmd.channels ? 'BERITE_CHAT_CHANNELS lists no room.'
        : alerts.token_set === false ? 'The worker has no BERITE_CHAT_ALERT_TOKEN, which also reads commands on Matrix.'
          : 'No worker has reported yet.',
    cmdOk: cmdState === 'Not known yet' ? null : cmd.on && cmd.users > 0 && (!matrix || (listening && !sync.error)),
    syncText: sync.error ? SYNC[sync.error] ?? SYNC.chat_error
      : fresh ? `Last sync at ${when(sync.at)}.`
        : sync.at ? `No sync since ${when(sync.at)}: is the worker running?` : 'No sync has answered yet: is the worker running?',
  }
}
