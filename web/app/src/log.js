// The lines of the log in words: internal/auth/log.go writes them
import { REASONS, plural, when } from './format.js'
import { roleName } from './accounts.js'

/** Each action, in the order of the filter menu: its name there, and how its line begins, before the name of the thing. An
 *  action that isn't here shows as the server wrote it. */
export const ACTIONS = {
  'session.start': ['Signed in'], 'session.end': ['Signed out'], 'session.fail': ['Wrong password', 'Wrong password for'], 'password.set': ['Set a password'],
  'account.new': ['Made an account', 'Made the account'], 'account.change': ['Changed an account', 'Changed the account'], 'link.new': ['Made a link for a password', 'Made a link for'],
  'token.new': ['Made a token', 'Made the token'], 'token.delete': ['Deleted a token', 'Deleted the token'],
  'shared_token.on': ['Switched the shared token on'], 'shared_token.off': ['Switched the shared token off'],
  'scan.start': ['Started a scan', 'Started a scan of'], 'hook.scan': ['Started a scan (webhook)', 'Started a scan of'], 'scan.cancel': ['Canceled a scan', 'Canceled the scan of'],
  'hook.close': ['Closed a pull request', 'Closed the pull request'], 'import.add': ['Imported a file', 'Imported a file into'],
  'finding.ignore': ['Ignored findings', 'Ignored'], 'finding.restore': ['Restored findings', 'Restored'], 'ticket.send': ['Sent a ticket', 'Sent a ticket for'], 'ai.ask': ['Asked the AI', 'Asked the AI about'],
  'vex.add': ['Added a VEX document', 'Added a VEX document for'], 'vex.delete': ['Deleted a VEX document', 'Deleted a VEX document of'],
  'connection.add': ['Added a connection', 'Added the connection'], 'connection.change': ['Changed a connection', 'Changed the connection'], 'connection.rename': ['Renamed a connection', 'Renamed the connection'],
  'connection.delete': ['Deleted a connection', 'Deleted the connection'], 'connection.test': ['Tested a connection', 'Tested the connection'],
  'connection.hook': ['Made a webhook secret', 'Made a webhook secret for'],
  'connection.blocked': ['Stopped using a connection', 'Changed outside Berite, so not used any more:'], 'connection.lost': ['Lost a login', 'Deleted the login, because its key is lost, of'],
  'address.new': ['New address', 'Will connect to'],
  'repo.add': ['Added a repository', 'Added the repository'], 'repo.change': ['Changed a repository’s login', 'Changed the login of'], 'repo.delete': ['Removed a repository', 'Removed the repository'],
}
export const actionText = ({ action }) => ACTIONS[action]?.at(-1) ?? action
/** The thing's name; '' where the line has said it. */
export const thingText = (l) => (l.thing === l.who || l.action.startsWith('shared_token.') ? '' : l.thing)

const VIA = { session: 'Browser', MCP: 'MCP', chat: 'Chat', webhook: 'Webhook', link: 'One-time link', server: 'Command on the server', 'shared token': 'Shared token' }
/** How the person got in: "Browser", "MCP, token laptop", "Token laptop". */
export const viaText = (l) => (l.who === 'worker' && l.via === 'server' ? 'Berite itself' : l.via.startsWith('token ') ? `Token ${l.via.slice(6)}` : VIA[l.via] ?? l.via) + (l.detail.token && l.via === 'MCP' ? `, token ${l.detail.token}` : '')

export const whoText = (l) => l.who || 'Not known'

/** What the thing's name leaves out, '' for nothing. */
export function detailText({ action, detail: d }) {
  switch (action) {
    case 'session.end': return d.all ? 'In every browser' : 'session' in d ? 'All sessions, tokens and links ended' : ''
    case 'session.fail': return `${plural(d.tries, 'try', 'tries')} since ${when(d.since)}`
    case 'account.new': return d.ci ? `For CI, ${roleName(d)}` : d.role ? roleName(d) : 'Admin'
    case 'account.change': return [d.admin === true && 'Now an Admin', d.admin === false && 'No longer an Admin', d.role && `Role: ${roleName({ role: d.role })}`,
      d.active === true && !d.link && 'Switched on', d.active === false && 'Switched off', d.link && 'New link'].filter(Boolean).join(', ')
    case 'token.new': return `For ${d.account}, ${plural(d.days, 'day')}${d.read_only ? ', only reads' : ''}`
    case 'token.delete': return `Of ${d.account}`
    case 'finding.ignore': return REASONS[d.reason] ?? d.reason ?? ''
    case 'import.add': return `${d.format}, ${d.results != null ? plural(d.results, 'result') : plural(d.components ?? 0, 'component')}`
    case 'vex.add': return `${plural(d.statements, 'statement')}, ${plural(d.ignored, 'finding')} ignored`
    case 'ticket.send': return `To ${d.to}, ${d.project}`
    case 'ai.ask': return { explain: 'Explain', fix: 'Suggest a fix', triage: 'Triage hint' }[d.question] ?? d.question ?? ''
    case 'scan.start': case 'hook.scan': return d.ref && d.ref !== 'HEAD' ? d.ref : ''
    case 'hook.close': return [d.fixed && `${plural(d.fixed, 'finding')} marked fixed`, d.canceled && `${plural(d.canceled, 'scan')} canceled`].filter(Boolean).join(', ')
    case 'connection.add': case 'connection.change': return `${d.address}, ${d.login ? 'with a login' : 'without a login'}`
    case 'connection.rename': return `Now ${d.name}`
    default: return ''
  }
}
