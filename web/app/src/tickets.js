// OpenProject and Taiga: their words, and the project list both the finding's panel and the Integrations page refresh.
import { ref } from 'vue'
import { api, may, usePoll } from './api.js'
import { plural } from './format.js'

// p: the prefix of the element ids; path: where the tool's own links to a ticket start; num: the ticket's number as the tool shows it
export const TOOLS = {
  openproject: {
    name: 'OpenProject', p: 'op', ticket: 'work package', path: '/work_packages/', num: (r) => r.work_package_id,
    auth: 'it is wrong or expired, or its user is locked', invalid: ', for example for a required custom field',
    join: 'Give it the Member role there', projects: 'any active project', joinOne: 'Give it the Member role in a project',
  },
  taiga: {
    name: 'Taiga', p: 'tg', ticket: 'issue', path: '/project/', num: (r) => r.issue_ref,
    auth: 'the application token is wrong or was deleted', invalid: '',
    join: 'Add it to the project with the Berite role', projects: 'any project', joinOne: 'Add it with the Berite role',
  },
}

/** What to do once the user is let in there; only a Team lead has the button. */
export const thenRefresh = (again = 'Refresh') => (may('lead') ? `, then select ${again}.` : '. Then a Team lead must refresh the project list.')

/** Why a send or a refresh failed, by the API's error class; `again`: the button that reads the project list there. */
export function ticketWhy(tool, error, again = 'Refresh') {
  const t = TOOLS[tool]
  const ERRORS = {
    [`${tool}_off`]: `The worker has no BERITE_${tool.toUpperCase()}_TOKEN. Set it, then run docker compose up -d.`,
    [`${tool}_auth`]: `${t.name} didn’t accept the token: ${t.auth}.`,
    [`${tool}_forbidden`]: `Berite’s ${t.name} user can’t add ${t.ticket}s in this project. ${t.join}${thenRefresh(again)}`,
    [`${tool}_invalid`]: `${t.name} refused the ${t.ticket}${t.invalid}.`,
    [`${tool}_cert`]: `${t.name}’s certificate isn’t trusted.`,
    [`${tool}_unreachable`]: `Berite can’t reach ${t.name}: check the URL, and that ${tool} is in COMPOSE_PROFILES.`,
    [`${tool}_error`]: `${t.name} answered with an error. Try again later.`,
    interrupted: 'The worker stopped during the send.',
  }
  return ERRORS[error] ?? ERRORS[`${tool}_error`]
}
/** Berite's user may add no ticket anywhere. */
export const noProjects = (t) => `Berite’s ${t.name} user can’t add ${t.ticket}s in ${t.projects}. ${t.joinOne}`

export const WAIT = 90_000 // polls stop after this; the send itself gives up after 60 s

/** GET /v1/<tool> in `info` (null = not known), and its refresh by the worker, which is also the test of the connection. */
export function useProjectList(tool, info = ref(null)) {
  const refreshing = ref(false)
  const err = ref('')
  const said = ref('') // the polite live region
  let since = 0, before = null, polls = 0

  async function loadInfo() {
    const o = await (await api(`/v1/${tool}`)).json()
    if (refreshing.value) {
      polls++
      // shortcut: the API has no refresh counter, so the same failure twice reads as done after one poll; add updated_at to GET /v1/<tool> if that misleads
      const done = o.refreshed_at !== before.refreshed_at || o.error !== before.error || o.message !== before.message || (o.error && polls > 1)
      if (done) {
        refreshing.value = false
        said.value = o.error ? `The project list wasn’t refreshed. ${ticketWhy(tool, o.error)}` : `Project list refreshed: ${plural(o.projects.length, 'project')}.`
      } else if (Date.now() - since >= WAIT) {
        refreshing.value = false
        err.value = 'The worker hasn’t refreshed the project list in 90 seconds. Is it running?'
      }
    }
    info.value = o
  }
  const kick = usePoll(loadInfo, () => refreshing.value, 2000)

  async function refresh() {
    if (refreshing.value) return
    err.value = ''
    try {
      await api(`/v1/${tool}/refresh`, { method: 'POST' })
      before = info.value
      since = Date.now()
      polls = 0
      refreshing.value = true
      said.value = 'Refreshing the project list.'
      kick()
    } catch (e) {
      if (e.status !== 401) err.value = e.status === 409 ? `${e.message}.` : `Couldn’t refresh the project list: ${e.message}.`
    }
  }
  return { info, refreshing, err, said, loadInfo, refresh }
}
