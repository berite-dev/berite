import { ref, shallowRef, computed, onUnmounted } from 'vue'
import { gitHosts } from './format.js'

sessionStorage.removeItem('berite.token') // versions before accounts kept the shared token there

/** Who is signed in, as GET /v1/me says: undefined = not asked yet, null = nobody. The cookie does the work, and no script can read it. */
export const me = shallowRef()
export const authNote = ref('') // why the sign-in page is there, shown on it
export const apiDown = ref(false)
export const linkSecret = ref('') // of a one-time link: main.js takes it out of the address

/** The api's words when the cookie came twice, and when the address isn't in BERITE_ALLOWED_HOSTS. */
export const TWICE = 'another app on this address uses the same cookie'
export const STRANGE = 'host not allowed'

const RANKS = { viewer: 1, member: 2, lead: 3 }
/** Whether the signed-in person may do what needs `role`: viewer, member, lead or admin, as in cmd/berite/routes.go. */
export const may = (role) => !!me.value && (me.value.admin || RANKS[me.value.role] >= (RANKS[role] ?? 4))

/** Nobody is signed in any more: nothing one person has read is left for the next one. */
export function signedOut(note = '') { me.value = null; authNote.value = note; latest.value = []; flying.clear() }
/** Signs this browser out; with `everywhere` the person's other ones too. */
export async function signOut(everywhere = false) {
  await api(everywhere ? '/v1/sessions' : '/v1/session', { method: 'DELETE' }).catch((e) => { if (e.status !== 401) throw e })
  signedOut()
}
export async function signIn(name, password) {
  me.value = await (await send('POST', '/v1/session', { name, password })).json()
  authNote.value = ''
}
export const meError = ref('') // why it isn't known who is signed in
export async function loadMe() {
  meError.value = ''
  try { me.value = await getJson('/v1/me') } catch (e) {
    if (e.status === 421) signedOut(STRANGE)
    else if (e.status !== 401) meError.value = e.message // a 401 has brought the sign-in page
  }
}

export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status }
}

/** GET /readyz; sets apiDown. */
export async function checkReady() {
  try { apiDown.value = !(await fetch('/readyz', { cache: 'no-store' })).ok } catch { apiDown.value = true }
  return !apiDown.value
}

/** fetch() against /v1; the browser adds the cookie. Throws ApiError; a 401 brings the sign-in page and leaves the address alone. */
export async function api(path, init = {}) {
  let res
  try {
    res = await fetch(path, init)
  } catch (e) {
    if (init.signal?.aborted) throw e // the page dropped this request itself
    await checkReady()
    throw new ApiError(0, 'Berite is not reachable')
  }
  if (init.method) flying.clear() // a GET sent before a change must not pass for one after it
  if (!res.ok) {
    if (res.status >= 500) await checkReady()
    const { error = `HTTP ${res.status}` } = await res.json().catch(() => ({}))
    if (res.status === 401 && path !== '/v1/session') { // there it is a wrong password
      if (error === TWICE) signedOut(TWICE)
      else if (me.value !== null) signedOut(me.value ? 'Your session has ended. Sign in again.' : '') // of several requests at once only the first says why
    }
    if (res.status === 403 && me.value) loadMe() // perhaps an Admin has changed the role: then the buttons must follow
    throw Object.assign(new ApiError(res.status, error), { after: Number(res.headers.get('Retry-After')) }) // seconds; 0 = not said
  }
  apiDown.value = false
  if (init.method === 'PATCH' || (init.method && path.startsWith('/v1/vex'))) triaged.value++
  return res
}
export const reread = ref(0) // goes up on a click on the open page's own menu entry: its list loads again
export const triaged = ref(0) // goes up when findings were ignored or restored, by hand or by VEX: the menu counts again

/** api() with a JSON body. */
export const send = (method, path, body) => api(path, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })

const flying = new Map() // path → the GET under way
/** GET a /v1 path as JSON. Callers at the same moment share one request: the menu reads some of what a page reads. */
export function getJson(path, what = 'answer') {
  if (flying.has(path)) return flying.get(path)
  // a database error mid-list ends the 200 body early: an error, never a shorter list
  const got = api(path).then((res) => res.json().catch(() => { throw new ApiError(res.status, `the ${what} arrived cut off`) }))
  const landed = () => { if (flying.get(path) === got) flying.delete(path) }
  flying.set(path, got)
  got.then(landed, landed)
  return got
}

/** One page of a paged /v1 list, newest first: `size` rows below id `before` (0 = from the newest). */
export const page = async (path, field, size, before = 0) =>
  (await getJson(`${path}${path.includes('?') ? '&' : '?'}limit=${size}${before ? `&before=${before}` : ''}`, 'list'))[field]

/** Every row of a paged /v1 list, or only down to the page that reaches id `until`. */
export async function all(path, field, size = 1000, until = 0) {
  const out = []
  for (let before = 0; ;) {
    const p = await page(path, field, size, before)
    out.push(...p)
    if (p.length < size || p.at(-1).id <= until) return out
    before = p.at(-1).id
  }
}

/** GET /v1/findings/groups: one row per problem, with the totals and the assets for the filter menu. */
export async function getProblems(query, signal) {
  const res = await api(`/v1/findings/groups?${query}`, { signal })
  return res.json().catch((e) => { throw signal?.aborted ? e : new ApiError(res.status, 'the list arrived cut off') })
}

/** Reads the scans in the ref `scans` that may have changed: the new ones and every live one (pages of 20), and keeps its older rows as they were. */
export async function newScans(scans) {
  const rows = scans.value ?? []
  const p = await all('/v1/scans', 'scans', 20, Math.min(rows[0]?.id ?? Infinity, ...rows.filter((s) => isLive(s)).map((s) => s.id)))
  scans.value = onTop(p, scans.value)
  latest.value = onTop(scans.value, latest.value)
}
const onTop = (newer, rows) => { const min = newer.at(-1)?.id ?? Infinity; return [...newer, ...(rows ?? []).filter((s) => s.id < min)] }

/** The newest scans read so far: the menu counts the running ones, Integrations takes each login's last result from them. */
export const latest = shallowRef([])
/** Which scans are live, as text: it changes when one starts or ends, not with its progress. */
export const liveKey = computed(() => latest.value.filter((s) => isLive(s)).map((s) => `${s.id} ${s.status}`).join())
export async function loadLatest(every = false) {
  latest.value = onTop(await (every ? all('/v1/scans', 'scans') : page('/v1/scans', 'scans', 100)), latest.value)
}

/** POST /v1/scans with `{path}`, `{target}` (DAST) or `{repo_id, ref}`; never two of them. */
export const startScan = async (body) => (await send('POST', '/v1/scans', body)).json()

/**
 * POST /v1/imports with a file as the body; the Content-Type says what it is. SARIF (?path=… or ?repo_id=…):
 * `{id, status, results}`; CycloneDX or SPDX JSON (?name=… optional): `{id, status, product, components, without_purl}`;
 * CSV (?name=… required): the same with `ignored_columns`.
 */
export const importFile = async (query, file, type = 'application/sarif+json') => (await api(`/v1/imports?${new URLSearchParams(query)}`, {
  method: 'POST', headers: { 'Content-Type': type }, body: file,
})).json()

/** How many repositories are registered, for the menu; null = not known. */
export const repoCount = ref(null)
/** GET /v1/repos: {repos, providers}; also tells format.js each git host's provider (twin names, PR tags). */
export async function getRepos() {
  const d = { ...await getJson('/v1/repos') } // a copy: the menu may have asked for the same answer, and the Repositories page changes its own
  repoCount.value = d.repos.length
  // a repository knows its kind of server, also after that one was deleted or got another address
  gitHosts.value = Object.fromEntries([...d.repos.map((r) => [r.url.split('/')[2], r.provider]), ...d.providers.map((p) => [p.host, p.name])])
  return d
}

/** POST /v1/repos: the repo, new (201) or the one already registered (200). `connection`: the saved Git server whose login it uses. */
export const addRepo = async (url, connection) => (await send('POST', '/v1/repos', { url, connection })).json()
/** DELETE /v1/repos/{id}: its scans and findings stay. */
export const removeRepo = (id) => api(`/v1/repos/${id}`, { method: 'DELETE' })

/** POST /v1/vex?asset=…: an OpenVEX or CycloneDX VEX document, applied at once; `{id, statements, matched, ignored, unmatched}`. */
export const uploadVex = async (asset, file, type) => (await api(`/v1/vex?${new URLSearchParams({ asset })}`, {
  method: 'POST', headers: { 'Content-Type': type }, body: file,
})).json()
/** DELETE /v1/vex/{id}: the findings it ignored reopen at once. */
export const deleteVex = (id) => api(`/v1/vex/${id}`, { method: 'DELETE' })

/** PATCH /v1/findings/{id}: `{status: 'ignored', reason, note}` or `{status: 'open'}`; returns the finding. */
export const triage = async (id, body) => (await send('PATCH', `/v1/findings/${id}`, body)).json()

/** PATCH /v1/findings: the same change to 1 to 1,000 findings, all or nothing; returns how many changed. */
export const triageMany = async (ids, body) => (await (await send('PATCH', '/v1/findings', { ids, ...body })).json()).changed

/** Saves an export (SBOM, SARIF, CSV) as a file; a plain link would save an error as one too. */
export async function download(path, name) {
  const res = await api(path)
  // a server error midway ends the 200 body early: an error, never half a file
  const url = URL.createObjectURL(await res.blob().catch(() => { throw new ApiError(res.status, 'the file arrived cut off') }))
  Object.assign(document.createElement('a'), { href: url, download: name }).click()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}

/** POST /v1/scans/{id}/cancel: 202 with the scan JSON; 409 once it has ended or is saving. */
export const cancelScan = async (id) => (await api(`/v1/scans/${id}/cancel`, { method: 'POST' })).json()

/**
 * A scan the worker may still change. Older running rows are orphans (a killed test run leaves one), so they don't poll.
 * A running scan is live while its progress heartbeat (≤ 30 s, 5 s in practice) is under 2 min old. A queued
 * scan has no heartbeat (a pending retry keeps the failed attempt's), and a scan without progress predates it.
 */
export function isLive(s, now = Date.now()) {
  if (s.status === 'queued') return true // behind long scans a queue can wait for hours; the page must see it start
  if (s.status !== 'running') return false
  if (s.progress) return now - Date.parse(s.progress.updated_at) < 120_000
  return now - Date.parse(s.started_at ?? s.created_at) < 1_200_000 // scan timeout 15 m + slack
}
export const stateWord = (s) => (s.status === 'running' && !isLive(s) ? 'running, no update' : s.status)

/**
 * Calls fn every `ms` while active() holds and the tab is visible (a hidden tab does no work).
 * Returns kick(), which (re)starts the loop once new data may have made it active.
 */
export function usePoll(fn, active, ms = 2000) {
  let t = 0, stopped = false
  async function tick() {
    t = -1 // a call is in flight; kick() leaves it alone
    if (!stopped && !document.hidden && active()) {
      try { await fn() } catch { /* the view shows its own error */ }
      if (!stopped && !document.hidden && active()) { t = setTimeout(tick, ms); return }
    }
    t = 0
  }
  const kick = () => { if (!t) t = setTimeout(tick, ms) }
  const onVis = () => { if (!document.hidden) kick() }
  document.addEventListener('visibilitychange', onVis)
  onUnmounted(() => { stopped = true; clearTimeout(t); document.removeEventListener('visibilitychange', onVis) })
  return kick
}
