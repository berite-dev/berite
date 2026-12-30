// The Findings page's list of problems: one row per package, check or secret, filtered, sorted and counted by the server.
import { ref, shallowRef, computed, watch, onUnmounted } from 'vue'
import { all, getProblems, getRepos } from './api.js'
import { assetOf, CLOUDS } from './format.js'

const MORE = 100
export const MOST = 1000 // the API's limit: past it the page asks for a filter

/** An entry of the answer's `assets`, or a finding, is a cloud account's or a cluster's. */
export const isCloud = (a) => a.account != null || Object.hasOwn(CLOUDS, a.asset)

/** The page's filters `q` (its URL) as the API's, for the list and for a problem's places; `a` is the asset picked. */
export function placeFilters(q, a = {}) {
  const unknown = q.reachable === 'unknown'
  const kind = q.kind || (unknown ? 'dependency' : '') // to the API every finding without a Go verdict is unknown
  const p = { status: q.status, kind, scan: q.scan, kev: q.kev === 'true' ? 'true' : '', via: q.via, asset: a.asset, account: a.account,
    reachable: unknown && kind !== 'dependency' ? 'true' : q.reachable } // only a dependency has a verdict: "true" matches nothing, as it should
  return String(new URLSearchParams(Object.entries(p).filter(([, v]) => v)))
}

/** The rest of the list's query, as "&severity=…&sort=…": a problem's places follow neither. */
export const listOrder = ({ sev, sort }) => `${sev ? `&severity=${encodeURIComponent(sev)}` : ''}${sort ? `&sort=${encodeURIComponent(sort)}` : ''}`

/** The assets with the label each goes by in the menu and in ?repo=. The server filters by one asset, so two with one label show their path. */
export function labelled(assets, scans) {
  const memo = new Map(), n = new Map()
  const out = assets.map((a) => ({ ...a, label: assetOf({ ...a, kind: isCloud(a) ? 'cloud' : '' }, scans, memo) }))
  for (const { label } of out) n.set(label, (n.get(label) ?? 0) + 1)
  return out.map((a) => (n.get(a.label) > 1 ? { ...a, shared: a.label, label: a.asset } : a))
}
/** The asset ?repo= names: by its label, or by its stored name, as the dashboard links to it. A cloud account has only its label. */
export const byName = (list, name) => list.find((a) => a.label === name) ?? list.find((a) => a.shared === name) ?? list.find((a) => a.asset === name && a.account == null)

/**
 * The list for the page's filters `q` while `on`, and the problem whose places are shown: ?p=, else the first row on a
 * `wide` screen. `scans` (a ref) is filled here once: it names the assets.
 */
export function useProblems(q, on, wide, scans) {
  // {groups, total, assets, pr_copies} as the API sent them, and what was asked: {filters, key, limit, repo}
  const data = shallowRef(null)
  const error = ref('')
  const slow = ref(false) // the error is that the list took too long, so a filter helps
  const loading = ref(false)
  const limit = ref(MORE)
  const assets = computed(() => labelled(data.value?.assets ?? [], scans.value))
  let ctl, names

  async function load() {
    ctl?.abort() // its answer must not land after this one's, and the server works on one list at a time
    const { signal } = ctl = new AbortController()
    const { repo } = q.value, now = q.value
    const order = listOrder(now)
    const ask = async (a) => {
      const filters = placeFilters(now, a)
      return { ...await getProblems(`${filters}${order}&limit=${limit.value}`, signal), filters, key: filters + order, limit: limit.value, repo }
    }
    loading.value = true
    error.value = ''
    slow.value = false
    let a = repo ? byName(assets.value, repo) ?? { asset: repo } : {} // many labels are the asset itself
    try {
      names ??= Promise.all([all('/v1/scans', 'scans').then((s) => { scans.value = s }), getRepos().catch(() => {})])
      let [d] = await Promise.all([ask(a), names])
      const b = repo && byName(labelled(d.assets, scans.value), repo)
      if (b && (b.asset !== a.asset || (b.account ?? null) !== (a.account ?? null))) d = await ask(a = b) // a link's label, known only now
      if (!signal.aborted) data.value = d
    } catch (e) {
      if (signal.aborted) return
      if (scans.value.length === 0) names = null // read them again on Retry
      slow.value = e.status === 503 && /too long/.test(e.message)
      // before the first answer the asset menu is empty; an answer for one kind fills it
      if (e.status !== 401) error.value = slow.value ? `The list took too long. Pick ${assets.value.length ? 'an asset or a kind' : 'a kind'} to make it shorter.` : `Couldn't load findings: ${e.message}.`
      // rows for other filters would pass for this answer; after "Show more" or a refresh they still fit
      if (data.value?.key === placeFilters(now, a) + order) limit.value = data.value.limit
      else data.value = { assets: data.value?.assets ?? [], groups: [], total: null }
    } finally { if (!signal.aborted) loading.value = false }
  }
  watch(() => on.value && JSON.stringify([placeFilters(q.value), q.value.repo, q.value.sev, q.value.sort]), (v) => {
    limit.value = MORE
    if (v) load()
    else { ctl?.abort(); data.value = null; loading.value = false; error.value = '' }
  }, { immediate: true })
  onUnmounted(() => ctl?.abort())
  const more = () => { if (!loading.value) { limit.value = Math.min(MOST, limit.value + MORE); return load() } }

  const pid = computed(() => q.value.p || (!q.value.f && wide.value ? String(data.value?.groups[0]?.id ?? '') : ''))
  // {pid, filters, row}: row is null when nothing has this id; none: no place matches the filters, and row counts them all
  const problem = shallowRef(null)
  watch([pid, data], async ([id, d]) => {
    if (!id || !d?.total) { problem.value = null; return }
    const { filters } = d, row = d.groups.find((g) => String(g.id) === id)
    if (row) { problem.value = { pid: id, filters, row }; return }
    if (problem.value?.pid !== id || problem.value.filters !== filters) problem.value = null
    // a link's, one past the rows shown, or one whose last place was just ignored: that one stays while this reads it again
    let next = { pid: id, filters, row: null }
    try {
      for (const f of [filters, 'status=all']) {
        const { groups: [g] } = await getProblems(`${f}&like=${encodeURIComponent(id)}&limit=1`)
        if (g) { next = { pid: id, filters, row: g, none: f !== filters }; break }
      }
    } catch (e) { next = { ...next, row: problem.value?.row ?? null, error: `Couldn't load this problem: ${e.message}.` } }
    if (pid.value === id && data.value === d) problem.value = next
  }, { immediate: true })

  return { data, error, slow, loading, limit, assets, load, more, pid, problem }
}
