// The dashboard's sentences and numbers, from the answer `d` of GET /v1/dashboard. A sentence is a list of parts: a string,
// or {text} with `to` (a page of the app), `href` (a page of the docs), `code` (a command) or `whole` (a name that moves to
// the next line whole); {text} alone is a number without a page of its own. What the answer doesn't know is null, and then
// the sentence says so, never 0.
import { isLive } from './api.js'
import { SEVERITIES, dayText, failText, fullName, plural, reveal, scanName, twin, when } from './format.js'
import { isCloud, labelled } from './problems.js'

const num = (x) => x.toLocaleString('en')
const link = (text, path, query) => ({ text, to: { path, query } })
/** [a, b, c] with ", " and " and " between them */
const and = (parts) => parts.flatMap((p, i) => (i ? [i === parts.length - 1 ? ' and ' : ', ', p] : [p]))
const failedLink = (text) => link(text, '/scans', { status: 'failed', newest: 'true' })
/** The commands and docs that fit the install: `sandbox` is "kubernetes" with the Helm chart. Each Job there needs a new name. */
const help = (d) => (d.sandbox === 'kubernetes'
  ? { logs: 'kubectl -n berite logs deployment/berite-worker', update: 'kubectl -n berite create job --from=cronjob/berite-dbupdate dbupdate-$(date +%s)', worker: '/docs/run/helm/troubleshooting/', data: '/docs/run/helm/vulnerability-data/' }
  : { logs: 'docker compose logs worker', update: 'docker compose run --rm dbupdate', worker: '/docs/run/troubleshooting/#the-worker-or-api-doesnt-start', data: '/docs/run/vulnerability-data/' })
const command = (text) => ({ text, code: true })

// ---------- time
const clock = (iso) => when(iso).slice(11)
const sameDay = (iso, now) => new Date(iso).toDateString() === new Date(now).toDateString()
/** "06:52" for today, else "28 Dec, 22:08" */
export const at = (iso, now) => (sameDay(iso, now) ? clock(iso) : `${dayText(iso)}, ${clock(iso)}`)
/** 7200 → "2 hours"; from three days on in days, so 50 hours never read as the 48 they are over */
export function ageText(seconds) {
  const h = Math.floor(seconds / 3600)
  return h < 1 ? 'less than an hour' : h < 72 ? plural(h, 'hour') : plural(Math.floor(h / 24), 'day')
}
/** "2026-11-30" → "30 Nov"; at noon, as some zones have a day without a midnight */
export const shortDay = (day) => new Date(`${day}T12:00`).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' })

export function titleText(d, now) {
  const today = `${new Date(now).toLocaleDateString('en-GB', { weekday: 'long', day: 'numeric', month: 'long' })}, ${clock(now)}`
  const last = d.scans?.any ? d.scans.last_done_at : undefined
  return last === undefined ? today : `${today}. ${last ? `The last successful scan finished ${sameDay(last, now) ? 'at' : 'on'} ${at(last, now)}` : 'No scan has worked yet'}.`
}

// ---------- 1. what needs you
/** The age of the vulnerability data; null = not known. A stopped worker can't say whether old data was updated since. */
function dataAge(d, now) {
  if (!d.vulndb?.updated_at) return null
  const max = d.vulndb.max_age_seconds, age = (now - Date.parse(d.vulndb.updated_at)) / 1000, old = max != null && age > max
  return old && d.worker?.state === 'stopped' ? null : { text: ageText(age), old, limit: max == null ? '' : ageText(max) }
}

/** The worker has looked and found none: it always reports the limit, and the date only if a scan can use the data. */
const noData = (d) => d.worker?.state === 'running' && d.vulndb?.max_age_seconds != null && !d.vulndb.updated_at

/**
 * What the integrations' states come to; null while they are being read. `lost`: some answers are missing. "unknown" counts
 * as not checked, as on the Integrations page, so its filter shows as many.
 */
export function sumUp(list, lost) {
  if (!list) return null
  const of = (...states) => list.filter((i) => states.includes(i.state))
  return { bad: of('attention'), connected: of('connected').length, unchecked: of('unchecked', 'unknown').length, lost }
}

const MOST = 3 // names in one row
const more = (n, to) => (n > 0 ? [[{ ...to, text: `${num(n)} more` }]] : [])
/** The five checks, always the same five in the same order: {id, label, state, lines}, a line being a sentence. ints false: without the integrations. */
export function checks(d, ints, now, scans = []) {
  const { worker: w, kev, failed } = d, data = dataAge(d, now)
  const row = (id, label, state, ...lines) => ({ id, label, state, lines: lines.map((l) => [l].flat()) })
  const unknown = (id, label, say = 'Not known') => row(id, label, 'unknown', say)
  return [
    w?.state === 'running' ? row('worker', 'Worker', 'connected', 'Running')
      : w?.state === 'stopped' ? row('worker', 'Worker', 'attention', [`No sign of life ${w.seen_at ? `since ${at(w.seen_at, now)}` : 'yet'}. Its log says why: `, command(help(d).logs)])
        : unknown('worker', 'Worker', w?.state === 'starting' ? 'Berite has just started, the worker hasn’t reported yet' : undefined),
    noData(d) ? row('data', 'Vulnerability data', 'attention', ['Missing, so scans fail. Get it: ', command(help(d).update)])
      : !data ? unknown('data', 'Vulnerability data', 'Age not known: the worker reports it')
      : data.old ? row('data', 'Vulnerability data', 'attention', [`${data.text} old, the limit is ${data.limit}. Update it: `, command(help(d).update)])
        : row('data', 'Vulnerability data', 'connected', `${data.text[0].toUpperCase()}${data.text.slice(1)} old`),
    kev?.total == null || (early(d) && !kev.total) ? unknown('kev', 'Known exploited', kev?.total == null ? undefined : 'Not known: no scan has worked yet') : !kev.total ? row('kev', 'Known exploited', 'connected', 'None open')
      : row('kev', 'Known exploited', 'attention', [...(kev.top ?? []).map((k) => link(reveal(k.title), '/findings', { kev: 'true', p: String(k.id) })),
        ...more(kev.total - (kev.top?.length ?? 0), link('', '/findings', { kev: 'true' })).flat()].flatMap((p, i) => (i ? [', ', p] : [p]))),
    failed?.total == null ? unknown('failed', 'Failed scans') : !failed.total ? row('failed', 'Failed scans', 'connected', 'None in 30 days')
      : data?.old && failed.stale === failed.total ? row('failed', 'Failed scans', 'attention', [failedLink(num(failed.total)), `, ${failed.total > 1 ? 'all ' : ''}because of the old data`])
        : row('failed', 'Failed scans', 'attention', ...(failed.scans ?? []).map((s) => [link(scanName(s, scans), `/scans/${s.id}`), ` ${failText(s.error)}`]),
          ...more(failed.total - (failed.scans?.length ?? 0), failedLink(''))),
    ints === false ? null : !ints ? { id: 'ints', label: 'Integrations', state: 'reading', lines: [] }
      : ints.bad.length ? row('ints', 'Integrations', 'attention', ...ints.bad.slice(0, MOST).map((i) => [link(i.name, '/integrations', { open: i.id }), ` ${i.fact}`]),
        ...more(ints.bad.length - MOST, link('', '/integrations', { state: 'attention' })))
        : w?.state === 'stopped' ? unknown('ints', 'Integrations', 'Not known: the worker checks them')
          : ints.lost ? unknown('ints', 'Integrations', ['Not known: ', link('some of them', '/integrations'), ' didn’t load'])
            : ints.connected + ints.unchecked === 0 ? row('ints', 'Integrations', 'off', 'None set up')
              : row('ints', 'Integrations', 'connected', [ints.connected && link(`${num(ints.connected)} connected`, '/integrations', { state: 'connected' }), ints.connected && ints.unchecked && ', ',
                ints.unchecked && link(`${num(ints.unchecked)} not checked`, '/integrations', { state: 'unchecked' })].filter(Boolean)),
  ].filter(Boolean)
}

/** The page's first sentence. What stops every scan comes alone, else each thing by its name. */
export function needs(d, ints, now) {
  if (d.worker?.state === 'stopped') return [{ text: 'The worker isn’t running', href: help(d).worker }, ', so nothing is scanned.']
  if (dataAge(d, now)?.old) return [{ text: 'The vulnerability data', href: help(d).data }, ' is too old, so scans fail.']
  if (noData(d)) return [{ text: 'The vulnerability data', href: help(d).data }, ' is missing, so scans fail.']
  const kev = d.kev?.total ?? 0, failed = d.failed?.total ?? 0, bad = ints?.bad ?? []
  const things = [
    kev && link(plural(kev, 'known exploited problem'), '/findings', { kev: 'true' }),
    failed && failedLink(plural(failed, 'failed scan')),
    bad.length && (bad.length === 1 ? link(bad[0].name, '/integrations', { open: bad[0].id }) : link(plural(bad.length, 'integration'), '/integrations', { state: 'attention' })),
  ].filter(Boolean)
  if (things.length) return [...and(things), kev + failed + bad.length === 1 ? ' needs you.' : ' need you.']
  return [checks(d, ints, now).some((c) => ['unknown', 'reading'].includes(c.state)) ? 'Nothing needs you, as far as Berite knows.' : 'Nothing needs you.']
}

// ---------- 2. how many are open
const EARLY = ['Not known: no scan has worked yet.']
const early = (d) => d.scans?.any && d.scans.last_done_at === null
export function openSay(d) {
  const total = d.open?.total, critical = d.open?.severity?.critical
  if (total == null) return ['How many problems are open isn’t known.']
  if (!total) return early(d) ? EARLY : ['No problem is open.']
  const n = link(plural(total, 'problem'), '/findings')
  if (total === 1) return [n, ` is open${critical == null ? '' : critical ? ', and it is critical' : ', and it isn’t critical'}.`]
  if (critical == null) return [n, ' are open.']
  if (!critical || critical === total) return [n, ` are open, ${critical ? 'all' : 'none'} of them critical.`]
  return [n, ' are open, ', link(num(critical), '/findings', { sev: 'critical' }), ' of them critical.']
}
/** While nothing new can come in, the numbers say how old they are. */
export const openNote = (d, now) => ((d.worker?.state === 'stopped' || dataAge(d, now)?.old) && d.scans?.last_done_at ? `As of ${at(d.scans.last_done_at, now)}. Nothing newer is known.` : '')

/** The severity bar: its parts, 1,000 wide in all with a gap of 5 between them: {key, x, w}. Most severe first (the api sends
 *  them in the order of the alphabet), and the smallest is still seen. */
export function shares(numbers) {
  const parts = [...SEVERITIES, 'info'].map((s) => [s, numbers[s]]).filter(([, n]) => n), all = parts.reduce((a, [, n]) => a + n, 0), room = 1000 - 5 * (parts.length - 1)
  const wide = parts.map(([, n]) => Math.max(8, n / all * room)), k = room / wide.reduce((a, b) => a + b, 0)
  let x = 0
  return parts.map(([key], i) => { const p = { key, x: +x.toFixed(1), w: +(wide[i] * k).toFixed(1) }; x += wide[i] * k + 5; return p })
}

// ---------- 3. 30 days
const missing = (day) => day.scans == null || (day.scans > 0 && (day.new == null || day.fixed == null))
/** The sums of the days that are known; `ran`: days with a result, `missing`: those of them without their numbers. */
export function totals(days) {
  const t = { new: 0, first: 0, reopened: 0, fixed: 0 }
  for (const d of days) for (const k of Object.keys(t)) t[k] += d[k] ?? 0
  return { ...t, ran: days.filter((d) => d.scans !== 0).length, missing: days.filter(missing).length }
}
export function trendSay(d) {
  if (!d.trend?.days) return ['How many were new and fixed isn’t known.']
  const t = totals(d.trend.days)
  if (!t.ran) return early(d) ? EARLY : ['No scan has brought a result in the last 30 days.']
  if (t.missing === t.ran) return ['How many were new and fixed isn’t known: these scans are from before Berite counted it.']
  if (!t.new && !t.fixed) return ['Nothing new came in, and nothing was fixed.']
  return [`${t.fixed === t.new ? 'As many were fixed as came in' : t.fixed > t.new ? 'More was fixed than came in' : 'More came in than was fixed'}. `,
    { text: `${t.fixed ? plural(t.fixed, 'finding') : 'No finding'} fixed` }, ', ', { text: `${t.new ? num(t.new) : 'none'} new` }, '.']
}
/** What a reader must know to judge the numbers: first scans, findings that came back, and days that don't count. */
export function trendNote(d, scans = []) {
  if (!d.trend?.days) return []
  const t = totals(d.trend.days), first = d.trend.first ?? [], names = places(first, scans).map((p) => ({ text: p.name, whole: true }))
  const who = (n, of) => (t.new === 1 ? 'It' : n === t.new ? 'All of the new ones' : num(n) + of)
  const all = t.first === first.reduce((n, f) => n + f.new, 0)
  const stop = (parts) => [...parts.slice(0, -1), { ...parts.at(-1), text: `${parts.at(-1).text}.` }] // in the name's own box: after a name of two lines it would stand alone
  return [
    t.first && [`${who(t.first, ' of the new ones')} ${t.first === 1 ? 'comes' : 'come'} from `, ...(!names.length ? ['first scans.'] : stop(all ? [`the first ${names.length > 1 ? 'scans' : 'scan'} of `, ...and(names)] : ['first scans, the most from ', names[0]]))],
    t.reopened && [`${who(t.reopened, '')} had been fixed before and came back.`],
    t.missing && t.missing < t.ran && [`${plural(t.missing, 'day')} of the 30 ${t.missing === 1 ? 'isn’t' : 'aren’t'} counted: the scans are from before Berite counted this.`],
  ].filter(Boolean).flatMap((s, i) => (i ? [' ', ...s] : s))
}
/** "3 new, 9 fixed, 4 scans" for one day */
export const dayWords = (d) => (d.scans === 0 ? 'no result' : [d.new == null ? 'new not known' : `${num(d.new)} new`, d.fixed == null ? 'fixed not known' : `${num(d.fixed)} fixed`, d.scans != null && plural(d.scans, 'scan')].filter(Boolean).join(', '))

const niceStep = (raw) => { const p = 10 ** Math.floor(Math.log10(raw)); return Math.max(1, [5, 2, 1].find((m) => m * p <= raw) * p) }
/**
 * The chart in a box of W x H: new above the line, fixed below it, on one scale. One day far above all others is cut and
 * says its number (`over`), so the others stay readable.
 */
export function chart(days, W, H) {
  const up = days.map((d) => d.new ?? 0), down = days.map((d) => d.fixed ?? 0)
  const [top, second] = [...up, ...down].sort((a, b) => b - a), cap = second && top > 1.8 * second ? second * 1.25 : top
  const upMax = Math.min(cap, Math.max(...up)), downMax = Math.min(cap, Math.max(...down)), range = upMax + downMax
  const step = niceStep((range || 1) / 3), ticks = []
  for (let v = -Math.floor(downMax / step) * step; v <= upMax; v += step) ticks.push(v)
  const T = 14, B = down.some((v) => v > cap) ? 36 : 20, px = (H - T - B) / (range || 1), zero = T + (range ? upMax : 0.5) * px
  const L = Math.max(36, ...ticks.map((v) => 12 + 7 * num(Math.abs(v)).length)), slot = (W - L) / days.length, bw = Math.min(14, slot - 3)
  const high = (v) => (v ? Math.max(1, v * px) : 0)
  return {
    L, zero, slot, bw, top: T - 2, height: H - T - B + 4,
    ticks: ticks.map((v) => ({ y: zero - v * px, text: num(Math.abs(v)), zero: !v })),
    days: days.map((d, i) => {
      const x = L + slot * i + (slot - bw) / 2, known = high(Math.min(cap, up[i] - (d.first ?? 0))), whole = Math.max(known, high(Math.min(cap, up[i]))), fixed = high(Math.min(cap, down[i]))
      return { x, cx: x + bw / 2, none: d.scans === 0, missing: missing(d), over: up[i] > cap ? num(up[i]) : '', under: down[i] > cap ? num(down[i]) : '',
        bars: [['t-new', zero - known, known], ['t-first', zero - whole, whole - known], ['t-fix', zero, fixed]].filter(([, , h]) => h > 0) }
    }),
  }
}

// ---------- 4. the scans
export function scansSay(d) {
  const { running, queued } = d.scans ?? {}
  const wait = queued ? [link(plural(queued, 'scan'), '/scans', { status: 'queued' }), queued === 1 ? ' waits' : ' wait'] : []
  if (d.worker?.state === 'stopped') return ['Nothing runs.', ...(queued ? [' ', ...wait, ' for the worker.'] : [])]
  if (running == null) return ['Whether a scan runs isn’t known.']
  if (!running) return queued ? ['No scan is running, ', ...wait, '.'] : [queued == null ? 'No scan is running.' : 'No scan is running or waiting.']
  return [link(plural(running, 'scan'), '/scans', { status: 'running' }), running === 1 ? ' is running' : ' are running',
    ...(queued ? [', ', link(num(queued), '/scans', { status: 'queued' }), queued === 1 ? ' is waiting' : ' are waiting'] : []), '.']
}
/** The newest scans as rows. `scans`: those the menu reads while one runs, so the row moves on without a new answer. */
export function runs(d, scans, now) {
  return (d.scans?.latest ?? []).map((r) => scans.find((s) => s.id === r.id) ?? r).map((s) => {
    const runs = s.status === 'running', lost = runs && !isLive(s, now), end = lost ? s.progress?.updated_at ?? s.started_at : s.finished_at
    const counts = [s.new_findings != null && `${num(s.new_findings)} new`, s.reopened_findings && `${num(s.reopened_findings)} came back`, s.fixed_findings != null && `${num(s.fixed_findings)} fixed`].filter(Boolean)
    return { id: s.id, name: scanName(s, scans), status: s.status, word: lost ? 'no update' : s.status, at: runs && !lost ? 'now' : end ? at(end, now) : '',
      say: s.status === 'failed' ? failText(s.error) : s.status === 'done' ? (s.new_findings === 0 && !s.reopened_findings && s.fixed_findings === 0 ? 'nothing new or fixed' : counts.join(', '))
        : runs && s.progress ? `${s.progress.done} of ${s.progress.total} checks` : '' }
  })
}

// ---------- 5. where it is worst
const WHAT = { image: 'image', target: 'web app' }
/** Each asset with its `name`, the word for `what` it is, and `repo`, the name the Findings page's filter takes for it. */
export function places(list, scans) {
  return labelled(list, scans).map((a) => {
    const bare = a.type === 'repo' && a.label === a.asset // none of the scans read so far is of it
    return { ...a, name: reveal(bare ? fullName(a.asset) + twin(a.asset, list.map((x) => x.asset)) : a.label), what: isCloud(a) ? (a.asset === 'kubernetes' ? 'cluster' : 'account') : WHAT[a.type] ?? '',
      repo: isCloud(a) ? a.label : a.asset }
  })
}
export function worstSay(d, scans = []) {
  if (!d.worst) return ['Where it is worst isn’t known.']
  if (!d.worst.length) return early(d) ? EARLY : ['No critical or high problem anywhere.']
  const [first] = places(d.worst, scans)
  return [link(first.name, '/findings', { repo: first.repo }), d.worst.length > 1 ? ' has the most serious problems.' : ' is the only one with critical or high problems.']
}

// ---------- a new install
export function steps(d, now) {
  const w = d.worker?.state, data = dataAge(d, now)
  return [
    w === 'running' ? { state: 'connected', title: 'The worker runs' }
      : w === 'stopped' ? { state: 'attention', title: 'Start the worker', say: 'It isn’t running, so no scan can start. Its log says why:', code: help(d).logs }
        : { state: 'unknown', title: 'The worker', say: w === 'starting' ? 'Berite has just started, the worker hasn’t reported yet.' : 'Not known whether it runs.' },
    data && !data.old ? { state: 'connected', title: 'The vulnerability data is there' }
      : { state: 'off', title: data ? 'Update the vulnerability data' : 'Get the vulnerability data', say: 'Scans compare what they find with it. Run this command. It takes about 5 minutes and up to 7 GB of disk.', code: help(d).update },
    { state: 'off', title: 'Start the first scan', say: 'A public repository needs no token.', start: true },
  ]
}
