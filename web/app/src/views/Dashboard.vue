<script setup>
// The first screen: five short answers, always in the same place, each with its proof beside it. The words come from
// dashboard.js, the numbers from GET /v1/dashboard, the integrations from what the menu has read.
import { ref, shallowRef, computed, watch, nextTick } from 'vue'
import { getJson, latest, liveKey, may, me, reread, usePoll } from '../api.js'
import { KIND_NAMES, KIND_ORDER, SEVERITIES, dash, sevClass } from '../format.js'
import { failures, integrations } from '../integrations.js'
import { checks, dayWords, needs, openNote, openSay, places, runs, scansSay, shares, shortDay, steps, sumUp, titleText, trendNote, trendSay, worstSay } from '../dashboard.js'
import SayParts from '../components/SayParts.vue'
import StateMark from '../components/StateMark.vue'
import TrendChart from '../components/TrendChart.vue'

const d = shallowRef(null) // the last answer; null = none yet
const now = ref(Date.now()) // when it arrived: the page's clock
const error = ref('')
const reading = ref(false)
let again = false
async function load() { // one call at a time: whatever asks meanwhile gets one more after it
  again = true
  if (reading.value) return
  reading.value = true
  while (again) {
    again = false
    const had = document.activeElement
    try {
      d.value = await getJson(`/v1/dashboard?tz=${encodeURIComponent(Intl.DateTimeFormat().resolvedOptions().timeZone)}`)
      now.value = Date.now()
      if (!auto.value) { live.value = []; sum() } // stopped: a click on Dashboard still reads, and the rows are those of the answer
      error.value = ''
    } catch (e) { if (e.status !== 401) error.value = `Couldn't load the dashboard: ${e.message}.` }
    await nextTick()
    if (had.matches('.banner .link') && document.activeElement === document.body) document.getElementById('main').focus() // Retry is gone with the error. Nothing else moves the focus: the reader may have moved on
  }
  reading.value = false
}
const auto = ref(true) // the reader can stop what changes by itself (WCAG 2.2.2)
const live = shallowRef(latest.value) // the scans the rows follow
const ints = shallowRef(null) // the integrations, which change with the menu's scans; false = not for this person
function sum() { ints.value = may('admin') && sumUp(integrations.value, failures.value.length > 0) }
watch([integrations, failures, me], () => { if (auto.value || !ints.value) sum() }, { immediate: true })
load()
watch(reread, load)
const kick = usePoll(async () => { reread.value++ }, () => auto.value, 60_000) // once a minute, as a click on Dashboard: a worker that stops says nothing
kick()
function toggle() { auto.value = !auto.value; if (auto.value) { live.value = latest.value; sum(); reread.value++; kick() } }
watch(latest, (v) => { if (auto.value) live.value = v })
// the menu reads the scans while one is live; when one of them starts or ends, the numbers here are old
watch(liveKey, (_, was) => { if (was && auto.value) load() })

const WORD = { attention: 'Needs you: ', connected: 'Fine: ', unknown: 'Not known: ', off: 'To do: ' }
const LEDGER = [...SEVERITIES, 'info']
const worst = computed(() => places(d.value.worst ?? [], latest.value))
const PARTS = [['needs', 'Needs you', may('admin') ? 5 : 4], ['open', 'Open', 3], ['trend', '30 days', 4], ['scans', 'Scans', 4], ['worst', 'Worst', 6]] // the rows each has, so little moves when the answer comes
</script>

<template>
  <div class="dash">
    <div class="title-row">
      <div>
        <h1>Dashboard</h1>
        <p class="sub"><template v-if="d">{{ titleText(d, now) }}</template><span v-else-if="!error" class="skel" /></p>
      </div>
      <button v-if="d" class="btn" type="button" @click="toggle">{{ auto ? 'Stop updating' : 'Update every minute' }}</button>
    </div>

    <!-- the button stays out of the alert: its word changes with each try, and the whole message would be read out again -->
    <p v-if="error" class="banner"><span role="alert">{{ error }}<template v-if="d"> The numbers below are from the last answer.</template></span> <button class="link" type="button" :aria-disabled="reading" @click="load">{{ reading ? 'Loading…' : 'Retry' }}</button></p>

    <template v-if="!d">
      <section v-for="[id, name, rows] in error ? [] : PARTS" :key="id" class="ans" :aria-labelledby="`dash-${id}`">
        <h2 :id="`dash-${id}`">{{ name }}</h2>
        <div class="say"><span class="skel" /></div>
        <div class="proof"><span v-for="n in rows" :key="n" class="skel" /></div>
      </section>
    </template>

    <section v-else-if="d.scans?.any === false" class="ans" aria-labelledby="dash-first">
      <h2 id="dash-first">First steps</h2>
      <div class="say">
        <p>Nothing is scanned yet. Three steps to the first result.</p>
        <p class="muted under">After the first scan, this page shows what is open, what was fixed and where it is worst.</p>
      </div>
      <ol class="proof steps">
        <li v-for="s in steps(d, now)" :key="s.title">
          <StateMark :state="s.state" :class="`g-${s.state}`" />
          <div>
            <h3><span class="sr-only">{{ s.state === 'connected' ? 'Done: ' : WORD[s.state] }}</span>{{ s.title }}</h3>
            <p v-if="s.say" class="muted">{{ s.start && !may('admin') ? 'An Admin does this.' : s.say }}</p>
            <pre v-if="s.code"><code>{{ s.code }}</code></pre>
            <p v-if="s.start && may('admin')" class="acts"><RouterLink class="btn primary" to="/repos">Add a repository</RouterLink> <RouterLink class="btn" to="/scans">Scan a folder, image or account</RouterLink></p>
          </div>
        </li>
      </ol>
    </section>

    <template v-else>
      <section class="ans" aria-labelledby="dash-needs">
        <h2 id="dash-needs">Needs you</h2>
        <div class="say"><p v-if="ints !== null"><SayParts :parts="needs(d, ints, now)" /></p><span v-else class="skel" /></div>
        <ul class="proof five">
          <li v-for="c in checks(d, ints, now, latest)" :key="c.id" :class="`is-${c.state}`">
            <template v-if="c.state === 'reading'"><span /><span class="muted">{{ c.label }}</span><span class="skel" /></template>
            <template v-else>
              <StateMark :state="c.state" :class="`g-${c.state}`" />
              <span class="muted"><span v-if="c.state !== 'off'" class="sr-only">{{ WORD[c.state] }}</span>{{ c.label }}</span>
              <span><span v-for="(line, i) in c.lines" :key="i" class="line"><SayParts :parts="line" /></span></span>
            </template>
          </li>
        </ul>
      </section>

      <section class="ans" aria-labelledby="dash-open">
        <h2 id="dash-open">Open</h2>
        <div class="say">
          <p><SayParts :parts="openSay(d)" /></p>
          <p v-if="openNote(d, now)" class="muted under">{{ openNote(d, now) }}</p>
        </div>
        <div v-if="d.open?.total" class="proof">
          <template v-if="d.open.severity">
            <!-- no text inside, so it may stretch; the words under it say the same -->
            <svg class="sevbar" viewBox="0 0 1000 10" preserveAspectRatio="none" aria-hidden="true"><rect v-for="p in shares(d.open.severity)" :key="p.key" :class="`f-${p.key}`" :x="p.x" :width="p.w" height="10"/></svg>
            <ul class="sevline">
              <li v-for="s in LEDGER" :key="s"><RouterLink v-if="d.open.severity[s]" class="go" :to="{ path: '/findings', query: { sev: s } }"><span class="sev" :class="sevClass(s)">{{ s }}</span> <b class="mono">{{ dash(d.open.severity[s]) }}</b></RouterLink><span v-else class="muted"><span class="sev">{{ s }}</span> <b class="mono">{{ dash(d.open.severity[s]) }}</b></span></li>
            </ul>
          </template>
          <ul v-if="d.open.kinds" class="kindline">
            <li v-for="k in KIND_ORDER" :key="k"><RouterLink v-if="d.open.kinds[k]" class="go" :to="{ path: '/findings', query: { kind: k } }"><span>{{ KIND_NAMES[k] }}</span> <b class="mono">{{ dash(d.open.kinds[k]) }}</b></RouterLink><span v-else class="muted"><span>{{ KIND_NAMES[k] }}</span> <b class="mono">{{ dash(d.open.kinds[k]) }}</b></span></li>
          </ul>
        </div>
      </section>

      <section class="ans" aria-labelledby="dash-trend">
        <h2 id="dash-trend">30 days</h2>
        <div class="say">
          <p><SayParts :parts="trendSay(d)" /></p>
          <p v-if="trendNote(d, latest).length" class="muted under"><SayParts :parts="trendNote(d, latest)" /></p>
          <details v-if="d.trend?.days?.length" class="numbers">
            <summary>Show the numbers</summary>
            <div class="daytable" tabindex="0" role="region" aria-label="New and fixed findings by day">
              <table>
                <thead><tr><th scope="col">Day</th><th scope="col" class="n">New</th><th scope="col" class="n">Fixed</th><th scope="col" class="n">Scans</th></tr></thead>
                <tbody>
                  <tr v-for="day in [...d.trend.days].reverse()" :key="day.day">
                    <th scope="row">{{ shortDay(day.day) }}</th>
                    <td v-if="day.scans === 0" class="n muted" colspan="3">{{ dayWords(day) }}</td>
                    <template v-else><td v-for="k in ['new', 'fixed', 'scans']" :key="k" class="n" :class="day[k] == null ? 'muted' : 'mono'">{{ day[k] == null ? 'not known' : dash(day[k]) }}</td></template>
                  </tr>
                </tbody>
              </table>
            </div>
          </details>
        </div>
        <div v-if="d.trend?.days?.length" class="proof"><TrendChart :days="d.trend.days" /></div>
      </section>

      <section class="ans" aria-labelledby="dash-scans">
        <h2 id="dash-scans">Scans</h2>
        <div class="say"><p><SayParts :parts="scansSay(d)" /></p></div>
        <ul v-if="d.scans?.latest?.length" class="proof runs">
          <li v-for="r in runs(d, live, now)" :key="r.id"><span class="state" :class="`st-${r.status}`">{{ r.word }}</span><RouterLink class="go mono" :to="`/scans/${r.id}`">{{ r.name }}</RouterLink><span class="muted res">{{ r.say }}</span><span class="muted at">{{ r.at }}</span></li>
        </ul>
      </section>

      <section class="ans" aria-labelledby="dash-worst">
        <h2 id="dash-worst">Worst</h2>
        <div class="say">
          <p><SayParts :parts="worstSay(d, latest)" /></p>
          <p v-if="worst.length > 1" class="muted under">A problem that is in two of them counts in both.<template v-if="worst.some((w) => w.asset.includes('#pr/'))"> A pull request counts only what it adds. Its list also shows what was there before.</template></p>
        </div>
        <div v-if="worst.length" class="proof">
          <table class="worst">
            <thead><tr><th scope="col">Name</th><th scope="col" class="n">critical</th><th scope="col" class="n">high</th></tr></thead>
            <tbody>
              <tr v-for="w in worst" :key="w.repo">
                <th scope="row"><RouterLink class="go mono" :to="{ path: '/findings', query: { repo: w.repo } }">{{ w.name }}</RouterLink>{{ w.what ? ` ${w.what}` : '' }}</th>
                <td v-for="s in ['critical', 'high']" :key="s" class="n mono"><RouterLink v-if="w[s]" class="go" :class="sevClass(s)" :to="{ path: '/findings', query: { repo: w.repo, sev: s } }" :aria-label="`${dash(w[s])} ${s} in ${w.name}`">{{ dash(w[s]) }}</RouterLink><span v-else class="muted">{{ dash(w[s]) }}</span></td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </template>
  </div>
</template>
