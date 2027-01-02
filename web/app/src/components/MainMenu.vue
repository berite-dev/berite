<script setup>
// The menu: a dark bar at the left, open or folded to its icons. On a phone, a bar at the bottom whose More opens the
// whole menu over the page. It reads its numbers after the page has asked for its own data, and shows none it doesn't know.
import { ref, computed, watch, nextTick, onMounted, onUnmounted } from 'vue'
import { useRoute } from 'vue-router'
import { me, may, signOut, getJson, getRepos, loadLatest, newScans, usePoll, latest, repoCount, triaged, reread, isLive } from '../api.js'
import { KIND_NAMES, KIND_ORDER } from '../format.js'
import { ICONS, MARKS } from '../icons.js'
import { integrations, loadStates, readAt } from '../integrations.js'
import { THEMES, theme, applyTheme } from '../theme.js'

const sheet = defineModel('sheet', { type: Boolean }) // the phone's whole menu is open: the page behind it is inert
const route = useRoute()

// kept in this browser; else open where the Findings list and its detail still fit beside it
const stored = localStorage.getItem('berite.rail')
const open = ref(stored ? stored === 'open' : innerWidth >= 1300)
watch(open, (v) => localStorage.setItem('berite.rail', v ? 'open' : 'closed'))
const phone = matchMedia('(max-width: 700px)')
const onPhone = ref(phone.matches)
const folded = computed(() => !onPhone.value && !open.value)

// main.js applied the saved theme before mount; a click cycles it and keeps it in this browser
const LABEL = { system: 'System', light: 'Light', dark: 'Dark' }
const next = computed(() => THEMES[(THEMES.indexOf(theme.value) + 1) % THEMES.length])
const themeName = computed(() => `Theme: ${LABEL[theme.value]}. Switch to ${next.value} theme`)
watch(theme, (t) => { localStorage.setItem('berite.theme', t); applyTheme(t) })

// ---- the numbers: null = not known, and then none is shown, never a 0
const counts = ref(null) // GET /v1/findings/counts: {open, kinds}, in problems, as the Findings page counts
let counting = false, again = false
async function loadCounts() { // one call at a time: whatever asks meanwhile gets one more after it
  again = true
  if (counting) return
  counting = true
  while (again) { again = false; counts.value = await getJson('/v1/findings/counts').catch(() => null) }
  counting = false
}
const scansRead = ref(false)
const live = computed(() => latest.value.filter((s) => isLive(s)).map((s) => s.id))
const running = computed(() => (scansRead.value ? live.value.length : 0))
// while a scan runs the menu looks after it, on every page; its end changes the numbers
const kick = usePoll(() => newScans(latest).then(() => { scansRead.value = true }), () => me.value && live.value.length, 5000)
watch(live, (now, was) => { if (now.length) kick(); if (was.some((id) => !now.includes(id))) loadCounts() })
const broken = computed(() => integrations.value?.filter((i) => i.state === 'attention').length ?? 0)
const num = (n) => (Number.isInteger(n) ? n.toLocaleString('en') : null)
async function refresh() {
  loadCounts()
  getRepos().catch(() => { repoCount.value = null })
  // shortcut: the integrations' states are read again on a page change once they are 5 minutes old, and with the newest 100 scans
  // only, so a cloud that failed before those counts once Integrations has read them all; a count from the server would end both
  const read = may('admin') && Date.now() - readAt.value > 300_000 ? loadStates() : loadLatest() // only an Admin may read them all
  await read.then(() => { scansRead.value = true }, () => { scansRead.value = false })
}
watch([() => (me.value && route.matched.length ? route.path : ''), () => route.query.kind], ([path], [was]) => {
  if (path) path === was ? loadCounts() : refresh() // from kind to kind only the numbers of the findings can be old
  else if (!me.value) readAt.value = 0
}, { immediate: true, flush: 'post' })
watch(triaged, loadCounts)
watch(reread, refresh)

const at = (path) => route.path === path || route.path.startsWith(`${path}/`)
const PAGES = [['/dashboard', 'Dashboard', 'dashboard'], ['/findings', 'Findings', 'findings'], ['/scans', 'Scans', 'scans'], ['/repos', 'Repositories', 'repos'], ['/vms', 'VMs', 'vms'], ['/network', 'Network', 'network']] // Network: for Admins
const SETTINGS = [['/integrations', 'Integrations', 'integrations'], ['/users', 'Users', 'users'], ['/log', 'Log', 'log']] // for Admins
const groups = computed(() => {
  const kind = at('/findings') && Object.hasOwn(KIND_NAMES, route.query.kind ?? '') ? route.query.kind : ''
  const page = ([to, label, icon]) => ({ to, label, icon, on: at(to) })
  const pages = PAGES.slice(0, may('admin') ? 6 : 5).map(page), settings = SETTINGS.map(page)
  Object.assign(pages[1], { count: num(counts.value?.open), on: at('/findings') && !kind })
  pages[2].note = running.value ? `${running.value} active` : '' // running or waiting
  pages[3].count = num(repoCount.value)
  const kinds = KIND_ORDER.map((k) =>
    ({ to: { path: '/findings', query: { kind: k } }, label: KIND_NAMES[k], icon: k, on: kind === k, count: num(counts.value?.kinds?.[k]) }))
  settings[0].broken = broken.value
  return [{ rows: pages }, { name: 'Findings by kind', rows: kinds }, ...(may('admin') ? [{ name: 'Settings', rows: settings }] : [])]
})
const tabs = PAGES.slice(0, 4) // with More, five fit a 320 px phone

// ---- folded: the name of the entry under the pointer or the focus, beside the bar. Esc hides it (WCAG 1.4.13)
const tip = ref('')
const tipSheet = new CSSStyleSheet() // its place, without a style attribute: the app keeps those out of the DOM
document.adoptedStyleSheets = [...document.adoptedStyleSheets, tipSheet]
onUnmounted(() => { document.adoptedStyleSheets = document.adoptedStyleSheets.filter((s) => s !== tipSheet) })
function showTip(e) {
  const row = folded.value && e.target.closest('[data-tip]')
  if (!row) return
  const b = row.getBoundingClientRect()
  tipSheet.replaceSync(`.tip { top: ${Math.round(b.top + b.height / 2 - 14)}px }`)
  tip.value = row.dataset.tip
}
function onFocus(e) {
  if (!e.target.matches(':focus-visible')) return
  e.target.scrollIntoView({ block: 'nearest' }) // Firefox leaves an entry half hidden when a part of it shows
  showTip(e)
}
watch(folded, () => { tip.value = '' })

// ---- the phone's whole menu
async function openSheet() { sheet.value = true; await nextTick(); document.getElementById('menu-close').focus() }
async function closeSheet(focus = 'menu-more') { if (!sheet.value) return; sheet.value = false; await nextTick(); document.getElementById(focus)?.focus() }
watch(() => route.fullPath, () => closeSheet('main')) // the browser's Back; a click on the current page's own entry changes no route, so each link closes too
function onKey(e) { if (e.key === 'Escape') { tip.value = ''; closeSheet() } }
const onPhoneChange = () => { onPhone.value = phone.matches; if (!phone.matches) sheet.value = false }
onMounted(() => { phone.addEventListener('change', onPhoneChange); addEventListener('keydown', onKey) })
onUnmounted(() => { phone.removeEventListener('change', onPhoneChange); removeEventListener('keydown', onKey) })
</script>

<template>
  <!-- eslint-disable-next-line vuejs-accessibility/no-static-element-interactions, vuejs-accessibility/mouse-events-have-key-events -- the tooltip only repeats an entry's own name; focusin shows it for the keyboard -->
  <nav v-if="!onPhone || sheet" id="rail" class="rail" :class="{ open: !folded, sheet }" aria-label="Main" @mouseover="showTip" @mouseleave="tip = ''" @focusin="onFocus" @focusout="tip = ''">
    <div class="rail-top">
      <a class="mark" href="#/dashboard" aria-label="Berite" @click="closeSheet('main')">
        <!-- the bar is dark in both themes, so always the on-dark master -->
        <svg v-if="folded" class="symbol" viewBox="0 0 256 256" aria-hidden="true"><path d="M48 16H80V80H128C172.18 80 208 115.82 208 160C208 204.18 172.18 240 128 240H48V193.6H128V174.4H48V145.6H128V126.4H48Z"/></svg>
        <svg v-else class="lockup" viewBox="32 42 620 172" aria-hidden="true"><path d="M32 42H60V90H94C128.24 90 156 117.76 156 152C156 186.24 128.24 214 94 214H32V178.04H94V163.16H32V140.84H94V125.96H32Z"/><path class="word" d="M291.03 193.14 A64 64 0 1 1 305.72 158 L277.84 155.56 A36 38 0 1 0 269.58 176.43 Z M180 136 L304 136 L304 158 L180 158 Z M326 214 L326 90 L362 90 A40 40 0 0 1 402 130 L402 136 L378 136 L378 130 A16 16 0 0 0 362 114 L354 114 L354 214 Z M416 90 L444 90 L444 214 L416 214 Z M416 42 L444 42 L444 70 L416 70 Z M474 64 L502 64 L502 214 L474 214 Z M460 90 L526 90 L526 114 L460 114 Z M637.03 193.14 A64 64 0 1 1 651.72 158 L623.84 155.56 A36 38 0 1 0 615.58 176.43 Z M526 136 L650 136 L650 158 L526 158 Z"/></svg>
      </a>
      <button v-if="sheet" id="menu-close" class="nav icon-only" type="button" aria-label="Close menu" @click="closeSheet()"><svg viewBox="0 0 24 24" aria-hidden="true"><path :d="ICONS.close"/></svg></button>
    </div>
    <template v-if="me">
      <div class="rail-list">
        <div v-for="g in groups" :key="g.name" class="rail-group">
          <p v-if="g.name" :id="`menu-${g.name.split(' ').at(-1)}`">{{ g.name }}</p>
          <ul :aria-labelledby="g.name ? `menu-${g.name.split(' ').at(-1)}` : null">
            <li v-for="r in g.rows" :key="r.label">
              <RouterLink class="nav" :to="r.to" :aria-current="r.on ? 'page' : null" :data-tip="r.label" @click="r.on && reread++, closeSheet('main')">
                <svg viewBox="0 0 24 24" aria-hidden="true"><path :d="ICONS[r.icon]"/></svg>
                <span>{{ r.label }}</span>
                <small v-if="r.count != null" class="count">{{ r.count }}</small>
                <small v-if="r.note">{{ r.note }}</small>
                <small v-if="r.broken" class="count broken"><svg class="glyph" viewBox="0 0 24 24" aria-hidden="true"><path :d="MARKS.attention.fill"/><path class="cut" :d="MARKS.attention.cut"/></svg><b>{{ r.broken }}</b><span class="sr-only"> {{ r.broken === 1 ? 'needs' : 'need' }} attention</span></small>
              </RouterLink>
            </li>
          </ul>
        </div>
      </div>
      <ul class="rail-foot">
        <li><a class="nav" href="/docs/" data-tip="Docs"><svg viewBox="0 0 24 24" aria-hidden="true"><path :d="ICONS.docs"/></svg><span>Docs</span></a></li>
        <!-- system → light → dark, like the docs' switch; the icon shows the current choice -->
        <li><button class="nav theme" type="button" :aria-label="themeName" :data-tip="`Theme: ${LABEL[theme]}`" @click="theme = next"><svg viewBox="0 0 24 24" aria-hidden="true"><path :d="ICONS[theme]"/></svg><span>Theme: {{ LABEL[theme] }}</span></button></li>
        <li><RouterLink class="nav" to="/account" :aria-current="at('/account') ? 'page' : null" data-tip="My account" @click="closeSheet('main')"><svg viewBox="0 0 24 24" aria-hidden="true"><path :d="ICONS.account"/></svg><span>My account</span></RouterLink></li>
        <li><button class="nav" type="button" data-tip="Sign out" @click="signOut().catch(() => {})"><svg viewBox="0 0 24 24" aria-hidden="true"><path :d="ICONS.out"/></svg><span>Sign out</span></button></li>
        <li v-if="!onPhone"><button class="nav toggle" type="button" aria-controls="rail" :aria-expanded="open" :data-tip="open ? 'Fold menu' : 'Open menu'" @click="open = !open"><svg viewBox="0 0 24 24" aria-hidden="true"><path :d="open ? ICONS.fold : ICONS.unfold"/></svg><span>{{ open ? 'Fold menu' : 'Open menu' }}</span></button></li>
      </ul>
    </template>
    <span v-if="tip" class="tip" aria-hidden="true">{{ tip }}</span>
  </nav>

  <nav v-else-if="me" class="tabs" aria-label="Main">
    <RouterLink v-for="[to, label, icon] in tabs" :key="to" :to="to" :aria-current="at(to) ? 'page' : null"><svg viewBox="0 0 24 24" aria-hidden="true"><path :d="ICONS[icon]"/></svg><span>{{ label }}</span></RouterLink>
    <button id="menu-more" type="button" aria-expanded="false" aria-haspopup="true" @click="openSheet"><svg viewBox="0 0 24 24" aria-hidden="true"><path :d="ICONS.more"/></svg><span>More</span></button>
  </nav>
</template>
