import { applyTheme, theme } from './theme.js'
import { createApp, nextTick } from 'vue'
import { createRouter, createWebHashHistory } from 'vue-router'
import App from './App.vue'
import Dashboard from './views/Dashboard.vue'
import Findings from './views/Findings.vue'
import Scans from './views/Scans.vue'
import Scan from './views/Scan.vue'
import Repos from './views/Repos.vue'
import Network from './views/Network.vue'
import Integrations from './views/Integrations.vue'
import './tokens.css'
import './app.css'

applyTheme(theme.value) // before the first render, so a forced theme never flashes the system one

const router = createRouter({
  history: createWebHashHistory(), // hash mode: the Go server needs no SPA fallback route
  routes: [
    { path: '/', redirect: '/dashboard' },
    { path: '/dashboard', component: Dashboard, meta: { title: 'Dashboard' } },
    { path: '/findings', component: Findings, meta: { title: 'Findings' } },
    { path: '/scans', component: Scans, meta: { title: 'Scans' } },
    { path: '/scans/:id(\\d+)', component: Scan, meta: { title: 'Scan' } },
    { path: '/repos', component: Repos, meta: { title: 'Repositories' } },
    { path: '/network', component: Network, meta: { title: 'Network' } },
    { path: '/integrations', component: Integrations, meta: { title: 'Integrations' } },
    { path: '/:rest(.*)*', redirect: '/dashboard' },
  ],
})
router.afterEach((to, from) => {
  document.title = `${to.meta.title === 'Scan' ? `Scan ${to.params.id}` : to.meta.title ?? 'Berite'} · Berite`
  // a new screen moves keyboard focus to its main region, so Tab continues there, not in the old screen's place
  if (from.matched.length && to.path !== from.path) nextTick(() => document.getElementById('main')?.focus({ preventScroll: true }))
})

createApp(App).use(router).mount('#app')
