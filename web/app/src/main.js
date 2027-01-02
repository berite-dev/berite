import { applyTheme, theme } from './theme.js'
import { createApp, nextTick } from 'vue'
import { createRouter, createWebHashHistory } from 'vue-router'
import App from './App.vue'
import Dashboard from './views/Dashboard.vue'
import Findings from './views/Findings.vue'
import Scans from './views/Scans.vue'
import Scan from './views/Scan.vue'
import Repos from './views/Repos.vue'
import Vms from './views/Vms.vue'
import Network from './views/Network.vue'
import Integrations from './views/Integrations.vue'
import { linkSecret } from './api.js'
import './tokens.css'
import './app.css'

applyTheme(theme.value) // before the first render, so a forced theme never flashes the system one

// The secret of a one-time link leaves the address bar and the history before anything else runs: this listens before the router does
function takeSecret() {
  const m = /^#\/link\/(.+)$/.exec(location.hash)
  if (m) { linkSecret.value = m[1]; history.replaceState(history.state, '', '#/link') }
}
takeSecret()
addEventListener('popstate', takeSecret)

const router = createRouter({
  history: createWebHashHistory(), // hash mode: the Go server needs no SPA fallback route
  routes: [
    { path: '/', redirect: '/dashboard' },
    { path: '/dashboard', component: Dashboard, meta: { title: 'Dashboard' } },
    { path: '/findings', component: Findings, meta: { title: 'Findings' } },
    { path: '/scans', component: Scans, meta: { title: 'Scans' } },
    { path: '/scans/:id(\\d+)', component: Scan, meta: { title: 'Scan' } },
    { path: '/repos', component: Repos, meta: { title: 'Repositories' } },
    { path: '/vms', component: Vms, meta: { title: 'VMs' } },
    { path: '/network', component: Network, meta: { title: 'Network', role: 'admin' } },
    { path: '/integrations', component: Integrations, meta: { title: 'Integrations', role: 'admin' } },
    // these load when they are opened; `open`: for people who aren't signed in
    { path: '/users', component: () => import('./views/Users.vue'), meta: { title: 'Users', role: 'admin' } },
    { path: '/log', component: () => import('./views/Log.vue'), meta: { title: 'Log', role: 'admin' } },
    { path: '/account', component: () => import('./views/Account.vue'), meta: { title: 'My account' } },
    { path: '/link', component: () => import('./views/Link.vue'), meta: { title: 'Choose a password', open: true } },
    { path: '/:rest(.*)*', redirect: '/dashboard' },
  ],
})
router.afterEach((to, from) => {
  document.title = `${to.meta.title === 'Scan' ? `Scan ${to.params.id}` : to.meta.title ?? 'Berite'} · Berite`
  // a new screen moves keyboard focus to its main region, so Tab continues there, not in the old screen's place
  if (from.matched.length && to.path !== from.path) nextTick(() => document.getElementById('main')?.focus({ preventScroll: true }))
})
// an update of Berite removes the files of a page that was open before it: read the new ones, once
router.onError((e, to, from) => { if (from.matched.length) { location.hash = to.fullPath; location.reload() } })

createApp(App).use(router).mount('#app')
