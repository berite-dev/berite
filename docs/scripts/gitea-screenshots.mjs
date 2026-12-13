// Regenerates the Gitea screenshots in docs/assets/screens/ (Gitea's light and dark themes, WebP) from a demo Gitea.
// Point it at a throwaway Gitea with public demo data only, never a real one (see docs/contribute/docs.md):
//   GITEA_URL=https://gitea.example.test:3000 GITEA_ADMIN=admin GITEA_BOT=berite-bot GITEA_PASSWORD_FILE=/path/to/pw \
//     node docs/scripts/gitea-screenshots.mjs [name ...]
// The admin needs a system webhook with deliveries, and demo/NodeGoat a pull request #1 that Berite has scanned; both
// users log in with the one password in the file. It fills in
// forms but never submits them, so it changes nothing. GITEA_HOST_RULES (Chromium's --host-resolver-rules) maps a
// test host name to 127.0.0.1. Certificate errors are ignored: a demo Gitea has a throwaway certificate.
// GITEA_KIND=forgejo takes the same shots from a demo Forgejo, as forgejo-*.webp. GITEA_KIND=gitlab takes GitLab's
// (project token form, project webhook form, its Recent events, merge request !1) from a demo GitLab, as gitlab-*.webp;
// GITEA_ADMIN is then a maintainer of demo/NodeGoat, and GITEA_BOT isn't used. The *-pr-ai and gitlab-mr-ai shots
// need Berite's comment with its AI hints in (BERITE_AI_PR_NOTES=on).
import { createRequire } from 'node:module'
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'

const root = new URL('../../', import.meta.url)
const { chromium } = createRequire(new URL('tests/e2e/package.json', root))('@playwright/test')
function fail(m) { throw new Error(m) }
const base = process.env.GITEA_URL ?? fail('set GITEA_URL')
const password = readFileSync(process.env.GITEA_PASSWORD_FILE ?? '', 'utf8').trim()
const out = new URL('docs/assets/screens/', root)
const MAX = 150_000 // bytes per image (docs/contribute/docs.md)
const deliveries = 'h4:has-text("Recent Deliveries")' // :has-text ignores case: Forgejo's "Recent deliveries" too
const aiNote = (item) => `${item}:has-text("AI hints are")` // Berite's comment once its AI hints are in

// Forgejo is a Gitea fork: the same pages under other paths and labels, and a <select> per token scope
const kind = process.env.GITEA_KIND ?? 'gitea'
const UI = {
  gitea: {
    login: ['/user/login', '#user_name', '#password'],
    admin: '/-/admin', newToken: 'Generate New Token', tokenName: 'Token Name', rw: 'Read and Write', custom: 'Custom Events…', merge: '.pull-merge-box',
    scope: (p, scope, level) => p.locator('tr', { has: p.locator('td', { hasText: new RegExp(`^${scope}$`) }) }).getByText(level, { exact: true }).click(),
    events: (p) => ['Push', 'Pull Request', 'Pull Request Synchronized'].map((e) => p.getByRole('checkbox', { name: e, exact: true })),
  },
  forgejo: {
    login: ['/user/login', '#user_name', '#password'],
    admin: '/admin', newToken: 'New access token', tokenName: 'Token name', rw: 'Read and write', custom: 'Custom events…', merge: '.timeline-item.merge.box',
    scope: (p, scope, level) => p.locator(`#access-token-scope-${scope}`).selectOption({ label: level }),
    // Push, then Modification and Synchronized under the pull request events (issues have a Modification box too)
    events: (p) => ['push', 'pull_request', 'pull_request_sync'].map((e) => p.locator(`input[name=${e}]`)),
  },
  gitlab: { login: ['/users/sign_in', '#user_login', '#user_password'] },
}[kind] ?? fail('GITEA_KIND must be gitea, forgejo or gitlab')

// name: [user, path, crop (the union of the first match of each selector), prepare, window width (default 1104)]
const SHOTS = kind === 'gitlab' ? {
  'gitlab-token': [process.env.GITEA_ADMIN, '/demo/NodeGoat/-/settings/access_tokens', ['form:has(#resource_access_token_name)'], async (p) => {
    await p.getByRole('button', { name: 'Add new token' }).click()
    await p.getByLabel('Token name').fill('berite')
    await p.getByLabel('Select a role').selectOption({ label: 'Developer' })
    await p.locator('label[for=resource_access_token_scopes_api]').click() // the label covers GitLab's checkbox
  }],
  // the URL down to the Merge request events box: the tokens and the two triggers Berite needs
  'gitlab-webhook': [process.env.GITEA_ADMIN, '/demo/NodeGoat/-/hooks', ['.form-group:has(#webhook-url)', '.gl-form-checkbox:has(#webhooks-mergeRequestsEvents)'], async (p) => {
    await p.getByRole('button', { name: 'Add new webhook' }).click()
    await p.getByLabel('URL', { exact: true }).fill('https://berite.example.org/v1/hooks/gitlab') // the docs' example
    for (const e of [/^Push events/, /^Merge request events/]) await p.getByRole('checkbox', { name: e }).check({ force: true })
  }],
  'gitlab-deliveries': [process.env.GITEA_ADMIN, '/demo/NodeGoat/-/hooks', ['h4:has-text("Recent events")', 'table'], async (p) => {
    await p.locator('a[href*="/-/hooks/"][href$="/edit"]').first().click() // the first webhook
  }],
  // the title down to Berite's note, with the pipeline's stage list open on the berite job
  'gitlab-mr': [process.env.GITEA_ADMIN, '/demo/NodeGoat/-/merge_requests/1', ['h1', '.note:has-text("Berite scanned")'], async (p) => {
    await p.locator('[data-testid="pipeline-mini-graph"] button').first().click()
  }],
  // Berite's note alone, with its AI hint column and footer (BERITE_AI_PR_NOTES=on); 1280 pixels wide, where GitLab
  // folds its right sidebar: at 1104 the sidebar stays and clips the table's last column
  'gitlab-mr-ai': [process.env.GITEA_ADMIN, '/demo/NodeGoat/-/merge_requests/1', [aiNote('.note')], null, 1280],
} : {
  [`${kind}-token`]: [process.env.GITEA_BOT, '/user/settings/applications', ['form:has(#name)'], async (p) => {
    if (!(await p.getByLabel(UI.tokenName).isVisible())) await p.getByText(UI.newToken).click()
    await p.getByLabel(UI.tokenName).fill('berite')
    await p.getByText('All (public, private, and limited)', { exact: true }).click()
    for (const [scope, level] of [['repository', UI.rw], ['issue', UI.rw], ['user', 'Read']]) await UI.scope(p, scope, level)
  }],
  [`${kind}-webhook`]: [process.env.GITEA_ADMIN, `${UI.admin}/system-hooks/${kind}/new`, ['.admin-setting-content'], async (p) => {
    await p.getByLabel('Target URL').fill('https://berite.example.org/v1/hooks/gitea') // the docs' example, not the demo's
    await p.getByText(UI.custom).click()
    for (const box of UI.events(p)) await box.check()
  }],
  [`${kind}-deliveries`]: [process.env.GITEA_ADMIN, `${UI.admin}/hooks`, [deliveries, `${deliveries} + .segment`], async (p) => {
    await p.locator(`a[href*="${UI.admin}/hooks/"]`).first().click() // the first system webhook
    const first = p.locator(`${deliveries} + .segment .item`).first()
    await first.locator('.toggle').click() // Gitea: a button, Forgejo: a link
    await first.locator('a.item[data-tab^="response"]').click()
  }],
  // the title down to the merge box, with Berite's comment and its commit status in between
  [`${kind}-pr`]: [process.env.GITEA_ADMIN, '/demo/NodeGoat/pulls/1', ['.issue-title-header', UI.merge]],
  [`${kind}-pr-ai`]: [process.env.GITEA_ADMIN, '/demo/NodeGoat/pulls/1', [aiNote('.timeline-item.comment')]],
}

const only = process.argv.slice(2)
mkdirSync(out, { recursive: true })
const browser = await chromium.launch({ args: process.env.GITEA_HOST_RULES ? [`--host-resolver-rules=${process.env.GITEA_HOST_RULES}`] : [] })
const enc = await (await browser.newContext()).newPage() // a blank page to encode WebP
for (const scheme of ['dark', 'light']) for (const name of Object.keys(SHOTS)) {
  if (only.length && !only.includes(name)) continue
  const [user, path, crop, prepare, width = 1104] = SHOTS[name]
  if (!user) fail(`${name}: set GITEA_ADMIN and GITEA_BOT`)
  // Gitea's, Forgejo's and GitLab's default themes follow the browser's colour scheme
  // tall, so nothing scrolls and the boxes are page coordinates
  const ctx = await browser.newContext({ viewport: { width, height: 3000 }, colorScheme: scheme, reducedMotion: 'reduce', ignoreHTTPSErrors: true })
  // Gitea's user-events shared worker keeps a request open, so the page would never go network-idle; without it,
  // Gitea polls instead
  await ctx.addInitScript(() => { delete window.SharedWorker })
  const page = await ctx.newPage()
  const [loginPath, userField, passwordField] = UI.login
  await page.goto(base + loginPath)
  await page.locator(userField).fill(user)
  await page.locator(passwordField).fill(password)
  await page.getByRole('button', { name: /^sign in$/i }).click() // Forgejo and GitLab: "Sign in"
  await page.waitForURL((u) => !u.pathname.startsWith(loginPath))
  await page.goto(base + path)
  await page.waitForLoadState('networkidle') // GitLab draws its forms and notes after the load event
  if (prepare) await prepare(page)
  await page.mouse.move(0, 0)
  await page.evaluate(() => window.scrollTo(0, 0))
  const boxes = []
  for (const s of crop) boxes.push(await page.locator(s).first().boundingBox() ?? fail(`${name}: ${s} not on the page`))
  const x = Math.max(0, Math.min(...boxes.map((b) => b.x)) - 8)
  const y = Math.max(0, Math.min(...boxes.map((b) => b.y)) - 8)
  const clip = { x, y, width: Math.max(...boxes.map((b) => b.x + b.width)) + 8 - x, height: Math.max(...boxes.map((b) => b.y + b.height)) + 8 - y }
  // fullPage: Forgejo's deliveries sit below its long webhook form, past the window
  const png = await page.screenshot({ clip, fullPage: true, animations: 'disabled', caret: 'hide' })
  for (const q of [0.9, 0.8, 0.7, 0.6]) {
    const bytes = Buffer.from(await enc.evaluate(async ([b64, q]) => {
      const img = new Image()
      img.src = `data:image/png;base64,${b64}`
      await img.decode()
      const c = new OffscreenCanvas(img.width, img.height)
      c.getContext('2d').drawImage(img, 0, 0)
      return Array.from(new Uint8Array(await (await c.convertToBlob({ type: 'image/webp', quality: q })).arrayBuffer()))
    }, [png.toString('base64'), q]))
    if (bytes.length <= MAX || q === 0.6) {
      writeFileSync(new URL(`${name}-${scheme}.webp`, out), bytes)
      console.log(`${name}-${scheme}.webp ${Math.round(bytes.length / 1024)} KB q${q}${bytes.length > MAX ? ' OVER LIMIT' : ''}`)
      break
    }
  }
  await ctx.close()
}
await browser.close()
