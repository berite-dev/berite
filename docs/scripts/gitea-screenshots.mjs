// Regenerates the Gitea screenshots in docs/assets/screens/ (Gitea's light and dark themes, WebP) from a demo Gitea.
// Point it at a throwaway Gitea with public demo data only, never a real one (see docs/contribute/docs.md):
//   GITEA_URL=https://gitea.example.test:3000 GITEA_ADMIN=admin GITEA_BOT=berite-bot GITEA_PASSWORD_FILE=/path/to/pw \
//     node docs/scripts/gitea-screenshots.mjs [name ...]
// The admin needs a system webhook with deliveries, and demo/NodeGoat a pull request #1 that Berite has scanned; both
// users log in with the one password in the file. It fills in
// forms but never submits them, so it changes nothing. GITEA_HOST_RULES (Chromium's --host-resolver-rules) maps a
// test host name to 127.0.0.1. Certificate errors are ignored: a demo Gitea has a throwaway certificate.
import { createRequire } from 'node:module'
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'

const root = new URL('../../', import.meta.url)
const { chromium } = createRequire(new URL('tests/e2e/package.json', root))('@playwright/test')
function fail(m) { throw new Error(m) }
const base = process.env.GITEA_URL ?? fail('set GITEA_URL')
const password = readFileSync(process.env.GITEA_PASSWORD_FILE ?? '', 'utf8').trim()
const out = new URL('docs/assets/screens/', root)
const MAX = 150_000 // bytes per image (docs/contribute/docs.md)
const deliveries = 'h4:has-text("Recent Deliveries")'

// name: [user, path, crop (the union of the first match of each selector), prepare]
const SHOTS = {
  'gitea-token': [process.env.GITEA_BOT, '/user/settings/applications', ['form:has(#name)'], async (p) => {
    if (!(await p.getByLabel('Token Name').isVisible())) await p.getByText('Generate New Token').click()
    await p.getByLabel('Token Name').fill('berite')
    await p.getByText('All (public, private, and limited)', { exact: true }).click()
    for (const [scope, level] of [['repository', 'Read and Write'], ['issue', 'Read and Write'], ['user', 'Read']]) {
      await p.locator('tr', { has: p.locator('td', { hasText: new RegExp(`^${scope}$`) }) }).getByText(level, { exact: true }).click()
    }
  }],
  'gitea-webhook': [process.env.GITEA_ADMIN, '/-/admin/system-hooks/gitea/new', ['.admin-setting-content'], async (p) => {
    await p.getByLabel('Target URL').fill('https://berite.example.org/v1/hooks/gitea') // the docs' example, not the demo's
    await p.getByText('Custom Events…').click()
    for (const e of ['Push', 'Pull Request', 'Pull Request Synchronized']) await p.getByRole('checkbox', { name: e, exact: true }).check()
  }],
  'gitea-deliveries': [process.env.GITEA_ADMIN, '/-/admin/hooks', [deliveries, `${deliveries} + .segment`], async (p) => {
    await p.locator('a[href*="/-/admin/hooks/"]').first().click() // the first system webhook
    const first = p.locator(`${deliveries} + .segment .item`).first()
    await first.locator('button.toggle').click()
    await first.locator('a.item[data-tab^="response"]').click()
  }],
  // the title down to the merge box, with Berite's comment and its commit status in between
  'gitea-pr': [process.env.GITEA_ADMIN, '/demo/NodeGoat/pulls/1', ['.issue-title-header', '.pull-merge-box']],
}

const only = process.argv.slice(2)
mkdirSync(out, { recursive: true })
const browser = await chromium.launch({ args: process.env.GITEA_HOST_RULES ? [`--host-resolver-rules=${process.env.GITEA_HOST_RULES}`] : [] })
const enc = await (await browser.newContext()).newPage() // a blank page to encode WebP
for (const scheme of ['dark', 'light']) for (const name of Object.keys(SHOTS)) {
  if (only.length && !only.includes(name)) continue
  const [user, path, crop, prepare] = SHOTS[name]
  if (!user) fail(`${name}: set GITEA_ADMIN and GITEA_BOT`)
  // Gitea's default theme follows the browser's colour scheme
  // tall, so nothing scrolls and the boxes are page coordinates
  const ctx = await browser.newContext({ viewport: { width: 1104, height: 3000 }, colorScheme: scheme, reducedMotion: 'reduce', ignoreHTTPSErrors: true })
  const page = await ctx.newPage()
  await page.goto(`${base}/user/login`)
  await page.locator('#user_name').fill(user)
  await page.locator('#password').fill(password)
  await page.getByRole('button', { name: 'Sign In' }).click()
  await page.waitForURL((u) => !u.pathname.startsWith('/user/login'))
  await page.goto(base + path)
  if (prepare) await prepare(page)
  await page.mouse.move(0, 0)
  await page.evaluate(() => window.scrollTo(0, 0))
  const boxes = []
  for (const s of crop) boxes.push(await page.locator(s).first().boundingBox() ?? fail(`${name}: ${s} not on the page`))
  const x = Math.max(0, Math.min(...boxes.map((b) => b.x)) - 8)
  const y = Math.max(0, Math.min(...boxes.map((b) => b.y)) - 8)
  const clip = { x, y, width: Math.max(...boxes.map((b) => b.x + b.width)) + 8 - x, height: Math.max(...boxes.map((b) => b.y + b.height)) + 8 - y }
  const png = await page.screenshot({ clip, animations: 'disabled', caret: 'hide' })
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
