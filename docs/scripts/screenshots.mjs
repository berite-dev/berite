// Regenerates the app screenshots in docs/assets/screens/ (dark + light WebP, desktop + mobile) from a running Berite.
// Point it at a demo install with public data only (see docs/contribute/docs.md, "Screenshots"), never a real one:
//   BERITE_URL=http://127.0.0.1:8091 BERITE_NAME=admin BERITE_PASSWORD_FILE=/path/to/password node docs/scripts/screenshots.mjs [name ...]
// The account is an Admin's. Switch the shared token off first, or its red line is in every picture.
// Uses the Playwright of tests/e2e (cd tests/e2e && npm ci && npx playwright install chromium). Writes nothing else,
// except that it ignores one secret finding through the API when the demo has no ignored finding yet (for "Restore").
import { createRequire } from 'node:module'
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs'

const root = new URL('../../', import.meta.url)
const { chromium } = createRequire(new URL('tests/e2e/package.json', root))('@playwright/test')
const base = process.env.BERITE_URL ?? 'http://127.0.0.1:8091'
const person = { name: process.env.BERITE_NAME ?? '', password: readFileSync(process.env.BERITE_PASSWORD_FILE ?? '', 'utf8').trim() }
const out = new URL('docs/assets/screens/', root)
const MAX = 150_000 // bytes per image (docs/contribute/docs.md)

const browser = await chromium.launch()
const { request } = await browser.newContext()
const api = async (path, init = {}) => {
  const r = await request.fetch(base + path, init)
  if (!r.ok()) throw new Error(`${path}: HTTP ${r.status()}`)
  return r.json()
}
await api('/v1/session', { method: 'POST', data: person })
async function all(path, field) { // every page, like the app's api.js all()
  const items = []
  for (let page; (page = (await api(`${path}?limit=1000${items.length ? `&before=${items.at(-1).id}` : ''}`))[field]).length;) {
    items.push(...page)
    if (page.length < 1000) break
  }
  return items
}
const scans = (await all('/v1/scans', 'scans')).filter((s) => s.status === 'done')
let findings = await all('/v1/findings', 'findings')
const scan = (test, what) => scans.find(test) ?? fail(`no done scan of ${what}`)
const pick = (test, what) => findings.find(test) ?? fail(`no finding: ${what}`)
function fail(m) { throw new Error(`demo data: ${m}`) }
const sevRank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }
findings.sort((a, b) => sevRank[a.severity] - sevRank[b.severity] || a.id - b.id)

const only = process.argv.slice(2)
const restorable = (f) => f.status === 'ignored' && !['ignore_file', 'vex'].includes(f.ignored_reason) // the others have no Restore
// only the triage shots need an ignored finding (a demo of cloud emulators alone has no secret to ignore)
if ((!only.length || only.some((n) => n.startsWith('triage'))) && !findings.some(restorable)) {
  const f = pick((f) => f.kind === 'secret' && f.status === 'open', 'an open secret to ignore')
  await api(`/v1/findings/${f.id}`, { method: 'PATCH', data: { status: 'ignored', reason: 'false_positive', note: 'Test fixture in the demo app' } })
  findings = findings.map((x) => (x.id === f.id ? { ...x, status: 'ignored' } : x))
}

// getters, so named shots need only their own scans (triage-ignore-file needs just a repo with a .beriteignore)
const S = {
  get code() { return scan((s) => s.path === 'nodegoat', 'nodegoat') },
  get image() { return scan((s) => s.image && s.type === 'scan', 'an image') },
  get registry() { return scan((s) => s.type === 'registry' && s.registry.pushed_at, 'an image from a registry, listed with a pattern') },
  get dast() { return scan((s) => s.target, 'a web app') },
  get cloud() { return scan((s) => s.cloud, 'a cloud account') },
  get azure() { return scan((s) => s.cloud === 'azure', 'an Azure subscription') },
  get gaps() { return scan((s) => s.path === 'juice-shop', 'juice-shop') },
  get sbomDrop() { return scan((s) => s.sbom?.warning, 'an SBOM import with the component-drop warning') },
  get vex() { return scan((s) => s.vex?.files && s.vex.documents, 'a folder scan with a VEX file and an uploaded VEX document') },
  get crypto() { return scan((s) => s.crypto?.private_keys, 'an image scan with private keys in its crypto inventory') },
  get pr() { return scan((s) => s.pr, 'a pull request') },
}
// Which finding each detail shot opens: the first, most severe on top, that passes the test.
const F = {
  dependency: (f) => f.kind === 'dependency' && f.sources.length > 1 && f.fixed_in?.length,
  sast: (f) => f.kind === 'sast' && f.snippet,
  secret: (f) => f.kind === 'secret',
  secretSources: (f) => f.kind === 'secret' && f.sources.length > 1,
  dast: (f) => f.kind === 'dast' && f.evidence,
  cloud: (f) => f.kind === 'cloud' && f.rule_id === 's3_bucket_public_access',
  gcp: (f) => f.kind === 'cloud' && f.rule_id === 'cloudstorage_bucket_public_access',
  reachable: (f) => f.reachable === true,
  ignored: restorable,
  ignoreFile: (f) => f.ignored_reason === 'ignore_file',
  vex: (f) => f.ignored_reason === 'vex' && f.vex?.source === 'upload',
  crypto: (f) => f.rule_id === 'berite.crypto.cert-expiring',
}
const byId = new Map(findings.map((f) => [String(f.id), f]))
// In "Every finding" (view=all): select the first row on screen that passes.
const select = (test) => async (p) => {
  await p.locator('.list tbody tr[data-id]').first().waitFor()
  const ids = await p.locator('.list tbody tr[data-id]').evaluateAll((rs) => rs.map((r) => r.dataset.id))
  const id = ids.find((i) => test(byId.get(i))) ?? fail(`no row on screen passes ${test}`)
  await p.locator(`tr[data-id="${id}"] .rowbtn`).click()
}
// In the list of problems: the query the app has after a reader selected the finding's problem, then the finding among its places.
const place = (test, status = 'open') => {
  const { id } = pick((f) => f.status === status && test(f), `${status}, ${test}`)
  return `p=${id}&f=${id}`
}
// At both widths the filters are behind a button.
const unfold = (p) => p.locator('#unfold').click()

const detail = ['#detail .sev', '#detail dl'] // a finding's title down to its last field, without the list next to it
const start = (mode, value) => async (p) => {
  await p.getByRole('group', { name: 'What to scan' }).getByRole('button', { name: mode, exact: true }).click()
  if (value) await p.locator('#scan-path, #scan-ref').fill(value)
}
// name: [route, crop (the first match of each selector; their union is kept, plus a 16 px margin), prepare, phone crop if not the same]
// The shots that use S are getters, so they look up their scan only when taken.
const SHOTS = {
  dashboard: ['/dashboard', ['.dash'], null, ['.dash > .title-row', '[aria-labelledby="dash-trend"]']], // on a phone the whole page is too tall
  hero: ['/findings', null],
  'findings-list': ['/findings', ['.title-row', '.filters', '.list tbody tr:nth-child(6)'], unfold, ['.title-row', '.filters', '.list tbody tr:nth-child(3)']],
  // the package in the most assets, with two of its places ticked
  'finding-places': ['/findings', ['.list thead', '#places'], async (p) => {
    const { groups } = await api('/v1/findings/groups?status=open&kind=dependency')
    const g = groups.sort((a, b) => b.assets - a.assets)[0] ?? fail('no open dependency problem')
    await p.locator(`tr[data-id="${g.id}"] .rowbtn`).click()
    for (const i of [1, 2]) await p.locator('#places .place input').nth(i).check()
  }],
  get 'finding-dependency'() { return [`/findings?view=all&kind=dependency&repo=${encodeURIComponent(S.image.image)}`, detail, select(F.dependency)] },
  'finding-code': ['/findings?view=all&kind=sast', detail, select(F.sast)],
  'finding-secret': ['/findings?view=all&kind=secret', detail, select(F.secret)],
  // the list's "2 sources" tag, which only "Every finding" has, next to the details down to their sources (the phone shows only the details)
  'finding-secret-sources': ['/findings?view=all&kind=secret', ['.list thead', '#detail .sev', '#detail .sources'], select(F.secretSources)],
  'finding-dast': ['/findings?view=all&kind=dast', detail, select(F.dast)],
  'finding-cloud': ['/findings?view=all&kind=cloud', detail, select(F.cloud)],
  'finding-cloud-gcp': ['/findings?view=all&kind=cloud', detail, select(F.gcp)],
  get reachability() { return [`/findings?kind=dependency&reachable=true&${place(F.reachable)}`, ['.filters', ...detail], unfold] },
  get 'triage-ignore'() { return [`/findings?kind=secret&${place(F.secret)}`, ['.list thead', '#detail .triage'], async (p) => {
    await p.locator('#ignore-btn').click()
    await p.locator('#reason-fp').check()
    await p.locator('#ignore-note').fill('Test fixture in the demo app')
  }] },
  get 'triage-restore'() { return [`/findings?status=ignored&${place(F.ignored, 'ignored')}`, ['.filters', '#detail .triage'], unfold] },
  get 'triage-ignore-file'() { return [`/findings?status=ignored&${place(F.ignoreFile, 'ignored')}`, ['.filters', '#detail .triage'], unfold] },
  'scan-start-directory': ['/scans', ['.title-row'], start('Directory', 'nodegoat')],
  'scan-start-repository': ['/scans', ['.title-row'], start('Repository', 'master')],
  get 'scan-start-image'() { return ['/scans', ['.title-row'], start('Container image', S.image.image)] },
  get 'scan-start-webapp'() { return ['/scans', ['.title-row'], start('Web app URL', S.dast.target)] },
  'scan-start-cloud': ['/scans', ['.title-row'], start('Cloud account')],
  'scan-start-sbom': ['/scans', ['.title-row'], async (p) => {
    await start('Import SBOM')(p)
    await p.locator('#scan-file').setInputFiles({ name: 'shop-api-1.6.0.cdx.json', mimeType: 'application/json', buffer: Buffer.from('{"bomFormat":"CycloneDX","specVersion":"1.6"}') })
    await p.locator('#scan-product').fill('shop-api')
  }],
  'scans-list': ['/scans', ['.title-row', '.list']],
  get 'scan-counts'() { return [`/scans/${S.code.id}`, ['.crumb', '.kpis']] },
  get 'scan-gaps'() { return [`/scans/${S.gaps.id}`, ['.kpis', '.gaps']] },
  get 'scan-exports'() { return [`/scans/${S.code.id}`, ['.pair']] },
  get 'scan-image'() { return [`/scans/${S.image.id}`, ['.crumb', '.pair']] },
  get 'scan-registry'() { return [`/scans/${S.registry.id}`, ['.crumb', '.pair'], null, ['[aria-labelledby="details-h"]']] }, // on a phone the exports come before the image's details
  get 'scan-cloud'() { return [`/scans/${S.cloud.id}`, ['.crumb', '.pair'], null, ['.pair']] }, // on a phone the coverage gaps sit between them
  get 'scan-cloud-azure'() { return [`/scans/${S.azure.id}`, ['.crumb', '.pair'], null, ['.pair']] },
  get 'scan-pr'() { return [`/scans/${S.pr.id}`, ['.crumb', '.kpis']] },
  get 'scan-sbom'() { return [`/scans/${S.sbomDrop.id}`, ['.crumb', '.kpis']] },
  get 'scan-vex'() { return [`/scans/${S.vex.id}`, ['section[aria-labelledby="gaps-vex-h"]', 'p.unreported']] },
  // the panel sits under the findings table, below 2400 px on a phone: a taller viewport keeps it above the fixed bar
  get 'scan-vex-docs'() { return [`/scans/${S.vex.id}`, ['.vexdocs'], (p) => p.setViewportSize({ width: p.viewportSize().width, height: 4000 })] },
  'finding-vex': ['/findings?view=all&status=ignored&via=vex', [...detail, '#detail .triage'], select(F.vex)],
  get 'scan-crypto'() { return [`/scans/${S.crypto.id}`, ['.kpis', 'p.unreported']] },
  'finding-crypto': ['/findings?view=all&kind=crypto', detail, select(F.crypto)],
  repos: ['/repos', ['.title-row', '.list']],
  network: ['/network', ['.title-row', '.note']],
  users: ['/users?open=new', ['.title-row', '.shared', '.side header', '.side form'], (p) => p.locator('#acc-name').fill('burak'), ['.side header', '.side form']],
  'account-token': ['/account', ['.tokens'], async (p) => {
    await p.locator('#token-new').click()
    await p.locator('#token-name').fill('nightly-report')
    await p.getByLabel('It may only read').check()
  }],
  log: ['/log', ['.title-row', '.log-filters', '.list tbody tr:nth-child(12)'], null, ['.title-row', '.log-filters', '.list tbody tr:nth-child(6)']],
  // the menu open, which the browser then keeps: so the last shot. 850 high, or the last entry is under the scroll
  integrations: ['/integrations', null, async (p) => {
    if (p.viewportSize().width < 700) return
    await p.setViewportSize({ width: 1104, height: 850 })
    await p.getByRole('button', { name: 'Open menu' }).click()
  }, ['.title-row', '[aria-labelledby="int-use"]']],
}

// Desktop: 1104 wide, just above the app's 1100 px breakpoint, so the list and the details still sit side by side
// and the crop stays readable on a 768 px tablet. Mobile: the app's own phone layout at 390 wide, at 1.5x for sharp text
// (the pages mark it 1.5x, so it shows at 390 CSS px). [suffix, width, height of an uncropped shot, device scale]
const SIZES = [['', 1104, 800, 1], ['-mobile', 390, 844, 1.5]]
mkdirSync(out, { recursive: true })
const storageState = await request.storageState() // the session's cookie
const enc = await (await browser.newContext()).newPage() // a page without the app's CSP, to encode WebP
for (const scheme of ['dark', 'light']) for (const [suffix, width, height, deviceScaleFactor] of SIZES) {
  const ctx = await browser.newContext({ storageState, viewport: { width, height }, deviceScaleFactor, colorScheme: scheme, reducedMotion: 'reduce' })
  const page = await ctx.newPage()
  for (const name of Object.keys(SHOTS)) { // keys, not entries: entries would run every getter
    if (only.length && !only.includes(name)) continue
    const [route, deskCrop, prepare, phoneCrop] = SHOTS[name]
    const crop = (suffix && phoneCrop) || deskCrop
    await page.setViewportSize({ width, height: crop ? 2400 : height }) // tall: nothing scrolls inside the app
    await page.goto('about:blank') // a hash-only change would keep the last screen's state
    await page.goto(`${base}/app/#${route}`)
    await page.waitForLoadState('networkidle')
    await page.locator('.skel').first().waitFor({ state: 'detached' }).catch(() => {})
    if (prepare) await prepare(page)
    await page.mouse.move(0, 0)
    let clip
    if (crop) {
      const boxes = []
      for (const s of crop) {
        const l = page.locator(s).first()
        await l.waitFor({ state: 'attached', timeout: 10000 }).catch(() => fail(`${name}: ${s} not on the page`))
        const b = await l.boundingBox()
        if (b?.width) boxes.push(b) // hidden in this layout (the phone shows a finding without the list): skip
      }
      if (!boxes.length) fail(`${name}: nothing of ${crop} is visible at ${width}`)
      const top = Math.max(0, Math.min(...boxes.map((b) => b.y)) - 4) // 4, not 16: more would cut the line above in half
      const x = Math.max(0, Math.min(...boxes.map((b) => b.x)) - 16) // no empty page menu or margins
      clip = { x, y: top, width: Math.min(width, Math.max(...boxes.map((b) => b.x + b.width)) + 16) - x, height: Math.min(1300, Math.max(...boxes.map((b) => b.y + b.height)) + 16 - top) }
    }
    const png = await page.screenshot({ clip, animations: 'disabled', caret: 'hide' })
    const file = new URL(`${name}${suffix}-${scheme}.webp`, out)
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
        writeFileSync(file, bytes)
        console.log(`${name}${suffix}-${scheme}.webp ${Math.round(bytes.length / 1024)} KB q${q}${bytes.length > MAX ? ' OVER LIMIT' : ''}`)
        break
      }
    }
  }
  await ctx.close()
}
await browser.close()
