// Test cases for berite.js.ssrf (opengrep --test). AGPL-3.0, see LICENSE.
const axios = require('axios')
const http = require('http')

app.post('/profile/image/url', async (req, res) => {
  const url = req.body.imageUrl
  // ruleid: berite.js.ssrf
  const response = await fetch(url)
  // ruleid: berite.js.ssrf
  await axios.get(req.query.target)
  // ruleid: berite.js.ssrf
  http.get({ host: req.query.host, path: '/' }, (r) => r.resume())
  // ruleid: berite.js.ssrf
  await axios(`${req.body.base}/status`)
  // ok: berite.js.ssrf
  await fetch('https://api.example.com/users/' + req.params.id)
  // ok: berite.js.ssrf
  await axios.get(`/api/items/${req.params.id}`)
  // ok: berite.js.ssrf
  await fetch('https://api.example.com/search?q=' + encodeURIComponent(req.query.q))
  // ok: berite.js.ssrf
  const v = cache.get(req.query.key)
  res.json({ ok: response.ok, v })
})

export async function GET(request) {
  const target = request.nextUrl.searchParams.get('url')
  // ruleid: berite.js.ssrf
  return fetch(target)
}

// --- D46-04 / BUG-50 shapes (Nest decorators, Next params/searchParams/formData, plain http req.url) ---
@Controller('fetch')
export class FetchController {
  constructor(private readonly http: HttpService) {}
  @Get()
  get(@Query('url') target: string) {
    // ruleid: berite.js.ssrf
    return fetch(target)
  }
}

export async function middleware(request) {
  // ok: berite.js.ssrf
  return fetch(new URL('/api/health', request.url))
}

// D46-07 sinks
app.get('/proxy2', async (req, res) => {
  // ruleid: berite.js.ssrf
  const r = await superagent(req.query.url)
  // ok: berite.js.ssrf
  const s = await superagent('https://api.example.com/x')
  res.send(r.text + s.text)
})

// a header read is a source on a handler's request parameter (Express, Koa, a method, an expression-bodied arrow)
app.get('/hook', (request, response) => {
  // ruleid: berite.js.ssrf
  fetch(request.get('x-callback-url')).then(() => response.end())
})
router.get('/hook2', async (ctx) => {
  // ruleid: berite.js.ssrf
  ctx.body = await got(ctx.request.header('x-target'))
})
class HookController {
  handle(req, res) {
    // ruleid: berite.js.ssrf
    return axios.post(req.header('x-url'), {})
  }
}
// ruleid: berite.js.ssrf
app.get('/hook3', (req, res) => fetch(req.get('x-url')))

// --- negative: a Playwright spec, where request is the APIRequestContext fixture (an HTTP client), not request data ---
async function fetchPage(request: APIRequestContext, path: string) {
  // ok: berite.js.ssrf
  return request.get(path)
}
for (const path of PAGES) {
  test(`page ${path}`, async ({ request }) => {
    // ok: berite.js.ssrf
    const res = await request.get(path)
    // ok: berite.js.ssrf
    await request.post(path, { data: { q: 1 } })
    // ok: berite.js.ssrf
    await request.fetch(path, { method: 'PUT' })
    // ok: berite.js.ssrf
    await request.get(res.headers()['location'])
    expect((await fetchPage(request, path)).ok()).toBe(true)
  })
}
test('context and page requests', async ({ context, page }) => {
  // ok: berite.js.ssrf
  const r = await context.request.get(PAGES[0])
  // ok: berite.js.ssrf
  await page.request.get(r.url())
})
