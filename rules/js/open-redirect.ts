// Test cases for berite.js.open-redirect (opengrep --test). AGPL-3.0, see LICENSE.
app.get('/redirect', (req, res) => {
  const query = req.query
  const toUrl = query.to
  if (allowed.some((u) => toUrl.includes(u))) {
    // ruleid: berite.js.open-redirect
    res.redirect(toUrl)
  }
  // ruleid: berite.js.open-redirect
  res.redirect(302, req.body.next)
  // ruleid: berite.js.open-redirect
  res.setHeader('Location', req.query.back)
  // ruleid: berite.js.open-redirect
  res.writeHead(301, { Location: req.get('referer') })
  // ok: berite.js.open-redirect
  res.redirect('/login?next=' + encodeURIComponent(req.originalUrl))
  // ok: berite.js.open-redirect
  res.redirect(`/items/${req.params.id}`)
  // ok: berite.js.open-redirect
  res.setHeader('X-Request-Id', req.get('x-request-id'))
  // ok: berite.js.open-redirect
  res.redirect('/')
})

// --- D46-04 / BUG-50 shapes (Nest decorators, Next params/searchParams/formData, plain http req.url) ---
@Controller('auth')
export class AuthController {
  @Get('done')
  done(@Query('next') next: string, @Res() res: Response) {
    // ruleid: berite.js.open-redirect
    res.redirect(next)
  }
}

export default function Page({ searchParams }: { searchParams: { next: string } }) {
  // ruleid: berite.js.open-redirect
  redirect(searchParams.next)
}

export function middleware(request: NextRequest) {
  // ok: berite.js.open-redirect
  return NextResponse.redirect(new URL('/login', request.url))
}

http.createServer((req, res) => {
  const q = url.parse(req.url, true).query
  // ruleid: berite.js.open-redirect
  res.writeHead(302, { Location: q.next })
  res.end()
})

app.get('/go', (req, res) => {
  // ruleid: berite.js.open-redirect
  res.redirect('/' + req.query.next)
  // ruleid: berite.js.open-redirect
  res.redirect(`/${req.query.next}`)
  // ok: berite.js.open-redirect
  res.redirect('/account/' + req.query.tab)
})
