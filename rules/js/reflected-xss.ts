// Test cases for berite.js.reflected-xss (opengrep --test). AGPL-3.0, see LICENSE.
const escapeHtml = require('escape-html')

app.get('/search', (req, res) => {
  const q = req.query.q
  // ruleid: berite.js.reflected-xss
  res.send('<h1>Results for ' + q + '</h1>')
  // ruleid: berite.js.reflected-xss
  res.status(404).send(`No page ${req.path}`)
  // ruleid: berite.js.reflected-xss
  res.write(req.body.comment)
  // ok: berite.js.reflected-xss
  res.send('<h1>Results for ' + escapeHtml(q) + '</h1>')
  // ok: berite.js.reflected-xss
  res.json({ q })
  // ok: berite.js.reflected-xss
  res.send('ok')
  // ok: berite.js.reflected-xss
  res.status(200).send({ data: req.body.data })
  // ok: berite.js.reflected-xss
  res.write(`data: ${JSON.stringify({ text: req.body.text })}\n\n`)
})

router.get('/hello', (ctx) => {
  // ruleid: berite.js.reflected-xss
  ctx.body = `<p>Hello ${ctx.query.name}</p>`
})

// --- D46-04 / BUG-50 shapes (Nest decorators, Next params/searchParams/formData, plain http req.url) ---
http.createServer((req, res) => {
  const name = new URL(req.url, 'http://x').searchParams.get('name')
  // ruleid: berite.js.reflected-xss
  res.end('<h1>Hello ' + name + '</h1>')
})

// BUG-51: the body is file or DB content, not the request value
app.get('/doc', async (req, res) => {
  // ok: berite.js.reflected-xss
  res.send(await fsp.readFile(path.join(DOCS, path.basename(req.query.name))))
  // ok: berite.js.reflected-xss
  res.end(JSON.stringify((await db.query('SELECT * FROM t WHERE a = $1', [req.query.a])).rows))
})
