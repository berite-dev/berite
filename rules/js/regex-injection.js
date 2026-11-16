// Test cases for berite.js.regex-injection (opengrep --test). AGPL-3.0, see LICENSE.
const _ = require('lodash')

app.get('/filter', (req, res) => {
  // ruleid: berite.js.regex-injection
  const re = new RegExp(req.query.pattern, 'i')
  // ruleid: berite.js.regex-injection
  const starts = RegExp('^' + req.query.prefix)
  // ok: berite.js.regex-injection
  const safe = new RegExp(_.escapeRegExp(req.query.term), 'i')
  // ok: berite.js.regex-injection
  const safe2 = new RegExp(req.query.term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
  // ok: berite.js.regex-injection
  const fixed = new RegExp('^[a-z]+$')
  res.json(items.filter((i) => re.test(i) || starts.test(i) || safe.test(i) || safe2.test(i) || fixed.test(i)))
})

// --- D46-04 / BUG-50 shapes (Nest decorators, Next params/searchParams/formData, plain http req.url) ---
http.createServer((req, res) => {
  const q = url.parse(req.url, true).query
  // ruleid: berite.js.regex-injection
  const re = new RegExp(q.pattern)
  res.end(String(re.test('x')))
})
