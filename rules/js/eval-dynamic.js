// Test cases for berite.js.eval-dynamic (opengrep --test). AGPL-3.0, see LICENSE.
function run(expr, name, body) {
  // ruleid: berite.js.eval-dynamic
  const v = eval(expr)
  // ruleid: berite.js.eval-dynamic
  const g = new Function('x', body)
  // ruleid: berite.js.eval-dynamic
  setTimeout('greet("' + name + '")', 100)
  // ruleid: berite.js.eval-dynamic
  window.eval(`render(${name})`)
  // ok: berite.js.eval-dynamic
  setTimeout(tick, 100)
  // ok: berite.js.eval-dynamic
  setTimeout(() => greet(name), 100)
  // ok: berite.js.eval-dynamic
  const h = new Function('return this')
  // ok: berite.js.eval-dynamic
  eval('1 + ' + '2')
  // ok: berite.js.eval-dynamic
  setInterval(() => { log(`tick ${name}`) }, 1000)
  return [v, g, h]
}

app.get('/captcha', (req, res) => {
  const expression = '1 + ' + Math.floor(Math.random() * 10)
  // ok: berite.js.eval-dynamic
  res.json({ answer: eval(expression) })
})

// request data is code-injection's finding; a value from elsewhere in the same handler is still this rule's
export async function POST(request) {
  const expr = request.nextUrl.searchParams.get('expr')
  const stored = rules.current
  // ok: berite.js.eval-dynamic
  const a = eval(expr)
  // ruleid: berite.js.eval-dynamic
  const b = eval(stored)
}
