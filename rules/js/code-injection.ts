// Test cases for berite.js.code-injection (opengrep --test). AGPL-3.0, see LICENSE.
const vm = require('vm')

app.post('/calc', (req, res) => {
  // ruleid: berite.js.code-injection
  const result = eval(req.body.expression)
  // ruleid: berite.js.code-injection
  const f = new Function('a', 'return a + ' + req.query.b)
  // ruleid: berite.js.code-injection
  setTimeout('notify("' + req.query.user + '")', 10)
  // ruleid: berite.js.code-injection
  vm.runInNewContext(req.body.code, {})
  // ruleid: berite.js.code-injection
  const s = new vm.Script(req.body.code)
  // ok: berite.js.code-injection
  setTimeout(() => notify(req.query.user), 10)
  // ok: berite.js.code-injection
  vm.runInNewContext('a + b', { a: 1, b: Number(req.query.b) })
  // ok: berite.js.code-injection
  eval('2 + 2')
  res.json({ result, f, s })
})

// --- D46-04 / BUG-50 shapes (Nest decorators, Next params/searchParams/formData, plain http req.url) ---
@Controller('calc')
export class CalcController {
  @Post()
  run(@Headers('x-expr') expr: string, @Body() body: { code: string }) {
    // ruleid: berite.js.code-injection
    eval(expr)
    // ruleid: berite.js.code-injection
    return new Function(body.code)()
  }
}
