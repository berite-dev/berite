// Test cases for berite.js.path-traversal (opengrep --test). AGPL-3.0, see LICENSE.
const fs = require('fs')
const path = require('path')
const { readFile } = require('fs/promises')

app.get('/ftp/:file', (req, res) => {
  const file = req.params.file
  // ruleid: berite.js.path-traversal
  res.sendFile(path.resolve('ftp/', file))
  // ruleid: berite.js.path-traversal
  fs.readFile(path.join(__dirname, 'uploads', req.query.name), (e, d) => res.send(d))
  // ruleid: berite.js.path-traversal
  fs.promises.writeFile('/srv/data/' + req.body.name, req.body.content)
  // ruleid: berite.js.path-traversal
  readFile(`./templates/${req.query.t}.html`)
  // ruleid: berite.js.path-traversal
  require('./plugins/' + req.query.plugin)
  // ok: berite.js.path-traversal
  res.sendFile(file, { root: path.join(__dirname, 'ftp') })
  // ok: berite.js.path-traversal
  fs.readFile(path.join('uploads', path.basename(req.query.name)), () => {})
  // ok: berite.js.path-traversal
  fs.readFileSync('config.json')
})

// a guard visible at the sink
app.get('/keys/:file', ({ params }, res, next) => {
  const file = params.file
  if (!file.includes('/')) {
    // ok: berite.js.path-traversal
    res.sendFile(path.resolve('keys/', file))
  } else {
    next(new Error('no slashes'))
  }
})

// a guard that doesn't enclose the sink. (Juice Shop's Poison Null Byte, a guard in the caller and the sink in a
// helper, needs --taint-intrafile, which `scan --test` doesn't pass; the benchmark covers it: fileServer.ts.)
app.get('/ftp2/:file', ({ params }, res) => {
  const file = params.file
  let plain = false
  if (!file.includes('/')) {
    plain = true
  }
  // ruleid: berite.js.path-traversal
  res.sendFile(path.resolve('ftp/', file))
})

app.get('/early', (req, res) => {
  const name = req.query.name
  if (name.includes('..') || name.includes('/')) {
    return res.status(403).end()
  }
  // ok: berite.js.path-traversal
  fs.readFile('docs/' + name, () => {})
})

app.get('/early-other-char', (req, res, next) => {
  const name = req.query.name
  if (name.includes(':')) return next(new Error('no'))
  // ruleid: berite.js.path-traversal
  fs.readFile('docs/' + name, () => {})
})

app.use('/infra', (req, res) => {
  const filePath = path.resolve('infra', path.normalize(req.path))
  if (!filePath.startsWith(path.resolve('infra'))) {
    return res.status(403).end()
  }
  // ok: berite.js.path-traversal
  fs.readFile(filePath, 'utf8', () => {})
})

const ALLOWED_REPORTS = ['a.pdf', 'b.pdf']
app.get('/report', (req, res) => {
  const name = req.query.name
  if (ALLOWED_REPORTS.includes(name)) {
    // ok: berite.js.path-traversal
    res.sendFile(path.resolve('reports', name))
  }
})

app.post('/fix', (req, res) => {
  const key = req.body.key
  const fixData = readFixes(key)
  if (fixData.fixes.length === 0) {
    res.status(404).end()
  } else {
    // ok: berite.js.path-traversal
    fs.readFileSync('./fixes/' + key + '.yml', 'utf8')
  }
})

app.post('/avatar', (req, res) => {
  const url = req.body.imageUrl
  const ext = ['jpg', 'png', 'gif'].includes(url.split('.').pop()) ? url.split('.').pop() : 'jpg'
  // ok: berite.js.path-traversal
  fs.createWriteStream(`uploads/${req.user.id}.${ext}`)
})

app.post('/joined', (req, res) => {
  const key = req.body.key
  const p = path.join('a', key)
  if (!p) { return }
  // ruleid: berite.js.path-traversal
  fs.readFileSync('./data/' + key)
})

// --- D46-04 / BUG-50 shapes (Nest decorators, Next params/searchParams/formData, plain http req.url) ---
@Controller('files')
export class FilesController {
  @Get(':name')
  get(@Param('name') name: string) {
    // ruleid: berite.js.path-traversal
    return fs.readFileSync('/srv/files/' + name)
  }
}

http.createServer((req, res) => {
  // ruleid: berite.js.path-traversal
  fs.createReadStream('./public' + req.url).pipe(res)
})
