// Test cases for berite.js.command-injection (opengrep --test). AGPL-3.0, see LICENSE.
const cp = require('child_process')
const { exec, spawn } = require('node:child_process')

app.get('/ping', (req, res) => {
  // ruleid: berite.js.command-injection
  cp.exec('ping -c 1 ' + req.query.host, (err, out) => res.send(out))
  // ruleid: berite.js.command-injection
  exec(`convert ${req.body.file} out.png`)
  // ruleid: berite.js.command-injection
  cp.spawn('sh', ['-c', 'ls ' + req.params.dir])
  // ruleid: berite.js.command-injection
  spawn(req.query.cmd, { shell: true })
  // ruleid: berite.js.command-injection
  require('child_process').execSync('git log ' + req.query.ref)
  // ok: berite.js.command-injection
  cp.execFile('ping', ['-c', '1', req.query.host])
  // ok: berite.js.command-injection
  spawn('git', ['log', req.query.ref])
  // ok: berite.js.command-injection
  cp.exec('uptime')
  // ok: berite.js.command-injection
  ;/^[a-z]+$/.exec(req.query.host)
})

// --- framework shapes (Nest decorators, Next params/searchParams/formData, plain http req.url) ---
@Controller('tools')
export class ToolsController {
  @Get('ping')
  ping(@Query('host') host: string) {
    // ruleid: berite.js.command-injection
    exec('ping -c1 ' + host)
  }
  @Get('safe')
  safe(@Query('host') host: string) {
    // ok: berite.js.command-injection
    spawn('ping', ['-c1', host])
  }
}

http.createServer((req, res) => {
  const file = new URL(req.url, 'http://x').searchParams.get('file')
  // ruleid: berite.js.command-injection
  exec('convert ' + file + ' out.png')
})

export async function convert(formData: FormData) {
  'use server'
  // ruleid: berite.js.command-injection
  exec('convert ' + formData.get('name'))
}

// promisified exec and shelljs
const execAsync = promisify(exec)
const shell = require('shelljs')
app.get('/ping2', async (req, res) => {
  // ruleid: berite.js.command-injection
  await execAsync('ping -c1 ' + req.query.host)
  // ruleid: berite.js.command-injection
  shell.exec('ping -c1 ' + req.query.host)
  // ok: berite.js.command-injection
  await execAsync('uptime')
})
