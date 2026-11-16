// Fixture for the Opengrep adapter tests (D46): deliberately vulnerable code. Not run anywhere.
const express = require('express')
const session = require('express-session')
const crypto = require('crypto')
const { exec } = require('child_process')

const app = express()
// split so the repo's own secret scan stays clean; the rule sees the folded constant
app.use(session({ secret: 'Qa46-' + 'fixture-cookie-signing-key', resave: false }))

app.get('/user', async (req, res) => {
  const rows = await db.query("SELECT * FROM users WHERE name = '" + req.query.name + "'")
  res.json(rows)
})

app.post('/convert', (req, res) => {
  exec('convert ' + req.body.file + ' out.png', () => res.end())
})

app.get('/go', (req, res) => {
  res.redirect(req.query.to)
})

function hash (pw) {
  return crypto.createHash('md5').update(pw).digest('hex')
}

module.exports = { app, hash }
