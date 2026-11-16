// Test cases for berite.js.hardcoded-session-secret (opengrep --test). AGPL-3.0, see LICENSE.
const session = require('express-session')
const cookieParser = require('cookie-parser')

// ruleid: berite.js.hardcoded-session-secret
app.use(cookieParser('kekse'))
// ruleid: berite.js.hardcoded-session-secret
app.use(session({ secret: 'keyboard cat', resave: false, saveUninitialized: false }))
// ruleid: berite.js.hardcoded-session-secret
app.use(cookieSession({ name: 's', keys: ['fixture-1', 'fixture-2'] }))
// ruleid: berite.js.hardcoded-session-secret
koa.keys = ['fixture-key']
// ok: berite.js.hardcoded-session-secret
app.use(session({ secret: process.env.SESSION_SECRET, resave: false }))
// ok: berite.js.hardcoded-session-secret
app.use(cookieParser(process.env.COOKIE_SECRET))
// ok: berite.js.hardcoded-session-secret
app.use(cookieParser())
