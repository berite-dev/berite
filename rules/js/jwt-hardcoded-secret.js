// Test cases for berite.js.jwt-hardcoded-secret (opengrep --test). AGPL-3.0, see LICENSE.
const jwt = require('jsonwebtoken')
const { SignJWT } = require('jose')

const privateKey = 'not-a-real-key-' + 'just-a-test-fixture'
// ruleid: berite.js.jwt-hardcoded-secret
const t1 = jwt.sign({ sub: 1 }, 'keyboard cat', { expiresIn: '6h' })
// ruleid: berite.js.jwt-hardcoded-secret
const t2 = jwt.sign(user, privateKey, { algorithm: 'RS256' })
// ruleid: berite.js.jwt-hardcoded-secret
const c = jwt.verify(token, 'keyboard cat')
// ruleid: berite.js.jwt-hardcoded-secret
const t3 = new SignJWT({ sub: 1 }).setProtectedHeader({ alg: 'HS256' }).sign(new TextEncoder().encode('fixture'))
// ruleid: berite.js.jwt-hardcoded-secret
app.use(expressJwt({ secret: 'fixture', algorithms: ['HS256'] }))
// ok: berite.js.jwt-hardcoded-secret
const totp = generateSync({ secret: 'FIXTUREBASE32' })
// ok: berite.js.jwt-hardcoded-secret
const t4 = jwt.sign({ sub: 1 }, process.env.JWT_SECRET, { expiresIn: '6h' })
// ok: berite.js.jwt-hardcoded-secret
const c2 = jwt.verify(token, config.publicKey)
// ok: berite.js.jwt-hardcoded-secret
const bytes = new TextEncoder().encode('hello')
