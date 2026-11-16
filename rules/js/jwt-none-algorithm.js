// Test cases for berite.js.jwt-none-algorithm (opengrep --test). AGPL-3.0, see LICENSE.
const jwt = require('jsonwebtoken')
const { expressjwt } = require('express-jwt')

// ruleid: berite.js.jwt-none-algorithm
const claims = jwt.verify(token, publicKey, { algorithms: ['RS256', 'none'] })
// ruleid: berite.js.jwt-none-algorithm
const unsigned = jwt.sign({ sub: 'admin' }, '', { algorithm: 'none' })
// ruleid: berite.js.jwt-none-algorithm
const any = jwt.verify(token, null)
// ruleid: berite.js.jwt-none-algorithm
app.use(expressjwt({ secret: key, algorithms: ['HS256', 'None'] }))
// ok: berite.js.jwt-none-algorithm
const ok = jwt.verify(token, publicKey, { algorithms: ['RS256'] })
// ok: berite.js.jwt-none-algorithm
app.use(expressjwt({ secret: key, algorithms: ['HS256'] }))
// ok: berite.js.jwt-none-algorithm
const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url')
