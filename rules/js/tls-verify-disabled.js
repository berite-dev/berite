// Test cases for berite.js.tls-verify-disabled (opengrep --test). AGPL-3.0, see LICENSE.
const https = require('https')

// ruleid: berite.js.tls-verify-disabled
const agent = new https.Agent({ rejectUnauthorized: false })
// ruleid: berite.js.tls-verify-disabled
const pool = new Pool({ connectionString: url, ssl: { rejectUnauthorized: false } })
// ruleid: berite.js.tls-verify-disabled
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'
// ok: berite.js.tls-verify-disabled
const agent2 = new https.Agent({ rejectUnauthorized: true, ca: caCert })
// ok: berite.js.tls-verify-disabled
const pool2 = new Pool({ connectionString: url, ssl: { ca: caCert } })
