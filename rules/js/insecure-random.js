// Test cases for berite.js.insecure-random (opengrep --test). AGPL-3.0, see LICENSE.
// ruleid: berite.js.insecure-random
const resetToken = Math.random().toString(36).slice(2)
// ruleid: berite.js.insecure-random
user.apiKey = Math.floor(Math.random() * 1e16).toString(16)
// ruleid: berite.js.insecure-random
const session = { id: 1, csrfToken: String(Math.random()) }

function generateCouponCode () {
  // ruleid: berite.js.insecure-random
  return 'C-' + Math.floor(Math.random() * 100000)
}

// ok: berite.js.insecure-random
const jitter = Math.random() * 100
// ok: berite.js.insecure-random
const color = colors[Math.floor(Math.random() * colors.length)]
// ok: berite.js.insecure-random
const token = require('crypto').randomBytes(32).toString('hex')
