// Test cases for berite.js.weak-hash (opengrep --test). AGPL-3.0, see LICENSE.
const crypto = require('crypto')
const CryptoJS = require('crypto-js')
const md5 = require('md5')

// ruleid: berite.js.weak-hash
const hash = (data) => crypto.createHash('md5').update(data).digest('hex')
// ok: berite.js.weak-hash
const sig = crypto.createHmac('sha1', key).update(body).digest('hex')
// ruleid: berite.js.weak-hash
const h2 = CryptoJS.MD5(password).toString()
// ruleid: berite.js.weak-hash
const h3 = md5(password)
// ok: berite.js.weak-hash
const good = crypto.createHash('sha256').update(data).digest('hex')
// ok: berite.js.weak-hash
const pw = crypto.scryptSync(password, salt, 64)

async function checksums (files) {
  for (const f of files) {
    const content = await fs.promises.readFile(f)
    // ok: berite.js.weak-hash
    const sum = crypto.createHash('md5').update(content).digest('hex')
    await fs.promises.writeFile(`${f}.md5`, sum)
  }
}

function login (user, password) {
  const config = fs.readFileSync('config.json')
  // ruleid: berite.js.weak-hash
  return user.hash === crypto.createHash('md5').update(password).digest('hex')
}
