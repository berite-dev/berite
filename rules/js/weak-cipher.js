// Test cases for berite.js.weak-cipher (opengrep --test). AGPL-3.0, see LICENSE.
const crypto = require('crypto')
const CryptoJS = require('crypto-js')

function enc(key, iv, text) {
  // ruleid: berite.js.weak-cipher
  const a = crypto.createCipheriv('des-ede3-cbc', key, iv)
  // ruleid: berite.js.weak-cipher
  const b = crypto.createCipheriv('aes-128-ecb', key, null)
  // ruleid: berite.js.weak-cipher
  const c = crypto.createCipher('aes192', key)
  // ruleid: berite.js.weak-cipher
  const d = CryptoJS.DES.encrypt(text, key)
  // ruleid: berite.js.weak-cipher
  const e = crypto.createDecipheriv('rc4', key, '')
  // ok: berite.js.weak-cipher
  const f = crypto.createCipheriv('aes-256-gcm', key, iv)
  // ok: berite.js.weak-cipher
  const g = CryptoJS.AES.encrypt(text, key)
  return [a, b, c, d, e, f, g]
}
