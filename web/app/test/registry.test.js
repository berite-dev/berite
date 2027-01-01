// Unit tests of what format.js says about a registry's image (scan.registry and its errors).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { bytes, errorText, registryFacts, shortDigest } from '../src/format.js'

test('registryFacts lists what is known only: no 0, no dash, no field it does not know', () => {
  for (const none of [null, undefined, {}, { size: 0, tag: '', signed_by: 'x' }]) assert.deepEqual(registryFacts(none), [])
  const digest = `sha256:${'a1'.repeat(32)}`
  assert.deepEqual(registryFacts({ size: 1610612736, digest, platform: 'linux/\u202eamd64', message: 'x', same_as: 3 }),
    [['Digest', 'a1a1a1a1a1a1', digest], ['Platform', 'linux/\\u{202E}amd64'], ['Size', '1.5\u00a0GiB compressed']])
  assert.equal(shortDigest(`sha512:${'b2'.repeat(64)}`), 'b2b2b2b2b2b2')
  assert.equal(bytes(1073741823), '1024.0\u00a0MiB')
})

test('a registry image that fails says what to do in the registry, a local one keeps its own words', () => {
  for (const e of ['image_missing', 'image_too_large', 'image_unsupported']) {
    assert.notEqual(errorText(e, 'registry'), errorText(e, 'scan'))
    assert.match(errorText(e, 'registry'), /The next scan /) // it goes on by itself
    assert.match(errorText(e, 'scan'), /scan again|scan a smaller image/)
  }
  assert.match(errorText('image_missing', 'scan'), /this host’s Docker/)
  for (const e of ['registry_auth', 'registry_unreachable', 'registry_cert', 'registry_not_configured', 'timeout']) assert.doesNotMatch(errorText(e, 'registry'), /^The scan failed/)
  assert.match(errorText('a_new_class', 'registry'), /^The scan failed\. The worker log/)
  assert.match(errorText('proxy_not_ready', 'registry'), /80, 3128 or 10250/) // no restart opens these
})
