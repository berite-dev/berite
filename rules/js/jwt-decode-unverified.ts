// Test cases for berite.js.jwt-decode-unverified (opengrep --test). AGPL-3.0, see LICENSE.
import jwt from 'jsonwebtoken'

export function currentUser(req: any) {
  const token = req.headers.authorization?.replace('Bearer ', '')
  // ruleid: berite.js.jwt-decode-unverified
  const claims: any = jwt.decode(token)
  return claims?.data
}

export function verified(token: string, key: string) {
  jwt.verify(token, key, { algorithms: ['HS256'] })
  // ok: berite.js.jwt-decode-unverified
  const header = jwt.decode(token, { complete: true })
  return header
}

export function other(token: string) {
  // ok: berite.js.jwt-decode-unverified
  return decodeURIComponent(token)
}

// decode for the header (kid/alg), then verify the same token
export function withKid(req: any, keys: any) {
  const token = req.cookies.token
  // ok: berite.js.jwt-decode-unverified
  const decoded: any = jwt.decode(token, { complete: true })
  if (!decoded) return null
  jwt.verify(token, keys[decoded.header.kid], (err: any) => { if (!err) req.user = decoded.payload })
}

// the claims are trusted, verify comes later but on another value
export function late(req: any, key: string) {
  const token = tokenFrom(req)
  // ruleid: berite.js.jwt-decode-unverified
  const claims: any = jwt.decode(token)
  jwt.verify(req.query.other, key)
  return claims.role
}

// a token the server keeps itself, decoded to show the login time
export function lastLogin(store: any, user: any) {
  const t = store.tokenOf(user)
  // ok: berite.js.jwt-decode-unverified
  return jwt.decode(t, { json: true })?.iat
}

// a Playwright spec: request is the APIRequestContext fixture, so loginToken(request) is not request data
test('token claims', async ({ request }) => {
  const t = await loginToken(request)
  // ok: berite.js.jwt-decode-unverified
  expect(jwt.decode(t)).toBeTruthy()
})
