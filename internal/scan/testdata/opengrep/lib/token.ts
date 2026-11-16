// Fixture for the Opengrep adapter tests (D46). Not run anywhere.
import jwt from 'jsonwebtoken'

export function resetLink (user: { id: number }) {
  const resetToken = Math.random().toString(36).slice(2)
  return `/reset?u=${user.id}&t=${resetToken}`
}

export function whoAmI (req: { headers: { authorization: string } }) {
  const claims: any = jwt.decode(req.headers.authorization)
  return claims?.sub
}
