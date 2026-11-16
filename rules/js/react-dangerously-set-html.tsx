// Test cases for berite.js.react-dangerously-set-html (opengrep --test). AGPL-3.0, see LICENSE.
import DOMPurify from 'dompurify'

export function Comment({ body }: { body: string }) {
  // ruleid: berite.js.react-dangerously-set-html
  return <div dangerouslySetInnerHTML={{ __html: body }} />
}

export function Bio({ user }: { user: { bio: string } }) {
  // ruleid: berite.js.react-dangerously-set-html
  return React.createElement('p', { dangerouslySetInnerHTML: { __html: user.bio } })
}

export function Safe({ body }: { body: string }) {
  // ok: berite.js.react-dangerously-set-html
  const a = <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(body) }} />
  // ok: berite.js.react-dangerously-set-html
  const b = <div dangerouslySetInnerHTML={{ __html: '<br/>' }} />
  // ok: berite.js.react-dangerously-set-html
  return <div>{body}{a}{b}</div>
}
