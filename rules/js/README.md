# Berite rule pack, JavaScript/TypeScript

Clean-room Opengrep rules for Node servers (plain `http`, Express, Koa, NestJS, Next.js route handlers, pages and Server
Actions) and browser code (DOM, React, Angular). Each `<name>.yaml` has its test file `<name>.js`, `.ts` or `.tsx`
with `ruleid:` / `ok:` lines. Run `sh rules/test.sh js`. Licence: AGPL-3.0, see LICENSE. Never copy from semgrep-rules,
opengrep-rules or the Semgrep Registry.

The server-side taint rules share one source block, kept the same by hand between the marker comments
`--- shared framework sources ---` and `--- end of the shared block ---` (change it in all 11 rules at once): the
request URL (`.url`, `.originalUrl`, `.path`) of a request named `req`, `request`, `ctx` or `context`, a NestJS
parameter bound with `@Query()`, `@Body()`, `@Param()`, `@Headers()` or `@Cookies()`, a Next.js route handler's
`params`, a page's `searchParams` and a Server Action's `formData.get(...)`. After the block each rule lists the request
parts that can reach its sink: `.query` and `.body` in all of them, and, depending on the sink, `.params`,
`.headers`, `.cookies`, Next.js `nextUrl`, `json()` and `formData()`, destructured handler parameters
(`({ query, body }, res) => …`) and header reads (`req.get('Host')`). Pattern rules flag a risky shape with no source
needed; they have a taint twin where one exists (TP from the taint rule, wider recall from the pattern rule).

| id (`berite.js.…`) | mode | sev / conf | flags |
|---|---|---|---|
| sql-injection | taint | HIGH / HIGH | request data into the text of an SQL query |
| sql-string-built | pattern | MEDIUM / MEDIUM | SQL built by joining strings with any non-constant value |
| nosql-injection | taint | HIGH / MEDIUM | request data used as a MongoDB-style query, so an operator object (`{"$ne": null}`) gets through |
| nosql-where | pattern | HIGH / HIGH | a `$where` clause built from a non-constant string |
| command-injection | taint | HIGH / HIGH | request data into `child_process` `exec`/`execSync`, or `spawn` with a shell |
| shell-command-built | pattern | MEDIUM / MEDIUM | an `exec`/`execSync` command built from any non-constant value |
| code-injection | taint | HIGH / HIGH | request data into `eval`, `new Function`, a string timer or `node:vm` |
| eval-dynamic | pattern | MEDIUM / MEDIUM | `eval`, `new Function` or a string timer on any non-constant value |
| vm-run-code | pattern | MEDIUM / MEDIUM | any code run with `node:vm` (not a security boundary) |
| path-traversal | taint | HIGH / MEDIUM | request data in a file path that is opened, written, sent or loaded |
| ssrf | taint | HIGH / MEDIUM | a request-derived URL in an outgoing HTTP request |
| open-redirect | taint | MEDIUM / MEDIUM | request data as a redirect location |
| reflected-xss | taint | HIGH / MEDIUM | request data into `res.send`/`write`/`end` or Koa `ctx.body`, unescaped |
| regex-injection | taint | MEDIUM / MEDIUM | a regular expression compiled from request data (ReDoS) |
| prototype-pollution-input | taint | HIGH / MEDIUM | request data deep-merged, or used as a property path or nested key |
| prototype-pollution-merge | pattern | MEDIUM / MEDIUM | a hand-written deep merge or copy that doesn't skip `__proto__`, `constructor`, `prototype` |
| jwt-decode-unverified | taint | MEDIUM / LOW | a token from the request read with `jwt.decode()`, without a signature check |
| jwt-none-algorithm | pattern | HIGH / HIGH | the `none` algorithm allowed, or a token verified without a key |
| jwt-hardcoded-secret | pattern | HIGH / HIGH | a JWT signed or verified with a key written in the source |
| hardcoded-session-secret | pattern | MEDIUM / HIGH | a session or cookie signing secret written in the source |
| insecure-random | pattern | MEDIUM / MEDIUM | `Math.random()` making a token, password, key, nonce or code |
| weak-hash | pattern | MEDIUM / MEDIUM | MD5, MD4, MD2 or SHA-1 |
| weak-cipher | pattern | MEDIUM / HIGH | DES, 3DES, RC2, RC4, Blowfish, ECB mode, or `createCipher` |
| tls-verify-disabled | pattern | MEDIUM / HIGH | `rejectUnauthorized: false` or `NODE_TLS_REJECT_UNAUTHORIZED=0` |
| xxe-entity-expansion | pattern | HIGH / HIGH | XML parsed with entity substitution, a DTD load or network access switched on (libxmljs) |
| dom-xss-sink | taint (browser sources) | MEDIUM / MEDIUM | the URL, the referrer, `window.name` or a `postMessage` into `innerHTML`, `outerHTML`, `insertAdjacentHTML` or `document.write` |
| react-dangerously-set-html | pattern | MEDIUM / MEDIUM | `dangerouslySetInnerHTML` with a non-constant value |
| angular-bypass-sanitizer | pattern | MEDIUM / MEDIUM | `DomSanitizer.bypassSecurityTrust*` on a non-constant value |

Known gaps: sources are found by name, so a request object called anything else is missed; there is no rule for Vue
`v-html` yet; taint stays inside one file.
