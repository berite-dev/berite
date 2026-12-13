# Berite rules for JavaScript and TypeScript

Opengrep rules that Berite runs on JavaScript and TypeScript code. They cover:

- Node servers: plain `http`, Express, Koa, NestJS, and Next.js route handlers, pages and Server Actions;
- browser code: the DOM, React and Angular.

Rule ids start with `berite.js.`, for example `berite.js.sql-injection`.

## Run the tests

```sh
sh rules/test.sh js
```

Each rule `<name>.yaml` has a test file next to it: `<name>.js`, `.ts` or `.tsx`. A line marked `ruleid:` must be
flagged, and a line marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (the query string, the body, a header) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

Several taint rules have a pattern twin. The taint rule is more precise; the pattern rule finds more cases. It skips
what its taint rule reports, so one bug gives one finding.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-injection | request data in the text of an SQL query | High | High |
| nosql-injection | request data used as a MongoDB-style query, so an operator object (`{"$ne": null}`) gets through | High | Medium |
| command-injection | request data in `child_process` `exec`/`execSync`, or in `spawn` with a shell | High | High |
| code-injection | request data in `eval`, `new Function`, a string timer or `node:vm` | High | High |
| path-traversal | request data in a file path that is opened, written, sent or loaded | High | Medium |
| ssrf | a URL built from request data in an outgoing HTTP request | High | Medium |
| open-redirect | request data as a redirect location | Medium | Medium |
| reflected-xss | request data in `res.send`/`write`/`end` or Koa `ctx.body`, unescaped | High | Medium |
| regex-injection | a regular expression compiled from request data (ReDoS) | Medium | Medium |
| prototype-pollution-input | request data deep-merged, or used as a property path or nested key | High | Medium |
| jwt-decode-unverified | a token from the request read with `jwt.decode()`, without a signature check | Medium | Low |
| dom-xss-sink | browser data (the URL or its Vue Router route, the referrer, `window.name`, a `postMessage`) in `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` or an `innerHTML` property | Medium | Medium |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-string-built | SQL built by joining strings with any non-constant value | Medium | Medium |
| nosql-where | a `$where` clause built from a non-constant string | High | High |
| shell-command-built | an `exec`/`execSync` command built from any non-constant value | Medium | Medium |
| eval-dynamic | `eval`, `new Function` or a string timer on any non-constant value | Medium | Medium |
| vm-run-code | any code run with `node:vm`, which is not a security boundary | Medium | Medium |
| prototype-pollution-merge | a hand-written deep merge or copy that doesn't skip `__proto__`, `constructor` and `prototype` | Medium | Medium |
| jwt-none-algorithm | the `none` algorithm allowed, or a token verified without a key | High | High |
| jwt-hardcoded-secret | a JWT signed or verified with a key written in the source | High | High |
| hardcoded-session-secret | a session or cookie signing secret written in the source | Medium | High |
| insecure-random | `Math.random()` making a token, password, key, nonce or code | Medium | Medium |
| weak-hash | MD5, MD4, MD2 or SHA-1 | Medium | Medium |
| weak-cipher | DES, 3DES, RC2, RC4, Blowfish, ECB mode, or `createCipher` | Medium | High |
| tls-verify-disabled | `rejectUnauthorized: false` or `NODE_TLS_REJECT_UNAUTHORIZED=0` | Medium | High |
| xxe-entity-expansion | XML parsed (libxmljs) with entity substitution, a DTD load or network access switched on | High | High |
| react-dangerously-set-html | `dangerouslySetInnerHTML` with a non-constant value | Medium | Medium |
| angular-bypass-sanitizer | `DomSanitizer.bypassSecurityTrust*` on a non-constant value | Medium | Medium |

## Where request data comes from

The 11 server-side taint rules share one block of sources. It's the same in every rule, between the comments
`--- shared framework sources: …` and `--- end of the shared block ---`. It covers:

- the request URL (`.url`, `.originalUrl`, `.path`) of a request named `req`, `request`, `ctx` or `context`;
- a NestJS parameter bound with `@Query()`, `@Body()`, `@Param()`, `@Headers()` or `@Cookies()`;
- a Next.js route handler's `params`, a page's `searchParams`, and a Server Action's `formData.get(...)`.

After the block, each rule adds the request parts that can reach its dangerous call:

- always `.query` and `.body`;
- depending on the call: `.params`, `.headers`, `.cookies`, Next.js `nextUrl`, `json()` and `formData()`,
  destructured handler parameters (`({ query, body }, res) => …`) and header reads (`req.get('Host')`).

To change the shared block, edit it the same way in all 11 rules, then run the tests.

dom-xss-sink, the browser rule, has its own sources: `location` and its parts, `document.URL`, `document.referrer`,
`window.name`, the data of a `message` listener, and Vue's: the `query`, `params`, `hash` and `fullPath` of the current
route (`this.$route`, `route`, `useRoute()`, `router.currentRoute`) and VueUse's `useUrlSearchParams()`.

## Known limits

- Sources are found by name, so a request object with any other name is missed.
- Vue single-file components (`.vue`): Berite copies their `<script>` blocks out before the scan, so these rules
  check them on the component's own lines; the Vue pack in `rules/vue` reads the templates as text and leaves
  `eval` and browser data written as HTML in the scripts to eval-dynamic and dom-xss-sink, so each is one finding.
- Taint is followed inside one file only.

## Licence

AGPL-3.0, see LICENSE. Write rules from scratch: never copy from semgrep-rules, opengrep-rules or the Semgrep Registry.
