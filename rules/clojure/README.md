# Berite rules for Clojure

Opengrep rules that Berite runs on Clojure code: Ring handlers and the frameworks built on the Ring request map
(Compojure, reitit, Pedestal, Liberator). They cover:

- shell commands (`clojure.java.shell/sh`, babashka.process, `Runtime.exec`), code read with `read-string`,
  `load-string` or `eval`, SQL (clojure.java.jdbc, next.jdbc) and Java serialization;
- MD5 and SHA-1 for passwords, `rand` and `java.util.Random` for secrets, and turned-off TLS checks.

Rule ids start with `berite.clojure.`, for example `berite.clojure.command-injection`.

## Run the tests

```sh
sh rules/test.sh clojure
```

Each rule `<name>.yaml` has a test file next to it: `<name>.clj`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (a parameter, a header, the body) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| command-injection | request data as the program `sh` or babashka.process runs, after `"sh" "-c"`, or in `Runtime.exec` | High | High |
| code-injection | request data read or run as code (`read-string`, `load-string`, `load-reader`, `eval`) | High | High |
| sql-injection | request data in the SQL text of a clojure.java.jdbc or next.jdbc query (the first item of the query vector) | High | High |
| unsafe-deserialization | request data read with `ObjectInputStream` | High | High |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| weak-hash | MD5 or SHA-1 on a password-named value, or in a function named for passwords | Medium | Medium |
| insecure-random | `rand`, `rand-int`, `rand-nth`, `shuffle` or `java.util.Random` making a token, session id, key or code | Medium | Medium |
| tls-verify-disabled | `:insecure? true` (clj-http, http-kit) and `NoopHostnameVerifier` | Medium | High |

## Where request data comes from

The taint rules share one block of sources. `gen.py` writes it into each rule between the comments
`>>> shared Clojure request sources` and `<<< shared Clojure request sources`. The sources are:

- the parts of the Ring request map a client sets: `:params`, `:query-params`, `:form-params`, `:body-params`,
  `:path-params`, `:multipart-params`, `:parameters`, `:body`, `:headers`, `:cookies` and `:query-string`, read as
  `(:params req)`, `(get req :params)`, `(get-in req [:params ...])` or `(-> req :params ...)`;
- the names a Compojure route binds: `(GET "/x/:id" [id] ...)`.

The block also skips test code (`test/`, `*_test.clj`, `*_test.cljc`, `*_test.cljs`).

### Change the sources

1. Edit `SOURCES` in `rules/clojure/gen.py`, never the block inside a rule.
2. Run `python3 rules/clojure/gen.py rules/clojure`.
3. Run the tests.

## Known limits

- Taint is followed inside one file only.
- Parameters taken apart in a handler's argument list (`(defn h [{{:keys [id]} :params}] ...)`) are not sources.
- clojure.java.shell/sh passes its arguments to the program without a shell, so a request value in a later argument is
  not flagged; it can still be an option the program reads (`--output=...`).
- weak-hash skips test code and breach checks (files named like `hibp` or `pwned`), which send a SHA-1 of the password
  by design.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the Clojure, Ring, clojure.java.jdbc, next.jdbc, clj-http and
babashka documentation and the CWE texts: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry or
clj-kondo.
