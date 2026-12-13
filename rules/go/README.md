# Berite rules for Go

Opengrep rules that Berite runs on Go code. They cover:

- net/http: the `*http.Request` getters and fields, `http.ResponseWriter`, `http.Redirect`, `http.ServeFile`,
  `http.Cookie`, the HTTP client;
- gin, echo, fiber, chi, gorilla/mux and httprouter: their request getters, path parameters and `Bind` methods,
  responses, redirects and file responses;
- the standard library and common packages: `database/sql`, sqlx, pgx, GORM, `os/exec`, `os` and `ioutil` file calls,
  `html/template` and `text/template`, `crypto/*`, `math/rand`, `crypto/tls`, `net/http/pprof`, go-ldap, golang-jwt.

Rule ids start with `berite.go.`, for example `berite.go.sql-injection`.

gosec runs on the same code. When it and one of these rules report the same problem on the same line, Berite shows
one finding with both as sources (see the merge rule in `docs/use/findings.md`).

## Run the tests

```sh
sh rules/test.sh go
```

Each rule `<name>.yaml` has a test file next to it: `<name>.go`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not. Every test file starts with `//go:build ignore`, so `go build ./...` and `go vet ./...` skip it.

## Two kinds of rules

- A taint rule follows request data (the query string, a form value, the body, a header, a cookie, a path parameter)
  to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

`sql-injection` and `command-injection` have a pattern twin. The taint rule is more precise; the pattern rule finds
more cases, also across files, and skips what its taint rule reports, so one bug gives one finding.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-injection | request data in SQL text (`database/sql`, sqlx, pgx, GORM `Raw`, `Exec`, `Where`, `Order`) | High | High |
| command-injection | request data as the program `os/exec` runs, or as a `sh -c` script | High | High |
| path-traversal | request data in a file path that is opened, written, deleted or served (`os`, `ioutil`, `http.ServeFile`, gin, echo, fiber) | High | Medium |
| ssrf | a URL or host from request data in `http.Get`, `http.NewRequest`, an `http.Client` or `net.Dial` | High | Medium |
| open-redirect | request data as a redirect target or `Location` header | Medium | Medium |
| reflected-xss | request data written to the response without escaping (`Write`, `fmt.Fprint*`, echo `HTML`, gin `Data` as HTML) | High | Medium |
| template-injection | request data parsed as a template (`template.New(...).Parse`) | High | High |
| html-cast-input | request data converted to `template.HTML`, `JS`, `URL`, `HTMLAttr`, `CSS`, `JSStr` or `Srcset` | High | High |
| ldap-injection | request data in a go-ldap search filter or base DN | High | High |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-string-built | SQL built with `fmt.Sprintf` or `+` and run, where the joined value is a plain value not named like a column or table | Medium | Low |
| shell-command-built | a `sh -c` (bash, cmd, PowerShell) script built from a value that is not a fixed string | Medium | Medium |
| text-template-html | an HTTP response rendered with `text/template`, which does not escape HTML | Medium | High |
| weak-hash | MD5 or SHA-1 (`crypto/md5`, `crypto/sha1`), not inside HMAC | Medium | Low |
| weak-cipher | DES, 3DES, RC4, Blowfish, CAST5, TEA or XTEA | Medium | High |
| insecure-random | a token, password, key, salt or one-time code made with `math/rand` | Medium | Medium |
| tls-verify-disabled | `InsecureSkipVerify: true` | Medium | High |
| jwt-verify-disabled | golang-jwt `ParseUnverified`, or the `none` algorithm allowed | High | Medium |
| hardcoded-secret | a JWT signing key as `[]byte("...")`, or a constant, variable or field named like a secret with a literal value | High | Medium |
| cookie-insecure | an `http.Cookie` with `Secure` or `HttpOnly` false, a session or token cookie without HttpOnly, gin `SetCookie` with them false | Medium | Medium |
| pprof-exposed | `import _ "net/http/pprof"`, which adds the profiling pages to the default mux | Medium | Medium |

## Where request data comes from

The taint rules share one block of sources and one block of sanitizers. `gen.py` writes both into every taint rule
between the `>>> shared Go` and `<<< shared Go` comments; edit them in `gen.py`, then run
`python3 rules/go/gen.py rules/go` and the tests. The sources are:

- what the client sets on an `*http.Request` (`FormValue`, `PostFormValue`, `FormFile`, `Cookie`, `Referer`,
  `UserAgent`, `PathValue`, and the `Form`, `PostForm`, `Body`, `Header`, `URL` and `Host` fields);
- gin's `*gin.Context` getters (`Query`, `Param`, `PostForm`, `GetHeader`, `Cookie`, `GetRawData` and their variants),
  echo's `echo.Context` getters (`QueryParam`, `Param`, `FormValue`, `Cookie`), fiber's `*fiber.Ctx` getters, and the
  `*http.Request` behind gin's `c.Request` and echo's `c.Request()`;
- chi's `URLParam`, gorilla/mux's `Vars` and httprouter's `Params.ByName`;
- a struct filled from the request: gin's `Bind*` and `ShouldBind*`, echo's `Bind`, fiber's `BodyParser`, and
  `json.NewDecoder(r.Body).Decode(&v)`.

Values are matched by their declared type (`r *http.Request`, `c *gin.Context`, `c echo.Context`), so a handler must
declare its parameters with those types. Only what a getter returns is request data, not its arguments: `c.Query("id")`
is a source, and the `db.Query` sink doesn't report the getter itself.

The shared sanitizers: `strconv.Atoi` and the other number and boolean parsers, `uuid.Parse`, `net.ParseIP`, `len`,
and calls named like a check or an escaper (`html.EscapeString`, `url.QueryEscape`, `ldap.EscapeFilter`,
`isValidName`). `filepath.Clean` is not one: it keeps a leading `../`.

Test code (`_test.go` files, `testdata/`, folders whose name ends in `test`), `vendor/` and examples are left out of the
taint rules.

## Known limits

- Taint is followed inside one file only. A handler in one file that passes request data to a query helper in another
  is not followed; `sql-string-built` and `shell-command-built` still flag the helper.
- A value whose type Opengrep can't see (a request stored in a struct field, then read) is not a source.
- `weak-hash` flags every MD5 and SHA-1 call outside HMAC, also for checksums and cache keys; that is why its
  confidence is Low.
- `cookie-insecure` flags a cookie without HttpOnly only when its name is a fixed string that names a session, token
  or login; a helper that sets cookies by a name passed in is not flagged.
- `encoding/xml` never loads external entities, so there is no XXE rule; Go has no `eval`.
- Opengrep's minified-file check can skip a Go file with very long lines; Berite lists it as a `code` gap.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the Go standard library docs, the gin, echo, fiber, chi, sqlx, GORM,
go-ldap and golang-jwt docs, and the CWE texts: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry or
gosec.
