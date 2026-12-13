# Berite rules for Kotlin

Opengrep rules that Berite runs on Kotlin code (`.kt`, `.kts`, `.ktm`). They cover:

- web frameworks: Ktor, Spring MVC and WebFlux, and the Servlet API;
- databases: JDBC, JPA, Spring JdbcTemplate and R2DBC, and Exposed;
- HTTP clients: `URL`, the Ktor client, RestTemplate, WebClient, OkHttp, Fuel and Jsoup;
- XML parsers, Java serialization, Jackson, crypto and TLS settings.

Rule ids start with `berite.kotlin.`, for example `berite.kotlin.sql-injection`.

## Run the tests

```sh
sh rules/test.sh kotlin
```

Each rule `<name>.yaml` has a test file next to it, `<name>.kt`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (a parameter, the body, a header) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

sql-injection has a pattern twin, sql-string-built. The taint rule is more precise; the pattern rule finds more cases.
It skips what its taint rule reports, so one bug gives one finding.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-injection | request data in the text of a JDBC, JPA, JdbcTemplate, R2DBC or Exposed `exec` query | High | High |
| command-injection | request data in `Runtime.exec`, as the program of `ProcessBuilder`, or as the script of `sh -c` | High | High |
| path-traversal | request data in a file path that is read, written, sent with `respondFile`, listed or deleted | High | Medium |
| ssrf | a URL built from request data in an outgoing HTTP request | High | Medium |
| open-redirect | request data in `respondRedirect`, `sendRedirect`, a `Location` header or a `redirect:` view name | Medium | Medium |
| reflected-xss | request data in Ktor `respondText` as HTML, kotlinx.html `unsafe`, or the Servlet response's writer | High | Medium |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-string-built | SQL text built with a string template or `+` from a non-constant value and run as a query | Medium | Medium |
| xxe | an XML parser or factory made in a function that never turns DTDs or external entities off | High | Medium |
| unsafe-deserialization | `ObjectInputStream` without a filter, `XMLDecoder`, `SerializationUtils.deserialize`, XStream without type permissions, Kryo without registration | High | Medium |
| jackson-default-typing | Jackson default typing open to any class | High | Medium |
| weak-hash-secret | MD5 or SHA-1 over a password, token or key, or a weak Spring password encoder | Medium | Medium |
| weak-cipher | DES, 3DES, RC2, RC4, Blowfish, ECB, or `"AES"` with no mode | Medium | High |
| insecure-random | `kotlin.random.Random`, `java.util.Random`, `Math.random` or a collection's `random()` making a token, password, key or code | Medium | Medium |
| tls-verify-disabled | a trust-all `TrustManager`, a host name verifier that accepts every host, or a trust-all strategy | High | High |
| hardcoded-secret | a literal JWT or HMAC key, or a secret-named property with a secret-looking literal | Medium | Medium |
| cookie-insecure | the Secure or HttpOnly flag set to false on a cookie, a cookie builder or a session cookie serializer | Medium | Medium |

The pattern rules skip test code: `src/test/`, `test/`, `*Test.kt` and `*Tests.kt`.

## Where request data comes from

The taint rules share one block of sources and one block of sanitizers. `gen.py` writes them into each rule between
the comments `>>> shared Kotlin request sources` / `<<< shared Kotlin request sources` and `>>> shared Kotlin
sanitizers` / `<<< shared Kotlin sanitizers`. The sources are:

- Ktor: `call.parameters`, `call.request.queryParameters`, `headers`, `cookies` and `uri`, `call.request.header(...)`,
  `path()`, `queryString()`, and every `call.receive*` (the body);
- a Spring MVC or JAX-RS handler parameter bound with `@RequestParam`, `@PathVariable`, `@RequestBody`,
  `@RequestHeader`, `@CookieValue` and the other binding annotations, unless its type is a number, boolean, date or UUID;
- the getters and properties of a variable declared as `HttpServletRequest`, `ServletRequest`, Spring's `WebRequest`,
  WebFlux's `ServerHttpRequest` or `ServerRequest`, and the Servlet getters of a variable named `req` or `request`.

A value added to a list, map or `StringBuilder` taints it. The clean values are the same as in the Java pack:
`toInt()`, `toLong()`, `toBoolean()` and the like, a call named like a check or a cleaner, a lookup by key, and a value
after it was passed to a check that throws. In ssrf and open-redirect, a value after a fixed `https://host/` or a fixed
path, or the request's own path after a fixed origin, is clean.

### Change the sources

1. Edit `SOURCES` or `SANITIZERS` in `rules/kotlin/gen.py`, never the blocks inside a rule.
2. Run `python3 rules/kotlin/gen.py rules/kotlin`.
3. Run the tests.

## Known limits

- Taint is followed inside one file only.
- Newer Kotlin syntax that Opengrep 2.0.0 can't parse (explicit backing fields, some generic calls, context
  parameters) makes the file a partly checked coverage gap. On the projects we tried, 1 to 6 % of files.
- jackson-default-typing doesn't look at `@JsonTypeInfo` annotations yet.
- xxe doesn't check a factory kept in a property, only one made inside a function.

## Licence

AGPL-3.0, see LICENSE. Write rules from scratch: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry,
detekt, CodeQL or SonarQube.
