# Berite rules for Scala

Opengrep rules that Berite runs on Scala code (`.scala`, Scala 2 and 3). They cover:

- web frameworks: Play and Akka HTTP or Pekko HTTP;
- databases: Slick plain SQL, Anorm, Doobie and JDBC;
- HTTP clients: Play WS, Akka and Pekko HTTP, sttp, requests-scala, `scala.io.Source` and `java.net.URL`;
- `scala.sys.process`, Java serialization, crypto and TLS settings.

Rule ids start with `berite.scala.`, for example `berite.scala.sql-injection`.

## Run the tests

```sh
sh rules/test.sh scala
```

Each rule `<name>.yaml` has a test file next to it, `<name>.scala`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (a parameter, the body, a header) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

sql-injection has a pattern twin, sql-string-built. The taint rule is more precise; the pattern rule finds more cases.
It skips what its taint rule reports, so one bug gives one finding.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-injection | request data in a Slick or Quill `#$` splice, Anorm `SQL(...)`, Doobie `Fragment.const`, or a JDBC query | High | High |
| command-injection | request data in a command string run with `!`, `!!` or `Process`, as the program of a `Seq`, or as the script of `sh -c` | High | High |
| path-traversal | request data in a file path that is read, written, sent with `sendFile` or `getFromFile`, or deleted | High | Medium |
| ssrf | a URL built from request data in Play WS, Akka or Pekko HTTP, sttp, requests-scala, `Source.fromURL` or `URL` | High | Medium |
| open-redirect | request data at the start of a Play `Redirect`, an Akka `redirect` or a `Location` header | Medium | Medium |
| reflected-xss | request data in Play `Html(...)`, a body sent `.as(HTML)`, or an Akka `text/html` entity | High | Medium |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-string-built | a `#$` splice of a non-constant in `sql"..."`, `sqlu"..."` or `infix"..."`, or Anorm, Doobie or JDBC SQL built with `s"..."` or `+` | Medium | Medium |
| unsafe-deserialization | `ObjectInputStream` without a filter, `XMLDecoder`, `SerializationUtils.deserialize`, Kryo without registration | High | Medium |
| weak-cipher | DES, 3DES, RC2, RC4, Blowfish, ECB, or `"AES"` with no mode | Medium | High |
| insecure-random | `scala.util.Random`, `java.util.Random` or `Math.random` making a token, password, key or code | Medium | Medium |
| tls-verify-disabled | a trust-all `TrustManager`, a `HostnameVerifier` that accepts every host, or a no-op verifier | High | High |
| hardcoded-secret | a literal JWT or HMAC key, or a secret-named value with a secret-looking literal | Medium | Medium |

The pattern rules skip test code: `src/test/`, `test/`, `*Test.scala`, `*Spec.scala` and `*Suite.scala`.

## Where request data comes from

The taint rules share one block of sources and one block of sanitizers. `gen.py` writes them into each rule between
the comments `>>> shared Scala request sources` / `<<< shared Scala request sources` and `>>> shared Scala sanitizers`
/ `<<< shared Scala sanitizers`. The sources are:

- Play: `getQueryString`, `queryString`, `body`, `headers`, `cookies`, `uri`, `path`, `rawQueryString` and `target` of a
  request named `request`, `req` or `rh`;
- Play: the `String`, `Option[String]` and `Seq[String]` parameters of a controller method whose body is an action
  (`def show(id: String) = Action { ... }`, also `Action.async`, a custom `...Action` builder and a body parser);
- Akka HTTP and Pekko HTTP: the values a directive passes to its function (`parameter`, `parameters`, `path` with
  `Segment`, `formField`, `entity(as[...])`, `headerValueByName`, `cookie`, `extractUri`, `fileUpload`, ...).

The clean values are the same as in the Java pack: `toInt`, `toLong`, `toBoolean` and the like, a call named like a
check or a cleaner, a lookup by key, and a value after it was passed to a check that throws.

### Change the sources

1. Edit `SOURCES` or `SANITIZERS` in `rules/scala/gen.py`, never the blocks inside a rule.
2. Run `python3 rules/scala/gen.py rules/scala`.
3. Run the tests.

## Notes for rule writers

- Slick's `sql"..."` binds `$value` safely but splices `#$value` as text. The parser doesn't keep the `#`, so the splice
  rules use a regex that starts at the interpolator and jumps to the first `#$` with `\K`. shortcut: only the first
  splice of a string is checked; upgrade if real code shows a second splice with request data.
- Scala scripts (`.sc`) and sbt builds (`.sbt`) aren't read by Opengrep's Scala parser; the scan lists them as a coverage
  gap.

## Known limits

- Taint is followed inside one file only.
- http4s, ZIO HTTP and Finatra routes are not sources yet.
- A Play request named anything other than `request`, `req` or `rh` is missed.

## Licence

AGPL-3.0, see LICENSE. Write rules from scratch: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry,
Scapegoat, WartRemover, CodeQL or SonarQube.
