# Berite rules for Rust

Opengrep rules that Berite runs on Rust code. They cover standard Rust and the common web stacks:

- web frameworks: Axum, Actix Web and Rocket;
- databases: Diesel, SQLx, rusqlite and tokio-postgres;
- HTTP clients: reqwest, ureq and surf.

Rule ids start with `berite.rust.`, for example `berite.rust.sql-injection`.

## Run the tests

```sh
sh rules/test.sh rust
sh rules/rust/timing.sh
```

Each rule `<name>.yaml` has a test file next to it, `<name>.rs`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not. `timing.sh` checks that the shared `format!` regex stays fast (see "Notes for rule writers").

## Two kinds of rules

- A taint rule follows request data (a query, a path segment, a body, a header) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

Several taint rules have a pattern twin. The taint rule is more precise; the pattern rule finds more cases. It skips
what its taint rule reports, so one bug gives one finding.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-injection | request data in Diesel `sql_query` / `sql`, SQLx `query` / `query_as` / `query_scalar` / `raw_sql`, or rusqlite and postgres `execute` / `query*` / `prepare` / `batch_execute` | High | High |
| command-injection | request data as the program of `Command::new`, or as the script of `sh -c` / `cmd /C` | High | High |
| path-traversal | request data in `Path::join`, `PathBuf::push`, `File::open`, `fs::*`, `NamedFile` or `ServeFile` / `ServeDir` | High | High |
| ssrf | request data as the URL of reqwest, ureq, surf or isahc, a `*client` `get` / `post` / …, or hyper `uri` | High | Medium |
| open-redirect | request data in `Redirect::*` or a `Location` header | Medium | High |
| reflected-xss | request data in Axum `Html`, Rocket `RawHtml` or an Actix `text/html` body | High | Medium |
| template-injection | request data as Tera, Handlebars or MiniJinja template source | High | High |
| panic-on-request-input | request data parsed or decoded, then `unwrap` / `expect` | Low | Medium |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-string-built | SQL text built with `format!`, `+` or `concat` in the calls sql-injection checks, or `SELECT … {}` text in any `query*` / `execute*` method, with any value (written as a taint rule with labels) | High | Medium |
| shell-command-built | `sh -c` / `cmd /C` running a string built with `format!`, `+` or `concat` | High | Medium |
| shell-command-variable | `sh -c` / `cmd /C` running a string from a variable or field (tenant or config commands) | Medium | Low |
| tls-verify-disabled | `danger_accept_invalid_certs` / `danger_accept_invalid_hostnames(true)`, a custom rustls verifier, or OpenSSL `SslVerifyMode::NONE` | High | Medium |
| jwt-signature-disabled | jsonwebtoken `insecure_disable_signature_validation` or `dangerous_insecure_decode` | High | Medium |
| jwt-expiry-disabled | `validate_exp = false` or `required_spec_claims.remove("exp")` | Medium | High |
| cors-permissive | `CorsLayer::permissive` / `very_permissive`, Actix `Cors::permissive`, or a mirrored or any origin with credentials | Medium | Medium |
| cookie-insecure | `secure(false)`, `http_only(false)` and their setters | Medium | High |
| hardcoded-secret | a literal key for `EncodingKey` / `DecodingKey::from_secret` or HMAC, or a secret-named constant; the finding's code snippet hides string literals | Medium | Medium |
| weak-hash-secret | MD5 or SHA-1 over a password, token, key or salt | Medium | Medium |
| weak-cipher | DES, 3DES, RC4, RC2, Blowfish or ECB, in RustCrypto or OpenSSL | Medium | High |
| unsafe-transmute | `mem::transmute` or `transmute_copy`, as a spot to review | Low | Low |
| unsafe-raw-parts | `from_raw_parts` with a length not taken from a live buffer, or a `set_len` that grows | Low | Low |

Rule notes:

- path-traversal: `.join` on a `Url` parameter or on a `Url::parse` local is a URL, not a path, so it isn't flagged.
- Code in `#[cfg(test)]` modules and in `#[test]` / `#[tokio::test]` functions is skipped by every pattern rule and by
  every taint rule's dangerous calls.

## Where request data comes from

The taint rules share one block of sources. `gen.py` writes it into each rule between the comments
`>>> shared Rust request sources` and `<<< shared Rust request sources`. It covers:

- Axum and Actix extractors: `Query`, `Path`, `Json`, `Form`, `Multipart`, `TypedHeader` and `Request`, plain or as
  `web::…`, destructured or not;
- Actix `HttpRequest`, `HeaderMap`, `Uri` and `Bytes`;
- a Rocket route's (`#[get]`, `#[rocket::get]`, `#[post]`, …) parameters of type `String`, `&str`, `Option<String>`,
  `Form` or `Json`;
- an `async fn`'s `String` or `Bytes` parameter named `body`, `payload` or `raw_body`, for Axum's raw-body
  extractors (the name decides).

These are not sources:

- an extractor with a number, bool or UUID type argument;
- Rocket's `PathBuf` segment guard, because it refuses `..`;
- a `Bytes` or raw-body parameter of a method with a `self` receiver, such as an HTTP client's
  `send(&self, body: Bytes)`, because handlers are free functions.

### Change the sources

1. Edit `SOURCES` in `rules/rust/gen.py`, never the block inside a rule.
2. Run `python3 rules/rust/gen.py rules/rust`. It rewrites the source block and the test-code exclusion in the rules.
3. Run both test commands above.

## Notes for rule writers

Measured on Opengrep 1.33.1 and 2.0.0.

- Type paths: Opengrep 2 matches a type as written (`web::Bytes`, `&actix_web::HttpRequest`, `uuid::Uuid`), while 1.x
  matched its last segment. So every type regex allows an `a::b::` prefix.
- Macros: expression patterns don't match inside macro arguments, so `danger(x)` inside `println!`, `json!`, `vec!` or
  `format!` is not seen. Taint does flow through `format!` into its result, and a pattern may name `format!`'s own
  arguments.
- `sqlx::query!` is a different node from `sqlx::query` and is never flagged.
- Struct literals can't be patterns, so two rules use a regex for them.
- A `format!` argument with a method call or an index (`owner.into_inner()`, `p["o"]`) turns all of the call's
  arguments into raw tokens. No pattern sees them, and taint stops there. To cover this, the shared sources add a
  `pattern-regex`:
  - the `format!` call, up to its own `)` and two parenthesis levels deep, is a source when its first or last such
    argument starts with a source parameter's name;
  - the names are compared with `metavariable-comparison: str($A) == str($P)`, because a `pattern-regex` capture can
    be compared and a `metavariable-regex` capture can't;
  - stopping at the macro's own `)` keeps later arguments of the enclosing call out, and keeps the regex linear.
    `timing.sh` checks this: a 200 KB file of `format!` calls must scan in under 30 s and report the planted finding.
- sql-string-built has a similar regex for its BUILT and SQL labels.

## Known limits

- Taint is followed inside one file only.

## Licence

AGPL-3.0, see LICENSE. Write rules from scratch: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry or
clippy's lint texts.
