# Berite rule pack, Rust (D67)

Clean-room Opengrep rules for std Rust and the common web stacks: Axum, Actix Web and Rocket; Diesel, SQLx, rusqlite and
tokio-postgres; reqwest, ureq and surf. Each `<name>.yaml` has its test file `<name>.rs` with `ruleid:` / `ok:` lines.
Run `rules/test.sh rust`. Licence: AGPL-3.0, see LICENSE. Never copy from semgrep-rules, opengrep-rules, the Semgrep
Registry or clippy's lint texts.

Taint rules share one source block, written by `gen.py` between its marker comments (edit `gen.py`, then run
`python3 rules/rust/gen.py rules/rust`): Axum/Actix extractors (`Query`, `Path`, `Json`, `Form`, `Multipart`,
`TypedHeader`, `Request`, plain or as `web::…`, destructured or not; a numeric, bool or UUID type argument is not a
source), Actix `HttpRequest`, `HeaderMap`, `Uri`, `Bytes`, and the `String`/`&str`/`Option<String>`/`Form`/`Json`
parameters of a Rocket route (`#[get]`, `#[rocket::get]`, `#[post]`, …), and an `async fn`'s `String`/`Bytes` parameter
named `body`, `payload` or `raw_body` (Axum's raw-body extractors; the name decides). Rocket's `PathBuf` segment guard is not a source: it refuses `..`. A `Bytes` or raw-body parameter of a method (a `self` receiver, e.g. an HTTP client's `send(&self, body: Bytes)`) is not a source: handlers are free functions (D68 lows).
A type may be written with its path (`web::Bytes`, `&actix_web::HttpRequest`, `uuid::Uuid`): Opengrep 2 binds a type
as written, 1.x bound its last segment, so every type regex allows a `a::b::` prefix (D68).
`gen.py` also writes the test-code exclusion of the pattern rules and of every taint rule's sinks (`#[cfg(test)]` modules,
`#[test]`/`#[tokio::test]` functions). `path-traversal`: `.join` on a `Url` parameter or a `Url::parse` local is a URL, not a path.

| id (`berite.rust.…`) | mode | sev / conf | flags |
|---|---|---|---|
| sql-injection | taint | HIGH / HIGH | request data into Diesel `sql_query`/`sql`, SQLx `query`/`query_as`/`query_scalar`/`raw_sql`, rusqlite/postgres `execute`/`query*`/`prepare`/`batch_execute` |
| sql-string-built | taint (labels) | HIGH / MEDIUM | `format!`/`+`/`concat` SQL text into those APIs, or `SELECT … {}` text into any `query*`/`execute*` method |
| command-injection | taint | HIGH / HIGH | request data as the program of `Command::new`, or as the script of `sh -c` / `cmd /C` |
| shell-command-built | pattern | HIGH / MEDIUM | `sh -c` / `cmd /C` running a `format!`/`+`/`concat`-built string |
| shell-command-variable | pattern | MEDIUM / LOW | `sh -c` / `cmd /C` running a string from a variable or field (tenant/config commands) |
| path-traversal | taint | HIGH / HIGH | request data into `Path::join`, `PathBuf::push`, `File::open`, `fs::*`, `NamedFile`, `ServeFile`/`ServeDir` |
| ssrf | taint | HIGH / MEDIUM | request data as the URL of reqwest/ureq/surf/isahc, a `*client` `get`/`post`/…, hyper `uri` |
| open-redirect | taint | MEDIUM / HIGH | request data into `Redirect::*` or a `Location` header |
| reflected-xss | taint | HIGH / MEDIUM | request data into Axum `Html`, Rocket `RawHtml`, an Actix `text/html` body |
| template-injection | taint | HIGH / HIGH | request data as Tera/Handlebars/MiniJinja template source |
| panic-on-request-input | taint | LOW / MEDIUM | request data parsed or decoded, then `unwrap`/`expect` |
| tls-verify-disabled | pattern | HIGH / MEDIUM | `danger_accept_invalid_certs/hostnames(true)`, rustls custom verifier, OpenSSL `SslVerifyMode::NONE` |
| jwt-signature-disabled | pattern | HIGH / MEDIUM | jsonwebtoken `insecure_disable_signature_validation`, `dangerous_insecure_decode` |
| jwt-expiry-disabled | pattern | MEDIUM / HIGH | `validate_exp = false`, `required_spec_claims.remove("exp")` |
| cors-permissive | pattern | MEDIUM / MEDIUM | `CorsLayer::permissive/very_permissive`, Actix `Cors::permissive`, mirrored or any origin with credentials |
| cookie-insecure | pattern | MEDIUM / HIGH | `secure(false)`, `http_only(false)` and their setters |
| hardcoded-secret | pattern | MEDIUM / MEDIUM | literal keys for `EncodingKey`/`DecodingKey::from_secret`/HMAC, secret-named consts (CWE-798: D43 redaction) |
| weak-hash-secret | pattern | MEDIUM / MEDIUM | MD5/SHA-1 over a password, token, key or salt |
| weak-cipher | pattern | MEDIUM / HIGH | DES, 3DES, RC4, RC2, Blowfish, ECB (RustCrypto, OpenSSL) |
| unsafe-transmute | pattern | LOW / LOW | `mem::transmute`, `transmute_copy`: a review spot |
| unsafe-raw-parts | pattern | LOW / LOW | `from_raw_parts` with a length not taken from a live buffer, `set_len` that grows |

Measured on Opengrep 1.33.1 and again on the pinned 2.0.0 (notes: backend decisions D67, D68): expression patterns don't match inside macro
arguments (`danger(x)` in `println!`, `json!`, `vec!` or `format!` is not seen), but taint flows through `format!` into
its result and a pattern may name `format!`'s own arguments; `sqlx::query!` is a different node from `sqlx::query` and is
never flagged. Struct literals can't be patterns (two rules use a regex for them). Taint stays inside one file.

A `format!` argument with a method call or an index (`owner.into_inner()`, `p["o"]`) leaves all its arguments as raw
tokens: no pattern sees them, so taint stops there (QA-D67-01). The shared sources add a `pattern-regex` for it: the
`format!` call (up to its own `)`, two paren levels deep) is a source when its first or last such argument starts with a
source parameter's name (`metavariable-comparison: str($A) == str($P)`; a capture of `metavariable-regex` can't be
compared, one of `pattern-regex` can). Stopping at the macro's `)` keeps a later argument of the enclosing call out
(D67-09) and the regex linear (D67-08); `rules/rust/timing.sh` checks the latter (a 200 KB file of `format!` calls in
under 30 s, planted finding reported). sql-string-built has a similar regex for its BUILT and SQL labels.
