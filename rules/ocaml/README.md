# Berite rules for OCaml

Opengrep rules that Berite runs on OCaml code: Dream, Opium and Cohttp servers. They cover:

- shell commands and `Marshal` on request data, and SQL text built with `^` or `Printf.sprintf` (sqlite3,
  postgresql, mysql, Caqti);
- MD5 and SHA-1 for passwords and the `Random` module for secrets.

Rule ids start with `berite.ocaml.`, for example `berite.ocaml.command-injection`.

## Run the tests

```sh
sh rules/test.sh ocaml
```

Each rule `<name>.yaml` has a test file next to it: `<name>.ml`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

- A request rule finds request data (a parameter, a header, the body) in a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

Opengrep's taint mode follows only functions written as `let f = fun ...`, not the usual `let f request = ...`, so the
OCaml request rules are pattern rules: they find a request value used in place, or bound first by `let ... in`,
`match ... with Some x`, `match ... with Ok x` or `>>= fun x ->`.

### Request rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| command-injection | request data in `Sys.command`, `Unix.system`, `Unix.open_process*`, `Unix.exec*` or `Unix.create_process` | High | Medium |
| unsafe-deserialization | request data read with `Marshal.from_string`, `from_bytes`, `from_channel` or `input_value` | High | Medium |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-string-built | SQL text built with `^`, `Printf.sprintf`, `Format.asprintf` or `String.concat` and passed to a query call | High | Medium |
| weak-hash | `Digest` (MD5), Digestif MD5/SHA-1, Cryptokit MD5/SHA-1 or `Sha1` on a password, or in a function named for passwords | Medium | Medium |
| insecure-random | the standard `Random` module making a token, session id, key or code | Medium | Medium |

## Where request data comes from

`gen.py` writes the request matching into each request rule between the comments `>>> shared OCaml request data` and
`<<< shared OCaml request data`. The sources are:

- Dream: `Dream.query`, `queries`, `all_queries`, `param`, `header`, `headers`, `cookie`, `body`, `form` and `target`;
- Opium: `Request.query`, `Request.header`, `Request.urlencoded`, `Request.to_plain_text` and `Router.param`;
- Cohttp: `Uri.get_query_param` and `Cohttp_lwt.Body.to_string`.

A value passed through `Filename.quote`, `Filename.quote_command` or a number parser (`int_of_string`) is no longer
request text. The block also skips `test/` and `tests/`.

### Change the sources

1. Edit `SOURCES` (or a rule's `SINKS`) in `rules/ocaml/gen.py`, never the block inside a rule.
2. Run `python3 rules/ocaml/gen.py rules/ocaml`.
3. Run the tests.

## Known limits

- A request value is followed through one binding only: `let x = Dream.param r "x" in let y = "ls " ^ x in
  Sys.command y` is not flagged.
- Dream templates (`.eml.ml`) mix HTML into OCaml, so Opengrep parses them only in part; Berite lists each as a
  coverage gap.
- There is no TLS rule: the OCaml TLS libraries check certificates through an authenticator object, which a pattern
  can't judge.
- weak-hash skips tests and breach checks (files named like `hibp` or `pwned`), which send a SHA-1 of the password by
  design.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the OCaml standard library, Unix, Dream, Opium, Cohttp, sqlite3,
postgresql-ocaml, Caqti, Digestif and Cryptokit documentation and the CWE texts: never copy from semgrep-rules,
opengrep-rules or the Semgrep Registry.
