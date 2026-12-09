# Berite rules for Crystal

Opengrep rules that Berite runs on Crystal code: Kemal apps, Lucky and Amber controllers, and plain HTTP::Server
handlers. They cover:

- shell commands (`system`, `Process.run`, backticks), and SQL through crystal-db (PostgreSQL, MySQL, SQLite);
- MD5 and SHA-1 for passwords, `Random` for secrets, and turned-off TLS checks.

Rule ids start with `berite.crystal.`, for example `berite.crystal.command-injection`.

## Run the tests

```sh
sh rules/test.sh crystal
```

Each rule `<name>.yaml` has a test file next to it: `<name>.cr`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (a parameter, a header, the body) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| command-injection | request data in `system`, or as the command `Process.run`, `Process.new` or `Process.exec` runs | High | High |
| sql-injection | request data in the SQL text of `query`, `query_one`, `query_all`, `query_each`, `exec` or `scalar` | High | High |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| shell-interpolation | a request read (`env.params...`, `env.request...`, `params[...]`) written inside a backtick or `%x()` command | High | High |
| weak-hash | `Digest::MD5`, `Digest::SHA1` or `OpenSSL::Digest` MD5/SHA-1 on a password, or in a method named for passwords | Medium | Medium |
| insecure-random | `rand`, `Random.new`, `Random::DEFAULT` or `sample` making a token, session id, key or code | Medium | Medium |
| tls-verify-disabled | `OpenSSL::SSL::VerifyMode::NONE` and `Context::Client.insecure` | Medium | High |

## Where request data comes from

The taint rules share one block of sources. `gen.py` writes it into each rule between the comments
`>>> shared Crystal request sources` and `<<< shared Crystal request sources`. The sources are:

- Kemal's `env.params.query`, `body`, `url`, `json` and `files`;
- the request a client sends: `env.request.headers`, `cookies`, `body`, `query`, `query_params`, `form_params`,
  `resource` and `path`;
- Lucky and Amber params: `params.get(...)`, `params.get?(...)`, `params.nested(...)`, `params[...]`.

A number parsed from a value (`.to_i`, `.to_i64`, `.to_f`) is no longer request text. The block also skips specs
(`spec/`, `*_spec.cr`).

### Change the sources

1. Edit `SOURCES` in `rules/crystal/gen.py`, never the block inside a rule.
2. Run `python3 rules/crystal/gen.py rules/crystal`.
3. Run the tests.

## Known limits

- Taint is followed inside one file only, and through every method a value passes, so text escaped by a helper is
  still flagged.
- Opengrep's Crystal parser has no node for backtick and `%x()` commands, so the taint rules can't see them;
  shell-interpolation only finds request reads written inside the command itself.
- Opengrep parses a named argument called `as` (`db.query_one(sql, as: String)`, the usual crystal-db call) and the
  short block form `&.[key]` only in part. Berite lists each such file as a coverage gap; the rest of the file is
  still checked.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the Crystal standard library, crystal-db, Kemal, Lucky and Amber
documentation and the CWE texts: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry or Ameba.
