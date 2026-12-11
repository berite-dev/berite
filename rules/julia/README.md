# Berite rules for Julia

Opengrep rules that Berite runs on Julia code: HTTP.jl servers, Genie and Oxygen apps. They cover:

- shell commands, code run with `eval` or `include_string`, SQL (DBInterface, LibPQ, SQLite, MySQL) and
  `Serialization.deserialize`;
- MD5 and SHA-1 for passwords, `rand` and `randstring` for secrets, and turned-off TLS checks.

Rule ids start with `berite.julia.`, for example `berite.julia.command-injection`.

## Run the tests

```sh
sh rules/test.sh julia
```

Each rule `<name>.yaml` has a test file next to it: `<name>.jl`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (the target, a header, the body, a route parameter) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| command-injection | request data as the program of a command literal, after `sh -c` (or another shell's), or in `Cmd([...])` that does the same | High | High |
| code-injection | request data run as code (`eval`, `Core.eval`, `include_string`, `evalfile`) | High | High |
| sql-injection | request data in the SQL text of `execute`, `prepare` or `executemany` | High | High |
| unsafe-deserialization | request data read with `Serialization.deserialize` | High | High |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| weak-hash | MD5 or SHA-1 (MD5.jl, SHA.jl, Nettle) on a password, or in a function named for passwords | Medium | Medium |
| insecure-random | `rand`, `randstring` or `randperm` without `RandomDevice()` making a token, session id, key or code | Medium | Medium |
| tls-verify-disabled | `require_ssl_verification = false`, `MbedTLS.SSLConfig(false)` and `JULIA_SSL_NO_VERIFY_HOSTS` | Medium | High |

## Where request data comes from

The taint rules share one block of sources. `gen.py` writes it into each rule between the comments
`>>> shared Julia request sources` and `<<< shared Julia request sources`. The sources are:

- HTTP.jl: `req.target`, `req.body` and `req.headers` (on a value named `req`, `request` or `http_request`),
  `HTTP.queryparams`, `HTTP.header` and `HTTP.payload`;
- Genie: `params`, `payload`, `getpayload`, `postpayload`, `jsonpayload`, `rawpayload`, `filespayload` and `query`;
- Oxygen: `queryparams`, `formdata`, and `json`, `text` and `binary` of the request.

A number parsed from a value (`parse(Int, x)`, `tryparse`) is no longer request text. The block also skips `test/`.

### Change the sources

1. Edit `SOURCES` in `rules/julia/gen.py`, never the block inside a rule.
2. Run `python3 rules/julia/gen.py rules/julia`.
3. Run the tests.

## Known limits

- Taint is followed inside one file only.
- A value interpolated into a command literal (`` `convert $file out.png` ``) is one argument with no shell, so it is
  flagged only as the program or after `sh -c`. It can still be an option the program reads (`--output=...`).
- weak-hash does not see the short function form (`hashpw(pw) = ...`) by name, only by a password-named argument. It
  skips `test/` and breach checks (files named like `hibp` or `pwned`), which send a SHA-1 of the password by design.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the Julia manual and the HTTP.jl, Genie, Oxygen, DBInterface, LibPQ,
Serialization and MbedTLS documentation and the CWE texts: never copy from semgrep-rules, opengrep-rules or the
Semgrep Registry.
