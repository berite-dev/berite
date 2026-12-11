# Berite rules for R

Opengrep rules that Berite runs on R code: plumber APIs, Shiny apps and Rook/httpuv handlers. They cover:

- shell commands, code run with `eval(parse(text = ...))`, SQL (DBI, RODBC, sqldf) and R's serialization
  (`unserialize`, `readRDS`, `load`);
- MD5 and SHA-1 for passwords, `sample` and `runif` for secrets, and turned-off TLS checks.

Rule ids start with `berite.r.`, for example `berite.r.command-injection`.

## Run the tests

```sh
sh rules/test.sh r
```

Each rule `<name>.yaml` has a test file next to it: `<name>.R`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (a parameter, a header, the body, a Shiny input) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| command-injection | request data in `system`, `system2` (command or args), `shell` or `pipe` | High | High |
| code-injection | request data parsed as code (`parse(text = )`, `str2lang`, `str2expression`, `rlang::parse_expr`, `source`) | High | High |
| sql-injection | request data in the SQL text of `dbGetQuery`, `dbExecute`, `dbSendQuery`, `dbSendStatement`, RODBC or sqldf | High | High |
| unsafe-deserialization | request data read with `unserialize`, `readRDS`, `load` or `qs::qread` | High | High |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| weak-hash | `digest` (MD5 by default) or openssl MD5/SHA-1 on a password, or in a function named for passwords | Medium | Medium |
| insecure-random | `sample`, `runif` or `stri_rand_strings` making a token, session id, key or code | Medium | Medium |
| tls-verify-disabled | `ssl_verifypeer` or `ssl_verifyhost` set to 0 or FALSE (httr, httr2, curl), `ssl.verifypeer` (RCurl) | Medium | High |

## Where request data comes from

The taint rules share one block of sources. `gen.py` writes it into each rule between the comments
`>>> shared R request sources` and `<<< shared R request sources`. The sources are:

- plumber and Rook/httpuv requests (named `req` or `request`): `$args`, `$argsQuery`, `$argsBody`, `$argsPath`,
  `$body`, `$bodyRaw`, `$postBody`, `$QUERY_STRING`, `$PATH_INFO`, `$HTTP_*` headers, `$cookies`, `$rook.input`, and
  `req[["..."]]`;
- Shiny: every `input$x` and `input[["x"]]`, and `parseQueryString`.

A value converted with `as.integer`, `as.numeric`, `as.logical`, quoted with `dbQuoteString`, `dbQuoteLiteral`,
`dbQuoteIdentifier`, `sqlInterpolate`, `glue_sql` or `shQuote` is no longer request text. The block also skips
testthat suites (`tests/`, `test-*.R`).

### Change the sources

1. Edit `SOURCES` in `rules/r/gen.py`, never the block inside a rule.
2. Run `python3 rules/r/gen.py rules/r`.
3. Run the tests.

## Known limits

- Taint is followed inside one file only.
- An endpoint's own arguments in plumber (`function(req, name)`) are request data, but nothing in the code marks them:
  only `req$...` reads are sources.
- R Markdown (`.Rmd`) and Quarto files are not read; neither are scripts started with `#!/usr/bin/env Rscript`, which
  Berite lists as a coverage gap.
- weak-hash skips tests and breach checks (files named like `hibp` or `pwned`), which send a SHA-1 of the password by
  design.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the R documentation and the plumber, Shiny, DBI, digest, openssl,
httr, curl and RCurl documentation and the CWE texts: never copy from semgrep-rules, opengrep-rules, the Semgrep
Registry or lintr.
