# Berite rules for Bash

Opengrep rules that Berite runs on shell scripts: `.sh` and `.bash` files, and executable scripts whose `#!` line names sh or bash.

Rule ids start with `berite.bash.`, for example `berite.bash.curl-pipe-shell`. Opengrep's findings on these files are code findings.

## Run the tests

```sh
sh rules/test.sh bash
```

Each rule `<name>.yaml` has a test file next to it: `<name>.sh`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data to a dangerous call. This pack has none: these files take no request data.
- A pattern rule flags risky settings or code. Every rule here is one.

### Pattern rules

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| curl-pipe-shell | curl/wget piped into a shell, `sh -c "$(curl ...)"` or `bash <(curl ...)` | High | High |
| eval-input | eval of a positional parameter, `$@`, QUERY_STRING or a download | High | Medium |
| rm-unquoted-variable | rm -r/-f with an unquoted `$VAR` (not `${VAR:?}`) | Medium | Medium |
| chmod-world-writable | chmod 777, 666, o+w or a+w (not the sticky 1777) | Medium | High |
| secret-echoed | echo/printf of a variable named like a password, token or key, not piped or redirected | Medium | Medium |

## Where request data comes from

Nowhere: the pack has no taint rules.

## Known limits

- The rules are regular expressions over lines: quoting is judged by the characters around a word, and a command split over `\` lines is seen only by curl-pipe-shell.
- zsh, ksh and dash scripts are not read (Opengrep's Bash parser doesn't take them).

## Licence

AGPL-3.0, like the rest of this repository (see `LICENSE`). Every rule was written from scratch for Berite, from the tools' own documentation and the CWE descriptions; none is copied or adapted from another rule set.
