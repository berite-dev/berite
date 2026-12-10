# Berite rules for JSON

Opengrep rules that Berite runs on `package.json` only: the one JSON file with a clear security meaning for a rule.

Rule ids start with `berite.json.`, for example `berite.json.install-script-remote`. Opengrep's findings on these files are code findings.

## Run the tests

```sh
sh rules/test.sh json
```

Each rule `<name>.yaml` has a test file next to it: `<name>.json` (JSON with `//` comments, which Opengrep accepts). A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data to a dangerous call. This pack has none: these files take no request data.
- A pattern rule flags risky settings or code. Every rule here is one.

### Pattern rules

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| install-script-remote | a preinstall/install/postinstall/prepare script that downloads code (curl, wget, a URL piped into a shell, node -e with an HTTP get) | High | Medium |

## Where request data comes from

Nowhere: the pack has no taint rules.

## Known limits

- A script that calls a file in the package which then downloads code is not seen.
- Jsonnet has no rule: it describes data and runs no commands, and secrets written in it are Gitleaks' job.

## Licence

AGPL-3.0, like the rest of this repository (see `LICENSE`). Every rule was written from scratch for Berite, from the tools' own documentation and the CWE descriptions; none is copied or adapted from another rule set.
