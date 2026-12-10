# Berite rules for Dockerfiles

Opengrep rules that Berite runs on dockerfiles and Containerfiles (any file whose name contains `dockerfile` or `containerfile`).

Rule ids start with `berite.dockerfile.`, for example `berite.dockerfile.curl-pipe-shell`. Opengrep's findings on these files are IaC findings. A rule with a Trivy column names the Trivy checks it duplicates (`metadata.trivy`), so where both find the same problem it is one finding with both sources.

## Run the tests

```sh
sh rules/test.sh dockerfile
```

Each rule `<name>.yaml` has a test file next to it: `<name>.dockerfile`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data to a dangerous call. This pack has none: these files take no request data.
- A pattern rule flags risky settings or code. Every rule here is one.

### Pattern rules

| Rule | Finds | Severity | Confidence | Trivy checks |
|---|---|---|---|---|
| curl-pipe-shell | a RUN step that pipes curl or wget output into a shell | High | High | - |
| add-remote-url | ADD of an http(s) URL without `--checksum` | Medium | High | - |
| base-image-unpinned | FROM an image with no tag or `:latest` (not scratch, a build arg, a digest or an earlier stage) | Low | High | DS-0001 |
| secret-in-env-arg | ENV or ARG named like a password, token or key | High | Medium | DS-0031 |
| user-root-last | USER root (or 0) with no later USER or FROM | Medium | High | DS-0002 |
| chmod-world-writable | a RUN step with chmod 777, 666, o+w or a+w | Medium | High | - |

## Where request data comes from

Nowhere: the pack has no taint rules.

## Known limits

- Most rules are regular expressions over the instruction, so a RUN step is read as text: a `curl | sh` built from variables in a script the step calls is not seen.
- secret-in-env-arg looks at names only: `ENV DB_PASSWORD_FILE=...` and `ARG TOKEN_URL=...` are left out on purpose, while Trivy flags them.

## Licence

AGPL-3.0, like the rest of this repository (see `LICENSE`). Every rule was written from scratch for Berite, from the tools' own documentation and the CWE descriptions; none is copied or adapted from another rule set.
