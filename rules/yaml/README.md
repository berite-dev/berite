# Berite rules for YAML

Opengrep rules that Berite runs on Kubernetes manifests, Docker Compose files, GitHub Actions workflows and GitLab CI files (`.yaml`, `.yml`).

Rule ids start with `berite.yaml.`, for example `berite.yaml.privileged-container`. Opengrep's findings on these files are IaC findings. A rule with a Trivy column names the Trivy checks it duplicates (`metadata.trivy`), so where both find the same problem it is one finding with both sources.

## Run the tests

```sh
sh rules/test.sh yaml
```

Each rule `<name>.yaml` has a test file next to it: `<name>.test.yaml`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data to a dangerous call. This pack has none: these files take no request data.
- A pattern rule flags risky settings or code. Every rule here is one.

### Pattern rules

| Rule | Finds | Severity | Confidence | Trivy checks |
|---|---|---|---|---|
| privileged-container | `privileged: true` (Kubernetes securityContext or Compose service) | High | High | KSV-0017 |
| host-namespace | hostNetwork/hostPID/hostIPC: true, or Compose network_mode/pid/ipc: host | High | High | KSV-0008, KSV-0009, KSV-0010 |
| host-path-volume | a pod's volumes list with a hostPath volume (one report per list) | Medium | Medium | KSV-0023 |
| docker-socket-mount | a pod's or service's volumes list mounting the Docker, containerd or CRI-O socket | High | Medium | KSV-0006 |
| run-as-root | a Kubernetes container with no runAsNonRoot or non-root runAsUser (pod or container), or runAsUser: 0 | Medium | Medium | KSV-0012, KSV-0105 |
| privilege-escalation | `allowPrivilegeEscalation: true` | Medium | High | KSV-0001 |
| secret-in-env | a password, token or key as a literal env value (Kubernetes env, Compose environment, CI env/variables) | High | Medium | - |
| gha-pull-request-target-checkout | a pull_request_target workflow checking out the pull request's head | High | Medium | - |
| gha-script-injection | an outsider-controlled `${{ github.event... }}` value (titles, bodies, comments, commit messages, branch names) in `run:` or github-script | High | High | - |
| gha-unpinned-action | a third-party action used by tag or branch, not commit SHA (`actions/` and `github/` left out) | Low | High | - |
| gha-write-all-permissions | `permissions: write-all` | Medium | High | - |
| gitlab-ci-script-injection | eval, sh -c or bash -c of a commit message, merge request title or description, or branch name | High | Medium | - |

## Where request data comes from

Nowhere: the pack has no taint rules.

## Known limits

- Helm templates (`templates/*.yaml` with `{{ }}`) are not valid YAML: Opengrep can't read them and each is an IaC coverage gap. Trivy renders the chart and still checks it.
- Trivy folds every container of one workload into one finding per check. privileged-container and run-as-root report each container, so a second container of the same workload is its own finding.
- The GitHub Actions rules read `.github/workflows/`, `action.yml` and `.github/actions/` only; the GitLab rule `.gitlab-ci.yml` and `.gitlab/ci/`.

## Licence

AGPL-3.0, like the rest of this repository (see `LICENSE`). Every rule was written from scratch for Berite, from the tools' own documentation and the CWE descriptions; none is copied or adapted from another rule set.
