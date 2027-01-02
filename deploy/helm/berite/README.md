# Berite Helm chart

Berite on Kubernetes 1.35 or newer: the api, one worker, PostgreSQL, the egress proxies and a daily vulnerability-data
update, with every scanner run in its own short-lived pod. There is no Docker socket anywhere. Three built-in layers
replace compose's docker-guard: RBAC, Pod Security `restricted`, and two ValidatingAdmissionPolicies. NetworkPolicies
replace compose's networks.

What you need, the install from a release, settings, upgrades, backups, known gaps and troubleshooting are in the
docs: <https://docs.berite.dev/run/helm/> (source: [docs/run/helm/](../../../docs/run/helm/)).

## What the chart makes

| Object | Name |
|---|---|
| api Deployment + Service (8080, no Ingress: bring your own). It serves the app only (`BERITE_SITE=off`): `/` goes to `/app/`, docs links to docs.berite.dev, and there's no landing page | `berite-api` |
| worker Deployment (1 replica, `Recreate`), init containers `db-init`, `migrate` | `berite-worker` |
| PostgreSQL StatefulSet + Service, claim `pg19` | `berite-postgres` |
| Proxies: Deployment `berite-<name>` + Service `<name>`, all four always. `git-proxy`, `git-api-proxy` and `cloud-proxy` run on the worker's node and open only what the worker writes into `proxy/<name>/in` of `berite-blobs`: the server of the running scan, or for `git-api-proxy` the APIs of what has a login | `git-proxy`, `git-api-proxy`, `cloud-proxy`, `ai-proxy` |
| Daily CronJob | `berite-dbupdate` |
| Data claims, kept on uninstall | `berite-blobs`, `berite-vulndb` |
| Admission policies + bindings (cluster-scoped) | `berite-sandbox-pods.<ns>`, `berite-sandbox-secrets.<ns>` |
| NetworkPolicies | `berite-default-deny`, one per role, `berite-sbx-git`, `-cloud`, `-dast`, `-dns`, `berite-test-dns-control` |
| ServiceAccounts | `berite-worker`, `berite-dbupdate` (1-hour tokens), `berite-api`, `berite-sandbox` (no token) |
| Roles | `berite-worker`, `berite-dbupdate` |
| ResourceQuota | `berite` |

No Secret is rendered and no secret value is in any pod spec: passwords come from `berite-env` by `secretKeyRef`, and
`DATABASE_URL` holds a `$(VAR)` reference the kubelet expands at start.

## Checks

`sh deploy/helm/check.sh` runs what CI runs: `helm lint --strict`, kubeconform against the 1.35, 1.36 and 1.37
schemas (pinned to a commit), the no-secret-in-a-pod-spec check, the checks that dbupdate mounts only its own out
dirs and the api only the scan results, the check that each proxy mounts only its own list and never runs twice, and the
check that every Pod field of those versions is classified for the
sandbox policy (`deploy/helm/pod-fields.txt`). With `BERITE_CHECK_CONTEXT=<kube context>` it also checks the installed
policies' type-checking warnings against the reviewed allow-list.
