# AGENTS.md

Instructions for AI coding agents working on Berite. People: start with [CONTRIBUTING.md](CONTRIBUTING.md).

Berite is a self-hosted AppSec platform. A Go server runs open-source scanners in sandboxed containers and stores their findings in PostgreSQL. It also ships a Vue 3 app, a static landing page and the docs. Licence: AGPL-3.0-only.

## Layout

| Path | What |
|---|---|
| `cmd/berite/` | The binary: settings, roles, HTTP routes (`routes.go`) |
| `cmd/berite-exec/` | The first word of every scanner image's entrypoint |
| `internal/scan/` | Scans, one file per feature (`sast.go`, `dast.go`, `image.go`, `registry.go`, `git.go`, `cloud.go`…) |
| `internal/auth/` | Accounts, sessions, tokens, `berite admin` and the log |
| `internal/{queue,docker,dockerguard,kube,ai,sarif,web,db,mcp}/` | Job queue, Docker client, the Docker API proxy, scanner pods on Kubernetes, AI assist, SARIF, HTTP helpers, DB, MCP endpoint |
| `migrations/` | SQL migrations, embedded in the binary |
| `deploy/<tool>/` | One Dockerfile per image: the scanners, the proxies, and two with a Go module of their own: `fetch`, which downloads registry images, and `vuls`, which checks Windows VMs |
| `deploy/helm/` | The Helm chart |
| `rules/` | Berite's own Opengrep rules, with tests |
| `web/app/` | The app (Vue 3); builds into `web/landing/app/` |
| `web/landing/` | The landing page and the blog |
| `docs/` | The docs (Zensical) |
| `tests/e2e/` | End-to-end tests (Playwright) |

More: `docs/contribute/architecture.md`.

## Commands

```sh
go build ./... && go vet ./... && go test ./...      # DB tests skip without DATABASE_URL
DATABASE_URL=postgres://… go test -race ./...         # needs roles berite_api and berite_worker
cd deploy/fetch && go vet ./... && go test ./...      # its own module: the lines above leave it out
cd deploy/vuls && go vet ./... && go test ./...       # the same
cd web/app && npm ci && npm run build                 # the app
cd web/app && npm test && npm run lint:a11y && npm run size  # size: after a build
sh deploy/helm/check.sh                               # the chart, no cluster needed; helm, kubeconform, jq
sh rules/test.sh                                      # rule tests, in the Opengrep image
sh deploy/git-proxy/test.sh                           # the sandboxes' proxies, in their image (build it first)
cd tests/e2e && npx playwright test                   # against a stack on 127.0.0.1:8080
```

Setup and the e2e environment: `docs/contribute/index.md`.

## Rules

- **Scanners stay sandboxed.** Code scanners get no network. Images pin every download by version and checksum and run as non-root. The worker never pulls images. Read `docs/contribute/scanners.md` before adding a scanner: only OSI-licensed tools, plus a notice in `web/landing/lawyers.txt`.
- **No third-party requests** from the app, the landing page or the docs: no CDNs, web fonts, analytics or inline scripts (CSP is `default-src 'self'`). The app and the landing page describe what Berite does without naming its scanners: the names live in `lawyers.txt` and in the landing page's list of versions. The docs name one where the reader needs it. What a user connects (GitHub, Harbor, AWS…) is named everywhere. The comparison pages in `docs/compare/` name other products and link every claim about them to that vendor's public page.
- **Accessibility:** the app, the landing page and the docs meet WCAG 2.2 AA, and a violation blocks the merge. Read `docs/contribute/accessibility.md` before a change there.
- **Image tags:** a change in `deploy/<tool>/` bumps the `-b<n>` of its tag at every place `git grep` finds it. With the old tag, an install keeps its old image.
- **Who may do what:** every route, MCP tool and chat command is one line in `cmd/berite/routes.go`, with the lowest role that may use it. Register none anywhere else. Every change goes through `auth.Change`, which writes its line of the log in the same transaction, and needs an entry in `TestEveryChangeHasItsLine`. A `GET` changes nothing.
- **`BERITE_API_TOKEN`** is the shared token of old installs, optional and past every role. Don't build on it: people sign in, scripts use a token of an account.
- **Dependencies:** use the Go standard library first. Add a module only when it saves real code, and say why in the PR.
- **Migrations:** add a new numbered file. Never edit or rename one that has shipped: the file name is the schema version, and migrations only add.
- **Secrets:** never commit or print one. Tests build fake secrets at runtime. `.env` is gitignored.
- **Comments say why, in one or two lines.** Use `shortcut: <the limit>, <when to upgrade>` for a known simplification. No ticket, decision or task ids, and no links to files outside the repo.
- **Tests:** every fix or feature comes with a test that fails without it.
- **Docs:** every command and output must be real. Run it first, or mark the section "Not verified yet".
- **Commits and PRs:** one line, `type(scope): one sentence`, at most 72 characters (Conventional Commits; checked by commitlint). PRs are squash-merged, so the PR title becomes the commit. Fill in `.github/PULL_REQUEST_TEMPLATE.md` and tick the AI box. Policy: `docs/contribute/ai-policy.md`.
