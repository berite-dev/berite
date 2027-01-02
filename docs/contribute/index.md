---
revision_date: 2027-01-02
---

# Contribute

Berite is free software under the GNU AGPL v3.0, and contributions are welcome: code, scanner integrations, code rules, docs and bug reports.

The source code and the issue tracker are on GitHub: [berite-dev/berite](https://github.com/berite-dev/berite). Start with its [contributing guide](https://github.com/berite-dev/berite/blob/main/CONTRIBUTING.md).

## Development setup

You need:

- Go 1.27.5
- PostgreSQL 19, for the database tests
- Docker, for scans and the scanner images
- Node.js 26.15 or newer 26.x (see `.nvmrc`) and npm, only for the web app, the end-to-end tests and the commit check

Build, check and test:

```sh
go build ./... && go vet ./... && go test ./...
```

Tests that need a database skip themselves unless `DATABASE_URL` points at one. The Go check runs them on every PR, with the race detector, so run them before you push. Use a throwaway database: the tests write to it, and some change every row of a table. They run some queries as the roles `api` and `worker` use, so create those once, as a superuser: `CREATE ROLE berite_api; CREATE ROLE berite_worker;`.

```sh
export DATABASE_URL='postgres://user:password@127.0.0.1:5432/berite?sslmode=disable'
go test -race -p 1 ./...
```

`-p 1` tests one package at a time, as CI does, because the packages share the database. On 4 CPU cores the run takes about 8 minutes, or about 1 minute without `-race`. Tests that need the vulnerability data or a locally built scanner image skip themselves unless those are there, in CI too.

After a change to AI assist's requests, ask a real model the same questions Berite asks. This test spends the endpoint's tokens, so it runs only with `BERITE_AI_LIVE=1`. Set `BERITE_AI_API=anthropic` and `BERITE_AI_API_KEY` too for [Claude](../use/ai-assist.md#claude):

```sh
BERITE_AI_LIVE=1 BERITE_AI_BASE_URL=http://127.0.0.1:11434/v1 BERITE_AI_MODEL=gemma4:e4b go test ./internal/ai -run TestLive -count=1 -v
```

Run Berite from source, with the API and the worker in one process. It needs `DATABASE_URL` from above, pointing at a database that `bin/berite migrate` has set up. `bin/berite admin` makes the first Admin and prints the link to choose a password:

```sh
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o bin/berite ./cmd/berite
bin/berite migrate
bin/berite admin yourname
BERITE_SCAN_ROOT=$HOME/code bin/berite all
```

It listens on `127.0.0.1:8080`: open <http://berite.localhost:8080>. Scans need the scanner images, which `docker compose build` makes.

## The web app

The app is Vue 3 in `web/app/`. Its build goes to `web/landing/app/`, which the Go server serves at `/app/`:

```sh
cd web/app && npm ci && npm run build
```

## End-to-end tests

The Playwright tests in `tests/e2e/` run against a stack on `127.0.0.1:8080`. **Don't run them against a Berite that people use:** they make accounts, an Admin too, and a run that is killed leaves them behind. Set `BERITE_API_TOKEN` in the stack's `.env` first (`openssl rand -hex 32`):

```sh
docker compose up -d --build --wait
cd tests/e2e && npm ci && npx playwright install chromium firefox webkit
set -a; . ../../.env; set +a   # BERITE_API_TOKEN and BERITE_SCAN_ROOT; without the token the API tests get 401
BERITE_CONTAINER=berite-api-1 npx playwright test
```

The UI tests run in Chromium and in Firefox, and the [accessibility specs](accessibility.md) also in WebKit, the engine behind Safari. Add `--project chromium`, `--project firefox` or `--project webkit` to run one browser. Playwright's WebKit runs on Ubuntu, Debian, macOS and Windows. On another Linux, leave it out.

## Commit messages and releases

Every commit on `main` is one short sentence in the [Conventional Commits](https://www.conventionalcommits.org/) form:

```text
type(scope): what changed, in one sentence
```

- **type** is one of `feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci`, `build`, `perf`, `revert`.
- **scope** is optional: the area you touched, such as `scan`, `api`, `app` or `docs`.
- The whole line is at most 72 characters, starts in lower case after the colon and has no full stop.
- No body. The one exception is a breaking change: add `!` after the type and a `BREAKING CHANGE:` line that says what users must do.

```text
fix(scan): keep a scan running when Syft runs out of memory
feat(api): add a CSV export for findings
docs: explain how to give a build server a token
```

Pull requests are squash-merged and the **PR title becomes the commit**, so the title must follow the same rule. A check on every PR tests the title and each commit with commitlint (`commitlint.config.mjs`). Check a message locally:

```sh
npm ci --ignore-scripts
echo "fix(scan): keep a scan running when Syft runs out of memory" | npx commitlint
```

Releases come from these messages. On every push to `main`, [release-please](https://github.com/googleapis/release-please) reads the commits since the last release and keeps one release pull request up to date, with the next version and the changelog. A `fix` makes a patch release (0.1.0 → 0.1.1) and a `feat` a minor release (0.1.0 → 0.2.0). Until 1.0, a breaking change makes a minor release too. Other types don't make a release. Merging the release pull request creates the tag and a GitHub Release with the notes. Then the Images workflow (`.github/workflows/images.yml`) builds the Helm chart's images, pushes them to `ghcr.io/berite-dev` and attaches their digests to the release as `berite-images.yaml`. Its last job signs every image and [checks the signatures](../run/security.md#check-the-images): if only that job fails, use **Re-run failed jobs**, which builds nothing again. To publish a tag again, run that workflow by hand from `main` with the tag. Tags up to v0.17.0 can't be signed, so for those the last job fails.

## Branches

Pull requests from forks go to the `dev` branch: a fork's PR to `main` fails the commit messages check, and changing its base to `dev` runs the checks again. Before a release, the maintainers move `dev` to `main` with every PR's message, so each merged PR keeps its own line in the changelog.

## Next

- [Architecture](architecture.md): how the pieces fit.
- [Adding a scanner](scanners.md) and [Code rules](rules.md).
- [These docs](docs.md): build and preview them.
- [Accessibility](accessibility.md): the WCAG 2.2 AA check on PRs, and how to run it yourself.
- [AI policy](ai-policy.md): using AI tools in your contribution.
- [Code of conduct](code-of-conduct.md).
