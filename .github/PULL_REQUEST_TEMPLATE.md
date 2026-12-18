<!-- The PR title becomes the squash commit: `type(scope): one sentence`, e.g. `fix(scan): keep a scan running when Syft runs out of memory`. From a fork, open the PR against the dev branch. -->

## Description

<!-- What does this PR do, and why? Link related issues with "Fixes #123" or "Refs #123". -->

Fixes #

## Type of change

- [ ] Bug fix (`fix:`)
- [ ] New feature (`feat:`)
- [ ] Breaking change (`feat!:` or `fix!:`, with a migration path below)
- [ ] Documentation (`docs:`)
- [ ] Refactor, tests, CI or chore (no user-facing change)

## Components affected

- [ ] API, worker, docker-guard (`cmd/`, `internal/`, `migrations/`)
- [ ] Scanners and code rules (`deploy/`, `rules/`)
- [ ] Web app (`web/app/`)
- [ ] Landing page (`web/landing/`)
- [ ] Docs (`docs/`)
- [ ] Docker / deployment (`compose.yaml`, `Dockerfile`)

## How has this been tested?

<!-- Describe what you ran and on what (OS, Docker Engine version), with evidence: logs, screenshots, CI links. -->

- [ ] `go test -race -p 1 ./...` with `DATABASE_URL` set, so the database tests run
- [ ] End-to-end tests (`tests/e2e`, Playwright)
- [ ] A real scan on a local stack (`docker compose up -d --build`)
- [ ] Manual verification (described above)
- [ ] Accessibility, for the landing page, docs or app: the Accessibility check's PR comment, then keyboard only and 200% zoom by hand

## Screenshots / logs

<!-- Screenshots or log snippets that help reviewers. Remove tokens and secrets first. -->

## Checklist

- [ ] I have read the [contributing guide](https://github.com/berite-dev/berite/blob/main/CONTRIBUTING.md).
- [ ] The PR title follows the commit rule: `type(scope): one sentence`, at most 72 characters.
- [ ] I have added tests that prove my fix works or that my feature works.
- [ ] I have updated the docs where relevant.
- [ ] No secrets, credentials, tokens or real scan results are committed.
- [ ] For breaking changes, the migration path is documented.
- [ ] AI generated code or content in this change (see the [AI policy](https://github.com/berite-dev/berite/blob/main/docs/contribute/ai-policy.md)).
