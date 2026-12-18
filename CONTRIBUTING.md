# Contributing to Berite

Thanks for helping. Berite is free software under the [GNU AGPL v3.0](LICENSE) only, and every contribution is accepted under that licence.

## Ways to help

- **Bugs, features, docs:** open an issue and pick a template.
- **Security issues:** don't open an issue. Email security@berite.dev ([how we handle reports](docs/run/security.md#report-a-vulnerability)).
- **Code:** fixes, scanner integrations, code rules and docs are all welcome. For anything bigger than a small fix, open an issue first so we can agree on the approach.

## Development

The [Contribute section](docs/contribute/index.md) of the docs covers the setup: Go, PostgreSQL for the database tests, Docker for the scanner images, and Node.js for the web app and the end-to-end tests. The quick check before you push:

```sh
go build ./... && go vet ./... && go test ./...
```

More: [Architecture](docs/contribute/architecture.md), [Adding a scanner](docs/contribute/scanners.md), [Code rules](docs/contribute/rules.md), [These docs](docs/contribute/docs.md).

## Pull requests

1. Fork the repository on GitHub and clone your fork.
2. Branch from `dev` and keep the change focused on one thing. Open the PR against `dev`: a PR from a fork to `main` fails the commit messages check, and changing its base to `dev` runs the checks again.
3. Add tests that prove the fix or the feature, and update the docs it touches.
4. Title the PR `type(scope): one sentence`, at most 72 characters, for example `fix(scan): keep a scan running when Syft runs out of memory`. Types: `feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `ci`, `build`, `perf`, `revert`. Your commits follow the same rule ([details](docs/contribute/index.md#commit-messages-and-releases)).
5. Fill in the PR template. The checks must pass: commit messages, and Go (gofmt, vet, the tests with the race detector, including the database tests, and Gitleaks). [Development setup](docs/contribute/index.md#development-setup) shows how to run the database tests locally.
   Every PR also gets an Accessibility check (WCAG 2.2 AA, see the [accessibility statement](web/landing/accessibility.html)). It must pass before a merge. It only runs its tests when the PR changes the landing page, docs or app; otherwise it passes in seconds. If a failure looks flaky, re-run the job once and say so in the PR. [Accessibility](docs/contribute/accessibility.md) explains the check and how to run it locally.

PRs are squash-merged into `dev`, so the title becomes the commit there. Before a release, the maintainers move `dev` to `main` with every PR's message, so each merged PR keeps its own line in the changelog. Releases are made from these messages: a `fix` makes a patch release, a `feat` a minor one. Until 1.0, a breaking change makes a minor release too.

## AI tools

AI tools are welcome, as long as you review, understand and own what you submit. Read the [AI policy](docs/contribute/ai-policy.md) and tick its box in the PR template when AI generated code or content.

## Code of conduct

Everyone who takes part follows the [Code of conduct](CODE_OF_CONDUCT.md). Report problems to conduct@berite.dev.
