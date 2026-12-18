---
revision_date: 2026-12-18
---

# Accessibility

The app, the landing page and these docs aim for [WCAG 2.2](https://www.w3.org/WAI/WCAG22/quickref/) level AA. Keep it that way when you change them: run the checks below before you open a pull request, and test the things axe can't see by hand.

## The check on your pull request

Every PR runs the **Accessibility** workflow (`.github/workflows/accessibility.yml`). When the PR changes `web/landing/`, `web/app/`, `docs/`, `zensical.toml`, `tests/e2e/` or the workflow itself, the workflow builds Berite from your branch, starts it with a throwaway PostgreSQL and one imported SARIF file as demo findings, then runs three Playwright specs against it, in Chromium and in Firefox:

| Spec | What it tests |
|---|---|
| `ui/a11y.spec.ts` | The landing pages and the 404 page: axe in light and dark, no sideways scrolling at 320 px wide, and the keyboard path to "Install Berite" |
| `ui/app-a11y.spec.ts` | The app's sign-in, Findings, a finding, Scans and a scan: axe in dark and light at 1280 and 375 px wide, no sideways scrolling. Also the keyboard flow through the findings list, the server's Content-Security-Policy (no violations, no third-party requests) and the 3:1 contrast of the selected scan type |
| `ui/docs.spec.ts` | Four kinds of docs page and the search: axe and the CSP in dark and light. Also every internal link and `#anchor`, and at 390 px: no Tab stop off-screen or under a bar, the menu drawer by keyboard, the theme toggle's focus ring and names |

axe runs with the tags `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa` and `wcag22aa`: its level A and AA rules for WCAG 2.0, 2.1 and 2.2.

The check must pass before your PR can be merged. When the PR changes none of the paths above, it skips its steps and passes in seconds. A failing test gets one retry. A test that fails and then passes on the retry counts as flaky, not failed: the check still passes and the PR comment names it on its own line. If a failure looks flaky to you, re-run the job once and say so in the PR. One test always skips there in each browser, the keyboard flow that needs a real scan's SBOM, because CI has no scanner images.

### Read the PR comment

The workflow posts one comment and updates it on every push. A PR that changes none of the paths above gets no comment.

- ✅ 141 passed · 2 skipped, then `Each of chromium, firefox: 69 passed · 1 skipped`: nothing found. When the two browsers' counts differ, the second line becomes one line per browser.
- `Flaky (failed once, passed on the retry):` then the test names. These don't fail the check, but tell us in the PR if one comes back.
- ⚠️ **N failed** · N passed · N skipped, then a table with one row per failed test, starting with its browser (`chromium ›` or `firefox ›`). For an axe test, each line in the row is one violation: `rule-id: CSS selector of the element`. For other tests, the row shows the first line of the error.
- ⚠️ The check could not run: open the run log from the link.

A PR from a fork gets no comment, because its token can't write one. Open the run log of the **Accessibility (WCAG 2.2 AA)** job instead: the "Accessibility tests" step prints the same results.

## Run the specs on your machine

This is the workflow's setup, on port 8090 so it doesn't clash with a Berite already running on 8080. You need Go, Docker, Node.js and the Zensical install from [These docs](docs.md). Run it from the root of the repository.

1. Start a throwaway PostgreSQL on `127.0.0.1:5433`, with the two roles the server expects:

    ```sh
    docker run -d --rm --name berite-a11y-db -p 127.0.0.1:5433:5432 -e POSTGRES_HOST_AUTH_METHOD=trust \
      --tmpfs /var/lib/postgresql postgres:19.0-alpine3.25
    docker exec berite-a11y-db sh -c 'until pg_isready -q -h 127.0.0.1; do sleep 1; done
      psql -U postgres -q -c "CREATE ROLE berite_api" -c "CREATE ROLE berite_worker"'
    ```

2. Build the app, the docs and the server:

    ```sh
    (cd web/app && npm ci && npm run build)
    ~/.venvs/berite-docs/bin/zensical build
    CGO_ENABLED=0 go build -o bin/berite ./cmd/berite
    ```

3. Start Berite in the background, in the same shell you will run the tests from:

    ```sh
    export DATABASE_URL='postgres://postgres@127.0.0.1:5433/postgres?sslmode=disable'
    export BERITE_BASE_URL=http://127.0.0.1:8090
    export BERITE_API_TOKEN=$(openssl rand -hex 32)
    bin/berite migrate
    A11Y=$(mktemp -d); mkdir -p "$A11Y/root/demo" "$A11Y/blobs"
    BERITE_FINGERPRINT_KEY=$(openssl rand -hex 32) BERITE_WEB_DIR=web/landing \
      BERITE_SCAN_ROOT=$A11Y/root BERITE_BLOB_DIR=$A11Y/blobs BERITE_HTTP_ADDR=127.0.0.1:8090 \
      bin/berite all > "$A11Y/berite.log" 2>&1 &
    ```

    The log warns that scans will fail until the vulnerability database is updated. That's fine: the demo data is an import, not a scan.

4. Import the demo findings:

    ```sh
    curl -fsS -H "Authorization: Bearer $BERITE_API_TOKEN" -H 'Content-Type: application/sarif+json' \
      --data-binary @tests/e2e/fixtures/a11y-demo.sarif "$BERITE_BASE_URL/v1/imports?path=demo"
    ```

    ```json
    {"id":1,"results":4,"status":"queued"}
    ```

    A second later, `curl -fsS -H "Authorization: Bearer $BERITE_API_TOKEN" "$BERITE_BASE_URL/v1/scans/1"` shows `"status":"done"`.

5. Run the three specs, with the filter the workflow uses:

    ```sh
    cd tests/e2e && npm ci && npx playwright install chromium firefox
    npx playwright test 'ui/(a11y|app-a11y|app-aria|docs)\.spec\.ts' --project chromium --project firefox
    ```

    ```text
      2 skipped
      141 passed (56.9s)
    ```

    The count includes the three health checks that run first. Add `--project firefox` alone to run one browser. Add `--grep docs` (or any part of a test title) to run fewer tests while you fix something.

To see the PR comment as the workflow writes it, run the specs as the workflow does, with one retry and the JSON reporter, and turn the report into Markdown:

```sh
PLAYWRIGHT_JSON_OUTPUT_NAME=$A11Y/a11y.json npx playwright test 'ui/(a11y|app-a11y|app-aria|docs)\.spec\.ts' \
  --project chromium --project firefox --retries 1 --reporter=line,json
node a11y-report.mjs "$A11Y/a11y.json" local
```

When you're done, stop the server and the database. `--rm` removes the database container when it stops:

```sh
kill %1
docker stop berite-a11y-db
```

## Run the workflow with act (optional)

[act](https://github.com/nektos/act) runs the workflow's own steps in Docker, which also tests a change to `accessibility.yml`. It takes about 5 minutes. Run it safely:

- Run only the `a11y` job. The `comment` job writes to GitHub, so never run it, and pass no tokens or secrets.
- act runs jobs on the host network by default. Your own Berite on `127.0.0.1:8080` or PostgreSQL on `:5432` would then answer the job instead of its own. The commands below run the job inside the network of a throwaway PostgreSQL container.
- act's runner image has no `psql`, which the workflow uses. Add it.
- act publishes service ports on every interface. Bind them to `127.0.0.1` in a copy of the workflow.
- The job compares your branch's commits with `dev`, the base of a contributor's PR, so commit your change first. With no UI file in that diff, every step after the first two skips.

From the root of the repository:

```sh
A=$(mktemp -d)
sed -E "s/ports: \['([0-9]+):([0-9]+)'\]/ports: ['127.0.0.1:\1:\2']/" \
  .github/workflows/accessibility.yml > "$A/accessibility.yml"
printf '{"pull_request":{"number":1,"head":{"ref":"local","sha":"%s"},"base":{"ref":"dev","sha":"%s"}}}\n' \
  "$(git rev-parse HEAD)" "$(git merge-base origin/dev HEAD)" > "$A/event.json"
printf '%s\n' 'FROM catthehacker/ubuntu:act-24.04' \
  'RUN apt-get update && apt-get install -y --no-install-recommends postgresql-client && rm -rf /var/lib/apt/lists/*' \
  | docker build -q -t berite-act-runner:24.04 -
docker run -d --rm --name berite-act-net -e POSTGRES_PASSWORD=ci-only --tmpfs /var/lib/postgresql postgres:19.0-alpine3.25
act pull_request -W "$A/accessibility.yml" -j a11y -e "$A/event.json" \
  -P ubuntu-24.04=berite-act-runner:24.04 --pull=false --rm \
  --container-options "--network container:berite-act-net" --container-daemon-socket - \
  --no-cache-server --env-file /dev/null --secret-file /dev/null --var-file /dev/null
```

`ci-only` is the throwaway password the workflow's `DATABASE_URL` expects. `--env-file /dev/null` and the two flags after it stop act from reading a `.env`, `.secrets` or `.vars` file in the repository into the job. `--container-daemon-socket -` keeps the Docker socket out of the job. `--rm` removes the job's containers also when it fails.

The job fails when a test fails, as on GitHub. The counts are near the end of the output:

```text
[Accessibility/Accessibility (WCAG 2.2 AA)]   |   2 skipped
[Accessibility/Accessibility (WCAG 2.2 AA)]   |   141 passed (53.4s)
[Accessibility/Accessibility (WCAG 2.2 AA)]   ✅  Success - Main Accessibility tests [3m29.941138329s]
✅ 141 passed · 2 skipped
Each of chromium, firefox: 69 passed · 1 skipped
[Accessibility/Accessibility (WCAG 2.2 AA)] 🏁  Job succeeded
```

With a violation, here a logo image without `alt` text:

```text
[Accessibility/Accessibility (WCAG 2.2 AA)]   |   4 failed
[Accessibility/Accessibility (WCAG 2.2 AA)]   |   2 skipped
[Accessibility/Accessibility (WCAG 2.2 AA)]   |   137 passed (53.4s)
[Accessibility/Accessibility (WCAG 2.2 AA)]   ❌  Failure - Main Accessibility tests [3m34.316439332s]
⚠️ **4 failed** · 137 passed · 2 skipped
Each of chromium, firefox: **2 failed** · 67 passed · 1 skipped
[Accessibility/Accessibility (WCAG 2.2 AA)] 🏁  Job failed
Error: Job 'Accessibility (WCAG 2.2 AA)' failed
```

Two warnings that the runner can't contact the cache service are expected: `--no-cache-server` turns it off, because act would otherwise open it on your network address.

Clean up:

```sh
docker stop berite-act-net
docker image rm berite-act-runner:24.04
```

## What axe can't catch

axe only tests what it can measure in the page's code. If you change the UI, check these by hand, in dark and light, on a wide screen and at 390 px:

- **Focus not hidden (2.4.11):** Tab through the page. The focused element is never fully under a sticky header, bar or drawer. [Understanding 2.4.11](https://www.w3.org/WAI/WCAG22/Understanding/focus-not-obscured-minimum.html)
- **Target size (2.5.8):** every button, link and control you can click is at least 24 × 24 px, or has that much space around it. [Understanding 2.5.8](https://www.w3.org/WAI/WCAG22/Understanding/target-size-minimum.html)
- **Keyboard (2.1.1, 2.4.7):** everything works with Tab, Enter, Space, the arrow keys and Escape, and the focused element always has a visible ring. [Understanding 2.1.1](https://www.w3.org/WAI/WCAG22/Understanding/keyboard.html), [Understanding 2.4.7](https://www.w3.org/WAI/WCAG22/Understanding/focus-visible.html)
- **Reflow (1.4.10):** at 320 px wide, or 400 % zoom, nothing needs sideways scrolling or gets cut off. [Understanding 1.4.10](https://www.w3.org/WAI/WCAG22/Understanding/reflow.html)
- **Contrast (1.4.3, 1.4.11):** text, focus rings, borders, icons and selected states stand out in both themes. axe checks plain text only, not text over images or the other parts. [Understanding 1.4.3](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html), [Understanding 1.4.11](https://www.w3.org/WAI/WCAG22/Understanding/non-text-contrast.html)
- **Announcements (4.1.3):** a change that doesn't move focus, such as a saved status, scan progress or an error, is announced by a screen reader. [Understanding 4.1.3](https://www.w3.org/WAI/WCAG22/Understanding/status-messages.html)
