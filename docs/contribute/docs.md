---
revision_date: 2026-12-29
---

# These docs

The docs are Markdown files in `docs/`, built with [Zensical](https://zensical.org). The settings and the page order are in `zensical.toml` at the root of the repository. The build goes to `web/landing/docs/`, which the Go server serves at `/docs/`.

## Build and preview

Install the pinned Zensical into a virtual environment outside the repository, with [uv](https://docs.astral.sh/uv/):

```sh
uv venv ~/.venvs/berite-docs --python 3.14
VIRTUAL_ENV=~/.venvs/berite-docs uv pip install --require-hashes -r docs/requirements.txt
```

From the root of the repository, build the site, or preview it with live reload:

```sh
~/.venvs/berite-docs/bin/zensical build
~/.venvs/berite-docs/bin/zensical serve
```

To see it as users will, with the server's security headers, run the api and open <http://127.0.0.1:8080/docs/>.

## Rules for these pages

- No third-party requests. The server's Content-Security-Policy is `default-src 'self'`, and the docs follow it: no web fonts, no CDN, no analytics, no inline scripts or styles. That is why Mermaid diagrams don't render and there is no repository link in the header yet.
- Every command and response must be real. Run it before you write it down. If you can't, add a box titled "Not verified yet".
- **Mark what doesn't exist yet** as **Planned** or **Coming soon**.
- Short pages, plain words, second person.

## Screenshots and diagrams

Use pages show the app first, then the API. Each screenshot is in `docs/assets/screens/` four times: `<name>-dark.webp` and `<name>-light.webp` from the desktop app, `<name>-mobile-dark.webp` and `<name>-mobile-light.webp` from the app's phone layout. A page shows the one that matches the reader's theme, the phone capture on screens up to 600 pixels wide, and links it to the full-size desktop file. Plain Markdown images can't do that, so write the HTML on one line; the build fixes the relative paths as it does for Markdown:

```markdown
<a href="../assets/screens/scans-list-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scans-list-mobile-light.webp 1.5x"><img src="../assets/screens/scans-list-light.webp#only-light" alt="What the screenshot shows, in words"></picture></a>
<a href="../assets/screens/scans-list-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scans-list-mobile-dark.webp 1.5x"><img src="../assets/screens/scans-list-dark.webp#only-dark" alt="What the screenshot shows, in words"></picture></a>
```

Take them from a demo install with public data only, never a real one: open-source demo apps such as OWASP Juice Shop and NodeGoat, a public image, an AWS, Azure or Google Cloud emulator. No token, secret or home directory may show. Then, with the Playwright of the end-to-end tests:

```sh
cd tests/e2e && npm ci && npx playwright install chromium && cd ../..
BERITE_URL=http://127.0.0.1:8091 BERITE_NAME=admin BERITE_PASSWORD_FILE=/path/to/password node docs/scripts/screenshots.mjs
```

The script finds the scans and findings it needs, says which one is missing, and writes WebP files of at most 150 KB: the desktop ones from a 1104-pixel-wide window (the narrowest that keeps the list and the details side by side), cropped to the part the page needs, and the phone ones from a 390-pixel-wide window at 1.5x. Name shots to retake only those, for example `node docs/scripts/screenshots.mjs network repos`. Look at every new image before you commit it.

Screens of a Git host's own UI (the Gitea token form, system webhook form, webhook deliveries and a pull request) are desktop only, in that host's light and dark themes: `<name>-light.webp` and `<name>-dark.webp`. Write their HTML as above without the `<source>` element. Take them from a throwaway Gitea with public demo data: an admin with a system webhook to your demo Berite that has at least one delivery, the user the token is for, and a pull request #1 in `demo/NodeGoat` that Berite has scanned. The script fills the forms in but never submits them; the webhook form shows the docs' example URL and an empty secret. For a Gitea at `https://gitea.berite.test:3000` published on `127.0.0.1:3000`:

```sh
GITEA_URL=https://gitea.berite.test:3000 GITEA_HOST_RULES='MAP gitea.berite.test 127.0.0.1' \
  GITEA_ADMIN=beriteadmin GITEA_BOT=berite-bot GITEA_PASSWORD_FILE=/path/to/password \
  node docs/scripts/gitea-screenshots.mjs
```

For the same shots from a throwaway Forgejo, add `GITEA_KIND=forgejo` and point `GITEA_URL` at it; they are written as `forgejo-*.webp`.

For GitLab's own screens (the project access token form, the project webhook form, its recent events and a merge request), add `GITEA_KIND=gitlab`, point `GITEA_URL` at a throwaway GitLab, and set `GITEA_ADMIN` to a maintainer of `demo/NodeGoat`; `GITEA_BOT` isn't needed. The project needs a webhook to your demo Berite with deliveries, and a merge request !1 that Berite has scanned. They are written as `gitlab-*.webp`. For a GitLab at `https://gitlab.berite.test:8443` published on `127.0.0.1:8443`:

```sh
GITEA_KIND=gitlab GITEA_URL=https://gitlab.berite.test:8443 GITEA_HOST_RULES='MAP gitlab.berite.test 127.0.0.1' \
  GITEA_ADMIN=dev GITEA_PASSWORD_FILE=/path/to/password \
  node docs/scripts/gitea-screenshots.mjs
```

The Gitea and Forgejo deliveries shot opens the newest delivery on its **Response** tab, so make the last event one that queues a scan.

The `gitea-pr-ai`, `forgejo-pr-ai` and `gitlab-mr-ai` shots show Berite's comment alone with its AI hints, so the demo Berite needs `BERITE_AI_PR_NOTES=on` and the hints must be in before you take them.

The diagrams on [Architecture](architecture.md) are hand-written SVG in `docs/assets/diagrams/`, with real text and a `<title>` and `<desc>`. Colours are attributes (`fill="#111a2e"`), not a `<style>` block: the CSP blocks inline styles when someone opens the SVG on its own. Edit only the `-dark.svg` file, then write the light one from it:

```sh
sh docs/scripts/diagrams.sh
```

## After a Zensical upgrade

The theme's icons and three of its scripts are inline by default, which the CSP blocks. `docs/overrides/` moves the scripts to `docs/javascripts/`, and `docs/scripts/icons.py` writes the icons to files. After a version bump, run the script on the new theme CSS and check the search box under the CSP again:

```sh
python3 docs/scripts/icons.py ~/.venvs/berite-docs/lib/python3.14/site-packages/zensical_ui/templates/assets/stylesheets/modern/main.*.css
```

The theme (Zensical and zensical-ui, MIT), its icons (Octicons, MIT; Lucide, ISC, and MIT for those that come from Feather; Material Design Icons, Apache-2.0) and the libraries in its JavaScript bundle are credited in `web/landing/lawyers.txt`. Update that entry when you bump Zensical or use an icon from another set.

<!-- repo_url stays unset: with it, the theme fetches star and fork counts from api.github.com on every docs page, a third-party request. -->
