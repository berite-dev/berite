<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/readme-header-dark.svg">
  <img alt="Berite" src="docs/assets/readme-header-light.svg" height="96">
</picture>

# Berite

Open-source security scanners in one self-hosted install

Berite runs open-source security scanners on your own server and merges their reports into one list. For teams that keep code in-house.

- **One list:** every scanner's report goes into one list. Duplicates become one finding that names each source.
- **Secrets and dependencies:** keys and tokens in code; known vulnerabilities and licences in dependencies, with the versions that fix them.
- **Code and infrastructure:** static checks for source code and infrastructure-as-code files.
- **Web apps and container images:** checks against web apps you own (off by default) and images on your Docker host or in your Harbor, Gitea or Forgejo registry.
- **Servers:** known vulnerabilities in Linux VMs and, if you switch it on, Windows VMs. Each sends its own report; Berite never logs in.
- **Cloud accounts:** read-only checks of AWS, Azure, Google Cloud and Oracle Cloud (OCI) accounts.
- **Pull requests, triage and exports:** checks on GitHub, GitLab, Gitea and Forgejo pull requests; mark findings as false positive or accepted risk; export SBOMs (CycloneDX, SPDX) and SARIF.

Every scanner runs in a locked-down container on your machine. The scanners and their versions are listed in [lawyers.txt](web/landing/lawyers.txt).

Status: version 0.17.0. It's early, so expect rough edges and breaking changes before 1.0. <!-- x-release-please-version -->

## Quick start

Needs Docker Engine 26+ with Compose 2.20.2+, and about 7 GB of free disk for the vulnerability data. Use rootless Docker or a server or VM that does nothing else: the worker reaches Docker only through `docker-guard`, but the guard itself holds the Docker socket.

```sh
git clone https://github.com/berite-dev/berite.git && cd berite
git checkout "$(git describe --tags --abbrev=0)"   # the newest release
cp .env.example .env && chmod 600 .env
# fill in .env: the four POSTGRES_*PASSWORD values (openssl rand -hex 24 each),
#   BERITE_FINGERPRINT_KEY (openssl rand -hex 32; back it up),
#   BERITE_SCAN_ROOT, SCAN_UID/SCAN_GID, DOCKER_GID, BERITE_VULNDB_DIR, BERITE_BLOB_DIR
set -a; . ./.env; set +a
mkdir -p "$BERITE_VULNDB_DIR" "$BERITE_BLOB_DIR" && chmod 750 "$BERITE_VULNDB_DIR" "$BERITE_BLOB_DIR"
docker compose up -d --wait
docker compose run --rm dbupdate   # vulnerability data, needed before the first scan
docker compose exec api /berite admin yourname   # makes you the first Admin
```

Open the link the last command prints, choose a password and sign in. From then on, Berite is at http://berite.localhost:8080/app/.

To use the API, make a token under **My account** → **New token**. Run this line, paste the token and press Enter:

```sh
read -rs BERITE_TOKEN && auth="Authorization: Bearer $BERITE_TOKEN"
```

Then scan a folder under `BERITE_SCAN_ROOT` and read the results:

```sh
curl -s -H "$auth" -H 'Content-Type: application/json' -d '{"path":"myrepo"}' http://127.0.0.1:8080/v1/scans   # {"id":1,"status":"queued"}
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1   # status, findings, sources
curl -s -H "$auth" http://127.0.0.1:8080/v1/findings   # one list, duplicates merged
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1/sbom -o sbom.cdx.json
curl -s -H "$auth" http://127.0.0.1:8080/v1/scans/1/sarif -o findings.sarif
```

To run Berite on a Kubernetes cluster instead, follow [Install with Helm](https://docs.berite.dev/run/helm/install/).

## Documentation

The documentation is at <https://docs.berite.dev>, and a Docker Compose install also serves it at `/docs/`. Its source is in [docs/](docs/).

## Contributing

- Read [CONTRIBUTING.md](CONTRIBUTING.md) before you open a pull request.
- Set up a development environment with the [Contribute section](docs/contribute/index.md) of the documentation.
- Read the [Code of conduct](CODE_OF_CONDUCT.md).
- Report security issues to security@berite.dev, not in public issues.

## License

Berite is distributed under [AGPL-3.0-only](LICENSE).
