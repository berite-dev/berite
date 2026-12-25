---
revision_date: 2026-12-25
---

# Adding a scanner

Each scanner Berite runs is a value of the `scanner` type in `internal/scan/`: its image, command, environment, finding kind and version. Gitleaks, in `internal/scan/scanner.go`, is the smallest example to copy. Betterleaks, next to it, shows a scanner without SARIF output: `eachBetterleaks` reads its JSON Lines report, and its unit test builds the report lines in code instead of reading a recorded output.

## What a new scanner needs

1. **An image** in `deploy/<tool>/Dockerfile`. Pin every download by version and checksum, run as a non-root user, and keep the image small; most of ours are distroless. The worker never pulls images, so compose must download or build it.
2. **A compose service** in `compose.yaml` that builds the image and runs a quick self-check at `up`, like the other scanners.
3. **A `scanner` value** in `internal/scan/`, and an image setting, `BERITE_<TOOL>_IMAGE`, read in `cmd/berite/main.go`.
4. No network. Code scanners get none. If the tool updates itself or phones home, switch that off in `env`, the way Syft and Grype do. Data it needs comes from `dbupdate`, read-only.
5. **A parser** that turns its output into findings of one of the existing kinds. SARIF output is easiest.
6. **Tests** with a recorded output in `internal/scan/testdata/`, and one that runs the real image.
7. **The notice** for its license in `web/landing/lawyers.txt`, and a line in [What Berite checks](../use/checks.md).

Only add scanners under an OSI-approved open-source license.

!!! warning "Not verified yet"
    This page sums up how the existing scanners are built. Nobody has followed it from start to finish for a new scanner yet.
