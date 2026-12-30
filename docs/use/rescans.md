---
revision_date: 2026-12-30
---

# Scheduled rescans

New vulnerabilities are published every day. A package that was fine last week can have a CVE today. Scheduled rescans scan everything again so your list stays current without anyone starting a scan.

Your administrator turns them on with `BERITE_RESCAN_INTERVAL`, for example `24h` (at least `1m`; empty means off). Berite then rescans every folder, repository branch, image, web app, cloud account and [imported SBOM](sbom-import.md) whose last finished scan is older than that. In the app, the latest scan of each thing shows when the next one is due under **Details**; the API has it as `next_rescan_at` in `GET /v1/scans/{id}`.

<a href="../assets/screens/scan-exports-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-exports-mobile-light.webp 1.5x"><img src="../assets/screens/scan-exports-light.webp#only-light" alt="The Details panel of a scan with Next rescan set one day after it finished, next to its Exports panel"></picture></a>
<a href="../assets/screens/scan-exports-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-exports-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-exports-dark.webp#only-dark" alt="The Details panel of a scan with Next rescan set one day after it finished, next to its Exports panel"></picture></a>

- Each thing gets at most one queued rescan.
- A repository is rescanned on its default branch, not commit by commit.
- A repository that already has a queued scan, for example from a webhook, gets no extra rescan.
- Something whose last scan failed because it can't be scanned as it is (the image is gone, the folder was removed, the repository was deleted, it's too large) isn't rescanned until a scan you start by hand succeeds.
- An [image from your registry](registries.md) is scanned even if it never was before, and again after any error. If it didn't change, Berite checks only its packages again and downloads nothing: see [What "same image" means](registries.md#what-same-image-means).
- An imported SBOM is rescanned from Berite's stored copy of the product's last SBOM, matched against the latest vulnerability data; nobody uploads it again. It uses the newest SBOM whose scan finished: an SBOM whose import failed, for example with `scanner_oom`, is skipped. If that copy is gone (`sbom_missing`), import the SBOM again.

!!! warning "Not verified yet"
    Scheduled rescans weren't run on our fresh test install. Rescans of imported SBOMs were: with `BERITE_RESCAN_INTERVAL=1m`, each product got a new `sbom` scan with the same components a minute after its last one. So were rescans of images from a small stand-in for Harbor, at the same interval: lines never scanned before started within a minute, unchanged images got their packages checked again without a download, and lines whose scan had failed were scanned again.
