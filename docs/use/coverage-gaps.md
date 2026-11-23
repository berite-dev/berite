---
revision_date: 2026-11-23
---

# Coverage gaps

"0 findings" can mean two things: nothing is wrong, or nothing was checked. Coverage gaps tell them apart. Each scan lists the files and services it couldn't fully check, why, and how to fix that.

In the app, open a scan. Its gaps are in panels under the counts, one per kind of check.

<a href="../assets/screens/scan-gaps-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-gaps-mobile-light.webp 1.5x"><img src="../assets/screens/scan-gaps-light.webp#only-light" alt="The coverage gap panels of a juice-shop scan: two package.json files whose dependencies were not checked because there is no lockfile, and GitHub workflow files whose licenses were not checked"></picture></a>
<a href="../assets/screens/scan-gaps-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-gaps-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-gaps-dark.webp#only-dark" alt="The coverage gap panels of a juice-shop scan: two package.json files whose dependencies were not checked because there is no lockfile, and GitHub workflow files whose licenses were not checked"></picture></a>

With the API, they are the scan's `coverage_gaps` in `GET /v1/scans/{id}`:

```json
{
  "file": "requirements.txt",
  "check": "vulnerabilities",
  "ecosystem": "PyPI",
  "count": 1,
  "examples": ["flask"],
  "reason": "not in the SBOM with an exact version (a plain == pin), so it was not matched against the vulnerability data",
  "fix": "pin"
}
```

Here `flask` had no exact version, so nobody could say which flask is installed or whether it is vulnerable.

## Kinds of gap

| `check` | What wasn't checked | Usual fix |
|---|---|---|
| `vulnerabilities` | Declared dependencies without an exact version, for example a `package.json` without a lockfile or a `requirements.txt` line without `==` <br>Also, for an image or tree on an end-of-life Linux distribution (for example Ubuntu 18.04 or Debian 10), one gap with `file: "."`, `ecosystem` set to the distribution (`"ubuntu 18.04"`; Alpine by its branch, `"alpine 3.18"`) and `count` set to its OS packages (deb, apk, rpm; npm, PyPI and other language packages use their own advisories and aren't counted): they were checked, but the distribution no longer publishes security fixes or advisories, so newer vulnerabilities in them stay unknown | Pin the version (`fix: "pin"`) or commit a lockfile (`fix: "lockfile"`). For an end-of-life distribution (`fix: ""`), move to a supported release, for example a newer base image |
| `licenses` | A lockfile with no license data, such as `yarn.lock`, `go.mod` or `requirements.txt` | None in Berite; the file format doesn't carry licenses |
| `code` | A Python file Bandit couldn't parse, a Go package gosec couldn't load (if it couldn't load any of the Go code, the gap is "Whole scan" and gosec's results are missing), Ruby inside templates and `Rakefile`s, or a code scanner whose report went over Berite's limit (32 MB or 20,000 findings), or whose report had one very long flagged line ("Bandit's report had a string over 1 MB" or "a value over 4 MB"): all its results are missing from that scan, and its earlier findings stay open | Fix the syntax error, or vendor Go dependencies. For a report over the limit, keep `BERITE_SAST_MIN_SEVERITY` at `medium` or higher |
| `reachability` | A Go module govulncheck couldn't load offline, or whose govulncheck report went over 32 MB, or had a string over 1 MB or a value over 4 MB | Vendor its dependencies (`go mod vendor`) |
| `ignore_file` | `.beriteignore` lines that were not applied: a pattern that matches half or more of the scanned files (`*`, `*.*`, `/`), a line Berite can't read, or the whole file when it is over 64 KiB, binary or a symlink | Name the folders or files to ignore, see [Triage](triage.md#lines-that-are-not-applied) |
| `cloud` | A cloud service the scanner couldn't read, with the error, such as `AccessDeniedException`, or a Google Cloud service whose API is turned off in the project ("sqladmin API disabled") | Grant the read-only policies in [Cloud accounts](cloud-accounts.md). For a turned-off API, nothing: that service isn't in use there |

For Rust, an `.rs` file that Opengrep can parse only in part gets a `code` gap, and its earlier findings stay open. Berite leaves Cargo's build output and vendored crates out of the code check: `target/` and `vendor/` next to a `Cargo.toml`, and `.cargo/`. One Rust `code` gap names these folders, and findings already in them stay open.

`unchecked_dependencies` on the scan counts only the `vulnerabilities` gaps.

Findings in a file or service with a gap stay as they were. Berite won't mark them fixed just because nothing was checked.
