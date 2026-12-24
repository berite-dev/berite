---
revision_date: 2026-12-24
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

A scan keeps about 64 KB of gaps. Past that, the rest of each check's file gaps become one "Whole scan" gap (`file` `.`) whose `count` adds up theirs and whose `reason` says how many files it stands for. Open IaC findings in the files a folded `iac` gap stands for still stay open.

## Kinds of gap

| `check` | What wasn't checked | Usual fix |
|---|---|---|
| `vulnerabilities` | Declared dependencies without an exact version, for example a `package.json` without a lockfile or a `requirements.txt` line without `==` <br>Also a lockfile Berite found no package in (a merge conflict, a syntax error, or only development packages) while the manifest next to it declares some or can't be read either; its earlier findings stay open. `npm-shrinkwrap.json` or `pylock.toml` alone doesn't count as a lockfile <br>Also one "Whole scan" gap when a tree has over 8 MB of manifest and lockfile paths: none of them is checked for gaps, and earlier dependency findings stay open <br>Also, for an image or tree on an end-of-life Linux distribution (for example Ubuntu 18.04 or Debian 10), one gap with `file: "."`, `ecosystem` set to the distribution (`"ubuntu 18.04"`, in lower case; Alpine by its branch, `"alpine 3.18"`) and `count` set to its OS packages (deb, apk, rpm; npm, PyPI and other language packages use their own advisories and aren't counted): they were checked, but the distribution no longer publishes security fixes or advisories, so newer vulnerabilities in them stay unknown. Package URLs that name the distribution without a release (`distro=debian`) give no such gap, since the release can't be told <br>For an [imported SBOM](sbom-import.md), a "Whole scan" gap for its components without a package URL ("has no package URL, so it was not matched by package name and version"), and one for all the package URL types no vulnerability data here covers, such as `pkg:generic` (`ecosystem` is the type, or `mixed` when there are several; the examples read `type/name`) | Pin the version (`fix: "pin"`) or commit a lockfile (`fix: "lockfile"`). For a lockfile with no package in it, repair it or create it again. For an end-of-life distribution (`fix: ""`), move to a supported release, for example a newer base image. For an imported SBOM, ask its maker for one with package URLs |
| `licenses` | A lockfile with no license data, such as `yarn.lock`, `go.mod` or `requirements.txt`, or an imported SBOM with no license data at all <br>Also one "Whole scan" gap when Grant's reports were too big to hold ("Grant's report was over 16 MB to hold"): Grant's results are missing from that scan, and its open license findings stay open | None in Berite for most formats; the file doesn't carry licenses. For `go.mod`, `fix` names the step: set `BERITE_GO_MODCACHE` (see below), or, when it is set, run `go mod download` so the modules are in the cache. For Grant's report over 16 MB, scan smaller folders |
| `code` | A Python file Bandit couldn't parse, a file Opengrep skips by its name (`*.min.js`, whatever it holds), a `node_modules` folder (third-party packages, left out on purpose: one gap per folder), a Go package gosec couldn't load (if it couldn't load any of the Go code, the gap is "Whole scan" and gosec's results are missing), Ruby inside templates and `Rakefile`s, PHP inside Blade templates and in `.inc` or `.php5`-style files, Scala scripts and sbt builds (`.sc`, `.sbt`), C# and Visual Basic inside Razor views and Web Forms pages, C# scripts (`.csx`, `.cake`) and `.ashx`/`.asmx` handlers, Visualforce pages and components (`.page` and `.component` files with the `-meta.xml` file Salesforce writes next to them), C++ in `.H`, `.h++` and Arduino `.ino` files, Elixir inside EEx and HEEx templates (`.eex`, `.heex`, `.leex`), Lua inside nginx configs (`content_by_lua_block` and the other `*_by_lua` directives), the code inside other templates (Jinja, Nunjucks, Twig, Liquid, Handlebars, Mustache, EJS and Go template files: only the template and HTML rules read them), a Vue component whose script blocks Berite couldn't read (over 1 MB, not a regular file, a `lang` other than JavaScript or TypeScript) or that Opengrep could parse only in part, or a code scanner whose report went over Berite's limit (32 MB or 20,000 findings), or whose report had one very long flagged line ("Bandit's report had a string over 1 MB" or "a value over 4 MB"), or a tree with too many file names for Opengrep to list ("Opengrep's file list was over 8 MB"): all its results are missing from that scan, and its earlier findings stay open | Fix the syntax error. For a Go package whose modules are missing, vendor them, or follow `fix` (see below). For a report over the limit, keep `BERITE_SAST_MIN_SEVERITY` at `medium` or higher. For Opengrep's file list, scan smaller folders |
| `reachability` | A Go module govulncheck couldn't load offline, or whose govulncheck report went over 32 MB, or had a string over 1 MB or a value over 4 MB | Vendor its dependencies (`go mod vendor`), or follow `fix` (see below) |
| `iac` | A file with an inline Trivy or tfsec ignore comment, such as `#trivy:ignore:AVD-AWS-0107` or `#tfsec:ignore:aws-ec2-no-public-ingress-sgr`, anywhere on a line as Trivy reads it (Terraform JSON, `.tf.json` and `.tofu.json`, included), or a file over 4 MB, which Berite can't check for them (`count` 0). `count` is the number of such comments, `examples` are the first 5. Trivy skips the misconfigurations they name, and anyone who can commit to the repo can add one, so Berite keeps the file's open IaC findings open, and new ones in it may be missing. On a pull or merge request, such a gap makes the commit status `error` and the comment names the file <br>For a container image, the gap is at `image config`: an inline ignore comment in the image history (a `RUN … # trivy:ignore:…` line), or a history Trivy can't parse, so no image config check ran. The classic builder drops quotes from the history, so `LABEL description="My app image"` is enough. Its open IaC findings stay open <br>A Dockerfile, Terraform or YAML file Opengrep couldn't check or read only in part (over 1 MB, a parse error, not valid UTF-8): `ecosystem` names the file type (`Dockerfile`, `Terraform`, `YAML`) and `examples` say why. The file's open Opengrep findings stay open; Trivy's findings there are not affected, and such a gap doesn't change a pull or merge request's status <br>A Dockerfile, YAML or JSON file that had Trivy findings and is now missing from Trivy's results, as happens on a syntax error (`count` 0): its open findings stay open, and on a pull or merge request the commit status is `error`. A Terraform file Trivy couldn't read does the same for its whole folder, because Trivy checks a folder as one: a typo in `variables.tf` can hide a finding in `main.tf`. Findings in other folders that depend on the broken file can still be marked fixed <br>Also one "Whole scan" gap when Trivy's report went over 32 MB or 20,000 findings, or had a string over 1 MB or one check over 4 MB ("Trivy's report was over 32 MB"): all of Trivy's results are missing from that scan, and its open findings stay open | Remove the comment. For an image history Trivy can't parse, build with BuildKit or write the label without spaces. To accept a finding, ignore it in Berite instead (`.beriteignore` or [Triage](triage.md)). For a file Opengrep couldn't check or Trivy couldn't read, fix its syntax or split it. If the file no longer holds any infrastructure code, ignore its old findings. For Trivy's report over the limit, scan smaller folders |
| `ignore_file` | `.beriteignore` lines that were not applied: a pattern that matches half or more of the scanned files (`*`, `*.*`) in a file that differs from the default branch's, `/`, a line Berite can't read, or the whole file when it is over 64 KiB, binary or a symlink | Name the folders or files to ignore, see [Triage](triage.md#lines-that-are-not-applied) |
| `vex` | A repository VEX file that was not applied: not OpenVEX or CycloneDX VEX (CSAF, for example), over 1 MiB, a symlink or a folder in `.vex/`; the example says why <br>Also one "Whole scan" gap when statements said `not_affected` or `fixed` for malware, which VEX never ignores; `count` is the malware findings that stay open | Fix or convert the file, see [VEX](vex.md#files-in-the-repository). For malware, nothing: remove the package |
| `cloud` | A cloud service the scanner couldn't read, with the error, such as `AccessDeniedException`, or a Google Cloud service whose API is turned off in the project ("sqladmin API disabled") | Grant the read-only policies in [Cloud accounts](cloud-accounts.md). For a turned-off API, nothing: that service isn't in use there |
| `cloud` on a cluster scan | Checks that did not run, per category: the kubelet's settings, a managed cluster's API, or something the token may not list | Apply the account in [Kubernetes clusters](kubernetes.md). For the kubelet and managed cluster checks, nothing: Berite does not run them. |
| `crypto` | An image's certificates and keys, when the crypto check failed or couldn't read what it found; one "Whole scan" gap. The image's open crypto findings stay open (for files it got nothing from, only those at them) <br>Also one "Whole scan" gap when the crypto inventory is over 8 MB as CycloneDX: it is left out of the SBOM export, and the crypto findings were checked as usual | Scan again; see [Crypto findings](crypto.md#when-the-check-cant-run). For an inventory over 8 MB, nothing: only the export lacks it |
| `secrets` | Every file of a folder, repository or image, for one of the two secret scanners; one "Whole scan" gap per scanner, with that scanner in `scanner` (`gitleaks` or `betterleaks`) and in `reason`. `examples` says why: `killed at its memory limit` when it ran out of memory (for example on one huge file full of tokens), or `scan incomplete` when Betterleaks ran longer than 5 minutes (for example on a huge zip in the repository) or said itself that its scan is incomplete, or `report over its read budget` when it reported more secrets than Berite reads back in one scan (8 GiB of files). That scanner's results (past the read budget, the rest of them) are left out and its open secret findings stay open; the other scanner's results count, and the other checks ran. On a pull or merge request, it makes the commit status `error`. A gap from before Betterleaks has no `scanner`: it is Gitleaks' | Find the file that blows up the secret scan (one huge file, or a huge archive for `scan incomplete`), remove it or move it out of the repository, and scan again |

In the app, secrets gaps are in the panel **Secrets not fully checked**, one row per scanner. When Betterleaks didn't finish, its row reads "Betterleaks did not finish its scan, so it did not check every file for secrets and its earlier secret findings stay open", with the example `scan incomplete`. If Gitleaks has no row of its own, it checked every file in that scan, and its results count. See [Troubleshooting](../run/troubleshooting.md#secrets-not-fully-checked).

For Rust, an `.rs` file that Opengrep can parse only in part gets a `code` gap, and its earlier findings stay open. Berite leaves Cargo's build output and vendored crates out of the code check: `target/` and `vendor/` next to a `Cargo.toml`, and `.cargo/`. One Rust `code` gap names these folders, and findings already in them stay open.

For Java, Kotlin and Scala, a file that Opengrep can parse only in part gets a `code` gap too, and its earlier findings stay open. This happens with some newer syntax, such as Kotlin's explicit backing fields or type annotations on Java varargs.

The same holds for C#, Visual Basic and Apex, for example with some newer C# syntax or Apex DML that runs in user mode (`update as user`). Opengrep reads every `.cls` file as Apex, so a LaTeX class file can show up as an Apex gap.

The same holds for Hack, Move and Circom, for example a Sui Move `abort` without an error code, an Aptos cast written after a closing bracket (`(x << 16) as u64`), or a Circom hex number in some positions. A Hack file with the `.php` extension shows up as a PHP gap. Opengrep reads `.hh` files as Hack, but Berite's Hack rules skip them, because most `.hh` files are C++ headers.

For Python and Go, Opengrep reads `.py`, `.pyi` and `.go` files and executable scripts that start with a `#!` line naming python; a file it can parse only in part gets a `code` gap, and its earlier findings stay open. It leaves vendored Go modules (`vendor/` next to a `go.mod`) out on purpose: one Go `code` gap names the folder, and findings already in it stay open.

C, C++, Swift and Dart files get such gaps more often: Opengrep reads C and C++ without running the preprocessor, so a file that uses its own macros in odd places (a format macro next to a string, a calling-convention macro) is parsed only in part. Swift macros such as `#expect` and some newer Swift and Dart syntax do the same.

Opengrep has no Objective-C parser and reads `.h` files as C. The headers it can parse only in part in a folder with `.m` or `.mm` files get one Objective-C `code` gap per folder, and their earlier findings stay open. Berite leaves CocoaPods dependencies (`Pods/` next to a `Podfile`) out of the code check: one CocoaPods `code` gap names these folders, and findings already in them stay open.

Elixir, Solidity and Lua files get them too: Opengrep parses some newer Solidity only in part (named mapping parameters, `assembly ("memory-safe")`), and it doesn't parse a `.lua` file that starts with a `#!` line at all. Each is a `code` gap for that file.

Clojure, Crystal, Julia, OCaml and R files get them too: Opengrep parses a Crystal named argument called `as` (`db.query_one(sql, as: String)`) and the short block form `&.[key]` only in part, and Dream templates (`.eml.ml`) mix HTML into OCaml: each such file is a `code` gap. Opengrep doesn't read executable scripts that start with `#!/usr/bin/env Rscript`, `julia` or `bb`: they are a `code` gap too.

For Vue, Opengrep has no parser for single-file components (`.vue`). Berite copies each component's `<script>` and `<script setup>` blocks out before the scan, as JavaScript or TypeScript by their `lang`, so the JavaScript and TypeScript rules check them, data flow included, and report on the component's own lines. The templates are read only by Berite's Vue rules, as text. A script block with a `src` attribute is not copied: the file it names is checked on its own. A component whose scripts Berite couldn't copy (over 1 MB, not a regular file, a `lang` such as `coffee`) or that Opengrep could parse only in part, skipped (minified) or stopped on gets a gap of its own, and its earlier findings stay open.

`unchecked_dependencies` on the scan counts only the `vulnerabilities` gaps.

One scanner can list up to 5,000 files with a gap. Past that, the rest become one "Whole scan" gap that counts them, and that scanner's earlier findings all stay open.

On a pull or merge request, Berite's comment names the `code` and `vulnerabilities` gaps the default branch doesn't have, under **Left unchecked by this change**: the first 5, then how many more there are. They don't change the commit status. A gap the default branch already has isn't named again, even when the change edits that file or folder.

Findings in a file or service with a gap stay as they were. Berite won't mark them fixed just because nothing was checked.

## Go modules and the module cache

Scanners run offline, so a Go module whose dependencies aren't vendored can't be fully loaded: gosec can't type-check the packages that import them (a `code` gap), govulncheck can't load the module (a `reachability` gap, and its findings' `reachable` stays `null`), and `go.mod` carries no licenses (a `licenses` gap). An admin can point Berite at a Go module cache on the host with [`BERITE_GO_MODCACHE`](../run/configuration.md#scans); the three checks then read the dependencies from it, read-only.

These gaps say in `fix` what to do. With `BERITE_GO_MODCACHE` unset:

```json
"fix": "Set BERITE_GO_MODCACHE (worker and docker-guard) to a Go module cache that holds this module's dependencies, for example the path `go env GOMODCACHE` prints, then scan again"
```

With it set, a module that still has a gap needs modules that aren't in the cache yet:

```json
"fix": "Run `go mod download` in this module on the host whose module cache BERITE_GO_MODCACHE points at, then scan again"
```

The `licenses` gap of such a `go.mod` then has the reason "these Go modules are not in the Go module cache (or it holds no license file for them), so their licenses were not checked". Berite doesn't report a Go module without a license file as a license finding: it can't tell that apart from a module missing from the cache.
