---
revision_date: 2026-12-27
---

# Coverage gaps

"0 findings" can mean two things: nothing is wrong, or nothing was checked. Coverage gaps tell them apart. Each scan lists the files and services it couldn't fully check, why, and how to fix that.

In the app, open a scan. Its gaps are in panels under the counts, one per kind of check.

<a href="../assets/screens/scan-gaps-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-gaps-mobile-light.webp 1.5x"><img src="../assets/screens/scan-gaps-light.webp#only-light" alt="The coverage gap panels of a juice-shop scan: two package.json files whose dependencies were not checked because there is no lockfile, and GitHub workflow files whose licenses were not checked"></picture></a>
<a href="../assets/screens/scan-gaps-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/scan-gaps-mobile-dark.webp 1.5x"><img src="../assets/screens/scan-gaps-dark.webp#only-dark" alt="The coverage gap panels of a juice-shop scan: two package.json files whose dependencies were not checked because there is no lockfile, and GitHub workflow files whose licenses were not checked"></picture></a>

Findings in a file or service with a gap stay as they were. Berite won't mark them fixed just because nothing was checked. The few exceptions are named in their section.

A gap that isn't about one file is listed as **Whole scan**. For the JSON, see [In the API](#in-the-api).

## Kinds of gap

Select a title to see every case and what to do about it.

| In the app | What it means | What to do first |
|---|---|---|
| [Vulnerabilities not checked](#vulnerabilities-not-checked) | Some dependencies have no exact version, or no complete vulnerability data | Pin the versions or commit a lockfile |
| [Licenses not checked](#licenses-not-checked) | A file lists packages but not their licenses | Nothing for most formats. For Go, set up the module cache |
| [Code not checked](#code-not-checked) | A code scanner skipped a file, read only part of it or did not finish | Fix the syntax error, if there is one |
| [Reachability not checked](#reachability-not-checked) | Berite can't tell whether your Go code calls the vulnerable code | Run `go mod vendor` in the module |
| [IaC not fully checked](#iac-not-fully-checked) | A comment hides findings, or a scanner couldn't read an infrastructure file | Remove the comment or fix the file |
| [Cloud checks not run](#cloud-checks-not-run) | The scanner couldn't read a cloud service | Grant the read-only policies |
| [Cluster checks not run](#cluster-checks-not-run) | Some checks of a Kubernetes cluster did not run | Apply the read-only account |
| [.beriteignore not fully applied](#beriteignore-not-fully-applied) | Some lines, or the whole file, were not applied | Name the folders or files to ignore |
| [VEX not fully applied](#vex-not-fully-applied) | A VEX file or statement was not applied | Fix or convert the file |
| [Crypto not fully checked](#crypto-not-fully-checked) | An image's certificates and keys were not all checked | Scan again |
| [Secrets not fully checked](#secrets-not-fully-checked) | One of the two secret scanners didn't finish | Move the huge file or archive out of the repository |
| [Web app not fully checked](#web-app-not-fully-checked) | ZAP did not reach every page, or an Artemis check crashed | Scan again, for ZAP when the site answers faster |
| [Other checks not run](#other-checks-not-run) | A kind of gap the app has no panel for | Read the reason in the panel |

### Vulnerabilities not checked

| What happened | What to do |
|---|---|
| A dependency has no exact version, for example a `requirements.txt` line without `==` | Pin the version |
| A `requirements.txt` line installs from a URL, a path or with `-e`: "Installed from a URL, a path or in editable mode (-e), so there is no version to match against the vulnerability data and its earlier findings stay open". Your own project (`-e .`) isn't counted | Nothing in Berite. If the package is also on PyPI, you can pin that release with `==` instead |
| A dependency in a `pom.xml` has no exact version: "No resolved version (missing, set by a parent POM or BOM, an undefined property or a range), so it was not matched against the vulnerability data and its earlier findings stay open" | Write the exact version in that `pom.xml` |
| A manifest such as `package.json` has no lockfile. `npm-shrinkwrap.json` or `pylock.toml` alone doesn't count as one | Commit a lockfile |
| Berite found no package in a lockfile (a merge conflict, a syntax error, or only development packages), while the manifest next to it, or one in a folder below that uses this lockfile, declares some or can't be read either. The lockfile's earlier findings stay open | Repair the lockfile or create it again |
| An image, folder or repository is on an end-of-life Linux distribution, for example Ubuntu 18.04 or Debian 10. Its OS packages (deb, apk, rpm) were checked, but newer vulnerabilities in them stay unknown | Move to a supported release, for example a newer base image |
| Components of an [imported SBOM](sbom-import.md) have no package URL: "has no package URL, so it was not matched by package name and version" | Ask the SBOM's maker for one with package URLs |
| Components of an imported SBOM have a package URL type that no vulnerability data here covers, such as `pkg:generic` | Nothing in Berite |
| "OSV-Scanner failed on this scan, so these packages were matched against Grype's vulnerability data only". OSV-Scanner's earlier findings stay open | Run `docker compose run --rm dbupdate` and scan again. If the gap comes back, look for `osv-scanner failed` in [the worker's log](../run/troubleshooting.md#a-scan-failed). If it ran out of memory, scan smaller folders |
| Whole scan: "The dependency catalog (Syft) ran out of memory, so no dependency or license was checked and earlier findings stay open". The scan has no SBOM to download | Find the file that causes it, such as a huge lockfile or a JAR that unpacks to gigabytes. Remove it or move it out of the repository, and scan again. Or scan smaller folders |
| Whole scan: a tree has over 8 MB of manifest and lockfile paths and names of packages without a version. None of them is checked for gaps, and earlier dependency findings stay open | Nothing in Berite: the limit isn't a setting |

If a `requirements.txt` has URL, path or `-e` lines and also other lines without an exact version, one gap covers both. Its message is the one about exact versions, and ends with how many lines are URL, path or `-e` installs.

When a package loses its exact version, for example because `flask==0.12` becomes `flask` or a lockfile is deleted, its earlier findings stay open. They turn fixed once the package is gone, or its version is known again and safe. [Fixed means "could have seen it"](findings.md#fixed-means-could-have-seen-it) has the details.

An end-of-life distribution no longer publishes security fixes or advisories. npm, PyPI and other language packages use their own advisories, so this gap doesn't count them. Package URLs that name the distribution without a release (`distro=debian`) give no such gap, because Berite can't tell the release.

### Licenses not checked

| What happened | What to do |
|---|---|
| A lockfile has no license data, such as `yarn.lock` or `requirements.txt` | Nothing in Berite for most formats: the file doesn't carry licenses |
| A `go.mod` has no license data. Earlier license findings of the packages it still lists stay open | Set `BERITE_GO_MODCACHE`. If it is set, run `go mod download` so the modules are in the cache. See [Go modules](#go-modules-and-the-module-cache) |
| An imported SBOM has no license data at all | Nothing in Berite |
| Whole scan: "The dependency catalog (Syft) ran out of memory, so no dependency or license was checked and earlier findings stay open" | Find the file that causes it, see [Vulnerabilities not checked](#vulnerabilities-not-checked) |
| Whole scan: "Grant's report was over 16 MB to hold". Grant's results are missing from the scan, and its open license findings stay open | Scan smaller folders |

When a file had license data before and has none now, for example because `BERITE_GO_MODCACHE` is no longer set, its earlier license findings stay open as long as it still lists the package.

### Code not checked

If all of a scanner's results are missing from a scan, that scanner's earlier findings stay open.

| What happened | What to do |
|---|---|
| Bandit couldn't parse a Python file | Fix the syntax error |
| Opengrep could parse a file only in part, or doesn't read that type of file | Fix the syntax error, if there is one. If not, nothing in Berite: see [By language](#by-language) |
| Opengrep skips a file by its name: `*.min.js`, whatever it holds | Nothing in Berite |
| A `node_modules` folder is left out on purpose, because it holds third-party packages. There is one gap per folder | Nothing |
| HAML and Slim templates: "Opengrep has no HAML or Slim parser: these templates (and the Ruby inside them) were not checked". There is one gap per folder | Nothing in Berite |
| Scripts without a file extension: "Opengrep did not check these extension-less scripts (a #! line it does not recognise, or not executable), so their earlier findings stay open". There is one gap per folder and language | Make the script executable, or use a `#!` line Opengrep reads, such as `#!/usr/bin/env node` instead of `#!/bin/env node`. For a tool it doesn't know, such as `bun`, nothing in Berite |
| gosec couldn't check the types in a Go package, because a module it needs isn't there: "gosec could not type-check this package offline". Some of its checks don't run on that package, nor on packages that import it, and their earlier findings stay open | Vendor the missing modules or follow the gap's fix. See [Go modules](#go-modules-and-the-module-cache) |
| "gosec ran out of memory during this scan, which may be why it could not fully check this package". Some of its checks didn't run there, and their earlier findings stay open. A missing Go module in something the package imports looks the same | Scan again, or scan a smaller folder. The memory limit isn't a setting |
| gosec couldn't load a Go package. If it couldn't load any of the Go code, the gap is "Whole scan" and all of gosec's results are missing | If modules are missing, vendor them or follow the gap's fix. See [Go modules](#go-modules-and-the-module-cache) |
| Whole scan: "gosec found no Go package it could load (no .go files outside vendor folders, or none for this platform), so no Go code was checked". gosec's earlier findings are marked fixed | Nothing, if the folder has no Go code of its own. For code that builds only on another platform, such as Windows, nothing in Berite: gosec runs on Linux |
| Whole scan: "Opengrep did not finish (still running after 10m0s), so no file was checked by it and earlier findings stay open". If it ran out of memory, the gap says "killed at its memory limit" instead | Scan smaller folders. That also helps you find the file that causes it, which the gap can't name. The 10 minutes and the 1 GiB of memory aren't settings |
| Whole scan: a scanner's report went over 32 MB or 20,000 findings. All its results are missing | Keep `BERITE_SAST_MIN_SEVERITY` at `medium` or higher |
| Whole scan: a scanner's report had one very long flagged line ("Bandit's report had a string over 1 MB" or "a value over 4 MB"). All its results are missing | Nothing in Berite: the limits aren't settings |
| Whole scan: "Opengrep's file list was over 8 MB", because the tree has too many file names. All its results are missing | Scan smaller folders |

#### By language

A file that Opengrep can parse only in part gets a gap, and its earlier findings stay open. C, C++, Swift and Dart files get such gaps more often than others.

| Language | Not checked, or only in part |
|---|---|
| Apex | In part: DML that runs in user mode (`update as user`). <br>Opengrep reads every `.cls` file as Apex, so a LaTeX class file can show up as an Apex gap |
| C, C++ | In part: files that use their own macros in odd places, such as a format macro next to a string or a calling-convention macro. Opengrep doesn't run the preprocessor |
| C++ | Not at all: `.H`, `.h++` and Arduino `.ino` files |
| C#, Visual Basic | In part: files with syntax Opengrep doesn't know, such as some newer C# syntax. <br>Not at all: code inside Razor views and Web Forms pages, C# scripts (`.csx`, `.cake`), `.ashx` and `.asmx` handlers |
| Circom | In part: a hex number in some positions |
| Clojure | In part: files Opengrep can't fully parse. <br>Not at all: executable scripts that start with `#!/usr/bin/env bb` |
| CocoaPods | Left out on purpose: `Pods/` next to a `Podfile`. One CocoaPods gap names these folders, and findings already in them stay open |
| Crystal | In part: a named argument called `as` (`db.query_one(sql, as: String)`) and the short block form `&.[key]` |
| Elixir | In part: files Opengrep can't fully parse. <br>Not at all: Elixir inside EEx and HEEx templates (`.eex`, `.heex`, `.leex`) |
| Go | In part: `.go` files Opengrep can't fully parse. <br>Left out on purpose: vendored modules (`vendor/` next to a `go.mod`). One Go gap names the folder, and findings already in it stay open |
| Hack | In part: files Opengrep can't fully parse. One with the `.php` extension shows up as a PHP gap. <br>Not by the Hack rules: `.hh` files. Opengrep reads them as Hack, but most are C++ headers |
| Java, Kotlin | In part: some newer syntax, such as Kotlin's explicit backing fields or type annotations on Java varargs |
| Julia, R | In part: files Opengrep can't fully parse. <br>Not at all: executable scripts that start with `#!/usr/bin/env julia` or `#!/usr/bin/env Rscript` |
| Lua | In part: files Opengrep can't fully parse. <br>Not at all: `.lua` files that start with a `#!` line, and Lua inside nginx configs (`content_by_lua_block` and the other `*_by_lua` directives) |
| Move | In part: a Sui Move `abort` without an error code, or an Aptos cast after a closing bracket (`(x << 16) as u64`) |
| Objective-C | In part or not at all: headers in a folder with `.m` or `.mm` files, because Opengrep has no Objective-C parser and reads `.h` files as C. One gap per folder, and their earlier findings stay open |
| OCaml | In part: files Opengrep can't fully parse, such as Dream templates (`.eml.ml`), which mix HTML into OCaml |
| PHP | In part: PHP inside Blade templates. <br>Not at all: files with an extension like `.inc` or `.php5` |
| Python | In part: `.py` and `.pyi` files, and executable scripts that start with a `#!` line naming python, when Opengrep can't fully parse them |
| Ruby | Not at all: Ruby inside templates, and `Rakefile`s |
| Rust | In part: `.rs` files Opengrep can't fully parse. <br>Left out on purpose: Cargo's build output and vendored crates (`target/` and `vendor/` next to a `Cargo.toml`, and `.cargo/`). One Rust gap names these folders, and findings already in them stay open |
| Scala | In part: some newer syntax. <br>Not at all: Scala scripts and sbt builds (`.sc`, `.sbt`) |
| Solidity | In part: some newer syntax, such as named mapping parameters and `assembly ("memory-safe")` |
| Swift, Dart | In part: Swift macros such as `#expect`, and some newer Swift and Dart syntax |
| Templates | In part: Jinja, Nunjucks, Twig, Liquid, Handlebars, Mustache, EJS and Go template files. Only the template and HTML rules read them, not the code inside |
| Visualforce | In part: `.page` and `.component` files with the `-meta.xml` file Salesforce writes next to them |
| Vue | In part: the template, which only Berite's Vue rules read, as text. <br>Not at all, or in part: components whose scripts Berite couldn't copy or Opengrep couldn't fully read, see below |

Opengrep has no parser for Vue's single-file components (`.vue`). Berite copies each component's `<script>` and `<script setup>` blocks out before the scan, as JavaScript or TypeScript by their `lang`. The JavaScript and TypeScript rules then check them, data flow included, and report on the component's own lines. A script block with a `src` attribute is not copied: the file it names is checked on its own.

A Vue component gets a gap, and its earlier findings stay open, when:

- Berite couldn't copy its scripts: over 1 MB, not a regular file, or a `lang` other than JavaScript or TypeScript, such as `coffee`
- Opengrep could parse them only in part, skipped them (minified) or stopped on them

### Reachability not checked

[Reachability](checks.md#reachability-for-go) says whether your Go code calls the vulnerable code of a dependency. A module with a gap keeps its dependency findings, but they have no verdict.

| What happened | What to do |
|---|---|
| govulncheck couldn't load a Go module offline | Vendor its dependencies (`go mod vendor`), or follow the gap's fix. See [Go modules](#go-modules-and-the-module-cache) |
| govulncheck's report on a module went over 32 MB, or had a string over 1 MB or a value over 4 MB | Nothing in Berite: the limits aren't settings |
| Whole scan: "More Go modules than Berite checks per scan (20): reachability was not checked for these". The gap names the first folder left out | Scan folders with at most 20 Go modules each. For a repository, nothing in Berite: the limit isn't a setting |
| Whole scan: "The Go vulnerability DB is missing, empty or out of date (run `berite dbupdate`), so reachability was not checked". Out of date means over 30 days old | Run `docker compose run --rm dbupdate`, then scan again. See [Vulnerability data](../run/vulnerability-data.md) |

### IaC not fully checked

IaC is infrastructure as code: Terraform, Dockerfiles, Kubernetes YAML and the like. An inline Trivy or tfsec ignore comment, such as `#trivy:ignore:AVD-AWS-0107` or `#tfsec:ignore:aws-ec2-no-public-ingress-sgr`, makes Trivy skip the misconfigurations it names. Anyone who can commit to the repository can add one. So Berite keeps the file's open IaC findings open, and new ones in it may be missing. Some comments hide findings in other files too. The gap's reason then says so.

To accept a finding, don't use such a comment. Ignore the finding in Berite instead, with `.beriteignore` or in [Triage](triage.md).

| What happened | What to do |
|---|---|
| A file has an ignore comment, anywhere on a line as Trivy reads it. Terraform JSON (`.tf.json` and `.tofu.json`) is included | Remove the comment |
| An ignore comment is on the first line of a Terraform `module` block or on the line above it. It covers the module's own files too, so Trivy's open findings stay open in every file | Remove the comment |
| An ignore comment is in `values.yaml` or in a file with Helm helpers (`define`). It can end up in any template, so Trivy's open findings stay open in every file | Remove the comment |
| A file is over 4 MB, so Berite can't check it for ignore comments. Its open IaC findings stay open, and new ones may be missing | Split the file |
| Opengrep couldn't check a Dockerfile, Terraform or YAML file, or only in part: over 1 MB, a parse error, or not valid UTF-8. The file's open Opengrep findings stay open. Trivy's findings there are not affected | Fix its syntax or split it |
| A Dockerfile, YAML or JSON file had Trivy findings and is now missing from Trivy's results, as happens on a syntax error. Its open findings stay open | Fix its syntax or split it. If it no longer holds any infrastructure code, ignore its old findings |
| Trivy couldn't read a Terraform file. The open findings in its whole folder stay open, because Trivy checks a folder as one: a typo in `variables.tf` can hide a finding in `main.tf` | Fix its syntax or split it |
| Image: the image history has an ignore comment (a `RUN … # trivy:ignore:…` line). The gap is at `image config`, and the image's open IaC findings stay open | Remove the comment |
| Image: Trivy can't parse the image history, so no image config check ran. The gap is at `image config`, and the image's open IaC findings stay open | Build with BuildKit, or write the label without spaces. The classic builder drops quotes from the history, so `LABEL description="My app image"` is enough to cause this |
| Whole scan: Trivy's report went over a limit, for example "Trivy's report was over 32 MB". All of Trivy's results are missing from the scan, and its open findings stay open | Scan smaller folders |

When Trivy can't read a Terraform file, findings in other folders that depend on that file can still be marked fixed.

The limits of Trivy's report are 32 MB, 20,000 findings, 1 MB for one string and 4 MB for one check.

### Cloud checks not run

| What happened | What to do |
|---|---|
| "Access denied: the scanner's credentials may not read this". The gap has the error, such as `AccessDeniedException` | Grant the read-only policies in [Cloud accounts](cloud-accounts.md) |
| A Google Cloud service's API is turned off in the project ("sqladmin API disabled") | Nothing: that service isn't in use there |
| "The cloud API does not support a call these checks need (not offered in that region or partition, or not emulated)" | Nothing in Berite |
| "The service's API endpoint could not be reached (network, proxy allow-list or a region that is not enabled)" | Check the server's internet access, then scan again. If the region isn't enabled, or `cloud-proxy` doesn't [let the host through](../run/outbound.md#every-destination), nothing in Berite |
| "The service's answer could not be read by Prowler" | If the error is about throttling, such as `ThrottlingException`, scan again later. Otherwise nothing in Berite |
| "The check itself failed in Prowler, so it reported nothing" | Nothing in Berite |
| "Prowler dropped a result of this check it could not read, so its earlier findings stay open" | Nothing in Berite |
| "Prowler's error log could not be read in full, so any check here may have failed unseen: its earlier findings stay open". Every service in the scan gets this gap | Scan again. If the gap comes back, nothing in Berite. The gap names the cause |

### Cluster checks not run

The gaps are listed per category of checks.

| What happened | What to do |
|---|---|
| The token may not list something the checks need | Apply the account in [Kubernetes clusters](kubernetes.md#give-berite-read-only-access) |
| The checks read the kubelet's settings | Nothing: Berite does not run them |
| The checks ask a managed cluster's API | Nothing: Berite does not run them |
| "Part of the cluster's API did not answer, so these checks may have missed something (often a broken metrics-server: kubectl get apiservices)" | Run `kubectl get apiservices`, repair the API service that isn't available, then scan again |
| "Kubescape could not read what these checks need from the cluster" | Scan again. If the gap comes back, nothing in Berite |
| "Kubescape did not run these checks" | Nothing in Berite |

### .beriteignore not fully applied

[Triage](triage.md#lines-that-are-not-applied) has the details.

| What happened | What to do |
|---|---|
| A pattern matches half or more of the scanned files (`*`, `*.*`), in a file that differs from the default branch's | Name the folders or files to ignore |
| A line is `/` | Name the folders or files to ignore |
| Berite can't read a line | Correct the line |
| The whole file is over 64 KiB, binary or a symlink, so none of it was applied | Use a regular text file of at most 64 KiB |

### VEX not fully applied

[VEX](vex.md#files-in-the-repository) has the rules for files in the repository.

| What happened | What to do |
|---|---|
| A VEX file in the repository is not OpenVEX or CycloneDX VEX (CSAF, for example) | Convert the file |
| A VEX file is over 1 MiB, a symlink, or a folder in `.vex/`. The gap says which | Fix the file |
| "More than 32 VEX files: the rest were not read". Findings that only those files ignored are open again | Put your statements into at most 32 files. `.openvex.json` counts as one |
| Whole scan: statements said `not_affected` or `fixed` for malware, which VEX never ignores | Nothing in the VEX file: remove the package |

### Crypto not fully checked

| What happened | What to do |
|---|---|
| Whole scan: the crypto check of an image's certificates and keys failed, or couldn't read what it found. The image's open crypto findings stay open. If only some files gave nothing, only the findings at those files do | Scan again. See [Crypto findings](crypto.md#when-the-check-cant-run) |
| Whole scan: the crypto inventory is over 8 MB as CycloneDX. It is left out of the SBOM export. The crypto findings were checked as usual | Nothing: only the export lacks it |

### Secrets not fully checked

Berite checks every file of a folder, repository or image with two secret scanners, Gitleaks and Betterleaks. The panel has one row for each scanner that didn't finish. That scanner's results are left out, and its open secret findings stay open. The other scanner's results count, and the other checks ran.

| What happened | What to do |
|---|---|
| "killed at its memory limit": the scanner ran out of memory, for example on one huge file full of tokens | Find that file, remove it or move it out of the repository, and scan again |
| "scan incomplete": Betterleaks ran longer than 5 minutes, for example on a huge zip in the repository, or said itself that its scan is incomplete | Find the huge archive, remove it or move it out of the repository, and scan again |
| "report over its read budget": the scanner reported more secrets than Berite reads back in one scan (8 GiB of files). Only the results past that point are left out | Find the huge file, remove it or move it out of the repository, and scan again |

With "scan incomplete", the row reads "Betterleaks did not finish its scan, so it did not check every file for secrets and its earlier secret findings stay open". If Gitleaks has no row of its own, it checked every file in that scan. See also [Troubleshooting](../run/troubleshooting.md#secrets-not-fully-checked).

### Web app not fully checked

| What happened | What to do |
|---|---|
| Whole scan: ZAP did not reach every page. Its crawl stops after one minute, and a large or slow site needs longer. ZAP's open findings stay open | Scan again when the site answers faster |
| The site is too large for one minute, so the gap comes back with every scan | Check its old ZAP findings yourself and ignore the ones that are gone |
| "Artemis did not finish every check": a check crashed or ended with an error although the site answered. The row names it, for example `lfi_detector`. What the other checks found is saved, and Artemis' open findings stay open | Scan again |

Only the scanner in the row is affected. What the others reported is handled as usual.

### Other checks not run

This panel is for a kind of gap the app doesn't know, so that none is hidden. Each row gives the reason.

## Pull and merge requests

Some gaps turn the commit status into an error, because the change could hide a problem. Others don't change it, and only some of those are named in Berite's comment.

| Gap | Commit status | In the comment |
|---|---|---|
| Secrets: a secret scanner didn't finish | `error` | Named under **Not checked** |
| Code: all of a scanner's results are missing, for example because Opengrep did not finish | `error` | Named under **Not checked** |
| IaC: an ignore comment, a file over 4 MB, a file Trivy couldn't read, or Trivy's report over a limit | `error` | Named under **Not checked**, with the file if it is about one |
| Any other code gap, and every vulnerabilities gap. That includes "gosec found no Go package" and Syft out of memory | No change | Named under **Left unchecked by this change**, if the default branch doesn't have it |
| IaC: a file Opengrep couldn't check | No change | Not named |
| Licenses, reachability, `.beriteignore` and VEX | No change | Not named |

GitLab shows `error` as `failed`. Cloud, cluster, crypto and web app gaps come from other kinds of scans. [Pull and merge request checks](repositories/index.md#pull-and-merge-request-checks) explains the status and the comment.

When Syft runs out of memory, the check can pass although no dependency was checked. The comment then says `dependencies: all files`, unless the default branch has a "Whole scan" gap for dependencies too.

**Left unchecked by this change** names the first 5 gaps, then how many more there are. A gap the default branch already has isn't named again, even when the change edits that file or folder.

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

Go files outside any module, with no `go.mod` in their folder or a folder above it, are checked by gosec too. The module cache doesn't help there: a folder whose files import more than the standard library gets a `code` gap without a `fix` until you add a `go.mod`. A folder gosec can't load at all, for example with two packages in it, gets a `code` gap as well, and its earlier findings stay open.

## In the API

The gaps are the scan's `coverage_gaps` in `GET /v1/scans/{id}`:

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

| Field | Meaning |
|---|---|
| `file` | The file or folder with the gap. `.` is "Whole scan" in the app. Empty for a cloud or cluster gap |
| `check` | The kind of gap, see the next table |
| `ecosystem` | What the gap is about: a package ecosystem, a language, a file type, a Linux distribution or a cloud provider. Can be empty |
| `count` | How many things the gap stands for, for example dependencies, errors or files |
| `examples` | Up to 5 names or messages |
| `reason` | Why it was not checked |
| `fix` | `pin` (pin the version), `lockfile` (commit a lockfile), a sentence for a [Go gap](#go-modules-and-the-module-cache), or empty |
| `scanner` | Only on `secrets` gaps: the scanner whose results are missing |
| `service` | Only on `cloud` gaps: the cloud service, or the category of cluster checks |

Each `check` value links to its panel's section:

| `check` | Details |
|---|---|
| [`vulnerabilities`](#vulnerabilities-not-checked) | The scan's `unchecked_dependencies` counts only these gaps |
| `vulnerabilities`, end-of-life distribution | `file` is `.`, `fix` is empty and `count` is the number of OS packages. `ecosystem` is the distribution in lower case, such as `ubuntu 18.04`, and for Alpine its branch, `alpine 3.18` |
| `vulnerabilities`, imported SBOM | `file` is `.`. For package URL types without vulnerability data, `ecosystem` is the type, or `mixed` when there are several, and the examples read `type/name` |
| [`licenses`](#licenses-not-checked) | For `go.mod`, `fix` names the step |
| [`code`](#code-not-checked) | `ecosystem` is the language, or a group such as `Templates` or `CocoaPods`. For a Go package with missing modules, `fix` names the step |
| [`reachability`](#reachability-not-checked) | For a module govulncheck couldn't load, `fix` names the step |
| [`iac`](#iac-not-fully-checked), from Trivy | `count` is the number of ignore comments and `examples` are the first 5. `count` is 0 for a file over 4 MB or one Trivy couldn't read. `file` is `image config` for an image's history |
| [`iac`](#iac-not-fully-checked), from Opengrep | `ecosystem` is the file type (`Dockerfile`, `Terraform` or `YAML`), and `examples` say why |
| [`cloud`](#cloud-checks-not-run) | A [cluster scan](#cluster-checks-not-run) has `cloud` gaps too. `examples` has the failed calls, or the names of the cluster checks |
| [`ignore_file`](#beriteignore-not-fully-applied) | `examples` has the lines that were not applied, or what is wrong with the file |
| [`vex`](#vex-not-fully-applied) | `examples` says why the file was not applied. For malware, `file` is `.` and `count` is the malware findings that stay open |
| [`crypto`](#crypto-not-fully-checked) | `file` is `.` |
| [`secrets`](#secrets-not-fully-checked) | `file` is `.`. `scanner` is `gitleaks` or `betterleaks`, and `reason` names it too. `examples` says why, such as `scan incomplete`. A gap from before Betterleaks has no `scanner`: it is Gitleaks' |
| [`dast`](#web-app-not-fully-checked) | `file` is `.`. `scanner` is `zap`, `artemis` or `artemis-inject`, and `examples` has the Artemis checks that did not finish. An older gap has no `scanner`: it is ZAP's |

## Limits

- **64 KB of gaps per scan.** A scan keeps about that much. Past it, the rest of each check's file gaps become one "Whole scan" gap (`file` `.`). `iac` gaps get one per `ecosystem`: files Opengrep couldn't check are grouped by file type (`Dockerfile`, `Terraform`, `YAML`) and don't change a pull or merge request's status. Trivy's group has an empty `ecosystem` and makes the status an `error`. The `count` of such a gap adds up the ones it stands for, and its `reason` says how many files that is. Open IaC findings in the files a folded `iac` gap stands for still stay open.
- **5,000 files per scanner.** One scanner can list up to 5,000 files with a gap. Past that, the rest become one "Whole scan" gap that counts them, and that scanner's earlier findings all stay open.
