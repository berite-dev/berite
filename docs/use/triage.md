---
revision_date: 2026-12-26
---

# Triage

Not every finding needs a fix. A test fixture with a fake key is a false positive. A vulnerable function you never call may be a risk you accept. Ignore those findings so the list shows only what you still have to do.

## Ignore a finding

1. In **Findings**, select the problem, then the place.
2. Select **Ignore…**.
3. Pick **False positive** or **Accepted risk**, and add a note of up to 500 characters if you like.
4. Select **Ignore finding**.

<a href="../assets/screens/triage-ignore-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/triage-ignore-mobile-light.webp 1.5x"><img src="../assets/screens/triage-ignore-light.webp#only-light" alt="The Ignore form on a secret finding: False positive selected, a note saying it is a test fixture, and the Ignore finding button"></picture></a>
<a href="../assets/screens/triage-ignore-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/triage-ignore-mobile-dark.webp 1.5x"><img src="../assets/screens/triage-ignore-dark.webp#only-dark" alt="The Ignore form on a secret finding: False positive selected, a note saying it is a test fixture, and the Ignore finding button"></picture></a>

An ignored finding stays ignored on every later scan, even if the scanners still report it. It is never counted in a scan's numbers.

With the API (`$auth` is set as in [API → Authentication](../api/index.md#authentication)):

```sh
curl -s -X PATCH -H "$auth" -H 'Content-Type: application/json' \
  -d '{"status":"ignored","reason":"false_positive","note":"test fixture"}' \
  http://127.0.0.1:8080/v1/findings/1
```

## Ignore several places at once

One problem can be in many places, such as a vulnerable package in several repositories. You can ignore some or all of them together.

1. In **Findings**, select the problem. Its places open on the right.
2. Tick the places you want to ignore. **Select all** ticks every place, and the box of a vulnerability or a repository ticks the places under it.
3. Select **Ignore…**. The button counts what you ticked, for example **Ignore 2 places…**.
4. Pick **False positive** or **Accepted risk**, and add a note if you like. Both apply to every place you ticked.
5. Select **Ignore 2 places**.

<a href="../assets/screens/finding-places-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-places-mobile-light.webp 1.5x"><img src="../assets/screens/finding-places-light.webp#only-light" alt="The places of the lodash problem, grouped by CVE. Under the first CVE, billing and shop are ticked and the image shop-api:1.6.0 is not. The button below says Ignore 2 places, with the hint: A new place always starts open"></picture></a>
<a href="../assets/screens/finding-places-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/finding-places-mobile-dark.webp 1.5x"><img src="../assets/screens/finding-places-dark.webp#only-dark" alt="The places of the lodash problem, grouped by CVE. Under the first CVE, billing and shop are ticked and the image shop-api:1.6.0 is not. The button below says Ignore 2 places, with the hint: A new place always starts open"></picture></a>

**A new place always starts open.** You ignore places, never the problem itself. If a later scan finds the problem in a new place, the problem is in the list with that place, and a tag such as **2 ignored** counts the ignored ones.

If a problem has more than 200 places, the page loads the newest 200 first, and the box says **Select the 200 loaded places**. To tick the others too, load them first with the button below the places, for example **Load 50 more**.

A fixed place has no box. Neither has one that [`.beriteignore`](#ignore-whole-folders-with-beriteignore) or a [VEX statement](#ignored-by-a-vex-statement) ignored.

With the API, see [Ignore or restore several findings](../api/findings.md#ignore-or-restore-several-findings).

## Undo it

1. In **Findings**, set **Status** to **Ignored** and select the problem. In a narrower window, **Status** is behind the **Filters** button.
2. Tick the places and select **Restore**. To see the reason and the note first, select a place: its details have a **Restore** button too.

<a href="../assets/screens/triage-restore-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/triage-restore-mobile-light.webp 1.5x"><img src="../assets/screens/triage-restore-light.webp#only-light" alt="An ignored finding with its reason and note, and the Restore button"></picture></a>
<a href="../assets/screens/triage-restore-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/triage-restore-mobile-dark.webp 1.5x"><img src="../assets/screens/triage-restore-dark.webp#only-dark" alt="An ignored finding with its reason and note, and the Restore button"></picture></a>

With the API, send `{"status":"open"}`. The finding goes back to open, or to fixed if it was fixed and no scan has seen it since.

## Ignore whole folders with .beriteignore

When a folder is full of findings on purpose, such as test fixtures or deliberately vulnerable sample code, list it in a `.beriteignore` file instead of ignoring each finding. This is Berite's own file:

```gitignore
# Berite's own .beriteignore: Berite ignores sast, iac, dependency and license findings in these paths.
# Secrets are never ignored by this file.

# Rule-pack test fixtures, one folder per language: every `ruleid:` line is vulnerable on purpose, so the rules have something to catch.
rules/*/

# Scanner test data: deliberately vulnerable code, lockfiles and IaC that the Go tests feed to the scanners.
internal/scan/testdata/
```

On a scan of Berite itself with default settings, these two lines ignore 399 findings and take the open findings from 462 to 63.

Put the file at the root of the folder or repository you scan. Berite reads only that one file, not `.beriteignore` files in subfolders. In a Git work tree, a folder scan reads the file only once Git tracks it, like every other file it scans: `git add` it first, or scan with [`include_untracked`](scans.md#folders-and-git).

The syntax is the same as `.gitignore`:

| Line | Matches |
|---|---|
| `# text` | Nothing: a comment. Blank lines are skipped too |
| `build/` | Every folder named `build`, at any depth, and everything in it |
| `rules/js/` | Only `rules/js` at the root: a `/` at the start or in the middle anchors the pattern |
| `*.ts` | Every `.ts` file, in any folder |
| `internal/**/testdata/` | Every `testdata` folder anywhere under `internal` |
| `!rules/js/keep.ts` | Takes a file back out of an earlier line |

The last line that matches wins. Unlike Git, `!` also takes a file back out of an ignored folder.

### What it ignores

The file applies to code (`sast`), IaC, dependency and license findings whose file matches. They become ignored with the reason `ignore_file` and a note naming the pattern and its line, for example `rules/js/ (line 5)`. Like any ignored finding, they don't count in the scan's numbers. The scan reports how many the file ignored (`ignore_file` in [the scan's JSON](../api/scans.md#get-a-scan)), so a reviewer can spot a mass ignore.

To see them, set **Status** to **Ignored** in **Findings**, select a problem, then a place. Its status reads **ignored by .beriteignore**, **Pattern** shows the line that matched, and a hint replaces the **Restore** button.

<a href="../assets/screens/triage-ignore-file-light.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/triage-ignore-file-mobile-light.webp 1.5x"><img src="../assets/screens/triage-ignore-file-light.webp#only-light" alt="A code finding in tests/fixtures with status ignored by .beriteignore, pattern tests/fixtures/ (line 2), and the hint Edit .beriteignore to restore it instead of a Restore button"></picture></a>
<a href="../assets/screens/triage-ignore-file-dark.webp"><picture><source media="(max-width: 600px)" srcset="../assets/screens/triage-ignore-file-mobile-dark.webp 1.5x"><img src="../assets/screens/triage-ignore-file-dark.webp#only-dark" alt="A code finding in tests/fixtures with status ignored by .beriteignore, pattern tests/fixtures/ (line 2), and the hint Edit .beriteignore to restore it instead of a Restore button"></picture></a>

It never applies to secrets. A real key in a test folder still leaks once someone can read the repository, so check each one and ignore it by hand if it is fake.

"Secrets" means what the secret scanners, Gitleaks and Betterleaks, find. Code rules that look for secrets, such as gosec G101 (hard-coded credentials), report code findings, so the file does ignore those.

Image, web app and cloud scans have no repository, so the file doesn't apply to them either.

### Pull requests use the target branch's file

A pull request or merge request scan reads `.beriteignore` from the branch it targets, never from the pull request itself. So a pull request can't hide its own findings by adding or changing the file; the change takes effect once it is merged. If the target branch has no file, nothing is ignored. A branch scan reads that branch's own file.

A pull request into a branch other than the default branch also reads the default branch's file, and ignores only what both files ignore: the stricter of the two. For example, if `release`'s file ignores `vendor/` and `main`'s doesn't, a pull request into `release` still reports its `vendor/` findings. If the default branch has no file, nothing is ignored. Coverage gaps from the default branch's file name `.beriteignore (default branch)` as their file.

Berite reads the target branch itself, never a tag with the same name. If you change a pull request's target branch, Berite scans it again.

New findings that the file ignores still show up in review. The commit status ends with their count, for example `2 new (1 critical/high), 10 open, 2 ignored by .beriteignore`, and the comment lists them under **New findings ignored by .beriteignore**. They don't fail the check.

### Lines that are not applied

A line that matches half or more of the scanned files, such as `*`, `*.*` or `??*`, is not applied. Neither is `/`, or a line Berite can't read, such as `[abc` with no closing `]`. If the remaining lines together still match half or more of the files, none of them are applied; `!` lines don't count here, so `!*.md` can't bring a too-broad set of lines under the limit. Each case shows up as one [coverage gap](coverage-gaps.md) with check `ignore_file` and the lines, for example `line 2: *.* (100 % of files)`; the other lines still apply.

The half-the-files check is for a file someone may have changed to hide findings, so a scan of the default branch or of a folder on the server skips it, and so does a file that is byte for byte the default branch's. Any other file gets it, and so does every file when Berite can't read the default branch's. Don't point a folder scan at code you don't trust, such as a pull request checkout: scan it as a pull request instead.

The share counts files, not findings, so a few lines can still ignore most findings. Files in `.git` and `node_modules` don't count. In a pull request scan, the target branch's file is measured on the target branch's files and the default branch's file on the default branch's, never on the pull request's. In a small repository the limit comes fast: with 2 of 4 files in `fixtures/`, a `fixtures/` line in a file that differs from the default branch's is not applied.

The whole file is not applied, with one gap, when it is over 64 KiB, binary (it has NUL bytes) or a symlink. A leading byte order mark (BOM) is fine.

### Stop ignoring a folder

Remove the line, or add a `!` line, and scan again. The findings it covered go back to open, or to fixed if the scan no longer reports them.

The app has no **Restore** button for these findings. Restoring one with the API lasts only until the next scan, which ignores it again while the pattern is there. Findings you ignored by hand are never touched by the file.

## Ignored by a VEX statement

A VEX document from a vendor or your team can say that a vulnerability doesn't affect a package, or that it is fixed. Berite then ignores the matching dependency findings with the reason `vex`, from a `.openvex.json` or `.vex/` file in the repository, an uploaded document or an imported SBOM. See [VEX](vex.md).

Their status reads **ignored by VEX**. To list them, set **Triage** to **Ignored by VEX** and **Status** to **Ignored**. Like `.beriteignore`, there is no **Restore** button: change the statement instead.

VEX is applied before `.beriteignore`, so a statement can take over a finding that the file ignores; the file never takes one VEX ignored. Findings you ignored by hand are never touched by VEX.

## In exports

The next scan's SARIF export keeps ignored findings, marked as suppressed with your reason and note:

```json
"suppressions": [{"kind": "external", "status": "accepted", "justification": "false_positive: test fixture"}]
```

Findings ignored by `.beriteignore` have `"kind": "inSource"`, because the decision lives in the repository:

```json
"suppressions": [{"kind": "inSource", "status": "accepted", "justification": "ignore_file: rules/js/ (line 5)"}]
```

DefectDojo, for example, imports those as inactive false positives. The export reflects the state at the end of the scan, so ignore first, then scan again.

Findings ignored by VEX say `vex`, the status, the justification and the statement; `kind` is `inSource` for a repository file and `external` for an upload or an SBOM. See [Exports](exports.md#vex-in-sarif).
