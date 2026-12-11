---
revision_date: 2026-12-11
---

# Code rules

Opengrep runs only Berite's own rules, in `rules/`. They are written from scratch: rules from other rule sets can't be copied in, because their licenses don't allow it.

Each rule is one YAML file, `rules/<language>/<name>.yaml`, with the id `berite.<language>.<name>`. Next to it is a test file with the same name: `<name>.js`, `.ts`, `.tsx`, `.rb`, `.erb`, `.rs`, `.java`, `.kt`, `.scala`, `.php`, `.blade.php`, `.twig`, `.cs`, `.cshtml`, `.config`, `.vb`, `.vbhtml`, `.cls`, `.page`, `.py`, `.html`, `.go`, `.c`, `.cpp`, `.swift`, `.dart`, `.ex`, `.heex`, `.sol`, `.lua`, `.clj`, `.cr`, `.jl`, `.ml`, `.R`, `.hbs`, `.ejs`, `.tmpl`, `.xml`, `.vue`, `.hack`, `.move`, `.circom`, `.dockerfile`, `.tf`, `.sh` or `.json`. A YAML rule's test file is `<name>.test.yaml`. A Go test file starts with `//go:build ignore`, so that `go build ./...` and `go vet ./...` skip it.

## Add a rule

1. Copy a rule of the same mode (taint or search) and keep its license header.
2. Set `id`, a `message` (its first sentence becomes the finding title; don't put `$X` variables in it), `severity` (`HIGH`, `MEDIUM` or `LOW`), and `metadata.cwe`, `metadata.confidence` and `metadata.fix_hint`.
3. In the test file, mark each line the rule must flag with a `ruleid:` comment above it, and each look-alike it must not flag with `ok:`:

    ```js
    // ruleid: berite.js.my-rule
    db.query("SELECT * FROM users WHERE id = " + req.query.id)
    // ok: berite.js.my-rule
    db.query("SELECT * FROM users WHERE id = $1", [req.query.id])
    ```

4. Run the tests in the Opengrep image:

    ```console
    $ sh rules/test.sh
    447/447: ✓ All tests passed
    ```

5. Scan a real app and read every hit before you open a pull request.
6. To ship it, rebuild the image: `docker compose build opengrep`. The rules are its last layer, so this takes seconds.

Scans run with `--taint-intrafile`: taint follows calls inside one file, not across files. Rule tests (`opengrep scan --test`) run without it, so a test can only check a flow inside one function.

## Trivy checks

Opengrep's findings on Dockerfiles, Terraform and YAML files are IaC findings, like Trivy's (see [Findings](../use/findings.md#iac-findings-from-two-scanners)). When your rule finds a problem a Trivy check also finds, name that check in the rule, so the two show as one finding:

```yaml
    metadata:
      cwe: ["CWE-250: Execution with Unnecessary Privileges"]
      confidence: HIGH
      fix_hint: Switch to a non-root user with USER.
      trivy: [DS-0002]
```

- Write `trivy` as a one-line list of check ids, `[DS-0002]` or `[AWS-0086, AWS-0092]`. A rule that overlaps no Trivy check leaves it out.
- The id is the one Trivy reports, the `ID` of a misconfiguration in its JSON (`DS-0002`, `AWS-0092`, `KSV-0017`), not the `AVD-` alias or the long name. To find it, scan your rule's test file with Berite or Trivy and read the IaC finding's `rule_id`, or look up `custom.id` in the check's Rego file in the checks bundle (`<BERITE_VULNDB_DIR>/trivy/policy/content/`).
- A finding joins Trivy's only when it is in the same file and its line is inside the lines Trivy gives for the resource. For a Dockerfile, that is the one instruction Trivy flags: match that instruction, not the whole file.
- `TestRuleTrivyChecks` (in `internal/scan`, needs `BERITE_VULNDB_DIR`) fails if a rule names an id the checks bundle doesn't know, so a renamed check shows up there and not as findings that stop merging.
