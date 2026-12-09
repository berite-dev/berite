---
revision_date: 2026-12-09
---

# Code rules

Opengrep runs only Berite's own rules, in `rules/`. They are written from scratch: rules from other rule sets can't be copied in, because their licenses don't allow it.

Each rule is one YAML file, `rules/<language>/<name>.yaml`, with the id `berite.<language>.<name>`. Next to it is a test file with the same name: `<name>.js`, `.ts`, `.rb`, `.erb`, `.rs`, `.java`, `.kt`, `.scala`, `.php`, `.blade.php`, `.twig`, `.cs`, `.cshtml`, `.config`, `.vb`, `.vbhtml`, `.cls` or `.page`.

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
    55/55: ✓ All tests passed
    ```

5. Scan a real app and read every hit before you open a pull request.
6. To ship it, rebuild the image: `docker compose build opengrep`. The rules are its last layer, so this takes seconds.

Rule tests and scans run with `--taint-intrafile`: taint follows calls inside one file, not across files.
