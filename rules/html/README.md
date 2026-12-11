# Berite rules for HTML

Opengrep rules that Berite runs on HTML pages (`.html`, `.htm`, `.xhtml`) and on the template files that produce
HTML (Jinja, Nunjucks, Twig, Liquid, Handlebars, Mustache, EJS and Go templates).

Rule ids start with `berite.html.`, for example `berite.html.mixed-content`.

## Run the tests

```sh
sh rules/test.sh html
```

Each rule `<name>.yaml` has a test file next to it: `<name>.html`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

All rules here are pattern rules: they read one tag at a time as text and flag a risky setting. There are no taint
rules (HTML has no data flow). Template values in event handlers and `javascript:` URLs are in the template pack.

### Pattern rules: risky markup

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| form-posts-over-http | a form, or a button's `formaction`, that sends to a plain `http://` address | Medium | High |
| mixed-content | a script, stylesheet or frame loaded over plain `http://` | Medium | High |
| missing-sri | a script or stylesheet from another site (`https://` or `//`) without an `integrity` hash | Low | Medium |
| target-blank-noopener | a link to another site with `target="_blank"` and no `rel="noopener"` or `noreferrer` | Low | Medium |
| iframe-without-sandbox | an iframe of another site without the `sandbox` attribute | Low | Low |
| sensitive-autocomplete | a password, PIN, one-time code or card security code typed into a plain text field the browser may keep in its form history | Low | Medium |

## Where the data comes from

Not applicable: the rules flag markup, not data. Loopback addresses (`localhost`, `127.x.x.x`, `[::1]`) are never
flagged as plain HTTP.

## Known limits

- Text, not syntax: a tag with `>` inside a template expression, or a URL built by a template value, is read only up
  to that point. A URL that is a template value is never flagged here.
- "Another site" means an absolute URL: an absolute link to your own site is flagged by missing-sri,
  target-blank-noopener and iframe-without-sandbox too.
- missing-sri: scripts that change on every release (analytics, tag managers, font services that serve CSS per
  browser) can't carry a hash; they are flagged.
- target-blank-noopener: current browsers treat `target="_blank"` as `noopener` already; the finding matters for
  older ones.
- iframe-without-sandbox: most video and map embeds have no sandbox and work as intended; read it as a reminder.
- sensitive-autocomplete: a field is found by its `name` or `id`, so a secret field with another name is missed and a
  field such as `password_hint` is flagged. Password fields (`type="password"`) are left out: browsers hand them to
  the password manager, not the form history.
- The JavaScript in inline `<script>` blocks and the CSS in `<style>` blocks are not checked by the JavaScript rules.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the HTML standard, MDN's documentation of the attributes involved
and the CWE texts: never copy from semgrep-rules, opengrep-rules or the Semgrep Registry.
