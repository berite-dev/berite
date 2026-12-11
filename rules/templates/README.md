# Berite rules for templates

Opengrep rules that Berite runs on server-side HTML templates:

- Jinja2, Django templates and Nunjucks (`.html`, `.htm`, `.jinja`, `.jinja2`, `.j2`, `.njk`; request data printed
  with `safe` is in the Python pack);
- Twig (`.twig`; Twig's `raw` filter on request data is in the PHP pack);
- Liquid (`.liquid`), Handlebars and Mustache (`.hbs`, `.handlebars`, `.mustache`), EJS (`.ejs`);
- Go templates (`.tmpl`, `.gohtml`, `.gotmpl`, and `.html`).

Rule ids start with `berite.templates.`, for example `berite.templates.template-value-in-script`.

## Run the tests

```sh
sh rules/test.sh templates
```

Each rule `<name>.yaml` has a test file next to it: `<name>.html`, `.twig`, `.hbs`, `.ejs` or `.tmpl`. A line marked
`ruleid:` must be flagged, and a line marked `ok:` must not.

The rules are written by `gen.py` from shared pieces (what a template value looks like, which filters make it safe).
Edit `gen.py`, run `python3 rules/templates/gen.py`, then the tests.

## Two kinds of rules

Opengrep has no parser for any of these template languages, so every rule here reads the file as text, with regular
expressions that stay inside one tag, one attribute or one `<script>` block. There are no taint rules: a text rule
can't see where a value comes from.

- An escaping rule flags a value printed with HTML escaping turned off.
- A context rule flags an escaped value in a place where HTML escaping doesn't protect it: script code, an event
  handler, a `javascript:` URL, a link target or CSS.

### Escaping turned off

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| jinja-unescaped-output | `\|safe`, `\|safeseq`, or an `autoescape off`/`false` block that prints a value (Jinja, Django, Nunjucks) | Low | Low |
| twig-unescaped-output | `\|raw`, or an `autoescape false` block that prints a value, on anything but request data | Low | Low |
| handlebars-unescaped-output | `{{{ value }}}` or `{{& value }}` | Low | Low |
| ejs-unescaped-output | `<%- value %>` on a plain value, `JSON.stringify(...)` or a Markdown renderer | Low | Low |
| go-template-unescaped | `safeHTML`, `safeJS`, `safeHTMLAttr`, `safeCSS` or `safeURL` on a value | Low | Low |

### Escaped value in the wrong place

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| template-value-in-script | a template value outside quotes in an inline script (`var x = {{ x }};`) | Medium | Low |
| template-value-in-javascript-url | a template value in a `javascript:` URL | Medium | Medium |
| template-value-in-event-handler | a template value in an `onclick`-style attribute | Low | Low |
| template-url-unchecked | a link, form or frame URL that is a whole template value named like user input (`website`, `next`, `return_to`, `redirect`) | Low | Low |
| template-value-in-style | a template value in a `style` attribute or a `<style>` block | Low | Low |

The context rules leave out Go template values (`{{ .X }}`, `{{ $x }}`): Go's `html/template` escapes by context.

## Where the data comes from

The rules can't tell. Most template values come from the application's own code or its authors (a page body
rendered from Markdown, HTML built and escaped in a controller, a site setting), so the escaping and most context
rules are low severity: at the default threshold they are counted, not stored. A value outside quotes in a script
and a value in a `javascript:` URL are medium, because there the usual HTML escaping never protects the code.

Values that can't carry script are left out: string literals, a choice between string literals (`x ? 'a' : 'b'`),
names that say they are numbers (`id`, `pk`, `count`, `index`, `page`, `total`, `width`, ...), and values passed
through a filter that makes them safe there (`tojson`, `json_script`, `escapejs`, `json_encode`, `e('js')`, `int`,
`length`, URL builders such as `url_for` and `path`).

## Known limits

- Text, not syntax: a value split over several lines, or a tag with `>` inside a template expression, is missed.
- jinja-unescaped-output, twig-unescaped-output, handlebars-unescaped-output, ejs-unescaped-output: they flag HTML that
  the application built and escaped itself (rendered Markdown, form widgets, tables built in a controller, a staff
  member's page body) as often as user text. Values named `*html`, a layout's `body`, block and macro bodies,
  includes and helper calls are left out. Plain-text emails rendered with `autoescape off` are flagged.
- template-value-in-script: a number with a name that doesn't say so (`var level = {{ level }};`) is flagged; a value
  inside a string that ends in a backslash is missed.
- template-value-in-event-handler: values that are always plain (a column type, a slug) are flagged; the rule can't
  see the value's type.
- template-url-unchecked: only the listed names are checked, so a user URL with any other name is missed; a URL the
  application already checked before rendering is flagged.
- template-value-in-style: theme settings from the site's own configuration are flagged.
- go-template-unescaped: Hugo front matter (`.Params`) is author content and is flagged.
- Liquid escapes nothing by default; only the context rules check Liquid files.
- Templates named `.html` get no coverage gap: nothing tells a Jinja or Go template from plain HTML. Template files
  with their own extension are listed as a code gap, since their logic (`{% %}`, `<% %>`) is not checked.
- The JavaScript inside templates and HTML pages is not checked by the JavaScript rules: Opengrep's JavaScript parser
  does not read `.html`, `.ejs` or `.vue` files.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the template engines' own documentation (Jinja, Django, Twig,
Liquid, Handlebars, EJS, Go `html/template`) and the CWE texts: never copy from semgrep-rules, opengrep-rules or the
Semgrep Registry.
