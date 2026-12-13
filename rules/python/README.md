# Berite rules for Python

Opengrep rules that Berite runs on Python code. They cover:

- Flask and Quart: the `request` object, route parameters, `redirect`, `make_response`, `Markup`,
  `render_template_string`, debug mode, session cookie settings;
- Django and Django REST framework: `request.GET`, `POST`, `body`, `META`, `data`, URL parameters, `raw()`, `extra()`,
  `RawSQL`, `HttpResponse`, `mark_safe`, `DEBUG` and cookie settings, templates;
- FastAPI and Starlette: route parameters, `request.query_params` and the body readers, `HTMLResponse`,
  `RedirectResponse`, `FileResponse`;
- the standard library and common packages: DB-API `execute`, SQLAlchemy `text()`, `subprocess`, `os`, `pickle`,
  PyYAML, `requests`, `httpx`, `urllib`, lxml, `xml.sax`, `hashlib`, `random`, `ssl`, PyJWT, Jinja2 templates.

Rule ids start with `berite.python.`, for example `berite.python.sql-injection`.

Bandit runs on the same code. When it and one of these rules report the same problem on the same line, Berite shows
one finding with both as sources (see the merge rule in `docs/use/findings.md`).

## Run the tests

```sh
sh rules/test.sh python
```

Each rule `<name>.yaml` has a test file next to it: `<name>.py`, or `<name>.html` for the template rule. A line marked
`ruleid:` must be flagged, and a line marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (the query string, the body, a header, a cookie, a route parameter) to a
  dangerous call.
- A pattern rule flags risky code even when no request data is involved.

Several taint rules have a pattern twin. The taint rule is more precise; the pattern rule finds more cases, also
across files, and skips what its taint rule reports, so one bug gives one finding.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-injection | request data in SQL text (DB-API `execute`, SQLAlchemy `text()`, Django `raw()`, `extra()`, `RawSQL`, pandas `read_sql`) | High | High |
| command-injection | request data in a shell command (`os.system`, `os.popen`, `subprocess` with `shell=True`) or as the program to run | High | High |
| code-injection | request data in `eval`, `exec`, `compile` or a module imported by name | High | High |
| path-traversal | request data in a file path that is opened, written, deleted or sent (`open`, `os`, `shutil`, pathlib, `send_file`, `FileResponse`) | High | Medium |
| ssrf | a URL or host from request data in `requests`, `httpx`, `urllib` or `http.client` | High | Medium |
| open-redirect | a query, form, header or cookie value as a redirect target | Medium | Medium |
| reflected-xss | request data marked safe (`Markup`, `mark_safe`) or sent as HTML (`HttpResponse`, `make_response`, `HTMLResponse`, a string a Flask route returns) | High | Medium |
| template-injection | request data compiled as a template (`render_template_string`, Jinja2 `Template` and `from_string`, Django `Template`, Mako) | High | High |
| ldap-injection | request data in an LDAP filter (python-ldap, ldap3) | High | High |
| xpath-injection | request data in an XPath expression (lxml, ElementTree `find`) | High | Medium |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-string-built | SQL built by `+`, `%`, `format` or an f-string and run, where the joined value is not named like a column or table | Medium | Low |
| shell-command-built | a shell command (`os.system`, `shell=True`) built from a value that is not a fixed string or quoted | Medium | Medium |
| eval-dynamic | `eval` or `exec` on a value that is not a fixed string | Medium | Medium |
| unsafe-deserialization | `pickle`, `dill`, `shelve`, `marshal`, `jsonpickle`, pandas `read_pickle`, numpy `allow_pickle=True`, `torch.load` without `weights_only=True` | Medium | Medium |
| yaml-unsafe-load | `yaml.load` without a safe loader, `unsafe_load`, ruamel `typ="unsafe"` | Medium | High |
| xxe | an XML parser with entities, DTDs or network access turned on (lxml, `xml.sax`) | High | High |
| weak-hash-password | a password or secret hashed with MD5 or SHA-1 | High | Medium |
| weak-cipher | DES, 3DES, RC2, RC4, Blowfish, IDEA, CAST5 or ECB mode | Medium | High |
| insecure-random | a token, password, key, salt or one-time code made with the `random` module | Medium | Medium |
| tls-verify-disabled | `verify=False`, an unverified `ssl` context, `CERT_NONE`, `check_hostname = False`, aiohttp `ssl=False` | Medium | High |
| jwt-verify-disabled | a JWT decoded without its signature check, or with the `none` algorithm allowed | High | High |
| hardcoded-secret | `SECRET_KEY`, a Flask secret key, a JWT key, a password argument or a secret-named variable written in the code | High | Medium |
| cookie-insecure | session or CSRF cookie settings with `SECURE` or `HTTPONLY` off, or a session or token cookie set without HttpOnly | Medium | Medium |
| flask-debug | `app.run(debug=True)`, `app.debug = True`, `DEBUG` in a Flask config | Medium | Medium |
| django-debug | `DEBUG = True` in a settings file that is not for development | Medium | Medium |
| template-unescaped-output | request data printed with `\|safe` in a Jinja2 or Django template, or inside `autoescape off` | High | High |

## Where request data comes from

The taint rules share one block of sources and one block of sanitizers. `gen.py` writes both into every taint rule
between the `>>> shared Python` and `<<< shared Python` comments; edit them in `gen.py`, then run
`python3 rules/python/gen.py rules/python` and the tests. The sources are:

- the parts of a request object named `request` or `req` (also `self.request`) that the client sets: Flask's `args`,
  `form`, `values`, `json`, `data`, `files`, `cookies`, `headers` and the URL; Django's `GET`, `POST`, `COOKIES`,
  `META`, `FILES`, `body`, `headers`; DRF's `data` and `query_params`; Starlette's `query_params`, `path_params`;
  aiohttp's `query` and `match_info`; and their readers (`get_json`, `get_data`, `json()`, `form()`, `body()`);
- Tornado's `self.get_argument` and the other argument and cookie getters;
- the parameters of a function decorated as a route (`@app.route`, `@bp.get`, `@router.post`), except injected
  dependencies (`= Depends(...)`) and names such as `request`, `db` or `session`;
- a Django view's URL parameters (the parameters after `request`).

`open-redirect` uses its own, smaller set: only the query, the form, headers and cookies, and FastAPI query
parameters. URL paths and Django URL parameters are left out, because apps redirect to their own paths on purpose
(trailing slash and version fix-ups).

The shared sanitizers: `int`, `float`, `bool`, `len`, `uuid.UUID` and other number or id conversions; calls named like
a check or an escaper (`shlex.quote`, `html.escape`, `secure_filename`, `bleach.clean`, `is_valid_*`), but not
`mark_safe`; the parts of a request the server sets (`request.user`, `session`, `app`, `state`); and Django lookups
(`Model.objects.get(...)`, `get_object_or_404`), which return stored rows, not the request value.

## Known limits

- Taint is followed inside one file only. A view that passes request data to a helper in another file is not
  followed; the pattern twins (`sql-string-built`, `shell-command-built`, `eval-dynamic`) still flag the helper.
- Sources are found by name, so a request object with another name is missed.
- A check the rules can't read (an `if` that validates the value, then returns) still counts as a finding.
- Templates are read as text. `template-unescaped-output` only flags `|safe` on `request...` values; a view that
  passes request data to a template under another name and the template prints it with `|safe` is not found.
- Data stored first and printed or run later (second-order injection, a template written to a file) is not followed.
- `xml.etree`, `minidom` and `xml.sax` with their default settings don't load external entities in current Python, so
  `xxe` flags only parsers where entity loading is turned on.
- `.pyw` files are not read by Opengrep's Python parser.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the Python, Flask, Django, FastAPI, Starlette and library docs and
the CWE texts: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry or Bandit.
