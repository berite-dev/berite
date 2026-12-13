# Berite rules for PHP

Opengrep rules that Berite runs on PHP code. They cover:

- plain PHP: the request superglobals, mysqli, PDO, pg and the other database functions, shell, file and XML functions;
- Laravel: the `Request` object and `request()` helper, the `DB` facade and raw query-builder methods, Eloquent mass
  assignment, Blade templates;
- Symfony: the `Request` object and its parameter bags, Doctrine DQL and DBAL, `HttpClient`, Twig templates;
- WordPress `$wpdb`, CakePHP and CodeIgniter request objects where they share the same shape.

Rule ids start with `berite.php.`, for example `berite.php.sql-injection`.

## Run the tests

```sh
sh rules/test.sh php
```

Each rule `<name>.yaml` has a test file next to it: `<name>.php`, `<name>.blade.php` or `<name>.twig`. A line marked
`ruleid:` must be flagged, and a line marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (the query string, the body, a header, a cookie) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

Several taint rules have a pattern twin. The taint rule is more precise; the pattern rule finds more cases. It skips
what its taint rule reports, so one bug gives one finding.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-injection | request data in the text of an SQL or DQL query (mysqli, PDO, pg, SQLite3, Laravel `DB` and `*Raw` methods, Doctrine) | High | High |
| command-injection | request data in `system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open` with a string, backticks, `mail`'s fifth argument, a Process from a command line | High | High |
| code-injection | request data in `eval`, `assert`, `create_function`, a `preg_replace` pattern, `call_user_func`, or as a function, method or class name | High | High |
| file-inclusion | request data in the path of `include` or `require` | High | High |
| path-traversal | request data in a file path that is read, written, listed or deleted (file functions, Laravel `Storage` and file responses, Symfony file responses) | High | Medium |
| ssrf | a URL or host built from request data in curl, Guzzle, Laravel `Http`, Symfony `HttpClient`, sockets, or `file_get_contents` on an http URL | High | Medium |
| open-redirect | request data as a `Location` header or as the target of `redirect()`, `Redirect::to`, `RedirectResponse`, `wp_redirect` | Medium | Medium |
| reflected-xss | request data in `echo`, `print`, `<?= ?>`, `printf`, `die`, a Laravel `response()` or a Symfony `Response`, unescaped | High | Medium |
| unsafe-deserialization | request data in `unserialize` without `allowed_classes => false` | High | High |
| ldap-injection | request data in an LDAP filter or base DN | High | High |
| xpath-injection | request data in a DOMXPath or SimpleXML XPath expression | High | Medium |
| template-injection | request data compiled as a template (Twig `createTemplate`, `Blade::render`, Smarty `string:`) | High | High |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-string-built | SQL built by joining or interpolating a variable on a database driver (mysqli, PDO, pg, `$wpdb`, Doctrine) | Medium | Low |
| shell-command-built | a shell command built from a variable that is not wrapped in `escapeshellarg` | Medium | Medium |
| eval-dynamic | `eval`, `create_function` or a string `assert` on a non-constant value | Medium | Medium |
| preg-replace-eval | `preg_replace` with the `/e` modifier | High | High |
| mass-assignment | the whole request written into a model (`create($request->all())`), `extract()` on request data, `parse_str` without a result | Medium | Medium |
| xxe | XML parsed with `LIBXML_NOENT`, `LIBXML_DTDLOAD` or `LIBXML_DTDATTR`, entity substitution, or the entity loader switched on | High | High |
| weak-hash-secret | a password or secret hashed with md5, sha1 or crc32 | High | Medium |
| insecure-random | a token, password, key, salt or session id made with `rand`, `mt_rand`, `uniqid`, `str_shuffle` or md5 of the time | Medium | Medium |
| weak-cipher | DES, 3DES, RC2, RC4, Blowfish, ECB mode, or mcrypt | Medium | High |
| tls-verify-disabled | certificate checks off in curl, stream contexts, Guzzle, Laravel `Http` or Symfony `HttpClient` | Medium | High |
| hardcoded-secret | a password, API key or other secret written in the source or as an `env()` default | High | Medium |
| cookie-insecure | a session or auth cookie without HttpOnly, or with httponly or secure switched off | Medium | Medium |
| error-details-exposed | `display_errors` on, `phpinfo()`, a stack trace printed, or Laravel's `'debug' => true` | Medium | Medium |
| blade-unescaped-output | request data printed with Blade's `{!! !!}` | High | High |
| twig-raw-output | request data printed with Twig's `raw` filter, or with autoescaping off | High | High |

## Where request data comes from

The 12 taint rules share one block of sources and one block of sanitizers. `gen.py` writes both into every taint
rule between the `>>> shared PHP` and `<<< shared PHP` comments; edit them in `gen.py`, then run
`python3 rules/php/gen.py rules/php` and the tests. The sources are:

- `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, the client-set parts of `$_FILES` (name, type), the client-set keys of
  `$_SERVER` (headers, the URL, `PHP_SELF`), `getallheaders()`, `php://input` and `filter_input` without a number
  filter;
- the getters and properties of a request object named `$request` or `$req` (Laravel, Symfony, PSR-7), of
  `$this->request` and `$this->input` (CakePHP, CodeIgniter), Laravel's `request()` helper and `Request` and `Input`
  facades;
- the client's name and type of an uploaded file;
- a Laravel route closure's parameters, and the string parameters of a controller's public methods.

The shared sanitizers: casts and number filters, the typed getters (`getInt`, `integer`, `boolean`), calls named
like a check or a cleaner (`is_*`, `*valid*`, `*escape*`, `*safe*`), a lookup such as `findBySlugOrFail($slug)`, and a
value inside an `if` that checks it with `is_numeric`, `ctype_*`, `in_array` or a whole-string regex. A value read
from a fixed array with a request key (`$pages[$_GET['p']]`) is the array's.

## Known limits

- Sources are found by name, so a request object with any other name is missed; Symfony `#[Route]` parameters are
  read only through the controller-class rule (Opengrep can't match PHP attributes).
- Taint is followed inside one file only: data stored in `$html` and printed by another file, or a variable set in a
  file that `include`s this one, is not followed.
- A check the rules can't read (a same-origin comparison, a validation that ends in `return`) still counts as a
  finding.
- Blade and Twig templates are read as text: only `{!! !!}` and `|raw` on request data are flagged, and the PHP
  inside `@php` blocks is not checked.
- Opengrep reads PHP only from `.php` and `.phtml` files and executable scripts; Berite lists `.inc`, `.module`,
  `.php5`-style and other PHP files as a coverage gap. A non-executable extension-less PHP script is not checked.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from PHP's, Laravel's and Symfony's own documentation and the CWE texts:
never copy from semgrep-rules, opengrep-rules or the Semgrep Registry.
