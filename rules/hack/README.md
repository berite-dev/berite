# Berite rules for Hack

Opengrep rules that Berite runs on Hack code: `.hack` and `.hck` files, `.php` files that start with `<?hh`, and
executable `hhvm` scripts. They cover:

- shell commands, `eval`, SQL text built from request data, unserialize and file paths;
- MD5 and SHA-1 for passwords, and turned-off TLS checks in curl.

Rule ids start with `berite.hack.`, for example `berite.hack.command-injection`.

## Run the tests

```sh
sh rules/test.sh hack
```

Each rule `<name>.yaml` has a test file next to it: `<name>.hack` (one is a `.php` file that starts with `<?hh`). A
line marked `ruleid:` must be flagged, and a line marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (a parameter, a header, the body) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| command-injection | request data in `exec`, `shell_exec`, `system`, `passthru`, `popen`, or `proc_open` with a string | High | High |
| code-injection | request data in `eval` or `create_function` | High | High |
| sql-injection | request data in the SQL text of `query`, `queryf`'s format, `multiQuery`, `prepare`, `exec` or `mysqli_query` | High | High |
| unsafe-deserialization | request data in `unserialize` (without `allowed_classes => false`), `fb_unserialize` or `igbinary_unserialize` | High | High |
| path-traversal | request data in a path for `fopen`, `file_get_contents`, `readfile`, `unlink`, `include`, `File\open_*` and similar | High | Medium |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| weak-hash | `md5`, `sha1`, `crc32` or `hash('md5', ...)` on a password, PIN or secret | Medium | Medium |
| tls-verify-disabled | `CURLOPT_SSL_VERIFYPEER` off or `CURLOPT_SSL_VERIFYHOST` below 2, also in a `curl_setopt_array` dict | Medium | High |

## Where request data comes from

The taint rules share one block of sources. `gen.py` writes it into each rule between the comments
`>>> shared Hack request sources` and `<<< shared Hack request sources`. The sources are:

- the request superglobals (`$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, client-set `$_SERVER` keys), also
  read through `HH\global_get('_GET')`, and `file_get_contents('php://input')`;
- a request object named `$request`, `$req` or `$serverRequest`: `getQueryParams`, `getParsedBody`,
  `getCookieParams`, `getUploadedFiles`, `getUri`, `getHeader`, `getHeaderLine`, `getHeaders`, `getBody`,
  `getServerParams`, `getAttribute`;
- route parameters: `$params->getString(...)`, `getOptionalString(...)`, `get(...)`.

A cast to a number, `Str\to_int`, `intval`, and any call named like an escape, check or cleaner
(`escapeshellarg`, `escapeString`, `isValid...`) clean the value. The block also skips `.hh` files.

### Change the sources

1. Edit `SOURCES` in `rules/hack/gen.py`, never the block inside a rule.
2. Run `python3 rules/hack/gen.py rules/hack`.
3. Run the tests.

## Known limits

- Taint is followed inside one file only.
- Opengrep's Hack parser keeps no variables inside interpolated strings (`"tar xf {$file}"`), so request data written
  into a string that way is missed; concatenation (`.`) and `Str\format` are followed.
- Opengrep reads `.hh` files as Hack, but most `.hh` files are C++ headers, so these rules skip them.
- A Hack file with the `.php` extension shows up as a PHP coverage gap when Opengrep parses it only in part.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the HHVM and Hack documentation, the PHP function reference and the
CWE texts: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry or any other rule set.
