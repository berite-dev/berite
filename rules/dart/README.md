# Berite rules for Dart

Opengrep rules that Berite runs on Dart code. They cover:

- server-side Dart: Shelf and shelf_router, dart_frog, `dart:io` `HttpServer`, with postgres, mysql1, mysql_client,
  sqflite and sqlite3;
- Flutter apps: `HttpClient`, SharedPreferences, webview_flutter and flutter_inappwebview, app_links and go_router,
  package:crypto, package:encrypt and pointycastle.

Rule ids start with `berite.dart.`, for example `berite.dart.sql-injection`.

## Run the tests

```sh
sh rules/test.sh dart
```

Each rule `<name>.yaml` has a test file next to it, `<name>.dart`. A line marked `ruleid:` must be flagged, and a
line marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (a query, a path segment, a body, a header), or in an app a link that opened it,
  to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-injection | request data in the SQL text of `query`, `execute`, `mappedResultsQuery`, sqflite's `raw*`, `select`, `prepare` or `Sql.named` | High | High |
| command-injection | request data as the program of `Process.run` / `start` / `runSync`, as the script of `sh -c`, or as an argument with `runInShell: true` | High | High |
| path-traversal | request data in `File`, `Directory`, `Link` or `path.join` | High | Medium |
| open-redirect | request data in Shelf's `Response.found` / `movedPermanently` / `seeOther` or `HttpResponse.redirect` | Medium | High |
| ssrf | request data as the URL of package:http, `HttpClient` or Dio | High | Medium |
| webview-load-input | a deep link (app_links, uni_links), the page URL on the web, or go_router parameters loaded into a WebView or run with `runJavaScript` | High | Medium |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| tls-verify-disabled | `badCertificateCallback` or `onBadCertificate` that returns `true` for every certificate | High | High |
| shared-preferences-secret | a password, token, API key or other secret saved with SharedPreferences | Medium | Medium |
| insecure-random | `dart:math` `Random()` (not `Random.secure()`) stored in a token, password, key, salt, nonce or one-time code, or used in a function named like one | Medium | Medium |
| hardcoded-secret | a literal password, API key, client secret or private key in a variable, a constant or a named argument; the finding's code snippet hides string literals | Medium | Medium |
| weak-hash-secret | `md5` or `sha1` from package:crypto over a password, secret, token or salt | Medium | Medium |
| weak-cipher | ECB mode, DES, 3DES, RC4, Blowfish or Salsa20 (package:encrypt, pointycastle) | Medium | High |

Rule notes:

- tls-verify-disabled is a regex, because Opengrep doesn't match Dart cascades (`HttpClient()..badCertificateCallback
  = ...`) with patterns.
- tls-verify-disabled and hardcoded-secret skip test code (`test/`, `integration_test/`, `*_test.dart`).
- webview-load-input flags a load whether or not JavaScript is on: with it off, a crafted link still shows an
  attacker's page inside the app.

## Where request data comes from

The server-side taint rules share one block of sources. `gen.py` writes it into each rule between the comments
`>>> shared Dart request sources` and `<<< shared Dart request sources`. It covers:

- a request named `req`, `request` or `<context>.request` (Shelf `Request`, `dart:io` `HttpRequest`, dart_frog):
  `url`, `uri`, `requestedUri`, `readAsString()`, `read()`, `body()`, `json()`, `formData()`, `headers`, `params` and
  `cookies`;
- the `String` parameters after a `Request` or `RequestContext` in a handler (shelf_router path segments, dart_frog
  dynamic routes).

webview-load-input has its own sources: `getInitialLink()` / `getInitialUri()` / `getInitialAppLink()`, the links of
`uriLinkStream.listen`, `Uri.base`, and go_router's `state.uri.queryParameters` / `state.pathParameters`. A check of
the URI's host against a list clears it.

### Change the sources

1. Edit `SOURCES` in `rules/dart/gen.py`, never the block inside a rule.
2. Run `python3 rules/dart/gen.py rules/dart`.
3. Run the tests above.

## Known limits

- Opengrep's Dart parser doesn't read some newer syntax (switch expressions and patterns, records in some places), so
  such a file is parsed only in part (a `code` coverage gap). Generated files (`*.g.dart`, `*.freezed.dart`) often
  are.
- Sources are found by name, so a request with any other name is missed.
- Taint is followed inside one file only.

## Licence

AGPL-3.0, see LICENSE. Write rules from scratch: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry,
CodeQL queries or MobSF's rules.
