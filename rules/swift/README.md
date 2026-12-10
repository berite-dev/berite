# Berite rules for Swift

Opengrep rules that Berite runs on Swift code. They cover:

- server-side Swift: Vapor, with SQLKit, Fluent, PostgresNIO, MySQLNIO, SQLite.swift and AsyncHTTPClient;
- iOS and macOS apps: URLSession, WKWebView, UserDefaults, NSKeyedUnarchiver, CommonCrypto and CryptoKit, Alamofire.

Rule ids start with `berite.swift.`, for example `berite.swift.sql-injection`.

## Run the tests

```sh
sh rules/test.sh swift
```

Each rule `<name>.yaml` has a test file next to it, `<name>.swift`. A line marked `ruleid:` must be flagged, and a
line marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (a query, a route parameter, a body, a header), or in an app a link that opened
  it, to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-injection | request data in SQLKit `raw` / `SQLQueryString`, PostgresNIO and MySQLNIO `simpleQuery`, SQLite.swift `execute` / `prepare` / `run` / `scalar`, or `sqlite3_exec` | High | High |
| command-injection | request data as the program of a `Process`, or as the script of `sh -c` | High | High |
| path-traversal | request data in `req.fileio`, `FileManager` paths, `URL(fileURLWithPath:)` or `appendingPathComponent` | High | Medium |
| open-redirect | request data in `req.redirect(to:)` or a `Location` header | Medium | High |
| ssrf | request data as the URL of `req.client`, AsyncHTTPClient or URLSession | High | Medium |
| webview-load-input | a link that opened the app (URL scheme, universal link, `onOpenURL`) or the pasteboard loaded into a web view or run with `evaluateJavaScript` | High | Medium |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-raw-interpolation | `\(unsafeRaw:)` or `\(raw:)` of a non-literal in SQLKit query text | Medium | Medium |
| userdefaults-secret | a password, token, API key or other secret saved in `UserDefaults` or `@AppStorage` | Medium | Medium |
| tls-trust-all | a URLSession challenge handler that trusts the server without evaluating it, Alamofire's `DisabledTrustEvaluator`, or SwiftNIO `certificateVerification = .none` | High | Medium |
| unsafe-deserialization | `NSKeyedUnarchiver.unarchiveObject`, `unarchiveTopLevelObjectWithData`, `init(forReadingWith:)`, or `requiresSecureCoding = false` | High | High |
| weak-hash-secret | MD5 or SHA-1 (CommonCrypto, `Insecure.MD5` / `Insecure.SHA1`, or an `md5` / `sha1` helper) over a password, secret, token or salt | Medium | Medium |
| weak-cipher | CommonCrypto DES, 3DES, RC4, RC2, Blowfish, CAST or ECB mode | Medium | High |
| hardcoded-secret | a literal password, API key, client secret or private key in a constant or an argument; the finding's code snippet hides string literals | Medium | Medium |

App Transport Security exceptions live in `Info.plist`, not in Swift code, so no rule here covers them.

## Where request data comes from

The server-side taint rules share one block of sources. `gen.py` writes it into each rule between the comments
`>>> shared Swift request sources` and `<<< shared Swift request sources`. It covers a Vapor request named `req` or
`request`: `query`, `parameters`, `content`, `body`, `headers`, `cookies` and `url`. A value read with a number, bool
or UUID type (`req.parameters.get("id", as: Int.self)`, `req.query.get(Int.self, at: "n")`) is not a source.

webview-load-input has its own sources: the `url` of `application(_:open:options:)`, the contexts of
`scene(_:openURLContexts:)`, the URL of SwiftUI `onOpenURL`, `NSUserActivity.webpageURL` and the pasteboard. A check
of the URL's host against a list (`allowed.contains(url.host)`) clears it.

### Change the sources

1. Edit `SOURCES` in `rules/swift/gen.py`, never the block inside a rule.
2. Run `python3 rules/swift/gen.py rules/swift`.
3. Run the tests above.

## Known limits

- Opengrep's Swift parser doesn't read macros (`#expect`, `#Preview`) and some newer syntax, such as `if` and
  `switch` expressions. Such a file is parsed only in part (a `code` coverage gap).
- Sources are found by name, so a Vapor request with any other name is missed.
- Taint is followed inside one file only.

## Licence

AGPL-3.0, see LICENSE. Write rules from scratch: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry,
CodeQL queries or MobSF's rules.
