# Berite rules for Apex

Opengrep rules that Berite runs on Salesforce Apex code and Visualforce markup. They cover:

- entry points: `@AuraEnabled`, `@RemoteAction`, `@InvocableMethod` and Apex REST methods, and Visualforce page
  controllers;
- dynamic SOQL and SOSL (`Database.query`, `Database.queryWithBinds`, `Database.countQuery`,
  `Database.getQueryLocator`, `Search.query`);
- sharing and object access checks around DML;
- callouts (`HttpRequest`), page redirects, cookies, `Crypto` digests and Visualforce output.

Rule ids start with `berite.apex.`, for example `berite.apex.soql-injection`.

## Run the tests

```sh
sh rules/test.sh apex
```

Each rule `<name>.yaml` has a test file next to it: `<name>.cls` or `<name>.page`. A line marked `ruleid:` must be
flagged, and a line marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (a page parameter, a REST body, the argument of a method a browser can call) to a
  dangerous call.
- A pattern rule flags risky code even when no request data is involved.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| soql-injection | request data in the text of a dynamic SOQL or SOSL query, not escaped with `String.escapeSingleQuotes` | High | High |
| open-redirect | request data as the target of a page redirect (`new PageReference`, `Aura.redirect`) | Medium | Medium |
| ssrf | request data picks the endpoint of an HTTP callout (`HttpRequest.setEndpoint`); a `callout:` named credential is fine | Medium | Medium |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| without-sharing-entry-point | a method a browser, a Lightning component or an outside caller can call directly, in a class declared `without sharing` | Medium | Medium |
| dml-without-access-check | such a method writing records (insert, update, upsert, delete) with no object access check before it | Medium | Medium |
| hardcoded-credentials | a callout credential written into the code (a literal `Basic` or `Bearer` header, a user and password, a secret-named variable with a secret-looking value) | High | Medium |
| weak-hash | an MD5 or SHA-1 digest or MAC (`Crypto.generateDigest`, `Crypto.generateMac`) | Medium | High |
| insecure-random | `Math.random` making a token, password, key or code | Medium | Medium |
| cookie-insecure | a cookie created with `isSecure` set to false | Low | High |
| visualforce-unescaped-output | a Visualforce page or component printing a value with `escape="false"` | Medium | Medium |

## Where request data comes from

The taint rules share one block of sources and one block of sanitizers. `gen.py` writes them into each rule between
the comments `>>> shared Apex request sources` / `<<< shared Apex request sources` and `>>> shared Apex sanitizers` /
`<<< shared Apex sanitizers`. The sources are:

- the current Visualforce page request (`ApexPages.currentPage()`): URL parameters, headers, cookies, the URL;
- the request of an Apex REST service (`RestContext.request`);
- the parameters of `@AuraEnabled`, `@RemoteAction`, `@InvocableMethod` and `@Http*` methods, unless their type is a
  number, boolean, id or date. A parameter matched against a fixed pattern in an `if` first
  (`if (!P.matcher(x).matches()) throw ...`) is clean after that check.

These values are clean: numbers, booleans, ids and dates made with `valueOf`, a record's `Id` field, and the result of
a call whose name says it checks or cleans the value (`isValid`, `safeName`, `sanitize`). For SOQL,
`String.escapeSingleQuotes` and bind variables are clean too. For redirects, a variable or property declared as `Id`,
a value after a fixed path or after a `?` or `#` in the URL, and the result of a helper named for an internal or local
URL or path (`getInternalUrlPath`), are clean.

### Change the sources

1. Edit `SOURCES` or `SANITIZERS` in `rules/apex/gen.py`, never the blocks inside a rule.
2. Run `python3 rules/apex/gen.py rules/apex`.
3. Run the tests.

## Known limits

- Taint is followed inside one file only. A controller that hands the value to a selector class is missed.
- `webservice` methods are not sources, and `insert as user` and the other user-mode DML statements can't be written
  as patterns; Opengrep 2.0.0 also parses a class with user-mode DML only in part, which Berite shows as a coverage
  gap.
- dml-without-access-check accepts any earlier check in the method, also one for another object, and skips DML on a
  variable named like custom settings (`settings`, `giftSettings`).
- The pattern rules skip test classes (`*Test.cls`, `*Tests.cls`, `*_TEST.cls`, `tests/`).
- Visualforce markup is read as text: only `escape="false"` is flagged, not `{! }` inside a `<script>` block. Berite
  lists Visualforce pages and components (those with their `-meta.xml` file) as a coverage gap.
- Opengrep reads every `.cls` file as Apex, so a LaTeX class file shows up as a code gap.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from Salesforce's Apex and Visualforce documentation and the CWE texts:
never copy from semgrep-rules, opengrep-rules, the Semgrep Registry, PMD or Salesforce Code Analyzer rules.
