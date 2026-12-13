# Berite rules for Visual Basic

Opengrep rules that Berite runs on Visual Basic .NET code. They cover:

- web frameworks: ASP.NET MVC and Web Forms, and ASP.NET Core controllers and Razor Pages;
- databases: ADO.NET commands for SQL Server, SQLite, PostgreSQL, MySQL, Oracle, OLE DB and ODBC, and Entity Framework
  raw SQL;
- HTTP clients: `HttpClient`, `WebRequest` and `WebClient`;
- the file system (also `My.Computer.FileSystem`), `Shell`, XML parsers, .NET serializers, Json.NET and VB Razor
  views.

Rule ids start with `berite.vb.`, for example `berite.vb.sql-injection`.

## Run the tests

```sh
sh rules/test.sh vb
```

Each rule `<name>.yaml` has a test file next to it: `<name>.vb` or `<name>.vbhtml`. A line marked `ruleid:` must be
flagged, and a line marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (the query string, the body, a header, a cookie) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

sql-string-built is the pattern twin of sql-injection: it follows any non-constant value joined into SQL text, so it
finds more and is less sure. It skips what sql-injection reports, so one bug gives one finding.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-injection | request data in the text of an SQL query (ADO.NET command, Entity Framework raw SQL) | High | High |
| command-injection | request data in a program the app starts (`Process.Start`, `ProcessStartInfo`, `Shell`) | High | High |
| path-traversal | request data in a file path that is read, written, listed, served or deleted | High | Medium |
| ssrf | a URL built from request data fetched by `HttpClient`, `WebRequest` or `WebClient` | High | Medium |
| open-redirect | request data as the target of a redirect | Medium | Medium |
| reflected-xss | request data written into an HTML response without encoding (`Response.Write`, `HtmlString`, a Web Forms `Label` or `Literal`) | High | Medium |
| ldap-injection | request data in an LDAP search filter | High | Medium |
| xpath-injection | request data in the text of an XPath expression | High | Medium |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-string-built | SQL text joined with a value that is not a constant (`&`, `+`, `String.Format`, `$"...{x}"`) and run as a query | Medium | Low |
| unsafe-deserialization | data read with a serializer that rebuilds any type named in the data (`BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`) | High | Medium |
| json-type-name-handling | Json.NET reading type names from the JSON without a serialization binder | High | Medium |
| xxe | an XML parser set to process DTDs or resolve external entities | High | High |
| weak-hash-secret | MD5 or SHA-1 hashing a password, token or other secret | Medium | Medium |
| weak-cipher | DES, 3DES, RC2 or ECB mode | Medium | High |
| insecure-random | `System.Random` or `Rnd` making a token, password, key or code | Medium | Medium |
| tls-verify-disabled | a certificate validation callback that always returns `True`, or `DangerousAcceptAnyServerCertificateValidator` | High | High |
| cookie-insecure | a cookie with `Secure` or `HttpOnly` off, `CookieSecurePolicy.None`, or a Web Forms cookie that never gets `HttpOnly` | Medium | Medium |
| hardcoded-secret | a password in a connection string or credential, or a secret-named field or variable with a secret-looking value | Medium | Medium |
| razor-unescaped-output | `Html.Raw` over request data or a `ViewBag`, `ViewData` or `TempData` value in a VB Razor view | Medium | Medium |

## Where request data comes from

The taint rules share one block of sources and one block of sanitizers. `gen.py` writes them into each rule between
the comments `>>> shared VB request sources` / `<<< shared VB request sources` and `>>> shared VB sanitizers` /
`<<< shared VB sanitizers`. The sources are:

- the request of ASP.NET and Web Forms (`Request`, `HttpContext.Request`, a variable named `request` or `req`): query,
  form, headers, cookies, route values, body, path and uploaded files;
- the `String` parameters of a public action of a controller or Razor Pages model;
- Web Forms input controls by their usual names (`txtName.Text`, `hfId.Value`, `ddlSort.SelectedValue`).

These values are clean: numbers, booleans, dates and `Guid`s parsed from a string or converted with `CInt`, `CLng`
and the other conversion operators, and the result of a call whose name says it checks or cleans the value
(`IsValid`, `SafePath`, `Sanitize`).

### Change the sources

1. Edit `SOURCES` or `SANITIZERS` in `rules/vb/gen.py`, never the blocks inside a rule.
2. Run `python3 rules/vb/gen.py rules/vb`.
3. Run the tests.

## Known limits

- Taint is followed inside one file only. A page that hands the value to a data layer in another file is missed by the
  taint rules; sql-string-built still flags the query built there.
- Opengrep can't match typed metavariables in Visual Basic, so a request object is found by its name, and a parameter
  of a controller action only when it is a `String`.
- sql-string-built skips values named like a database, schema, table or collation, or like settings or config: they
  come from configuration.
- VB Razor views (`.vbhtml`) are read as text: only razor-unescaped-output runs on them. Berite lists them as a
  coverage gap. Web Forms pages are covered by the C# pack's web-config-insecure rule.
- Opengrep reads Visual Basic only from `.vb` files: VBScript (`.vbs`) and VB6 (`.bas`, `.frm`) are other languages
  and are not checked.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from Microsoft's Visual Basic, .NET and ASP.NET documentation and the CWE
texts: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry, CodeQL, SonarQube or Security Code Scan.
