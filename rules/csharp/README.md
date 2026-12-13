# Berite rules for C#

Opengrep rules that Berite runs on C# code. They cover:

- web frameworks: ASP.NET Core (MVC controllers, Razor Pages, minimal APIs), ASP.NET MVC 5 and Web Forms;
- databases: ADO.NET commands for SQL Server, SQLite, PostgreSQL, MySQL, Oracle, OLE DB and ODBC, Entity Framework raw
  SQL and Dapper;
- HTTP clients: `HttpClient`, `WebRequest` and `WebClient`;
- XML parsers, .NET serializers, Json.NET, JWT validation, Razor views and `web.config` files.

Rule ids start with `berite.csharp.`, for example `berite.csharp.sql-injection`.

## Run the tests

```sh
sh rules/test.sh csharp
```

Each rule `<name>.yaml` has a test file next to it: `<name>.cs`, `<name>.cshtml` or `<name>.config`. A line marked
`ruleid:` must be flagged, and a line marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (the query string, the body, a header, a cookie) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

sql-string-built is the pattern twin of sql-injection: it follows any non-constant value joined into SQL text, so it
finds more and is less sure. It skips what sql-injection reports, so one bug gives one finding.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-injection | request data in the text of an SQL query (ADO.NET command, Entity Framework raw SQL, Dapper) | High | High |
| command-injection | request data in a program the app starts (`Process.Start`, `ProcessStartInfo`) | High | High |
| code-injection | request data picks a type or assembly loaded by name, a C# script or a Razor template compiled at run time | High | High |
| path-traversal | request data in a file path that is read, written, listed, served or deleted | High | Medium |
| ssrf | a URL built from request data fetched by `HttpClient`, `WebRequest` or `WebClient` | High | Medium |
| open-redirect | request data as the target of a redirect | Medium | Medium |
| reflected-xss | request data written into an HTML response without encoding (`Response.Write`, `HtmlString`, `Html.Raw`, a Web Forms `Label` or `Literal`) | High | Medium |
| ldap-injection | request data in an LDAP search filter | High | Medium |
| xpath-injection | request data in the text of an XPath expression | High | Medium |
| regex-injection | a regular expression built from request data | Medium | Medium |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-string-built | SQL text joined with a value that is not a constant (`+`, `string.Format`, `$"...{x}"`) and run as a query | Medium | Low |
| unsafe-deserialization | data read with a serializer that rebuilds any type named in the data (`BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`, `JavaScriptSerializer` with a type resolver) | High | Medium |
| json-type-name-handling | Json.NET reading type names from the JSON without a serialization binder | High | Medium |
| xxe | an XML parser set to process DTDs or resolve external entities | High | High |
| weak-hash-secret | MD5 or SHA-1 hashing a password, token or other secret | Medium | Medium |
| weak-cipher | DES, 3DES, RC2 or ECB mode | Medium | High |
| insecure-random | `System.Random` making a token, password, key or code | Medium | Medium |
| tls-verify-disabled | a certificate validation callback that always returns true, or `DangerousAcceptAnyServerCertificateValidator` | High | High |
| cookie-insecure | a cookie with `Secure` or `HttpOnly` off, `CookieSecurePolicy.None`, or a Web Forms cookie that never gets `HttpOnly` | Medium | Medium |
| hardcoded-secret | a signing key, a password in a connection string or credential, or a secret-named field with a secret-looking value | Medium | Medium |
| error-details-exposed | the developer exception page outside a development check, WCF exception details in faults, or an exception's text written into the response | Medium | High |
| jwt-signature-not-checked | JWT validation that accepts unsigned tokens (`RequireSignedTokens = false`, a `SignatureValidator` that only parses) | High | High |
| web-config-insecure | custom errors off, debug compilation, tracing on, request validation off, or cookies without `requireSSL` / `httpOnlyCookies` in a `.config` file or a Web Forms page directive | Medium | Medium |
| razor-unescaped-output | `Html.Raw` over request data or a `ViewBag`, `ViewData` or `TempData` value in a Razor view | Medium | Medium |

## Where request data comes from

The taint rules share one block of sources and one block of sanitizers. `gen.py` writes them into each rule between
the comments `>>> shared C# request sources` / `<<< shared C# request sources` and `>>> shared C# sanitizers` /
`<<< shared C# sanitizers`. The sources are:

- the request of ASP.NET Core, MVC 5 and Web Forms (`Request`, `HttpContext.Request`, a variable named `request` or
  `req`): query, form, headers, cookies, route values, body, path and uploaded files;
- the parameters of a public action of a controller, an `[ApiController]` class or a Razor Pages model, unless their
  type is a number, boolean, date, `Guid` or an injected service;
- the `string` parameters of a minimal API handler (`MapGet`, `MapPost`, ...);
- Web Forms input controls by their usual names (`txtName.Text`, `hfId.Value`, `ddlSort.SelectedValue`).

A value added to a list, a dictionary or a `StringBuilder` taints it. These values are clean: numbers, booleans,
dates and `Guid`s parsed or converted from a string, the result of a call whose name says it checks or cleans the
value (`IsValid`, `SafePath`, `Sanitize`), and what a lookup returns (`Find(id)`, `FirstOrDefault(...)`,
`GetUserByName(name)`).

### Change the sources

1. Edit `SOURCES` or `SANITIZERS` in `rules/csharp/gen.py`, never the blocks inside a rule.
2. Run `python3 rules/csharp/gen.py rules/csharp`.
3. Run the tests.

## Known limits

- Taint is followed inside one file only. A page or controller that hands the value to a data layer in another file
  is missed by the taint rules; sql-string-built still flags the query built there.
- A check the rules can't read (a URL validated in another method, a guard that ends in `return`) still counts as a
  finding.
- sql-string-built skips values named like a database, schema, table or collation, or like settings or config: they
  come from configuration. A user-chosen table name stored in such a variable is missed.
- Razor views (`.cshtml`, `.razor`) and Web Forms pages (`.aspx`, `.ascx`, `.master`) are read as text: only the
  template rules run on them, and the C# inside `@{ }` or `<% %>` is not checked. Berite lists them, and C# scripts
  (`.csx`, `.cake`) and `.ashx`/`.asmx` handlers, as coverage gaps.
- The taint rules skip generated code (`*.Designer.cs`, `*.g.cs`, Entity Framework migrations and model snapshots),
  and the pattern rules skip test code.
- Newer C# syntax Opengrep 2.x can't parse makes the file a partly checked coverage gap.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from Microsoft's .NET and ASP.NET documentation and the CWE texts: never
copy from semgrep-rules, opengrep-rules, the Semgrep Registry, CodeQL, SonarQube or Security Code Scan.
