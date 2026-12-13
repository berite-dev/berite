# Berite rules for Java

Opengrep rules that Berite runs on Java code. They cover:

- web frameworks: the Servlet API, Spring MVC and WebFlux, and JAX-RS;
- databases: JDBC, JPA, Hibernate and Spring JdbcTemplate and Spring Data;
- HTTP clients: `URL`, RestTemplate, WebClient, RestClient, the JDK HttpClient, Apache HttpClient, OkHttp and Jsoup;
- XML parsers, Java serialization, Jackson, JNDI, expression languages and template engines.

Rule ids start with `berite.java.`, for example `berite.java.sql-injection`.

## Run the tests

```sh
sh rules/test.sh java
```

Each rule `<name>.yaml` has a test file next to it, `<name>.java`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

- A taint rule follows request data (a parameter, the body, a header) to a dangerous call.
- A pattern rule flags risky code even when no request data is involved.

Several taint rules have a pattern twin. The taint rule is more precise; the pattern rule finds more cases. It skips
what its taint rule reports, so one bug gives one finding.

### Taint rules: request data reaches a dangerous call

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-injection | request data in the text of a JDBC, JPA, Hibernate or JdbcTemplate query, or in `JpaSort.unsafe` | High | High |
| command-injection | request data in `Runtime.exec`, as the program of `ProcessBuilder` or Commons Exec, or as the script of `sh -c` | High | High |
| path-traversal | request data in a file path that is opened, written, listed, uploaded to or deleted | High | Medium |
| ssrf | a URL built from request data in an outgoing HTTP request | High | Medium |
| open-redirect | request data in `sendRedirect`, a `Location` header, `redirect:`, `RedirectView` or a JAX-RS redirect | Medium | Medium |
| reflected-xss | request data written to the Servlet response's writer or output stream, unescaped | High | Medium |
| ldap-injection | request data in an LDAP search filter (JNDI, Spring LdapTemplate, UnboundID) | High | Medium |
| xpath-injection | request data in the text of an XPath expression | High | Medium |
| code-injection | request data run as SpEL, a script engine, Groovy, OGNL, MVEL, JEXL or EL | High | High |
| template-injection | request data as the source of a Velocity, FreeMarker, Pebble, Handlebars or Mustache template, or as a Spring view name | High | Medium |
| jndi-injection | request data as the name of a JNDI lookup | High | High |
| unsafe-reflection | request data as a class name for `Class.forName` or a class loader | Medium | Medium |
| regex-injection | a regular expression compiled from request data (ReDoS) | Medium | Medium |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| sql-string-built | SQL text joined with a non-constant value (`+`, `String.format`, `formatted`) and run as a query (written as a taint rule) | Medium | Medium |
| xxe | an XML parser or factory made in a method that never turns DTDs or external entities off | High | Medium |
| unsafe-deserialization | `ObjectInputStream` without a filter, `XMLDecoder`, `SerializationUtils.deserialize`, XStream without type permissions, Kryo without registration | High | Medium |
| jackson-default-typing | Jackson default typing open to any class, a class-name type id on an `Object` field, or fastjson autotype | High | Medium |
| weak-hash-secret | MD5 or SHA-1 over a password, token or key, or a weak Spring password encoder | Medium | Medium |
| weak-cipher | DES, 3DES, RC2, RC4, Blowfish, ECB, or `"AES"` with no mode | Medium | High |
| insecure-random | `java.util.Random`, `Math.random`, `ThreadLocalRandom` or `RandomStringUtils.random*` making a token, password, key or code | Medium | Medium |
| tls-verify-disabled | a trust-all `TrustManager`, a `HostnameVerifier` that accepts every host, or a trust-all strategy | High | High |
| hardcoded-secret | a literal JWT or HMAC key, or a secret-named field or variable with a secret-looking literal | Medium | Medium |
| cookie-insecure | `setSecure(false)`, `setHttpOnly(false)` and their Spring equivalents | Medium | Medium |
| error-details-exposed | a stack trace printed into the response, or `@EnableWebSecurity(debug = true)` | Medium | High |

Rule notes:

- The pattern rules skip test code: `src/test/`, `test/`, `*Test.java` and `*Tests.java`.
- xxe: a method counts as hardened when it calls `setFeature`, `setProperty`, `setAttribute`, `setEntityResolver`,
  `setXMLResolver` or `setExpandEntityReferences(false)`, or names the DTD feature or secure processing in any call. XML
  the method wrote itself (`toXML`, a `StringWriter`) is not outside input.

## Where request data comes from

The taint rules share one block of sources and one block of sanitizers. `gen.py` writes them into each rule between
the comments `>>> shared Java request sources` / `<<< shared Java request sources` and `>>> shared Java sanitizers` /
`<<< shared Java sanitizers`. The sources are:

- a Spring MVC or JAX-RS handler parameter bound with `@RequestParam`, `@PathVariable`, `@RequestBody`,
  `@RequestHeader`, `@CookieValue`, `@MatrixVariable`, `@RequestPart`, `@ModelAttribute`, `@QueryParam`, `@PathParam`,
  `@FormParam`, `@HeaderParam`, `@CookieParam`, `@MatrixParam` or `@BeanParam`, unless its type is a number, boolean,
  date, UUID, `Pageable`, `Sort` or `Locale`;
- the getters of a variable declared as `HttpServletRequest`, `ServletRequest`, `MultipartHttpServletRequest`,
  `WebRequest`, `NativeWebRequest`, WebFlux's `ServerHttpRequest` or `ServerRequest`;
- the Servlet getters (`getParameter`, `getHeader`, `getQueryString`, `getCookies`, `getInputStream`, ...) of a
  variable named `req`, `request`, `httpRequest`, `servletRequest` or `httpServletRequest`;
- JAX-RS `UriInfo` and `HttpHeaders` getters.

A value added to a list, map or `StringBuilder` taints it. These values are clean: numbers, booleans and UUIDs parsed
from a string, the result of a call whose name says it checks or cleans the value (`isValid`, `safePath`,
`sanitize`), what a lookup by key returns (`findById(id)`, `getItem(name)`), and a value after it was passed to a
check that throws (`checkGoodName(name)`, `validatePath(p)`).

### Change the sources

1. Edit `SOURCES` or `SANITIZERS` in `rules/java/gen.py`, never the blocks inside a rule.
2. Run `python3 rules/java/gen.py rules/java`.
3. Run the tests.

## Known limits

- Taint is followed inside one file only. A controller that hands the value to a service in another file is missed.
- A handler parameter without an annotation (Spring binds plain `String` parameters from the query) is not a source.
- Annotation values in Java are constants, so a Spring Data `@Query` can't be built from request data; a custom
  repository that builds JPQL is covered by sql-injection and sql-string-built.
- xxe doesn't check a factory kept in a field, only one made inside a method.
- A sanitizer clears everything inside its arguments, so a dangerous call nested inside a call named like a check is
  missed.
- Java 21 syntax Opengrep 2.0.0 can't parse (some `switch` patterns, type annotations on varargs) makes the file a
  partly checked coverage gap.

## Licence

AGPL-3.0, see LICENSE. Write rules from scratch: never copy from semgrep-rules, opengrep-rules, the Semgrep Registry,
CodeQL, SonarQube, SpotBugs or Find Security Bugs.
