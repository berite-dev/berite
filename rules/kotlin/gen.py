#!/usr/bin/env python3
# gen.py: writes the shared Kotlin request-source and sanitizer blocks into every taint rule between their marker
# comments, so each block has one source of truth (rules/kotlin/README.md). Run after editing them. Licence: AGPL-3.0.
import glob, re, sys

SOURCES = '''    # >>> shared Kotlin request sources (rules/kotlin/README.md); edit in gen.py, not here
    pattern-sources:
      # Spring MVC and JAX-RS handler parameters bound from the request; a number, boolean, date or UUID can't carry
      # an attack string
      - patterns:
          - pattern-either:
              - pattern-inside: 'fun $M(..., @$A $P: $T, ...) { ... }'
              - pattern-inside: 'fun $M(..., @$A(...) $P: $T, ...) { ... }'
              - pattern-inside: 'fun $M(..., @$A $P: $T, ...) = $E'
              - pattern-inside: 'fun $M(..., @$A(...) $P: $T, ...) = $E'
          - metavariable-regex:
              metavariable: $A
              regex: ^(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|MatrixVariable|RequestPart|ModelAttribute|QueryParam|PathParam|FormParam|HeaderParam|CookieParam|MatrixParam|BeanParam)$
          - metavariable-regex:
              metavariable: $T
              regex: ^(?!(Int|Long|Short|Byte|Boolean|Double|Float|Char|UUID|LocalDate|LocalDateTime|LocalTime|OffsetDateTime|ZonedDateTime|Instant|Date|BigDecimal|BigInteger|Pageable|Sort|Locale)\\??$)
          - pattern: $P
      # the Servlet request, Spring's WebRequest and WebFlux's request types, by declared type: getters and Kotlin
      # property syntax
      - patterns:
          - pattern-either:
              - pattern: '($R: HttpServletRequest).$M(...)'
              - pattern: '($R: ServletRequest).$M(...)'
              - pattern: '($R: MultipartHttpServletRequest).$M(...)'
              - pattern: '($R: WebRequest).$M(...)'
              - pattern: '($R: NativeWebRequest).$M(...)'
              - pattern: '($R: ServerHttpRequest).$M(...)'
              - pattern: '($R: ServerRequest).$M(...)'
          - metavariable-regex:
              metavariable: $M
              regex: ^(getParameter|getParameterValues|getParameterMap|getParameterNames|getHeader|getHeaders|getHeaderValues|getHeaderNames|getQueryString|getRequestURI|getRequestURL|getPathInfo|getCookies|getInputStream|getReader|getPart|getParts|getFile|getFiles|getFileMap|getQueryParams|getBody|getURI|queryParam|queryParams|queryParamOrNull|pathVariable|pathVariables|bodyToMono|bodyToFlux|awaitBody|awaitBodyOrNull|awaitFormData|formData|multipartData|cookies|headers|uri)$
      - patterns:
          - pattern-either:
              - pattern: '($R: HttpServletRequest).$M'
              - pattern: '($R: ServletRequest).$M'
              - pattern: '($R: ServerHttpRequest).$M'
          - metavariable-regex:
              metavariable: $M
              regex: ^(queryString|requestURI|requestURL|pathInfo|cookies|inputStream|reader|parameterMap|parameterNames|headerNames|parts|queryParams|body|uri|headers)$
      # a Servlet request whose type the file doesn't show, by name; only the Servlet getters
      - patterns:
          - pattern: $R.$M(...)
          - metavariable-regex:
              metavariable: $R
              regex: ^(req|request|httpRequest|servletRequest|httpServletRequest)$
          - metavariable-regex:
              metavariable: $M
              regex: ^(getParameter|getParameterValues|getParameterMap|getHeader|getQueryString|getRequestURI|getRequestURL|getPathInfo|getCookies|getInputStream|getReader|getPart|getParts)$
      # Ktor: the call's parameters, request parts and body
      - pattern: call.parameters
      - patterns:
          - pattern: call.request.$P
          - metavariable-regex:
              metavariable: $P
              regex: ^(queryParameters|rawQueryParameters|headers|cookies|uri|pathVariables)$
      - patterns:
          - pattern: call.request.$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^(header|path|queryString|document|uri|userAgent|referrer)$
      - patterns:
          - pattern: call.$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^receive\\w*$
    # a value added to a list, map or StringBuilder taints the container
    pattern-propagators:
      - pattern: $C.add($X)
        from: $X
        to: $C
      - pattern: $C.addAll($X)
        from: $X
        to: $C
      - pattern: $C.append($X)
        from: $X
        to: $C
      - pattern: $C.put($K, $X)
        from: $X
        to: $C
    # <<< shared Kotlin request sources
'''

# Values that can't carry an attack string: numbers, booleans, UUIDs, the result of a check or a method whose name
# says it makes the value safe, and what a lookup by key returns (stored data, not the key). Each rule puts this block under its pattern-sanitizers key, then its own.
SANITIZERS = '''    # >>> shared Kotlin sanitizers (rules/kotlin/README.md); edit in gen.py, not here
      - pattern-either:
          - pattern: $X.toInt()
          - pattern: $X.toLong()
          - pattern: $X.toIntOrNull()
          - pattern: $X.toLongOrNull()
          - pattern: $X.toDouble()
          - pattern: $X.toBoolean()
          - pattern: $X.toBooleanStrict()
          - pattern: Integer.parseInt(...)
          - pattern: java.lang.Long.parseLong(...)
          - pattern: UUID.fromString(...)
      - patterns:
          - pattern-either:
              - pattern: $F(...)
              - pattern: $O.$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: (?i)^((is|has|equals|contains|startsWith|endsWith|matches|count|hashCode|compareTo)([A-Z_]\\w*)?|(?!.*unsafe).*(safe|sanitiz|validat|allowed|allowlist|whitelist).*)$
      # what a lookup by key returns is stored data, not the key (the key must be a plain name, as a sanitizer also
      # clears everything inside its arguments)
      - patterns:
          - pattern: $O.$F($K, ...)
          - metavariable-regex:
              metavariable: $F
              regex: ^((find|fetch)(?!All$)\\w*|load(?!Class)\\w*|get\\w*By[A-Z]\\w*|getItem\\w*)$
          - metavariable-regex:
              metavariable: $K
              regex: ^[A-Za-z_]\\w*$
      # a value passed to a check that throws when it is bad (checkGoodName(name), validatePath(p)); a null or
      # emptiness check doesn't look at the content
      - patterns:
          - pattern-either:
              - pattern-inside: |
                  $C.$CHECK(..., $X, ...)
                  ...
              - pattern-inside: |
                  $CHECK(..., $X, ...)
                  ...
          - metavariable-regex:
              metavariable: $CHECK
              regex: (?i)^(check|validate|verify|ensure|assert|require)(?!.*(null|empty|blank|state|argument|permission|access))\\w*$
          - pattern: $X
    # <<< shared Kotlin sanitizers
'''

def sources(m):
    # a pattern twin keeps its own sources (README) in the shared list, before the propagators
    own = re.search(r"      # this rule's own .*?\n(?=(    #[^\n]*\n)*    pattern-propagators:)", m.group(0), flags=re.S)
    if not own:
        return SOURCES
    return re.sub(r'(?m)^(?=(    #[^\n]*\n)*    pattern-propagators:)', lambda _: own.group(0), SOURCES, count=1)

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared Kotlin request sources.*?    # <<< shared Kotlin request sources\n', sources, t, flags=re.S)
    n = re.sub(r'    # >>> shared Kotlin sanitizers.*?    # <<< shared Kotlin sanitizers\n', lambda m: SANITIZERS, n, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
        print('updated', f)
