#!/usr/bin/env python3
# gen.py: writes the shared Java request-source block into every taint rule between the two marker comments, so the
# block has one source of truth (rules/java/README.md). Run after editing SOURCES. Licence: AGPL-3.0.
import glob, re, sys

SOURCES = '''    # >>> shared Java request sources (rules/java/README.md); edit in gen.py, not here
    pattern-sources:
      # Spring MVC and JAX-RS handler parameters bound from the request; a number, boolean, date or UUID can't carry
      # an attack string
      - patterns:
          - pattern-either:
              - pattern-inside: '$RET $M(..., @$A $T $P, ...) { ... }'
              - pattern-inside: '$RET $M(..., @$A(...) $T $P, ...) { ... }'
          - metavariable-regex:
              metavariable: $A
              regex: ^(RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|MatrixVariable|RequestPart|ModelAttribute|QueryParam|PathParam|FormParam|HeaderParam|CookieParam|MatrixParam|BeanParam)$
          - metavariable-regex:
              metavariable: $T
              regex: ^(?!(int|long|short|byte|boolean|double|float|char|Integer|Long|Short|Byte|Boolean|Double|Float|UUID|LocalDate|LocalDateTime|LocalTime|OffsetDateTime|ZonedDateTime|Instant|Date|BigDecimal|BigInteger|Pageable|Sort|Locale)$)
          - pattern: $P
      # the Servlet request, Spring's WebRequest and WebFlux's request types, by declared type
      - patterns:
          - pattern-either:
              - pattern: (HttpServletRequest $R).$M(...)
              - pattern: (ServletRequest $R).$M(...)
              - pattern: (MultipartHttpServletRequest $R).$M(...)
              - pattern: (WebRequest $R).$M(...)
              - pattern: (NativeWebRequest $R).$M(...)
              - pattern: (ServerHttpRequest $R).$M(...)
              - pattern: (ServerRequest $R).$M(...)
          - metavariable-regex:
              metavariable: $M
              regex: ^(getParameter|getParameterValues|getParameterMap|getParameterNames|getHeader|getHeaders|getHeaderValues|getHeaderNames|getQueryString|getRequestURI|getRequestURL|getPathInfo|getCookies|getInputStream|getReader|getPart|getParts|getFile|getFiles|getFileMap|getQueryParams|getBody|getURI|queryParam|queryParams|pathVariable|pathVariables|bodyToMono|bodyToFlux|formData|multipartData|cookies|headers|uri)$
      # a Servlet request whose type the file doesn't show (a field, a lambda parameter), by name; only the Servlet
      # getters, as an outgoing request in a client interceptor is often named request too
      - patterns:
          - pattern: $R.$M(...)
          - metavariable-regex:
              metavariable: $R
              regex: ^(req|request|httpRequest|servletRequest|httpServletRequest)$
          - metavariable-regex:
              metavariable: $M
              regex: ^(getParameter|getParameterValues|getParameterMap|getHeader|getQueryString|getRequestURI|getRequestURL|getPathInfo|getCookies|getInputStream|getReader|getPart|getParts)$
      # JAX-RS context objects: UriInfo and HttpHeaders
      - patterns:
          - pattern: (UriInfo $R).$M(...)
          - metavariable-regex:
              metavariable: $M
              regex: ^(getQueryParameters|getPathParameters|getRequestUri|getPath|getPathSegments)$
      - pattern: $R.getHeaderString(...)
      - pattern: $R.getRequestHeader(...)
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
    # <<< shared Java request sources
'''

# Values that can't carry an attack string: numbers, booleans, UUIDs, the result of a check or a method whose name
# says it makes the value safe, and what a lookup by key returns (stored data, not the key). Each rule puts this block under its pattern-sanitizers key, then its own.
SANITIZERS = '''    # >>> shared Java sanitizers (rules/java/README.md); edit in gen.py, not here
      - pattern-either:
          - pattern: Integer.parseInt(...)
          - pattern: Integer.valueOf(...)
          - pattern: Long.parseLong(...)
          - pattern: Long.valueOf(...)
          - pattern: Double.parseDouble(...)
          - pattern: Boolean.parseBoolean(...)
          - pattern: Boolean.valueOf(...)
          - pattern: UUID.fromString(...)
      - patterns:
          - pattern-either:
              - pattern: $F(...)
              - pattern: $O.$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: (?i)^((is|has|equals|contains|startsWith|endsWith|matches|size|length|count|hashCode|compareTo)([A-Z_]\\w*)?|(?!.*unsafe).*(safe|sanitiz|validat|allowed|allowlist|whitelist).*)$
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
                  $C.$CHECK(..., $X, ...);
                  ...
              - pattern-inside: |
                  $CHECK(..., $X, ...);
                  ...
          - metavariable-regex:
              metavariable: $CHECK
              regex: (?i)^(check|validate|verify|ensure|assert|require)(?!.*(null|empty|blank|state|argument|permission|access))\\w*$
          - pattern: $X
    # <<< shared Java sanitizers
'''

def sources(m):
    # a pattern twin keeps its own sources (README) in the shared list, before the propagators
    own = re.search(r"      # this rule's own .*?\n(?=(    #[^\n]*\n)*    pattern-propagators:)", m.group(0), flags=re.S)
    if not own:
        return SOURCES
    return re.sub(r'(?m)^(?=(    #[^\n]*\n)*    pattern-propagators:)', lambda _: own.group(0), SOURCES, count=1)

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared Java request sources.*?    # <<< shared Java request sources\n', sources, t, flags=re.S)
    n = re.sub(r'    # >>> shared Java sanitizers.*?    # <<< shared Java sanitizers\n', lambda m: SANITIZERS, n, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
        print('updated', f)
