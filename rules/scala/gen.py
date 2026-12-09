#!/usr/bin/env python3
# gen.py: writes the shared Scala request-source and sanitizer blocks into every taint rule between their marker
# comments, so each block has one source of truth (rules/scala/README.md). Run after editing them. Licence: AGPL-3.0.
import glob, re, sys

SOURCES = '''    # >>> shared Scala request sources (rules/scala/README.md); edit in gen.py, not here
    pattern-sources:
      # Play: the request (named request, req or rh): query string, body, headers, cookies, path
      - patterns:
          - pattern-either:
              - pattern: $R.$M
              - pattern: $R.$M(...)
          - metavariable-regex:
              metavariable: $R
              regex: ^(request|req|rh)$
          - metavariable-regex:
              metavariable: $M
              regex: ^(getQueryString|queryString|body|headers|cookies|uri|path|rawQueryString|target)$
      # Play: a controller action's parameters, bound from the route (String, Option[String] and lists of them)
      - patterns:
          - pattern-either:
              - pattern-inside: |
                  def $F(..., $P: $T, ...) = $A { ... }
              - pattern-inside: |
                  def $F(..., $P: $T, ...) = $A.async { ... }
              - pattern-inside: |
                  def $F(..., $P: $T, ...) = $A($B) { ... }
              - pattern-inside: |
                  def $F(..., $P: $T, ...) = $A.async($B) { ... }
          - metavariable-regex:
              metavariable: $A
              regex: (?i)^(\\w+\\.)*\\w*action\\w*$
          - metavariable-regex:
              metavariable: $T
              regex: ^((Option|Seq|List)\\[)?String\\]?$
          - pattern: $P
      # Akka HTTP and Pekko HTTP: values a directive extracts from the request
      - patterns:
          - pattern-either:
              - pattern-inside: |
                  $D(...) { $P => ... }
              - pattern-inside: |
                  $D(...) { ($P, $P2) => ... }
              - pattern-inside: |
                  $D(...) { ($P1, $P) => ... }
              - pattern-inside: |
                  $D { $P => ... }
          - metavariable-regex:
              metavariable: $D
              regex: ^(parameter|parameters|parameterMap|parameterSeq|path|pathPrefix|pathSuffix|formField|formFields|formFieldMap|entity|headerValueByName|optionalHeaderValueByName|cookie|optionalCookie|extractUri|extractUnmatchedPath|extractRequest|uploadedFile|fileUpload|storeUploadedFile)$
          - pattern: $P
    # <<< shared Scala request sources
'''

# Values that can't carry an attack string: numbers, booleans, UUIDs, the result of a check or a method whose name
# says it makes the value safe, and what a lookup by key returns (stored data, not the key). Each rule puts this block under its pattern-sanitizers key, then its own.
SANITIZERS = '''    # >>> shared Scala sanitizers (rules/scala/README.md); edit in gen.py, not here
      - pattern-either:
          - pattern: $X.toInt
          - pattern: $X.toLong
          - pattern: $X.toDouble
          - pattern: $X.toBoolean
          - pattern: $X.toIntOption
          - pattern: $X.toLongOption
          - pattern: UUID.fromString(...)
      - patterns:
          - pattern-either:
              - pattern: $F(...)
              - pattern: $O.$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: (?i)^((is|has|equals|contains|startsWith|endsWith|matches|size|length|count|hashCode|compare)([A-Z_]\\w*)?|(?!.*unsafe).*(safe|sanitiz|validat|allowed|allowlist|whitelist).*)$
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
    # <<< shared Scala sanitizers
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared Scala request sources.*?    # <<< shared Scala request sources\n', lambda m: SOURCES, t, flags=re.S)
    n = re.sub(r'    # >>> shared Scala sanitizers.*?    # <<< shared Scala sanitizers\n', lambda m: SANITIZERS, n, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
        print('updated', f)
