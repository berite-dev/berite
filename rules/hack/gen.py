#!/usr/bin/env python3
# gen.py: writes the shared Hack request-source and sanitizer block into every taint rule between the marker comments,
# so the block has one source of truth (rules/hack/README.md). Run after editing SOURCES. Licence: AGPL-3.0.
import glob, re, sys

SOURCES = r'''    # >>> shared Hack request sources (rules/hack/README.md); edit in gen.py, not here
    # .hh is also a C++ header extension: Hack there is rare, so C++ headers aren't misread as Hack
    paths:
      exclude: ["*.hh"]
    pattern-sources:
      # the request superglobals (partial mode and .php files), also read through HH\global_get('_GET')
      - pattern-either:
          - pattern: $_GET
          - pattern: $_POST
          - pattern: $_REQUEST
          - pattern: $_COOKIE
          - pattern: $_FILES
      - patterns:
          - pattern: $_SERVER[$K]
          - metavariable-regex:
              metavariable: $K
              regex: ^["'](HTTP_\w+|QUERY_STRING|REQUEST_URI|PATH_INFO|PHP_SELF)["']$
      - patterns:
          - pattern-either:
              - pattern: \HH\global_get($G)
              - pattern: HH\global_get($G)
              - pattern: global_get($G)
          - metavariable-regex:
              metavariable: $G
              regex: ^["']_(GET|POST|REQUEST|COOKIE|FILES)["']$
      # exact: the "php://input" text itself is not request data, so the file_get_contents sink can't report it
      - pattern: file_get_contents("php://input")
        exact: true
      # a request object by name and its getters that return client text (PSR-7 style request interfaces)
      - patterns:
          - pattern: $R->$M(...)
          - metavariable-regex:
              metavariable: $R
              regex: ^\$(request|req|serverRequest|this->request)$
          - metavariable-regex:
              metavariable: $M
              regex: ^(getQueryParams|getParsedBody|getCookieParams|getUploadedFiles|getUri|getHeader|getHeaderLine|getHeaders|getBody|getServerParams|getAttribute|getAttributes)$
      # route parameters (getInt and getEnum already return safe values)
      - patterns:
          - pattern: $P->$M(...)
          - metavariable-regex:
              metavariable: $P
              regex: ^\$(params|parameters|routeParams|route_params|this->getParameters\(\))$
          - metavariable-regex:
              metavariable: $M
              regex: ^(getString|getOptionalString|get)$
    pattern-sanitizers:
      # numbers can't carry an attack string; a call named like a check or an escape cleans the value
      - pattern-either:
          - pattern: (int) $X
          - pattern: (float) $X
          - pattern: (bool) $X
      - patterns:
          - pattern-either:
              - pattern: $F(...)
              - pattern: $O->$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^(\\?(HH\\Lib\\)?(Str\\)?to_int|intval|floatval|count|strlen|md5|sha1|hash|hash_hmac|password_hash|is_numeric|ctype_\w+|(?i:.*(safe|sanitiz|valid|escape|quote|clean|allowed|allowlist).*))$
    # <<< shared Hack request sources
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared Hack request sources.*?    # <<< shared Hack request sources\n', lambda m: SOURCES, t, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
