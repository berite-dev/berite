#!/usr/bin/env python3
# gen.py: writes the shared R request-source block into every taint rule between the marker comments, so the block
# has one source of truth (rules/r/README.md). Run after editing SOURCES. Licence: AGPL-3.0.
import glob, re, sys

SOURCES = '''    # >>> shared R request sources (rules/r/README.md); edit in gen.py, not here
    # testthat suites call the code with made-up requests
    paths:
      exclude: ["tests/", "test-*.R", "test-*.r"]
    pattern-sources:
      # plumber and Rook/httpuv requests: parsed arguments, body, query string, path, headers, cookies
      - patterns:
          - pattern: $R$$F
          - metavariable-regex:
              metavariable: $R
              regex: ^(req|request)$
          - metavariable-regex:
              metavariable: $F
              regex: ^(args|argsQuery|argsBody|argsPath|body|bodyRaw|postBody|QUERY_STRING|PATH_INFO|cookies|rook\\.input)$
      # header fields (req$HTTP_X_NAME): Opengrep's R parser binds no field metavariable to these names
      - pattern-regex: \\b(req|request)\\$HTTP_[A-Z0-9_]+\\b
      - patterns:
          - pattern: $R[[$K]]
          - metavariable-regex:
              metavariable: $R
              regex: ^(req|request)$
      # Shiny: every input value comes from the browser
      - pattern: input$$X
      - pattern: input[[$X]]
      - pattern: parseQueryString(...)
      - pattern: shiny::parseQueryString(...)
    # a number parsed from the value, or a value the database driver quoted, is no longer request text
    pattern-sanitizers:
      - patterns:
          - pattern: $F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^((base|DBI|glue)::)?(as\\.integer|as\\.numeric|as\\.double|as\\.logical|dbQuoteString|dbQuoteLiteral|dbQuoteIdentifier|sqlInterpolate|glue_sql|shQuote)$
    # <<< shared R request sources
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared R request sources.*?    # <<< shared R request sources\n', lambda m: SOURCES, t, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
