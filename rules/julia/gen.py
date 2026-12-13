#!/usr/bin/env python3
# gen.py: writes the shared Julia request-source block into every taint rule between the marker comments, so the
# block has one source of truth (rules/julia/README.md). Run after editing SOURCES. Licence: AGPL-3.0.
import glob, re, sys

SOURCES = '''    # >>> shared Julia request sources (rules/julia/README.md); edit in gen.py, not here
    # test suites call handlers with made-up requests
    paths:
      exclude: ["test/"]
    pattern-sources:
      # HTTP.jl: the request's target, headers and body, and the query parsed from it
      - patterns:
          - pattern: $R.$F
          - metavariable-regex:
              metavariable: $R
              regex: ^(req|request|http_request)$
          - metavariable-regex:
              metavariable: $F
              regex: ^(target|body|headers)$
      - pattern: HTTP.queryparams(...)
      - pattern: HTTP.header($R, ...)
      - pattern: HTTP.payload($R, ...)
      # Genie route parameters and payload; Oxygen's request helpers. Exact: the key and default in query(:id, "")
      # are not request data, and query is also an SQL sink's name
      - patterns:
          - pattern: $F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^((Genie\\.)?(Requests\\.)?(params|payload|getpayload|postpayload|jsonpayload|rawpayload|filespayload|query)|(Oxygen\\.)?queryparams|(Oxygen\\.)?formdata)$
        exact: true
      - patterns:
          - pattern: $F($R)
          - metavariable-regex:
              metavariable: $F
              regex: ^(Oxygen\\.)?(json|text|binary)$
          - metavariable-regex:
              metavariable: $R
              regex: ^(req|request)$
    # a number parsed from the value is no longer request text
    pattern-sanitizers:
      - pattern: parse($T, ...)
      - pattern: tryparse($T, ...)
    # <<< shared Julia request sources
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared Julia request sources.*?    # <<< shared Julia request sources\n', lambda m: SOURCES, t, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
