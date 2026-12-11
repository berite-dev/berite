#!/usr/bin/env python3
# gen.py: writes the shared Crystal request-source block into every taint rule between the marker comments, so the
# block has one source of truth (rules/crystal/README.md). Run after editing SOURCES. Licence: AGPL-3.0.
import glob, re, sys

SOURCES = '''    # >>> shared Crystal request sources (rules/crystal/README.md); edit in gen.py, not here
    # specs call handlers with made-up requests
    paths:
      exclude: ["spec/", "*_spec.cr"]
    pattern-sources:
      # Kemal: env.params.query / body / url / json / files
      - patterns:
          - pattern-either:
              - pattern: $ENV.params.$K
              - pattern: $ENV.params.$K[$X]
              - pattern: $ENV.params.$K[$X]?
          - metavariable-regex:
              metavariable: $K
              regex: ^(query|body|url|json|files)$
      # the HTTP::Request a client sends (Kemal's env.request, Lucky's request, a plain HTTP::Server handler)
      - patterns:
          - pattern: $CTX.request.$F
          - metavariable-regex:
              metavariable: $F
              regex: ^(headers|cookies|body|query|query_params|form_params|resource|path)$
      # Lucky and Amber controller params
      - pattern: params.get($X)
      - pattern: params.get?($X)
      - pattern: params.nested($X)
      - pattern: params[$X]
      - pattern: params[$X]?
    # a number parsed from the value is no longer request text
    pattern-sanitizers:
      - patterns:
          - pattern: $X.$F
          - metavariable-regex:
              metavariable: $F
              regex: ^to_(i|u|f)(8|16|32|64|128)?\\??$
    # <<< shared Crystal request sources
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared Crystal request sources.*?    # <<< shared Crystal request sources\n', lambda m: SOURCES, t, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
