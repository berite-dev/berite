#!/usr/bin/env python3
# gen.py: writes the shared Swift request-source block into every taint rule between the marker comments, so the
# block has one source of truth (rules/swift/README.md). Run after editing SOURCES. Licence: AGPL-3.0.
import glob, re, sys

SOURCES = '''    # >>> shared Swift request sources (rules/swift/README.md); edit in gen.py, not here
    pattern-sources:
      # a Vapor request (named req or request): query, route parameters, body, headers, cookies and the URL
      - patterns:
          - pattern-either:
              - pattern: $R.query
              - pattern: $R.parameters
              - pattern: $R.content
              - pattern: $R.body
              - pattern: $R.headers
              - pattern: $R.cookies
              - pattern: $R.url
          - metavariable-regex:
              metavariable: $R
              regex: ^(req|request)$
          # a value read with a number, bool or UUID type can't carry text
''' + ''.join(f"          - pattern-not-inside: '{p.replace('TYPE', t)}'\n" for t in ('Int', 'Double', 'Bool', 'UUID')
              for p in ('$R.$PART.get($K, as: TYPE.self)', '$R.$PART.get(TYPE.self, ...)', '$R.$PART[TYPE.self, ...]')) + '''    # <<< shared Swift request sources
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared Swift request sources.*?    # <<< shared Swift request sources\n', lambda m: SOURCES, t, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
