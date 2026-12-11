#!/usr/bin/env python3
# gen.py: writes the shared Dart request-source block into every server-side taint rule between the marker comments,
# so the block has one source of truth (rules/dart/README.md). Run after editing SOURCES. Licence: AGPL-3.0.
import glob, re, sys

SOURCES = '''    # >>> shared Dart request sources (rules/dart/README.md); edit in gen.py, not here
    pattern-sources:
      # a request by name: Shelf (Request request), dart:io (HttpRequest request), dart_frog (context.request)
      - patterns:
          - pattern-either:
              - pattern: $R.url
              - pattern: $R.uri
              - pattern: $R.requestedUri
              - pattern: $R.readAsString()
              - pattern: $R.read()
              - pattern: $R.body()
              - pattern: $R.json()
              - pattern: $R.formData()
              - pattern: $R.headers
              - pattern: $R.params
              - pattern: $R.cookies
          - metavariable-regex:
              metavariable: $R
              regex: ^(req|request|\\w+\\.request)$
      # a path segment: the String parameters after the request in a shelf_router handler or a dart_frog onRequest
      - patterns:
          - pattern-either:
              - pattern-inside: |
                  ($T $R, String $P, ...) async { ... }
              - pattern-inside: |
                  ($T $R, String $P, ...) { ... }
              - pattern-inside: |
                  $RT $F($T $R, String $P, ...) async { ... }
              - pattern-inside: |
                  $RT $F($T $R, String $P, ...) { ... }
          - metavariable-regex:
              metavariable: $T
              regex: ^(Request|RequestContext)$
          - pattern: $P
    # <<< shared Dart request sources
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared Dart request sources.*?    # <<< shared Dart request sources\n', lambda m: SOURCES, t, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
