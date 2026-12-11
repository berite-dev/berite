#!/usr/bin/env python3
# gen.py: writes the shared Clojure request-source block into every taint rule between the marker comments, so the
# block has one source of truth (rules/clojure/README.md). Run after editing SOURCES. Licence: AGPL-3.0.
import glob, re, sys

SOURCES = '''    # >>> shared Clojure request sources (rules/clojure/README.md); edit in gen.py, not here
    # test namespaces call handlers with made-up requests
    paths:
      exclude: ["test/", "*_test.clj", "*_test.cljc", "*_test.cljs"]
    pattern-sources:
      # the Ring request map's client-set parts (Compojure, reitit, Pedestal and Liberator pass the same map)
      - patterns:
          - pattern-either:
              - pattern: ($K $R)
              - pattern: ($K $R $D)
              - pattern: (get $R $K)
              - pattern: (get $R $K $D)
              - pattern: (get-in $R [$K ...])
              - pattern: (-> $R $K ...)
          - metavariable-regex:
              metavariable: $K
              regex: ^:(params|query-params|form-params|body-params|path-params|multipart-params|parameters|body|headers|cookies|query-string)$
      # Compojure route bindings: (GET "/x/:id" [id] ...)
      - patterns:
          - pattern-inside: ($M $P [..., $X, ...] ...)
          - metavariable-regex:
              metavariable: $M
              regex: ^(GET|POST|PUT|PATCH|DELETE|ANY|compojure\\.core/(GET|POST|PUT|PATCH|DELETE|ANY))$
          - pattern: $X
    # <<< shared Clojure request sources
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared Clojure request sources.*?    # <<< shared Clojure request sources\n', lambda m: SOURCES, t, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
