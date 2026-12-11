#!/usr/bin/env python3
# gen.py: writes the shared Lua request-source block into every taint rule between the marker comments, so the block
# has one source of truth (rules/lua/README.md). Run after editing SOURCES. Licence: AGPL-3.0.
import glob, re, sys

SOURCES = '''    # >>> shared Lua request sources (rules/lua/README.md); edit in gen.py, not here
    # test suites (Test::Nginx t/, busted spec/) call the code with made-up requests
    paths:
      exclude: ["t/", "spec/", "test/", "*_spec.lua", "*_test.lua"]
    pattern-sources:
      # OpenResty: the request variables a client sets (ngx.var.arg_x, http_x, cookie_x, the URI and query), not the
      # ones nginx or the app set (upstream_*, server_port, ...), and the request API
      - patterns:
          - pattern-either:
              - pattern: ngx.var.$V
              - patterns:
                  - pattern: $CTX.var.$V
                  - metavariable-regex:
                      metavariable: $CTX
                      regex: ^(ctx|api_ctx)$
          - metavariable-regex:
              metavariable: $V
              regex: ^(arg_[A-Za-z0-9_]+|http_[A-Za-z0-9_]+|cookie_[A-Za-z0-9_]+|uri|request_uri|document_uri|args|query_string|request_body|request|host|remote_user)$
      - patterns:
          - pattern: ngx.var[$V]
          - metavariable-regex:
              metavariable: $V
              regex: ^["'](arg_[A-Za-z0-9_]+|http_[A-Za-z0-9_]+|cookie_[A-Za-z0-9_]+|uri|request_uri|document_uri|args|query_string|request_body|request|host|remote_user)["']$
      - patterns:
          - pattern: ngx.req.$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^(get_uri_args|get_post_args|get_headers|get_body_data|raw_header)$
      # Kong plugin PDK and Apache APISIX request helpers
      - patterns:
          - pattern: kong.request.$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^(get_header|get_headers|get_query|get_query_arg|get_raw_query|get_body|get_raw_body|get_path|get_raw_path|get_path_with_query|get_uri_captures)$
      - patterns:
          - pattern: $CORE.request.$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^(get_uri_args|get_post_args|get_body|header|headers|get_headers)$
    # <<< shared Lua request sources
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared Lua request sources.*?    # <<< shared Lua request sources\n', lambda m: SOURCES, t, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
