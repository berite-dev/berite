#!/usr/bin/env python3
# gen.py: writes the shared Elixir request-source block and the app-call sanitizer into every taint rule between the
# marker comments, so each block has one source of truth (rules/elixir/README.md). Run after editing them. Licence:
# AGPL-3.0.
import glob, re, sys

SOURCES = '''    # >>> shared Elixir request sources (rules/elixir/README.md); edit in gen.py, not here
    pattern-sources:
      # a Phoenix controller action's params: the argument after conn (also a map pattern on it), not a plug's opts
      - patterns:
          - pattern-either:
              - pattern-inside: |
                  def $A($C, $P) do
                    ...
                  end
              - pattern-inside: |
                  def $A($C, $P) when $G do
                    ...
                  end
          - focus-metavariable: $P
          - metavariable-regex:
              metavariable: $C
              regex: ^_?conn$
          - metavariable-regex:
              metavariable: $A
              regex: ^(?!(call|init)$)
      # LiveView callbacks: event and URL params
      - patterns:
          - pattern-either:
              - pattern-inside: |
                  def handle_event($E, $P, $S) do
                    ...
                  end
              - pattern-inside: |
                  def handle_params($P, $U, $S) do
                    ...
                  end
              - pattern-inside: |
                  def mount($P, $SESSION, $S) do
                    ...
                  end
          - focus-metavariable: $P
      # the conn itself: params, headers, cookies, the path and query string
      - patterns:
          - pattern-either:
              - pattern: $C.params
              - pattern: $C.query_params
              - pattern: $C.body_params
              - pattern: $C.path_params
              - pattern: $C.req_headers
              - pattern: $C.req_cookies
              - pattern: $C.cookies
              - pattern: $C.query_string
              - pattern: $C.request_path
              - pattern: $C.path_info
          - metavariable-regex:
              metavariable: $C
              regex: ^conn$
      - pattern: get_req_header(...)
      - pattern: Plug.Conn.get_req_header(...)
      - pattern: read_body(...)
      - pattern: Plug.Conn.read_body(...)
    # <<< shared Elixir request sources
'''

APPCALL = '''    # >>> shared Elixir app-call sanitizer (rules/elixir/README.md); edit in gen.py, not here
    pattern-sanitizers:
      # a call into the app's own modules (Accounts.get_user!, MyAppWeb.Router.Helpers...) returns app data, not the
      # request text; standard library, Ecto, Phoenix, Plug and HTTP client calls pass request data through
      - patterns:
          - pattern: $MOD.$FN(...)
          - metavariable-regex:
              metavariable: $MOD
              regex: ^(?!(Map|String|URI|Base|Keyword|List|Enum|Jason|Poison|Path|Kernel|Atom|Tuple|IO|File|Code|EEx|System|Port|Module|Postgrex|MyXQL|HTTPoison|Req|Tesla|Finch|Integer|Float)$)(?!(Ecto|Phoenix|Plug|Mint)([.]|$))(?!(.*[.])?Repo$)[A-Z]
      # a value the app has checked: validate_redirect_uri(client, params["redirect_uri"])
      - patterns:
          - pattern: $FN(...)
          - metavariable-regex:
              metavariable: $FN
              regex: ^_?(validate|verify|sanitize|whitelist|allowlist|allowed|safe)_
    # <<< shared Elixir app-call sanitizer
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    n = re.sub(r'    # >>> shared Elixir request sources.*?    # <<< shared Elixir request sources\n', lambda m: SOURCES, t, flags=re.S)
    n = re.sub(r'    # >>> shared Elixir app-call sanitizer.*?    # <<< shared Elixir app-call sanitizer\n', lambda m: APPCALL, n, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
