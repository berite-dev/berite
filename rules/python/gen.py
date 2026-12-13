#!/usr/bin/env python3
# gen.py: writes the shared Python request-source and sanitizer blocks into every taint rule between the marker
# comments, so each block has one source of truth (rules/python/README.md). Run after editing them. Licence: AGPL-3.0.
import glob, re, sys

# A request object by name: Flask's request, a Django or DRF view's request (also self.request), Starlette and
# FastAPI's request, aiohttp's request, req for short.
REQ = r'^(self\.)?(request|req)$'
# The parts of it the client sets.
ATTRS = (r'^(args|form|values|json|data|files|cookies|headers|view_args|path|full_path|url|base_url|query_string|'
         r'stream|GET|POST|COOKIES|META|FILES|body|query_params|path_params|query|match_info|content|rel_url|'
         r'raw_path|text)$')
# Its reader methods (Flask get_json/get_data, Django get_full_path, Starlette json/form/body, aiohttp post/read).
READERS = r'^(get_json|get_data|get_full_path|json|form|body|post|read|text|stream|multipart)$'
# Route parameters that are no client value: the app's own objects and injected dependencies.
NOT_PARAM = r'^(?!(self|cls|request|req|websocket|ws|db|session|conn|background_tasks|response|current_user|user|settings|app)$)'

SOURCES = '''    # >>> shared Python request sources (rules/python/README.md); edit in gen.py, not here
    # test code is not the app's request handling
    paths:
      exclude: ["tests/", "test/", "*_test.py", "test_*.py", "conftest.py"]
    pattern-sources:
      # the parts of a request object the client sets: Flask (request.args, form, json, cookies, headers, files),
      # Django and DRF (request.GET, POST, body, META, data), Starlette and FastAPI (request.query_params,
      # path_params, cookies), aiohttp (request.query, match_info)
      - patterns:
          - pattern: $REQ.$A
          - metavariable-regex:
              metavariable: $REQ
              regex: %s
          - metavariable-regex:
              metavariable: $A
              regex: %s
      - patterns:
          - pattern: $REQ.$M(...)
          - metavariable-regex:
              metavariable: $REQ
              regex: %s
          - metavariable-regex:
              metavariable: $M
              regex: %s
      # Tornado handlers read arguments and cookies through self
      - patterns:
          - pattern: self.$M(...)
          - metavariable-regex:
              metavariable: $M
              regex: ^(get_argument|get_arguments|get_query_argument|get_query_arguments|get_body_argument|get_body_arguments|get_cookie)$
      # the parameters of a route function (Flask and Quart @app.route and @bp.get, FastAPI @app.get and
      # @router.post): path, query and body values. Not injected dependencies (= Depends(...)) or the request.
      - patterns:
          - pattern-either:
              - pattern-inside: |
                  @$APP.$VERB(...)
                  def $F(..., $P, ...):
                    ...
              - pattern-inside: |
                  @$APP.$VERB(...)
                  async def $F(..., $P, ...):
                    ...
          - metavariable-regex:
              metavariable: $VERB
              regex: ^(route|get|post|put|patch|delete|api_route|websocket)$
          - metavariable-regex:
              metavariable: $P
              regex: %s
          - pattern-not-inside: |
              def $F(..., $P = Depends(...), ...):
                ...
          - pattern-not-inside: |
              async def $F(..., $P = Depends(...), ...):
                ...
          - pattern-not-inside: |
              def $F(..., $P: $T = Depends(...), ...):
                ...
          - pattern-not-inside: |
              async def $F(..., $P: $T = Depends(...), ...):
                ...
          - focus-metavariable: $P
      # a Django view's URL parameters (path("<slug>/", view)), function or class-based
      - patterns:
          - pattern-either:
              - pattern-inside: |
                  def $F(request, ..., $P, ...):
                    ...
              - pattern-inside: |
                  def $F(self, request, ..., $P, ...):
                    ...
          - metavariable-regex:
              metavariable: $P
              regex: %s
          - focus-metavariable: $P
    # <<< shared Python request sources
''' % (REQ, ATTRS, REQ, READERS, NOT_PARAM, NOT_PARAM)

SANITIZERS = '''    # >>> shared Python sanitizers (rules/python/README.md); edit in gen.py, not here
    pattern-sanitizers:
      # numbers, booleans, ids and lengths can't carry an attack string
      - patterns:
          - pattern: $F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^(int|float|bool|len|abs|round|ord|hash|uuid\\.UUID|UUID|decimal\\.Decimal|Decimal|ipaddress\\.ip_address|ip_address)$
      # a call named like a check or a cleaner (shlex.quote, html.escape, secure_filename, bleach.clean,
      # is_valid_name); not mark_safe, which marks text as safe without cleaning it
      - patterns:
          - pattern: $F(...)
          - metavariable-regex:
              metavariable: $F
              regex: (?i)^(?!.*(unsafe|mark_safe|safestring|safetext))([\\w.]*\\.)?\\w*(escape|sanitiz|valid|clean|quote|secure_filename|allowed|allowlist|whitelist)\\w*$
      # the parts of a request the server sets: the app, its state, the user and the session
      - patterns:
          - pattern: $REQ.$A
          - metavariable-regex:
              metavariable: $REQ
              regex: %s
          - metavariable-regex:
              metavariable: $A
              regex: ^(app|state|scope|user|session|auth|method|client|scheme|resolver_match|site|LANGUAGE_CODE|is_secure|is_json|endpoint|blueprint)$
      # a database lookup returns stored rows, not the key it was given (Model.objects.get(slug=slug)); not raw,
      # extra or annotate, which take SQL
      - patterns:
          - pattern: $M.objects.$F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^(get|first|last|filter|exclude|current|get_or_create|latest|earliest|in_bulk|exists|count)$
      - pattern: django.shortcuts.get_object_or_404(...)
      - pattern: django.shortcuts.get_list_or_404(...)
    # <<< shared Python sanitizers
''' % REQ

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    # a pattern twin keeps its own paths (README), so it gets the sources without them
    own = '\n    paths:' in t.split('# >>> shared Python request sources')[0]
    src = re.sub(r'    # test code[^\n]*\n    paths:\n[^\n]*\n', '', SOURCES) if own else SOURCES
    n = re.sub(r'    # >>> shared Python request sources.*?    # <<< shared Python request sources\n', lambda m: src, t, flags=re.S)
    n = re.sub(r'    # >>> shared Python sanitizers.*?    # <<< shared Python sanitizers\n', lambda m: SANITIZERS, n, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
        print('updated', f)
