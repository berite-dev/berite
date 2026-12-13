#!/usr/bin/env python3
# gen.py: writes the shared Go request-source and sanitizer blocks into every taint rule between the marker comments,
# so each block has one source of truth (rules/go/README.md). Run after editing them. Licence: AGPL-3.0.
import glob, re, sys

# net/http: the *http.Request getters and fields the client sets (not Context, Method or RemoteAddr).
HTTP_M = r'^(FormValue|PostFormValue|FormFile|Cookie|Cookies|Referer|UserAgent|PathValue|MultipartReader|BasicAuth)$'
HTTP_F = r'^(Form|PostForm|MultipartForm|Body|Header|URL|Host|RequestURI|Trailer)$'
# gin's *gin.Context getters.
GIN_M = (r'^(Query|DefaultQuery|GetQuery|QueryArray|GetQueryArray|QueryMap|GetQueryMap|Param|PostForm|DefaultPostForm|'
         r'GetPostForm|PostFormArray|GetPostFormArray|PostFormMap|GetPostFormMap|FormFile|MultipartForm|GetHeader|Cookie|'
         r'GetRawData)$')
# echo's echo.Context getters.
ECHO_M = (r'^(QueryParam|QueryParams|QueryString|Param|ParamValues|FormValue|FormParams|FormFile|MultipartForm|Cookie|'
          r'Cookies)$')
# fiber's *fiber.Ctx getters.
FIBER_M = r'^(Params|Query|Queries|FormValue|FormFile|Body|BodyRaw|Get|Cookies|OriginalURL|Path|AllParams)$'
# Binding the body, query or path into a value (gin, echo, fiber).
BIND_M = (r'^(Bind|BindJSON|BindXML|BindQuery|BindUri|BindHeader|BindWith|ShouldBind|ShouldBindJSON|ShouldBindXML|'
          r'ShouldBindQuery|ShouldBindUri|ShouldBindHeader|ShouldBindWith|ShouldBindBodyWith|BodyParser|QueryParser|'
          r'ParamsParser|ReqHeaderParser)$')

SOURCES = '''    # >>> shared Go request sources (rules/go/README.md); edit in gen.py, not here
    # test code and vendored modules are not the app's request handling
    paths:
      exclude: ["*_test.go", "testdata/", "vendor/", "*test/", "examples/", "example/"]
    pattern-sources:
      # every getter is exact: its arguments (the "id" in c.Query("id")) are not request data, so a sink that shares
      # the getter's name (db.Query) never reports the getter itself
      # net/http: what the client sets on an *http.Request (form and query values, body, headers, cookies, URL)
      - patterns:
          - pattern: "($R : *http.Request).$M(...)"
          - metavariable-regex:
              metavariable: $M
              regex: %s
        exact: true
      - patterns:
          - pattern: "($R : *http.Request).$F"
          - metavariable-regex:
              metavariable: $F
              regex: %s
      # gin
      - patterns:
          - pattern-either:
              - pattern: "($C : *gin.Context).$M(...)"
              - pattern: "($C : *gin.Context).Request.$M(...)"
          - metavariable-regex:
              metavariable: $M
              regex: %s
        exact: true
      - patterns:
          - pattern: "($C : *gin.Context).Request.$F"
          - metavariable-regex:
              metavariable: $F
              regex: %s
      # echo
      - patterns:
          - pattern-either:
              - pattern: "($C : echo.Context).$M(...)"
              - pattern: "($C : echo.Context).Request().$M(...)"
          - metavariable-regex:
              metavariable: $M
              regex: %s
        exact: true
      - patterns:
          - pattern: "($C : echo.Context).Request().$F"
          - metavariable-regex:
              metavariable: $F
              regex: %s
      # fiber
      - patterns:
          - pattern: "($C : *fiber.Ctx).$M(...)"
          - metavariable-regex:
              metavariable: $M
              regex: %s
        exact: true
      # chi, gorilla/mux and httprouter path parameters
      - pattern: chi.URLParam(...)
        exact: true
      - pattern: chi.URLParamFromCtx(...)
        exact: true
      - pattern: mux.Vars(...)
        exact: true
      - pattern: "($P : httprouter.Params).ByName(...)"
        exact: true
      # a struct the framework fills from the body, query or path (c.ShouldBindJSON(&req))
      - by-side-effect: true
        patterns:
          - pattern-either:
              - pattern: "($C : *gin.Context).$M(&$X, ...)"
              - pattern: "($C : echo.Context).$M(&$X)"
              - pattern: "($C : *fiber.Ctx).$M(&$X)"
          - metavariable-regex:
              metavariable: $M
              regex: %s
          - focus-metavariable: $X
      - by-side-effect: true
        patterns:
          - pattern: "json.NewDecoder(($R : *http.Request).Body).Decode(&$X)"
          - focus-metavariable: $X
    # <<< shared Go request sources
''' % (HTTP_M, HTTP_F, GIN_M, HTTP_F, ECHO_M, HTTP_F, FIBER_M, BIND_M)

SANITIZERS = '''    # >>> shared Go sanitizers (rules/go/README.md); edit in gen.py, not here
    pattern-sanitizers:
      # numbers, booleans, ids, addresses and lengths can't carry an attack string
      - patterns:
          - pattern: $F(...)
          - metavariable-regex:
              metavariable: $F
              regex: ^(strconv\\.(Atoi|ParseInt|ParseUint|ParseFloat|ParseBool)|uuid\\.(Parse|MustParse|FromString)|len|net\\.ParseIP|netip\\.ParseAddr|time\\.Parse\\w*)$
      # a call named like a check or an escaper (html.EscapeString, url.QueryEscape, ldap.EscapeFilter,
      # isValidName, sanitizePath); not filepath.Clean, which keeps leading ../
      - patterns:
          - pattern: $F(...)
          - metavariable-regex:
              metavariable: $F
              regex: (?i)^(?!.*unescape)([\\w.]*\\.)?\\w*(sanitiz|valid|escape|quote|allowed|allowlist|whitelist)\\w*$
    # <<< shared Go sanitizers
'''

for f in sorted(glob.glob(sys.argv[1] + '/*.yaml')):
    t = open(f).read()
    # a pattern twin keeps its own paths (README), so it gets the sources without them
    own = '\n    paths:' in t.split('# >>> shared Go request sources')[0]
    src = re.sub(r'    # test code and vendored[^\n]*\n    paths:\n[^\n]*\n', '', SOURCES) if own else SOURCES
    n = re.sub(r'    # >>> shared Go request sources.*?    # <<< shared Go request sources\n', lambda m: src, t, flags=re.S)
    n = re.sub(r'    # >>> shared Go sanitizers.*?    # <<< shared Go sanitizers\n', lambda m: SANITIZERS, n, flags=re.S)
    if n != t:
        open(f, 'w').write(n)
        print('updated', f)
